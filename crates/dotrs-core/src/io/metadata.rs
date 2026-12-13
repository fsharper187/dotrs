use alloc::string::String;
use alloc::vec::Vec;

use dotrs_pal::fs::{self, PalDirEntry, PalFileKind, PalMetadata, PalSpaceInfo};

use super::error::{IoError, IoResult};
use super::path::{AsPath, Path, PathBuf};
use crate::collections::HashSet;
use crate::time::{JstDateTime, UtcDateTime};

/// ファイルシステムのエントリ種別
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileType {
    File,
    Directory,
    Symlink,
    Other,
}

impl FileType {
    pub(super) const fn from_pal(kind: PalFileKind) -> Self {
        match kind {
            PalFileKind::File => Self::File,
            PalFileKind::Directory => Self::Directory,
            PalFileKind::Symlink => Self::Symlink,
            PalFileKind::Other => Self::Other,
        }
    }
}

/// ファイルまたはディレクトリのメタデータ情報
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileMetadata {
    file_type: FileType,
    is_symlink: bool,
    len: u64,
    readonly: bool,
    modified: Option<UtcDateTime>,
    created: Option<UtcDateTime>,
}

impl FileMetadata {
    pub(super) const fn from_pal(raw: PalMetadata) -> Self {
        let modified = match raw.modified_unix_nanos {
            Some(ns) => Some(UtcDateTime::from_unix_nanos(ns)),
            None => None,
        };
        let created = match raw.created_unix_nanos {
            Some(ns) => Some(UtcDateTime::from_unix_nanos(ns)),
            None => None,
        };
        Self {
            file_type: FileType::from_pal(raw.kind),
            is_symlink: raw.is_symlink,
            len: raw.size,
            readonly: raw.readonly,
            modified,
            created,
        }
    }

    pub const fn file_type(&self) -> FileType {
        self.file_type
    }

    pub const fn is_file(&self) -> bool {
        matches!(self.file_type, FileType::File)
    }

    pub const fn is_dir(&self) -> bool {
        matches!(self.file_type, FileType::Directory)
    }

    pub const fn is_symlink(&self) -> bool {
        self.is_symlink
    }

    pub const fn len(&self) -> u64 {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn is_readonly(&self) -> bool {
        self.readonly
    }

    pub const fn modified(&self) -> Option<UtcDateTime> {
        self.modified
    }

    pub const fn modified_jst(&self) -> Option<JstDateTime> {
        match self.modified {
            Some(dt) => Some(dt.to_jst()),
            None => None,
        }
    }

    pub const fn created(&self) -> Option<UtcDateTime> {
        self.created
    }

    pub const fn created_jst(&self) -> Option<JstDateTime> {
        match self.created {
            Some(dt) => Some(dt.to_jst()),
            None => None,
        }
    }
}

/// ディレクトリ列挙で返される単一エントリ情報
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    path: PathBuf,
    file_name: String,
    file_type: FileType,
    is_symlink: bool,
}

impl DirEntry {
    pub(super) fn from_pal(parent: Path<'_>, raw: PalDirEntry) -> Self {
        let path = parent.join(&raw.name);
        Self {
            path,
            file_name: raw.name,
            file_type: FileType::from_pal(raw.kind),
            is_symlink: raw.is_symlink,
        }
    }

    pub fn path(&self) -> Path<'_> {
        self.path.as_path()
    }

    pub fn into_path_buf(self) -> PathBuf {
        self.path
    }

    pub fn file_name(&self) -> &str {
        &self.file_name
    }

    pub const fn file_type(&self) -> FileType {
        self.file_type
    }

    pub const fn is_file(&self) -> bool {
        matches!(self.file_type, FileType::File)
    }

    pub const fn is_dir(&self) -> bool {
        matches!(self.file_type, FileType::Directory)
    }

    pub const fn is_symlink(&self) -> bool {
        self.is_symlink
    }

    pub fn metadata(&self) -> IoResult<FileMetadata> {
        metadata_str(self.path.as_str())
    }

    pub fn symlink_metadata(&self) -> IoResult<FileMetadata> {
        symlink_metadata_str(self.path.as_str())
    }
}

/// ディレクトリ再帰走査の動作オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalkOptions {
    pub follow_symlinks: bool,
    pub max_depth: Option<usize>,
}

impl WalkOptions {
    pub const fn new() -> Self {
        Self {
            follow_symlinks: false,
            max_depth: Some(256),
        }
    }
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// パスが属するファイルシステムの総容量・空き容量情報（バイト単位）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskSpaceInfo {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub available_bytes: u64,
}

impl DiskSpaceInfo {
    pub(super) const fn from_pal(raw: PalSpaceInfo) -> Self {
        Self {
            total_bytes: raw.total_bytes,
            free_bytes: raw.free_bytes,
            available_bytes: raw.available_bytes,
        }
    }
}

pub(super) fn space_info_str(path: &str) -> IoResult<DiskSpaceInfo> {
    fs::space_info(path)
        .map(DiskSpaceInfo::from_pal)
        .map_err(IoError::from_os_error)
}

/// `Directory::walk_dir` で返される走査エントリ情報
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalkEntry {
    pub entry: DirEntry,
    pub depth: usize,
}

pub(super) fn metadata_str(path: &str) -> IoResult<FileMetadata> {
    fs::metadata(path)
        .map(FileMetadata::from_pal)
        .map_err(IoError::from_os_error)
}

pub(super) fn symlink_metadata_str(path: &str) -> IoResult<FileMetadata> {
    fs::symlink_metadata(path)
        .map(FileMetadata::from_pal)
        .map_err(IoError::from_os_error)
}

pub(super) fn read_dir_str(path: &str) -> IoResult<Vec<DirEntry>> {
    let base = path.as_path();
    let raw_entries = fs::read_dir(path).map_err(IoError::from_os_error)?;
    let mut entries = Vec::with_capacity(raw_entries.len());
    for raw in raw_entries {
        entries.push(DirEntry::from_pal(base, raw));
    }
    Ok(entries)
}

struct VisitedDirs {
    ids: HashSet<(u64, u64)>,
    paths: HashSet<PathBuf>,
}

impl VisitedDirs {
    fn new() -> Self {
        Self {
            ids: HashSet::new(),
            paths: HashSet::new(),
        }
    }

    fn record_target(&mut self, path: &str) -> bool {
        if let Ok(meta) = fs::metadata(path)
            && meta.ino != 0
        {
            return self.ids.add((meta.dev, meta.ino));
        }
        let key = match fs::canonicalize(path) {
            Ok(canon) => PathBuf::from(canon),
            Err(_) => Path::new(path).normalize(),
        };
        self.paths.add(key)
    }
}

/// 非再帰 `Vec` スタックによるディレクトリ階層走査本体
pub(super) fn walk_dir_str(root: &str, options: WalkOptions) -> IoResult<Vec<WalkEntry>> {
    let root_entries = read_dir_str(root)?;
    if options.max_depth == Some(0) {
        return Ok(Vec::new());
    }

    let mut visited = if options.follow_symlinks {
        let mut v = VisitedDirs::new();
        let _ = v.record_target(root);
        Some(v)
    } else {
        None
    };

    let mut stack: Vec<(DirEntry, usize)> = Vec::with_capacity(root_entries.len());
    for entry in root_entries.into_iter().rev() {
        stack.push((entry, 1));
    }

    let mut out = Vec::new();
    while let Some((entry, depth)) = stack.pop() {
        let can_descend_depth = match options.max_depth {
            Some(max) => depth < max,
            None => true,
        };

        let mut descend = false;
        if can_descend_depth {
            if entry.is_dir() {
                descend = match visited.as_mut() {
                    Some(v) => v.record_target(entry.path.as_str()),
                    None => true,
                };
            } else if options.follow_symlinks
                && entry.is_symlink()
                && let Ok(target_meta) = fs::metadata(entry.path.as_str())
                && target_meta.kind == PalFileKind::Directory
            {
                descend = match visited.as_mut() {
                    Some(v) => v.record_target(entry.path.as_str()),
                    None => true,
                };
            }
        }

        let child_entries = if descend {
            Some(read_dir_str(entry.path.as_str())?)
        } else {
            None
        };

        out.push(WalkEntry { entry, depth });

        if let Some(children) = child_entries {
            let next_depth = depth.saturating_add(1);
            for child in children.into_iter().rev() {
                stack.push((child, next_depth));
            }
        }
    }

    Ok(out)
}
