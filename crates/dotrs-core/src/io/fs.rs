use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;

use dotrs_pal::fs::{self, FileOpenMode, PalFileKind, RawFile};

use super::buffered::{BufReader, Lines};
use super::error::{IoError, IoErrorKind, IoResult};
use super::metadata::{
    DirEntry, DiskSpaceInfo, FileMetadata, WalkEntry, WalkOptions, metadata_str, read_dir_str,
    space_info_str, symlink_metadata_str, walk_dir_str,
};
use super::path::{AsPath, Path, PathBuf};
use super::traits::{AsyncRead, AsyncWrite, BufRead, Read, Seek, SeekFrom, Write};
use crate::time::UtcDateTime;

/// 同期・非同期の両方に対応したファイル型（スコープを抜けると自動でクローズ）
pub struct File {
    inner: Arc<RawFile>,
}

/// ファイルロックを保持する RAII ガード（スコープを抜けると自動でロック解放）
pub struct FileLockGuard {
    inner: Arc<RawFile>,
    unlocked: bool,
}

impl FileLockGuard {
    /// 保持しているファイルロックを明示的に解放します。
    pub fn unlock(mut self) -> IoResult<()> {
        self.unlocked = true;
        self.inner.unlock().map_err(IoError::from_os_error)
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        if !self.unlocked {
            self.unlocked = true;
            let _ = self.inner.unlock();
        }
    }
}

pub(super) fn open_str(path: &str, mode: FileOpenMode) -> IoResult<File> {
    let raw = RawFile::open(path, mode).map_err(IoError::from_os_error)?;
    Ok(File {
        inner: Arc::new(raw),
    })
}

fn write_all_bytes_str(path: &str, bytes: &[u8]) -> IoResult<()> {
    let mut file = open_str(path, FileOpenMode::Create)?;
    file.write_all(bytes)
}

fn append_all_bytes_str(path: &str, bytes: &[u8]) -> IoResult<()> {
    let mut file = open_str(path, FileOpenMode::Append)?;
    file.write_all(bytes)
}

fn read_all_lines_str(path: &str) -> IoResult<Vec<String>> {
    let file = open_str(path, FileOpenMode::Read)?;
    let mut lines = Vec::new();
    for item in BufReader::new(file).lines() {
        lines.push(item?);
    }
    Ok(lines)
}

fn encode_lines_bytes<I, S>(lines: I) -> Vec<u8>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let nl = dotrs_pal::env::NEW_LINE.as_bytes();
    let mut out = Vec::new();
    for line in lines {
        out.extend_from_slice(line.as_ref().as_bytes());
        out.extend_from_slice(nl);
    }
    out
}

async fn write_all_bytes_owned_async(path: PathBuf, bytes: Vec<u8>) -> IoResult<()> {
    dotrs_async::Task::run(move || write_all_bytes_str(path.as_str(), &bytes)).await
}

fn create_file_symlink_str(target: &str, link: &str) -> IoResult<()> {
    let is_dir = if Path::new(target).is_absolute() {
        fs::is_dir(target)
    } else if let Some(parent) = Path::new(link).parent()
        && !parent.as_str().is_empty()
    {
        fs::is_dir(parent.join(target).as_str())
    } else {
        fs::is_dir(target)
    };
    fs::create_symlink(target, link, is_dir).map_err(IoError::from_os_error)
}

impl File {
    fn open_with_mode(path: impl AsPath, mode: FileOpenMode) -> IoResult<Self> {
        open_str(path.as_path().as_str(), mode)
    }

    /// 既存ファイルを読み取り専用で開きます。
    pub fn open(path: impl AsPath) -> IoResult<Self> {
        Self::open_with_mode(path, FileOpenMode::Read)
    }

    /// ファイルを新規作成（既存の場合は中身を空にして上書き）して書き込み用に開きます。
    pub fn create(path: impl AsPath) -> IoResult<Self> {
        Self::open_with_mode(path, FileOpenMode::Create)
    }

    /// ファイルが存在しない場合のみ新規作成します（既存の場合は AlreadyExists エラー）。
    pub fn create_new(path: impl AsPath) -> IoResult<Self> {
        Self::open_with_mode(path, FileOpenMode::CreateNew)
    }

    /// 読み書き両用でファイルを開きます（存在しない場合は新規作成）。
    pub fn open_rw(path: impl AsPath) -> IoResult<Self> {
        Self::open_with_mode(path, FileOpenMode::OpenOrCreate)
    }

    /// 末尾追記モードでファイルを開きます（存在しない場合は新規作成）。
    pub fn append(path: impl AsPath) -> IoResult<Self> {
        Self::open_with_mode(path, FileOpenMode::Append)
    }

    pub fn len(&self) -> IoResult<u64> {
        self.inner.len().map_err(IoError::from_os_error)
    }

    pub fn is_empty(&self) -> IoResult<bool> {
        Ok(self.len()? == 0)
    }

    /// ファイルポインタ位置を変えずにファイル長を指定サイズへ切り詰め／拡張します。
    pub fn set_len(&self, size: u64) -> IoResult<()> {
        self.inner.set_len(size).map_err(IoError::from_os_error)
    }

    pub fn sync_all(&self) -> IoResult<()> {
        self.inner.flush().map_err(IoError::from_os_error)
    }

    /// ブロッキングで排他ロックを取得し、解放用 RAII ガードを返します。
    pub fn lock_exclusive(&self) -> IoResult<FileLockGuard> {
        self.inner
            .lock_exclusive()
            .map_err(IoError::from_os_error)?;
        Ok(FileLockGuard {
            inner: Arc::clone(&self.inner),
            unlocked: false,
        })
    }

    /// ノンブロッキングで排他ロックの取得を試みます（競合時は `Ok(None)`）。
    pub fn try_lock_exclusive(&self) -> IoResult<Option<FileLockGuard>> {
        if self
            .inner
            .try_lock_exclusive()
            .map_err(IoError::from_os_error)?
        {
            Ok(Some(FileLockGuard {
                inner: Arc::clone(&self.inner),
                unlocked: false,
            }))
        } else {
            Ok(None)
        }
    }

    /// ブロッキングで共有ロックを取得し、解放用 RAII ガードを返します。
    pub fn lock_shared(&self) -> IoResult<FileLockGuard> {
        self.inner.lock_shared().map_err(IoError::from_os_error)?;
        Ok(FileLockGuard {
            inner: Arc::clone(&self.inner),
            unlocked: false,
        })
    }

    /// ノンブロッキングで共有ロックの取得を試みます（競合時は `Ok(None)`）。
    pub fn try_lock_shared(&self) -> IoResult<Option<FileLockGuard>> {
        if self
            .inner
            .try_lock_shared()
            .map_err(IoError::from_os_error)?
        {
            Ok(Some(FileLockGuard {
                inner: Arc::clone(&self.inner),
                unlocked: false,
            }))
        } else {
            Ok(None)
        }
    }

    /// 保持しているファイルロックを解放します。
    pub fn unlock(&self) -> IoResult<()> {
        self.inner.unlock().map_err(IoError::from_os_error)
    }

    // --- .NET ライクな一括操作・メタデータ・リンクメソッド（同期） ---

    pub fn exists(path: impl AsPath) -> bool {
        fs::is_file(path.as_path().as_str())
    }

    pub fn metadata(path: impl AsPath) -> IoResult<FileMetadata> {
        metadata_str(path.as_path().as_str())
    }

    pub fn symlink_metadata(path: impl AsPath) -> IoResult<FileMetadata> {
        symlink_metadata_str(path.as_path().as_str())
    }

    pub fn set_modified(path: impl AsPath, time: UtcDateTime) -> IoResult<()> {
        fs::set_modified(path.as_path().as_str(), time.unix_nanos()).map_err(IoError::from_os_error)
    }

    pub fn set_readonly(path: impl AsPath, readonly: bool) -> IoResult<()> {
        fs::set_readonly(path.as_path().as_str(), readonly).map_err(IoError::from_os_error)
    }

    pub fn read_all_bytes(path: impl AsPath) -> IoResult<Vec<u8>> {
        let mut file = Self::open(path)?;
        let cap = usize::try_from(file.len().unwrap_or(0)).unwrap_or(0);
        let mut buf = Vec::with_capacity(cap);
        file.read_to_end(&mut buf)?;
        Ok(buf)
    }

    pub fn read_all_text(path: impl AsPath) -> IoResult<String> {
        let bytes = Self::read_all_bytes(path)?;
        String::from_utf8(bytes).map_err(|_| {
            IoError::new(
                IoErrorKind::InvalidUtf8,
                "ファイル内容が有効な UTF-8 ではありません",
            )
        })
    }

    pub fn write_all_bytes(path: impl AsPath, bytes: &[u8]) -> IoResult<()> {
        write_all_bytes_str(path.as_path().as_str(), bytes)
    }

    pub fn write_all_text(path: impl AsPath, text: &str) -> IoResult<()> {
        write_all_bytes_str(path.as_path().as_str(), text.as_bytes())
    }

    pub fn append_all_bytes(path: impl AsPath, bytes: &[u8]) -> IoResult<()> {
        append_all_bytes_str(path.as_path().as_str(), bytes)
    }

    pub fn append_all_text(path: impl AsPath, text: &str) -> IoResult<()> {
        append_all_bytes_str(path.as_path().as_str(), text.as_bytes())
    }

    pub fn read_lines(path: impl AsPath) -> IoResult<Lines<BufReader<File>>> {
        Ok(BufReader::new(Self::open(path)?).lines())
    }

    pub fn read_all_lines(path: impl AsPath) -> IoResult<Vec<String>> {
        read_all_lines_str(path.as_path().as_str())
    }

    pub fn write_all_lines<I, S>(path: impl AsPath, lines: I) -> IoResult<()>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let bytes = encode_lines_bytes(lines);
        write_all_bytes_str(path.as_path().as_str(), &bytes)
    }

    pub fn copy(from: impl AsPath, to: impl AsPath, overwrite: bool) -> IoResult<()> {
        fs::copy_file(from.as_path().as_str(), to.as_path().as_str(), overwrite)
            .map_err(IoError::from_os_error)
    }

    pub fn rename(from: impl AsPath, to: impl AsPath) -> IoResult<()> {
        fs::rename(from.as_path().as_str(), to.as_path().as_str()).map_err(IoError::from_os_error)
    }

    pub fn delete(path: impl AsPath) -> IoResult<()> {
        fs::delete_file(path.as_path().as_str()).map_err(IoError::from_os_error)
    }

    pub fn create_hard_link(original: impl AsPath, link: impl AsPath) -> IoResult<()> {
        fs::create_hard_link(original.as_path().as_str(), link.as_path().as_str())
            .map_err(IoError::from_os_error)
    }

    pub fn create_symlink(target: impl AsPath, link: impl AsPath) -> IoResult<()> {
        create_file_symlink_str(target.as_path().as_str(), link.as_path().as_str())
    }

    pub fn read_link(path: impl AsPath) -> IoResult<PathBuf> {
        fs::read_link(path.as_path().as_str())
            .map(PathBuf::from)
            .map_err(IoError::from_os_error)
    }

    // --- Task::run を活用した非同期ファイル操作メソッド ---

    pub async fn open_async(path: impl AsPath) -> IoResult<Self> {
        let owned = path.as_path().to_path_buf();
        dotrs_async::Task::run(move || open_str(owned.as_str(), FileOpenMode::Read)).await
    }

    pub async fn create_async(path: impl AsPath) -> IoResult<Self> {
        let owned = path.as_path().to_path_buf();
        dotrs_async::Task::run(move || open_str(owned.as_str(), FileOpenMode::Create)).await
    }

    pub async fn read_all_bytes_async(path: impl AsPath) -> IoResult<Vec<u8>> {
        let owned = path.as_path().to_path_buf();
        dotrs_async::Task::run(move || Self::read_all_bytes(&owned)).await
    }

    pub async fn read_all_text_async(path: impl AsPath) -> IoResult<String> {
        let owned = path.as_path().to_path_buf();
        dotrs_async::Task::run(move || Self::read_all_text(&owned)).await
    }

    pub async fn write_all_bytes_async(path: impl AsPath, bytes: &[u8]) -> IoResult<()> {
        write_all_bytes_owned_async(path.as_path().to_path_buf(), bytes.to_vec()).await
    }

    pub async fn write_all_text_async(path: impl AsPath, text: &str) -> IoResult<()> {
        write_all_bytes_owned_async(path.as_path().to_path_buf(), text.as_bytes().to_vec()).await
    }

    pub async fn append_all_bytes_async(path: impl AsPath, bytes: &[u8]) -> IoResult<()> {
        let owned_path = path.as_path().to_path_buf();
        let owned_bytes = bytes.to_vec();
        dotrs_async::Task::run(move || append_all_bytes_str(owned_path.as_str(), &owned_bytes))
            .await
    }

    pub async fn append_all_text_async(path: impl AsPath, text: &str) -> IoResult<()> {
        Self::append_all_bytes_async(path, text.as_bytes()).await
    }

    pub async fn read_all_lines_async(path: impl AsPath) -> IoResult<Vec<String>> {
        let owned = path.as_path().to_path_buf();
        dotrs_async::Task::run(move || read_all_lines_str(owned.as_str())).await
    }

    pub fn write_all_lines_async<I, S>(
        path: impl AsPath,
        lines: I,
    ) -> impl Future<Output = IoResult<()>>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let owned_path = path.as_path().to_path_buf();
        let owned_bytes = encode_lines_bytes(lines);
        write_all_bytes_owned_async(owned_path, owned_bytes)
    }
}

impl Read for File {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.inner.read(buf).map_err(IoError::from_os_error)
    }
}

impl Write for File {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.inner.write(buf).map_err(IoError::from_os_error)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.inner.flush().map_err(IoError::from_os_error)
    }
}

impl Seek for File {
    fn seek(&mut self, pos: SeekFrom) -> IoResult<u64> {
        let (offset, method) = match pos {
            SeekFrom::Start(n) => {
                let off = i64::try_from(n).map_err(|_| {
                    IoError::new(IoErrorKind::InvalidInput, "シーク位置が範囲外です")
                })?;
                (off, 0u32)
            }
            SeekFrom::Current(delta) => (delta, 1u32),
            SeekFrom::End(delta) => (delta, 2u32),
        };
        self.inner
            .seek(offset, method)
            .map_err(IoError::from_os_error)
    }
}

impl AsyncRead for File {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = Arc::clone(&self.inner);
        let max_len = buf.len();
        let chunk = dotrs_async::Task::run(move || -> IoResult<Vec<u8>> {
            let mut temp = vec![0u8; max_len];
            let n = inner.read(&mut temp).map_err(IoError::from_os_error)?;
            temp.truncate(n);
            Ok(temp)
        })
        .await?;
        let Some(dst) = buf.get_mut(..chunk.len()) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "ファイル読み取りサイズがバッファ長を超えました",
            ));
        };
        dst.copy_from_slice(&chunk);
        Ok(chunk.len())
    }
}

impl AsyncWrite for File {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = Arc::clone(&self.inner);
        let owned = buf.to_vec();
        dotrs_async::Task::run(move || inner.write(&owned).map_err(IoError::from_os_error)).await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        let inner = Arc::clone(&self.inner);
        dotrs_async::Task::run(move || inner.flush().map_err(IoError::from_os_error)).await
    }
}

fn create_dir_all_str(path: &str) -> IoResult<()> {
    let p = Path::new(path);
    if p.as_str().is_empty() || fs::is_dir(p.as_str()) {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut cur = p;
    loop {
        if cur.as_str().is_empty() || fs::is_dir(cur.as_str()) {
            break;
        }
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(parent) if !parent.as_str().is_empty() && parent != cur => cur = parent,
            _ => break,
        }
    }
    for dir in missing.into_iter().rev() {
        match fs::create_dir(dir.as_str()) {
            Ok(()) => {}
            Err(_) if fs::is_dir(dir.as_str()) => {}
            Err(code) => return Err(IoError::from_os_error(code)),
        }
    }
    Ok(())
}

enum DeleteStep {
    Enter(PathBuf),
    RemoveDir(PathBuf),
}

fn delete_all_str(root: &str) -> IoResult<()> {
    let meta = fs::symlink_metadata(root).map_err(IoError::from_os_error)?;
    if meta.is_symlink || meta.kind == PalFileKind::Symlink {
        return fs::remove_symlink(root).map_err(IoError::from_os_error);
    }
    if meta.kind != PalFileKind::Directory {
        return fs::remove_dir(root).map_err(IoError::from_os_error);
    }

    let mut stack = vec![DeleteStep::Enter(PathBuf::from(root))];
    while let Some(step) = stack.pop() {
        match step {
            DeleteStep::Enter(dir) => {
                let entries = fs::read_dir(dir.as_str()).map_err(IoError::from_os_error)?;
                stack.push(DeleteStep::RemoveDir(dir.clone()));
                for entry in entries {
                    let child = dir.as_path().join(&entry.name);
                    if entry.is_symlink || entry.kind == PalFileKind::Symlink {
                        fs::remove_symlink(child.as_str()).map_err(IoError::from_os_error)?;
                    } else if entry.kind == PalFileKind::Directory {
                        stack.push(DeleteStep::Enter(child));
                    } else {
                        fs::delete_file(child.as_str()).map_err(IoError::from_os_error)?;
                    }
                }
            }
            DeleteStep::RemoveDir(dir) => {
                fs::remove_dir(dir.as_str()).map_err(IoError::from_os_error)?;
            }
        }
    }
    Ok(())
}

fn resolve_target_for_cycle_check(to: &str) -> IoResult<PathBuf> {
    let to_path = Path::new(to);
    if to_path.as_str().is_empty() {
        return Err(IoError::new(
            IoErrorKind::InvalidInput,
            "コピー先パスが空です",
        ));
    }
    let abs = if to_path.is_absolute() {
        to_path.to_path_buf()
    } else {
        let cwd = dotrs_pal::env::current_dir().map_err(IoError::from_os_error)?;
        Path::new(&cwd).join(to_path)
    };
    let normalized = abs.normalize();
    let mut cur = normalized.as_path();
    let mut tail: Vec<String> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(cur.as_str()) {
            let mut resolved = PathBuf::from(canon);
            for seg in tail.iter().rev() {
                resolved.push(seg.as_str());
            }
            return Ok(resolved);
        }
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(String::from(name));
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.as_str().is_empty() || parent == cur {
            break;
        }
        cur = parent;
    }
    Ok(normalized)
}

fn copy_all_str(from: &str, to: &str, overwrite: bool) -> IoResult<()> {
    let src_meta = fs::metadata(from).map_err(IoError::from_os_error)?;
    if src_meta.kind != PalFileKind::Directory {
        return Err(IoError::new(
            IoErrorKind::InvalidInput,
            "コピー元がディレクトリではありません",
        ));
    }
    let src_canon = Path::new(from).canonicalize()?;
    let dst_resolved = resolve_target_for_cycle_check(to)?;
    if dst_resolved.starts_with(&src_canon) {
        return Err(IoError::new(
            IoErrorKind::InvalidInput,
            "コピー先ディレクトリにコピー元自身またはそのサブディレクトリは指定できません",
        ));
    }

    let mut stack = vec![(PathBuf::from(from), PathBuf::from(to))];
    while let Some((src_dir, dst_dir)) = stack.pop() {
        create_dir_all_str(dst_dir.as_str())?;
        let entries = fs::read_dir(src_dir.as_str()).map_err(IoError::from_os_error)?;
        for entry in entries {
            let src_child = src_dir.as_path().join(&entry.name);
            let dst_child = dst_dir.as_path().join(&entry.name);
            if entry.is_symlink || entry.kind == PalFileKind::Symlink {
                let target = fs::read_link(src_child.as_str()).map_err(IoError::from_os_error)?;
                let target_is_dir = fs::is_dir(src_child.as_str());
                if overwrite && fs::symlink_metadata(dst_child.as_str()).is_ok() {
                    let _ = fs::remove_symlink(dst_child.as_str());
                }
                fs::create_symlink(&target, dst_child.as_str(), target_is_dir)
                    .map_err(IoError::from_os_error)?;
            } else if entry.kind == PalFileKind::Directory {
                stack.push((src_child, dst_child));
            } else {
                fs::copy_file(src_child.as_str(), dst_child.as_str(), overwrite)
                    .map_err(IoError::from_os_error)?;
            }
        }
    }
    Ok(())
}

/// ディレクトリ操作（.NET の System.IO.Directory に相当）
pub struct Directory;

impl Directory {
    pub fn exists(path: impl AsPath) -> bool {
        fs::is_dir(path.as_path().as_str())
    }

    pub fn create(path: impl AsPath) -> IoResult<()> {
        fs::create_dir(path.as_path().as_str()).map_err(IoError::from_os_error)
    }

    /// 親ディレクトリも含めて再帰的に作成します（既に存在する場合は正常終了）。
    pub fn create_all(path: impl AsPath) -> IoResult<()> {
        create_dir_all_str(path.as_path().as_str())
    }

    pub fn delete(path: impl AsPath) -> IoResult<()> {
        fs::remove_dir(path.as_path().as_str()).map_err(IoError::from_os_error)
    }

    /// 指定ディレクトリ直下のエントリ一覧を取得します。
    pub fn read_dir(path: impl AsPath) -> IoResult<Vec<DirEntry>> {
        read_dir_str(path.as_path().as_str())
    }

    /// 既定オプション（非追従・最大深さ 256）でディレクトリ配下を非再帰走査します。
    pub fn walk_dir(path: impl AsPath) -> IoResult<Vec<WalkEntry>> {
        walk_dir_str(path.as_path().as_str(), WalkOptions::default())
    }

    /// 指定オプションでディレクトリ配下を非再帰走査します。
    pub fn walk_dir_with_options(
        path: impl AsPath,
        options: WalkOptions,
    ) -> IoResult<Vec<WalkEntry>> {
        walk_dir_str(path.as_path().as_str(), options)
    }

    /// 非空ディレクトリを非再帰で削除します（リンク先本体は保護しリンク自体のみ削除）。
    pub fn delete_all(path: impl AsPath) -> IoResult<()> {
        delete_all_str(path.as_path().as_str())
    }

    /// ディレクトリ階層を非再帰でコピーします（自己サブディレクトリへの複製は拒否）。
    pub fn copy_all(from: impl AsPath, to: impl AsPath, overwrite: bool) -> IoResult<()> {
        copy_all_str(from.as_path().as_str(), to.as_path().as_str(), overwrite)
    }

    /// ディレクトリ向けシンボリックリンクを作成します。
    pub fn create_symlink(target: impl AsPath, link: impl AsPath) -> IoResult<()> {
        fs::create_symlink(target.as_path().as_str(), link.as_path().as_str(), true)
            .map_err(IoError::from_os_error)
    }

    /// 指定パスが属するボリューム／ファイルシステムの空き容量情報を取得します。
    pub fn space_info(path: impl AsPath) -> IoResult<DiskSpaceInfo> {
        space_info_str(path.as_path().as_str())
    }
}
