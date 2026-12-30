use alloc::string::String;

pub use crate::MAIN_SEPARATOR;

/// ファイルを開く際のモード指定
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileOpenMode {
    Read,
    Create,
    CreateNew,
    CreateNewRw,
    OpenOrCreate,
    Append,
}

/// OS 非依存のファイル種別
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PalFileKind {
    File,
    Directory,
    Symlink,
    Other,
}

/// OS 非依存のファイルメタデータ情報
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PalMetadata {
    pub kind: PalFileKind,
    pub is_symlink: bool,
    pub size: u64,
    pub readonly: bool,
    pub modified_unix_nanos: Option<i128>,
    pub created_unix_nanos: Option<i128>,
    pub dev: u64,
    pub ino: u64,
}

/// OS 非依存のディレクトリエントリ情報
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PalDirEntry {
    pub name: String,
    pub kind: PalFileKind,
    pub is_symlink: bool,
}

/// OS 非依存のディスク容量情報（バイト単位）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PalSpaceInfo {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub available_bytes: u64,
}

/// OS カーネル監視イベントの種別
#[cfg(feature = "fs-watch")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PalWatchAction {
    Created,
    Modified,
    Removed,
    Renamed,
}

/// OS カーネル監視で検出された単一変更イベント（監視ルートからの相対パス）
#[cfg(feature = "fs-watch")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PalWatchEvent {
    pub action: PalWatchAction,
    pub relative_path: String,
    pub old_relative_path: Option<String>,
}

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "windows")]
pub use windows::{
    RawFile, canonicalize, copy_file, create_dir, create_hard_link, create_symlink, delete_file,
    exists, is_dir, is_file, metadata, read_dir, read_link, remove_dir, remove_symlink, rename,
    set_modified, set_readonly, space_info, symlink_metadata, temp_dir,
};

#[cfg(all(target_os = "windows", feature = "fs-watch"))]
pub use windows::{RawFsWatcher, WatchCancel};

#[cfg(target_os = "linux")]
pub use linux::{
    RawFile, canonicalize, copy_file, create_dir, create_hard_link, create_symlink, delete_file,
    exists, is_dir, is_file, metadata, read_dir, read_link, remove_dir, remove_symlink, rename,
    set_modified, set_readonly, space_info, symlink_metadata, temp_dir,
};

#[cfg(all(target_os = "linux", feature = "fs-watch"))]
pub use linux::{RawFsWatcher, WatchCancel};

#[cfg(target_os = "uefi")]
pub use crate::sys::uefi::fs::{
    RawFile, canonicalize, copy_file, create_dir, create_hard_link, create_symlink, delete_file,
    exists, is_dir, is_file, metadata, read_dir, read_link, remove_dir, remove_symlink, rename,
    set_modified, set_readonly, space_info, symlink_metadata, temp_dir,
};

#[cfg(all(target_os = "uefi", feature = "fs-watch"))]
pub use crate::sys::uefi::stubs::fs_watch::{RawFsWatcher, WatchCancel};

#[cfg(target_os = "none")]
pub use crate::sys::none::fs::{
    RawFile, canonicalize, copy_file, create_dir, create_hard_link, create_symlink, delete_file,
    exists, is_dir, is_file, metadata, read_dir, read_link, remove_dir, remove_symlink, rename,
    set_modified, set_readonly, space_info, symlink_metadata, temp_dir,
};

#[cfg(all(target_os = "none", feature = "fs-watch"))]
pub use crate::sys::none::stubs::fs_watch::{RawFsWatcher, WatchCancel};
