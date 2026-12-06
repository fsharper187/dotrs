pub use crate::MAIN_SEPARATOR;

/// ファイルを開く際のモード指定
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileOpenMode {
    Read,
    Create,
    CreateNew,
    OpenOrCreate,
    Append,
}

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "windows")]
pub use windows::{
    RawFile, copy_file, create_dir, delete_file, exists, is_dir, is_file, remove_dir, rename,
    temp_dir,
};

#[cfg(target_os = "linux")]
pub use linux::{
    RawFile, copy_file, create_dir, delete_file, exists, is_dir, is_file, remove_dir, rename,
    temp_dir,
};
