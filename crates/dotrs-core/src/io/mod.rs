#![allow(async_fn_in_trait)]

mod buffered;
mod cursor;
mod error;
#[cfg(feature = "fs")]
mod fs;
mod hashing;
#[cfg(feature = "fs")]
mod metadata;
mod path;
mod slice_cursor;
#[cfg(feature = "fs")]
mod temp;
mod traits;
#[cfg(feature = "fs")]
mod watcher;

pub use buffered::{BufReader, BufWriter, Lines};
pub use cursor::Cursor;
pub use dotrs_pal::MAIN_SEPARATOR;
pub use error::{IoError, IoErrorKind, IoResult};
#[cfg(feature = "fs")]
pub use fs::{Directory, File, FileLockGuard};
#[cfg(feature = "fs")]
pub use metadata::{DirEntry, DiskSpaceInfo, FileMetadata, FileType, WalkEntry, WalkOptions};
pub use path::{AsPath, Path, PathBuf, PathComponent, PathComponents};
pub use slice_cursor::SliceCursor;
#[cfg(feature = "fs")]
pub use temp::{TempDir, TempDirectory, TempFile};
pub use traits::{
    AsyncRead, AsyncWrite, BufRead, Read, Seek, SeekFrom, Take, Write, copy, copy_async,
};
#[cfg(feature = "fs-watch")]
pub use watcher::{FileSystemWatcher, FileSystemWatcherOptions};
#[cfg(feature = "fs")]
pub use watcher::{PollingWatcher, PollingWatcherOptions, WatchEvent, WatchEventKind};

/// CRC-32 および xxHash64 の高速非暗号チェックサムを提供するモジュール
pub mod Hashing {
    pub use super::hashing::{Crc32, XxHash64};
}
