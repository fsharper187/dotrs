#[cfg(feature = "fs-watch")]
mod native;
mod polling;

use crate::io::PathBuf;

#[cfg(feature = "fs-watch")]
pub use native::{FileSystemWatcher, FileSystemWatcherOptions};
pub use polling::{PollingWatcher, PollingWatcherOptions};

/// フォルダ監視で検出された変更イベントの種別
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WatchEventKind {
    Created,
    Modified,
    Removed,
    Renamed,
}

/// フォルダ監視で検出された単一変更イベント
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchEvent {
    pub kind: WatchEventKind,
    pub path: PathBuf,
    pub old_path: Option<PathBuf>,
}
