use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

use dotrs_async::{CancellationToken, Either2, Task};
use dotrs_pal::Mutex;
use dotrs_pal::fs::{PalWatchAction, PalWatchEvent, RawFsWatcher, WatchCancel};

use super::{WatchEvent, WatchEventKind};
use crate::io::{AsPath, IoError, IoErrorKind, IoResult, Path, PathBuf};
use crate::time::TimeSpan;

/// OS カーネルフォルダ監視の動作オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileSystemWatcherOptions {
    pub recursive: bool,
}

impl FileSystemWatcherOptions {
    /// 既定値（`recursive = true`）で生成します。
    pub const fn new() -> Self {
        Self { recursive: true }
    }

    pub const fn with_recursive(mut self, recursive: bool) -> Self {
        self.recursive = recursive;
        self
    }
}

impl Default for FileSystemWatcherOptions {
    fn default() -> Self {
        Self::new()
    }
}

struct ActiveCancelGuard {
    slot: Arc<Mutex<Option<Arc<WatchCancel>>>>,
    cancel: Arc<WatchCancel>,
    armed: bool,
}

impl ActiveCancelGuard {
    fn new(slot: &Arc<Mutex<Option<Arc<WatchCancel>>>>, cancel: Arc<WatchCancel>) -> Self {
        *slot.lock() = Some(Arc::clone(&cancel));
        Self {
            slot: Arc::clone(slot),
            cancel,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
        *self.slot.lock() = None;
    }
}

impl Drop for ActiveCancelGuard {
    fn drop(&mut self) {
        if self.armed {
            self.cancel.cancel();
            *self.slot.lock() = None;
        }
    }
}

fn create_native_str(root: &str, options: FileSystemWatcherOptions) -> IoResult<FileSystemWatcher> {
    let raw = RawFsWatcher::open(root, options.recursive).map_err(IoError::from_os_error)?;
    Ok(FileSystemWatcher {
        root: PathBuf::from(root),
        raw: Arc::new(raw),
        queue: VecDeque::new(),
        active_cancel: Arc::new(Mutex::new(None)),
    })
}

/// OS カーネル通知（Windows `ReadDirectoryChangesW` / Linux `inotify`）による低負荷フォルダ監視クラス
pub struct FileSystemWatcher {
    root: PathBuf,
    raw: Arc<RawFsWatcher>,
    queue: VecDeque<WatchEvent>,
    active_cancel: Arc<Mutex<Option<Arc<WatchCancel>>>>,
}

impl FileSystemWatcher {
    /// 指定されたルートディレクトリを OS カーネルレベルで監視開始します。
    pub fn create(root: impl AsPath, options: FileSystemWatcherOptions) -> IoResult<Self> {
        create_native_str(root.as_path().as_str(), options)
    }

    /// 監視ルートパスを返します。
    pub fn root(&self) -> Path<'_> {
        self.root.as_path()
    }

    fn map_pal_event(&self, ev: PalWatchEvent) -> WatchEvent {
        let kind = match ev.action {
            PalWatchAction::Created => WatchEventKind::Created,
            PalWatchAction::Modified => WatchEventKind::Modified,
            PalWatchAction::Removed => WatchEventKind::Removed,
            PalWatchAction::Renamed => WatchEventKind::Renamed,
        };
        let path = self.root.join(&ev.relative_path);
        let old_path = ev.old_relative_path.map(|old| self.root.join(&old));
        WatchEvent {
            kind,
            path,
            old_path,
        }
    }

    fn push_pal_events(&mut self, events: Vec<PalWatchEvent>) {
        for ev in events {
            let mapped = self.map_pal_event(ev);
            self.queue.push_back(mapped);
        }
    }

    fn closed_error() -> IoError {
        IoError::new(
            IoErrorKind::OperationCanceled,
            "フォルダ監視は既に閉じられています",
        )
    }

    /// ブロックせずに待機済みまたは到着済みの次イベントを 1 件取得します。
    pub fn try_next_event(&mut self) -> IoResult<Option<WatchEvent>> {
        if let Some(ev) = self.queue.pop_front() {
            return Ok(Some(ev));
        }
        if self.raw.is_closed() {
            return Err(Self::closed_error());
        }
        let batch = self
            .raw
            .next_events(Some(0), None)
            .map_err(IoError::from_os_error)?;
        self.push_pal_events(batch);
        Ok(self.queue.pop_front())
    }

    /// 指定タイムアウト時間まで次の変更イベントを待機して 1 件返します（期限切れ時は `Ok(None)`）。
    pub fn next_event_timeout(&mut self, timeout: TimeSpan) -> IoResult<Option<WatchEvent>> {
        if timeout.is_negative() {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "タイムアウトに負の時間は指定できません",
            ));
        }
        if let Some(ev) = self.queue.pop_front() {
            return Ok(Some(ev));
        }
        if self.raw.is_closed() {
            return Err(Self::closed_error());
        }

        let total_nanos = timeout.total_nanos();
        if total_nanos == 0 {
            return self.try_next_event();
        }

        let start = dotrs_pal::now_nanos() as u128;
        let deadline = start.saturating_add(total_nanos as u128);
        loop {
            let now = dotrs_pal::now_nanos() as u128;
            if now >= deadline {
                return Ok(None);
            }
            let rem_ms = deadline.saturating_sub(now).div_ceil(1_000_000);
            let step_ms = rem_ms.min(0xFFFF_FFFE) as u32;
            let batch = self
                .raw
                .next_events(Some(step_ms), None)
                .map_err(IoError::from_os_error)?;
            if !batch.is_empty() {
                self.push_pal_events(batch);
                if let Some(ev) = self.queue.pop_front() {
                    return Ok(Some(ev));
                }
            }
            if self.raw.is_closed() {
                return Err(Self::closed_error());
            }
            if step_ms < 0xFFFF_FFFE {
                return Ok(None);
            }
        }
    }

    /// 次の変更イベントが到着するまで同期で待機して 1 件返します。
    pub fn next_event(&mut self) -> IoResult<WatchEvent> {
        loop {
            if let Some(ev) = self.queue.pop_front() {
                return Ok(ev);
            }
            if self.raw.is_closed() {
                return Err(Self::closed_error());
            }
            let batch = self
                .raw
                .next_events(None, None)
                .map_err(IoError::from_os_error)?;
            if !batch.is_empty() {
                self.push_pal_events(batch);
            } else if self.raw.is_closed() {
                return Err(Self::closed_error());
            }
        }
    }

    /// 次の変更イベントが到着するまで非同期で待機して 1 件返します。
    pub async fn next_event_async(&mut self) -> IoResult<WatchEvent> {
        self.next_event_with_token_async(&CancellationToken::none())
            .await
    }

    /// キャンセル監視付きで次の変更イベントを非同期待機して 1 件返します。
    pub async fn next_event_with_token_async(
        &mut self,
        token: &CancellationToken,
    ) -> IoResult<WatchEvent> {
        loop {
            token.check()?;
            if let Some(ev) = self.queue.pop_front() {
                return Ok(ev);
            }
            if self.raw.is_closed() {
                return Err(Self::closed_error());
            }

            let cancel = Arc::new(WatchCancel::new().map_err(IoError::from_os_error)?);
            let mut guard = ActiveCancelGuard::new(&self.active_cancel, Arc::clone(&cancel));
            let raw = Arc::clone(&self.raw);
            let worker_cancel = Arc::clone(&cancel);
            let mut worker = Task::run(move || raw.next_events(None, Some(&worker_cancel)));

            let batch = if token.can_be_canceled() {
                match Task::when_any(&mut worker, token.cancelled()).await {
                    Either2::First(res) => {
                        guard.disarm();
                        res.map_err(IoError::from_os_error)?
                    }
                    Either2::Second(()) => {
                        cancel.cancel();
                        let worker_res = worker.await;
                        guard.disarm();
                        if let Ok(events) = worker_res {
                            self.push_pal_events(events);
                        }
                        return Err(IoError::new(
                            IoErrorKind::OperationCanceled,
                            "フォルダ監視の待機がキャンセルされました",
                        ));
                    }
                }
            } else {
                let res = worker.await;
                guard.disarm();
                res.map_err(IoError::from_os_error)?
            };

            if !batch.is_empty() {
                self.push_pal_events(batch);
                if let Some(ev) = self.queue.pop_front() {
                    return Ok(ev);
                }
            }
            if self.raw.is_closed() {
                return Err(Self::closed_error());
            }
        }
    }

    /// 監視を終了し、待機中のイベント受信タスクを即座に起床させます。
    pub fn close(&self) {
        if let Some(cancel) = self.active_cancel.lock().as_ref() {
            cancel.cancel();
        }
        self.raw.close();
    }
}

impl Drop for FileSystemWatcher {
    fn drop(&mut self) {
        self.close();
    }
}
