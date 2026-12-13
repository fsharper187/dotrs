use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use dotrs_async::{CancellationToken, Either2, Task};
use dotrs_pal::fs::{self, PalFileKind};

use super::{WatchEvent, WatchEventKind};
use crate::collections::Dictionary;
use crate::io::{AsPath, IoError, IoErrorKind, IoResult, Path, PathBuf};
use crate::time::TimeSpan;

/// ポーリングベースフォルダ監視の動作オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollingWatcherOptions {
    pub recursive: bool,
    pub max_depth: Option<usize>,
    pub settle_time: Option<TimeSpan>,
}

impl PollingWatcherOptions {
    /// 既定値（`recursive = true`, `max_depth = Some(64)`, `settle_time = None`）で生成します。
    pub const fn new() -> Self {
        Self {
            recursive: true,
            max_depth: Some(64),
            settle_time: None,
        }
    }

    pub const fn with_recursive(mut self, recursive: bool) -> Self {
        self.recursive = recursive;
        self
    }

    pub const fn with_max_depth(mut self, max_depth: Option<usize>) -> Self {
        self.max_depth = max_depth;
        self
    }

    pub const fn with_settle_time(mut self, settle_time: Option<TimeSpan>) -> Self {
        self.settle_time = settle_time;
        self
    }
}

impl Default for PollingWatcherOptions {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SnapshotEntry {
    size: u64,
    modified_nanos: Option<i128>,
    is_dir: bool,
}

#[derive(Clone, Copy)]
struct PendingEntry {
    last_changed_nanos: u64,
    size: u64,
    modified_nanos: Option<i128>,
    is_create: bool,
}

fn validate_settle_nanos(settle_time: Option<TimeSpan>) -> IoResult<Option<u64>> {
    match settle_time {
        None => Ok(None),
        Some(ts) => {
            if ts.is_negative() {
                return Err(IoError::new(
                    IoErrorKind::InvalidInput,
                    "settle_time に負の時間は指定できません",
                ));
            }
            let nanos = ts.total_nanos();
            if nanos == 0 {
                Ok(None)
            } else {
                Ok(Some(u64::try_from(nanos).unwrap_or(u64::MAX)))
            }
        }
    }
}

fn capture_snapshot(
    root: &str,
    options: PollingWatcherOptions,
) -> IoResult<Dictionary<String, SnapshotEntry>> {
    let root_meta = fs::metadata(root).map_err(IoError::from_os_error)?;
    if root_meta.kind != PalFileKind::Directory {
        return Err(IoError::new(
            IoErrorKind::InvalidInput,
            "監視対象パスがディレクトリではありません",
        ));
    }

    let effective_depth = if !options.recursive {
        Some(match options.max_depth {
            Some(0) => 0,
            _ => 1,
        })
    } else {
        options.max_depth
    };

    let mut out: Dictionary<String, SnapshotEntry> = Dictionary::new();
    if effective_depth == Some(0) {
        return Ok(out);
    }

    let mut stack = vec![(PathBuf::from(root), 1usize)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = match fs::read_dir(dir.as_str()) {
            Ok(list) => list,
            Err(code) => {
                let err = IoError::from_os_error(code);
                if dir.as_str() != root && err.kind() == IoErrorKind::NotFound {
                    continue;
                }
                return Err(err);
            }
        };

        let can_descend = match effective_depth {
            Some(max) => depth < max,
            None => true,
        };

        for entry in entries {
            let child_path = dir.as_path().join(&entry.name);
            let child_str = child_path.as_str();
            let meta = match fs::symlink_metadata(child_str) {
                Ok(m) => m,
                Err(code) => {
                    let err = IoError::from_os_error(code);
                    if err.kind() == IoErrorKind::NotFound {
                        continue;
                    }
                    return Err(err);
                }
            };
            let is_dir = meta.kind == PalFileKind::Directory && !meta.is_symlink;
            out.insert(
                String::from(child_str),
                SnapshotEntry {
                    size: meta.size,
                    modified_nanos: meta.modified_unix_nanos,
                    is_dir,
                },
            );
            if can_descend && is_dir {
                stack.push((child_path, depth.saturating_add(1)));
            }
        }
    }

    Ok(out)
}

fn event_kind_order(kind: WatchEventKind) -> u8 {
    match kind {
        WatchEventKind::Removed => 0,
        WatchEventKind::Created => 1,
        WatchEventKind::Modified => 2,
        WatchEventKind::Renamed => 3,
    }
}

fn sort_events(events: &mut [WatchEvent]) {
    events.sort_by(|a, b| {
        a.path
            .as_str()
            .cmp(b.path.as_str())
            .then_with(|| event_kind_order(a.kind).cmp(&event_kind_order(b.kind)))
    });
}

fn create_polling_str(root: &str, options: PollingWatcherOptions) -> IoResult<PollingWatcher> {
    let settle_nanos = validate_settle_nanos(options.settle_time)?;
    let committed = capture_snapshot(root, options)?;
    Ok(PollingWatcher {
        root: PathBuf::from(root),
        options,
        settle_nanos,
        committed,
        pending_settle: Dictionary::new(),
    })
}

/// Pure Safe Rust によるスナップショット差分・書き込み完了待機付きフォルダ監視クラス
pub struct PollingWatcher {
    root: PathBuf,
    options: PollingWatcherOptions,
    settle_nanos: Option<u64>,
    committed: Dictionary<String, SnapshotEntry>,
    pending_settle: Dictionary<String, PendingEntry>,
}

impl PollingWatcher {
    /// 指定されたルートディレクトリを監視する新しい `PollingWatcher` を作成します。
    pub fn create(root: impl AsPath, options: PollingWatcherOptions) -> IoResult<Self> {
        create_polling_str(root.as_path().as_str(), options)
    }

    /// 監視ルートパスを返します。
    pub fn root(&self) -> Path<'_> {
        self.root.as_path()
    }

    /// 前回確認以降の変化をスナップショット差分で検出し、発生したイベント一覧を返します。
    pub fn poll_events(&mut self) -> IoResult<Vec<WatchEvent>> {
        let current = capture_snapshot(self.root.as_str(), self.options)?;
        Ok(self.apply_snapshot(current))
    }

    fn apply_snapshot(&mut self, current: Dictionary<String, SnapshotEntry>) -> Vec<WatchEvent> {
        match self.settle_nanos {
            None => self.apply_immediate(current),
            Some(settle_ns) => self.apply_settled(current, settle_ns),
        }
    }

    fn apply_immediate(&mut self, current: Dictionary<String, SnapshotEntry>) -> Vec<WatchEvent> {
        let mut events = Vec::new();

        for (path, old_entry) in self.committed.iter() {
            if !current.contains_key(path.as_str()) {
                events.push(WatchEvent {
                    kind: WatchEventKind::Removed,
                    path: PathBuf::from(path.as_str()),
                    old_path: None,
                });
            } else if let Some(new_entry) = current.get(path.as_str()) {
                if old_entry.is_dir != new_entry.is_dir {
                    events.push(WatchEvent {
                        kind: WatchEventKind::Removed,
                        path: PathBuf::from(path.as_str()),
                        old_path: None,
                    });
                    events.push(WatchEvent {
                        kind: WatchEventKind::Created,
                        path: PathBuf::from(path.as_str()),
                        old_path: None,
                    });
                } else if !new_entry.is_dir
                    && (old_entry.size != new_entry.size
                        || old_entry.modified_nanos != new_entry.modified_nanos)
                {
                    events.push(WatchEvent {
                        kind: WatchEventKind::Modified,
                        path: PathBuf::from(path.as_str()),
                        old_path: None,
                    });
                }
            }
        }

        for path in current.keys() {
            if !self.committed.contains_key(path.as_str()) {
                events.push(WatchEvent {
                    kind: WatchEventKind::Created,
                    path: PathBuf::from(path.as_str()),
                    old_path: None,
                });
            }
        }

        self.committed = current;
        sort_events(&mut events);
        events
    }

    fn apply_settled(
        &mut self,
        current: Dictionary<String, SnapshotEntry>,
        settle_ns: u64,
    ) -> Vec<WatchEvent> {
        let now_ns = dotrs_pal::now_nanos();
        let mut events = Vec::new();

        self.pending_settle
            .retain(|path, _| current.get(path.as_str()).is_some_and(|e| !e.is_dir));

        let mut removed_paths = Vec::new();
        for path in self.committed.keys() {
            if !current.contains_key(path.as_str()) {
                removed_paths.push(path.clone());
            }
        }
        for path in removed_paths {
            self.committed.remove(path.as_str());
            events.push(WatchEvent {
                kind: WatchEventKind::Removed,
                path: PathBuf::from(path),
                old_path: None,
            });
        }

        for (path, cur_entry) in current.iter() {
            if cur_entry.is_dir {
                match self.committed.get(path.as_str()).copied() {
                    Some(old_entry) if old_entry.is_dir => {}
                    Some(_) => {
                        events.push(WatchEvent {
                            kind: WatchEventKind::Removed,
                            path: PathBuf::from(path.as_str()),
                            old_path: None,
                        });
                        events.push(WatchEvent {
                            kind: WatchEventKind::Created,
                            path: PathBuf::from(path.as_str()),
                            old_path: None,
                        });
                        self.committed.insert(path.clone(), *cur_entry);
                    }
                    None => {
                        events.push(WatchEvent {
                            kind: WatchEventKind::Created,
                            path: PathBuf::from(path.as_str()),
                            old_path: None,
                        });
                        self.committed.insert(path.clone(), *cur_entry);
                    }
                }
                continue;
            }

            let committed_opt = self.committed.get(path.as_str()).copied();
            let is_create = match committed_opt {
                None => true,
                Some(old_entry) if old_entry.is_dir => {
                    self.committed.remove(path.as_str());
                    events.push(WatchEvent {
                        kind: WatchEventKind::Removed,
                        path: PathBuf::from(path.as_str()),
                        old_path: None,
                    });
                    true
                }
                Some(old_entry)
                    if old_entry.size == cur_entry.size
                        && old_entry.modified_nanos == cur_entry.modified_nanos =>
                {
                    self.pending_settle.remove(path.as_str());
                    continue;
                }
                Some(_) => false,
            };

            if let Some(pend) = self.pending_settle.get_mut(path.as_str()) {
                if pend.size != cur_entry.size || pend.modified_nanos != cur_entry.modified_nanos {
                    pend.size = cur_entry.size;
                    pend.modified_nanos = cur_entry.modified_nanos;
                    pend.last_changed_nanos = now_ns;
                    pend.is_create = is_create;
                } else if now_ns.saturating_sub(pend.last_changed_nanos) >= settle_ns {
                    let kind = if pend.is_create {
                        WatchEventKind::Created
                    } else {
                        WatchEventKind::Modified
                    };
                    self.pending_settle.remove(path.as_str());
                    self.committed.insert(path.clone(), *cur_entry);
                    events.push(WatchEvent {
                        kind,
                        path: PathBuf::from(path.as_str()),
                        old_path: None,
                    });
                }
            } else {
                self.pending_settle.insert(
                    path.clone(),
                    PendingEntry {
                        last_changed_nanos: now_ns,
                        size: cur_entry.size,
                        modified_nanos: cur_entry.modified_nanos,
                        is_create,
                    },
                );
            }
        }

        sort_events(&mut events);
        events
    }

    /// 変更イベントが 1 件以上検出されるまで指定間隔で非同期ポーリング待機します。
    pub async fn next_events_async(
        &mut self,
        poll_interval: TimeSpan,
    ) -> IoResult<Vec<WatchEvent>> {
        self.next_events_with_token_async(poll_interval, &CancellationToken::none())
            .await
    }

    /// キャンセル監視付きで、変更イベントが検出されるまで非同期ポーリング待機します。
    pub async fn next_events_with_token_async(
        &mut self,
        poll_interval: TimeSpan,
        token: &CancellationToken,
    ) -> IoResult<Vec<WatchEvent>> {
        if poll_interval.is_negative() {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "ポーリング間隔に負の時間は指定できません",
            ));
        }
        let delay_ms = u32::try_from(poll_interval.total_millis())
            .unwrap_or(u32::MAX)
            .max(1);

        loop {
            token.check()?;
            let root = self.root.clone();
            let options = self.options;
            let mut snap_task = Task::run(move || capture_snapshot(root.as_str(), options));
            let snapshot = if token.can_be_canceled() {
                match Task::when_any(&mut snap_task, token.cancelled()).await {
                    Either2::First(res) => res?,
                    Either2::Second(()) => {
                        return Err(IoError::new(
                            IoErrorKind::OperationCanceled,
                            "フォルダ監視の待機がキャンセルされました",
                        ));
                    }
                }
            } else {
                snap_task.await?
            };

            let events = self.apply_snapshot(snapshot);
            if !events.is_empty() {
                return Ok(events);
            }

            Task::delay_with_token(delay_ms, token).await?;
        }
    }
}
