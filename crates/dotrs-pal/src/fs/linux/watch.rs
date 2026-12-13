use super::{EINTR, EINVAL, EIO, ffi as base_ffi, last_errno, last_error, to_c_path};
use crate::fs::{PalFileKind, PalWatchAction, PalWatchEvent};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

const IN_NONBLOCK: i32 = 0o4000;
const IN_CLOEXEC: i32 = 0o2000000;

const EFD_NONBLOCK: i32 = 0o4000;
const EFD_CLOEXEC: i32 = 0o2000000;

const IN_MODIFY: u32 = 0x0000_0002;
const IN_CLOSE_WRITE: u32 = 0x0000_0008;
const IN_MOVED_FROM: u32 = 0x0000_0040;
const IN_MOVED_TO: u32 = 0x0000_0080;
const IN_CREATE: u32 = 0x0000_0100;
const IN_DELETE: u32 = 0x0000_0200;
const IN_DELETE_SELF: u32 = 0x0000_0400;
const IN_MOVE_SELF: u32 = 0x0000_0800;
const IN_IGNORED: u32 = 0x0000_8000;
const IN_ISDIR: u32 = 0x4000_0000;

const WATCH_MASK: u32 = IN_CREATE
    | IN_MODIFY
    | IN_CLOSE_WRITE
    | IN_DELETE
    | IN_DELETE_SELF
    | IN_MOVE_SELF
    | IN_MOVED_FROM
    | IN_MOVED_TO;

const ENOENT: u32 = 2;
const EAGAIN: i32 = 11;
const ENOTDIR: u32 = 20;

const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;

const READ_BUF_LEN: usize = 16_384;

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

mod watch_ffi {
    use super::PollFd;

    #[link(name = "c")]
    unsafe extern "C" {
        pub fn inotify_init1(flags: i32) -> i32;
        pub fn inotify_add_watch(fd: i32, pathname: *const u8, mask: u32) -> i32;
        pub fn eventfd(initval: u32, flags: i32) -> i32;
        pub fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    }
}

struct OwnedFd(i32);

impl OwnedFd {
    const fn as_raw(&self) -> i32 {
        self.0
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                base_ffi::close(self.0);
            }
            self.0 = -1;
        }
    }
}

/// `poll` 待機中の `RawFsWatcher::next_events` を即座に起床させるキャンセル通知機構
pub struct WatchCancel {
    efd: OwnedFd,
}

// 独立した eventfd への単調な書き込み通知のみを行うためスレッド間で共有可能。
unsafe impl Send for WatchCancel {}
unsafe impl Sync for WatchCancel {}

impl WatchCancel {
    pub fn new() -> Result<Self, u32> {
        let fd = unsafe { watch_ffi::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
        if fd < 0 {
            Err(last_error())
        } else {
            Ok(Self { efd: OwnedFd(fd) })
        }
    }

    pub fn cancel(&self) {
        let val = 1u64.to_ne_bytes();
        let _ = unsafe { base_ffi::write(self.efd.as_raw(), val.as_ptr().cast(), val.len()) };
    }
}

struct RawInotifyEvent {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: String,
}

/// Linux `inotify` による OS カーネル監視ラッパー
pub struct RawFsWatcher {
    inotify_fd: OwnedFd,
    close_efd: OwnedFd,
    root: String,
    recursive: bool,
    closed: AtomicBool,
    watches: crate::Mutex<BTreeMap<i32, String>>,
}

// `watches` は Mutex で排他保護され、FD と root/recursive は Drop まで不変のため Send/Sync を満たす。
unsafe impl Send for RawFsWatcher {}
unsafe impl Sync for RawFsWatcher {}

fn trim_root(root: &str) -> String {
    let trimmed = root.trim_end_matches('/');
    if trimmed.is_empty() && root.starts_with('/') {
        String::from("/")
    } else {
        String::from(trimmed)
    }
}

fn join_rel(base: &str, name: &str) -> String {
    if base.is_empty() {
        String::from(name)
    } else {
        let mut out = String::with_capacity(base.len().saturating_add(1).saturating_add(name.len()));
        out.push_str(base);
        out.push('/');
        out.push_str(name);
        out
    }
}

fn join_full(root: &str, rel: &str) -> String {
    if rel.is_empty() {
        String::from(root)
    } else if root == "/" {
        let mut out = String::with_capacity(1usize.saturating_add(rel.len()));
        out.push('/');
        out.push_str(rel);
        out
    } else {
        join_rel(root, rel)
    }
}

fn add_watch_raw(inotify_fd: i32, path: &str) -> Result<i32, u32> {
    let c_path = to_c_path(path)?;
    let wd = unsafe { watch_ffi::inotify_add_watch(inotify_fd, c_path.as_ptr(), WATCH_MASK) };
    if wd < 0 {
        Err(last_error())
    } else {
        Ok(wd)
    }
}

fn read_i32_le(bytes: &[u8], offset: usize) -> Option<i32> {
    let quad = bytes.get(offset..offset.checked_add(4)?)?;
    let arr: [u8; 4] = quad.try_into().ok()?;
    Some(i32::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let quad = bytes.get(offset..offset.checked_add(4)?)?;
    let arr: [u8; 4] = quad.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn decode_inotify_chunk(chunk: &[u8], out: &mut Vec<RawInotifyEvent>) -> Result<(), u32> {
    let mut pos = 0usize;
    while pos < chunk.len() {
        let wd = read_i32_le(chunk, pos).ok_or(EIO)?;
        let mask = read_u32_le(chunk, pos.saturating_add(4)).ok_or(EIO)?;
        let cookie = read_u32_le(chunk, pos.saturating_add(8)).ok_or(EIO)?;
        let name_len = read_u32_le(chunk, pos.saturating_add(12)).ok_or(EIO)? as usize;

        let name_start = pos.checked_add(16).ok_or(EIO)?;
        let name_end = name_start.checked_add(name_len).ok_or(EIO)?;
        let name_area = chunk.get(name_start..name_end).ok_or(EIO)?;
        let name = if name_area.is_empty() {
            String::new()
        } else {
            let nul_pos = name_area
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_area.len());
            let valid = name_area.get(..nul_pos).ok_or(EIO)?;
            String::from_utf8_lossy(valid).into_owned()
        };

        out.push(RawInotifyEvent {
            wd,
            mask,
            cookie,
            name,
        });
        pos = name_end;
    }
    Ok(())
}

fn push_dedup_event(out: &mut Vec<PalWatchEvent>, ev: PalWatchEvent) {
    if let Some(last) = out.last()
        && *last == ev
    {
        return;
    }
    out.push(ev);
}

fn register_initial_tree(
    inotify_fd: i32,
    root: &str,
    watches: &mut BTreeMap<i32, String>,
) -> Result<(), u32> {
    let root_wd = add_watch_raw(inotify_fd, root)?;
    watches.insert(root_wd, String::new());

    let mut stack = vec![String::new()];
    while let Some(rel_dir) = stack.pop() {
        let full_dir = join_full(root, &rel_dir);
        let entries = match super::ext::read_dir(&full_dir) {
            Ok(list) => list,
            Err(ENOENT | ENOTDIR) => continue,
            Err(err) => return Err(err),
        };
        for entry in entries {
            if entry.kind == PalFileKind::Directory && !entry.is_symlink {
                let child_rel = join_rel(&rel_dir, &entry.name);
                let child_full = join_full(root, &child_rel);
                match add_watch_raw(inotify_fd, &child_full) {
                    Ok(wd) => {
                        watches.insert(wd, child_rel.clone());
                        stack.push(child_rel);
                    }
                    Err(ENOENT | ENOTDIR) => {}
                    Err(err) => return Err(err),
                }
            }
        }
    }
    Ok(())
}

/// 新規作成または移動で出現したサブディレクトリを監視登録し、登録完了までの極小レース窓で
/// 既に作られていた子エントリも走査して `Created` イベントを取りこぼしなく補完します。
fn register_new_dir_and_catch_up(
    inotify_fd: i32,
    root: &str,
    initial_rel: String,
    watches: &mut BTreeMap<i32, String>,
    created_in_batch: &mut BTreeSet<String>,
    pending_out: &mut Vec<Option<PalWatchEvent>>,
) {
    let mut stack = vec![initial_rel];
    while let Some(rel_dir) = stack.pop() {
        let full_dir = join_full(root, &rel_dir);
        let wd = match add_watch_raw(inotify_fd, &full_dir) {
            Ok(wd) => wd,
            Err(_) => continue,
        };
        watches.insert(wd, rel_dir.clone());

        let Ok(entries) = super::ext::read_dir(&full_dir) else {
            continue;
        };
        for entry in entries {
            let child_rel = join_rel(&rel_dir, &entry.name);
            if created_in_batch.insert(child_rel.clone()) {
                pending_out.push(Some(PalWatchEvent {
                    action: PalWatchAction::Created,
                    relative_path: child_rel.clone(),
                    old_relative_path: None,
                }));
            }
            if entry.kind == PalFileKind::Directory && !entry.is_symlink {
                stack.push(child_rel);
            }
        }
    }
}

fn rewrite_watch_prefix(watches: &mut BTreeMap<i32, String>, old_rel: &str, new_rel: &str) {
    let mut old_prefix = String::with_capacity(old_rel.len().saturating_add(1));
    old_prefix.push_str(old_rel);
    old_prefix.push('/');
    for rel in watches.values_mut() {
        if rel == old_rel {
            *rel = String::from(new_rel);
        } else if let Some(rest) = rel.strip_prefix(old_prefix.as_str()) {
            *rel = join_rel(new_rel, rest);
        }
    }
}

fn poll_until(fds: &mut [PollFd], timeout_ms: Option<u32>) -> Result<i32, u32> {
    let start_ns = timeout_ms.map(|_| crate::now_nanos());
    let total_ns = timeout_ms.map(|ms| (ms as u64).saturating_mul(1_000_000));

    loop {
        let rem_ms = match (start_ns, total_ns) {
            (Some(start), Some(total)) => {
                let elapsed = crate::now_nanos().saturating_sub(start);
                if elapsed >= total {
                    return Ok(0);
                }
                let rem = total.saturating_sub(elapsed).div_ceil(1_000_000);
                i32::try_from(rem).unwrap_or(i32::MAX)
            }
            _ => -1,
        };

        let rc = unsafe { watch_ffi::poll(fds.as_mut_ptr(), fds.len(), rem_ms) };
        if rc < 0 {
            if last_errno() == EINTR {
                continue;
            }
            return Err(last_error());
        }
        return Ok(rc);
    }
}

impl RawFsWatcher {
    pub fn open(root: &str, recursive: bool) -> Result<Self, u32> {
        let meta = super::ext::metadata(root)?;
        if meta.kind != PalFileKind::Directory {
            return Err(EINVAL);
        }
        let clean_root = trim_root(root);
        let inotify_raw = unsafe { watch_ffi::inotify_init1(IN_CLOEXEC | IN_NONBLOCK) };
        if inotify_raw < 0 {
            return Err(last_error());
        }
        let inotify_fd = OwnedFd(inotify_raw);

        let close_raw = unsafe { watch_ffi::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
        if close_raw < 0 {
            return Err(last_error());
        }
        let close_efd = OwnedFd(close_raw);

        let mut watches = BTreeMap::new();
        if recursive {
            register_initial_tree(inotify_fd.as_raw(), &clean_root, &mut watches)?;
        } else {
            let root_wd = add_watch_raw(inotify_fd.as_raw(), &clean_root)?;
            watches.insert(root_wd, String::new());
        }

        Ok(Self {
            inotify_fd,
            close_efd,
            root: clean_root,
            recursive,
            closed: AtomicBool::new(false),
            watches: crate::Mutex::new(watches),
        })
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn drain_events(&self) -> Result<Vec<PalWatchEvent>, u32> {
        let mut raw_events = Vec::new();
        let mut buf = vec![0u8; READ_BUF_LEN];

        loop {
            let n = unsafe {
                base_ffi::read(
                    self.inotify_fd.as_raw(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            if n < 0 {
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                if err == EAGAIN {
                    break;
                }
                return Err(last_error());
            }
            if n == 0 {
                break;
            }
            let total = usize::try_from(n).map_err(|_| EIO)?;
            let chunk = buf.get(..total).ok_or(EIO)?;
            decode_inotify_chunk(chunk, &mut raw_events)?;
        }

        if raw_events.is_empty() {
            return Ok(Vec::new());
        }

        let mut watches = self.watches.lock();
        let mut pending: Vec<Option<PalWatchEvent>> = Vec::with_capacity(raw_events.len());
        let mut moved_from: BTreeMap<u32, (usize, String)> = BTreeMap::new();
        let mut created_in_batch: BTreeSet<String> = BTreeSet::new();

        for ev in raw_events {
            if (ev.mask & IN_IGNORED) != 0 {
                watches.remove(&ev.wd);
            }
            if ev.name.is_empty() {
                continue;
            }
            let Some(base_rel) = watches.get(&ev.wd).cloned() else {
                continue;
            };
            let rel_path = join_rel(&base_rel, &ev.name);
            let is_dir = (ev.mask & IN_ISDIR) != 0;

            if (ev.mask & IN_MOVED_FROM) != 0 {
                if ev.cookie != 0 {
                    let slot = pending.len();
                    pending.push(Some(PalWatchEvent {
                        action: PalWatchAction::Removed,
                        relative_path: rel_path.clone(),
                        old_relative_path: None,
                    }));
                    moved_from.insert(ev.cookie, (slot, rel_path));
                } else {
                    pending.push(Some(PalWatchEvent {
                        action: PalWatchAction::Removed,
                        relative_path: rel_path,
                        old_relative_path: None,
                    }));
                }
                continue;
            }

            if (ev.mask & IN_MOVED_TO) != 0 {
                if ev.cookie != 0
                    && let Some((old_slot, old_rel)) = moved_from.remove(&ev.cookie)
                {
                    if let Some(slot_ref) = pending.get_mut(old_slot) {
                        *slot_ref = None;
                    }
                    if self.recursive && is_dir {
                        rewrite_watch_prefix(&mut watches, &old_rel, &rel_path);
                    }
                    pending.push(Some(PalWatchEvent {
                        action: PalWatchAction::Renamed,
                        relative_path: rel_path,
                        old_relative_path: Some(old_rel),
                    }));
                } else {
                    created_in_batch.insert(rel_path.clone());
                    pending.push(Some(PalWatchEvent {
                        action: PalWatchAction::Created,
                        relative_path: rel_path.clone(),
                        old_relative_path: None,
                    }));
                    if self.recursive && is_dir {
                        register_new_dir_and_catch_up(
                            self.inotify_fd.as_raw(),
                            &self.root,
                            rel_path,
                            &mut watches,
                            &mut created_in_batch,
                            &mut pending,
                        );
                    }
                }
                continue;
            }

            if (ev.mask & IN_CREATE) != 0 {
                if created_in_batch.insert(rel_path.clone()) {
                    pending.push(Some(PalWatchEvent {
                        action: PalWatchAction::Created,
                        relative_path: rel_path.clone(),
                        old_relative_path: None,
                    }));
                }
                if self.recursive && is_dir {
                    register_new_dir_and_catch_up(
                        self.inotify_fd.as_raw(),
                        &self.root,
                        rel_path,
                        &mut watches,
                        &mut created_in_batch,
                        &mut pending,
                    );
                }
                continue;
            }

            if (ev.mask & IN_DELETE) != 0 {
                pending.push(Some(PalWatchEvent {
                    action: PalWatchAction::Removed,
                    relative_path: rel_path,
                    old_relative_path: None,
                }));
                continue;
            }

            if (ev.mask & (IN_MODIFY | IN_CLOSE_WRITE)) != 0 {
                pending.push(Some(PalWatchEvent {
                    action: PalWatchAction::Modified,
                    relative_path: rel_path,
                    old_relative_path: None,
                }));
            }
        }

        let mut out = Vec::with_capacity(pending.len());
        for item in pending.into_iter().flatten() {
            push_dedup_event(&mut out, item);
        }
        Ok(out)
    }

    pub fn next_events(
        &self,
        timeout_ms: Option<u32>,
        cancel: Option<&WatchCancel>,
    ) -> Result<Vec<PalWatchEvent>, u32> {
        if self.is_closed() {
            return Ok(Vec::new());
        }
        let initial = self.drain_events()?;
        if !initial.is_empty() || timeout_ms == Some(0) {
            return Ok(initial);
        }

        let start_ns = timeout_ms.map(|_| crate::now_nanos());
        let total_ns = timeout_ms.map(|ms| (ms as u64).saturating_mul(1_000_000));

        loop {
            if self.is_closed() {
                return Ok(Vec::new());
            }
            let rem_ms = match (start_ns, total_ns) {
                (Some(start), Some(total)) => {
                    let elapsed = crate::now_nanos().saturating_sub(start);
                    if elapsed >= total {
                        return Ok(Vec::new());
                    }
                    let rem = total.saturating_sub(elapsed).div_ceil(1_000_000);
                    Some(u32::try_from(rem).unwrap_or(u32::MAX))
                }
                _ => None,
            };

            let mut pfds = [
                PollFd {
                    fd: self.inotify_fd.as_raw(),
                    events: POLLIN,
                    revents: 0,
                },
                PollFd {
                    fd: self.close_efd.as_raw(),
                    events: POLLIN,
                    revents: 0,
                },
                PollFd {
                    fd: cancel.map_or(-1, |c| c.efd.as_raw()),
                    events: POLLIN,
                    revents: 0,
                },
            ];
            let nfds = if cancel.is_some() { 3 } else { 2 };
            let slice = pfds.get_mut(..nfds).ok_or(EIO)?;
            let rc = poll_until(slice, rem_ms)?;
            if rc == 0 {
                return Ok(Vec::new());
            }

            let close_revents = slice.get(1).map_or(0, |p| p.revents);
            if (close_revents & (POLLIN | POLLERR | POLLHUP)) != 0 || self.is_closed() {
                return Ok(Vec::new());
            }

            let cancel_revents = slice.get(2).map_or(0, |p| p.revents);
            if (cancel_revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
                return Ok(Vec::new());
            }

            let ino_revents = slice.first().map_or(0, |p| p.revents);
            if (ino_revents & POLLNVAL) != 0 {
                return Err(EIO);
            }
            if (ino_revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
                let events = self.drain_events()?;
                if !events.is_empty() {
                    return Ok(events);
                }
            }
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let val = 1u64.to_ne_bytes();
        let _ = unsafe {
            base_ffi::write(self.close_efd.as_raw(), val.as_ptr().cast(), val.len())
        };
    }
}
