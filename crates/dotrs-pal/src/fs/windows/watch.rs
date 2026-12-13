use super::{
    CloseHandle, CreateFileW, ERROR_INVALID_PARAMETER, ERROR_IO_PENDING, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, Handle, INVALID_HANDLE_VALUE, OPEN_EXISTING, OVERLAPPED,
    last_error, to_wide_null, zero_overlapped,
};
use crate::fs::{PalFileKind, PalWatchAction, PalWatchEvent};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, Ordering};

const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;

const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x0000_0001;
const FILE_NOTIFY_CHANGE_DIR_NAME: u32 = 0x0000_0002;
const FILE_NOTIFY_CHANGE_SIZE: u32 = 0x0000_0008;
const FILE_NOTIFY_CHANGE_LAST_WRITE: u32 = 0x0000_0010;
const NOTIFY_FILTER: u32 = FILE_NOTIFY_CHANGE_FILE_NAME
    | FILE_NOTIFY_CHANGE_DIR_NAME
    | FILE_NOTIFY_CHANGE_SIZE
    | FILE_NOTIFY_CHANGE_LAST_WRITE;

const FILE_ACTION_ADDED: u32 = 1;
const FILE_ACTION_REMOVED: u32 = 2;
const FILE_ACTION_MODIFIED: u32 = 3;
const FILE_ACTION_RENAMED_OLD_NAME: u32 = 4;
const FILE_ACTION_RENAMED_NEW_NAME: u32 = 5;

const WAIT_OBJECT_0: u32 = 0x0000_0000;
const WAIT_TIMEOUT: u32 = 0x0000_0102;
const INFINITE: u32 = 0xFFFF_FFFF;

const WATCH_BUF_U32_LEN: usize = 16_384;

#[repr(C)]
struct SECURITY_ATTRIBUTES {
    nLength: u32,
    lpSecurityDescriptor: *mut c_void,
    bInheritHandle: i32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn ReadDirectoryChangesW(
        hDirectory: Handle,
        lpBuffer: *mut c_void,
        nBufferLength: u32,
        bWatchSubtree: i32,
        dwNotifyFilter: u32,
        lpBytesReturned: *mut u32,
        lpOverlapped: *mut OVERLAPPED,
        lpCompletionRoutine: *mut c_void,
    ) -> i32;
    fn CancelIoEx(hFile: Handle, lpOverlapped: *mut OVERLAPPED) -> i32;
    fn GetOverlappedResult(
        hFile: Handle,
        lpOverlapped: *mut OVERLAPPED,
        lpNumberOfBytesTransferred: *mut u32,
        bWait: i32,
    ) -> i32;
    fn CreateEventW(
        lpEventAttributes: *const SECURITY_ATTRIBUTES,
        bManualReset: i32,
        bInitialState: i32,
        lpName: *const u16,
    ) -> Handle;
    fn SetEvent(hEvent: Handle) -> i32;
    fn ResetEvent(hEvent: Handle) -> i32;
    fn WaitForMultipleObjects(
        nCount: u32,
        lpHandles: *const Handle,
        bWaitAll: i32,
        dwMilliseconds: u32,
    ) -> u32;
}

struct OwnedHandle(Handle);

impl OwnedHandle {
    const fn as_raw(&self) -> Handle {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = core::ptr::null_mut();
        }
    }
}

fn create_manual_event() -> Result<OwnedHandle, u32> {
    let h = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
    if h.is_null() {
        Err(last_error())
    } else {
        Ok(OwnedHandle(h))
    }
}

/// 待機中の `ReadDirectoryChangesW` 待機を即座に中断させるための手動リセットイベント
pub struct WatchCancel {
    event: OwnedHandle,
}

// 独立した手動リセット Win32 Event への単調な SetEvent 通知のみを行うためスレッド間で共有可能。
unsafe impl Send for WatchCancel {}
unsafe impl Sync for WatchCancel {}

impl WatchCancel {
    pub fn new() -> Result<Self, u32> {
        Ok(Self {
            event: create_manual_event()?,
        })
    }

    pub fn cancel(&self) {
        unsafe {
            SetEvent(self.event.as_raw());
        }
    }
}

struct WinWatchState {
    buf: Vec<u32>,
    overlapped: Box<OVERLAPPED>,
    io_event: OwnedHandle,
    armed: bool,
    saved_events: Vec<PalWatchEvent>,
}

/// Windows `ReadDirectoryChangesW` による OS カーネル監視ラッパー
pub struct RawFsWatcher {
    dir_handle: OwnedHandle,
    close_event: OwnedHandle,
    recursive: bool,
    closed: AtomicBool,
    state: crate::Mutex<WinWatchState>,
}

// すべての可変状態（バッファ・OVERLAPPED・I/O状態）は `Mutex` で排他保護され、
// OS ハンドル群は Drop まで不変かつカーネル同期されるため Send/Sync を満たす。
unsafe impl Send for RawFsWatcher {}
unsafe impl Sync for RawFsWatcher {}

fn arm_read_changes(
    dir_handle: Handle,
    recursive: bool,
    state: &mut WinWatchState,
) -> Result<(), u32> {
    if state.armed {
        return Ok(());
    }
    unsafe {
        ResetEvent(state.io_event.as_raw());
    }
    *state.overlapped = zero_overlapped();
    state.overlapped.hEvent = state.io_event.as_raw();

    let byte_len = state
        .buf
        .len()
        .saturating_mul(core::mem::size_of::<u32>()) as u32;
    let mut bytes_returned: u32 = 0;
    let ok = unsafe {
        ReadDirectoryChangesW(
            dir_handle,
            state.buf.as_mut_ptr() as *mut c_void,
            byte_len,
            if recursive { 1 } else { 0 },
            NOTIFY_FILTER,
            &mut bytes_returned,
            &mut *state.overlapped,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        let err = last_error();
        if err == ERROR_IO_PENDING {
            state.armed = true;
            Ok(())
        } else {
            Err(err)
        }
    } else {
        state.armed = true;
        Ok(())
    }
}

/// 未完了の `ReadDirectoryChangesW` を確実に停止させ、カーネルによるバッファ書き込み完了を待機します。
fn cancel_pending_io(dir_handle: Handle, state: &mut WinWatchState) -> Option<u32> {
    if !state.armed {
        return None;
    }
    unsafe {
        CancelIoEx(dir_handle, &mut *state.overlapped);
    }
    let mut bytes: u32 = 0;
    let ok = unsafe { GetOverlappedResult(dir_handle, &mut *state.overlapped, &mut bytes, 1) };
    state.armed = false;
    if ok != 0 && bytes > 0 {
        Some(bytes)
    } else {
        None
    }
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let quad = bytes.get(offset..offset.checked_add(4)?)?;
    let arr: [u8; 4] = quad.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn decode_utf16_le(bytes: &[u8]) -> String {
    let mut wide = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        if let Ok(arr) = <[u8; 2]>::try_from(pair) {
            wide.push(u16::from_le_bytes(arr));
        }
    }
    String::from_utf16_lossy(&wide)
}

fn push_dedup_event(out: &mut Vec<PalWatchEvent>, ev: PalWatchEvent) {
    if let Some(last) = out.last()
        && *last == ev
    {
        return;
    }
    out.push(ev);
}

fn flush_pending_old(out: &mut Vec<PalWatchEvent>, pending_old: &mut Option<String>) {
    if let Some(old_path) = pending_old.take() {
        push_dedup_event(
            out,
            PalWatchEvent {
                action: PalWatchAction::Removed,
                relative_path: old_path,
                old_relative_path: None,
            },
        );
    }
}

fn parse_notify_buffer(buf: &[u32], byte_len: usize) -> Vec<PalWatchEvent> {
    let max_bytes = buf.len().saturating_mul(core::mem::size_of::<u32>());
    let total = byte_len.min(max_bytes);
    if total < 12 {
        return Vec::new();
    }
    let bytes = unsafe { core::slice::from_raw_parts(buf.as_ptr() as *const u8, total) };

    let mut out = Vec::new();
    let mut pending_old: Option<String> = None;
    let mut offset = 0usize;

    while offset < bytes.len() {
        let Some(next_off) = read_u32_le(bytes, offset) else {
            break;
        };
        let Some(action) = read_u32_le(bytes, offset.saturating_add(4)) else {
            break;
        };
        let Some(name_len_bytes) = read_u32_le(bytes, offset.saturating_add(8)) else {
            break;
        };
        let name_start = match offset.checked_add(12) {
            Some(v) => v,
            None => break,
        };
        let name_end = match name_start.checked_add(name_len_bytes as usize) {
            Some(v) => v,
            None => break,
        };
        let Some(name_slice) = bytes.get(name_start..name_end) else {
            break;
        };
        let rel_path = decode_utf16_le(name_slice);

        if !rel_path.is_empty() {
            match action {
                FILE_ACTION_RENAMED_OLD_NAME => {
                    flush_pending_old(&mut out, &mut pending_old);
                    pending_old = Some(rel_path);
                }
                FILE_ACTION_RENAMED_NEW_NAME => {
                    if let Some(old_path) = pending_old.take() {
                        push_dedup_event(
                            &mut out,
                            PalWatchEvent {
                                action: PalWatchAction::Renamed,
                                relative_path: rel_path,
                                old_relative_path: Some(old_path),
                            },
                        );
                    } else {
                        push_dedup_event(
                            &mut out,
                            PalWatchEvent {
                                action: PalWatchAction::Created,
                                relative_path: rel_path,
                                old_relative_path: None,
                            },
                        );
                    }
                }
                FILE_ACTION_ADDED => {
                    flush_pending_old(&mut out, &mut pending_old);
                    push_dedup_event(
                        &mut out,
                        PalWatchEvent {
                            action: PalWatchAction::Created,
                            relative_path: rel_path,
                            old_relative_path: None,
                        },
                    );
                }
                FILE_ACTION_REMOVED => {
                    flush_pending_old(&mut out, &mut pending_old);
                    push_dedup_event(
                        &mut out,
                        PalWatchEvent {
                            action: PalWatchAction::Removed,
                            relative_path: rel_path,
                            old_relative_path: None,
                        },
                    );
                }
                FILE_ACTION_MODIFIED => {
                    flush_pending_old(&mut out, &mut pending_old);
                    push_dedup_event(
                        &mut out,
                        PalWatchEvent {
                            action: PalWatchAction::Modified,
                            relative_path: rel_path,
                            old_relative_path: None,
                        },
                    );
                }
                _ => {}
            }
        }

        if next_off == 0 {
            break;
        }
        let Some(next_offset) = offset.checked_add(next_off as usize) else {
            break;
        };
        if next_offset <= offset || next_offset >= bytes.len() {
            break;
        }
        offset = next_offset;
    }

    flush_pending_old(&mut out, &mut pending_old);
    out
}

impl RawFsWatcher {
    pub fn open(root: &str, recursive: bool) -> Result<Self, u32> {
        let meta = super::ext::metadata(root)?;
        if meta.kind != PalFileKind::Directory {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let wide = to_wide_null(root)?;
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                share,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                core::ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        let dir_handle = OwnedHandle(handle);
        let io_event = create_manual_event()?;
        let close_event = create_manual_event()?;

        let mut state = WinWatchState {
            buf: vec![0u32; WATCH_BUF_U32_LEN],
            overlapped: Box::new(zero_overlapped()),
            io_event,
            armed: false,
            saved_events: Vec::new(),
        };
        arm_read_changes(dir_handle.as_raw(), recursive, &mut state)?;

        Ok(Self {
            dir_handle,
            close_event,
            recursive,
            closed: AtomicBool::new(false),
            state: crate::Mutex::new(state),
        })
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn next_events(
        &self,
        timeout_ms: Option<u32>,
        cancel: Option<&WatchCancel>,
    ) -> Result<Vec<PalWatchEvent>, u32> {
        let mut state = self.state.lock();
        if self.is_closed() {
            let _ = cancel_pending_io(self.dir_handle.as_raw(), &mut state);
            return Ok(Vec::new());
        }
        if !state.saved_events.is_empty() {
            return Ok(core::mem::take(&mut state.saved_events));
        }

        let start_ns = timeout_ms.map(|_| crate::now_nanos());
        let total_ns = timeout_ms.map(|ms| (ms as u64).saturating_mul(1_000_000));

        loop {
            if self.is_closed() {
                let _ = cancel_pending_io(self.dir_handle.as_raw(), &mut state);
                return Ok(Vec::new());
            }
            if !state.armed {
                arm_read_changes(self.dir_handle.as_raw(), self.recursive, &mut state)?;
            }

            let wait_ms = match (start_ns, total_ns) {
                (Some(start), Some(total)) => {
                    let elapsed = crate::now_nanos().saturating_sub(start);
                    if total == 0 {
                        0
                    } else if elapsed >= total {
                        if let Some(done_bytes) =
                            cancel_pending_io(self.dir_handle.as_raw(), &mut state)
                        {
                            let events = parse_notify_buffer(&state.buf, done_bytes as usize);
                            if !self.is_closed() {
                                let _ = arm_read_changes(
                                    self.dir_handle.as_raw(),
                                    self.recursive,
                                    &mut state,
                                );
                            }
                            return Ok(events);
                        }
                        if !self.is_closed() {
                            let _ = arm_read_changes(
                                self.dir_handle.as_raw(),
                                self.recursive,
                                &mut state,
                            );
                        }
                        return Ok(Vec::new());
                    } else {
                        total
                            .saturating_sub(elapsed)
                            .div_ceil(1_000_000)
                            .min(INFINITE.saturating_sub(1) as u64) as u32
                    }
                }
                _ => INFINITE,
            };

            let mut handles = [
                state.io_event.as_raw(),
                self.close_event.as_raw(),
                core::ptr::null_mut(),
            ];
            let count = if let Some(c) = cancel {
                if let Some(slot) = handles.get_mut(2) {
                    *slot = c.event.as_raw();
                }
                3u32
            } else {
                2u32
            };

            let wait_res = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, wait_ms) };
            if wait_res == WAIT_OBJECT_0 {
                let mut bytes: u32 = 0;
                let ok = unsafe {
                    GetOverlappedResult(
                        self.dir_handle.as_raw(),
                        &mut *state.overlapped,
                        &mut bytes,
                        1,
                    )
                };
                state.armed = false;
                if ok == 0 {
                    let err = last_error();
                    if self.is_closed() {
                        return Ok(Vec::new());
                    }
                    return Err(err);
                }
                let events = parse_notify_buffer(&state.buf, bytes as usize);
                if !self.is_closed() {
                    arm_read_changes(self.dir_handle.as_raw(), self.recursive, &mut state)?;
                }
                if !events.is_empty() || timeout_ms == Some(0) {
                    return Ok(events);
                }
                continue;
            }

            if wait_res == WAIT_TIMEOUT {
                if let Some(done_bytes) = cancel_pending_io(self.dir_handle.as_raw(), &mut state) {
                    let events = parse_notify_buffer(&state.buf, done_bytes as usize);
                    if !self.is_closed() {
                        arm_read_changes(self.dir_handle.as_raw(), self.recursive, &mut state)?;
                    }
                    return Ok(events);
                }
                if !self.is_closed() {
                    arm_read_changes(self.dir_handle.as_raw(), self.recursive, &mut state)?;
                }
                return Ok(Vec::new());
            }

            if wait_res == WAIT_OBJECT_0 + 1 || wait_res == WAIT_OBJECT_0 + 2 {
                if let Some(done_bytes) = cancel_pending_io(self.dir_handle.as_raw(), &mut state)
                    && !self.is_closed()
                {
                    let events = parse_notify_buffer(&state.buf, done_bytes as usize);
                    if !events.is_empty() {
                        state.saved_events.extend(events);
                    }
                }
                if !self.is_closed() {
                    let _ = arm_read_changes(self.dir_handle.as_raw(), self.recursive, &mut state);
                }
                return Ok(Vec::new());
            }

            let err = last_error();
            let _ = cancel_pending_io(self.dir_handle.as_raw(), &mut state);
            return Err(err);
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        unsafe {
            SetEvent(self.close_event.as_raw());
        }
        if let Some(mut state) = self.state.try_lock() {
            let _ = cancel_pending_io(self.dir_handle.as_raw(), &mut state);
        }
    }
}

impl Drop for RawFsWatcher {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        unsafe {
            SetEvent(self.close_event.as_raw());
        }
        let mut state = self.state.lock();
        let _ = cancel_pending_io(self.dir_handle.as_raw(), &mut state);
    }
}
