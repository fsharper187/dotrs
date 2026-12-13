use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, Ordering};

type Handle = *mut c_void;

#[repr(C)]
struct SECURITY_ATTRIBUTES {
    nLength: u32,
    lpSecurityDescriptor: *mut c_void,
    bInheritHandle: i32,
}

const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;
const CTRL_CLOSE_EVENT: u32 = 2;
const CTRL_SHUTDOWN_EVENT: u32 = 6;

const WAIT_OBJECT_0: u32 = 0x0000_0000;
const WAIT_TIMEOUT: u32 = 0x0000_0102;
const INFINITE: u32 = 0xFFFF_FFFF;
const MAX_FINITE_WAIT_MS: u32 = 0xFFFF_FFFE;
const ERROR_GEN_FAILURE: u32 = 31;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
    fn CloseHandle(hObject: Handle) -> i32;
    fn CreateEventW(
        lpEventAttributes: *const SECURITY_ATTRIBUTES,
        bManualReset: i32,
        bInitialState: i32,
        lpName: *const u16,
    ) -> Handle;
    fn SetEvent(hEvent: Handle) -> i32;
    fn SetConsoleCtrlHandler(
        HandlerRoutine: Option<unsafe extern "system" fn(u32) -> i32>,
        Add: i32,
    ) -> i32;
    fn WaitForSingleObject(hHandle: Handle, dwMilliseconds: u32) -> u32;
    fn WaitForMultipleObjects(
        nCount: u32,
        lpHandles: *const Handle,
        bWaitAll: i32,
        dwMilliseconds: u32,
    ) -> u32;
}

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_EVENT: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
// 0: 未登録, 1: 登録中, 2: 登録完了
static HANDLER_STATE: AtomicU8 = AtomicU8::new(0);

fn last_error() -> u32 {
    let err = unsafe { GetLastError() };
    if err != 0 { err } else { ERROR_GEN_FAILURE }
}

struct OwnedHandle(Handle);

impl OwnedHandle {
    fn as_raw(&self) -> Handle {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = core::ptr::null_mut();
        }
    }
}

/// 終了シグナル待機 (`WaitForMultipleObjects`) を外部から即座に中断するためのキャンセルハンドルです。
pub struct SignalWaitCancel {
    event: OwnedHandle,
}

// 手動リセット Event に対する SetEvent は Win32 カーネルによりスレッド安全に同期されるため Send/Sync を満たす。
unsafe impl Send for SignalWaitCancel {}
unsafe impl Sync for SignalWaitCancel {}

impl SignalWaitCancel {
    /// 新しい未シグナル状態の手動リセットキャンセルハンドルを作成します。
    pub fn new() -> Result<Self, u32> {
        let h = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
        if h.is_null() {
            Err(last_error())
        } else {
            Ok(Self {
                event: OwnedHandle(h),
            })
        }
    }

    /// 待機中の `wait_shutdown_cancellable` を即座に解除します。
    pub fn cancel(&self) {
        unsafe {
            let _ = SetEvent(self.event.as_raw());
        }
    }
}

fn ensure_shutdown_event() -> Result<Handle, u32> {
    let existing = SHUTDOWN_EVENT.load(Ordering::Acquire);
    if !existing.is_null() {
        return Ok(existing);
    }

    let initial = i32::from(SHUTDOWN_REQUESTED.load(Ordering::Acquire));
    let created = unsafe { CreateEventW(core::ptr::null(), 1, initial, core::ptr::null()) };
    if created.is_null() {
        return Err(last_error());
    }

    let handle = match SHUTDOWN_EVENT.compare_exchange(
        core::ptr::null_mut(),
        created,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => created,
        Err(winner) => {
            unsafe {
                CloseHandle(created);
            }
            winner
        }
    };

    // CAS 登録と並行して trigger_shutdown が発火した場合の起床漏れを防止する
    if SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
        unsafe {
            let _ = SetEvent(handle);
        }
    }

    Ok(handle)
}

unsafe extern "system" fn ctrl_handler(ctrl_type: u32) -> i32 {
    match ctrl_type {
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT => {
            trigger_shutdown();
            1
        }
        _ => 0,
    }
}

/// プロセス終了シグナル（`Ctrl+C` / `Ctrl+Break` / コンソール終了等）の捕捉ハンドラをべき等に登録します。
pub fn install_shutdown_handler() -> Result<(), u32> {
    let _ = ensure_shutdown_event()?;

    if HANDLER_STATE.load(Ordering::Acquire) == 2 {
        return Ok(());
    }

    loop {
        match HANDLER_STATE.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                let ok = unsafe { SetConsoleCtrlHandler(Some(ctrl_handler), 1) };
                if ok == 0 {
                    let err = last_error();
                    HANDLER_STATE.store(0, Ordering::Release);
                    return Err(err);
                }
                HANDLER_STATE.store(2, Ordering::Release);
                return Ok(());
            }
            Err(2) => return Ok(()),
            Err(1) => core::hint::spin_loop(),
            Err(_) => {}
        }
    }
}

/// 終了シグナル（または手動トリガ）が既に要求されているかを返します。
pub fn is_shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::Acquire)
}

/// プロセス内から終了通知を発火させ、待機中の全スレッドを起床させます。
pub fn trigger_shutdown() {
    SHUTDOWN_REQUESTED.store(true, Ordering::Release);
    let ev = SHUTDOWN_EVENT.load(Ordering::Acquire);
    if !ev.is_null() {
        unsafe {
            let _ = SetEvent(ev);
        }
    }
}

/// 終了シグナル通知を待機します。通知受領で `Ok(true)`、タイムアウトまたはキャンセルで `Ok(false)` を返します。
pub fn wait_shutdown_cancellable(
    timeout_ms: Option<u32>,
    cancel: Option<&SignalWaitCancel>,
) -> Result<bool, u32> {
    install_shutdown_handler()?;
    let shutdown_ev = ensure_shutdown_event()?;
    if is_shutdown_requested() {
        return Ok(true);
    }

    let dw_millis = match timeout_ms {
        None => INFINITE,
        Some(ms) => ms.min(MAX_FINITE_WAIT_MS),
    };

    if let Some(c) = cancel {
        let handles = [shutdown_ev, c.event.as_raw()];
        let status = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, dw_millis) };
        if status == WAIT_OBJECT_0 {
            Ok(true)
        } else if status == WAIT_OBJECT_0 + 1 {
            Ok(is_shutdown_requested())
        } else if status == WAIT_TIMEOUT {
            Ok(is_shutdown_requested())
        } else {
            Err(last_error())
        }
    } else {
        let status = unsafe { WaitForSingleObject(shutdown_ev, dw_millis) };
        if status == WAIT_OBJECT_0 {
            Ok(true)
        } else if status == WAIT_TIMEOUT {
            Ok(is_shutdown_requested())
        } else {
            Err(last_error())
        }
    }
}
