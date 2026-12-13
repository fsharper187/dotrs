use core::ffi::{c_int, c_ulong, c_void};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};

const SIGINT: c_int = 2;
const SIGTERM: c_int = 15;
const SA_RESTART: c_int = 0x1000_0000;

const EFD_NONBLOCK: c_int = 0o4000;
const EFD_CLOEXEC: c_int = 0o2000000;

const EINTR: i32 = 4;
const EIO: u32 = 5;

const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;

/// x86_64 / aarch64 の glibc・musl 共通 `sigset_t` (128 バイト)
#[repr(C)]
#[derive(Clone, Copy)]
struct SigSet {
    bits: [c_ulong; 128 / core::mem::size_of::<c_ulong>()],
}

/// x86_64 / aarch64 の glibc・musl 共通 `struct sigaction` (152 バイト)
#[repr(C)]
struct SigAction {
    sa_handler: Option<unsafe extern "C" fn(c_int)>,
    sa_mask: SigSet,
    sa_flags: c_int,
    sa_restorer: Option<unsafe extern "C" fn()>,
}

#[cfg(target_pointer_width = "64")]
const _: [(); 152] = [(); core::mem::size_of::<SigAction>()];

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

mod ffi {
    use super::{PollFd, SigAction, SigSet};
    use core::ffi::{c_int, c_void};

    #[link(name = "c")]
    unsafe extern "C" {
        pub fn __errno_location() -> *mut i32;
        pub fn eventfd(initval: u32, flags: c_int) -> c_int;
        pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        pub fn close(fd: i32) -> c_int;
        pub fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
        pub fn sigemptyset(set: *mut SigSet) -> c_int;
        pub fn sigaction(
            signum: c_int,
            act: *const SigAction,
            oldact: *mut SigAction,
        ) -> c_int;
    }
}

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static WAKE_EVENT_FD: AtomicI32 = AtomicI32::new(-1);
// 0: 未初期化, 1: 初期化中, 2: 登録完了
static HANDLER_STATE: AtomicU8 = AtomicU8::new(0);

fn last_errno() -> i32 {
    let ptr = unsafe { ffi::__errno_location() };
    if ptr.is_null() { 0 } else { unsafe { *ptr } }
}

fn last_error() -> u32 {
    let err = last_errno();
    if err > 0 { err as u32 } else { EIO }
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
                ffi::close(self.0);
            }
            self.0 = -1;
        }
    }
}

/// 終了シグナル待機 (`poll`) を外部から即座に中断するための非ブロック `eventfd` ハンドルです。
pub struct SignalWaitCancel {
    efd: OwnedFd,
}

// 独立した eventfd への単調な書き込み通知のみを行うため、スレッド間で安全に共有できる。
unsafe impl Send for SignalWaitCancel {}
unsafe impl Sync for SignalWaitCancel {}

impl SignalWaitCancel {
    /// 新しいキャンセル用の非ブロック `eventfd` を作成します。
    pub fn new() -> Result<Self, u32> {
        let fd = unsafe { ffi::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
        if fd < 0 {
            Err(last_error())
        } else {
            Ok(Self { efd: OwnedFd(fd) })
        }
    }

    /// 待機中の `wait_shutdown_cancellable` を即座に解除します。
    pub fn cancel(&self) {
        let val = 1u64.to_ne_bytes();
        let _ = unsafe { ffi::write(self.efd.as_raw(), val.as_ptr().cast::<c_void>(), val.len()) };
    }
}

#[inline]
fn notify_wake_fd(fd: i32) {
    if fd >= 0 {
        let val = 1u64.to_ne_bytes();
        let _ = unsafe { ffi::write(fd, val.as_ptr().cast::<c_void>(), val.len()) };
    }
}

/// 非同期シグナル安全な `SIGINT` / `SIGTERM` ハンドラです。
/// ロック取得・ヒープ確保・フォーマット処理は一切行わず、Atomic 更新と `eventfd` への 8 バイト書き込みのみを行います。
unsafe extern "C" fn signal_handler(_sig: c_int) {
    let errno_ptr = unsafe { ffi::__errno_location() };
    let saved_errno = if errno_ptr.is_null() {
        0
    } else {
        unsafe { *errno_ptr }
    };

    SHUTDOWN_REQUESTED.store(true, Ordering::Release);
    let wake_fd = WAKE_EVENT_FD.load(Ordering::Acquire);
    if wake_fd >= 0 {
        let val = 1u64.to_ne_bytes();
        let _ = unsafe { ffi::write(wake_fd, val.as_ptr().cast::<c_void>(), val.len()) };
    }

    if !errno_ptr.is_null() {
        unsafe {
            *errno_ptr = saved_errno;
        }
    }
}

fn ensure_wake_event_fd() -> Result<i32, u32> {
    let existing = WAKE_EVENT_FD.load(Ordering::Acquire);
    if existing >= 0 {
        return Ok(existing);
    }

    let fd = unsafe { ffi::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
    if fd < 0 {
        return Err(last_error());
    }
    WAKE_EVENT_FD.store(fd, Ordering::Release);

    if SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
        notify_wake_fd(fd);
    }
    Ok(fd)
}

fn register_signal_action(signum: c_int, act: &SigAction) -> Result<(), u32> {
    let rc = unsafe { ffi::sigaction(signum, act as *const SigAction, core::ptr::null_mut()) };
    if rc == 0 { Ok(()) } else { Err(last_error()) }
}

/// `SIGINT` および `SIGTERM` の終了シグナルハンドラをべき等に登録します。
pub fn install_shutdown_handler() -> Result<(), u32> {
    if HANDLER_STATE.load(Ordering::Acquire) == 2 {
        return Ok(());
    }

    loop {
        match HANDLER_STATE.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                if let Err(err) = ensure_wake_event_fd() {
                    HANDLER_STATE.store(0, Ordering::Release);
                    return Err(err);
                }

                let mut mask = SigSet {
                    bits: [0; 128 / core::mem::size_of::<c_ulong>()],
                };
                let _ = unsafe { ffi::sigemptyset(&mut mask) };
                let act = SigAction {
                    sa_handler: Some(signal_handler),
                    sa_mask: mask,
                    sa_flags: SA_RESTART,
                    sa_restorer: None,
                };

                if let Err(err) = register_signal_action(SIGINT, &act) {
                    HANDLER_STATE.store(0, Ordering::Release);
                    return Err(err);
                }
                if let Err(err) = register_signal_action(SIGTERM, &act) {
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
    notify_wake_fd(WAKE_EVENT_FD.load(Ordering::Acquire));
}

fn remaining_poll_ms(timeout_ms: Option<u32>, start_ns: u64, total_ns: u64) -> Option<i32> {
    match timeout_ms {
        None => Some(-1),
        Some(0) => Some(0),
        Some(_) => {
            let elapsed = crate::now_nanos().saturating_sub(start_ns);
            if elapsed >= total_ns {
                None
            } else {
                let rem_ms = total_ns.saturating_sub(elapsed).div_ceil(1_000_000);
                Some(i32::try_from(rem_ms).unwrap_or(i32::MAX))
            }
        }
    }
}

/// 終了シグナル通知を `poll` で待機します。通知受領で `Ok(true)`、タイムアウトまたはキャンセルで `Ok(false)` を返します。
pub fn wait_shutdown_cancellable(
    timeout_ms: Option<u32>,
    cancel: Option<&SignalWaitCancel>,
) -> Result<bool, u32> {
    install_shutdown_handler()?;
    if is_shutdown_requested() {
        return Ok(true);
    }

    let wake_fd = WAKE_EVENT_FD.load(Ordering::Acquire);
    if wake_fd < 0 {
        return Err(EIO);
    }

    let start_ns = if timeout_ms.is_some_and(|ms| ms > 0) {
        crate::now_nanos()
    } else {
        0
    };
    let total_ns = timeout_ms.map_or(0u64, |ms| (ms as u64).saturating_mul(1_000_000));

    loop {
        if is_shutdown_requested() {
            return Ok(true);
        }
        let Some(step_ms) = remaining_poll_ms(timeout_ms, start_ns, total_ns) else {
            return Ok(is_shutdown_requested());
        };

        if let Some(c) = cancel {
            let mut fds = [
                PollFd {
                    fd: wake_fd,
                    events: POLLIN,
                    revents: 0,
                },
                PollFd {
                    fd: c.efd.as_raw(),
                    events: POLLIN,
                    revents: 0,
                },
            ];
            let rc = unsafe { ffi::poll(fds.as_mut_ptr(), fds.len(), step_ms) };
            if rc < 0 {
                if last_errno() == EINTR {
                    continue;
                }
                return Err(last_error());
            }
            if rc == 0 {
                if is_shutdown_requested() {
                    return Ok(true);
                }
                if timeout_ms.is_some() {
                    return Ok(false);
                }
                continue;
            }
            let [wake_pfd, cancel_pfd] = fds;
            if (wake_pfd.revents & POLLNVAL) != 0 || (cancel_pfd.revents & POLLNVAL) != 0 {
                return Err(EIO);
            }
            if is_shutdown_requested() || (wake_pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
                return Ok(true);
            }
            if (cancel_pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
                return Ok(is_shutdown_requested());
            }
        } else {
            let mut fds = [PollFd {
                fd: wake_fd,
                events: POLLIN,
                revents: 0,
            }];
            let rc = unsafe { ffi::poll(fds.as_mut_ptr(), fds.len(), step_ms) };
            if rc < 0 {
                if last_errno() == EINTR {
                    continue;
                }
                return Err(last_error());
            }
            if rc == 0 {
                if is_shutdown_requested() {
                    return Ok(true);
                }
                if timeout_ms.is_some() {
                    return Ok(false);
                }
                continue;
            }
            let [wake_pfd] = fds;
            if (wake_pfd.revents & POLLNVAL) != 0 {
                return Err(EIO);
            }
            if is_shutdown_requested() || (wake_pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
                return Ok(true);
            }
        }
    }
}
