use alloc::format;
use alloc::string::String;
use core::ffi::{c_long, c_void};
use core::sync::atomic::{AtomicU8, Ordering};

type IconvHandle = *mut c_void;

pub(super) const STDIN_FILENO: i32 = 0;
pub(super) const STDOUT_FILENO: i32 = 1;
pub(super) const STDERR_FILENO: i32 = 2;

pub(super) const O_RDONLY: i32 = 0;
pub(super) const O_WRONLY: i32 = 1;
pub(super) const O_CLOEXEC: i32 = 0o2000000;

pub(super) const F_SETFD: i32 = 2;
pub(super) const F_DUPFD_CLOEXEC: i32 = 1030;

pub(super) const PR_SET_PDEATHSIG: i32 = 1;

pub(super) const ENOENT: i32 = 2;
const ESRCH: i32 = 3;
pub(super) const EINTR: i32 = 4;
pub(super) const EIO: u32 = 5;
const E2BIG: i32 = 7;
pub(super) const EACCES: i32 = 13;
pub(super) const ENOTDIR: i32 = 20;
pub(super) const EISDIR: i32 = 21;
pub(super) const EINVAL: i32 = 22;
const EILSEQ: i32 = 84;

pub(super) const SIGKILL: i32 = 9;
pub(super) const SIGPIPE: i32 = 13;
pub(super) const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;

const WNOHANG: i32 = 1;

const EFD_NONBLOCK: i32 = 0o4000;
const EFD_CLOEXEC: i32 = 0o2000000;

const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;

const CP_UTF8: u32 = 65001;
const MAX_IO_CHUNK: usize = 0x7FFF_F000;

#[cfg(target_arch = "x86_64")]
const SYS_PIDFD_OPEN: c_long = 434;
#[cfg(target_arch = "aarch64")]
const SYS_PIDFD_OPEN: c_long = 434;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

pub(super) mod ffi {
    use super::{IconvHandle, PollFd};
    use core::ffi::{c_long, c_void};

    #[link(name = "c")]
    unsafe extern "C" {
        pub static mut environ: *const *const u8;

        pub fn __errno_location() -> *mut i32;
        pub fn open(pathname: *const u8, flags: i32, ...) -> i32;
        pub fn pipe2(pipefd: *mut i32, flags: i32) -> i32;
        pub fn dup2(oldfd: i32, newfd: i32) -> i32;
        pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        pub fn close(fd: i32) -> i32;
        pub fn eventfd(initval: u32, flags: i32) -> i32;
        pub fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
        pub fn fork() -> i32;
        pub fn execve(pathname: *const u8, argv: *const *const u8, envp: *const *const u8) -> i32;
        pub fn chdir(path: *const u8) -> i32;
        pub fn getpid() -> i32;
        pub fn getppid() -> i32;
        pub fn prctl(option: i32, ...) -> i32;
        pub fn _exit(status: i32) -> !;
        pub fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        pub fn kill(pid: i32, sig: i32) -> i32;
        pub fn signal(signum: i32, handler: usize) -> usize;
        pub fn syscall(num: c_long, ...) -> c_long;
        pub fn iconv_open(tocode: *const u8, fromcode: *const u8) -> IconvHandle;
        pub fn iconv(
            cd: IconvHandle,
            inbuf: *mut *const u8,
            inbytesleft: *mut usize,
            outbuf: *mut *mut u8,
            outbytesleft: *mut usize,
        ) -> usize;
        pub fn iconv_close(cd: IconvHandle) -> i32;
    }
}

pub(super) fn last_errno() -> i32 {
    let ptr = unsafe { ffi::__errno_location() };
    if ptr.is_null() { 0 } else { unsafe { *ptr } }
}

pub(super) fn last_error() -> u32 {
    let err = last_errno();
    if err > 0 { err as u32 } else { EIO }
}

// ========================================================================
// RAII リソース管理・SIGPIPE 抑止
// ========================================================================

pub(super) struct OwnedFd(pub(super) i32);

impl OwnedFd {
    pub(super) const fn as_raw(&self) -> i32 {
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

struct IconvDesc(IconvHandle);

impl IconvDesc {
    fn open(tocode: &[u8], fromcode: &[u8]) -> Option<Self> {
        let invalid = -1isize as IconvHandle;
        let cd = unsafe { ffi::iconv_open(tocode.as_ptr(), fromcode.as_ptr()) };
        if cd == invalid { None } else { Some(Self(cd)) }
    }
}

impl Drop for IconvDesc {
    fn drop(&mut self) {
        let invalid = -1isize as IconvHandle;
        if self.0 != invalid {
            unsafe {
                ffi::iconv_close(self.0);
            }
            self.0 = invalid;
        }
    }
}

// 0: 未設定, 1: 設定中, 2: 設定完了
static SIGPIPE_STATE: AtomicU8 = AtomicU8::new(0);

/// パイプ書き込み時の SIGPIPE によるプロセス即死を防ぎ、EPIPE として返すようにする。
/// 子プロセス側では fork 後の execve 前に SIG_DFL へ復元する。
pub(super) fn ensure_sigpipe_ignored() {
    if SIGPIPE_STATE.load(Ordering::Acquire) == 2 {
        return;
    }
    if SIGPIPE_STATE
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        unsafe {
            ffi::signal(SIGPIPE, SIG_IGN);
        }
        SIGPIPE_STATE.store(2, Ordering::Release);
    } else {
        while SIGPIPE_STATE.load(Ordering::Acquire) != 2 {
            core::hint::spin_loop();
        }
    }
}

// ========================================================================
// 公開ラッパー型 (RawPipeReader / RawPipeWriter / WaitCancel / RawProcess)
// ========================================================================

pub struct RawPipeReader {
    pub(super) fd: OwnedFd,
}

// 所有する OS ファイルディスクリプタに対する read はカーネルにより同期され、Send/Sync を満たす。
unsafe impl Send for RawPipeReader {}
unsafe impl Sync for RawPipeReader {}

impl RawPipeReader {
    pub(super) const fn from_fd(fd: OwnedFd) -> Self {
        Self { fd }
    }

    pub fn read(&self, buf: &mut [u8]) -> Result<usize, u32> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(MAX_IO_CHUNK);
        loop {
            let n = unsafe { ffi::read(self.fd.as_raw(), buf.as_mut_ptr().cast(), len) };
            if n < 0 {
                if last_errno() == EINTR {
                    continue;
                }
                return Err(last_error());
            }
            return usize::try_from(n).map_err(|_| EIO);
        }
    }
}

pub struct RawPipeWriter {
    pub(super) fd: OwnedFd,
}

// 所有する OS ファイルディスクリプタに対する write はカーネルにより同期され、Send/Sync を満たす。
unsafe impl Send for RawPipeWriter {}
unsafe impl Sync for RawPipeWriter {}

impl RawPipeWriter {
    pub(super) const fn from_fd(fd: OwnedFd) -> Self {
        Self { fd }
    }

    pub fn write(&self, buf: &[u8]) -> Result<usize, u32> {
        if buf.is_empty() {
            return Ok(0);
        }
        ensure_sigpipe_ignored();
        let len = buf.len().min(MAX_IO_CHUNK);
        loop {
            let n = unsafe { ffi::write(self.fd.as_raw(), buf.as_ptr().cast(), len) };
            if n < 0 {
                if last_errno() == EINTR {
                    continue;
                }
                return Err(last_error());
            }
            return usize::try_from(n).map_err(|_| EIO);
        }
    }

    pub fn flush(&self) -> Result<(), u32> {
        // 匿名パイプ書き込みはカーネルバッファへ直接渡るため追加フラッシュは不要
        Ok(())
    }
}

/// `poll` を即座に中断させるための非ブロック `eventfd` 通知機構
pub struct WaitCancel {
    efd: OwnedFd,
}

// 独立した eventfd ハンドルへの単調な書き込み通知のみを行うため、スレッド間で安全に共有できる。
unsafe impl Send for WaitCancel {}
unsafe impl Sync for WaitCancel {}

impl WaitCancel {
    pub fn new() -> Result<Self, u32> {
        let fd = unsafe { ffi::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
        if fd < 0 {
            Err(last_error())
        } else {
            Ok(Self { efd: OwnedFd(fd) })
        }
    }

    pub fn cancel(&self) {
        let val = 1u64.to_ne_bytes();
        let _ = unsafe { ffi::write(self.efd.as_raw(), val.as_ptr().cast(), val.len()) };
    }
}

pub struct RawProcess {
    pid: i32,
    pidfd: OwnedFd,
    exit_code: crate::Mutex<Option<u32>>,
}

// exit_code は Mutex で保護され、pid は不変、pidfd は Drop まで不変のため Send/Sync を満たす。
unsafe impl Send for RawProcess {}
unsafe impl Sync for RawProcess {}

fn decode_wait_status(status: i32) -> u32 {
    let sig = status & 0x7F;
    if sig == 0 {
        ((status >> 8) & 0xFF) as u32
    } else if (((sig + 1) as i8) >> 1) > 0 {
        128u32.saturating_add(sig as u32)
    } else {
        1
    }
}

fn open_pidfd(pid: i32) -> OwnedFd {
    let fd = unsafe { ffi::syscall(SYS_PIDFD_OPEN, pid as c_long, 0 as c_long) };
    if fd >= 0 {
        OwnedFd(fd as i32)
    } else {
        OwnedFd(-1)
    }
}

fn poll_until(fds: &mut [PollFd], timeout_ms: i32) -> Result<i32, u32> {
    let start_ns = if timeout_ms > 0 {
        crate::now_nanos()
    } else {
        0
    };
    let total_ns = (timeout_ms.max(0) as u64).saturating_mul(1_000_000);

    loop {
        let remaining_ms = if timeout_ms < 0 {
            -1
        } else if timeout_ms == 0 {
            0
        } else {
            let elapsed = crate::now_nanos().saturating_sub(start_ns);
            if elapsed >= total_ns {
                return Ok(0);
            }
            let rem_ms = total_ns.saturating_sub(elapsed).div_ceil(1_000_000);
            i32::try_from(rem_ms).unwrap_or(i32::MAX)
        };

        let rc = unsafe { ffi::poll(fds.as_mut_ptr(), fds.len(), remaining_ms) };
        if rc < 0 {
            if last_errno() == EINTR {
                continue;
            }
            return Err(last_error());
        }
        return Ok(rc);
    }
}

impl RawProcess {
    pub(super) fn from_pid(pid: i32) -> Self {
        Self {
            pid,
            pidfd: open_pidfd(pid),
            exit_code: crate::Mutex::new(None),
        }
    }

    pub const fn id(&self) -> u32 {
        if self.pid > 0 { self.pid as u32 } else { 0 }
    }

    fn waitpid_retry(&self, options: i32) -> Result<Option<u32>, u32> {
        let mut status: i32 = 0;
        loop {
            let rc = unsafe { ffi::waitpid(self.pid, &mut status, options) };
            if rc < 0 {
                if last_errno() == EINTR {
                    continue;
                }
                return Err(last_error());
            }
            if rc == 0 {
                return Ok(None);
            }
            return Ok(Some(decode_wait_status(status)));
        }
    }

    pub fn try_wait(&self) -> Result<Option<u32>, u32> {
        let mut guard = self.exit_code.lock();
        if let Some(code) = *guard {
            return Ok(Some(code));
        }
        let res = self.waitpid_retry(WNOHANG)?;
        if let Some(code) = res {
            *guard = Some(code);
        }
        Ok(res)
    }

    fn reap_ready(&self) -> Result<u32, u32> {
        let mut guard = self.exit_code.lock();
        if let Some(code) = *guard {
            return Ok(code);
        }
        let code = self.waitpid_retry(0)?.ok_or(EIO)?;
        *guard = Some(code);
        Ok(code)
    }

    pub fn wait_timeout_ms(&self, millis: u32) -> Result<Option<u32>, u32> {
        if let Some(code) = self.try_wait()? {
            return Ok(Some(code));
        }
        if millis == 0 {
            return Ok(None);
        }

        let start_ns = crate::now_nanos();
        let total_ns = (millis as u64).saturating_mul(1_000_000);

        if self.pidfd.as_raw() >= 0 {
            loop {
                let elapsed = crate::now_nanos().saturating_sub(start_ns);
                if elapsed >= total_ns {
                    return self.try_wait();
                }
                let rem_ms = total_ns
                    .saturating_sub(elapsed)
                    .div_ceil(1_000_000)
                    .min(i32::MAX as u64) as i32;
                let mut pfd = [PollFd {
                    fd: self.pidfd.as_raw(),
                    events: POLLIN,
                    revents: 0,
                }];
                let rc = poll_until(&mut pfd, rem_ms)?;
                if rc == 0 {
                    continue;
                }
                let [ready] = pfd;
                if (ready.revents & POLLNVAL) != 0 {
                    return Err(EIO);
                }
                if (ready.revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
                    return self.reap_ready().map(Some);
                }
            }
        } else {
            loop {
                if let Some(code) = self.try_wait()? {
                    return Ok(Some(code));
                }
                let elapsed = crate::now_nanos().saturating_sub(start_ns);
                if elapsed >= total_ns {
                    return self.try_wait();
                }
                let rem_ms = total_ns.saturating_sub(elapsed).div_ceil(1_000_000);
                let step = u32::try_from(rem_ms.min(2)).unwrap_or(2);
                crate::sleep_ms(step);
            }
        }
    }

    pub fn wait_infinite(&self) -> Result<u32, u32> {
        if let Some(code) = self.try_wait()? {
            return Ok(code);
        }

        if self.pidfd.as_raw() >= 0 {
            let mut pfd = [PollFd {
                fd: self.pidfd.as_raw(),
                events: POLLIN,
                revents: 0,
            }];
            let _ = poll_until(&mut pfd, -1)?;
            let [ready] = pfd;
            if (ready.revents & POLLNVAL) != 0 {
                return Err(EIO);
            }
            self.reap_ready()
        } else {
            loop {
                if let Some(code) = self.try_wait()? {
                    return Ok(code);
                }
                crate::sleep_ms(2);
            }
        }
    }

    pub fn wait_cancellable(&self, cancel: &WaitCancel) -> Result<Option<u32>, u32> {
        if let Some(code) = self.try_wait()? {
            return Ok(Some(code));
        }

        if self.pidfd.as_raw() >= 0 {
            let mut fds = [
                PollFd {
                    fd: self.pidfd.as_raw(),
                    events: POLLIN,
                    revents: 0,
                },
                PollFd {
                    fd: cancel.efd.as_raw(),
                    events: POLLIN,
                    revents: 0,
                },
            ];
            let _ = poll_until(&mut fds, -1)?;
            let [proc_pfd, cancel_pfd] = fds;
            if (proc_pfd.revents & POLLNVAL) != 0 || (cancel_pfd.revents & POLLNVAL) != 0 {
                return Err(EIO);
            }
            if (proc_pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
                return self.reap_ready().map(Some);
            }
            if (cancel_pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
                return Ok(None);
            }
            self.try_wait()
        } else {
            loop {
                if let Some(code) = self.try_wait()? {
                    return Ok(Some(code));
                }
                let mut fds = [PollFd {
                    fd: cancel.efd.as_raw(),
                    events: POLLIN,
                    revents: 0,
                }];
                let rc = poll_until(&mut fds, 2)?;
                if rc > 0 {
                    let [cancel_pfd] = fds;
                    if (cancel_pfd.revents & POLLNVAL) != 0 {
                        return Err(EIO);
                    }
                    if (cancel_pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
                        return Ok(None);
                    }
                }
            }
        }
    }

    pub fn kill(&self) -> Result<(), u32> {
        let kill_err = {
            let guard = self.exit_code.lock();
            if guard.is_some() {
                return Ok(());
            }
            let rc = unsafe { ffi::kill(self.pid, SIGKILL) };
            if rc == 0 {
                return Ok(());
            }
            last_errno()
        };

        if kill_err == ESRCH {
            let _ = self.try_wait();
            Ok(())
        } else {
            Err(if kill_err > 0 { kill_err as u32 } else { EIO })
        }
    }
}

// ========================================================================
// 文字コード変換 (iconv)
// ========================================================================

pub fn console_code_page() -> u32 {
    CP_UTF8
}

fn open_iconv_for_code_page(code_page: u32) -> Result<IconvDesc, u32> {
    let to_utf8 = b"UTF-8\0";
    let static_candidates: &[&[u8]] = match code_page {
        932 => &[b"CP932\0", b"SHIFT_JIS\0", b"SJIS\0"],
        20127 => &[b"ASCII\0", b"US-ASCII\0"],
        28591 => &[b"ISO-8859-1\0", b"LATIN1\0"],
        28592 => &[b"ISO-8859-2\0"],
        28605 => &[b"ISO-8859-15\0"],
        50220 => &[b"ISO-2022-JP\0"],
        51932 => &[b"EUC-JP\0"],
        54936 => &[b"GB18030\0"],
        _ => &[],
    };

    for &name in static_candidates {
        if let Some(cd) = IconvDesc::open(to_utf8, name) {
            return Ok(cd);
        }
    }

    let cp_name = format!("CP{code_page}\0");
    if let Some(cd) = IconvDesc::open(to_utf8, cp_name.as_bytes()) {
        return Ok(cd);
    }

    let win_name = format!("WINDOWS-{code_page}\0");
    if let Some(cd) = IconvDesc::open(to_utf8, win_name.as_bytes()) {
        return Ok(cd);
    }

    Err(EINVAL as u32)
}

fn append_utf8_chunk(out: &mut String, chunk: &[u8], out_left: usize) -> Result<(), u32> {
    let written = chunk.len().saturating_sub(out_left);
    if let Some(slice) = chunk.get(..written)
        && !slice.is_empty()
    {
        let text = core::str::from_utf8(slice).map_err(|_| EILSEQ as u32)?;
        out.push_str(text);
    }
    Ok(())
}

pub fn decode_code_page(code_page: u32, bytes: &[u8], strict: bool) -> Result<String, u32> {
    if bytes.is_empty() {
        return Ok(String::new());
    }
    if code_page == CP_UTF8 {
        return if strict {
            core::str::from_utf8(bytes)
                .map(String::from)
                .map_err(|_| EILSEQ as u32)
        } else {
            Ok(String::from_utf8_lossy(bytes).into_owned())
        };
    }

    let cd = open_iconv_for_code_page(code_page)?;
    let mut out = String::with_capacity(bytes.len());
    let mut in_ptr = bytes.as_ptr();
    let mut in_left = bytes.len();
    let mut chunk = [0u8; 1024];

    while in_left > 0 {
        let mut out_ptr = chunk.as_mut_ptr();
        let mut out_left = chunk.len();
        let res =
            unsafe { ffi::iconv(cd.0, &mut in_ptr, &mut in_left, &mut out_ptr, &mut out_left) };
        append_utf8_chunk(&mut out, &chunk, out_left)?;

        if res == usize::MAX {
            let err = last_errno();
            if err == E2BIG {
                continue;
            }
            if err == EILSEQ || err == EINVAL {
                if strict {
                    return Err(EILSEQ as u32);
                }
                out.push('\u{FFFD}');
                // 不正バイトを 1 バイト読み飛ばして iconv のシフト状態を初期化する
                unsafe {
                    in_ptr = in_ptr.add(1);
                }
                in_left = in_left.saturating_sub(1);
                let mut flush_ptr = chunk.as_mut_ptr();
                let mut flush_left = chunk.len();
                let _ = unsafe {
                    ffi::iconv(
                        cd.0,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                        &mut flush_ptr,
                        &mut flush_left,
                    )
                };
                continue;
            }
            return Err(if err > 0 { err as u32 } else { EIO });
        }
    }

    // 末尾のシフト状態や保留文字をフラッシュする
    loop {
        let mut out_ptr = chunk.as_mut_ptr();
        let mut out_left = chunk.len();
        let res = unsafe {
            ffi::iconv(
                cd.0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &mut out_ptr,
                &mut out_left,
            )
        };
        append_utf8_chunk(&mut out, &chunk, out_left)?;
        if res == usize::MAX {
            let err = last_errno();
            if err == E2BIG {
                continue;
            }
            if strict {
                return Err(EILSEQ as u32);
            }
        }
        break;
    }

    Ok(out)
}

mod diag;
mod spawn;
pub use diag::{current_resource_usage, is_running};
pub use spawn::spawn;
