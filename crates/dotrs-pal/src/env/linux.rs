use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::{CStr, c_long};
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};

pub const NEW_LINE: &'static str = "\n";

const STDIN_FILENO: i32 = 0;
const STDOUT_FILENO: i32 = 1;
const STDERR_FILENO: i32 = 2;
const O_RDONLY: i32 = 0;
const O_CLOEXEC: i32 = 0o2000000;

const EINTR: i32 = 4;
const EIO: u32 = 5;
const EBADF: i32 = 9;
const EINVAL: u32 = 22;
const EROFS: i32 = 30;
const ERANGE: i32 = 34;

const SC_NPROCESSORS_ONLN: i32 = 84;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_BOOTTIME: i32 = 7;
const MAX_IO_CHUNK: usize = 0x7FFF_F000;

#[repr(C)]
#[derive(Clone, Copy)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

const FUTEX_WAIT_PRIVATE: i32 = 128;
const FUTEX_WAKE_PRIVATE: i32 = 129;

#[cfg(target_arch = "x86_64")]
const SYS_FUTEX: c_long = 202;
#[cfg(target_arch = "aarch64")]
const SYS_FUTEX: c_long = 98;

mod ffi {
    use core::ffi::{c_long, c_void};

    #[link(name = "c")]
    unsafe extern "C" {
        pub static mut environ: *const *const u8;

        pub fn __errno_location() -> *mut i32;
        pub fn open(pathname: *const u8, flags: i32, ...) -> i32;
        pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        pub fn close(fd: i32) -> i32;
        pub fn fsync(fd: i32) -> i32;
        pub fn getenv(name: *const u8) -> *const u8;
        pub fn setenv(name: *const u8, value: *const u8, overwrite: i32) -> i32;
        pub fn unsetenv(name: *const u8) -> i32;
        pub fn getcwd(buf: *mut u8, size: usize) -> *mut u8;
        pub fn chdir(path: *const u8) -> i32;
        pub fn readlink(pathname: *const u8, buf: *mut u8, bufsiz: usize) -> isize;
        pub fn getpid() -> i32;
        pub fn geteuid() -> u32;
        pub fn clock_gettime(clk_id: i32, tp: *mut super::Timespec) -> i32;
        pub fn sysconf(name: i32) -> c_long;
        pub fn gethostname(name: *mut u8, len: usize) -> i32;
        pub fn syscall(num: c_long, ...) -> c_long;
    }
}

fn last_errno() -> i32 {
    let ptr = unsafe { ffi::__errno_location() };
    if ptr.is_null() { 0 } else { unsafe { *ptr } }
}

fn last_error() -> u32 {
    let err = last_errno();
    if err > 0 { err as u32 } else { EIO }
}

fn to_c_str_allow_empty(s: &str) -> Result<Vec<u8>, u32> {
    if s.as_bytes().contains(&0) {
        return Err(EINVAL);
    }
    let mut buf = Vec::with_capacity(s.len().saturating_add(1));
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    Ok(buf)
}

fn to_c_env_name(name: &str) -> Result<Vec<u8>, u32> {
    if name.is_empty() || name.contains('=') || name.as_bytes().contains(&0) {
        return Err(EINVAL);
    }
    let mut buf = Vec::with_capacity(name.len().saturating_add(1));
    buf.extend_from_slice(name.as_bytes());
    buf.push(0);
    Ok(buf)
}

// ========================================================================
// 静的排他ロック（futex ベース・const 初期化対応）
// ========================================================================

fn futex_wait(atom: &AtomicU32, expected: u32) {
    let null = core::ptr::null::<core::ffi::c_void>();
    unsafe {
        ffi::syscall(
            SYS_FUTEX,
            atom.as_ptr(),
            FUTEX_WAIT_PRIVATE,
            expected,
            null,
            null,
            0u32,
        )
    };
}

fn futex_wake(atom: &AtomicU32, count: i32) {
    unsafe {
        ffi::syscall(SYS_FUTEX, atom.as_ptr(), FUTEX_WAKE_PRIVATE, count);
    }
}

struct StaticMutex<T> {
    state: AtomicU32,
    data: UnsafeCell<T>,
}

// futex による排他制御でデータアクセスが直列化されるため Send + Sync を満たす。
unsafe impl<T: Send> Send for StaticMutex<T> {}
unsafe impl<T: Send> Sync for StaticMutex<T> {}

impl<T> StaticMutex<T> {
    const fn new(value: T) -> Self {
        Self {
            state: AtomicU32::new(0),
            data: UnsafeCell::new(value),
        }
    }

    fn lock(&self) -> StaticMutexGuard<'_, T> {
        for _ in 0..64 {
            if self.state.load(Ordering::Relaxed) == 0
                && self
                    .state
                    .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                return StaticMutexGuard { mutex: self };
            }
            core::hint::spin_loop();
        }
        while self.state.swap(2, Ordering::Acquire) != 0 {
            futex_wait(&self.state, 2);
        }
        StaticMutexGuard { mutex: self }
    }
}

struct StaticMutexGuard<'a, T> {
    mutex: &'a StaticMutex<T>,
}

impl<T> Deref for StaticMutexGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> DerefMut for StaticMutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T> Drop for StaticMutexGuard<'_, T> {
    fn drop(&mut self) {
        if self.mutex.state.swap(0, Ordering::Release) == 2 {
            futex_wake(&self.mutex.state, 1);
        }
    }
}

// ========================================================================
// 標準出力・標準エラー出力
// ========================================================================

fn write_fd_bytes(fd: i32, bytes: &[u8]) -> Result<usize, u32> {
    if bytes.is_empty() {
        return Ok(0);
    }
    let len = bytes.len().min(MAX_IO_CHUNK);
    loop {
        let n = unsafe { ffi::write(fd, bytes.as_ptr().cast(), len) };
        if n < 0 {
            if last_errno() == EINTR {
                continue;
            }
            return Err(last_error());
        }
        return usize::try_from(n).map_err(|_| EIO);
    }
}

fn write_fd_str(fd: i32, text: &str) -> Result<(), u32> {
    let mut rest = text.as_bytes();
    while !rest.is_empty() {
        let n = write_fd_bytes(fd, rest)?;
        if n == 0 {
            return Err(EIO);
        }
        let Some(next) = rest.get(n..) else {
            return Err(EIO);
        };
        rest = next;
    }
    Ok(())
}

fn flush_fd(fd: i32) -> Result<(), u32> {
    loop {
        let rc = unsafe { ffi::fsync(fd) };
        if rc == 0 {
            return Ok(());
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        // パイプ・TTY・/dev/null 等に対する fsync 非対応エラーは正常終了として吸収する
        if err == (EINVAL as i32) || err == EROFS || err == EBADF {
            return Ok(());
        }
        return Err(if err > 0 { err as u32 } else { EIO });
    }
}

pub fn write_stdout_bytes(bytes: &[u8]) -> Result<usize, u32> {
    write_fd_bytes(STDOUT_FILENO, bytes)
}

pub fn write_stdout_str(text: &str) -> Result<(), u32> {
    write_fd_str(STDOUT_FILENO, text)
}

pub fn flush_stdout() -> Result<(), u32> {
    flush_fd(STDOUT_FILENO)
}

pub fn write_stderr_bytes(bytes: &[u8]) -> Result<usize, u32> {
    write_fd_bytes(STDERR_FILENO, bytes)
}

pub fn write_stderr_str(text: &str) -> Result<(), u32> {
    write_fd_str(STDERR_FILENO, text)
}

pub fn flush_stderr() -> Result<(), u32> {
    flush_fd(STDERR_FILENO)
}

// ========================================================================
// 標準入力（パイプ一括受信時の行跨ぎを取りこぼさない共有バッファ付き）
// ========================================================================

struct StdinState {
    buf: Vec<u8>,
    pos: usize,
}

static GLOBAL_STDIN: StaticMutex<StdinState> = StaticMutex::new(StdinState {
    buf: Vec::new(),
    pos: 0,
});

fn fill_stdin_buf(state: &mut StdinState) -> Result<usize, u32> {
    if state.pos < state.buf.len() {
        return Ok(state.buf.len().saturating_sub(state.pos));
    }
    state.buf.clear();
    state.pos = 0;

    let mut chunk = [0u8; 4096];
    loop {
        let n = unsafe { ffi::read(STDIN_FILENO, chunk.as_mut_ptr().cast(), chunk.len()) };
        if n < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            if err == EBADF {
                return Ok(0);
            }
            return Err(if err > 0 { err as u32 } else { EIO });
        }
        let Ok(len) = usize::try_from(n) else {
            return Err(EIO);
        };
        if len == 0 {
            return Ok(0);
        }
        let Some(slice) = chunk.get(..len) else {
            return Err(EIO);
        };
        state.buf.extend_from_slice(slice);
        return Ok(state.buf.len());
    }
}

pub fn read_stdin(out: &mut [u8]) -> Result<usize, u32> {
    if out.is_empty() {
        return Ok(0);
    }
    let mut state = GLOBAL_STDIN.lock();
    let available = fill_stdin_buf(&mut state)?;
    if available == 0 {
        return Ok(0);
    }
    let amt = out.len().min(available);
    let end = state.pos.saturating_add(amt);
    let (Some(src), Some(dst)) = (state.buf.get(state.pos..end), out.get_mut(..amt)) else {
        return Err(EIO);
    };
    dst.copy_from_slice(src);
    state.pos = end;
    if state.pos >= state.buf.len() {
        state.buf.clear();
        state.pos = 0;
    }
    Ok(amt)
}

pub fn read_stdin_line() -> Result<Option<Vec<u8>>, u32> {
    let mut state = GLOBAL_STDIN.lock();
    let mut line = Vec::new();
    loop {
        if state.pos < state.buf.len() {
            let Some(rest) = state.buf.get(state.pos..) else {
                return Err(EIO);
            };
            if let Some(nl_idx) = rest.iter().position(|&b| b == b'\n') {
                if let Some(part) = rest.get(..nl_idx) {
                    line.extend_from_slice(part);
                }
                state.pos = state.pos.saturating_add(nl_idx).saturating_add(1);
                if state.pos >= state.buf.len() {
                    state.buf.clear();
                    state.pos = 0;
                }
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some(line));
            }
            line.extend_from_slice(rest);
            state.buf.clear();
            state.pos = 0;
        }

        let n = fill_stdin_buf(&mut state)?;
        if n == 0 {
            if line.is_empty() {
                return Ok(None);
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(Some(line));
        }
    }
}

// ========================================================================
// コマンドライン・環境変数・カレントディレクトリ・システム情報
// ========================================================================

struct ProcFd(i32);

impl Drop for ProcFd {
    fn drop(&mut self) {
        let _ = unsafe { ffi::close(self.0) };
    }
}

pub fn args() -> Vec<String> {
    let fd = loop {
        let raw = unsafe { ffi::open(b"/proc/self/cmdline\0".as_ptr(), O_RDONLY | O_CLOEXEC) };
        if raw >= 0 {
            break ProcFd(raw);
        }
        if last_errno() == EINTR {
            continue;
        }
        return Vec::new();
    };

    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { ffi::read(fd.0, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            if last_errno() == EINTR {
                continue;
            }
            return Vec::new();
        }
        let Ok(len) = usize::try_from(n) else {
            return Vec::new();
        };
        if len == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..len) {
            data.extend_from_slice(chunk);
        }
    }
    let body = data.strip_suffix(&[0]).unwrap_or(&data);
    if body.is_empty() {
        return Vec::new();
    }
    body.split(|&b| b == 0)
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

pub fn command_line() -> String {
    let list = args();
    if list.is_empty() {
        return current_exe().unwrap_or_else(|_| String::from("dotrs"));
    }
    let mut out = String::new();
    for (idx, arg) in list.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let needs_quote =
            arg.is_empty() || arg.contains(' ') || arg.contains('\t') || arg.contains('"');
        if needs_quote {
            out.push('"');
            for ch in arg.chars() {
                if ch == '"' {
                    out.push_str("\\\"");
                } else {
                    out.push(ch);
                }
            }
            out.push('"');
        } else {
            out.push_str(arg);
        }
    }
    if out.is_empty() {
        current_exe().unwrap_or_else(|_| String::from("dotrs"))
    } else {
        out
    }
}

// Linux の getenv / setenv / unsetenv / environ 走査は非スレッド安全のため直列化する。
static ENV_LOCK: StaticMutex<()> = StaticMutex::new(());

pub(crate) fn with_env_lock<R>(f: impl FnOnce() -> R) -> R {
    let _env_guard = ENV_LOCK.lock();
    f()
}

pub fn get_var(name: &str) -> Option<String> {
    let c_name = to_c_env_name(name).ok()?;
    let _env_guard = ENV_LOCK.lock();
    let ptr = unsafe { ffi::getenv(c_name.as_ptr()) };
    if ptr.is_null() {
        return None;
    }
    let c_str = unsafe { CStr::from_ptr(ptr.cast()) };
    Some(String::from_utf8_lossy(c_str.to_bytes()).into_owned())
}

pub fn set_var(name: &str, value: &str) -> Result<(), u32> {
    let c_name = to_c_env_name(name)?;
    let c_val = to_c_str_allow_empty(value)?;
    let _env_guard = ENV_LOCK.lock();
    let rc = unsafe { ffi::setenv(c_name.as_ptr(), c_val.as_ptr(), 1) };
    if rc == 0 { Ok(()) } else { Err(last_error()) }
}

pub fn remove_var(name: &str) -> Result<(), u32> {
    let c_name = to_c_env_name(name)?;
    let _env_guard = ENV_LOCK.lock();
    let rc = unsafe { ffi::unsetenv(c_name.as_ptr()) };
    if rc == 0 { Ok(()) } else { Err(last_error()) }
}

pub fn vars() -> Vec<(String, String)> {
    let _env_guard = ENV_LOCK.lock();
    let mut result = Vec::new();
    let mut env_ptr = unsafe { *(&raw const ffi::environ) };
    if env_ptr.is_null() {
        return result;
    }
    loop {
        let entry_ptr = unsafe { *env_ptr };
        if entry_ptr.is_null() {
            break;
        }
        let c_str = unsafe { CStr::from_ptr(entry_ptr.cast()) };
        let bytes = c_str.to_bytes();
        if let Some(eq_pos) = bytes.iter().position(|&b| b == b'=')
            && eq_pos > 0
            && let (Some(key), Some(val)) =
                (bytes.get(..eq_pos), bytes.get(eq_pos.saturating_add(1)..))
        {
            result.push((
                String::from_utf8_lossy(key).into_owned(),
                String::from_utf8_lossy(val).into_owned(),
            ));
        }
        env_ptr = unsafe { env_ptr.add(1) };
    }
    result
}

pub fn current_dir() -> Result<String, u32> {
    let mut cap = 512usize;
    loop {
        let mut buf = vec![0u8; cap];
        let ptr = unsafe { ffi::getcwd(buf.as_mut_ptr(), cap) };
        if !ptr.is_null() {
            let c_str = unsafe { CStr::from_ptr(buf.as_ptr().cast()) };
            return Ok(String::from_utf8_lossy(c_str.to_bytes()).into_owned());
        }
        let err = last_errno();
        if err == ERANGE {
            let next = cap.saturating_mul(2);
            if next > 65_536 || next == cap {
                return Err(ERANGE as u32);
            }
            cap = next;
            continue;
        }
        return Err(if err > 0 { err as u32 } else { EIO });
    }
}

pub fn set_current_dir(path: &str) -> Result<(), u32> {
    if path.is_empty() {
        return Err(EINVAL);
    }
    let c_path = to_c_str_allow_empty(path)?;
    let rc = unsafe { ffi::chdir(c_path.as_ptr()) };
    if rc == 0 { Ok(()) } else { Err(last_error()) }
}

pub fn current_exe() -> Result<String, u32> {
    let mut cap = 512usize;
    loop {
        let mut buf = vec![0u8; cap];
        let n = unsafe { ffi::readlink(b"/proc/self/exe\0".as_ptr(), buf.as_mut_ptr(), cap) };
        if n < 0 {
            if last_errno() == EINTR {
                continue;
            }
            return Err(last_error());
        }
        let Ok(len) = usize::try_from(n) else {
            return Err(EIO);
        };
        if len < cap {
            buf.truncate(len);
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
        let next = cap.saturating_mul(2);
        if next > 65_536 || next == cap {
            return Err(EINVAL);
        }
        cap = next;
    }
}

pub fn process_id() -> u32 {
    unsafe { ffi::getpid() as u32 }
}

pub fn processor_count() -> usize {
    let n = unsafe { ffi::sysconf(SC_NPROCESSORS_ONLN) };
    usize::try_from(n).unwrap_or(1).max(1)
}

pub fn machine_name() -> Result<String, u32> {
    let mut buf = [0u8; 256];
    let rc = unsafe { ffi::gethostname(buf.as_mut_ptr(), buf.len()) };
    if rc != 0 {
        return Err(last_error());
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let bytes = buf.get(..end).unwrap_or(&[]);
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

pub const fn os_name() -> &'static str {
    "linux"
}

pub const fn is_windows() -> bool {
    false
}

pub const fn is_linux() -> bool {
    true
}

pub fn is_privileged_process() -> bool {
    unsafe { ffi::geteuid() == 0 }
}

pub fn uptime_nanos() -> u64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { ffi::clock_gettime(CLOCK_BOOTTIME, &mut ts) };
    let ok = if rc == 0 {
        true
    } else {
        unsafe { ffi::clock_gettime(CLOCK_MONOTONIC, &mut ts) == 0 }
    };
    if !ok {
        return 0;
    }
    let secs = if ts.tv_sec > 0 { ts.tv_sec as u64 } else { 0 };
    let nanos = if ts.tv_nsec > 0 { ts.tv_nsec as u64 } else { 0 };
    secs.saturating_mul(1_000_000_000).saturating_add(nanos)
}
