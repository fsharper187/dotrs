use super::KeyEvent;
use alloc::vec::Vec;
use core::ffi::{c_ulong, c_void};
use core::mem::size_of;

const STDIN_FILENO: i32 = 0;
const STDOUT_FILENO: i32 = 1;
const STDERR_FILENO: i32 = 2;

const EINTR: i32 = 4;
const EIO: u32 = 5;
const EINVAL: u32 = 22;

const TIOCGWINSZ: c_ulong = 0x5413;
const TCSANOW: i32 = 0;
const POLLIN: i16 = 0x0001;

const VTIME: usize = 5;
const VMIN: usize = 6;

const ICRNL: u32 = 0o0000400;
const IXON: u32 = 0o0002000;
const IXOFF: u32 = 0o0010000;

const ISIG: u32 = 0o0000001;
const ICANON: u32 = 0o0000002;
const ECHO: u32 = 0o0000010;
const ECHOE: u32 = 0o0000020;
const ECHOK: u32 = 0o0000040;
const ECHONL: u32 = 0o0000100;
const IEXTEN: u32 = 0o0100000;

const ESC_FOLLOW_TIMEOUT_MS: i32 = 12;

/// x86_64 / aarch64 の glibc・musl 共通 `struct termios` (60 バイト)
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_line: u8,
    c_cc: [u8; 32],
    c_ispeed: u32,
    c_ospeed: u32,
}

const _: [(); 60] = [(); size_of::<Termios>()];

#[repr(C)]
#[derive(Clone, Copy)]
struct Winsize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

const _: [(); 8] = [(); size_of::<Winsize>()];

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const _: [(); 8] = [(); size_of::<PollFd>()];

mod ffi {
    use super::{PollFd, Termios};
    use core::ffi::{c_ulong, c_void};

    #[link(name = "c")]
    unsafe extern "C" {
        pub fn __errno_location() -> *mut i32;
        pub fn isatty(fd: i32) -> i32;
        pub fn ioctl(fd: i32, request: c_ulong, ...) -> i32;
        pub fn tcgetattr(fd: i32, termios_p: *mut Termios) -> i32;
        pub fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;
        pub fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
        pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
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

struct InputBuffer {
    buf: [u8; 64],
    len: usize,
}

impl InputBuffer {
    const fn new() -> Self {
        Self {
            buf: [0u8; 64],
            len: 0,
        }
    }

    fn as_slice(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    fn clear(&mut self) {
        self.len = 0;
    }

    fn push_bytes(&mut self, src: &[u8]) {
        for &b in src {
            if let Some(slot) = self.buf.get_mut(self.len) {
                *slot = b;
                self.len = self.len.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn consume(&mut self, count: usize) {
        if count == 0 {
            return;
        }
        if count >= self.len {
            self.len = 0;
            return;
        }
        let remaining = self.len.saturating_sub(count);
        for i in 0..remaining {
            let src_idx = i.saturating_add(count);
            let byte = self.buf.get(src_idx).copied().unwrap_or(0);
            if let Some(dst) = self.buf.get_mut(i) {
                *dst = byte;
            }
        }
        self.len = remaining;
    }
}

static INPUT_BUF: crate::Mutex<InputBuffer> = crate::Mutex::new(InputBuffer::new());

/// 標準入力が対話端末（TTY）であるかを返します。
pub fn is_stdin_terminal() -> bool {
    unsafe { ffi::isatty(STDIN_FILENO) == 1 }
}

/// 標準出力が対話端末（TTY）であるかを返します。
pub fn is_stdout_terminal() -> bool {
    unsafe { ffi::isatty(STDOUT_FILENO) == 1 }
}

/// 標準エラー出力が対話端末（TTY）であるかを返します。
pub fn is_stderr_terminal() -> bool {
    unsafe { ffi::isatty(STDERR_FILENO) == 1 }
}

/// 端末の現在サイズ `(cols, rows)` を取得します。端末でない場合は `None` を返します。
pub fn terminal_size() -> Option<(u16, u16)> {
    for fd in [STDOUT_FILENO, STDERR_FILENO, STDIN_FILENO] {
        let mut ws = Winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        if unsafe { ffi::ioctl(fd, TIOCGWINSZ, &mut ws as *mut Winsize) } == 0
            && ws.ws_col > 0
            && ws.ws_row > 0
        {
            return Some((ws.ws_col, ws.ws_row));
        }
    }
    None
}

/// Linux 環境では出力端末が TTY の場合に `Ok(true)`、非 TTY 時に `Ok(false)` を返します。
pub fn enable_virtual_terminal() -> Result<bool, u32> {
    Ok(is_stdout_terminal() || is_stderr_terminal())
}

/// 端末を Raw モードへ移行し、`Drop` 時に元の `Termios` 設定へ自動復元する RAII ガードです。
pub struct RawModeGuard {
    orig: Termios,
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        INPUT_BUF.lock().clear();
        unsafe {
            let _ = ffi::tcsetattr(STDIN_FILENO, TCSANOW, &self.orig);
        }
    }
}

/// 標準入力を Raw モード（非カノニカル・エコー無効・シグナル文字透過）へ切り替えます。
pub fn enable_raw_mode() -> Result<RawModeGuard, u32> {
    if !is_stdin_terminal() {
        return Err(EINVAL);
    }

    let mut orig = core::mem::MaybeUninit::<Termios>::zeroed();
    if unsafe { ffi::tcgetattr(STDIN_FILENO, orig.as_mut_ptr()) } != 0 {
        return Err(last_error());
    }
    let orig = unsafe { orig.assume_init() };

    let mut raw = orig;
    raw.c_lflag &= !(ICANON | ECHO | ECHOE | ECHOK | ECHONL | ISIG | IEXTEN);
    raw.c_iflag &= !(IXON | IXOFF | ICRNL);
    if let Some(vmin) = raw.c_cc.get_mut(VMIN) {
        *vmin = 0;
    }
    if let Some(vtime) = raw.c_cc.get_mut(VTIME) {
        *vtime = 0;
    }

    if unsafe { ffi::tcsetattr(STDIN_FILENO, TCSANOW, &raw) } != 0 {
        return Err(last_error());
    }

    INPUT_BUF.lock().clear();
    Ok(RawModeGuard { orig })
}

fn poll_stdin_once(timeout_ms: i32) -> Result<bool, u32> {
    let mut pfd = PollFd {
        fd: STDIN_FILENO,
        events: POLLIN,
        revents: 0,
    };
    let rc = unsafe { ffi::poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        if last_errno() == EINTR {
            return Ok(false);
        }
        return Err(last_error());
    }
    Ok(rc > 0 && (pfd.revents & POLLIN) != 0)
}

fn read_stdin_into_buf(ibuf: &mut InputBuffer) -> Result<usize, u32> {
    let avail = ibuf.buf.len().saturating_sub(ibuf.len);
    if avail == 0 {
        return Ok(0);
    }
    let mut tmp = [0u8; 64];
    let to_read = avail.min(tmp.len());
    loop {
        let n = unsafe { ffi::read(STDIN_FILENO, tmp.as_mut_ptr().cast::<c_void>(), to_read) };
        if n < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            if err == 11 {
                return Ok(0);
            }
            return Err(if err > 0 { err as u32 } else { EIO });
        }
        let Ok(len) = usize::try_from(n) else {
            return Err(EIO);
        };
        if let Some(slice) = tmp.get(..len) {
            ibuf.push_bytes(slice);
        }
        return Ok(len);
    }
}

fn wait_and_read(
    ibuf: &mut InputBuffer,
    timeout_ms: Option<u32>,
    start_ns: u64,
) -> Result<bool, u32> {
    loop {
        let step_ms: i32 = match timeout_ms {
            None => -1,
            Some(0) => 0,
            Some(total_ms) => {
                let elapsed_ms = crate::now_nanos().saturating_sub(start_ns) / 1_000_000;
                if elapsed_ms >= (total_ms as u64) {
                    return Ok(false);
                }
                let rem = (total_ms as u64).saturating_sub(elapsed_ms);
                rem.min(i32::MAX as u64) as i32
            }
        };

        let mut pfd = PollFd {
            fd: STDIN_FILENO,
            events: POLLIN,
            revents: 0,
        };
        let rc = unsafe { ffi::poll(&mut pfd, 1, step_ms) };
        if rc < 0 {
            if last_errno() == EINTR {
                continue;
            }
            return Err(last_error());
        }
        if rc == 0 {
            return Ok(false);
        }
        let read_len = read_stdin_into_buf(ibuf)?;
        return Ok(read_len > 0);
    }
}

/// 指定タイムアウト（ミリ秒、`None` で無期限）内にキー入力を 1 件読み取ります。
pub fn poll_key(timeout_ms: Option<u32>) -> Result<Option<KeyEvent>, u32> {
    if !is_stdin_terminal() {
        return Err(EINVAL);
    }

    let start_ns = crate::now_nanos();
    let mut ibuf = INPUT_BUF.lock();

    loop {
        if ibuf.len == 0 && !wait_and_read(&mut ibuf, timeout_ms, start_ns)? {
            return Ok(None);
        }

        // 単独 0x1B や分割到着した CSI / UTF-8 後続バイトを 12ms 追従待機する
        let mut follow_attempts = 0u8;
        while follow_attempts < 2
            && ibuf.len < ibuf.buf.len()
            && super::is_incomplete_escape_or_utf8(ibuf.as_slice())
        {
            follow_attempts = follow_attempts.saturating_add(1);
            if !poll_stdin_once(ESC_FOLLOW_TIMEOUT_MS)? {
                break;
            }
            if read_stdin_into_buf(&mut ibuf)? == 0 {
                break;
            }
        }

        if let Some((ev, consumed)) = KeyEvent::parse_ansi_sequence(ibuf.as_slice()) {
            ibuf.consume(consumed);
            return Ok(Some(ev));
        }

        // 解釈不能な不正バイト列の場合は先頭 1 バイトを破棄して継続する
        ibuf.consume(1);
        if timeout_ms == Some(0) {
            return Ok(None);
        }
    }
}

struct EchoSuppressGuard {
    orig: Termios,
}

impl Drop for EchoSuppressGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = ffi::tcsetattr(STDIN_FILENO, TCSANOW, &self.orig);
        }
    }
}

/// 端末入力時はエコーを抑止し、1 行のパスワード入力を読み取ります。
pub fn read_password_line() -> Result<Option<Vec<u8>>, u32> {
    if is_stdin_terminal() {
        let mut orig = core::mem::MaybeUninit::<Termios>::zeroed();
        if unsafe { ffi::tcgetattr(STDIN_FILENO, orig.as_mut_ptr()) } != 0 {
            return Err(last_error());
        }
        let orig = unsafe { orig.assume_init() };

        let mut masked = orig;
        masked.c_lflag &= !(ECHO | ECHONL);
        if unsafe { ffi::tcsetattr(STDIN_FILENO, TCSANOW, &masked) } != 0 {
            return Err(last_error());
        }

        let guard = EchoSuppressGuard { orig };
        let res = crate::env::read_stdin_line();
        drop(guard);
        let _ = crate::env::write_stdout_str(crate::env::NEW_LINE);
        return res;
    }

    crate::env::read_stdin_line()
}
