use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::c_void;

pub const NEW_LINE: &'static str = "\r\n";

type Handle = *mut c_void;

const STD_INPUT_HANDLE: u32 = -10i32 as u32;
const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const STD_ERROR_HANDLE: u32 = -12i32 as u32;

const ERROR_HANDLE_EOF: u32 = 38;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_BROKEN_PIPE: u32 = 109;

#[repr(C)]
#[allow(dead_code)]
struct SRWLOCK {
    ptr: *mut c_void,
}

#[repr(C)]
#[allow(dead_code)]
struct SYSTEM_INFO {
    wProcessorArchitecture: u16,
    wReserved: u16,
    dwPageSize: u32,
    lpMinimumApplicationAddress: *mut c_void,
    lpMaximumApplicationAddress: *mut c_void,
    dwActiveProcessorMask: usize,
    dwNumberOfProcessors: u32,
    dwProcessorType: u32,
    dwAllocationGranularity: u32,
    wProcessorLevel: u16,
    wProcessorRevision: u16,
}

#[repr(C)]
struct TOKEN_ELEVATION {
    TokenIsElevated: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
    fn SetLastError(dwErrCode: u32);

    // 標準入出力・コンソール API
    fn GetStdHandle(nStdHandle: u32) -> Handle;
    fn GetConsoleMode(hConsoleHandle: Handle, lpMode: *mut u32) -> i32;
    fn ReadConsoleW(
        hConsoleInput: Handle,
        lpBuffer: *mut u16,
        nNumberOfCharsToRead: u32,
        lpNumberOfCharsRead: *mut u32,
        pInputControl: *mut c_void,
    ) -> i32;
    fn WriteConsoleW(
        hConsoleOutput: Handle,
        lpBuffer: *const u16,
        nNumberOfCharsToWrite: u32,
        lpNumberOfCharsWritten: *mut u32,
        lpReserved: *mut c_void,
    ) -> i32;
    fn ReadFile(
        hFile: Handle,
        lpBuffer: *mut u8,
        nNumberOfBytesToRead: u32,
        lpNumberOfBytesRead: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> i32;
    fn WriteFile(
        hFile: Handle,
        lpBuffer: *const u8,
        nNumberOfBytesToWrite: u32,
        lpNumberOfBytesWritten: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> i32;
    fn FlushFileBuffers(hFile: Handle) -> i32;

    // コマンドライン・環境変数・ディレクトリ・システム情報 API
    fn GetCommandLineW() -> *const u16;
    fn GetEnvironmentVariableW(lpName: *const u16, lpBuffer: *mut u16, nSize: u32) -> u32;
    fn SetEnvironmentVariableW(lpName: *const u16, lpValue: *const u16) -> i32;
    fn GetEnvironmentStringsW() -> *mut u16;
    fn FreeEnvironmentStringsW(lpszEnvironmentBlock: *mut u16) -> i32;
    fn GetCurrentDirectoryW(nBufferLength: u32, lpBuffer: *mut u16) -> u32;
    fn SetCurrentDirectoryW(lpPathName: *const u16) -> i32;
    fn GetModuleFileNameW(hModule: Handle, lpFilename: *mut u16, nSize: u32) -> u32;
    fn GetCurrentProcessId() -> u32;
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(hObject: Handle) -> i32;
    fn GetTickCount64() -> u64;
    fn GetSystemInfo(lpSystemInfo: *mut SYSTEM_INFO);
    fn GetComputerNameW(lpBuffer: *mut u16, nSize: *mut u32) -> i32;

    // 標準入力バッファ保護用 SRWLOCK
    fn AcquireSRWLockExclusive(SRWLock: *mut SRWLOCK);
    fn ReleaseSRWLockExclusive(SRWLock: *mut SRWLOCK);
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(ProcessHandle: Handle, DesiredAccess: u32, TokenHandle: *mut Handle)
    -> i32;
    fn GetTokenInformation(
        TokenHandle: Handle,
        TokenInformationClass: u32,
        TokenInformation: *mut c_void,
        TokenInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;
}

fn to_wide_null(s: &str) -> Result<Vec<u16>, u32> {
    if s.as_bytes().contains(&0) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

fn get_std_handle(kind: u32) -> Result<Option<Handle>, u32> {
    unsafe {
        let h = GetStdHandle(kind);
        if h == (-1isize as Handle) {
            Err(GetLastError())
        } else if h.is_null() {
            Ok(None)
        } else {
            Ok(Some(h))
        }
    }
}

fn is_console_handle(handle: Handle) -> bool {
    let mut mode: u32 = 0;
    unsafe { GetConsoleMode(handle, &mut mode) != 0 }
}

// ========================================================================
// 標準出力・標準エラー出力
// ========================================================================

fn write_std_bytes(kind: u32, bytes: &[u8]) -> Result<usize, u32> {
    if bytes.is_empty() {
        return Ok(0);
    }
    let Some(handle) = get_std_handle(kind)? else {
        return Ok(bytes.len());
    };
    let chunk_len = bytes.len().min(u32::MAX as usize) as u32;
    let mut written: u32 = 0;
    let ok = unsafe {
        WriteFile(
            handle,
            bytes.as_ptr(),
            chunk_len,
            &mut written,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(written as usize)
    }
}

fn write_std_str(kind: u32, text: &str) -> Result<(), u32> {
    if text.is_empty() {
        return Ok(());
    }
    let Some(handle) = get_std_handle(kind)? else {
        return Ok(());
    };
    if is_console_handle(handle) {
        let wide: Vec<u16> = text.encode_utf16().collect();
        let mut rest = wide.as_slice();
        while !rest.is_empty() {
            let chunk_len = rest.len().min(32_768) as u32;
            let mut written: u32 = 0;
            let ok = unsafe {
                WriteConsoleW(
                    handle,
                    rest.as_ptr(),
                    chunk_len,
                    &mut written,
                    core::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(unsafe { GetLastError() });
            }
            if written == 0 {
                break;
            }
            let Some(next) = rest.get(written as usize..) else {
                break;
            };
            rest = next;
        }
        Ok(())
    } else {
        let mut rest = text.as_bytes();
        while !rest.is_empty() {
            let n = write_std_bytes(kind, rest)?;
            if n == 0 {
                break;
            }
            let Some(next) = rest.get(n..) else {
                break;
            };
            rest = next;
        }
        Ok(())
    }
}

fn flush_std_handle(kind: u32) -> Result<(), u32> {
    let Some(handle) = get_std_handle(kind)? else {
        return Ok(());
    };
    if is_console_handle(handle) {
        return Ok(());
    }
    let ok = unsafe { FlushFileBuffers(handle) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        // NUL デバイスやフラッシュ非対応パイプに対するエラーは無視して正常扱いとする
        if matches!(err, 1 | 5 | 6) {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

pub fn write_stdout_bytes(bytes: &[u8]) -> Result<usize, u32> {
    write_std_bytes(STD_OUTPUT_HANDLE, bytes)
}

pub fn write_stdout_str(text: &str) -> Result<(), u32> {
    write_std_str(STD_OUTPUT_HANDLE, text)
}

pub fn flush_stdout() -> Result<(), u32> {
    flush_std_handle(STD_OUTPUT_HANDLE)
}

pub fn write_stderr_bytes(bytes: &[u8]) -> Result<usize, u32> {
    write_std_bytes(STD_ERROR_HANDLE, bytes)
}

pub fn write_stderr_str(text: &str) -> Result<(), u32> {
    write_std_str(STD_ERROR_HANDLE, text)
}

pub fn flush_stderr() -> Result<(), u32> {
    flush_std_handle(STD_ERROR_HANDLE)
}

// ========================================================================
// 標準入力（パイプ一括受信時の行跨ぎを取りこぼさない共有バッファ付き）
// ========================================================================

struct StdinState {
    buf: Vec<u8>,
    pos: usize,
}

struct GlobalStdin {
    lock: UnsafeCell<SRWLOCK>,
    state: UnsafeCell<StdinState>,
}

unsafe impl Sync for GlobalStdin {}

static GLOBAL_STDIN: GlobalStdin = GlobalStdin {
    lock: UnsafeCell::new(SRWLOCK {
        ptr: core::ptr::null_mut(),
    }),
    state: UnsafeCell::new(StdinState {
        buf: Vec::new(),
        pos: 0,
    }),
};

struct StdinGuard;

impl StdinGuard {
    fn acquire() -> Self {
        unsafe {
            AcquireSRWLockExclusive(GLOBAL_STDIN.lock.get());
        }
        Self
    }

    fn state_mut(&mut self) -> &mut StdinState {
        unsafe { &mut *GLOBAL_STDIN.state.get() }
    }
}

impl Drop for StdinGuard {
    fn drop(&mut self) {
        unsafe {
            ReleaseSRWLockExclusive(GLOBAL_STDIN.lock.get());
        }
    }
}

fn fill_stdin_buf(state: &mut StdinState) -> Result<usize, u32> {
    if state.pos < state.buf.len() {
        return Ok(state.buf.len() - state.pos);
    }
    state.buf.clear();
    state.pos = 0;

    let Some(handle) = get_std_handle(STD_INPUT_HANDLE)? else {
        return Ok(0);
    };

    if is_console_handle(handle) {
        let mut wbuf = [0u16; 1024];
        let mut read_chars: u32 = 0;
        let ok = unsafe {
            ReadConsoleW(
                handle,
                wbuf.as_mut_ptr(),
                wbuf.len() as u32,
                &mut read_chars,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(unsafe { GetLastError() });
        }
        let Some(units) = wbuf.get(..read_chars as usize) else {
            return Err(ERROR_INVALID_PARAMETER);
        };
        if units.is_empty() || units.first() == Some(&0x1A) {
            return Ok(0);
        }
        let decoded = String::from_utf16_lossy(units);
        state.buf.extend_from_slice(decoded.as_bytes());
        Ok(state.buf.len())
    } else {
        let mut chunk = [0u8; 4096];
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            ReadFile(
                handle,
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                &mut read_bytes,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF {
                return Ok(0);
            }
            return Err(err);
        }
        if read_bytes == 0 {
            return Ok(0);
        }
        let Some(received) = chunk.get(..read_bytes as usize) else {
            return Err(ERROR_INVALID_PARAMETER);
        };
        state.buf.extend_from_slice(received);
        Ok(state.buf.len())
    }
}

pub fn read_stdin(out: &mut [u8]) -> Result<usize, u32> {
    if out.is_empty() {
        return Ok(0);
    }
    let mut guard = StdinGuard::acquire();
    let state = guard.state_mut();
    let available = fill_stdin_buf(state)?;
    if available == 0 {
        return Ok(0);
    }
    let amt = out.len().min(available);
    let end = state.pos.saturating_add(amt);
    let (Some(src), Some(dst)) = (state.buf.get(state.pos..end), out.get_mut(..amt)) else {
        return Err(ERROR_INVALID_PARAMETER);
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
    let mut guard = StdinGuard::acquire();
    let state = guard.state_mut();
    let mut line = Vec::new();
    loop {
        if state.pos < state.buf.len() {
            let Some(rest) = state.buf.get(state.pos..) else {
                return Err(ERROR_INVALID_PARAMETER);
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

        let n = fill_stdin_buf(state)?;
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

fn command_line_utf16() -> Vec<u16> {
    unsafe {
        let ptr = GetCommandLineW();
        if ptr.is_null() {
            return Vec::new();
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        core::slice::from_raw_parts(ptr, len).to_vec()
    }
}

pub fn command_line() -> String {
    let units = command_line_utf16();
    String::from_utf16_lossy(&units)
}

pub fn args() -> Vec<String> {
    let units = command_line_utf16();
    super::parse_command_line_utf16(&units)
}

pub fn get_var(name: &str) -> Option<String> {
    if name.is_empty() || name.contains('=') {
        return None;
    }
    let name_w = to_wide_null(name).ok()?;
    let mut required =
        unsafe { GetEnvironmentVariableW(name_w.as_ptr(), core::ptr::null_mut(), 0) };
    if required == 0 {
        return None;
    }
    if required == 1 {
        return Some(String::new());
    }

    loop {
        let mut buf = vec![0u16; required as usize];
        unsafe {
            SetLastError(0);
        }
        let len = unsafe { GetEnvironmentVariableW(name_w.as_ptr(), buf.as_mut_ptr(), required) };
        if len == 0 {
            let err = unsafe { GetLastError() };
            return if err == 0 { Some(String::new()) } else { None };
        }
        if len < required {
            buf.truncate(len as usize);
            return Some(String::from_utf16_lossy(&buf));
        }
        required = len;
    }
}

pub fn set_var(name: &str, value: &str) -> Result<(), u32> {
    if name.is_empty() || name.contains('=') {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let name_w = to_wide_null(name)?;
    let value_w = to_wide_null(value)?;
    let ok = unsafe { SetEnvironmentVariableW(name_w.as_ptr(), value_w.as_ptr()) };
    if ok == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(())
    }
}

pub fn remove_var(name: &str) -> Result<(), u32> {
    if name.is_empty() || name.contains('=') {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let name_w = to_wide_null(name)?;
    let ok = unsafe { SetEnvironmentVariableW(name_w.as_ptr(), core::ptr::null()) };
    if ok == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(())
    }
}

pub fn vars() -> Vec<(String, String)> {
    let mut result = Vec::new();
    unsafe {
        let block = GetEnvironmentStringsW();
        if block.is_null() {
            return result;
        }
        let mut p = block;
        while *p != 0 {
            let mut len = 0usize;
            while *p.add(len) != 0 {
                len += 1;
            }
            let entry = core::slice::from_raw_parts(p, len);
            // Windows 内部の隠しエントリ（"=C:=..." など先頭が '=' のもの）を除外
            if let Some(eq_pos) = entry.iter().position(|&c| c == b'=' as u16)
                && eq_pos > 0
                && let (Some(key_u), Some(val_u)) =
                    (entry.get(..eq_pos), entry.get(eq_pos.saturating_add(1)..))
            {
                let key = String::from_utf16_lossy(key_u);
                let val = String::from_utf16_lossy(val_u);
                result.push((key, val));
            }
            p = p.add(len + 1);
        }
        FreeEnvironmentStringsW(block);
    }
    result
}

pub fn current_dir() -> Result<String, u32> {
    let mut required = unsafe { GetCurrentDirectoryW(0, core::ptr::null_mut()) };
    if required == 0 {
        return Err(unsafe { GetLastError() });
    }
    loop {
        let mut buf = vec![0u16; required as usize];
        let len = unsafe { GetCurrentDirectoryW(required, buf.as_mut_ptr()) };
        if len == 0 {
            return Err(unsafe { GetLastError() });
        }
        if len < required {
            buf.truncate(len as usize);
            return Ok(String::from_utf16_lossy(&buf));
        }
        required = len;
    }
}

pub fn set_current_dir(path: &str) -> Result<(), u32> {
    let path_w = to_wide_null(path)?;
    let ok = unsafe { SetCurrentDirectoryW(path_w.as_ptr()) };
    if ok == 0 {
        Err(unsafe { GetLastError() })
    } else {
        Ok(())
    }
}

pub fn current_exe() -> Result<String, u32> {
    let mut cap = 260usize;
    loop {
        let mut buf = vec![0u16; cap];
        unsafe {
            SetLastError(0);
        }
        let len =
            unsafe { GetModuleFileNameW(core::ptr::null_mut(), buf.as_mut_ptr(), cap as u32) };
        if len == 0 {
            return Err(unsafe { GetLastError() });
        }
        if (len as usize) < cap {
            buf.truncate(len as usize);
            return Ok(String::from_utf16_lossy(&buf));
        }
        cap = cap.saturating_mul(2);
        if cap > 65_536 {
            return Err(ERROR_INVALID_PARAMETER);
        }
    }
}

pub fn process_id() -> u32 {
    unsafe { GetCurrentProcessId() }
}

pub fn processor_count() -> usize {
    let mut info = core::mem::MaybeUninit::<SYSTEM_INFO>::zeroed();
    unsafe {
        GetSystemInfo(info.as_mut_ptr());
        let info = info.assume_init();
        (info.dwNumberOfProcessors as usize).max(1)
    }
}

pub fn machine_name() -> Result<String, u32> {
    let mut buf = [0u16; 256];
    let mut size = buf.len() as u32;
    let ok = unsafe { GetComputerNameW(buf.as_mut_ptr(), &mut size) };
    if ok == 0 {
        Err(unsafe { GetLastError() })
    } else {
        buf.get(..size as usize)
            .map(String::from_utf16_lossy)
            .ok_or(ERROR_INVALID_PARAMETER)
    }
}

struct TokenHandle(Handle);

impl Drop for TokenHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = core::ptr::null_mut();
        }
    }
}

pub const fn os_name() -> &'static str {
    "windows"
}

pub const fn is_windows() -> bool {
    true
}

pub const fn is_linux() -> bool {
    false
}

pub fn is_privileged_process() -> bool {
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;

    let mut raw_token: Handle = core::ptr::null_mut();
    let ok_open = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
    if ok_open == 0 || raw_token.is_null() {
        return false;
    }
    let token = TokenHandle(raw_token);
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len: u32 = 0;
    let ok_info = unsafe {
        GetTokenInformation(
            token.0,
            TOKEN_ELEVATION_CLASS,
            (&raw mut elev).cast(),
            core::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    ok_info != 0 && elev.TokenIsElevated != 0
}

pub fn uptime_nanos() -> u64 {
    unsafe { GetTickCount64() }.saturating_mul(1_000_000)
}
