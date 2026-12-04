/// コマンドライン文字列 (UTF-16) を Windows 標準規則で引数配列へ分割します。
pub fn parse_command_line_utf16(cmd: &[u16]) -> alloc::vec::Vec<alloc::string::String> {
    use alloc::string::String;
    use alloc::vec::Vec;

    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    const SPACE: u16 = b' ' as u16;
    const TAB: u16 = b'\t' as u16;

    let mut out = Vec::new();
    if cmd.is_empty() {
        return out;
    }

    let mut i = 0usize;
    // 1. 先頭の実行ファイル名 (argv[0])
    let mut arg0 = Vec::new();
    let mut in_quotes = false;
    while let Some(&c) = cmd.get(i) {
        if c == QUOTE {
            in_quotes = !in_quotes;
            i = i.saturating_add(1);
        } else if !in_quotes && (c == SPACE || c == TAB) {
            break;
        } else {
            arg0.push(c);
            i = i.saturating_add(1);
        }
    }
    out.push(String::from_utf16_lossy(&arg0));

    // 2. 2番目以降の引数 (argv[1..])
    loop {
        while let Some(&c) = cmd.get(i) {
            if c == SPACE || c == TAB {
                i = i.saturating_add(1);
            } else {
                break;
            }
        }
        if i >= cmd.len() {
            break;
        }

        let mut cur = Vec::new();
        let mut in_q = false;
        while i < cmd.len() {
            let mut backslashes = 0usize;
            while cmd.get(i) == Some(&BACKSLASH) {
                backslashes = backslashes.saturating_add(1);
                i = i.saturating_add(1);
            }

            if cmd.get(i) == Some(&QUOTE) {
                for _ in 0..(backslashes / 2) {
                    cur.push(BACKSLASH);
                }
                if backslashes.is_multiple_of(2) {
                    if in_q && cmd.get(i.saturating_add(1)) == Some(&QUOTE) {
                        cur.push(QUOTE);
                        i = i.saturating_add(2);
                    } else {
                        in_q = !in_q;
                        i = i.saturating_add(1);
                    }
                } else {
                    cur.push(QUOTE);
                    i = i.saturating_add(1);
                }
            } else {
                for _ in 0..backslashes {
                    cur.push(BACKSLASH);
                }
                let Some(&ch) = cmd.get(i) else {
                    break;
                };
                if !in_q && (ch == SPACE || ch == TAB) {
                    break;
                }
                cur.push(ch);
                i = i.saturating_add(1);
            }
        }
        out.push(String::from_utf16_lossy(&cur));
    }

    out
}

#[cfg(target_os = "windows")]
mod windows {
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
        fn GetSystemInfo(lpSystemInfo: *mut SYSTEM_INFO);
        fn GetComputerNameW(lpBuffer: *mut u16, nSize: *mut u32) -> i32;

        // 標準入力バッファ保護用 SRWLOCK
        fn AcquireSRWLockExclusive(SRWLock: *mut SRWLOCK);
        fn ReleaseSRWLockExclusive(SRWLock: *mut SRWLOCK);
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
                rest = &rest[written as usize..];
            }
            Ok(())
        } else {
            let mut rest = text.as_bytes();
            while !rest.is_empty() {
                let n = write_std_bytes(kind, rest)?;
                if n == 0 {
                    break;
                }
                rest = &rest[n..];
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
            if read_chars == 0 || wbuf[0] == 0x1A {
                return Ok(0);
            }
            let decoded = String::from_utf16_lossy(&wbuf[..read_chars as usize]);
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
            state.buf.extend_from_slice(&chunk[..read_bytes as usize]);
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
        out[..amt].copy_from_slice(&state.buf[state.pos..state.pos + amt]);
        state.pos += amt;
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
                let rest = &state.buf[state.pos..];
                if let Some(nl_idx) = rest.iter().position(|&b| b == b'\n') {
                    line.extend_from_slice(&rest[..nl_idx]);
                    state.pos += nl_idx + 1;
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
            let len =
                unsafe { GetEnvironmentVariableW(name_w.as_ptr(), buf.as_mut_ptr(), required) };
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
                {
                    let key = String::from_utf16_lossy(&entry[..eq_pos]);
                    let val = String::from_utf16_lossy(&entry[eq_pos + 1..]);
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
            Ok(String::from_utf16_lossy(&buf[..size as usize]))
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use crate::fs::{FileOpenMode, RawFile};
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

    const EINTR: i32 = 4;
    const EIO: u32 = 5;
    const EBADF: i32 = 9;
    const EINVAL: u32 = 22;
    const EROFS: i32 = 30;
    const ERANGE: i32 = 34;

    const SC_NPROCESSORS_ONLN: i32 = 84;
    const MAX_IO_CHUNK: usize = 0x7FFF_F000;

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
            pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
            pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
            pub fn fsync(fd: i32) -> i32;
            pub fn getenv(name: *const u8) -> *const u8;
            pub fn setenv(name: *const u8, value: *const u8, overwrite: i32) -> i32;
            pub fn unsetenv(name: *const u8) -> i32;
            pub fn getcwd(buf: *mut u8, size: usize) -> *mut u8;
            pub fn chdir(path: *const u8) -> i32;
            pub fn readlink(pathname: *const u8, buf: *mut u8, bufsiz: usize) -> isize;
            pub fn getpid() -> i32;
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

    pub fn args() -> Vec<String> {
        let Ok(file) = RawFile::open("/proc/self/cmdline", FileOpenMode::Read) else {
            return Vec::new();
        };
        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(chunk) = buf.get(..n) {
                        data.extend_from_slice(chunk);
                    }
                }
                Err(_) => return Vec::new(),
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
}

#[cfg(target_os = "windows")]
pub use windows::{
    NEW_LINE, args, command_line, current_dir, current_exe, flush_stderr, flush_stdout, get_var,
    machine_name, process_id, processor_count, read_stdin, read_stdin_line, remove_var,
    set_current_dir, set_var, vars, write_stderr_bytes, write_stderr_str, write_stdout_bytes,
    write_stdout_str,
};

#[cfg(target_os = "linux")]
pub use linux::{
    NEW_LINE, args, command_line, current_dir, current_exe, flush_stderr, flush_stdout, get_var,
    machine_name, process_id, processor_count, read_stdin, read_stdin_line, remove_var,
    set_current_dir, set_var, vars, write_stderr_bytes, write_stderr_str, write_stdout_bytes,
    write_stdout_str,
};
