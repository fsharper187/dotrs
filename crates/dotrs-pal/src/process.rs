use alloc::string::String;

/// 子プロセスの標準入出力接続方式
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StdioMode {
    Inherit,
    Piped,
    Null,
}

/// プロセス起動設定
pub struct ProcessConfig<'a> {
    pub program: &'a str,
    pub args: &'a [String],
    pub raw_args: Option<&'a str>,
    pub working_dir: Option<&'a str>,
    pub env_vars: Option<&'a [(String, String)]>,
    pub stdin: StdioMode,
    pub stdout: StdioMode,
    pub stderr: StdioMode,
    pub create_no_window: bool,
    pub kill_on_parent_exit: bool,
}

/// 起動済みプロセスと取得済みパイプハンドル群
pub struct SpawnedProcess {
    pub process: RawProcess,
    pub stdin: Option<RawPipeWriter>,
    pub stdout: Option<RawPipeReader>,
    pub stderr: Option<RawPipeReader>,
}

#[cfg(target_os = "windows")]
mod windows {
    use super::{ProcessConfig, SpawnedProcess, StdioMode};
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::cell::UnsafeCell;
    use core::cmp::Ordering;
    use core::ffi::c_void;

    type Handle = *mut c_void;

    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;

    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    const DUPLICATE_SAME_ACCESS: u32 = 0x0000_0002;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;

    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const INFINITE: u32 = 0xFFFF_FFFF;

    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_HANDLE_EOF: u32 = 38;
    const ERROR_INVALID_PARAMETER: u32 = 87;
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_INVALID_FLAGS: u32 = 1004;
    const ERROR_NO_UNICODE_TRANSLATION: u32 = 1113;

    const CP_UTF8: u32 = 65001;
    const MB_ERR_INVALID_CHARS: u32 = 0x0000_0008;
    const MAX_IO_CHUNK: usize = 0x7FFF_FFFF;

    const JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    #[allow(dead_code)]
    struct SRWLOCK {
        ptr: *mut c_void,
    }

    #[repr(C)]
    struct SECURITY_ATTRIBUTES {
        nLength: u32,
        lpSecurityDescriptor: *mut c_void,
        bInheritHandle: i32,
    }

    #[repr(C)]
    struct STARTUPINFOW {
        cb: u32,
        lpReserved: *mut u16,
        lpDesktop: *mut u16,
        lpTitle: *mut u16,
        dwX: u32,
        dwY: u32,
        dwXSize: u32,
        dwYSize: u32,
        dwXCountChars: u32,
        dwYCountChars: u32,
        dwFillAttribute: u32,
        dwFlags: u32,
        wShowWindow: u16,
        cbReserved2: u16,
        lpReserved2: *mut u8,
        hStdInput: Handle,
        hStdOutput: Handle,
        hStdError: Handle,
    }

    #[repr(C)]
    struct STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW,
        lpAttributeList: *mut c_void,
    }

    #[repr(C)]
    struct PROCESS_INFORMATION {
        hProcess: Handle,
        hThread: Handle,
        dwProcessId: u32,
        dwThreadId: u32,
    }

    #[repr(C)]
    struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
        PerProcessUserTimeLimit: i64,
        PerJobUserTimeLimit: i64,
        LimitFlags: u32,
        MinimumWorkingSetSize: usize,
        MaximumWorkingSetSize: usize,
        ActiveProcessLimit: u32,
        Affinity: usize,
        PriorityClass: u32,
        SchedulingClass: u32,
    }

    #[repr(C)]
    struct IO_COUNTERS {
        ReadOperationCount: u64,
        WriteOperationCount: u64,
        OtherOperationCount: u64,
        ReadTransferCount: u64,
        WriteTransferCount: u64,
        OtherTransferCount: u64,
    }

    #[repr(C)]
    struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION,
        IoInfo: IO_COUNTERS,
        ProcessMemoryLimit: usize,
        JobMemoryLimit: usize,
        PeakProcessMemoryUsed: usize,
        PeakJobMemoryUsed: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLastError() -> u32;
        fn CloseHandle(hObject: Handle) -> i32;
        fn GetCurrentProcess() -> Handle;
        fn GetStdHandle(nStdHandle: u32) -> Handle;
        fn GetConsoleMode(hConsoleHandle: Handle, lpMode: *mut u32) -> i32;
        fn DuplicateHandle(
            hSourceProcessHandle: Handle,
            hSourceHandle: Handle,
            hTargetProcessHandle: Handle,
            lpTargetHandle: *mut Handle,
            dwDesiredAccess: u32,
            bInheritHandle: i32,
            dwOptions: u32,
        ) -> i32;
        fn CreatePipe(
            hReadPipe: *mut Handle,
            hWritePipe: *mut Handle,
            lpPipeAttributes: *const SECURITY_ATTRIBUTES,
            nSize: u32,
        ) -> i32;
        fn SetHandleInformation(hObject: Handle, dwMask: u32, dwFlags: u32) -> i32;
        fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *mut c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: Handle,
        ) -> Handle;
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

        fn InitializeProcThreadAttributeList(
            lpAttributeList: *mut c_void,
            dwAttributeCount: u32,
            dwFlags: u32,
            lpSize: *mut usize,
        ) -> i32;
        fn UpdateProcThreadAttribute(
            lpAttributeList: *mut c_void,
            dwFlags: u32,
            Attribute: usize,
            lpValue: *mut c_void,
            cbSize: usize,
            lpPreviousValue: *mut c_void,
            lpReturnSize: *mut usize,
        ) -> i32;
        fn DeleteProcThreadAttributeList(lpAttributeList: *mut c_void);

        fn CreateProcessW(
            lpApplicationName: *const u16,
            lpCommandLine: *mut u16,
            lpProcessAttributes: *const SECURITY_ATTRIBUTES,
            lpThreadAttributes: *const SECURITY_ATTRIBUTES,
            bInheritHandles: i32,
            dwCreationFlags: u32,
            lpEnvironment: *const c_void,
            lpCurrentDirectory: *const u16,
            lpStartupInfo: *const STARTUPINFOW,
            lpProcessInformation: *mut PROCESS_INFORMATION,
        ) -> i32;
        fn ResumeThread(hThread: Handle) -> u32;
        fn TerminateProcess(hProcess: Handle, uExitCode: u32) -> i32;
        fn WaitForSingleObject(hHandle: Handle, dwMilliseconds: u32) -> u32;
        fn WaitForMultipleObjects(
            nCount: u32,
            lpHandles: *const Handle,
            bWaitAll: i32,
            dwMilliseconds: u32,
        ) -> u32;
        fn GetExitCodeProcess(hProcess: Handle, lpExitCode: *mut u32) -> i32;

        fn CreateEventW(
            lpEventAttributes: *const SECURITY_ATTRIBUTES,
            bManualReset: i32,
            bInitialState: i32,
            lpName: *const u16,
        ) -> Handle;
        fn SetEvent(hEvent: Handle) -> i32;

        fn CreateJobObjectW(
            lpJobAttributes: *const SECURITY_ATTRIBUTES,
            lpName: *const u16,
        ) -> Handle;
        fn SetInformationJobObject(
            hJob: Handle,
            JobObjectInformationClass: i32,
            lpJobObjectInformation: *const c_void,
            cbJobObjectInformationLength: u32,
        ) -> i32;
        fn AssignProcessToJobObject(hJob: Handle, hProcess: Handle) -> i32;

        fn AcquireSRWLockExclusive(SRWLock: *mut SRWLOCK);
        fn ReleaseSRWLockExclusive(SRWLock: *mut SRWLOCK);

        fn CompareStringOrdinal(
            lpString1: *const u16,
            cchCount1: i32,
            lpString2: *const u16,
            cchCount2: i32,
            bIgnoreCase: i32,
        ) -> i32;
        fn GetConsoleOutputCP() -> u32;
        fn GetACP() -> u32;
        fn MultiByteToWideChar(
            CodePage: u32,
            dwFlags: u32,
            lpMultiByteStr: *const u8,
            cbMultiByte: i32,
            lpWideCharStr: *mut u16,
            cchWideChar: i32,
        ) -> i32;
    }

    fn last_error() -> u32 {
        unsafe { GetLastError() }
    }

    fn to_wide_null(s: &str) -> Result<Vec<u16>, u32> {
        if s.is_empty() || s.as_bytes().contains(&0) {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let mut wide: Vec<u16> = s.encode_utf16().collect();
        wide.push(0);
        Ok(wide)
    }

    // ========================================================================
    // RAII OS ハンドル補助
    // ========================================================================

    struct OwnedHandle(Handle);

    impl OwnedHandle {
        fn is_valid(&self) -> bool {
            !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
        }

        fn as_raw(&self) -> Handle {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if self.is_valid() {
                unsafe {
                    CloseHandle(self.0);
                }
                self.0 = core::ptr::null_mut();
            }
        }
    }

    struct AttrListGuard {
        buf: Vec<usize>,
        initialized: bool,
    }

    impl AttrListGuard {
        fn new(attribute_count: u32) -> Result<Self, u32> {
            let mut size: usize = 0;
            unsafe {
                InitializeProcThreadAttributeList(
                    core::ptr::null_mut(),
                    attribute_count,
                    0,
                    &mut size,
                );
            }
            if size == 0 {
                return Err(last_error());
            }
            let words = size.div_ceil(core::mem::size_of::<usize>());
            let mut buf = vec![0usize; words];
            let ok = unsafe {
                InitializeProcThreadAttributeList(
                    buf.as_mut_ptr() as *mut c_void,
                    attribute_count,
                    0,
                    &mut size,
                )
            };
            if ok == 0 {
                return Err(last_error());
            }
            Ok(Self {
                buf,
                initialized: true,
            })
        }

        fn as_mut_ptr(&mut self) -> *mut c_void {
            self.buf.as_mut_ptr() as *mut c_void
        }
    }

    impl Drop for AttrListGuard {
        fn drop(&mut self) {
            if self.initialized {
                unsafe {
                    DeleteProcThreadAttributeList(self.buf.as_mut_ptr() as *mut c_void);
                }
                self.initialized = false;
            }
        }
    }

    // ========================================================================
    // 親プロセス終了連動用のプロセス共有 Job Object (KILL_ON_JOB_CLOSE)
    // ========================================================================

    struct GlobalKillJob {
        lock: UnsafeCell<SRWLOCK>,
        handle: UnsafeCell<Handle>,
    }

    unsafe impl Sync for GlobalKillJob {}

    static KILL_ON_EXIT_JOB: GlobalKillJob = GlobalKillJob {
        lock: UnsafeCell::new(SRWLOCK {
            ptr: core::ptr::null_mut(),
        }),
        handle: UnsafeCell::new(core::ptr::null_mut()),
    };

    fn get_or_init_kill_job() -> Result<Handle, u32> {
        unsafe {
            AcquireSRWLockExclusive(KILL_ON_EXIT_JOB.lock.get());
        }
        let result = unsafe {
            let slot = KILL_ON_EXIT_JOB.handle.get();
            if !(*slot).is_null() {
                Ok(*slot)
            } else {
                let job = CreateJobObjectW(core::ptr::null(), core::ptr::null());
                if job.is_null() {
                    Err(GetLastError())
                } else {
                    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = core::mem::zeroed();
                    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                    let ok = SetInformationJobObject(
                        job,
                        JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
                        (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION) as *const c_void,
                        core::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                    );
                    if ok == 0 {
                        let err = GetLastError();
                        CloseHandle(job);
                        Err(err)
                    } else {
                        // 親プロセスが終了する瞬間まで意図的にハンドルを保持し続ける
                        *slot = job;
                        Ok(job)
                    }
                }
            }
        };
        unsafe {
            ReleaseSRWLockExclusive(KILL_ON_EXIT_JOB.lock.get());
        }
        result
    }

    // ========================================================================
    // パイプ・標準ハンドル構築
    // ========================================================================

    fn create_pipe_pair() -> Result<(OwnedHandle, OwnedHandle), u32> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: core::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: core::ptr::null_mut(),
            bInheritHandle: 1,
        };
        let mut read_h: Handle = core::ptr::null_mut();
        let mut write_h: Handle = core::ptr::null_mut();
        let ok = unsafe { CreatePipe(&mut read_h, &mut write_h, &sa, 0) };
        if ok == 0 {
            Err(last_error())
        } else {
            Ok((OwnedHandle(read_h), OwnedHandle(write_h)))
        }
    }

    fn disable_inherit(handle: &OwnedHandle) -> Result<(), u32> {
        let ok = unsafe { SetHandleInformation(handle.as_raw(), HANDLE_FLAG_INHERIT, 0) };
        if ok == 0 { Err(last_error()) } else { Ok(()) }
    }

    fn open_nul_handle(for_input: bool) -> Result<OwnedHandle, u32> {
        let nul_name: [u16; 4] = [b'N' as u16, b'U' as u16, b'L' as u16, 0];
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: core::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: core::ptr::null_mut(),
            bInheritHandle: 1,
        };
        let access = if for_input {
            GENERIC_READ
        } else {
            GENERIC_WRITE
        };
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
        let h = unsafe {
            CreateFileW(
                nul_name.as_ptr(),
                access,
                share,
                &mut sa as *mut SECURITY_ATTRIBUTES as *mut c_void,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            )
        };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            Err(last_error())
        } else {
            Ok(OwnedHandle(h))
        }
    }

    fn prepare_inherit_handle(
        std_kind: u32,
        for_input: bool,
        create_no_window: bool,
    ) -> Result<OwnedHandle, u32> {
        let std_h = unsafe { GetStdHandle(std_kind) };
        if std_h.is_null() || std_h == INVALID_HANDLE_VALUE {
            return open_nul_handle(for_input);
        }
        let mut console_mode: u32 = 0;
        let is_console = unsafe { GetConsoleMode(std_h, &mut console_mode) != 0 };
        if is_console && create_no_window {
            return open_nul_handle(for_input);
        }
        let cur_proc = unsafe { GetCurrentProcess() };
        let mut dup_h: Handle = core::ptr::null_mut();
        let ok = unsafe {
            DuplicateHandle(
                cur_proc,
                std_h,
                cur_proc,
                &mut dup_h,
                0,
                1,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            open_nul_handle(for_input)
        } else {
            Ok(OwnedHandle(dup_h))
        }
    }

    // ========================================================================
    // コマンドラインエスケープ・環境変数ブロック生成
    // ========================================================================

    fn append_quoted_arg(cmd: &mut String, arg: &str) {
        let needs_quotes = arg.is_empty()
            || arg
                .bytes()
                .any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | b'"'));
        if !needs_quotes {
            cmd.push_str(arg);
            return;
        }

        cmd.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                for _ in 0..(backslashes * 2 + 1) {
                    cmd.push('\\');
                }
                cmd.push('"');
                backslashes = 0;
            } else {
                for _ in 0..backslashes {
                    cmd.push('\\');
                }
                backslashes = 0;
                cmd.push(ch);
            }
        }
        for _ in 0..(backslashes * 2) {
            cmd.push('\\');
        }
        cmd.push('"');
    }

    fn build_command_line(
        program: &str,
        args: &[String],
        raw_args: Option<&str>,
    ) -> Result<Vec<u16>, u32> {
        if program.is_empty() || program.as_bytes().contains(&0) || program.contains('"') {
            return Err(ERROR_INVALID_PARAMETER);
        }

        let mut cmd = String::new();
        if program.bytes().any(|b| b == b' ' || b == b'\t') {
            cmd.push('"');
            cmd.push_str(program);
            cmd.push('"');
        } else {
            cmd.push_str(program);
        }

        for arg in args {
            if arg.as_bytes().contains(&0) {
                return Err(ERROR_INVALID_PARAMETER);
            }
            cmd.push(' ');
            append_quoted_arg(&mut cmd, arg);
        }

        if let Some(raw) = raw_args
            && !raw.is_empty()
        {
            if raw.as_bytes().contains(&0) {
                return Err(ERROR_INVALID_PARAMETER);
            }
            cmd.push(' ');
            cmd.push_str(raw);
        }

        let mut wide: Vec<u16> = cmd.encode_utf16().collect();
        wide.push(0);
        Ok(wide)
    }

    fn compare_wide_ordinal_ignore_case(a: &[u16], b: &[u16]) -> Ordering {
        let res = unsafe {
            CompareStringOrdinal(a.as_ptr(), a.len() as i32, b.as_ptr(), b.len() as i32, 1)
        };
        match res {
            1 => Ordering::Less,
            3 => Ordering::Greater,
            _ => Ordering::Equal,
        }
    }

    fn build_environment_block(vars: &[(String, String)]) -> Result<Vec<u16>, u32> {
        let mut encoded: Vec<(Vec<u16>, Vec<u16>)> = Vec::with_capacity(vars.len());
        for (k, v) in vars {
            if k.is_empty()
                || k.contains('=')
                || k.as_bytes().contains(&0)
                || v.as_bytes().contains(&0)
            {
                return Err(ERROR_INVALID_PARAMETER);
            }
            let kw: Vec<u16> = k.encode_utf16().collect();
            let vw: Vec<u16> = v.encode_utf16().collect();
            if let Some((_, existing_val)) = encoded
                .iter_mut()
                .find(|(ek, _)| compare_wide_ordinal_ignore_case(ek, &kw) == Ordering::Equal)
            {
                *existing_val = vw;
            } else {
                encoded.push((kw, vw));
            }
        }

        encoded.sort_by(|(a, _), (b, _)| compare_wide_ordinal_ignore_case(a, b));

        let mut block = Vec::new();
        if encoded.is_empty() {
            block.push(0);
            block.push(0);
            return Ok(block);
        }

        for (kw, vw) in encoded {
            block.extend_from_slice(&kw);
            block.push(b'=' as u16);
            block.extend_from_slice(&vw);
            block.push(0);
        }
        block.push(0);
        Ok(block)
    }

    // ========================================================================
    // 公開ラッパー型 (RawPipeReader / RawPipeWriter / WaitCancel / RawProcess)
    // ========================================================================

    pub struct RawPipeReader {
        handle: OwnedHandle,
    }

    unsafe impl Send for RawPipeReader {}
    unsafe impl Sync for RawPipeReader {}

    impl RawPipeReader {
        pub fn read(&self, buf: &mut [u8]) -> Result<usize, u32> {
            if buf.is_empty() {
                return Ok(0);
            }
            let to_read = buf.len().min(MAX_IO_CHUNK) as u32;
            let mut read_bytes: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.handle.as_raw(),
                    buf.as_mut_ptr(),
                    to_read,
                    &mut read_bytes,
                    core::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = last_error();
                if err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF {
                    Ok(0)
                } else {
                    Err(err)
                }
            } else {
                Ok(read_bytes as usize)
            }
        }
    }

    pub struct RawPipeWriter {
        handle: OwnedHandle,
    }

    unsafe impl Send for RawPipeWriter {}
    unsafe impl Sync for RawPipeWriter {}

    impl RawPipeWriter {
        pub fn write(&self, buf: &[u8]) -> Result<usize, u32> {
            if buf.is_empty() {
                return Ok(0);
            }
            let to_write = buf.len().min(MAX_IO_CHUNK) as u32;
            let mut written: u32 = 0;
            let ok = unsafe {
                WriteFile(
                    self.handle.as_raw(),
                    buf.as_ptr(),
                    to_write,
                    &mut written,
                    core::ptr::null_mut(),
                )
            };
            if ok == 0 {
                Err(last_error())
            } else {
                Ok(written as usize)
            }
        }

        pub fn flush(&self) -> Result<(), u32> {
            // 匿名パイプへの WriteFile は即座にカーネルバッファへ渡るため、
            // 読み取り完了待ちバリアとしてブロックする FlushFileBuffers は呼ばない。
            Ok(())
        }
    }

    /// `WaitForMultipleObjects` を即座に中断させるための手動リセットイベント
    pub struct WaitCancel {
        event: OwnedHandle,
    }

    unsafe impl Send for WaitCancel {}
    unsafe impl Sync for WaitCancel {}

    impl WaitCancel {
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

        pub fn cancel(&self) {
            unsafe {
                SetEvent(self.event.as_raw());
            }
        }
    }

    pub struct RawProcess {
        handle: OwnedHandle,
        pid: u32,
    }

    unsafe impl Send for RawProcess {}
    unsafe impl Sync for RawProcess {}

    impl RawProcess {
        pub const fn id(&self) -> u32 {
            self.pid
        }

        fn read_exit_code(&self) -> Result<u32, u32> {
            let mut code: u32 = 0;
            let ok = unsafe { GetExitCodeProcess(self.handle.as_raw(), &mut code) };
            if ok == 0 { Err(last_error()) } else { Ok(code) }
        }

        pub fn wait_timeout_ms(&self, millis: u32) -> Result<Option<u32>, u32> {
            let status = unsafe { WaitForSingleObject(self.handle.as_raw(), millis) };
            match status {
                WAIT_OBJECT_0 => self.read_exit_code().map(Some),
                WAIT_TIMEOUT => Ok(None),
                _ => Err(last_error()),
            }
        }

        pub fn try_wait(&self) -> Result<Option<u32>, u32> {
            self.wait_timeout_ms(0)
        }

        pub fn wait_infinite(&self) -> Result<u32, u32> {
            let status = unsafe { WaitForSingleObject(self.handle.as_raw(), INFINITE) };
            if status == WAIT_OBJECT_0 {
                self.read_exit_code()
            } else {
                Err(last_error())
            }
        }

        pub fn wait_cancellable(&self, cancel: &WaitCancel) -> Result<Option<u32>, u32> {
            let handles = [self.handle.as_raw(), cancel.event.as_raw()];
            let status = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            if status == WAIT_OBJECT_0 {
                self.read_exit_code().map(Some)
            } else if status == WAIT_OBJECT_0 + 1 {
                Ok(None)
            } else {
                Err(last_error())
            }
        }

        pub fn kill(&self) -> Result<(), u32> {
            let ok = unsafe { TerminateProcess(self.handle.as_raw(), 1) };
            if ok != 0 {
                return Ok(());
            }
            let err = last_error();
            if err == ERROR_ACCESS_DENIED
                && unsafe { WaitForSingleObject(self.handle.as_raw(), 0) } == WAIT_OBJECT_0
            {
                Ok(())
            } else {
                Err(err)
            }
        }
    }

    pub fn spawn(config: &ProcessConfig<'_>) -> Result<SpawnedProcess, u32> {
        let mut cmd_line = build_command_line(config.program, config.args, config.raw_args)?;
        let cwd_wide = match config.working_dir {
            Some(dir) => Some(to_wide_null(dir)?),
            None => None,
        };
        let env_block = match config.env_vars {
            Some(vars) => Some(build_environment_block(vars)?),
            None => None,
        };
        let kill_job = if config.kill_on_parent_exit {
            Some(get_or_init_kill_job()?)
        } else {
            None
        };

        let (child_stdin, parent_stdin) = match config.stdin {
            StdioMode::Piped => {
                let (read_h, write_h) = create_pipe_pair()?;
                disable_inherit(&write_h)?;
                (read_h, Some(RawPipeWriter { handle: write_h }))
            }
            StdioMode::Null => (open_nul_handle(true)?, None),
            StdioMode::Inherit => (
                prepare_inherit_handle(STD_INPUT_HANDLE, true, config.create_no_window)?,
                None,
            ),
        };

        let (child_stdout, parent_stdout) = match config.stdout {
            StdioMode::Piped => {
                let (read_h, write_h) = create_pipe_pair()?;
                disable_inherit(&read_h)?;
                (write_h, Some(RawPipeReader { handle: read_h }))
            }
            StdioMode::Null => (open_nul_handle(false)?, None),
            StdioMode::Inherit => (
                prepare_inherit_handle(STD_OUTPUT_HANDLE, false, config.create_no_window)?,
                None,
            ),
        };

        let (child_stderr, parent_stderr) = match config.stderr {
            StdioMode::Piped => {
                let (read_h, write_h) = create_pipe_pair()?;
                disable_inherit(&read_h)?;
                (write_h, Some(RawPipeReader { handle: read_h }))
            }
            StdioMode::Null => (open_nul_handle(false)?, None),
            StdioMode::Inherit => (
                prepare_inherit_handle(STD_ERROR_HANDLE, false, config.create_no_window)?,
                None,
            ),
        };

        // 継承させるハンドルを対象子プロセス用の最大3個だけに厳密制限する
        let mut handle_list = [core::ptr::null_mut(); 3];
        let mut handle_count = 0usize;
        for candidate in [
            child_stdin.as_raw(),
            child_stdout.as_raw(),
            child_stderr.as_raw(),
        ] {
            if !candidate.is_null()
                && candidate != INVALID_HANDLE_VALUE
                && !handle_list[..handle_count].contains(&candidate)
            {
                handle_list[handle_count] = candidate;
                handle_count += 1;
            }
        }

        let mut attr_list = AttrListGuard::new(1)?;
        let attr_ok = unsafe {
            UpdateProcThreadAttribute(
                attr_list.as_mut_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handle_list.as_mut_ptr() as *mut c_void,
                handle_count * core::mem::size_of::<Handle>(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        if attr_ok == 0 {
            return Err(last_error());
        }

        let mut si_ex: STARTUPINFOEXW = unsafe { core::mem::zeroed() };
        si_ex.StartupInfo.cb = core::mem::size_of::<STARTUPINFOEXW>() as u32;
        si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si_ex.StartupInfo.hStdInput = child_stdin.as_raw();
        si_ex.StartupInfo.hStdOutput = child_stdout.as_raw();
        si_ex.StartupInfo.hStdError = child_stderr.as_raw();
        si_ex.lpAttributeList = attr_list.as_mut_ptr();

        let mut flags = EXTENDED_STARTUPINFO_PRESENT;
        if env_block.is_some() {
            flags |= CREATE_UNICODE_ENVIRONMENT;
        }
        if config.create_no_window {
            flags |= CREATE_NO_WINDOW;
        }
        if kill_job.is_some() {
            flags |= CREATE_SUSPENDED;
        }

        let env_ptr = match &env_block {
            Some(b) => b.as_ptr() as *const c_void,
            None => core::ptr::null(),
        };
        let cwd_ptr = match &cwd_wide {
            Some(c) => c.as_ptr(),
            None => core::ptr::null(),
        };

        let mut pi: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };
        let created = unsafe {
            CreateProcessW(
                core::ptr::null(),
                cmd_line.as_mut_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                1, // PROC_THREAD_ATTRIBUTE_HANDLE_LIST に含まれるハンドルのみ継承
                flags,
                env_ptr,
                cwd_ptr,
                &si_ex.StartupInfo,
                &mut pi,
            )
        };
        if created == 0 {
            return Err(last_error());
        }

        let proc_handle = OwnedHandle(pi.hProcess);
        let thread_handle = OwnedHandle(pi.hThread);

        // 子側パイプ端・NUL・複製ハンドルを親側で即座に閉じる
        drop(child_stdin);
        drop(child_stdout);
        drop(child_stderr);
        drop(attr_list);

        if let Some(job) = kill_job {
            let assigned = unsafe { AssignProcessToJobObject(job, proc_handle.as_raw()) };
            if assigned == 0 {
                let err = last_error();
                unsafe {
                    TerminateProcess(proc_handle.as_raw(), 1);
                }
                return Err(err);
            }
            let resumed = unsafe { ResumeThread(thread_handle.as_raw()) };
            if resumed == u32::MAX {
                let err = last_error();
                unsafe {
                    TerminateProcess(proc_handle.as_raw(), 1);
                }
                return Err(err);
            }
        }

        drop(thread_handle);

        Ok(SpawnedProcess {
            process: RawProcess {
                handle: proc_handle,
                pid: pi.dwProcessId,
            },
            stdin: parent_stdin,
            stdout: parent_stdout,
            stderr: parent_stderr,
        })
    }

    // ========================================================================
    // OS ネイティブ コードページ変換（外部テーブル不要・Shift-JIS 等対応）
    // ========================================================================

    pub fn console_code_page() -> u32 {
        let cp = unsafe { GetConsoleOutputCP() };
        if cp != 0 {
            cp
        } else {
            let acp = unsafe { GetACP() };
            if acp != 0 { acp } else { CP_UTF8 }
        }
    }

    pub fn decode_code_page(code_page: u32, bytes: &[u8], strict: bool) -> Result<String, u32> {
        if bytes.is_empty() {
            return Ok(String::new());
        }
        let Ok(cb_len) = i32::try_from(bytes.len()) else {
            return Err(ERROR_INVALID_PARAMETER);
        };

        let mut flags = if strict { MB_ERR_INVALID_CHARS } else { 0 };
        let mut wide_len = unsafe {
            MultiByteToWideChar(
                code_page,
                flags,
                bytes.as_ptr(),
                cb_len,
                core::ptr::null_mut(),
                0,
            )
        };
        if wide_len <= 0 && strict {
            let err = last_error();
            if err == ERROR_INVALID_FLAGS {
                flags = 0;
                wide_len = unsafe {
                    MultiByteToWideChar(
                        code_page,
                        0,
                        bytes.as_ptr(),
                        cb_len,
                        core::ptr::null_mut(),
                        0,
                    )
                };
            } else {
                return Err(err);
            }
        }
        if wide_len <= 0 {
            return Err(last_error());
        }

        let mut wide = vec![0u16; wide_len as usize];
        let written = unsafe {
            MultiByteToWideChar(
                code_page,
                flags,
                bytes.as_ptr(),
                cb_len,
                wide.as_mut_ptr(),
                wide_len,
            )
        };
        if written <= 0 {
            return Err(last_error());
        }
        wide.truncate(written as usize);
        if strict {
            String::from_utf16(&wide).map_err(|_| ERROR_NO_UNICODE_TRANSLATION)
        } else {
            Ok(String::from_utf16_lossy(&wide))
        }
    }
}

#[cfg(target_os = "windows")]
pub use windows::{
    RawPipeReader, RawPipeWriter, RawProcess, WaitCancel, console_code_page, decode_code_page,
    spawn,
};

#[cfg(target_os = "linux")]
mod linux {
    use super::{ProcessConfig, SpawnedProcess, StdioMode};
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::ffi::{c_long, c_void};
    use core::sync::atomic::{AtomicU8, Ordering};

    type IconvHandle = *mut c_void;

    const STDIN_FILENO: i32 = 0;
    const STDOUT_FILENO: i32 = 1;
    const STDERR_FILENO: i32 = 2;

    const O_RDONLY: i32 = 0;
    const O_WRONLY: i32 = 1;
    const O_CLOEXEC: i32 = 0o2000000;

    const F_SETFD: i32 = 2;
    const F_DUPFD_CLOEXEC: i32 = 1030;

    const PR_SET_PDEATHSIG: i32 = 1;

    const ENOENT: i32 = 2;
    const ESRCH: i32 = 3;
    const EINTR: i32 = 4;
    const EIO: u32 = 5;
    const E2BIG: i32 = 7;
    const EACCES: i32 = 13;
    const ENOTDIR: i32 = 20;
    const EISDIR: i32 = 21;
    const EINVAL: i32 = 22;
    const EILSEQ: i32 = 84;

    const SIGKILL: i32 = 9;
    const SIGPIPE: i32 = 13;
    const SIG_DFL: usize = 0;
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
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }

    mod ffi {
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
            pub fn execve(
                pathname: *const u8,
                argv: *const *const u8,
                envp: *const *const u8,
            ) -> i32;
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

    fn last_errno() -> i32 {
        let ptr = unsafe { ffi::__errno_location() };
        if ptr.is_null() { 0 } else { unsafe { *ptr } }
    }

    fn last_error() -> u32 {
        let err = last_errno();
        if err > 0 { err as u32 } else { EIO }
    }

    // ========================================================================
    // RAII リソース管理・SIGPIPE 抑止
    // ========================================================================

    pub(super) struct OwnedFd(pub(super) i32);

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
    fn ensure_sigpipe_ignored() {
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
        fd: OwnedFd,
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
        fd: OwnedFd,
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
    // プロセス起動 (fork / execve) — fork 前のデータ構築と async-signal-safe 実行
    // ========================================================================

    fn to_c_bytes_allow_empty(s: &str) -> Result<Vec<u8>, u32> {
        if s.as_bytes().contains(&0) {
            return Err(EINVAL as u32);
        }
        let mut buf = Vec::with_capacity(s.len().saturating_add(1));
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
        Ok(buf)
    }

    fn resolve_path_var(env_vars: Option<&[(String, String)]>) -> String {
        if let Some(vars) = env_vars
            && let Some((_, val)) = vars.iter().rev().find(|(k, _)| k == "PATH")
        {
            if !val.is_empty() {
                return val.clone();
            }
            return String::new();
        }
        crate::env::get_var("PATH")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| String::from("/usr/local/bin:/usr/bin:/bin"))
    }

    fn build_candidates(
        program: &str,
        env_vars: Option<&[(String, String)]>,
    ) -> Result<Vec<Vec<u8>>, u32> {
        if program.is_empty() || program.as_bytes().contains(&0) {
            return Err(EINVAL as u32);
        }
        if program.as_bytes().contains(&b'/') {
            return Ok(vec![to_c_bytes_allow_empty(program)?]);
        }

        let path_var = resolve_path_var(env_vars);
        if path_var.is_empty() {
            return Err(ENOENT as u32);
        }

        let mut candidates = Vec::new();
        for dir in path_var.as_bytes().split(|&b| b == b':') {
            if dir.contains(&0) {
                continue;
            }
            let dir_bytes = if dir.is_empty() { b".".as_slice() } else { dir };
            let need_slash = !dir_bytes.ends_with(b"/");
            let cap = dir_bytes
                .len()
                .saturating_add(usize::from(need_slash))
                .saturating_add(program.len())
                .saturating_add(1);
            let mut cand = Vec::with_capacity(cap);
            cand.extend_from_slice(dir_bytes);
            if need_slash {
                cand.push(b'/');
            }
            cand.extend_from_slice(program.as_bytes());
            cand.push(0);
            candidates.push(cand);
        }

        if candidates.is_empty() {
            Err(ENOENT as u32)
        } else {
            Ok(candidates)
        }
    }

    fn append_raw_args(argv_bufs: &mut Vec<Vec<u8>>, raw: &str) -> Result<(), u32> {
        if raw.as_bytes().contains(&0) {
            return Err(EINVAL as u32);
        }
        let mut iter = raw.bytes().peekable();
        loop {
            while let Some(&b) = iter.peek() {
                if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                    let _ = iter.next();
                } else {
                    break;
                }
            }
            if iter.peek().is_none() {
                break;
            }

            let mut token = Vec::new();
            while let Some(b) = iter.next() {
                match b {
                    b' ' | b'\t' | b'\n' | b'\r' => break,
                    b'\'' => {
                        for q in iter.by_ref() {
                            if q == b'\'' {
                                break;
                            }
                            token.push(q);
                        }
                    }
                    b'"' => {
                        while let Some(q) = iter.next() {
                            if q == b'"' {
                                break;
                            }
                            if q == b'\\' {
                                if let Some(&next) = iter.peek()
                                    && matches!(next, b'"' | b'\\' | b'$' | b'`')
                                {
                                    let _ = iter.next();
                                    token.push(next);
                                } else {
                                    token.push(b'\\');
                                }
                            } else {
                                token.push(q);
                            }
                        }
                    }
                    b'\\' => {
                        if let Some(next) = iter.next() {
                            token.push(next);
                        }
                    }
                    other => token.push(other),
                }
            }
            token.push(0);
            argv_bufs.push(token);
        }
        Ok(())
    }

    fn build_argv_bufs(
        program: &str,
        args: &[String],
        raw_args: Option<&str>,
    ) -> Result<Vec<Vec<u8>>, u32> {
        let mut argv_bufs = Vec::with_capacity(args.len().saturating_add(1));
        argv_bufs.push(to_c_bytes_allow_empty(program)?);
        for arg in args {
            argv_bufs.push(to_c_bytes_allow_empty(arg)?);
        }
        if let Some(raw) = raw_args
            && !raw.is_empty()
        {
            append_raw_args(&mut argv_bufs, raw)?;
        }
        Ok(argv_bufs)
    }

    fn build_envp_bufs(vars: &[(String, String)]) -> Result<Vec<Vec<u8>>, u32> {
        let mut dedup: Vec<(&str, &str)> = Vec::with_capacity(vars.len());
        for (k, v) in vars {
            if k.is_empty()
                || k.contains('=')
                || k.as_bytes().contains(&0)
                || v.as_bytes().contains(&0)
            {
                return Err(EINVAL as u32);
            }
            if let Some((_, existing_val)) = dedup.iter_mut().find(|(ek, _)| *ek == k.as_str()) {
                *existing_val = v.as_str();
            } else {
                dedup.push((k.as_str(), v.as_str()));
            }
        }

        let mut envp_bufs = Vec::with_capacity(dedup.len());
        for (k, v) in dedup {
            let cap = k
                .len()
                .saturating_add(1)
                .saturating_add(v.len())
                .saturating_add(1);
            let mut entry = Vec::with_capacity(cap);
            entry.extend_from_slice(k.as_bytes());
            entry.push(b'=');
            entry.extend_from_slice(v.as_bytes());
            entry.push(0);
            envp_bufs.push(entry);
        }
        Ok(envp_bufs)
    }

    fn to_null_terminated_ptrs(bufs: &[Vec<u8>]) -> Vec<*const u8> {
        let mut ptrs = Vec::with_capacity(bufs.len().saturating_add(1));
        for buf in bufs {
            ptrs.push(buf.as_ptr());
        }
        ptrs.push(core::ptr::null());
        ptrs
    }

    fn ensure_above_stdio(fd: OwnedFd) -> Result<OwnedFd, u32> {
        if fd.as_raw() >= 3 {
            return Ok(fd);
        }
        loop {
            let duped = unsafe { ffi::fcntl(fd.as_raw(), F_DUPFD_CLOEXEC, 3) };
            if duped >= 0 {
                return Ok(OwnedFd(duped));
            }
            if last_errno() != EINTR {
                return Err(last_error());
            }
        }
    }

    fn create_pipe_cloexec() -> Result<(OwnedFd, OwnedFd), u32> {
        let mut fds = [-1i32; 2];
        let rc = unsafe { ffi::pipe2(fds.as_mut_ptr(), O_CLOEXEC) };
        if rc < 0 {
            return Err(last_error());
        }
        let [r_raw, w_raw] = fds;
        let r = ensure_above_stdio(OwnedFd(r_raw))?;
        let w = ensure_above_stdio(OwnedFd(w_raw))?;
        Ok((r, w))
    }

    fn open_dev_null(for_input: bool) -> Result<OwnedFd, u32> {
        let flags = (if for_input { O_RDONLY } else { O_WRONLY }) | O_CLOEXEC;
        let fd = loop {
            let fd = unsafe { ffi::open(b"/dev/null\0".as_ptr(), flags, 0u32) };
            if fd >= 0 {
                break fd;
            }
            if last_errno() != EINTR {
                return Err(last_error());
            }
        };
        ensure_above_stdio(OwnedFd(fd))
    }

    unsafe fn write_errno_and_exit(err_write: i32, err: i32) -> ! {
        let code = if err > 0 { err } else { EIO as i32 };
        let bytes = code.to_ne_bytes();
        let mut written = 0usize;
        while written < bytes.len() {
            let Some(rest) = bytes.get(written..) else {
                break;
            };
            let n = unsafe { ffi::write(err_write, rest.as_ptr().cast(), rest.len()) };
            if n < 0 {
                if last_errno() == EINTR {
                    continue;
                }
                break;
            }
            let Ok(adv) = usize::try_from(n) else {
                break;
            };
            if adv == 0 {
                break;
            }
            written = written.saturating_add(adv);
        }
        unsafe {
            ffi::close(err_write);
            ffi::_exit(127);
        }
    }

    unsafe fn redirect_stdio_fd(src_fd: i32, target_fd: i32, err_write: i32) {
        if src_fd < 0 {
            let _ = unsafe { ffi::fcntl(target_fd, F_SETFD, 0) };
            return;
        }
        if src_fd != target_fd {
            loop {
                let rc = unsafe { ffi::dup2(src_fd, target_fd) };
                if rc >= 0 {
                    break;
                }
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                unsafe { write_errno_and_exit(err_write, err) };
            }
            unsafe {
                ffi::close(src_fd);
            }
        } else {
            let _ = unsafe { ffi::fcntl(target_fd, F_SETFD, 0) };
        }
    }

    struct ChildSpawnContext {
        parent_pid: i32,
        kill_on_parent_exit: bool,
        parent_fds: [i32; 3],
        child_fds: [i32; 3],
        err_read: i32,
        err_write: i32,
        cwd_ptr: *const u8,
        cand_ptrs_ptr: *const *const u8,
        cand_ptrs_len: usize,
        argv_ptr: *const *const u8,
        envp_ptr: *const *const u8,
    }

    unsafe fn child_after_fork(ctx: &ChildSpawnContext) -> ! {
        for fd in ctx.parent_fds {
            if fd >= 0 {
                unsafe {
                    ffi::close(fd);
                }
            }
        }
        if ctx.err_read >= 0 {
            unsafe {
                ffi::close(ctx.err_read);
            }
        }

        unsafe {
            ffi::signal(SIGPIPE, SIG_DFL);
        }

        if ctx.kill_on_parent_exit {
            let rc = unsafe {
                ffi::prctl(
                    PR_SET_PDEATHSIG,
                    SIGKILL as c_long,
                    0 as c_long,
                    0 as c_long,
                    0 as c_long,
                )
            };
            if rc != 0 {
                let err = last_errno();
                unsafe { write_errno_and_exit(ctx.err_write, err) };
            }
            if unsafe { ffi::getppid() } != ctx.parent_pid {
                unsafe { ffi::_exit(1) };
            }
        }

        let [child_in, child_out, child_err] = ctx.child_fds;
        unsafe {
            redirect_stdio_fd(child_in, STDIN_FILENO, ctx.err_write);
            redirect_stdio_fd(child_out, STDOUT_FILENO, ctx.err_write);
            redirect_stdio_fd(child_err, STDERR_FILENO, ctx.err_write);
        }

        if !ctx.cwd_ptr.is_null() && unsafe { ffi::chdir(ctx.cwd_ptr) } != 0 {
            let err = last_errno();
            unsafe { write_errno_and_exit(ctx.err_write, err) };
        }

        let cand_ptrs =
            unsafe { core::slice::from_raw_parts(ctx.cand_ptrs_ptr, ctx.cand_ptrs_len) };
        let mut last_err = ENOENT;
        let mut saw_eacces = false;
        for &cand_ptr in cand_ptrs {
            unsafe {
                ffi::execve(cand_ptr, ctx.argv_ptr, ctx.envp_ptr);
            }
            let err = last_errno();
            if err > 0 {
                last_err = err;
            }
            if err == EACCES || err == EISDIR {
                saw_eacces = true;
                continue;
            }
            if err == ENOENT || err == ENOTDIR {
                continue;
            }
            break;
        }

        let report_err = if saw_eacces && (last_err == ENOENT || last_err == ENOTDIR) {
            EACCES
        } else {
            last_err
        };
        unsafe { write_errno_and_exit(ctx.err_write, report_err) };
    }

    fn prepare_output_stdio(
        mode: StdioMode,
    ) -> Result<(Option<OwnedFd>, Option<RawPipeReader>), u32> {
        match mode {
            StdioMode::Piped => {
                let (read_fd, write_fd) = create_pipe_cloexec()?;
                Ok((Some(write_fd), Some(RawPipeReader::from_fd(read_fd))))
            }
            StdioMode::Null => Ok((Some(open_dev_null(false)?), None)),
            StdioMode::Inherit => Ok((None, None)),
        }
    }

    pub fn spawn(config: &ProcessConfig<'_>) -> Result<SpawnedProcess, u32> {
        let candidates = build_candidates(config.program, config.env_vars)?;
        let candidate_ptrs: Vec<*const u8> = candidates.iter().map(|c| c.as_ptr()).collect();

        let argv_bufs = build_argv_bufs(config.program, config.args, config.raw_args)?;
        let argv_ptrs = to_null_terminated_ptrs(&argv_bufs);

        let envp_bufs = match config.env_vars {
            Some(vars) => Some(build_envp_bufs(vars)?),
            None => None,
        };
        let envp_ptrs = envp_bufs.as_deref().map(to_null_terminated_ptrs);
        let empty_envp: [*const u8; 1] = [core::ptr::null()];
        let envp_ptr = match &envp_ptrs {
            Some(ptrs) => ptrs.as_ptr(),
            None => {
                let cur = unsafe { *(&raw const ffi::environ) };
                if cur.is_null() {
                    empty_envp.as_ptr()
                } else {
                    cur
                }
            }
        };

        let cwd_buf = match config.working_dir {
            Some(dir) => {
                if dir.is_empty() {
                    return Err(EINVAL as u32);
                }
                Some(to_c_bytes_allow_empty(dir)?)
            }
            None => None,
        };
        let cwd_ptr = match &cwd_buf {
            Some(buf) => buf.as_ptr(),
            None => core::ptr::null(),
        };

        let (child_stdin, parent_stdin) = match config.stdin {
            StdioMode::Piped => {
                let (read_fd, write_fd) = create_pipe_cloexec()?;
                (Some(read_fd), Some(RawPipeWriter::from_fd(write_fd)))
            }
            StdioMode::Null => (Some(open_dev_null(true)?), None),
            StdioMode::Inherit => (None, None),
        };
        let (child_stdout, parent_stdout) = prepare_output_stdio(config.stdout)?;
        let (child_stderr, parent_stderr) = prepare_output_stdio(config.stderr)?;
        let (err_read, err_write) = create_pipe_cloexec()?;

        ensure_sigpipe_ignored();
        let ctx = ChildSpawnContext {
            parent_pid: unsafe { ffi::getpid() },
            kill_on_parent_exit: config.kill_on_parent_exit,
            parent_fds: [
                parent_stdin.as_ref().map_or(-1, |w| w.fd.as_raw()),
                parent_stdout.as_ref().map_or(-1, |r| r.fd.as_raw()),
                parent_stderr.as_ref().map_or(-1, |r| r.fd.as_raw()),
            ],
            child_fds: [
                child_stdin.as_ref().map_or(-1, OwnedFd::as_raw),
                child_stdout.as_ref().map_or(-1, OwnedFd::as_raw),
                child_stderr.as_ref().map_or(-1, OwnedFd::as_raw),
            ],
            err_read: err_read.as_raw(),
            err_write: err_write.as_raw(),
            cwd_ptr,
            cand_ptrs_ptr: candidate_ptrs.as_ptr(),
            cand_ptrs_len: candidate_ptrs.len(),
            argv_ptr: argv_ptrs.as_ptr(),
            envp_ptr,
        };

        let pid = unsafe { ffi::fork() };
        if pid < 0 {
            return Err(last_error());
        }
        if pid == 0 {
            unsafe {
                child_after_fork(&ctx);
            }
        }

        // 子側パイプ端および exec エラーパイプの書き込み端を親側で即座に閉じる
        drop(child_stdin);
        drop(child_stdout);
        drop(child_stderr);
        drop(err_write);

        let mut err_buf = [0u8; 4];
        let mut read_total = 0usize;
        while read_total < err_buf.len() {
            let Some(rest) = err_buf.get_mut(read_total..) else {
                break;
            };
            let n = unsafe { ffi::read(err_read.as_raw(), rest.as_mut_ptr().cast(), rest.len()) };
            if n < 0 {
                if last_errno() == EINTR {
                    continue;
                }
                break;
            }
            let Ok(adv) = usize::try_from(n) else {
                break;
            };
            if adv == 0 {
                break;
            }
            read_total = read_total.saturating_add(adv);
        }
        drop(err_read);

        // execve 成否の読み取り完了まで fork 前構築データの生存を保証する
        drop(cwd_buf);
        drop(envp_ptrs);
        drop(envp_bufs);
        drop(argv_ptrs);
        drop(argv_bufs);
        drop(candidate_ptrs);
        drop(candidates);

        if read_total == 0 {
            return Ok(SpawnedProcess {
                process: RawProcess::from_pid(pid),
                stdin: parent_stdin,
                stdout: parent_stdout,
                stderr: parent_stderr,
            });
        }

        let mut status: i32 = 0;
        loop {
            let rc = unsafe { ffi::waitpid(pid, &mut status, 0) };
            if rc >= 0 || last_errno() != EINTR {
                break;
            }
        }

        let code = if read_total == 4 {
            let raw = i32::from_ne_bytes(err_buf);
            if raw > 0 { raw as u32 } else { EIO }
        } else {
            EIO
        };
        Err(code)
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
}

#[cfg(target_os = "linux")]
pub use linux::{
    RawPipeReader, RawPipeWriter, RawProcess, WaitCancel, console_code_page, decode_code_page,
    spawn,
};
