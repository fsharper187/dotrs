#[cfg(target_os = "windows")]
mod windows {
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

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum StdioMode {
        Inherit,
        Piped,
        Null,
    }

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

    pub struct SpawnedProcess {
        pub process: RawProcess,
        pub stdin: Option<RawPipeWriter>,
        pub stdout: Option<RawPipeReader>,
        pub stderr: Option<RawPipeReader>,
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
    ProcessConfig, RawPipeReader, RawPipeWriter, RawProcess, SpawnedProcess, StdioMode, WaitCancel,
    console_code_page, decode_code_page, spawn,
};
