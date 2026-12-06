use super::{
    AcquireSRWLockExclusive, AssignProcessToJobObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, CloseHandle, CompareStringOrdinal, CreateFileW, CreateJobObjectW,
    CreatePipe, CreateProcessW, DUPLICATE_SAME_ACCESS, DeleteProcThreadAttributeList,
    DuplicateHandle, ERROR_INVALID_PARAMETER, EXTENDED_STARTUPINFO_PRESENT, FILE_ATTRIBUTE_NORMAL,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GENERIC_READ, GENERIC_WRITE, GetConsoleMode,
    GetCurrentProcess, GetLastError, GetStdHandle, HANDLE_FLAG_INHERIT, Handle,
    INVALID_HANDLE_VALUE, InitializeProcThreadAttributeList, JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, OPEN_EXISTING,
    OwnedHandle, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, RawPipeReader,
    RawPipeWriter, RawProcess, ReleaseSRWLockExclusive, ResumeThread, SECURITY_ATTRIBUTES, SRWLOCK,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    SetHandleInformation, SetInformationJobObject, TerminateProcess, UpdateProcThreadAttribute,
    last_error, to_wide_null,
};
use crate::process::{ProcessConfig, SpawnedProcess, StdioMode};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::cmp::Ordering;
use core::ffi::c_void;

struct AttrListGuard {
    buf: Vec<usize>,
    initialized: bool,
}

impl AttrListGuard {
    fn new(attribute_count: u32) -> Result<Self, u32> {
        let mut size: usize = 0;
        unsafe {
            InitializeProcThreadAttributeList(core::ptr::null_mut(), attribute_count, 0, &mut size);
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
    let res =
        unsafe { CompareStringOrdinal(a.as_ptr(), a.len() as i32, b.as_ptr(), b.len() as i32, 1) };
    match res {
        1 => Ordering::Less,
        3 => Ordering::Greater,
        _ => Ordering::Equal,
    }
}

fn build_environment_block(vars: &[(String, String)]) -> Result<Vec<u16>, u32> {
    let mut encoded: Vec<(Vec<u16>, Vec<u16>)> = Vec::with_capacity(vars.len());
    for (k, v) in vars {
        if k.is_empty() || k.contains('=') || k.as_bytes().contains(&0) || v.as_bytes().contains(&0)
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
            && handle_list
                .get(..handle_count)
                .is_some_and(|list| !list.contains(&candidate))
            && let Some(slot) = handle_list.get_mut(handle_count)
        {
            *slot = candidate;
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
