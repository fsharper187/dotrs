use super::{
    EACCES, EINTR, EINVAL, EIO, EISDIR, ENOENT, ENOTDIR, F_DUPFD_CLOEXEC, F_SETFD, O_CLOEXEC,
    O_RDONLY, O_WRONLY, OwnedFd, PR_SET_PDEATHSIG, RawPipeReader, RawPipeWriter, RawProcess,
    SIG_DFL, SIGKILL, SIGPIPE, STDERR_FILENO, STDIN_FILENO, STDOUT_FILENO, ensure_sigpipe_ignored,
    ffi, last_errno, last_error,
};
use crate::process::{ProcessConfig, SpawnedProcess, StdioMode};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_long;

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
        if k.is_empty() || k.contains('=') || k.as_bytes().contains(&0) || v.as_bytes().contains(&0)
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

    let cand_ptrs = unsafe { core::slice::from_raw_parts(ctx.cand_ptrs_ptr, ctx.cand_ptrs_len) };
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

fn prepare_output_stdio(mode: StdioMode) -> Result<(Option<OwnedFd>, Option<RawPipeReader>), u32> {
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
