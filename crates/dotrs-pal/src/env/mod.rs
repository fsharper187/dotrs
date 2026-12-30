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

/// 現在の CPU アーキテクチャ名を返します。
pub const fn arch_name() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else if cfg!(target_arch = "x86") {
        "x86"
    } else if cfg!(target_arch = "arm") {
        "arm"
    } else {
        "unknown"
    }
}

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub(crate) use linux::with_env_lock;

#[cfg(target_os = "windows")]
pub use windows::{
    NEW_LINE, args, command_line, current_dir, current_exe, flush_stderr, flush_stdout, get_var,
    is_linux, is_privileged_process, is_windows, machine_name, os_name, process_id,
    processor_count, read_stdin, read_stdin_line, remove_var, set_current_dir, set_var,
    uptime_nanos, vars, write_stderr_bytes, write_stderr_str, write_stdout_bytes, write_stdout_str,
};

#[cfg(target_os = "linux")]
pub use linux::{
    NEW_LINE, args, command_line, current_dir, current_exe, flush_stderr, flush_stdout, get_var,
    is_linux, is_privileged_process, is_windows, machine_name, os_name, process_id,
    processor_count, read_stdin, read_stdin_line, remove_var, set_current_dir, set_var,
    uptime_nanos, vars, write_stderr_bytes, write_stderr_str, write_stdout_bytes, write_stdout_str,
};

#[cfg(target_os = "uefi")]
pub use crate::sys::uefi::stubs::env::{
    NEW_LINE, args, command_line, current_dir, current_exe, flush_stderr, flush_stdout, get_var,
    is_linux, is_privileged_process, is_windows, machine_name, os_name, process_id,
    processor_count, read_stdin, read_stdin_line, remove_var, set_current_dir, set_var,
    uptime_nanos, vars, write_stderr_bytes, write_stderr_str, write_stdout_bytes, write_stdout_str,
};

#[cfg(target_os = "none")]
pub use crate::sys::none::stubs::env::{
    NEW_LINE, args, command_line, current_dir, current_exe, flush_stderr, flush_stdout, get_var,
    is_linux, is_privileged_process, is_windows, machine_name, os_name, process_id,
    processor_count, read_stdin, read_stdin_line, remove_var, set_current_dir, set_var,
    uptime_nanos, vars, write_stderr_bytes, write_stderr_str, write_stdout_bytes, write_stdout_str,
};
