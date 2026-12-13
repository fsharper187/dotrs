use alloc::format;
use alloc::vec::Vec;
use core::ffi::c_long;

use super::{EACCES, EINTR, ENOENT, O_CLOEXEC, O_RDONLY, OwnedFd, ffi, last_errno, last_error};
use crate::process::PalProcessResourceUsage;

const RUSAGE_SELF: i32 = 0;
const SC_PAGESIZE: i32 = 30;
const EPERM: i32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timeval {
    tv_sec: i64,
    tv_usec: i64,
}

#[repr(C)]
struct RUsage {
    ru_utime: Timeval,
    ru_stime: Timeval,
    ru_maxrss: c_long,
    ru_ixrss: c_long,
    ru_idrss: c_long,
    ru_isrss: c_long,
    ru_minflt: c_long,
    ru_majflt: c_long,
    ru_nswap: c_long,
    ru_inblock: c_long,
    ru_oublock: c_long,
    ru_msgsnd: c_long,
    ru_msgrcv: c_long,
    ru_nsignals: c_long,
    ru_nvcsw: c_long,
    ru_nivcsw: c_long,
    // musl の struct rusage 末尾にある __reserved[16] に合わせて領域を確保し、スタック破壊を防ぐ。
    _reserved: [c_long; 16],
}

#[link(name = "c")]
unsafe extern "C" {
    fn getrusage(who: i32, usage: *mut RUsage) -> i32;
    fn sysconf(name: i32) -> c_long;
}

fn timeval_to_nanos(tv: Timeval) -> u64 {
    let secs = if tv.tv_sec > 0 { tv.tv_sec as u64 } else { 0 };
    let usecs = if tv.tv_usec > 0 { tv.tv_usec as u64 } else { 0 };
    secs.saturating_mul(1_000_000_000)
        .saturating_add(usecs.saturating_mul(1_000))
}

fn read_proc_bytes(c_path: &[u8]) -> Result<Vec<u8>, i32> {
    let fd = loop {
        let raw = unsafe { ffi::open(c_path.as_ptr(), O_RDONLY | O_CLOEXEC) };
        if raw >= 0 {
            break OwnedFd(raw);
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        return Err(err);
    };

    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { ffi::read(fd.as_raw(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
        let Ok(len) = usize::try_from(n) else {
            return Err(super::EIO as i32);
        };
        if len == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..len) {
            data.extend_from_slice(chunk);
        }
    }
    Ok(data)
}

fn parse_proc_status_kb(text: &str, key_prefix: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(key_prefix)
            && let Some(num_str) = rest.split_ascii_whitespace().next()
            && let Ok(kb) = num_str.parse::<u64>()
        {
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

fn parse_statm_rss_bytes(page_size: u64) -> Option<u64> {
    let raw = read_proc_bytes(b"/proc/self/statm\0").ok()?;
    let text = core::str::from_utf8(&raw).ok()?;
    let rss_pages = text.split_ascii_whitespace().nth(1)?.parse::<u64>().ok()?;
    Some(rss_pages.saturating_mul(page_size))
}

pub fn current_resource_usage() -> Result<PalProcessResourceUsage, u32> {
    let mut ru = unsafe { core::mem::zeroed::<RUsage>() };
    if unsafe { getrusage(RUSAGE_SELF, &mut ru) } < 0 {
        return Err(last_error());
    }

    let raw_page = unsafe { sysconf(SC_PAGESIZE) };
    let page_size = u64::try_from(raw_page)
        .ok()
        .filter(|&p| p > 0)
        .unwrap_or(4096);
    let maxrss_bytes = if ru.ru_maxrss > 0 {
        (ru.ru_maxrss as u64).saturating_mul(1024)
    } else {
        0
    };

    let status_bytes = read_proc_bytes(b"/proc/self/status\0").ok();
    let status_text = status_bytes
        .as_deref()
        .and_then(|b| core::str::from_utf8(b).ok());

    let vm_rss = status_text.and_then(|t| parse_proc_status_kb(t, "VmRSS:"));
    let vm_hwm = status_text.and_then(|t| parse_proc_status_kb(t, "VmHWM:"));

    let working_set_bytes = parse_statm_rss_bytes(page_size)
        .filter(|&v| v > 0)
        .or(vm_rss)
        .unwrap_or(maxrss_bytes);

    let peak_working_set_bytes = vm_hwm
        .filter(|&v| v > 0)
        .unwrap_or(maxrss_bytes)
        .max(working_set_bytes);

    Ok(PalProcessResourceUsage {
        pid: unsafe { ffi::getpid() as u32 },
        working_set_bytes,
        peak_working_set_bytes,
        user_cpu_nanos: timeval_to_nanos(ru.ru_utime),
        system_cpu_nanos: timeval_to_nanos(ru.ru_stime),
    })
}

pub fn is_running(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(pid_i32) = i32::try_from(pid) else {
        return false;
    };
    if pid_i32 <= 0 {
        return false;
    }
    if pid_i32 == unsafe { ffi::getpid() } {
        return true;
    }

    let rc = unsafe { ffi::kill(pid_i32, 0) };
    if rc != 0 && last_errno() != EPERM {
        return false;
    }

    let path = format!("/proc/{pid_i32}/stat\0");
    match read_proc_bytes(path.as_bytes()) {
        Ok(data) => {
            if let Some(rparen) = data.iter().rposition(|&b| b == b')')
                && let Some(after) = data.get(rparen.saturating_add(1)..)
                && let Some(&state) = after.iter().find(|&&b| !b.is_ascii_whitespace())
            {
                return !matches!(state, b'Z' | b'X' | b'x');
            }
            true
        }
        Err(ENOENT) => false,
        Err(EACCES) | Err(EPERM) | Err(_) => true,
    }
}
