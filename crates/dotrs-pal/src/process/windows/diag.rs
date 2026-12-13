use super::{
    ERROR_ACCESS_DENIED, GetCurrentProcess, GetExitCodeProcess, Handle, OwnedHandle, WAIT_TIMEOUT,
    WaitForSingleObject, last_error,
};
use crate::process::PalProcessResourceUsage;

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const STILL_ACTIVE: u32 = 259;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FILETIME {
    dwLowDateTime: u32,
    dwHighDateTime: u32,
}

#[repr(C)]
#[derive(Default)]
struct PROCESS_MEMORY_COUNTERS {
    cb: u32,
    PageFaultCount: u32,
    PeakWorkingSetSize: usize,
    WorkingSetSize: usize,
    QuotaPeakPagedPoolUsage: usize,
    QuotaPagedPoolUsage: usize,
    QuotaPeakNonPagedPoolUsage: usize,
    QuotaNonPagedPoolUsage: usize,
    PagefileUsage: usize,
    PeakPagefileUsage: usize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcessId() -> u32;
    fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> Handle;
    fn K32GetProcessMemoryInfo(
        Process: Handle,
        ppsmemCounters: *mut PROCESS_MEMORY_COUNTERS,
        cb: u32,
    ) -> i32;
    fn GetProcessTimes(
        hProcess: Handle,
        lpCreationTime: *mut FILETIME,
        lpExitTime: *mut FILETIME,
        lpKernelTime: *mut FILETIME,
        lpUserTime: *mut FILETIME,
    ) -> i32;
}

fn filetime_to_nanos(ft: FILETIME) -> u64 {
    let ticks = u64::from(ft.dwLowDateTime) | (u64::from(ft.dwHighDateTime) << 32);
    ticks.saturating_mul(100)
}

pub fn current_resource_usage() -> Result<PalProcessResourceUsage, u32> {
    let process = unsafe { GetCurrentProcess() };
    let pid = unsafe { GetCurrentProcessId() };

    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: core::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    let mem_ok = unsafe { K32GetProcessMemoryInfo(process, &mut counters, counters.cb) };
    if mem_ok == 0 {
        return Err(last_error());
    }

    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let time_ok =
        unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) };
    if time_ok == 0 {
        return Err(last_error());
    }

    let working_set_bytes = counters.WorkingSetSize as u64;
    let peak_working_set_bytes = (counters.PeakWorkingSetSize as u64).max(working_set_bytes);

    Ok(PalProcessResourceUsage {
        pid,
        working_set_bytes,
        peak_working_set_bytes,
        user_cpu_nanos: filetime_to_nanos(user),
        system_cpu_nanos: filetime_to_nanos(kernel),
    })
}

fn check_exit_code_still_active(handle: &OwnedHandle) -> bool {
    let mut exit_code: u32 = 0;
    let ok = unsafe { GetExitCodeProcess(handle.as_raw(), &mut exit_code) };
    ok != 0 && exit_code == STILL_ACTIVE
}

pub fn is_running(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == unsafe { GetCurrentProcessId() } {
        return true;
    }

    let raw_sync = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    if !raw_sync.is_null() {
        let handle = OwnedHandle(raw_sync);
        let wait_status = unsafe { WaitForSingleObject(handle.as_raw(), 0) };
        return wait_status == WAIT_TIMEOUT && check_exit_code_still_active(&handle);
    }

    if last_error() != ERROR_ACCESS_DENIED {
        return false;
    }

    let raw_query = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if !raw_query.is_null() {
        let handle = OwnedHandle(raw_query);
        return check_exit_code_still_active(&handle);
    }

    last_error() == ERROR_ACCESS_DENIED
}
