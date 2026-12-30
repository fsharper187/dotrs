#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
mod linux;

/// 条件変数（`Condvar::wait_timeout`）の待機結果（タイムアウト有無）を表します。
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitTimeoutResult(pub(crate) bool);

impl WaitTimeoutResult {
    /// 指定した待機時間を超過してタイムアウトした場合に `true` を返します。
    pub const fn timed_out(&self) -> bool {
        self.0
    }
}

#[cfg(target_os = "windows")]
pub use windows::{
    Condvar, Mutex, MutexGuard, ThreadHandle, WindowsHeapAllocator as SystemAllocator,
    classify_os_error, current_thread_id, exit_process, fill_random_bytes,
    local_utc_offset_minutes, now_micros, now_nanos, sleep_ms, spawn_thread, utc_now_nanos,
    write_stdout,
};

#[cfg(target_os = "linux")]
pub use linux::{
    Condvar, LinuxLibcAllocator as SystemAllocator, Mutex, MutexGuard, ThreadHandle,
    classify_os_error, current_thread_id, exit_process, fill_random_bytes,
    local_utc_offset_minutes, now_micros, now_nanos, sleep_ms, spawn_thread, utc_now_nanos,
    write_stdout,
};

#[cfg(target_os = "uefi")]
pub use crate::sys::uefi::{
    Condvar, Mutex, MutexGuard, SystemAllocator, ThreadHandle, classify_os_error,
    current_thread_id, exit_process, fill_random_bytes, local_utc_offset_minutes, now_micros,
    now_nanos, sleep_ms, spawn_thread, utc_now_nanos, write_stdout,
};

#[cfg(target_os = "none")]
pub use crate::sys::none::{
    Condvar, Mutex, MutexGuard, SystemAllocator, ThreadHandle, classify_os_error,
    current_thread_id, exit_process, fill_random_bytes, local_utc_offset_minutes, now_micros,
    now_nanos, sleep_ms, spawn_thread, utc_now_nanos, write_stdout,
};
