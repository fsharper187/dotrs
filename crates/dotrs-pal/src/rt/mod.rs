#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "windows")]
pub use windows::{
    Condvar, Mutex, MutexGuard, ThreadHandle, WindowsHeapAllocator as SystemAllocator,
    classify_os_error, exit_process, fill_random_bytes, now_micros, now_nanos, sleep_ms,
    spawn_thread, utc_now_nanos, write_stdout,
};

#[cfg(target_os = "linux")]
pub use linux::{
    Condvar, LinuxLibcAllocator as SystemAllocator, Mutex, MutexGuard, ThreadHandle,
    classify_os_error, exit_process, fill_random_bytes, now_micros, now_nanos, sleep_ms,
    spawn_thread, utc_now_nanos, write_stdout,
};
