#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "windows")]
pub use windows::{
    SignalWaitCancel, install_shutdown_handler, is_shutdown_requested, trigger_shutdown,
    wait_shutdown_cancellable,
};

#[cfg(target_os = "linux")]
pub use linux::{
    SignalWaitCancel, install_shutdown_handler, is_shutdown_requested, trigger_shutdown,
    wait_shutdown_cancellable,
};

#[cfg(target_os = "uefi")]
pub use crate::sys::uefi::stubs::signal::{
    SignalWaitCancel, install_shutdown_handler, is_shutdown_requested, trigger_shutdown,
    wait_shutdown_cancellable,
};

#[cfg(target_os = "none")]
pub use crate::sys::none::stubs::signal::{
    SignalWaitCancel, install_shutdown_handler, is_shutdown_requested, trigger_shutdown,
    wait_shutdown_cancellable,
};
