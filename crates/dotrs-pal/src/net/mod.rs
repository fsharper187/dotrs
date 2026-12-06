/// ソケット送受信方向のシャットダウン指定
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownMode {
    Read,
    Write,
    Both,
}

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "windows")]
pub use windows::{RawSocket, ensure_initialized, resolve_host};

#[cfg(target_os = "linux")]
pub use linux::{RawSocket, ensure_initialized, resolve_host};
