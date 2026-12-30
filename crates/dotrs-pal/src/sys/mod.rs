#[cfg(target_os = "none")]
pub mod none;

#[cfg(target_os = "uefi")]
pub mod uefi;
