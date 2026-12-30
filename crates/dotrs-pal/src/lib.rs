#![no_std]
#![allow(non_snake_case)]

extern crate alloc;

/// OS 非依存の入出力エラー分類
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PalErrorKind {
    NotFound,
    PermissionDenied,
    AlreadyExists,
    DirectoryNotEmpty,
    BrokenPipe,
    ConnectionRefused,
    ConnectionReset,
    ConnectionAborted,
    NotConnected,
    AddrInUse,
    AddrNotAvailable,
    HostNotFound,
    TimedOut,
    OperationCanceled,
    WouldBlock,
    Interrupted,
    InvalidData,
    InvalidInput,
    Other,
}

/// OS 標準のパス区切り文字
#[cfg(any(target_os = "windows", target_os = "uefi"))]
pub const MAIN_SEPARATOR: char = '\\';

/// OS 標準のパス区切り文字
#[cfg(any(target_os = "linux", target_os = "none"))]
pub const MAIN_SEPARATOR: char = '/';

/// OS ごとのバイナリエントリポイントシンボルを生成するマクロ
#[cfg(all(feature = "standalone-runtime", target_os = "windows"))]
#[macro_export]
macro_rules! pal_define_entry {
    ($body:expr) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn mainCRTStartup() -> ! {
            $crate::exit_process($body)
        }
    };
}

/// OS ごとのバイナリエントリポイントシンボルを生成するマクロ
#[cfg(all(feature = "standalone-runtime", target_os = "linux"))]
#[macro_export]
macro_rules! pal_define_entry {
    ($body:expr) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn main(_argc: i32, _argv: *const *const u8) -> i32 {
            $crate::exit_process($body)
        }
    };
}

/// UEFI バイナリエントリポイントシンボル（`efi_main`）を生成するマクロ
#[cfg(all(feature = "standalone-runtime", target_os = "uefi"))]
#[macro_export]
macro_rules! pal_define_entry {
    ($body:expr) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "efiapi" fn efi_main(
            image_handle: *mut core::ffi::c_void,
            system_table: *mut core::ffi::c_void,
        ) -> usize {
            $crate::register_uefi_context(image_handle as usize, system_table as usize);
            let code: u32 = $body;
            if code == 0 {
                0
            } else {
                (1usize << (usize::BITS - 1)) | 1
            }
        }
    };
}

/// 純ベアメタルバイナリエントリポイントシンボル（`_start`）を生成するマクロ
#[cfg(all(feature = "standalone-runtime", target_os = "none"))]
#[macro_export]
macro_rules! pal_define_entry {
    ($body:expr) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn _start() -> ! {
            $crate::exit_process($body)
        }
    };
}

#[cfg(any(target_os = "uefi", target_os = "none"))]
mod arch;
#[cfg(any(target_os = "uefi", target_os = "none"))]
mod baremetal_common;
mod rt;
mod runtime_ext;
#[cfg(any(target_os = "uefi", target_os = "none"))]
mod sys;

pub use rt::*;
pub use runtime_ext::*;
pub use sync::*;
#[cfg(target_os = "uefi")]
#[doc(hidden)]
pub use sys::uefi::register_uefi_context;

pub mod console;
pub mod env;
#[cfg(feature = "fs")]
pub mod fs;
#[cfg(feature = "net")]
pub mod net;
#[cfg(feature = "process")]
pub mod process;
pub mod signal;
pub mod sync;
#[cfg(feature = "tls")]
pub mod tls;
