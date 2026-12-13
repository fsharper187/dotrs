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
#[cfg(target_os = "windows")]
pub const MAIN_SEPARATOR: char = '\\';

/// OS 標準のパス区切り文字
#[cfg(target_os = "linux")]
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

mod rt;

pub use rt::*;
pub use sync::*;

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
