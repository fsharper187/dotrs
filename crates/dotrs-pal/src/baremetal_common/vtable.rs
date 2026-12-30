use crate::PalErrorKind;
use crate::baremetal_common::freelist_alloc;
use crate::baremetal_common::sync_atomic::Mutex;
use crate::runtime_ext::{
    BareMetalConfig, BareMetalFsDriver, BareMetalNetDriver, RuntimeError, RuntimeErrorKind,
};

pub const ERR_UNSUPPORTED_PLATFORM: u32 = 1;
pub const ERR_ALREADY_INITIALIZED: u32 = 2;
pub const ERR_NOT_INITIALIZED: u32 = 3;
pub const ERR_INVALID_INPUT: u32 = 4;
pub const ERR_NOT_FOUND: u32 = 5;
pub const ERR_PERMISSION_DENIED: u32 = 6;
pub const ERR_ALREADY_EXISTS: u32 = 7;
pub const ERR_WOULD_BLOCK: u32 = 8;
pub const ERR_TIMED_OUT: u32 = 9;
pub const ERR_CONNECTION_REFUSED: u32 = 10;
pub const ERR_CONNECTION_RESET: u32 = 11;
pub const ERR_ADDR_IN_USE: u32 = 12;
pub const ERR_IO_ERROR: u32 = 13;

/// `RuntimeError` を `dotrs-pal` 内部の OS エラーコードへ変換します。
pub const fn runtime_error_to_code(err: RuntimeError) -> u32 {
    match err.kind() {
        RuntimeErrorKind::UnsupportedPlatform => ERR_UNSUPPORTED_PLATFORM,
        RuntimeErrorKind::AlreadyInitialized => ERR_ALREADY_INITIALIZED,
        RuntimeErrorKind::NotInitialized => ERR_NOT_INITIALIZED,
        RuntimeErrorKind::InvalidInput => ERR_INVALID_INPUT,
        RuntimeErrorKind::NotFound => ERR_NOT_FOUND,
        RuntimeErrorKind::PermissionDenied => ERR_PERMISSION_DENIED,
        RuntimeErrorKind::AlreadyExists => ERR_ALREADY_EXISTS,
        RuntimeErrorKind::WouldBlock => ERR_WOULD_BLOCK,
        RuntimeErrorKind::TimedOut => ERR_TIMED_OUT,
        RuntimeErrorKind::ConnectionRefused => ERR_CONNECTION_REFUSED,
        RuntimeErrorKind::ConnectionReset => ERR_CONNECTION_RESET,
        RuntimeErrorKind::AddrInUse => ERR_ADDR_IN_USE,
        RuntimeErrorKind::IoError => ERR_IO_ERROR,
    }
}

/// ベアメタル／UEFI 内部エラーコードを `PalErrorKind` へ 1:1 分類します。
pub const fn classify_os_error(code: u32) -> PalErrorKind {
    match code {
        ERR_NOT_FOUND => PalErrorKind::NotFound,
        ERR_PERMISSION_DENIED => PalErrorKind::PermissionDenied,
        ERR_ALREADY_EXISTS | ERR_ALREADY_INITIALIZED => PalErrorKind::AlreadyExists,
        ERR_NOT_INITIALIZED | ERR_INVALID_INPUT => PalErrorKind::InvalidInput,
        ERR_WOULD_BLOCK => PalErrorKind::WouldBlock,
        ERR_TIMED_OUT => PalErrorKind::TimedOut,
        ERR_CONNECTION_REFUSED => PalErrorKind::ConnectionRefused,
        ERR_CONNECTION_RESET => PalErrorKind::ConnectionReset,
        ERR_ADDR_IN_USE => PalErrorKind::AddrInUse,
        _ => PalErrorKind::Other,
    }
}

struct Hooks {
    console_write: Option<fn(&[u8]) -> Result<(), RuntimeError>>,
    console_error_write: Option<fn(&[u8]) -> Result<(), RuntimeError>>,
    console_read: Option<fn(&mut [u8]) -> Result<usize, RuntimeError>>,
    monotonic_micros: Option<fn() -> u64>,
    utc_unix_nanos: Option<fn() -> Option<i128>>,
    sleep_micros: Option<fn(u64)>,
    fill_random: Option<fn(&mut [u8]) -> Result<(), RuntimeError>>,
    exit_handler: Option<fn(i32) -> !>,
    fs_driver: Option<&'static dyn BareMetalFsDriver>,
    net_driver: Option<&'static dyn BareMetalNetDriver>,
}

impl Hooks {
    const fn new() -> Self {
        Self {
            console_write: None,
            console_error_write: None,
            console_read: None,
            monotonic_micros: None,
            utc_unix_nanos: None,
            sleep_micros: None,
            fill_random: None,
            exit_handler: None,
            fs_driver: None,
            net_driver: None,
        }
    }
}

static HOOKS: Mutex<Hooks> = Mutex::new(Hooks::new());

/// ヒープ領域および低水準フック群を VTable へ登録します。
pub fn try_init_bare_metal(config: BareMetalConfig) -> Result<(), RuntimeError> {
    let parts = config.into_parts();
    if let Some(region) = parts.heap {
        freelist_alloc::init_heap(region)?;
    }

    let mut hooks = HOOKS.lock();
    if let Some(f) = parts.console_write {
        hooks.console_write = Some(f);
    }
    if let Some(f) = parts.console_error_write {
        hooks.console_error_write = Some(f);
    }
    if let Some(f) = parts.console_read {
        hooks.console_read = Some(f);
    }
    if let Some(f) = parts.monotonic_micros {
        hooks.monotonic_micros = Some(f);
    }
    if let Some(f) = parts.utc_unix_nanos {
        hooks.utc_unix_nanos = Some(f);
    }
    if let Some(f) = parts.sleep_micros {
        hooks.sleep_micros = Some(f);
    }
    if let Some(f) = parts.fill_random {
        hooks.fill_random = Some(f);
    }
    if let Some(f) = parts.exit_handler {
        hooks.exit_handler = Some(f);
    }
    Ok(())
}

/// ベアメタルファイルシステムドライバを登録します。
pub fn try_register_fs_driver(driver: &'static dyn BareMetalFsDriver) -> Result<(), RuntimeError> {
    HOOKS.lock().fs_driver = Some(driver);
    Ok(())
}

/// ベアメタルネットワークドライバを登録します。
pub fn try_register_net_driver(
    driver: &'static dyn BareMetalNetDriver,
) -> Result<(), RuntimeError> {
    HOOKS.lock().net_driver = Some(driver);
    Ok(())
}

#[cfg(feature = "fs")]
pub fn fs_driver() -> Option<&'static dyn BareMetalFsDriver> {
    HOOKS.lock().fs_driver
}

#[cfg(feature = "net")]
pub fn net_driver() -> Option<&'static dyn BareMetalNetDriver> {
    HOOKS.lock().net_driver
}

pub fn console_write_hook() -> Option<fn(&[u8]) -> Result<(), RuntimeError>> {
    HOOKS.lock().console_write
}

pub fn console_error_write_hook() -> Option<fn(&[u8]) -> Result<(), RuntimeError>> {
    HOOKS.lock().console_error_write
}

pub fn console_read_hook() -> Option<fn(&mut [u8]) -> Result<usize, RuntimeError>> {
    HOOKS.lock().console_read
}

pub fn monotonic_micros_hook() -> Option<fn() -> u64> {
    HOOKS.lock().monotonic_micros
}

pub fn utc_unix_nanos_hook() -> Option<fn() -> Option<i128>> {
    HOOKS.lock().utc_unix_nanos
}

pub fn sleep_micros_hook() -> Option<fn(u64)> {
    HOOKS.lock().sleep_micros
}

pub fn fill_random_hook() -> Option<fn(&mut [u8]) -> Result<(), RuntimeError>> {
    HOOKS.lock().fill_random
}

pub fn exit_handler_hook() -> Option<fn(i32) -> !> {
    HOOKS.lock().exit_handler
}
