pub mod abi;
pub mod alloc;
pub mod console_time;
#[cfg(feature = "fs")]
pub mod fs;
#[cfg(feature = "net")]
pub mod net;
pub mod stubs;

use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use crate::baremetal_common::freelist_alloc;
use crate::runtime_ext::{RuntimeError, RuntimeErrorKind, UefiContext};

pub const MODE_UEFI_BOOT: u8 = 0;
pub const MODE_BARE_METAL: u8 = 1;

static RUNTIME_MODE: AtomicU8 = AtomicU8::new(MODE_UEFI_BOOT);
static UEFI_IMAGE_HANDLE: AtomicUsize = AtomicUsize::new(0);
static UEFI_SYSTEM_TABLE: AtomicUsize = AtomicUsize::new(0);

/// `efi_main` 冒頭から `ImageHandle` と `SystemTable` のアドレスを登録します。
#[doc(hidden)]
pub fn register_uefi_context(image_handle: usize, system_table: usize) {
    UEFI_IMAGE_HANDLE.store(image_handle, Ordering::Release);
    UEFI_SYSTEM_TABLE.store(system_table, Ordering::Release);
}

#[inline]
pub fn is_boot_mode() -> bool {
    RUNTIME_MODE.load(Ordering::Acquire) == MODE_UEFI_BOOT
}

/// UEFI Boot Services 有効時のみ `Some(UefiContext)` を返します。
pub fn uefi_context() -> Option<UefiContext> {
    if !is_boot_mode() {
        return None;
    }
    let handle = UEFI_IMAGE_HANDLE.load(Ordering::Acquire);
    let table = UEFI_SYSTEM_TABLE.load(Ordering::Acquire);
    if handle == 0 || table == 0 {
        None
    } else {
        Some(UefiContext::from_raw_addrs(handle, table))
    }
}

/// `BootServices` への安全な参照を返します（Boot Services 有効時のみ）。
pub fn boot_services() -> Option<*mut abi::EfiBootServices> {
    let ctx = uefi_context()?;
    let st = ctx.system_table_ptr() as *mut abi::EfiSystemTable;
    let bs = unsafe { (*st).boot_services };
    if bs.is_null() { None } else { Some(bs) }
}

/// `RuntimeServices` への安全な参照を返します（Boot Services 有効時のみ）。
pub fn runtime_services() -> Option<*mut abi::EfiRuntimeServices> {
    let ctx = uefi_context()?;
    let st = ctx.system_table_ptr() as *mut abi::EfiSystemTable;
    let rs = unsafe { (*st).runtime_services };
    if rs.is_null() { None } else { Some(rs) }
}

/// 終了時（`ExitBootServices` 遷移後を含む）に `ResetSystem` へ到達するための `RuntimeServices` 参照を返します。
pub(crate) fn runtime_services_for_exit() -> Option<*mut abi::EfiRuntimeServices> {
    let table = UEFI_SYSTEM_TABLE.load(Ordering::Acquire);
    if table == 0 {
        return None;
    }
    let st = table as *mut abi::EfiSystemTable;
    let rs = unsafe { (*st).runtime_services };
    if rs.is_null() { None } else { Some(rs) }
}

/// UEFI Boot Services モードからベアメタルモードへ一方向アトミック遷移させます。
pub fn try_enter_bare_metal_mode() -> Result<(), RuntimeError> {
    if !freelist_alloc::is_heap_initialized() {
        return Err(RuntimeError::new(RuntimeErrorKind::NotInitialized));
    }
    match RUNTIME_MODE.compare_exchange(
        MODE_UEFI_BOOT,
        MODE_BARE_METAL,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => Ok(()),
        Err(_) => Err(RuntimeError::new(RuntimeErrorKind::AlreadyInitialized)),
    }
}

#[cfg(feature = "standalone-runtime")]
#[global_allocator]
static GLOBAL_ALLOCATOR: alloc::UefiSystemAllocator = alloc::UefiSystemAllocator;

#[cfg(feature = "standalone-runtime")]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

pub use crate::baremetal_common::sync_atomic::{Condvar, Mutex, MutexGuard};
pub use crate::baremetal_common::vtable::classify_os_error;
pub use alloc::UefiSystemAllocator as SystemAllocator;
pub use console_time::{
    current_thread_id, exit_process, fill_random_bytes, local_utc_offset_minutes, now_micros,
    now_nanos, sleep_ms, spawn_thread, utc_now_nanos, write_stdout,
};
pub use stubs::ThreadHandle;
