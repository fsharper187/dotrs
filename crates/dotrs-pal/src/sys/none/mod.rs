#[cfg(feature = "fs")]
pub mod fs;
#[cfg(feature = "net")]
pub mod net;
pub mod stubs;

use core::alloc::{GlobalAlloc, Layout};

use crate::arch;
use crate::baremetal_common::freelist_alloc;
use crate::baremetal_common::vtable;
use crate::runtime_ext::{RuntimeError, RuntimeErrorKind};

/// 純ベアメタル環境向けフリーリストアロケータラッパー。
pub struct BareMetalSystemAllocator;

unsafe impl GlobalAlloc for BareMetalSystemAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        freelist_alloc::alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        freelist_alloc::dealloc(ptr, layout);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        freelist_alloc::realloc(ptr, layout, new_size)
    }
}

#[cfg(feature = "standalone-runtime")]
#[global_allocator]
static GLOBAL_ALLOCATOR: BareMetalSystemAllocator = BareMetalSystemAllocator;

/// 純ベアメタル環境でのモード遷移確認（ヒープ登録済みなら `Ok(())`、未登録なら `Err(NotInitialized)`）。
pub fn try_enter_bare_metal_mode() -> Result<(), RuntimeError> {
    if freelist_alloc::is_heap_initialized() {
        Ok(())
    } else {
        Err(RuntimeError::new(RuntimeErrorKind::NotInitialized))
    }
}

/// 標準出力へバイト列を出力します（VTable フック登録時のみ呼び出し）。
pub fn write_stdout(bytes: &[u8]) -> bool {
    if let Some(hook) = vtable::console_write_hook() {
        hook(bytes).is_ok()
    } else {
        true
    }
}

/// 標準エラー出力へバイト列を出力します（VTable フック登録時のみ呼び出し）。
pub fn write_stderr(bytes: &[u8]) -> bool {
    if let Some(hook) = vtable::console_error_write_hook() {
        hook(bytes).is_ok()
    } else {
        true
    }
}

/// 単調増加クロック（ナノ秒）を取得します。
pub fn now_nanos() -> u64 {
    if let Some(hook) = vtable::monotonic_micros_hook() {
        return hook().saturating_mul(1_000);
    }
    arch::rdtsc()
}

/// 単調増加クロック（マイクロ秒）を取得します。
pub fn now_micros() -> u64 {
    if let Some(hook) = vtable::monotonic_micros_hook() {
        return hook();
    }
    arch::rdtsc() / 1_000
}

/// Unix エポック（1970-01-01T00:00:00Z）からの UTC 経過ナノ秒を取得します。
pub fn utc_now_nanos() -> i128 {
    if let Some(hook) = vtable::utc_unix_nanos_hook() {
        hook().unwrap_or(0)
    } else {
        0
    }
}

/// ローカルタイムゾーンの UTC オフセット（分）を返します。
pub fn local_utc_offset_minutes() -> i32 {
    0
}

/// 暗号論的乱数バイトを充填します（VTable → CPU `RDRAND`）。
pub fn fill_random_bytes(dest: &mut [u8]) -> bool {
    if dest.is_empty() {
        return true;
    }
    if let Some(hook) = vtable::fill_random_hook() {
        return hook(dest).is_ok();
    }
    arch::fill_random_rdrand(dest)
}

/// 指定ミリ秒だけ待機します（VTable `sleep_micros` または `spin_loop`）。
pub fn sleep_ms(millis: u32) {
    if millis == 0 {
        return;
    }
    let micros = (millis as u64).saturating_mul(1_000);
    if let Some(hook) = vtable::sleep_micros_hook() {
        hook(micros);
        return;
    }
    if let Some(mono) = vtable::monotonic_micros_hook() {
        let target = mono().saturating_add(micros);
        while mono() < target {
            arch::cpu_relax();
        }
        return;
    }
    let target = now_nanos().saturating_add(micros.saturating_mul(1_000));
    while now_nanos() < target {
        arch::cpu_relax();
    }
}

/// 単一スレッド環境の識別子を返します。
pub fn current_thread_id() -> u64 {
    1
}

/// 純ベアメタル環境では OS スレッド生成非対応のため常に `None` を返します。
pub fn spawn_thread<F>(_f: F) -> Option<stubs::ThreadHandle>
where
    F: FnOnce() + Send + 'static,
{
    None
}

/// プロセス／システムを終了します（VTable `exit_handler` → `cli; hlt` 無限ループ）。
pub fn exit_process(code: u32) -> ! {
    if let Some(handler) = vtable::exit_handler_hook() {
        handler(code as i32);
    }
    arch::halt_forever()
}

pub use crate::baremetal_common::sync_atomic::{Condvar, Mutex, MutexGuard};
pub use crate::baremetal_common::vtable::classify_os_error;
pub use BareMetalSystemAllocator as SystemAllocator;
pub use stubs::ThreadHandle;
