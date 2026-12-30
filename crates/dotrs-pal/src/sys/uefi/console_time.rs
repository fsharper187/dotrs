use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch;
use crate::baremetal_common::vtable;

use super::abi::{
    EFI_ERROR_BIT, EFI_RESET_SHUTDOWN, EFI_RNG_PROTOCOL_GUID, EFI_SUCCESS, EfiRngProtocol,
    EfiSimpleTextOutputProtocol, EfiSystemTable, EfiTime, is_error,
};
use super::stubs::ThreadHandle;
use super::{boot_services, is_boot_mode, runtime_services, uefi_context};

const CONOUT_CHUNK_LEN: usize = 128;

static START_TSC: AtomicU64 = AtomicU64::new(0);
static TSC_PER_USEC: AtomicU64 = AtomicU64::new(0);

fn output_to_protocol(proto: *mut EfiSimpleTextOutputProtocol, bytes: &[u8]) -> bool {
    if proto.is_null() {
        return false;
    }
    let Ok(text) = core::str::from_utf8(bytes) else {
        return output_lossy_to_protocol(proto, bytes);
    };
    let mut buf = [0u16; CONOUT_CHUNK_LEN];
    let mut len = 0usize;
    let mut prev_cr = false;

    for ch in text.chars() {
        if ch == '\n' && !prev_cr {
            if len.saturating_add(3) > CONOUT_CHUNK_LEN {
                flush_u16_chunk(proto, &mut buf, &mut len);
            }
            if let Some(slot) = buf.get_mut(len) {
                *slot = b'\r' as u16;
                len = len.saturating_add(1);
            }
        }
        prev_cr = ch == '\r';

        if len.saturating_add(2) > CONOUT_CHUNK_LEN {
            flush_u16_chunk(proto, &mut buf, &mut len);
        }
        let code_unit = if (ch as u32) <= 0xFFFF {
            ch as u16
        } else {
            b'?' as u16
        };
        if let Some(slot) = buf.get_mut(len) {
            *slot = code_unit;
            len = len.saturating_add(1);
        }
    }

    if len > 0 {
        flush_u16_chunk(proto, &mut buf, &mut len);
    }
    true
}

fn output_lossy_to_protocol(proto: *mut EfiSimpleTextOutputProtocol, bytes: &[u8]) -> bool {
    let mut buf = [0u16; CONOUT_CHUNK_LEN];
    let mut len = 0usize;
    let mut prev_cr = false;

    for &b in bytes {
        if b == b'\n' && !prev_cr {
            if len.saturating_add(3) > CONOUT_CHUNK_LEN {
                flush_u16_chunk(proto, &mut buf, &mut len);
            }
            if let Some(slot) = buf.get_mut(len) {
                *slot = b'\r' as u16;
                len = len.saturating_add(1);
            }
        }
        prev_cr = b == b'\r';

        if len.saturating_add(2) > CONOUT_CHUNK_LEN {
            flush_u16_chunk(proto, &mut buf, &mut len);
        }
        let code_unit = if b < 0x80 { b as u16 } else { b'?' as u16 };
        if let Some(slot) = buf.get_mut(len) {
            *slot = code_unit;
            len = len.saturating_add(1);
        }
    }
    if len > 0 {
        flush_u16_chunk(proto, &mut buf, &mut len);
    }
    true
}

fn flush_u16_chunk(
    proto: *mut EfiSimpleTextOutputProtocol,
    buf: &mut [u16; CONOUT_CHUNK_LEN],
    len: &mut usize,
) {
    let end = (*len).min(CONOUT_CHUNK_LEN.saturating_sub(1));
    if let Some(nul) = buf.get_mut(end) {
        *nul = 0;
    }
    let _ = unsafe { ((*proto).output_string)(proto, buf.as_ptr()) };
    *len = 0;
}

/// 標準出力へバイト列を出力します（VTable フック優先、未登録時は UEFI `ConOut`）。
pub fn write_stdout(bytes: &[u8]) -> bool {
    if let Some(hook) = vtable::console_write_hook() {
        return hook(bytes).is_ok();
    }
    if !is_boot_mode() {
        return true;
    }
    let Some(ctx) = uefi_context() else {
        return false;
    };
    let st = ctx.system_table_ptr() as *mut EfiSystemTable;
    let con_out = unsafe { (*st).con_out };
    output_to_protocol(con_out, bytes)
}

/// 標準エラー出力へバイト列を出力します（VTable フック優先、未登録時は UEFI `StdErr` / `ConOut`）。
pub fn write_stderr(bytes: &[u8]) -> bool {
    if let Some(hook) = vtable::console_error_write_hook() {
        return hook(bytes).is_ok();
    }
    if !is_boot_mode() {
        return true;
    }
    let Some(ctx) = uefi_context() else {
        return false;
    };
    let st = ctx.system_table_ptr() as *mut EfiSystemTable;
    let std_err = unsafe { (*st).std_err };
    let target = if std_err.is_null() {
        unsafe { (*st).con_out }
    } else {
        std_err
    };
    output_to_protocol(target, bytes)
}

fn ensure_tsc_calibrated() -> (u64, u64) {
    let start = START_TSC.load(Ordering::Acquire);
    let per_us = TSC_PER_USEC.load(Ordering::Acquire);
    if start != 0 && per_us != 0 {
        return (start, per_us);
    }

    let t0 = arch::rdtsc();
    let calibrated = if let Some(bs) = boot_services() {
        let _ = unsafe { ((*bs).stall)(1_000) };
        let t1 = arch::rdtsc();
        let diff = t1.saturating_sub(t0);
        if diff >= 100 { diff / 1_000 } else { 1_000 }
    } else {
        1_000
    };
    let final_per_us = calibrated.max(1);
    let _ = START_TSC.compare_exchange(0, t0, Ordering::AcqRel, Ordering::Acquire);
    let _ = TSC_PER_USEC.compare_exchange(0, final_per_us, Ordering::AcqRel, Ordering::Acquire);
    (
        START_TSC.load(Ordering::Acquire),
        TSC_PER_USEC.load(Ordering::Acquire).max(1),
    )
}

/// 単調増加クロック（ナノ秒）を取得します。
pub fn now_nanos() -> u64 {
    if let Some(hook) = vtable::monotonic_micros_hook() {
        return hook().saturating_mul(1_000);
    }
    let (start, per_us) = ensure_tsc_calibrated();
    let elapsed_ticks = arch::rdtsc().saturating_sub(start);
    ((elapsed_ticks as u128)
        .saturating_mul(1_000)
        .checked_div(per_us as u128)
        .unwrap_or(0)) as u64
}

/// 単調増加クロック（マイクロ秒）を取得します。
pub fn now_micros() -> u64 {
    if let Some(hook) = vtable::monotonic_micros_hook() {
        return hook();
    }
    now_nanos() / 1_000
}

/// グレゴリオ暦（年・月・日）を Unix エポック（1970-01-01）からの日数へ変換します。
pub(crate) const fn days_from_civil(year: i64, month: u8, day: u8) -> i64 {
    let m = month as i64;
    let d = day as i64;
    let y = if m <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `EFI_TIME` を Unix エポックからの UTC ナノ秒へ変換します。
pub(crate) fn efi_time_to_unix_nanos(t: &EfiTime) -> Option<i128> {
    if t.year < 1970 || !(1..=12).contains(&t.month) || !(1..=31).contains(&t.day) {
        return None;
    }
    let days = days_from_civil(t.year as i64, t.month, t.day) as i128;
    let secs = days
        .checked_mul(86_400)?
        .checked_add((t.hour as i128) * 3_600)?
        .checked_add((t.minute as i128) * 60)?
        .checked_add(t.second as i128)?;
    let tz_adjusted = if (-1440..=1440).contains(&t.time_zone) {
        secs.checked_add((t.time_zone as i128) * 60)?
    } else {
        secs
    };
    tz_adjusted
        .checked_mul(1_000_000_000)?
        .checked_add(t.nanosecond as i128)
}

/// Unix エポック（1970-01-01T00:00:00Z）からの UTC 経過ナノ秒を取得します。
pub fn utc_now_nanos() -> i128 {
    if let Some(hook) = vtable::utc_unix_nanos_hook() {
        return hook().unwrap_or(0);
    }
    if let Some(rs) = runtime_services() {
        let mut t = EfiTime::zeroed();
        let status = unsafe { ((*rs).get_time)(&mut t, ptr::null_mut()) };
        if !is_error(status)
            && let Some(ns) = efi_time_to_unix_nanos(&t)
        {
            return ns;
        }
    }
    0
}

/// ローカルタイムゾーンの UTC オフセット（分）を返します。
pub fn local_utc_offset_minutes() -> i32 {
    0
}

/// 暗号論的乱数でバッファを充填します（VTable → `EFI_RNG_PROTOCOL` → CPU `RDRAND`）。
pub fn fill_random_bytes(dest: &mut [u8]) -> bool {
    if dest.is_empty() {
        return true;
    }
    if let Some(hook) = vtable::fill_random_hook() {
        return hook(dest).is_ok();
    }
    if let Some(bs) = boot_services() {
        let mut rng_ptr: *mut c_void = ptr::null_mut();
        let status = unsafe {
            ((*bs).locate_protocol)(&EFI_RNG_PROTOCOL_GUID, ptr::null_mut(), &mut rng_ptr)
        };
        if !is_error(status) && !rng_ptr.is_null() {
            let rng = rng_ptr as *mut EfiRngProtocol;
            let rc = unsafe { ((*rng).get_rng)(rng, ptr::null(), dest.len(), dest.as_mut_ptr()) };
            if !is_error(rc) {
                return true;
            }
        }
    }
    arch::fill_random_rdrand(dest)
}

/// 指定ミリ秒だけ待機します（VTable → UEFI `Stall` → `RDTSC` スピン）。
pub fn sleep_ms(millis: u32) {
    if millis == 0 {
        return;
    }
    let micros = (millis as u64).saturating_mul(1_000);
    if let Some(hook) = vtable::sleep_micros_hook() {
        hook(micros);
        return;
    }
    if let Some(bs) = boot_services() {
        let _ = unsafe { ((*bs).stall)(micros as usize) };
        return;
    }
    let target_ns = now_nanos().saturating_add(micros.saturating_mul(1_000));
    while now_nanos() < target_ns {
        arch::cpu_relax();
    }
}

/// 単一スレッド環境の識別子を返します。
pub fn current_thread_id() -> u64 {
    1
}

/// UEFI／ベアメタル環境では OS スレッド生成に非対応のため常に `None` を返します。
pub fn spawn_thread<F>(_f: F) -> Option<ThreadHandle>
where
    F: FnOnce() + Send + 'static,
{
    None
}

/// プロセス／システムを終了します（VTable `exit_handler` → `BootServices->Exit` → `ResetSystem` → `hlt`）。
pub fn exit_process(code: u32) -> ! {
    if let Some(handler) = vtable::exit_handler_hook() {
        handler(code as i32);
    }
    let status = if code == 0 {
        EFI_SUCCESS
    } else {
        EFI_ERROR_BIT | 1
    };
    if let Some(ctx) = uefi_context()
        && let Some(bs) = boot_services()
    {
        let _ = unsafe { ((*bs).exit)(ctx.image_handle_ptr(), status, 0, ptr::null()) };
    }
    if code == 0
        && let Some(rs) = super::runtime_services_for_exit()
    {
        unsafe {
            ((*rs).reset_system)(EFI_RESET_SHUTDOWN, status, 0, ptr::null());
        }
    }
    arch::halt_forever()
}
