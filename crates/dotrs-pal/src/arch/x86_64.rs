use core::arch::asm;

/// CPUID 命令で `RDRAND` 命令サポートの有無を検査します（汎用レジスタのみ使用）。
pub fn has_rdrand() -> bool {
    let max_leaf: u32;
    unsafe {
        asm!(
            "xchg rbx, {tmp}",
            "cpuid",
            "xchg rbx, {tmp}",
            tmp = out(reg) _,
            inout("eax") 0u32 => max_leaf,
            lateout("ecx") _,
            lateout("edx") _,
            options(nomem, nostack, preserves_flags),
        );
    }
    if max_leaf < 1 {
        return false;
    }
    let ecx: u32;
    unsafe {
        asm!(
            "xchg rbx, {tmp}",
            "cpuid",
            "xchg rbx, {tmp}",
            tmp = out(reg) _,
            inout("eax") 1u32 => _,
            lateout("ecx") ecx,
            lateout("edx") _,
            options(nomem, nostack, preserves_flags),
        );
    }
    (ecx & (1u32 << 30)) != 0
}

/// `RDRAND` 命令で 64 ビット乱数を 1 個取得します（最大 10 回再試行）。
pub fn rdrand_u64() -> Option<u64> {
    for _ in 0..10 {
        let val: u64;
        let ok: u8;
        unsafe {
            asm!(
                "rdrand {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack),
            );
        }
        if ok != 0 {
            return Some(val);
        }
        cpu_relax();
    }
    None
}

/// `RDRAND` が利用可能な場合、指定スライスを乱数バイトで埋めます。
pub fn fill_random_rdrand(dest: &mut [u8]) -> bool {
    if dest.is_empty() {
        return true;
    }
    if !has_rdrand() {
        return false;
    }
    for chunk in dest.chunks_mut(8) {
        let Some(word) = rdrand_u64() else {
            return false;
        };
        let bytes = word.to_ne_bytes();
        for (dst, &src) in chunk.iter_mut().zip(bytes.iter()) {
            *dst = src;
        }
    }
    true
}

/// `RDTSC` 命令でタイムスタンプカウンタを読み取ります。
#[inline]
pub fn rdtsc() -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        asm!(
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// スピン待機時の省電力ヒントを発行します。
#[inline]
pub fn cpu_relax() {
    core::hint::spin_loop();
}

/// 割り込みを無効化して `hlt` 命令で CPU を永久停止します。
pub fn halt_forever() -> ! {
    unsafe {
        asm!("cli", options(nomem, nostack));
    }
    loop {
        unsafe {
            asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}
