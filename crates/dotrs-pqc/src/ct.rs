use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

/// 2 つの `u8` 値が等しいかを定数時間で判定します（一致時 `1`、不一致時 `0`）。
#[inline]
pub(crate) fn ct_eq_u8(a: u8, b: u8) -> u8 {
    let diff = u16::from(a ^ b);
    let eq = (diff.wrapping_sub(1) >> 8) & 1;
    black_box(eq as u8)
}

/// 2 つの `u32` 値が等しいかを定数時間で判定します（一致時 `1`、不一致時 `0`）。
#[inline]
#[allow(dead_code)]
pub(crate) fn ct_eq_u32(a: u32, b: u32) -> u8 {
    let diff = u64::from(a ^ b);
    let eq = (diff.wrapping_sub(1) >> 32) & 1;
    black_box(eq as u8)
}

/// `a < b` を定数時間で判定します（`a < b` なら `1`、それ以外は `0`）。
#[inline]
pub(crate) fn ct_lt_u32(a: u32, b: u32) -> u32 {
    let d = a.wrapping_sub(b);
    let borrow = (!a & b) | ((!a | b) & d);
    black_box((borrow >> 31) & 1)
}

/// `choice == 0` なら `when_zero`、`choice != 0` なら `when_one` を定数時間で選択します。
#[inline]
#[allow(dead_code)]
pub(crate) fn ct_select_u8(when_zero: u8, when_one: u8, choice: u8) -> u8 {
    let bit = 1u8 ^ ct_eq_u8(choice, 0);
    let mask = black_box(0u8.wrapping_sub(bit));
    when_zero ^ (mask & (when_zero ^ when_one))
}

/// `choice == 0` なら `when_zero`、`choice != 0` なら `when_one` を定数時間で選択します。
#[inline]
#[allow(dead_code)]
pub(crate) fn ct_select_u32(when_zero: u32, when_one: u32, choice: u8) -> u32 {
    let bit = u32::from(1u8 ^ ct_eq_u8(choice, 0));
    let mask = black_box(0u32.wrapping_sub(bit));
    when_zero ^ (mask & (when_zero ^ when_one))
}

/// 2 つの等長バイト列が一致するかを定数時間で判定します（一致時 `1`、不一致時 `0`）。
///
/// 長さが異なる場合は即座に `0` を返します。
pub(crate) fn ct_bytes_eq(a: &[u8], b: &[u8]) -> u8 {
    if a.len() != b.len() {
        return 0;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= black_box(x ^ y);
    }
    ct_eq_u8(diff, 0)
}

/// `choice == 0` なら `when_zero`、`choice != 0` なら `when_one` を `out` へ定数時間でコピーします。
pub(crate) fn ct_select_bytes(when_zero: &[u8], when_one: &[u8], choice: u8, out: &mut [u8]) {
    let bit = 1u8 ^ ct_eq_u8(choice, 0);
    let mask = black_box(0u8.wrapping_sub(bit));
    for ((dst, &z), &o) in out.iter_mut().zip(when_zero.iter()).zip(when_one.iter()) {
        *dst = z ^ (mask & (z ^ o));
    }
}

/// 最適化による消去を抑止しつつ `u16` スライスをゼロクリアします。
#[inline(never)]
pub(crate) fn zeroize_u16s(buf: &mut [u16]) {
    buf.fill(0);
    black_box(buf);
    compiler_fence(Ordering::SeqCst);
}

/// 最適化による消去を抑止しつつ `i32` スライスをゼロクリアします。
#[inline(never)]
#[allow(dead_code)]
pub(crate) fn zeroize_i32s(buf: &mut [i32]) {
    buf.fill(0);
    black_box(buf);
    compiler_fence(Ordering::SeqCst);
}

/// 最適化による消去を抑止しつつ `u32` スライスをゼロクリアします。
#[inline(never)]
#[allow(dead_code)]
pub(crate) fn zeroize_u32s(buf: &mut [u32]) {
    buf.fill(0);
    black_box(buf);
    compiler_fence(Ordering::SeqCst);
}
