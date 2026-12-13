use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::hint::black_box;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{Ordering, compiler_fence};

/// 2 つのバイトスライスが等しいかを定数時間で比較します。
///
/// 長さが異なる場合は即座に `false` を返しますが、長さが一致する場合は
/// 途中で差異が見つかっても早期リターンせず全バイトを走査して比較します。
pub fn fixed_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= black_box(x ^ y);
    }
    let eq = (((diff as u16).wrapping_sub(1)) >> 8) & 1;
    black_box(eq) == 1
}

/// 最適化（Dead Store Elimination）による消去を抑止しつつバイトスライスをゼロクリアします。
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    black_box(buf);
    compiler_fence(Ordering::SeqCst);
}

/// 最適化による消去を抑止しつつ `u32` スライスをゼロクリアします。
#[allow(dead_code)]
#[inline(never)]
pub(crate) fn zeroize_u32s(buf: &mut [u32]) {
    buf.fill(0);
    black_box(buf);
    compiler_fence(Ordering::SeqCst);
}

/// 最適化による消去を抑止しつつ `u64` スライスをゼロクリアします。
#[allow(dead_code)]
#[inline(never)]
pub(crate) fn zeroize_u64s(buf: &mut [u64]) {
    buf.fill(0);
    black_box(buf);
    compiler_fence(Ordering::SeqCst);
}

/// 秘密データを保持するメモリ領域を安全にゼロ化するためのトレイトです。
pub trait Zeroize {
    /// 保持しているメモリ内容をゼロクリアします。
    fn zeroize(&mut self);
}

impl Zeroize for [u8] {
    fn zeroize(&mut self) {
        zeroize_bytes(self);
    }
}

impl Zeroize for [u32] {
    fn zeroize(&mut self) {
        zeroize_u32s(self);
    }
}

impl Zeroize for [u64] {
    fn zeroize(&mut self) {
        zeroize_u64s(self);
    }
}

impl<const N: usize> Zeroize for [u8; N] {
    fn zeroize(&mut self) {
        zeroize_bytes(self.as_mut_slice());
    }
}

impl<const N: usize> Zeroize for [u32; N] {
    fn zeroize(&mut self) {
        zeroize_u32s(self.as_mut_slice());
    }
}

impl<const N: usize> Zeroize for [u64; N] {
    fn zeroize(&mut self) {
        zeroize_u64s(self.as_mut_slice());
    }
}

impl<T: Zeroize + ?Sized> Zeroize for Box<T> {
    fn zeroize(&mut self) {
        self.as_mut().zeroize();
    }
}

impl Zeroize for Vec<u8> {
    fn zeroize(&mut self) {
        let cap = self.capacity();
        if cap > 0 {
            self.fill(0);
            self.resize(cap, 0);
            zeroize_bytes(self.as_mut_slice());
            self.clear();
        }
    }
}

impl Zeroize for String {
    fn zeroize(&mut self) {
        core::mem::take(self).into_bytes().zeroize();
    }
}

/// ドロップ時に内部の秘密値を自動的にゼロクリアするラッパー型です。
///
/// `Debug` 出力は常に `"Zeroizing([REDACTED])"` となり、秘密内容がログへ出力されません。
pub struct Zeroizing<T: Zeroize> {
    value: T,
}

impl<T: Zeroize> Zeroizing<T> {
    /// 指定された値をラップし、ドロップ時に自動ゼロ化される `Zeroizing` を生成します。
    pub const fn new(value: T) -> Self {
        Self { value }
    }
}

impl<T: Zeroize> Deref for Zeroizing<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl<T: Zeroize> DerefMut for Zeroizing<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

impl<T: Zeroize> AsRef<T> for Zeroizing<T> {
    fn as_ref(&self) -> &T {
        &self.value
    }
}

impl<T: Zeroize> AsMut<T> for Zeroizing<T> {
    fn as_mut(&mut self) -> &mut T {
        &mut self.value
    }
}

impl<T: Zeroize> From<T> for Zeroizing<T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<T: Zeroize + Clone> Clone for Zeroizing<T> {
    fn clone(&self) -> Self {
        Self::new(self.value.clone())
    }
}

impl<T: Zeroize + Default> Default for Zeroizing<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T: Zeroize> Zeroize for Zeroizing<T> {
    fn zeroize(&mut self) {
        self.value.zeroize();
    }
}

impl<T: Zeroize> Drop for Zeroizing<T> {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl<T: Zeroize> fmt::Debug for Zeroizing<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Zeroizing([REDACTED])")
    }
}

/// 2 つの `u8` 値が等しいかを定数時間で判定します（一致時 `1`、不一致時 `0`）。
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn ct_eq_u8(a: u8, b: u8) -> u8 {
    let diff = (a ^ b) as u16;
    let eq = (diff.wrapping_sub(1) >> 8) & 1;
    black_box(eq as u8)
}

/// 2 つの `u32` 値が等しいかを定数時間で判定します（一致時 `1`、不一致時 `0`）。
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn ct_eq_u32(a: u32, b: u32) -> u8 {
    let diff = (a ^ b) as u64;
    let eq = (diff.wrapping_sub(1) >> 32) & 1;
    black_box(eq as u8)
}

/// `a < b` を定数時間で判定します（`a < b` なら `1`、それ以外は `0`）。
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn ct_lt_u64(a: u64, b: u64) -> u64 {
    let d = a.wrapping_sub(b);
    let borrow = (!a & b) | ((!a | b) & d);
    (black_box(borrow) >> 63) & 1
}

/// `choice == 0` なら `a`、`choice != 0` なら `b` を定数時間で選択します。
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn ct_select_u8(a: u8, b: u8, choice: u8) -> u8 {
    let bit = 1u8 ^ ct_eq_u8(choice, 0);
    let mask = black_box(0u8.wrapping_sub(bit));
    a ^ (mask & (a ^ b))
}

/// `choice == 0` なら `a`、`choice != 0` なら `b` を定数時間で選択します。
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn ct_select_u32(a: u32, b: u32, choice: u8) -> u32 {
    let bit = (1u8 ^ ct_eq_u8(choice, 0)) as u32;
    let mask = black_box(0u32.wrapping_sub(bit));
    a ^ (mask & (a ^ b))
}

/// `choice == 0` なら `a`、`choice != 0` なら `b` を定数時間で選択します。
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn ct_select_u64(a: u64, b: u64, choice: u8) -> u64 {
    let bit = (1u8 ^ ct_eq_u8(choice, 0)) as u64;
    let mask = black_box(0u64.wrapping_sub(bit));
    a ^ (mask & (a ^ b))
}

/// `swap != 0` のときに限り 2 つの固定長 `u64` リム配列を定数時間で交換します。
#[allow(dead_code)]
#[inline(always)]
pub(crate) fn ct_cswap_limbs<const N: usize>(a: &mut [u64; N], b: &mut [u64; N], swap: u8) {
    let bit = (1u8 ^ ct_eq_u8(swap, 0)) as u64;
    let mask = black_box(0u64.wrapping_sub(bit));
    for (x, y) in a.iter_mut().zip(b.iter_mut()) {
        let t = mask & (*x ^ *y);
        *x ^= t;
        *y ^= t;
    }
}
