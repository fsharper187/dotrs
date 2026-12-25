use crate::ct::ct_lt_u32;
use crate::mldsa::ntt::{MlDsaPoly, PolyVec};
use crate::mldsa::params::{DSA_D, DSA_Q};

/// `0..DSA_Q` を中心剰余表現 `(-(q-1)/2, (q-1)/2]` へ定数時間変換します。
#[inline]
pub(crate) fn to_centered(r: u32) -> i32 {
    let gt = ct_lt_u32((DSA_Q - 1) / 2, r);
    let sub = 0u32.wrapping_sub(gt) & DSA_Q;
    r.wrapping_sub(sub) as i32
}

/// 中心剰余表現の絶対値 `|to_centered(r)|` を定数時間で返します。
#[inline]
pub(crate) fn centered_abs(r: u32) -> u32 {
    let v = to_centered(r);
    let neg_mask = v >> 31;
    ((v ^ neg_mask).wrapping_sub(neg_mask)) as u32
}

/// `(-(q-1)/2, (q-1)/2]` 等の小整数を `0..DSA_Q` へ変換します。
#[inline]
pub(crate) fn from_centered(v: i32) -> u32 {
    let r = v as u32;
    let mask = (v >> 31) as u32;
    r.wrapping_add(mask & DSA_Q)
}

/// FIPS 204 Algorithm 35: `Power2Round(r)`（`d = 13`、`r = r1 * 2^13 + r0`）。
#[inline]
pub(crate) fn power2round(r: u32) -> (u32, i32) {
    let half = 1u32 << (DSA_D - 1);
    let r1 = (r.wrapping_add(half.wrapping_sub(1))) >> DSA_D;
    let r0 = (r as i32).wrapping_sub((r1 << DSA_D) as i32);
    (r1, r0)
}

/// `x / divisor`（`divisor = 2 * gamma2`）を定数時間 Barrett 乗算で求めます。
#[inline]
fn div_by_two_gamma2(x: u32, two_gamma2: u32) -> u32 {
    // 2 * gamma2 は 190_464 (44) または 523_776 (65/87)
    let (mul, shift) = if two_gamma2 == 190_464 {
        (23_091_222u64, 42u32)
    } else {
        (8_396_808u64, 42u32)
    };
    let mut q = ((u64::from(x).wrapping_mul(mul)) >> shift) as u32;
    let prod = q.wrapping_mul(two_gamma2);
    let rem = x.wrapping_sub(prod);
    let ge = 1u32 ^ ct_lt_u32(rem, two_gamma2);
    q = q.wrapping_add(ge);
    q
}

/// FIPS 204 Algorithm 36: `Decompose(r)`（`r = r1 * (2*gamma2) + r0`、`r0 ∈ (-gamma2, gamma2]`）。
#[inline]
pub(crate) fn decompose(r: u32, gamma2: u32) -> (u32, i32) {
    let two_gamma2 = gamma2.wrapping_mul(2);
    let num = r.wrapping_add(gamma2.wrapping_sub(1));
    let q = div_by_two_gamma2(num, two_gamma2);
    let r0 = (r as i32).wrapping_sub((q.wrapping_mul(two_gamma2)) as i32);
    let diff = (r as i32).wrapping_sub(r0) as u32;
    let is_wrap = ((diff ^ (DSA_Q - 1)).wrapping_sub(1) >> 31) & 1;
    let mask = 0u32.wrapping_sub(is_wrap);
    let r1 = q & !mask;
    let r0_adj = r0.wrapping_sub(is_wrap as i32);
    (r1, r0_adj)
}

/// FIPS 204 Algorithm 37: `HighBits(r)`。
#[inline]
pub(crate) fn high_bits(r: u32, gamma2: u32) -> u32 {
    decompose(r, gamma2).0
}

/// FIPS 204 Algorithm 38: `LowBits(r)`。
#[inline]
pub(crate) fn low_bits(r: u32, gamma2: u32) -> i32 {
    decompose(r, gamma2).1
}

/// FIPS 204 Algorithm 39: `MakeHint(z, r)`（`z` は `0..DSA_Q` の `-ct0`）。
#[inline]
pub(crate) fn make_hint(z: u32, r: u32, gamma2: u32) -> u8 {
    let r1 = high_bits(r, gamma2);
    let sum = crate::mldsa::ntt::add_q(r, z);
    let v1 = high_bits(sum, gamma2);
    u8::from(r1 != v1)
}

/// FIPS 204 Algorithm 40: `UseHint(h, r)`。
#[inline]
pub(crate) fn use_hint(h: u8, r: u32, gamma2: u32) -> u32 {
    let m = (DSA_Q - 1) / (gamma2.wrapping_mul(2));
    let (r1, r0) = decompose(r, gamma2);
    if h == 0 {
        return r1;
    }
    if r0 > 0 {
        let next = r1.wrapping_add(1);
        if next == m { 0 } else { next }
    } else if r1 == 0 {
        m.wrapping_sub(1)
    } else {
        r1.wrapping_sub(1)
    }
}

/// 多項式の全係数が `|coeff| < bound` を満たすかを定数時間で検査します。
pub(crate) fn poly_check_norm(poly: &MlDsaPoly, bound: u32) -> bool {
    let mut bad: u32 = 0;
    for &c in &poly.coeffs {
        bad |= 1u32 ^ ct_lt_u32(centered_abs(c), bound);
    }
    bad == 0
}

/// ベクタ内の全多項式が `||v||_inf < bound` を満たすかを定数時間で検査します。
pub(crate) fn vec_check_norm(v: &PolyVec, bound: u32) -> bool {
    let mut ok = true;
    for p in &v.polys {
        if !poly_check_norm(p, bound) {
            ok = false;
        }
    }
    ok
}
