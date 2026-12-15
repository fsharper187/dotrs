use alloc::format;
use core::cmp::Ordering;
use core::convert::TryFrom;
use core::hash::{Hash, Hasher};
use core::ops::{
    Add, AddAssign, Div, DivAssign, Mul, MulAssign, Neg, Rem, RemAssign, Sub, SubAssign,
};

use crate::math::MidpointRounding;

use super::{Decimal, MAX_MANTISSA, SIGN_MASK};

/// 192 bit 符号なし整数（リトルエンディアン 3 ワード）
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct U192(pub(super) [u64; 3]);

impl U192 {
    pub(super) const fn is_zero(self) -> bool {
        let Self([w0, w1, w2]) = self;
        w0 == 0 && w1 == 0 && w2 == 0
    }

    pub(super) const fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0])
    }

    pub(super) const fn to_u128(self) -> Option<u128> {
        let Self([w0, w1, w2]) = self;
        if w2 != 0 {
            return None;
        }
        Some((w0 as u128) | ((w1 as u128) << 64))
    }

    pub(super) const fn add(self, rhs: Self) -> (Self, bool) {
        let Self([a0, a1, a2]) = self;
        let Self([b0, b1, b2]) = rhs;

        let (s0, c0) = a0.overflowing_add(b0);
        let (s1_tmp, c1_a) = a1.overflowing_add(b1);
        let (s1, c1_b) = s1_tmp.overflowing_add(if c0 { 1 } else { 0 });
        let c1 = c1_a || c1_b;

        let (s2_tmp, c2_a) = a2.overflowing_add(b2);
        let (s2, c2_b) = s2_tmp.overflowing_add(if c1 { 1 } else { 0 });
        (Self([s0, s1, s2]), c2_a || c2_b)
    }

    const fn sub_raw(self, rhs: Self) -> (Self, bool) {
        let Self([a0, a1, a2]) = self;
        let Self([b0, b1, b2]) = rhs;

        let (d0, borrow0) = a0.overflowing_sub(b0);
        let (d1_tmp, borrow1_a) = a1.overflowing_sub(b1);
        let (d1, borrow1_b) = d1_tmp.overflowing_sub(if borrow0 { 1 } else { 0 });
        let borrow1 = borrow1_a || borrow1_b;

        let (d2_tmp, borrow2_a) = a2.overflowing_sub(b2);
        let (d2, borrow2_b) = d2_tmp.overflowing_sub(if borrow1 { 1 } else { 0 });
        (Self([d0, d1, d2]), borrow2_a || borrow2_b)
    }

    pub(super) const fn sub(self, rhs: Self) -> Self {
        let (diff, underflow) = self.sub_raw(rhs);
        if underflow { Self([0, 0, 0]) } else { diff }
    }

    pub(super) const fn mul_u128(a: u128, b: u128) -> Self {
        let a0 = a as u64 as u128;
        let a1 = (a >> 64) as u64 as u128;
        let b0 = b as u64 as u128;
        let b1 = (b >> 64) as u64 as u128;

        let p00 = a0 * b0;
        let p01 = a0 * b1;
        let p10 = a1 * b0;
        let p11 = a1 * b1;

        let w0 = p00 as u64;
        let carry0 = p00 >> 64;

        let t1 = carry0 + (p01 as u64 as u128) + (p10 as u64 as u128);
        let w1 = t1 as u64;
        let carry1 = t1 >> 64;

        let t2 = carry1 + (p01 >> 64) + (p10 >> 64) + p11;
        let w2 = t2 as u64;

        Self([w0, w1, w2])
    }

    const fn shl1_with_bit(self, lsb: bool) -> (Self, bool) {
        let Self([w0, w1, w2]) = self;
        let carry = (w2 >> 63) != 0;
        let nw0 = (w0 << 1) | if lsb { 1 } else { 0 };
        let nw1 = (w1 << 1) | (w0 >> 63);
        let nw2 = (w2 << 1) | (w1 >> 63);
        (Self([nw0, nw1, nw2]), carry)
    }

    pub(super) fn div_rem(self, den: Self) -> (Self, Self) {
        if den.is_zero() {
            return (Self([0, 0, 0]), Self([0, 0, 0]));
        }
        if self < den {
            return (Self([0, 0, 0]), self);
        }
        let Self([w0, w1, w2]) = self;
        let mut q = Self([0, 0, 0]);
        let mut rem = Self([0, 0, 0]);
        let mut started = false;
        for word in [w2, w1, w0] {
            if !started && word == 0 {
                continue;
            }
            let lead = if started { 0 } else { word.leading_zeros() };
            started = true;
            let mut cur = word << lead;
            for _ in lead..64 {
                let top_bit = (cur >> 63) != 0;
                cur <<= 1;
                let (shifted, carry) = rem.shl1_with_bit(top_bit);
                let take = carry || shifted >= den;
                let (next_q, _) = q.shl1_with_bit(take);
                q = next_q;
                rem = if take {
                    shifted.sub_raw(den).0
                } else {
                    shifted
                };
            }
        }
        (q, rem)
    }

    pub(super) const fn mul_u64(self, rhs: u64) -> Option<Self> {
        let Self([a0, a1, a2]) = self;
        let r = rhs as u128;

        let p0 = (a0 as u128) * r;
        let p1 = (a1 as u128) * r + (p0 >> 64);
        let p2 = (a2 as u128) * r + (p1 >> 64);
        if (p2 >> 64) != 0 {
            return None;
        }
        Some(Self([p0 as u64, p1 as u64, p2 as u64]))
    }

    pub(super) fn mul_pow10(mut self, mut exp: u8) -> Option<Self> {
        while exp > 19 {
            self = self.mul_u64(10_000_000_000_000_000_000)?;
            exp -= 19;
        }
        if exp == 0 {
            return Some(self);
        }
        let factor = pow10_u64(exp);
        if factor == 0 {
            return None;
        }
        self.mul_u64(factor)
    }

    pub(super) const fn div_rem_u32(self, divisor: u32) -> (Self, u32) {
        if divisor == 0 {
            return (Self([0, 0, 0]), 0);
        }
        let Self([w0, w1, w2]) = self;
        let d = divisor as u128;

        let q2 = (w2 as u128) / d;
        let r2 = (w2 as u128) % d;

        let n1 = (r2 << 64) | (w1 as u128);
        let q1 = n1 / d;
        let r1 = n1 % d;

        let n0 = (r1 << 64) | (w0 as u128);
        let q0 = n0 / d;
        let r0 = n0 % d;

        (Self([q0 as u64, q1 as u64, q2 as u64]), r0 as u32)
    }
}

impl Ord for U192 {
    fn cmp(&self, other: &Self) -> Ordering {
        let Self([a0, a1, a2]) = *self;
        let Self([b0, b1, b2]) = *other;
        a2.cmp(&b2)
            .then_with(|| a1.cmp(&b1))
            .then_with(|| a0.cmp(&b0))
    }
}

impl PartialOrd for U192 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

const fn pow10_u64(exp: u8) -> u64 {
    match 10u64.checked_pow(exp as u32) {
        Some(v) => v,
        None => 0,
    }
}

pub(super) const fn should_round_up(
    rem: u32,
    sticky_nonzero: bool,
    is_odd: bool,
    is_negative: bool,
    mode: MidpointRounding,
) -> bool {
    if rem == 0 && !sticky_nonzero {
        return false;
    }
    match mode {
        MidpointRounding::ToEven => rem > 5 || (rem == 5 && (sticky_nonzero || is_odd)),
        MidpointRounding::AwayFromZero => rem >= 5,
        MidpointRounding::ToZero => false,
        MidpointRounding::ToNegativeInfinity => is_negative,
        MidpointRounding::ToPositiveInfinity => !is_negative,
    }
}

/// 192 bit 中間値・初期スティッキー情報・スケールを指定された丸めモードで 96 bit `Decimal` へ収めます。
pub(super) fn fit_u192_with_sticky(
    mut val: U192,
    mut scale: u32,
    initial_sticky: bool,
    is_negative: bool,
    mode: MidpointRounding,
) -> Option<Decimal> {
    let max_u192 = U192::from_u128(MAX_MANTISSA);
    let mut last_rem: u32 = 0;
    let mut sticky_nonzero = initial_sticky;
    let mut dropped_any = false;

    if scale > (Decimal::MAX_SCALE as u32) + 64 {
        dropped_any = true;
        sticky_nonzero = initial_sticky || !val.is_zero();
        val = U192([0, 0, 0]);
        scale = Decimal::MAX_SCALE as u32;
    }

    while (scale > Decimal::MAX_SCALE as u32 || val > max_u192) && scale > 0 {
        if dropped_any && last_rem != 0 {
            sticky_nonzero = true;
        }
        let (q, rem) = val.div_rem_u32(10);
        val = q;
        last_rem = rem;
        dropped_any = true;
        scale -= 1;
    }

    if val > max_u192 {
        return None;
    }

    if dropped_any {
        let U192([w0, _, _]) = val;
        if should_round_up(last_rem, sticky_nonzero, (w0 & 1) != 0, is_negative, mode) {
            let (inc, carry) = val.add(U192::from_u128(1));
            if carry {
                return None;
            }
            val = inc;
            if val > max_u192 {
                if scale == 0 {
                    return None;
                }
                let (q, rem) = val.div_rem_u32(10);
                scale -= 1;
                let U192([qw0, _, _]) = q;
                val = if should_round_up(rem, false, (qw0 & 1) != 0, is_negative, mode) {
                    let (q_inc, q_carry) = q.add(U192::from_u128(1));
                    if q_carry {
                        return None;
                    }
                    q_inc
                } else {
                    q
                };
                if val > max_u192 {
                    return None;
                }
            }
        }
    }

    let mantissa = val.to_u128()?;
    if mantissa == 0 {
        return Some(Decimal::ZERO);
    }
    Decimal::from_u128_with_scale(mantissa, is_negative, scale as u8)
}

/// 192 bit 中間値とスケールを指定された丸めモードで 96 bit `Decimal` へ収めます。
pub(super) fn fit_u192_to_decimal(
    val: U192,
    scale: u8,
    is_negative: bool,
    mode: MidpointRounding,
) -> Option<Decimal> {
    fit_u192_with_sticky(val, scale as u32, false, is_negative, mode)
}

impl PartialEq for Decimal {
    fn eq(&self, other: &Self) -> bool {
        let a = self.normalize();
        let b = other.normalize();
        a.lo == b.lo && a.mid == b.mid && a.hi == b.hi && a.flags == b.flags
    }
}

impl Eq for Decimal {}

impl Hash for Decimal {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let n = self.normalize();
        n.flags.hash(state);
        n.lo.hash(state);
        n.mid.hash(state);
        n.hi.hash(state);
    }
}

impl Ord for Decimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let a_zero = self.is_zero();
        let b_zero = other.is_zero();
        if a_zero && b_zero {
            return Ordering::Equal;
        }
        let a_neg = self.is_negative();
        let b_neg = other.is_negative();
        match (a_neg, b_neg) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }

        let a_scale = self.scale();
        let b_scale = other.scale();
        let mut a_val = U192::from_u128(self.mantissa_u128());
        let mut b_val = U192::from_u128(other.mantissa_u128());
        if a_scale < b_scale {
            if let Some(scaled) = a_val.mul_pow10(b_scale - a_scale) {
                a_val = scaled;
            } else {
                return if a_neg {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
        } else if b_scale < a_scale {
            if let Some(scaled) = b_val.mul_pow10(a_scale - b_scale) {
                b_val = scaled;
            } else {
                return if a_neg {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
        }

        let mag_ord = a_val.cmp(&b_val);
        if a_neg { mag_ord.reverse() } else { mag_ord }
    }
}

impl PartialOrd for Decimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Decimal {
    /// 符号を反転した `Decimal` を返します。ゼロの場合は正のゼロを返します。
    pub fn checked_neg(self) -> Option<Self> {
        if self.is_zero() {
            Some(Self {
                lo: 0,
                mid: 0,
                hi: 0,
                flags: self.flags & !SIGN_MASK,
            })
        } else {
            Some(Self {
                lo: self.lo,
                mid: self.mid,
                hi: self.hi,
                flags: self.flags ^ SIGN_MASK,
            })
        }
    }

    /// 厳密検査付きの加算を行います。オーバーフロー時は `None` を返します。
    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let lhs_scale = self.scale();
        let rhs_scale = rhs.scale();
        let target_scale = lhs_scale.max(rhs_scale);
        if self.is_zero() && rhs.is_zero() {
            return Some(Self::from_raw(0, 0, 0, false, target_scale));
        }
        if rhs.is_zero() && rhs_scale <= lhs_scale {
            return Some(self);
        }
        if self.is_zero() && lhs_scale <= rhs_scale {
            return Some(rhs);
        }

        let lhs_u = U192::from_u128(self.mantissa_u128())
            .mul_pow10(target_scale.saturating_sub(lhs_scale))?;
        let rhs_u = U192::from_u128(rhs.mantissa_u128())
            .mul_pow10(target_scale.saturating_sub(rhs_scale))?;

        let lhs_neg = self.is_negative();
        let rhs_neg = rhs.is_negative();
        let (res_u, res_neg) = if lhs_neg == rhs_neg {
            let (sum, carry) = lhs_u.add(rhs_u);
            if carry {
                return None;
            }
            (sum, lhs_neg)
        } else {
            match lhs_u.cmp(&rhs_u) {
                Ordering::Equal => return Some(Self::from_raw(0, 0, 0, false, target_scale)),
                Ordering::Greater => (lhs_u.sub(rhs_u), lhs_neg),
                Ordering::Less => (rhs_u.sub(lhs_u), rhs_neg),
            }
        };

        fit_u192_to_decimal(res_u, target_scale, res_neg, MidpointRounding::ToEven)
    }

    /// 厳密検査付きの減算を行います。オーバーフロー時は `None` を返します。
    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let neg_rhs = rhs.checked_neg()?;
        self.checked_add(neg_rhs)
    }

    /// 厳密検査付きの乗算を行います。28 桁超過時は `ToEven` で丸め、96 bit 整数部超過時は `None` を返します。
    pub fn checked_mul(self, rhs: Self) -> Option<Self> {
        if self.is_zero() || rhs.is_zero() {
            return Some(Self::ZERO);
        }
        let res_neg = self.is_negative() ^ rhs.is_negative();
        let prod = U192::mul_u128(self.mantissa_u128(), rhs.mantissa_u128());
        let raw_scale = self.scale().saturating_add(rhs.scale());
        fit_u192_to_decimal(prod, raw_scale, res_neg, MidpointRounding::ToEven)
    }

    const fn saturated(is_neg: bool) -> Self {
        if is_neg { Self::MIN } else { Self::MAX }
    }

    /// 飽和加算を行います。オーバーフロー時は `Decimal::MIN` または `Decimal::MAX` へ飽和します。
    pub fn saturating_add(self, rhs: Self) -> Self {
        match self.checked_add(rhs) {
            Some(v) => v,
            None => Self::saturated(self.is_negative()),
        }
    }

    /// 飽和減算を行います。オーバーフロー時は `Decimal::MIN` または `Decimal::MAX` へ飽和します。
    pub fn saturating_sub(self, rhs: Self) -> Self {
        match self.checked_sub(rhs) {
            Some(v) => v,
            None => Self::saturated(self.is_negative()),
        }
    }

    /// 飽和乗算を行います。オーバーフロー時は符号に応じた `Decimal::MIN` または `Decimal::MAX` へ飽和します。
    pub fn saturating_mul(self, rhs: Self) -> Self {
        match self.checked_mul(rhs) {
            Some(v) => v,
            None => Self::saturated(self.is_negative() ^ rhs.is_negative()),
        }
    }

    /// 除算を行います（既定は `MidpointRounding::ToEven`）。ゼロ除算または結果オーバーフロー時は `None`。
    pub fn checked_div(self, rhs: Self) -> Option<Self> {
        self.checked_div_with_rounding(rhs, MidpointRounding::ToEven)
    }

    /// 丸めモードを指定して 192 bit 精密除算を行います。ゼロ除算または結果オーバーフロー時は `None`。
    pub fn checked_div_with_rounding(self, rhs: Self, mode: MidpointRounding) -> Option<Self> {
        if rhs.is_zero() {
            return None;
        }
        if self.is_zero() {
            return Some(Self::ZERO);
        }

        let result_negative = self.is_negative() ^ rhs.is_negative();
        let lhs = self.normalize();
        let rhs_n = rhs.normalize();

        let mut num = U192::from_u128(lhs.mantissa_u128());
        let den = U192::from_u128(rhs_n.mantissa_u128());
        let scale_diff = (lhs.scale() as i32) - (rhs_n.scale() as i32);

        let mut result_scale: u8 = if scale_diff < 0 {
            let exp = (-scale_diff) as u8;
            num = num.mul_pow10(exp)?;
            0
        } else {
            scale_diff as u8
        };

        let (q_init, mut rem) = num.div_rem(den);
        let Some(mut q) = q_init.to_u128() else {
            return None;
        };
        if q > MAX_MANTISSA {
            return None;
        }

        while !rem.is_zero() && result_scale < Self::MAX_SCALE {
            let Some(rem10) = rem.mul_u64(10) else {
                break;
            };
            let (digit_u192, next_rem) = rem10.div_rem(den);
            let Some(digit) = digit_u192.to_u128() else {
                break;
            };
            let Some(candidate) = q.checked_mul(10).and_then(|v| v.checked_add(digit)) else {
                break;
            };
            if candidate > MAX_MANTISSA {
                break;
            }
            q = candidate;
            rem = next_rem;
            result_scale += 1;
        }

        if rem.is_zero() {
            let neg = if q == 0 { false } else { result_negative };
            return Self::from_u128_with_scale(q, neg, result_scale).map(|d| d.normalize());
        }

        let (rem2, _) = rem.add(rem);
        let cmp_half = rem2.cmp(&den);
        let round_up = match mode {
            MidpointRounding::ToEven => {
                cmp_half == Ordering::Greater || (cmp_half == Ordering::Equal && (q & 1) != 0)
            }
            MidpointRounding::AwayFromZero => cmp_half != Ordering::Less,
            MidpointRounding::ToZero => false,
            MidpointRounding::ToNegativeInfinity => result_negative,
            MidpointRounding::ToPositiveInfinity => !result_negative,
        };

        if round_up {
            let inc = U192::from_u128(q + 1);
            fit_u192_to_decimal(inc, result_scale, result_negative, mode)
        } else {
            let neg = if q == 0 { false } else { result_negative };
            Self::from_u128_with_scale(q, neg, result_scale)
        }
    }

    /// 剰余を計算します（ゼロ除算時は `None`）。符号は被除数 `self` に従います。
    pub fn checked_rem(self, rhs: Self) -> Option<Self> {
        if rhs.is_zero() {
            return None;
        }
        if self.is_zero() {
            return Some(Self::ZERO);
        }

        let lhs_scale = self.scale();
        let rhs_scale = rhs.scale();
        let target_scale = lhs_scale.max(rhs_scale);

        let lhs_scaled =
            U192::from_u128(self.mantissa_u128()).mul_pow10(target_scale - lhs_scale)?;
        let rhs_scaled =
            U192::from_u128(rhs.mantissa_u128()).mul_pow10(target_scale - rhs_scale)?;
        let (_, rem) = lhs_scaled.div_rem(rhs_scaled);
        let rem_u128 = rem.to_u128()?;
        let neg = rem_u128 != 0 && self.is_negative();
        Self::from_u128_with_scale(rem_u128, neg, target_scale)
    }

    fn div_or_saturate(self, rhs: Self) -> Self {
        if rhs.is_zero() {
            return Self::ZERO;
        }
        match self.checked_div(rhs) {
            Some(v) => v,
            None => Self::saturated(self.is_negative() ^ rhs.is_negative()),
        }
    }

    fn rem_or_zero(self, rhs: Self) -> Self {
        match self.checked_rem(rhs) {
            Some(v) => v,
            None => Self::ZERO,
        }
    }

    /// 指定した小数点以下桁数へ `MidpointRounding::ToEven` で丸めます。
    pub fn round(&self, decimals: u8) -> Self {
        self.round_with_mode(decimals, MidpointRounding::ToEven)
    }

    /// 丸めモードを指定して、指定した小数点以下桁数へ丸めます。
    pub fn round_with_mode(&self, decimals: u8, mode: MidpointRounding) -> Self {
        let cur_scale = self.scale();
        if decimals >= cur_scale {
            return if self.is_zero() { self.abs() } else { *self };
        }
        let diff = cur_scale - decimals;
        let is_neg = self.is_negative();
        let mut val = self.mantissa_u128();
        let mut last_rem: u32 = 0;
        let mut sticky_nonzero = false;

        for i in 0..diff {
            if i > 0 && last_rem != 0 {
                sticky_nonzero = true;
            }
            last_rem = (val % 10) as u32;
            val /= 10;
        }

        if should_round_up(last_rem, sticky_nonzero, (val & 1) != 0, is_neg, mode) {
            val += 1;
        }
        let neg = if val == 0 { false } else { is_neg };
        match Self::from_u128_with_scale(val, neg, decimals) {
            Some(d) => d,
            None => Self::ZERO,
        }
    }

    /// 0 方向へ切り捨てた整数部を返します。
    pub fn trunc(&self) -> Self {
        self.round_with_mode(0, MidpointRounding::ToZero)
    }

    /// 負の無限大方向へ切り下げた最大の整数を返します。
    pub fn floor(&self) -> Self {
        self.round_with_mode(0, MidpointRounding::ToNegativeInfinity)
    }

    /// 正の無限大方向へ切り上げた最小の整数を返します。
    pub fn ceil(&self) -> Self {
        self.round_with_mode(0, MidpointRounding::ToPositiveInfinity)
    }

    /// 小数部（`self - self.trunc()`）を返します。
    pub fn fract(&self) -> Self {
        match self.checked_sub(self.trunc()) {
            Some(v) => v,
            None => Self::ZERO,
        }
    }

    /// 0 方向へ切り捨てた整数部を `i64` へ変換します（範囲外時は `None`）。
    pub fn to_i64(&self) -> Option<i64> {
        i64::try_from(self.trunc().mantissa_i128()).ok()
    }

    /// 0 方向へ切り捨てた整数部を `u64` へ変換します（負数・範囲外時は `None`）。
    pub fn to_u64(&self) -> Option<u64> {
        u64::try_from(self.trunc().mantissa_i128()).ok()
    }

    /// 0 方向へ切り捨てた整数部を `i128` へ変換します。
    pub fn to_i128(&self) -> Option<i128> {
        Some(self.trunc().mantissa_i128())
    }

    /// `f64` から `Decimal` へ変換します（`NaN` / `Infinity` / 表現範囲外は `None`）。
    pub fn try_from_f64(value: f64) -> Option<Self> {
        if !value.is_finite()
            || crate::math::Math::abs(value) >= 79_228_162_514_264_337_593_543_950_336.0
        {
            return None;
        }
        if value == 0.0 {
            return Some(Self::ZERO);
        }
        let text = format!("{value:e}");
        Self::try_parse(&text)
    }

    /// `Decimal` を `f64` へ変換します。
    pub fn to_f64(&self) -> f64 {
        if self.is_zero() {
            return 0.0;
        }
        let mut buf = [0u8; 64];
        let s = super::format::format_decimal_buf(self, &mut buf);
        match s.parse::<f64>() {
            Ok(v) => v,
            Err(_) => 0.0,
        }
    }
}

/// 符号反転演算子です（ゼロの場合は正のゼロを返します）。
impl Neg for Decimal {
    type Output = Self;

    fn neg(self) -> Self::Output {
        match self.checked_neg() {
            Some(v) => v,
            None => Self::ZERO,
        }
    }
}

/// 参照に対する符号反転演算子です。
impl Neg for &Decimal {
    type Output = Decimal;

    fn neg(self) -> Self::Output {
        (*self).neg()
    }
}

macro_rules! impl_decimal_binop {
    ($trait:ident, $method:ident, $assign_trait:ident, $assign_method:ident, $delegate:ident) => {
        /// 算術演算子です。ゼロ除算・オーバーフロー時はパニックせず飽和または `ZERO` を返すため、厳密検査には `checked_*` を使用してください。
        impl $trait for Decimal {
            type Output = Self;
            fn $method(self, rhs: Self) -> Self::Output {
                self.$delegate(rhs)
            }
        }

        /// 参照との算術演算子です。厳密なオーバーフロー・ゼロ除算の検出には `checked_*` を使用してください。
        impl $trait<&Decimal> for Decimal {
            type Output = Self;
            fn $method(self, rhs: &Self) -> Self::Output {
                self.$delegate(*rhs)
            }
        }

        /// 参照への算術演算子です。厳密なオーバーフロー・ゼロ除算の検出には `checked_*` を使用してください。
        impl $trait<Decimal> for &Decimal {
            type Output = Decimal;
            fn $method(self, rhs: Decimal) -> Self::Output {
                (*self).$delegate(rhs)
            }
        }

        /// 参照同士の算術演算子です。厳密なオーバーフロー・ゼロ除算の検出には `checked_*` を使用してください。
        impl $trait<&Decimal> for &Decimal {
            type Output = Decimal;
            fn $method(self, rhs: &Decimal) -> Self::Output {
                (*self).$delegate(*rhs)
            }
        }

        /// 算術代入演算子です。厳密なオーバーフロー・ゼロ除算の検出には `checked_*` を使用してください。
        impl $assign_trait for Decimal {
            fn $assign_method(&mut self, rhs: Self) {
                *self = self.$delegate(rhs);
            }
        }

        /// 参照との算術代入演算子です。厳密なオーバーフロー・ゼロ除算の検出には `checked_*` を使用してください。
        impl $assign_trait<&Decimal> for Decimal {
            fn $assign_method(&mut self, rhs: &Self) {
                *self = self.$delegate(*rhs);
            }
        }
    };
}

impl_decimal_binop!(Add, add, AddAssign, add_assign, saturating_add);
impl_decimal_binop!(Sub, sub, SubAssign, sub_assign, saturating_sub);
impl_decimal_binop!(Mul, mul, MulAssign, mul_assign, saturating_mul);
impl_decimal_binop!(Div, div, DivAssign, div_assign, div_or_saturate);
impl_decimal_binop!(Rem, rem, RemAssign, rem_assign, rem_or_zero);
