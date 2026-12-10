use core::cmp::Ordering;
use core::hash::{Hash, Hasher};
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use crate::math::MidpointRounding;

use super::{Decimal, MAX_MANTISSA, SIGN_MASK};

/// 192 bit 符号なし整数（リトルエンディアン 3 ワード）
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct U192(pub(super) [u64; 3]);

impl U192 {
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

    pub(super) const fn sub(self, rhs: Self) -> Self {
        let Self([a0, a1, a2]) = self;
        let Self([b0, b1, b2]) = rhs;

        let (d0, borrow0) = a0.overflowing_sub(b0);
        let (d1_tmp, borrow1_a) = a1.overflowing_sub(b1);
        let (d1, borrow1_b) = d1_tmp.overflowing_sub(if borrow0 { 1 } else { 0 });
        let borrow1 = borrow1_a || borrow1_b;

        let (d2_tmp, borrow2_a) = a2.overflowing_sub(b2);
        let (d2, borrow2_b) = d2_tmp.overflowing_sub(if borrow1 { 1 } else { 0 });
        if borrow2_a || borrow2_b {
            Self([0, 0, 0])
        } else {
            Self([d0, d1, d2])
        }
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

    const fn mul_u64(self, rhs: u64) -> Option<Self> {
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
    match exp {
        0 => 1,
        1 => 10,
        2 => 100,
        3 => 1_000,
        4 => 10_000,
        5 => 100_000,
        6 => 1_000_000,
        7 => 10_000_000,
        8 => 100_000_000,
        9 => 1_000_000_000,
        10 => 10_000_000_000,
        11 => 100_000_000_000,
        12 => 1_000_000_000_000,
        13 => 10_000_000_000_000,
        14 => 100_000_000_000_000,
        15 => 1_000_000_000_000_000,
        16 => 10_000_000_000_000_000,
        17 => 100_000_000_000_000_000,
        18 => 1_000_000_000_000_000_000,
        19 => 10_000_000_000_000_000_000,
        _ => 0,
    }
}

const fn should_round_up(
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

/// 192 bit 中間値とスケールを指定された丸めモードで 96 bit `Decimal` へ収めます。
pub(super) fn fit_u192_to_decimal(
    mut val: U192,
    mut scale: u8,
    is_negative: bool,
    mode: MidpointRounding,
) -> Option<Decimal> {
    let max_u192 = U192::from_u128(MAX_MANTISSA);
    let mut last_rem: u32 = 0;
    let mut sticky_nonzero = false;
    let mut dropped_any = false;

    while (scale > Decimal::MAX_SCALE || val > max_u192) && scale > 0 {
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
    let neg = if mantissa == 0 { false } else { is_negative };
    Decimal::from_u128_with_scale(mantissa, neg, scale)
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
        if rhs.is_zero() {
            return Some(if self.is_zero() { Self::ZERO } else { self });
        }
        if self.is_zero() {
            return Some(rhs);
        }

        let lhs_scale = self.scale();
        let rhs_scale = rhs.scale();
        let target_scale = if lhs_scale >= rhs_scale {
            lhs_scale
        } else {
            rhs_scale
        };

        let lhs_u = U192::from_u128(self.mantissa_u128()).mul_pow10(target_scale - lhs_scale)?;
        let rhs_u = U192::from_u128(rhs.mantissa_u128()).mul_pow10(target_scale - rhs_scale)?;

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

    /// 飽和加算を行います。オーバーフロー時は `Decimal::MIN` または `Decimal::MAX` へ飽和します。
    pub fn saturating_add(self, rhs: Self) -> Self {
        match self.checked_add(rhs) {
            Some(v) => v,
            None => {
                if self.is_negative() {
                    Self::MIN
                } else {
                    Self::MAX
                }
            }
        }
    }

    /// 飽和減算を行います。オーバーフロー時は `Decimal::MIN` または `Decimal::MAX` へ飽和します。
    pub fn saturating_sub(self, rhs: Self) -> Self {
        match self.checked_sub(rhs) {
            Some(v) => v,
            None => {
                if self.is_negative() {
                    Self::MIN
                } else {
                    Self::MAX
                }
            }
        }
    }

    /// 飽和乗算を行います。オーバーフロー時は符号に応じた `Decimal::MIN` または `Decimal::MAX` へ飽和します。
    pub fn saturating_mul(self, rhs: Self) -> Self {
        match self.checked_mul(rhs) {
            Some(v) => v,
            None => {
                if self.is_negative() ^ rhs.is_negative() {
                    Self::MIN
                } else {
                    Self::MAX
                }
            }
        }
    }
}

/// 符号反転演算子です（ゼロの場合は正のゼロを返します）。
impl Neg for Decimal {
    type Output = Self;

    fn neg(self) -> Self::Output {
        self.checked_neg().unwrap_or(Self::ZERO)
    }
}

/// 参照に対する符号反転演算子です。
impl Neg for &Decimal {
    type Output = Decimal;

    fn neg(self) -> Self::Output {
        (*self).neg()
    }
}

/// 加算演算子です。オーバーフロー時はパニックせず飽和するため、厳密なオーバーフロー検出には `checked_add` を使用してください。
impl Add for Decimal {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        self.saturating_add(rhs)
    }
}

/// 参照との加算演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_add` を使用してください。
impl Add<&Decimal> for Decimal {
    type Output = Self;

    fn add(self, rhs: &Self) -> Self::Output {
        self.saturating_add(*rhs)
    }
}

/// 参照への加算演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_add` を使用してください。
impl Add<Decimal> for &Decimal {
    type Output = Decimal;

    fn add(self, rhs: Decimal) -> Self::Output {
        (*self).saturating_add(rhs)
    }
}

/// 参照同士の加算演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_add` を使用してください。
impl Add<&Decimal> for &Decimal {
    type Output = Decimal;

    fn add(self, rhs: &Decimal) -> Self::Output {
        (*self).saturating_add(*rhs)
    }
}

/// 加算代入演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_add` を使用してください。
impl AddAssign for Decimal {
    fn add_assign(&mut self, rhs: Self) {
        *self = self.saturating_add(rhs);
    }
}

/// 参照との加算代入演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_add` を使用してください。
impl AddAssign<&Decimal> for Decimal {
    fn add_assign(&mut self, rhs: &Self) {
        *self = self.saturating_add(*rhs);
    }
}

/// 減算演算子です。オーバーフロー時はパニックせず飽和するため、厳密なオーバーフロー検出には `checked_sub` を使用してください。
impl Sub for Decimal {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        self.saturating_sub(rhs)
    }
}

/// 参照との減算演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_sub` を使用してください。
impl Sub<&Decimal> for Decimal {
    type Output = Self;

    fn sub(self, rhs: &Self) -> Self::Output {
        self.saturating_sub(*rhs)
    }
}

/// 参照への減算演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_sub` を使用してください。
impl Sub<Decimal> for &Decimal {
    type Output = Decimal;

    fn sub(self, rhs: Decimal) -> Self::Output {
        (*self).saturating_sub(rhs)
    }
}

/// 参照同士の減算演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_sub` を使用してください。
impl Sub<&Decimal> for &Decimal {
    type Output = Decimal;

    fn sub(self, rhs: &Decimal) -> Self::Output {
        (*self).saturating_sub(*rhs)
    }
}

/// 減算代入演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_sub` を使用してください。
impl SubAssign for Decimal {
    fn sub_assign(&mut self, rhs: Self) {
        *self = self.saturating_sub(rhs);
    }
}

/// 参照との減算代入演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_sub` を使用してください。
impl SubAssign<&Decimal> for Decimal {
    fn sub_assign(&mut self, rhs: &Self) {
        *self = self.saturating_sub(*rhs);
    }
}

/// 乗算演算子です。オーバーフロー時はパニックせず飽和するため、厳密なオーバーフロー検出には `checked_mul` を使用してください。
impl Mul for Decimal {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self::Output {
        self.saturating_mul(rhs)
    }
}

/// 参照との乗算演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_mul` を使用してください。
impl Mul<&Decimal> for Decimal {
    type Output = Self;

    fn mul(self, rhs: &Self) -> Self::Output {
        self.saturating_mul(*rhs)
    }
}

/// 参照への乗算演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_mul` を使用してください。
impl Mul<Decimal> for &Decimal {
    type Output = Decimal;

    fn mul(self, rhs: Decimal) -> Self::Output {
        (*self).saturating_mul(rhs)
    }
}

/// 参照同士の乗算演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_mul` を使用してください。
impl Mul<&Decimal> for &Decimal {
    type Output = Decimal;

    fn mul(self, rhs: &Decimal) -> Self::Output {
        (*self).saturating_mul(*rhs)
    }
}

/// 乗算代入演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_mul` を使用してください。
impl MulAssign for Decimal {
    fn mul_assign(&mut self, rhs: Self) {
        *self = self.saturating_mul(rhs);
    }
}

/// 参照との乗算代入演算子です。オーバーフロー時は飽和するため、厳密な検出には `checked_mul` を使用してください。
impl MulAssign<&Decimal> for Decimal {
    fn mul_assign(&mut self, rhs: &Self) {
        *self = self.saturating_mul(*rhs);
    }
}
