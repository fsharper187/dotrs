use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::error::{MathError, MathErrorKind};
use crate::ieee_bits::{HiLo, scale_b_f64};
use crate::math_exp_log::{LN10_HILO, LOG2_E_HILO, ln_hilo, ln_mantissa_exp_hilo};
use crate::num_bigint_core::BigInteger;

const BASE: u64 = 1u64 << 32;

/// 1 リム除算（`a / d`, `a % d`）。前提: `d != 0`。
pub(crate) fn div_rem_u32(a: &[u32], d: u32) -> (Vec<u32>, u32) {
    let mut q = vec![0u32; a.len()];
    let d64 = d as u64;
    let mut rem = 0u64;
    for i in (0..a.len()).rev() {
        let cur = (rem << 32) | (a.get(i).copied().unwrap_or(0) as u64);
        let qi = cur / d64;
        rem = cur % d64;
        if let Some(slot) = q.get_mut(i) {
            *slot = qi as u32;
        }
    }
    while let Some(&0) = q.last() {
        q.pop();
    }
    (q, rem as u32)
}

fn shl_limbs_in_word(src: &[u32], shift: u32) -> Vec<u32> {
    if shift == 0 {
        return src.to_vec();
    }
    let mut out = Vec::with_capacity(src.len() + 1);
    let mut carry = 0u32;
    for &w in src {
        out.push((w << shift) | carry);
        carry = w >> (32 - shift);
    }
    if carry != 0 {
        out.push(carry);
    }
    out
}

fn shr_limbs_in_word(src: &[u32], shift: u32) -> Vec<u32> {
    if shift == 0 {
        return src.to_vec();
    }
    let mut out = vec![0u32; src.len()];
    for i in 0..src.len() {
        let cur = src.get(i).copied().unwrap_or(0);
        let next = src.get(i + 1).copied().unwrap_or(0);
        if let Some(slot) = out.get_mut(i) {
            *slot = (cur >> shift) | (next << (32 - shift));
        }
    }
    while let Some(&0) = out.last() {
        out.pop();
    }
    out
}

/// Knuth Algorithm D による多倍長符号なし除算（前提: `v` 非空・最上位非ゼロ、`u >= v`）。
fn div_rem_knuth_d(u_in: &[u32], v_in: &[u32]) -> (Vec<u32>, Vec<u32>) {
    let n = v_in.len();
    if n == 1 {
        let d = v_in.first().copied().unwrap_or(1);
        let (q, r) = div_rem_u32(u_in, d);
        let rem = if r == 0 { Vec::new() } else { vec![r] };
        return (q, rem);
    }

    let v_top = v_in.get(n - 1).copied().unwrap_or(0);
    let shift = v_top.leading_zeros();
    let v = shl_limbs_in_word(v_in, shift);
    let mut u = shl_limbs_in_word(u_in, shift);
    // 常に先頭余分リムを確保 (len = u_in.len() + 1)
    let m = u_in.len() - n;
    while u.len() < m + n + 1 {
        u.push(0);
    }

    let v_n1 = v.get(n - 1).copied().unwrap_or(1) as u64;
    let v_n2 = v.get(n - 2).copied().unwrap_or(0) as u64;
    let mut q = vec![0u32; m + 1];

    for j in (0..=m).rev() {
        let u_jn = u.get(j + n).copied().unwrap_or(0) as u64;
        let u_jn1 = u.get(j + n - 1).copied().unwrap_or(0) as u64;
        let u_jn2 = u.get(j + n - 2).copied().unwrap_or(0) as u64;
        let top = (u_jn << 32) | u_jn1;
        let mut qhat = top / v_n1;
        let mut rhat = top % v_n1;

        while qhat >= BASE || (qhat * v_n2 > (rhat << 32) + u_jn2) {
            qhat -= 1;
            rhat += v_n1;
            if rhat >= BASE {
                break;
            }
        }

        // u[j..=j+n] -= qhat * v[0..n]
        let mut borrow = 0i128;
        for i in 0..n {
            let p = (qhat as u128) * (v.get(i).copied().unwrap_or(0) as u128);
            let cur = u.get(j + i).copied().unwrap_or(0) as i128;
            let val = cur - ((p as u32) as i128) - borrow;
            if let Some(slot) = u.get_mut(j + i) {
                *slot = val.rem_euclid(BASE as i128) as u32;
            }
            borrow = ((p >> 32) as i128) - val.div_euclid(BASE as i128);
        }
        let top_cur = u.get(j + n).copied().unwrap_or(0) as i128;
        let top_val = top_cur - borrow;
        if let Some(slot) = u.get_mut(j + n) {
            *slot = top_val.rem_euclid(BASE as i128) as u32;
        }

        if top_val < 0 {
            // 過大見積もり補正（qhat を 1 減らし v を加算し戻す）
            qhat -= 1;
            let mut carry = 0u64;
            for i in 0..n {
                let ui = u.get(j + i).copied().unwrap_or(0) as u64;
                let vi = v.get(i).copied().unwrap_or(0) as u64;
                let sum = ui + vi + carry;
                if let Some(slot) = u.get_mut(j + i) {
                    *slot = sum as u32;
                }
                carry = sum >> 32;
            }
            if let Some(slot) = u.get_mut(j + n) {
                *slot = slot.wrapping_add(carry as u32);
            }
        }

        if let Some(slot) = q.get_mut(j) {
            *slot = qhat as u32;
        }
    }

    let rem_shifted = u.get(..n).unwrap_or(&[]);
    let rem = shr_limbs_in_word(rem_shifted, shift);
    while let Some(&0) = q.last() {
        q.pop();
    }
    (q, rem)
}

impl BigInteger {
    /// 商と剰余を返します（Knuth Algorithm D、0 除算時は `Err`、0 方向切り捨て商・被除数と同符号剰余）。
    pub fn div_rem(&self, divisor: &Self) -> Result<(Self, Self), MathError> {
        if divisor.is_zero() {
            return Err(MathError::new(
                MathErrorKind::DivideByZero,
                "BigInteger の除算でゼロ除算が発生しました",
            ));
        }
        if self.is_zero() {
            return Ok((Self::ZERO, Self::ZERO));
        }
        match self.cmp_mag(divisor) {
            Ordering::Less => Ok((Self::ZERO, self.clone())),
            Ordering::Equal => {
                let q = if self.negative == divisor.negative {
                    Self::ONE
                } else {
                    Self::MINUS_ONE
                };
                Ok((q, Self::ZERO))
            }
            Ordering::Greater => {
                let (ql, rl) = self.with_limbs(|a| divisor.with_limbs(|b| div_rem_knuth_d(a, b)));
                let q_neg = self.negative ^ divisor.negative;
                let r_neg = self.negative;
                Ok((Self::from_limbs(q_neg, ql), Self::from_limbs(r_neg, rl)))
            }
        }
    }

    /// ゼロ除算時に `None` を返す安全な除算。
    pub fn checked_div(&self, rhs: &Self) -> Option<Self> {
        self.div_rem(rhs).ok().map(|(q, _)| q)
    }

    /// ゼロ除算時に `None` を返す安全な剰余。
    pub fn checked_rem(&self, rhs: &Self) -> Option<Self> {
        self.div_rem(rhs).ok().map(|(_, r)| r)
    }

    /// 整数乗 `self^exponent`（バイナリ累乗法）。
    pub fn pow(&self, mut exponent: u32) -> Result<Self, MathError> {
        if exponent == 0 {
            return Ok(Self::ONE);
        }
        let mut base = self.clone();
        let mut acc = Self::ONE;
        while exponent != 0 {
            if (exponent & 1) != 0 {
                acc = acc.mul_ref(&base);
            }
            exponent >>= 1;
            if exponent != 0 {
                base = base.mul_ref(&base);
            }
        }
        Ok(acc)
    }

    /// 剰余累乗 `value^exponent mod modulus`（`.NET 11` `BigInteger.ModPow` 準拠）。
    pub fn mod_pow(value: &Self, exponent: &Self, modulus: &Self) -> Result<Self, MathError> {
        if exponent.negative {
            return Err(MathError::new(
                MathErrorKind::DomainError,
                "mod_pow の指数には非負整数を指定してください",
            ));
        }
        if modulus.is_zero() {
            return Err(MathError::new(
                MathErrorKind::DivideByZero,
                "mod_pow の法には非ゼロ整数を指定してください",
            ));
        }
        let mod_abs = modulus.abs();
        if mod_abs.is_one() {
            return Ok(Self::ZERO);
        }
        if exponent.is_zero() {
            return Ok(Self::ONE);
        }
        let (_, mut base) = value.div_rem(&mod_abs)?;
        let mut result = Self::ONE;
        exponent.with_limbs(|exp_limbs| {
            let total_bits = exp_limbs.len() * 32;
            for bit in 0..total_bits {
                let w = exp_limbs.get(bit / 32).copied().unwrap_or(0);
                if (w & (1u32 << (bit % 32))) != 0 {
                    let prod = result.mul_ref(&base);
                    if let Ok((_, r)) = prod.div_rem(&mod_abs) {
                        result = r;
                    }
                }
                if bit + 1 < total_bits {
                    let sq = base.mul_ref(&base);
                    if let Ok((_, r)) = sq.div_rem(&mod_abs) {
                        base = r;
                    }
                }
            }
        });
        Ok(result)
    }

    /// 最大公約数（常時非負、`.NET` `BigInteger.GreatestCommonDivisor` 準拠）。
    pub fn greatest_common_divisor(left: &Self, right: &Self) -> Self {
        let mut a = left.abs();
        let mut b = right.abs();
        while !b.is_zero() {
            let Ok((_, r)) = a.div_rem(&b) else {
                break;
            };
            a = b;
            b = r;
        }
        a
    }

    /// 自然対数 `ln(self)`（大桁でもオーバーフローしません）。
    pub fn ln(&self) -> f64 {
        if self.negative {
            return f64::NAN;
        }
        if self.is_zero() {
            return f64::NEG_INFINITY;
        }
        if self.is_one() {
            return 0.0;
        }
        let (m, exp2) = self.top_mantissa_and_exp();
        ln_mantissa_exp_hilo(m, exp2).to_f64()
    }

    /// 任意の底 `base_value` に対する対数 `log(self, base_value)`。
    pub fn log(&self, base_value: f64) -> f64 {
        if base_value.is_nan() || base_value == 1.0 || base_value < 0.0 || self.negative {
            return f64::NAN;
        }
        if self.is_one() {
            return if base_value < 1.0 { -0.0 } else { 0.0 };
        }
        if self.is_zero() {
            return if base_value == 0.0 || base_value.is_infinite() {
                f64::NAN
            } else if base_value > 1.0 {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            };
        }
        if base_value == 0.0 || base_value.is_infinite() {
            return f64::NAN;
        }
        if base_value == 2.0 {
            return self.log2();
        }
        if base_value == 10.0 {
            return self.log10();
        }
        let (m, exp2) = self.top_mantissa_and_exp();
        ln_mantissa_exp_hilo(m, exp2)
            .div(ln_hilo(base_value))
            .to_f64()
    }

    /// 2 を底とする対数 `log2(self)`。
    pub fn log2(&self) -> f64 {
        if self.negative {
            return f64::NAN;
        }
        if self.is_zero() {
            return f64::NEG_INFINITY;
        }
        if self.is_one() {
            return 0.0;
        }
        if self.is_power_of_two() {
            return (self.mag_bit_length() - 1) as f64;
        }
        let (m, exp2) = self.top_mantissa_and_exp();
        ln_mantissa_exp_hilo(m, 0)
            .mul(LOG2_E_HILO)
            .add_f64(exp2 as f64)
            .to_f64()
    }

    /// 10 を底とする対数 `log10(self)`。
    pub fn log10(&self) -> f64 {
        if self.negative {
            return f64::NAN;
        }
        if self.is_zero() {
            return f64::NEG_INFINITY;
        }
        if self.is_one() {
            return 0.0;
        }
        let (m, exp2) = self.top_mantissa_and_exp();
        ln_mantissa_exp_hilo(m, exp2).div(LN10_HILO).to_f64()
    }

    /// 上位 3 リムから先頭 64 有効ビットを抽出・偶数丸めし、`[1, 2]` の `HiLo` 仮数と 2 進指数を返す。
    fn top_mantissa_and_exp(&self) -> (HiLo, i32) {
        let bit_len = self.mag_bit_length();
        self.with_limbs(|limbs| {
            let n = limbs.len();
            let w0 = limbs.get(n.saturating_sub(1)).copied().unwrap_or(0);
            let w1 = if n >= 2 {
                limbs.get(n - 2).copied().unwrap_or(0)
            } else {
                0
            };
            let w2 = if n >= 3 {
                limbs.get(n - 3).copied().unwrap_or(0)
            } else {
                0
            };
            let top_bits = 32 - w0.leading_zeros();
            let top96: u128 = ((w0 as u128) << 64) | ((w1 as u128) << 32) | (w2 as u128);
            let head64 = (top96 >> top_bits) as u64;
            let round_shift = top_bits - 1;
            let round_bit = ((top96 >> round_shift) & 1) as u64;
            let low_mask = (1u128 << round_shift) - 1;
            let mut sticky = (top96 & low_mask) != 0;
            if !sticky && n >= 4 {
                for &lw in limbs.get(..n - 3).unwrap_or(&[]) {
                    if lw != 0 {
                        sticky = true;
                        break;
                    }
                }
            }
            let mut mant64 = head64;
            let mut exp2 = (bit_len.saturating_sub(1)) as i32;
            if round_bit != 0 && (sticky || (mant64 & 1) != 0) {
                let (inc, overflow) = mant64.overflowing_add(1);
                if overflow {
                    mant64 = 1u64 << 63;
                    exp2 = exp2.saturating_add(1);
                } else {
                    mant64 = inc;
                }
            }
            let hi_u = mant64 >> 11;
            let lo_u = mant64 & 0x7FF;
            let hi = scale_b_f64(hi_u as f64, -52);
            let lo = scale_b_f64(lo_u as f64, -63);
            (HiLo::quick_two_sum(hi, lo), exp2)
        })
    }
}
