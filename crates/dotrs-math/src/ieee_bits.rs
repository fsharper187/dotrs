pub(crate) const F64_MANT_BITS: u32 = 52;
pub(crate) const F64_EXP_FIELD_MASK: u64 = 0x7FF;
pub(crate) const F64_EXP_BIAS: i32 = 1023;
pub(crate) const F64_SIGN_MASK: u64 = 1u64 << 63;
pub(crate) const F64_ABS_MASK: u64 = !F64_SIGN_MASK;
pub(crate) const F64_EXP_MASK: u64 = F64_EXP_FIELD_MASK << F64_MANT_BITS;
pub(crate) const F64_MANT_MASK: u64 = (1u64 << F64_MANT_BITS) - 1;
pub(crate) const F64_ONE_BITS: u64 = (F64_EXP_BIAS as u64) << F64_MANT_BITS;
pub(crate) const F64_IMPLICIT_BIT: u64 = 1u64 << F64_MANT_BITS;

pub(crate) const F32_MANT_BITS: u32 = 23;
pub(crate) const F32_EXP_FIELD_MASK: u32 = 0xFF;
pub(crate) const F32_EXP_BIAS: i32 = 127;
pub(crate) const F32_SIGN_MASK: u32 = 1u32 << 31;
pub(crate) const F32_ABS_MASK: u32 = !F32_SIGN_MASK;
pub(crate) const F32_EXP_MASK: u32 = F32_EXP_FIELD_MASK << F32_MANT_BITS;
pub(crate) const F32_MANT_MASK: u32 = (1u32 << F32_MANT_BITS) - 1;
pub(crate) const F32_ONE_BITS: u32 = (F32_EXP_BIAS as u32) << F32_MANT_BITS;
pub(crate) const F32_IMPLICIT_BIT: u32 = 1u32 << F32_MANT_BITS;

const F64_QNAN_BITS: u64 = 0x7FF8_0000_0000_0000;
const F32_QNAN_BITS: u32 = 0x7FC0_0000;

/// 256 ビット符号なし整数（リトルエンディアン 4 ワード）: 厳密 `fma_f64` 用。
#[derive(Clone, Copy)]
struct U256(u64, u64, u64, u64);

impl U256 {
    const ZERO: Self = Self(0, 0, 0, 0);

    const fn from_u128_shifted(v: u128, shift: u32) -> (Self, bool) {
        if v == 0 {
            return (Self::ZERO, false);
        }
        let lo = v as u64;
        let hi = (v >> 64) as u64;
        if shift >= 256 {
            return (Self::ZERO, true);
        }
        let w = shift / 64;
        let b = shift % 64;
        let out = if b == 0 {
            match w {
                0 => Self(lo, hi, 0, 0),
                1 => Self(0, lo, hi, 0),
                2 => Self(0, 0, lo, hi),
                _ => Self(0, 0, 0, lo),
            }
        } else {
            let inv = 64 - b;
            let p0 = lo << b;
            let p1 = (hi << b) | (lo >> inv);
            let p2 = hi >> inv;
            match w {
                0 => Self(p0, p1, p2, 0),
                1 => Self(0, p0, p1, p2),
                2 => Self(0, 0, p0, p1),
                _ => Self(0, 0, 0, p0),
            }
        };
        (out, false)
    }

    const fn is_zero(self) -> bool {
        self.0 == 0 && self.1 == 0 && self.2 == 0 && self.3 == 0
    }

    const fn add(self, rhs: Self) -> (Self, bool) {
        let (w0, c0) = self.0.overflowing_add(rhs.0);
        let (t1, c1a) = self.1.overflowing_add(rhs.1);
        let (w1, c1b) = t1.overflowing_add(if c0 { 1 } else { 0 });
        let (t2, c2a) = self.2.overflowing_add(rhs.2);
        let (w2, c2b) = t2.overflowing_add(if c1a || c1b { 1 } else { 0 });
        let (t3, c3a) = self.3.overflowing_add(rhs.3);
        let (w3, c3b) = t3.overflowing_add(if c2a || c2b { 1 } else { 0 });
        (Self(w0, w1, w2, w3), c3a || c3b)
    }

    const fn sub_unchecked(self, rhs: Self) -> Self {
        let (w0, b0) = self.0.overflowing_sub(rhs.0);
        let (t1, b1a) = self.1.overflowing_sub(rhs.1);
        let (w1, b1b) = t1.overflowing_sub(if b0 { 1 } else { 0 });
        let (t2, b2a) = self.2.overflowing_sub(rhs.2);
        let (w2, b2b) = t2.overflowing_sub(if b1a || b1b { 1 } else { 0 });
        let (t3, _) = self.3.overflowing_sub(rhs.3);
        let (w3, _) = t3.overflowing_sub(if b2a || b2b { 1 } else { 0 });
        Self(w0, w1, w2, w3)
    }

    const fn leading_zeros(self) -> u32 {
        if self.3 != 0 {
            self.3.leading_zeros()
        } else if self.2 != 0 {
            64 + self.2.leading_zeros()
        } else if self.1 != 0 {
            128 + self.1.leading_zeros()
        } else {
            192 + self.0.leading_zeros()
        }
    }

    const fn shl_to_top(self, shift: u32) -> Self {
        if shift == 0 {
            return self;
        }
        if shift >= 256 {
            return Self::ZERO;
        }
        let w = shift / 64;
        let b = shift % 64;
        if b == 0 {
            match w {
                1 => Self(0, self.0, self.1, self.2),
                2 => Self(0, 0, self.0, self.1),
                3 => Self(0, 0, 0, self.0),
                _ => self,
            }
        } else {
            let inv = 64 - b;
            match w {
                0 => Self(
                    self.0 << b,
                    (self.1 << b) | (self.0 >> inv),
                    (self.2 << b) | (self.1 >> inv),
                    (self.3 << b) | (self.2 >> inv),
                ),
                1 => Self(
                    0,
                    self.0 << b,
                    (self.1 << b) | (self.0 >> inv),
                    (self.2 << b) | (self.1 >> inv),
                ),
                2 => Self(0, 0, self.0 << b, (self.1 << b) | (self.0 >> inv)),
                _ => Self(0, 0, 0, self.0 << b),
            }
        }
    }

    /// 256 ビット値を右へ `shift` ビット論理シフトし、押し出されたビットが非ゼロか（sticky）を返す。
    const fn shr_sticky(self, shift: u32) -> (Self, bool) {
        if shift == 0 {
            return (self, false);
        }
        if shift >= 256 {
            return (Self::ZERO, !self.is_zero());
        }
        let w = shift / 64;
        let b = shift % 64;
        if b == 0 {
            match w {
                1 => (Self(self.1, self.2, self.3, 0), self.0 != 0),
                2 => (Self(self.2, self.3, 0, 0), (self.0 | self.1) != 0),
                _ => (Self(self.3, 0, 0, 0), (self.0 | self.1 | self.2) != 0),
            }
        } else {
            let inv = 64 - b;
            let mask = (1u64 << b) - 1;
            match w {
                0 => (
                    Self(
                        (self.0 >> b) | (self.1 << inv),
                        (self.1 >> b) | (self.2 << inv),
                        (self.2 >> b) | (self.3 << inv),
                        self.3 >> b,
                    ),
                    (self.0 & mask) != 0,
                ),
                1 => (
                    Self(
                        (self.1 >> b) | (self.2 << inv),
                        (self.2 >> b) | (self.3 << inv),
                        self.3 >> b,
                        0,
                    ),
                    (self.0 | (self.1 & mask)) != 0,
                ),
                2 => (
                    Self((self.2 >> b) | (self.3 << inv), self.3 >> b, 0, 0),
                    (self.0 | self.1 | (self.2 & mask)) != 0,
                ),
                _ => (
                    Self(self.3 >> b, 0, 0, 0),
                    (self.0 | self.1 | self.2 | (self.3 & mask)) != 0,
                ),
            }
        }
    }
}

/// 有限非ゼロの `f64` を `(sign, exp2, mant53)` へ正規化分解する（値 = `(-1)^sign * mant53 * 2^(exp2 - 52)`）。
pub(crate) const fn unpack_f64_normal(bits: u64) -> (u64, i32, u64) {
    let sign = bits & F64_SIGN_MASK;
    let exp_biased = ((bits >> F64_MANT_BITS) & F64_EXP_FIELD_MASK) as i32;
    let frac = bits & F64_MANT_MASK;
    if exp_biased == 0 {
        let shift = frac.leading_zeros() - 11;
        (sign, -1022 - (shift as i32), frac << shift)
    } else {
        (sign, exp_biased - F64_EXP_BIAS, frac | F64_IMPLICIT_BIT)
    }
}

/// 有限非ゼロの `f32` を `(sign, exp2, mant24)` へ正規化分解する（値 = `(-1)^sign * mant24 * 2^(exp2 - 23)`）。
pub(crate) const fn unpack_f32_normal(bits: u32) -> (u32, i32, u32) {
    let sign = bits & F32_SIGN_MASK;
    let exp_biased = ((bits >> F32_MANT_BITS) & F32_EXP_FIELD_MASK) as i32;
    let frac = bits & F32_MANT_MASK;
    if exp_biased == 0 {
        let shift = frac.leading_zeros() - 8;
        (sign, -126 - (shift as i32), frac << shift)
    } else {
        (sign, exp_biased - F32_EXP_BIAS, frac | F32_IMPLICIT_BIT)
    }
}

/// `f64` の厳密 2 進指数スケーリング（IEEE 754 `ScaleB` / `ldexp` 相当、0 ULP 完全一致）。
pub(crate) const fn scale_b_f64(x: f64, n: i32) -> f64 {
    let bits = x.to_bits();
    let abs_bits = bits & F64_ABS_MASK;
    if abs_bits == 0 || abs_bits >= F64_EXP_MASK {
        return x;
    }
    let (sign, exp, mant) = unpack_f64_normal(bits);
    let new_exp = (exp as i64) + (n as i64);
    if new_exp > 1023 {
        return f64::from_bits(sign | F64_EXP_MASK);
    }
    if new_exp >= -1022 {
        let out_exp = ((new_exp as i32) + F64_EXP_BIAS) as u64;
        return f64::from_bits(sign | (out_exp << F64_MANT_BITS) | (mant & F64_MANT_MASK));
    }
    // 非正規化域（最近接偶数丸め）
    let shift = (-1022 - new_exp) as i64;
    if shift > 53 {
        return f64::from_bits(sign);
    }
    if shift == 53 {
        // 0.5 * min_subnormal * mant/2^52 -> mant > 2^52 なら 1、ぴったりなら偶数 0
        return if (mant & F64_MANT_MASK) != 0 {
            f64::from_bits(sign | 1)
        } else {
            f64::from_bits(sign)
        };
    }
    let s = shift as u32;
    let q = mant >> s;
    let half = 1u64 << (s - 1);
    let rem_mask = (1u64 << s) - 1;
    let rem = mant & rem_mask;
    let rounded = if rem > half || (rem == half && (q & 1) != 0) {
        q + 1
    } else {
        q
    };
    f64::from_bits(sign | rounded)
}

/// `f32` の厳密 2 進指数スケーリング（IEEE 754 `ScaleB` 相当、0 ULP 完全一致）。
pub(crate) const fn scale_b_f32(x: f32, n: i32) -> f32 {
    let bits = x.to_bits();
    let abs_bits = bits & F32_ABS_MASK;
    if abs_bits == 0 || abs_bits >= F32_EXP_MASK {
        return x;
    }
    let (sign, exp, mant) = unpack_f32_normal(bits);
    let new_exp = (exp as i64) + (n as i64);
    if new_exp > 127 {
        return f32::from_bits(sign | F32_EXP_MASK);
    }
    if new_exp >= -126 {
        let out_exp = ((new_exp as i32) + F32_EXP_BIAS) as u32;
        return f32::from_bits(sign | (out_exp << F32_MANT_BITS) | (mant & F32_MANT_MASK));
    }
    let shift = (-126 - new_exp) as i64;
    if shift > 24 {
        return f32::from_bits(sign);
    }
    if shift == 24 {
        return if (mant & F32_MANT_MASK) != 0 {
            f32::from_bits(sign | 1)
        } else {
            f32::from_bits(sign)
        };
    }
    let s = shift as u32;
    let q = mant >> s;
    let half = 1u32 << (s - 1);
    let rem = mant & ((1u32 << s) - 1);
    let rounded = if rem > half || (rem == half && (q & 1) != 0) {
        q + 1
    } else {
        q
    };
    f32::from_bits(sign | rounded)
}

/// 0 ULP 厳密ソフトウェア `fma_f64(x, y, z)`（Guard/Round/Sticky 単一最近接偶数丸め、`const fn`）。
pub(crate) const fn fma_f64(x: f64, y: f64, z: f64) -> f64 {
    let xb = x.to_bits();
    let yb = y.to_bits();
    let zb = z.to_bits();
    let x_abs = xb & F64_ABS_MASK;
    let y_abs = yb & F64_ABS_MASK;
    let z_abs = zb & F64_ABS_MASK;

    // NaN 入力
    if x_abs > F64_EXP_MASK || y_abs > F64_EXP_MASK || z_abs > F64_EXP_MASK {
        return f64::from_bits(F64_QNAN_BITS);
    }

    let prod_sign = (xb ^ yb) & F64_SIGN_MASK;
    let x_inf = x_abs == F64_EXP_MASK;
    let y_inf = y_abs == F64_EXP_MASK;
    let z_inf = z_abs == F64_EXP_MASK;
    let x_zero = x_abs == 0;
    let y_zero = y_abs == 0;
    let z_zero = z_abs == 0;

    // 無限大 × ゼロ
    if (x_inf && y_zero) || (y_inf && x_zero) {
        return f64::from_bits(F64_QNAN_BITS);
    }
    if x_inf || y_inf {
        if z_inf && ((zb & F64_SIGN_MASK) != prod_sign) {
            return f64::from_bits(F64_QNAN_BITS);
        }
        return f64::from_bits(prod_sign | F64_EXP_MASK);
    }
    if z_inf {
        return z;
    }

    // ゼロ積
    if x_zero || y_zero {
        if z_zero {
            return f64::from_bits(prod_sign & (zb & F64_SIGN_MASK));
        }
        return z;
    }

    // 有限非ゼロ積 x * y（53 * 53 = 105..=106 bit）
    let (_, xe, xm) = unpack_f64_normal(xb);
    let (_, ye, ym) = unpack_f64_normal(yb);
    let mut prod_m: u128 = (xm as u128) * (ym as u128);
    // 値 = (-1)^prod_sign * prod_m * 2^(xe + ye - 104)
    let mut prod_e: i32 = xe + ye;
    if (prod_m & (1u128 << 105)) != 0 {
        prod_e += 1;
    } else {
        prod_m <<= 1;
    }
    // これで prod_m の MSB は bit 105 に固定。値 = prod_m * 2^(prod_e - 105)。

    if z_zero {
        let (norm, _) = U256::from_u128_shifted(prod_m, 150);
        return round_u256_to_f64(prod_sign, prod_e, norm, false);
    }

    let (z_sign, ze, zm) = unpack_f64_normal(zb);
    // zm の MSB は bit 52。値 = zm * 2^(ze - 52)。bit 105 位置へ揃えると 53 左シフト。
    let z_aligned: u128 = (zm as u128) << 53;

    // 指数が高い方を (hi_sign, hi_e, hi_m), 低い方を (lo_sign, lo_m) とする。
    // MSB を U256 の bit 254 (u256 word 3 の bit 62) に置くため、bit 105 から 149 左シフト。
    // （1 ビットのオーバーフロー余裕を残して bit 255 を空きにしておく）
    let (hi_sign, mut hi_e, hi_u, lo_sign, lo_u, diff) =
        if prod_e > ze || (prod_e == ze && prod_m >= z_aligned) {
            (
                prod_sign,
                prod_e,
                U256::from_u128_shifted(prod_m, 149).0,
                z_sign,
                U256::from_u128_shifted(z_aligned, 149).0,
                (prod_e - ze) as u32,
            )
        } else {
            (
                z_sign,
                ze,
                U256::from_u128_shifted(z_aligned, 149).0,
                prod_sign,
                U256::from_u128_shifted(prod_m, 149).0,
                (ze - prod_e) as u32,
            )
        };

    // diff が非常に大きい場合、U256 の下位には余裕ビットが 149 ビットあるが、
    // 異符号減算で桁借りが生じ得るため、shifted sticky 1 ビットを保持する。
    let (lo_shifted, lo_sticky) = lo_u.shr_sticky(diff);

    let (res_u, res_sticky) = if hi_sign == lo_sign {
        let (sum, _) = hi_u.add(lo_shifted);
        (sum, lo_sticky)
    } else {
        // hi >= lo が保証されている。さらに sticky ビットが非ゼロの場合、
        // 厳密値は lo_shifted + eps なので結果から 1 ulp 分の借りが発生する。
        if lo_sticky {
            let diff_u = hi_u.sub_unchecked(lo_shifted);
            if diff_u.is_zero() {
                return 0.0;
            }
            let borrowed = diff_u.sub_unchecked(U256(1, 0, 0, 0));
            (borrowed, true)
        } else {
            let diff_u = hi_u.sub_unchecked(lo_shifted);
            if diff_u.is_zero() {
                // IEEE 754: 完全相殺は round-to-nearest-even で常に +0.0
                return 0.0;
            }
            (diff_u, false)
        }
    };

    // res_u の MSB は bit 255（同符号加算繰り上がり）または <= bit 254。
    let lz = res_u.leading_zeros();
    // 元の bit 254 の leading_zeros は 1。
    hi_e += (1i32) - (lz as i32);
    let norm = res_u.shl_to_top(lz);
    round_u256_to_f64(hi_sign, hi_e, norm, res_sticky)
}

/// MSB が bit 255 に正規化された `U256` と `sticky` ビットを単一最近接偶数丸めで `f64` 化する。
const fn round_u256_to_f64(sign: u64, mut exp: i32, mut norm: U256, mut sticky: bool) -> f64 {
    if norm.is_zero() {
        return f64::from_bits(sign);
    }
    if exp > 1023 {
        return f64::from_bits(sign | F64_EXP_MASK);
    }

    // 非正規化域へ入る場合は事前右シフト＋sticky 集約
    let mut is_subnormal = false;
    if exp < -1022 {
        let shift = (-1022 - exp) as u32;
        let (shifted, dropped) = norm.shr_sticky(shift);
        norm = shifted;
        sticky = sticky || dropped;
        exp = -1022;
        is_subnormal = true;
    }

    // MSB (通常時 bit 255 = norm.3 の bit 63) から上位 53 ビットが仮数
    let mant = norm.3 >> 11;
    let round_bit = (norm.3 >> 10) & 1;
    let rest_sticky = sticky || (norm.3 & 0x3FF) != 0 || norm.2 != 0 || norm.1 != 0 || norm.0 != 0;

    let mut rounded = mant;
    if round_bit != 0 && (rest_sticky || (mant & 1) != 0) {
        rounded += 1;
    }

    if is_subnormal {
        if rounded >= F64_IMPLICIT_BIT {
            return f64::from_bits(sign | (1u64 << F64_MANT_BITS));
        }
        return f64::from_bits(sign | rounded);
    }

    if rounded >= (1u64 << 53) {
        rounded >>= 1;
        exp += 1;
        if exp > 1023 {
            return f64::from_bits(sign | F64_EXP_MASK);
        }
    }
    let out_exp = (exp + F64_EXP_BIAS) as u64;
    f64::from_bits(sign | (out_exp << F64_MANT_BITS) | (rounded & F64_MANT_MASK))
}

/// 0 ULP 厳密ソフトウェア `fma_f32(x, y, z)`（`u128` 単一最近接偶数丸め、`const fn`）。
pub(crate) const fn fma_f32(x: f32, y: f32, z: f32) -> f32 {
    let xb = x.to_bits();
    let yb = y.to_bits();
    let zb = z.to_bits();
    let x_abs = xb & F32_ABS_MASK;
    let y_abs = yb & F32_ABS_MASK;
    let z_abs = zb & F32_ABS_MASK;

    if x_abs > F32_EXP_MASK || y_abs > F32_EXP_MASK || z_abs > F32_EXP_MASK {
        return f32::from_bits(F32_QNAN_BITS);
    }

    let prod_sign = (xb ^ yb) & F32_SIGN_MASK;
    let x_inf = x_abs == F32_EXP_MASK;
    let y_inf = y_abs == F32_EXP_MASK;
    let z_inf = z_abs == F32_EXP_MASK;
    let x_zero = x_abs == 0;
    let y_zero = y_abs == 0;
    let z_zero = z_abs == 0;

    if (x_inf && y_zero) || (y_inf && x_zero) {
        return f32::from_bits(F32_QNAN_BITS);
    }
    if x_inf || y_inf {
        if z_inf && ((zb & F32_SIGN_MASK) != prod_sign) {
            return f32::from_bits(F32_QNAN_BITS);
        }
        return f32::from_bits(prod_sign | F32_EXP_MASK);
    }
    if z_inf {
        return z;
    }
    if x_zero || y_zero {
        if z_zero {
            return f32::from_bits(prod_sign & (zb & F32_SIGN_MASK));
        }
        return z;
    }

    let (_, xe, xm) = unpack_f32_normal(xb);
    let (_, ye, ym) = unpack_f32_normal(yb);
    let mut prod_m: u128 = (xm as u128) * (ym as u128);
    // 24 * 24 = 47..=48 bit -> MSB を bit 47 に揃える
    let mut prod_e: i32 = xe + ye;
    if (prod_m & (1u128 << 47)) != 0 {
        prod_e += 1;
    } else {
        prod_m <<= 1;
    }

    if z_zero {
        return round_u128_to_f32(prod_sign, prod_e, prod_m << 80, false);
    }

    let (z_sign, ze, zm) = unpack_f32_normal(zb);
    let z_aligned: u128 = (zm as u128) << 24;

    // 双方を bit 126 (1 bit キャリー余裕) に揃える
    let (hi_sign, mut hi_e, hi_m, lo_sign, lo_m, diff) =
        if prod_e > ze || (prod_e == ze && prod_m >= z_aligned) {
            (
                prod_sign,
                prod_e,
                prod_m << 79,
                z_sign,
                z_aligned << 79,
                (prod_e - ze) as u32,
            )
        } else {
            (
                z_sign,
                ze,
                z_aligned << 79,
                prod_sign,
                prod_m << 79,
                (ze - prod_e) as u32,
            )
        };

    let (lo_shifted, lo_sticky) = if diff == 0 {
        (lo_m, false)
    } else if diff >= 128 {
        (0u128, lo_m != 0)
    } else {
        (lo_m >> diff, (lo_m & ((1u128 << diff) - 1)) != 0)
    };

    let (res_m, res_sticky) = if hi_sign == lo_sign {
        (hi_m + lo_shifted, lo_sticky)
    } else if lo_sticky {
        let d = hi_m - lo_shifted;
        if d == 0 {
            return 0.0;
        }
        (d - 1, true)
    } else {
        let d = hi_m - lo_shifted;
        if d == 0 {
            return 0.0;
        }
        (d, false)
    };

    let lz = res_m.leading_zeros();
    hi_e += (1i32) - (lz as i32);
    round_u128_to_f32(hi_sign, hi_e, res_m << lz, res_sticky)
}

const fn round_u128_to_f32(sign: u32, mut exp: i32, mut norm: u128, mut sticky: bool) -> f32 {
    if norm == 0 {
        return f32::from_bits(sign);
    }
    if exp > 127 {
        return f32::from_bits(sign | F32_EXP_MASK);
    }
    let mut is_subnormal = false;
    if exp < -126 {
        let shift = (-126 - exp) as u32;
        if shift >= 128 {
            return f32::from_bits(sign);
        }
        sticky = sticky || (norm & ((1u128 << shift) - 1)) != 0;
        norm >>= shift;
        exp = -126;
        is_subnormal = true;
    }

    // MSB (bit 127) から上位 24 ビットが仮数
    let mant = (norm >> 104) as u32;
    let round_bit = (norm >> 103) & 1;
    let rest_sticky = sticky || (norm & ((1u128 << 103) - 1)) != 0;

    let mut rounded = mant;
    if round_bit != 0 && (rest_sticky || (mant & 1) != 0) {
        rounded += 1;
    }

    if is_subnormal {
        if rounded >= F32_IMPLICIT_BIT {
            return f32::from_bits(sign | (1u32 << F32_MANT_BITS));
        }
        return f32::from_bits(sign | rounded);
    }

    if rounded >= (1u32 << 24) {
        rounded >>= 1;
        exp += 1;
        if exp > 127 {
            return f32::from_bits(sign | F32_EXP_MASK);
        }
    }
    let out_exp = (exp + F32_EXP_BIAS) as u32;
    f32::from_bits(sign | (out_exp << F32_MANT_BITS) | (rounded & F32_MANT_MASK))
}

pub(crate) use crate::hilo::HiLo;

/// IEEE 754 準拠（0.5 ULP 精度）`const fn` `f64` 平方根（v1.0 実装継承）。
pub(crate) const fn sqrt_f64_const(x: f64) -> f64 {
    let bits = x.to_bits();
    let abs_bits = bits & F64_ABS_MASK;
    if abs_bits > F64_EXP_MASK || abs_bits == 0 {
        return x;
    }
    if (bits & F64_SIGN_MASK) != 0 {
        return f64::NAN;
    }
    let exp_biased = ((bits >> F64_MANT_BITS) & F64_EXP_FIELD_MASK) as i32;
    if exp_biased == F64_EXP_FIELD_MASK as i32 {
        return x;
    }

    let (mut exp, mut mant) = {
        let (_, e, m) = unpack_f64_normal(bits);
        (e, m)
    };
    if (exp & 1) != 0 {
        exp -= 1;
        mant <<= 1;
    }
    let mut res_exp = exp >> 1;

    let mut rem = (mant as u128) << 54;
    let mut root = 0u128;
    let mut bit = 1u128 << 106;
    while bit != 0 {
        let trial = root + bit;
        root >>= 1;
        if rem >= trial {
            rem -= trial;
            root += bit;
        }
        bit >>= 2;
    }

    let mut q = (root >> 1) as u64;
    if (root & 1) != 0 && (rem != 0 || (q & 1) != 0) {
        q += 1;
    }
    if q >= (1u64 << (F64_MANT_BITS + 1)) {
        q >>= 1;
        res_exp += 1;
    }

    let out_bits = (((res_exp + F64_EXP_BIAS) as u64) << F64_MANT_BITS) | (q & F64_MANT_MASK);
    f64::from_bits(out_bits)
}

/// IEEE 754 準拠（0.5 ULP 精度）`const fn` `f32` 平方根（v1.0 実装継承）。
pub(crate) const fn sqrt_f32_const(x: f32) -> f32 {
    let bits = x.to_bits();
    let abs_bits = bits & F32_ABS_MASK;
    if abs_bits > F32_EXP_MASK || abs_bits == 0 {
        return x;
    }
    if (bits & F32_SIGN_MASK) != 0 {
        return f32::NAN;
    }
    let exp_biased = ((bits >> F32_MANT_BITS) & F32_EXP_FIELD_MASK) as i32;
    if exp_biased == F32_EXP_FIELD_MASK as i32 {
        return x;
    }

    let (mut exp, mut mant) = {
        let (_, e, m) = unpack_f32_normal(bits);
        (e, m)
    };
    if (exp & 1) != 0 {
        exp -= 1;
        mant <<= 1;
    }
    let mut res_exp = exp >> 1;

    let mut rem = (mant as u64) << 25;
    let mut root = 0u64;
    let mut bit = 1u64 << 48;
    while bit != 0 {
        let trial = root + bit;
        root >>= 1;
        if rem >= trial {
            rem -= trial;
            root += bit;
        }
        bit >>= 2;
    }

    let mut q = (root >> 1) as u32;
    if (root & 1) != 0 && (rem != 0 || (q & 1) != 0) {
        q += 1;
    }
    if q >= (1u32 << (F32_MANT_BITS + 1)) {
        q >>= 1;
        res_exp += 1;
    }

    let out_bits = (((res_exp + F32_EXP_BIAS) as u32) << F32_MANT_BITS) | (q & F32_MANT_MASK);
    f32::from_bits(out_bits)
}
