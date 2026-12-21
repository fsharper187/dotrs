use crate::error::{MathError, MathErrorKind, MidpointRounding};
use crate::ieee_bits::{
    F64_ABS_MASK, F64_EXP_BIAS, F64_EXP_FIELD_MASK, F64_EXP_MASK, F64_MANT_BITS, F64_MANT_MASK,
    F64_ONE_BITS, F64_SIGN_MASK, fma_f64, scale_b_f64, sqrt_f64_const, unpack_f64_normal,
};

const fn round_ties_f64(x: f64, away_from_zero: bool) -> f64 {
    let bits = x.to_bits();
    let sign = bits & F64_SIGN_MASK;
    let exp = (((bits >> F64_MANT_BITS) & F64_EXP_FIELD_MASK) as i32) - F64_EXP_BIAS;

    if exp >= F64_MANT_BITS as i32 {
        return x;
    }
    if exp < -1 {
        return f64::from_bits(sign);
    }
    if exp == -1 {
        if away_from_zero || (bits & F64_MANT_MASK) != 0 {
            return f64::from_bits(sign | F64_ONE_BITS);
        }
        return f64::from_bits(sign);
    }

    let shift = F64_MANT_BITS - (exp as u32);
    let frac_mask = (1u64 << shift) - 1;
    let frac = bits & frac_mask;
    let half_bit = 1u64 << (shift - 1);
    let low_mask = half_bit - 1;
    let int_bits = bits & !frac_mask;
    let is_odd = if exp == 0 {
        true
    } else {
        (int_bits & (1u64 << shift)) != 0
    };

    if (frac & half_bit) != 0 && (away_from_zero || (frac & low_mask) != 0 || is_odd) {
        f64::from_bits(int_bits.wrapping_add(1u64 << shift))
    } else {
        f64::from_bits(int_bits)
    }
}

/// 倍精度浮動小数点数（`f64`）向け数学関数群（.NET の `System.Math` 相当）。
pub struct Math;

impl Math {
    pub const PI: f64 = core::f64::consts::PI;
    pub const E: f64 = core::f64::consts::E;
    pub const TAU: f64 = core::f64::consts::TAU;
    pub const FRAC_PI_2: f64 = core::f64::consts::FRAC_PI_2;
    pub const FRAC_PI_4: f64 = core::f64::consts::FRAC_PI_4;
    pub const LN_2: f64 = core::f64::consts::LN_2;
    pub const LN_10: f64 = core::f64::consts::LN_10;
    pub const LOG2_E: f64 = core::f64::consts::LOG2_E;
    pub const LOG10_E: f64 = core::f64::consts::LOG10_E;
    pub const SQRT_2: f64 = core::f64::consts::SQRT_2;

    /// 絶対値を返します（`-0.0` は `+0.0`）。
    pub const fn abs(x: f64) -> f64 {
        f64::from_bits(x.to_bits() & F64_ABS_MASK)
    }

    /// `x` の絶対値と `y` の符号を組み合わせた値を返します（v1.0 互換）。
    pub const fn copysign(x: f64, y: f64) -> f64 {
        f64::from_bits((x.to_bits() & F64_ABS_MASK) | (y.to_bits() & F64_SIGN_MASK))
    }

    /// `x` の絶対値と `y` の符号を組み合わせた値を返します（`.NET` `CopySign` 別名）。
    pub const fn copy_sign(x: f64, y: f64) -> f64 {
        Self::copysign(x, y)
    }

    /// 符号を表す値（`1.0` / `-1.0` / `NaN`）を返します。
    pub const fn signum(x: f64) -> f64 {
        let bits = x.to_bits();
        if (bits & F64_ABS_MASK) > F64_EXP_MASK {
            f64::NAN
        } else {
            f64::from_bits(F64_ONE_BITS | (bits & F64_SIGN_MASK))
        }
    }

    /// 0 方向へ切り捨てた整数部を返します（`-0.0` の符号を保持します）。
    pub const fn trunc(x: f64) -> f64 {
        let bits = x.to_bits();
        let sign = bits & F64_SIGN_MASK;
        let exp = (((bits >> F64_MANT_BITS) & F64_EXP_FIELD_MASK) as i32) - F64_EXP_BIAS;

        if exp < 0 {
            return f64::from_bits(sign);
        }
        if exp >= F64_MANT_BITS as i32 {
            return x;
        }

        let shift = F64_MANT_BITS - (exp as u32);
        let frac_mask = (1u64 << shift) - 1;
        f64::from_bits(bits & !frac_mask)
    }

    /// 負の無限大方向へ切り下げた最大の整数を返します。
    pub const fn floor(x: f64) -> f64 {
        let bits = x.to_bits();
        let sign = bits & F64_SIGN_MASK;
        let exp = (((bits >> F64_MANT_BITS) & F64_EXP_FIELD_MASK) as i32) - F64_EXP_BIAS;

        if exp >= F64_MANT_BITS as i32 || (bits & F64_ABS_MASK) == 0 {
            return x;
        }
        if exp < 0 {
            return if sign != 0 { -1.0 } else { 0.0 };
        }

        let shift = F64_MANT_BITS - (exp as u32);
        let frac_mask = (1u64 << shift) - 1;
        if (bits & frac_mask) == 0 {
            return x;
        }
        let int_bits = bits & !frac_mask;
        if sign != 0 {
            f64::from_bits(int_bits.wrapping_add(1u64 << shift))
        } else {
            f64::from_bits(int_bits)
        }
    }

    /// 正の無限大方向へ切り上げた最小の整数を返します。
    pub const fn ceil(x: f64) -> f64 {
        let bits = x.to_bits();
        let sign = bits & F64_SIGN_MASK;
        let exp = (((bits >> F64_MANT_BITS) & F64_EXP_FIELD_MASK) as i32) - F64_EXP_BIAS;

        if exp >= F64_MANT_BITS as i32 || (bits & F64_ABS_MASK) == 0 {
            return x;
        }
        if exp < 0 {
            return if sign != 0 {
                f64::from_bits(F64_SIGN_MASK)
            } else {
                1.0
            };
        }

        let shift = F64_MANT_BITS - (exp as u32);
        let frac_mask = (1u64 << shift) - 1;
        if (bits & frac_mask) == 0 {
            return x;
        }
        let int_bits = bits & !frac_mask;
        if sign == 0 {
            f64::from_bits(int_bits.wrapping_add(1u64 << shift))
        } else {
            f64::from_bits(int_bits)
        }
    }

    /// 最近接偶数丸め（`MidpointRounding::ToEven`）を行います。
    pub const fn round(x: f64) -> f64 {
        round_ties_f64(x, false)
    }

    /// 四捨五入（`MidpointRounding::AwayFromZero`）を行います。
    pub const fn round_away_from_zero(x: f64) -> f64 {
        round_ties_f64(x, true)
    }

    /// 指定した丸めモードに従って整数へ丸めます。
    pub const fn round_with_mode(x: f64, mode: MidpointRounding) -> f64 {
        match mode {
            MidpointRounding::ToEven => Self::round(x),
            MidpointRounding::AwayFromZero => Self::round_away_from_zero(x),
            MidpointRounding::ToZero => Self::trunc(x),
            MidpointRounding::ToNegativeInfinity => Self::floor(x),
            MidpointRounding::ToPositiveInfinity => Self::ceil(x),
        }
    }

    /// 小数部を返します（無限大は `NaN` を返します）。
    pub const fn fract(x: f64) -> f64 {
        let abs_bits = x.to_bits() & F64_ABS_MASK;
        if abs_bits > F64_EXP_MASK {
            x
        } else if abs_bits == F64_EXP_MASK {
            f64::NAN
        } else {
            x - Self::trunc(x)
        }
    }

    /// IEEE 754 準拠（0.5 ULP 精度）で平方根を算出します。
    pub const fn sqrt(x: f64) -> f64 {
        sqrt_f64_const(x)
    }

    /// 単一丸め（0 ULP 厳密）の積和演算 `(x * y) + z` を返します（`.NET` `FusedMultiplyAdd` 相当）。
    pub const fn fused_multiply_add(x: f64, y: f64, z: f64) -> f64 {
        fma_f64(x, y, z)
    }

    /// 単一丸め積和演算 `fma(x, y, z)` の短縮別名です。
    pub const fn fma(x: f64, y: f64, z: f64) -> f64 {
        fma_f64(x, y, z)
    }

    /// `x` より大きい最小の表現可能な `f64` 値を返します（`.NET` `BitIncrement` 相当）。
    pub const fn bit_increment(x: f64) -> f64 {
        let bits = x.to_bits();
        if (bits & F64_ABS_MASK) > F64_EXP_MASK || bits == F64_EXP_MASK {
            return x;
        }
        if (bits & F64_ABS_MASK) == 0 {
            return f64::from_bits(1);
        }
        let next = if (bits & F64_SIGN_MASK) == 0 {
            bits + 1
        } else {
            bits - 1
        };
        f64::from_bits(next)
    }

    /// `x` より小さい最大の表現可能な `f64` 値を返します（`.NET` `BitDecrement` 相当）。
    pub const fn bit_decrement(x: f64) -> f64 {
        let bits = x.to_bits();
        if (bits & F64_ABS_MASK) > F64_EXP_MASK || bits == (F64_SIGN_MASK | F64_EXP_MASK) {
            return x;
        }
        if (bits & F64_ABS_MASK) == 0 {
            return f64::from_bits(F64_SIGN_MASK | 1);
        }
        let next = if (bits & F64_SIGN_MASK) == 0 {
            bits - 1
        } else {
            bits + 1
        };
        f64::from_bits(next)
    }

    /// 底 2 の整数指数部を返します（`.NET` `ILogB` 完全準拠: `±0.0 -> i32::MIN`, `NaN/±∞ -> i32::MAX`）。
    pub const fn ilog_b(x: f64) -> i32 {
        let bits = x.to_bits();
        let abs_bits = bits & F64_ABS_MASK;
        if abs_bits == 0 {
            return i32::MIN;
        }
        if abs_bits >= F64_EXP_MASK {
            return i32::MAX;
        }
        let (_, exp, _) = unpack_f64_normal(bits);
        exp
    }

    /// `x * 2^n` を正確に計算して返します（`.NET` `ScaleB` 相当）。
    pub const fn scale_b(x: f64, n: i32) -> f64 {
        scale_b_f64(x, n)
    }

    /// IEEE 754 剰余 `x - n * y`（`n` は `x / y` に最も近い偶数丸め整数）を正確に返します。
    pub const fn ieee_remainder(x: f64, y: f64) -> f64 {
        let xb = x.to_bits();
        let yb = y.to_bits();
        let x_abs = xb & F64_ABS_MASK;
        let y_abs = yb & F64_ABS_MASK;
        if x_abs >= F64_EXP_MASK || y_abs > F64_EXP_MASK || y_abs == 0 {
            return f64::NAN;
        }
        if y_abs == F64_EXP_MASK || x_abs == 0 {
            return x;
        }

        let x_sign = xb & F64_SIGN_MASK;
        let (_, mut ex, mut mx) = unpack_f64_normal(xb);
        let (_, ey, my) = unpack_f64_normal(yb);

        // 2 進長除算で |x| mod |y| の厳密剰余と商の最下位ビットを求める
        let mut q_lsb = 0u64;
        if ex >= ey {
            while ex > ey {
                if mx >= my {
                    mx -= my;
                }
                mx <<= 1;
                ex -= 1;
            }
            if mx >= my {
                mx -= my;
                q_lsb = 1;
            }
        } else if ex == ey - 1 {
            // |x| < |y| の場合でも 2*|x| >= |y| なら商 1 になり得る
            if mx == 0 {
                return f64::from_bits(x_sign);
            }
        } else {
            // |x| < |y| / 2 の場合は x がそのまま厳密剰余
            return x;
        }

        // この時点で rem = mx * 2^(ey - 52) < my * 2^(ey - 52) = |y|
        // ただし ex == ey - 1 の場合、元の |x| を ey 基準へ右シフト（1 ビット余り注意）
        if mx == 0 {
            return f64::from_bits(x_sign);
        }

        let (_, cmp_exp) = if ex == ey - 1 {
            // 2*|x| vs |y| を直接比較する
            (mx, ey - 1)
        } else {
            (mx, ey)
        };

        let mut res_neg = x_sign != 0;
        let final_m = if cmp_exp == ey - 1 {
            // rem = mx * 2^(ey - 53), |y| = my * 2^(ey - 52) -> 2*rem = mx * 2^(ey - 52)
            // |x| > |y|/2 <=> mx > my、等号時は偶数丸めなので商 0 を維持
            if mx > my {
                res_neg = !res_neg;
                (my << 1) - mx
            } else {
                return x;
            }
        } else {
            // rem = mx * 2^(ey - 52)
            let two_mx = mx << 1;
            if two_mx > my || (two_mx == my && q_lsb == 1) {
                res_neg = !res_neg;
                my - mx
            } else {
                mx
            }
        };

        if final_m == 0 {
            return f64::from_bits(if res_neg { F64_SIGN_MASK } else { 0 });
        }
        let sign = if res_neg { F64_SIGN_MASK } else { 0 };
        // final_m * 2^(ey - 52) を正確に f64 化（53 bit 以内なので常に誤差 0）
        let shift = final_m.leading_zeros() - 11;
        let norm_m = final_m << shift;
        let out_exp = cmp_exp - (shift as i32);
        let raw_one = f64::from_bits(
            sign | ((F64_EXP_BIAS as u64) << F64_MANT_BITS) | (norm_m & F64_MANT_MASK),
        );
        scale_b_f64(raw_one, out_exp)
    }

    /// 2 値の最小値を返します（片方でも `NaN` なら `NaN`、`min(-0.0, +0.0) == -0.0`）。
    pub const fn min(x: f64, y: f64) -> f64 {
        let xb = x.to_bits();
        let yb = y.to_bits();
        if (xb & F64_ABS_MASK) > F64_EXP_MASK || (yb & F64_ABS_MASK) > F64_EXP_MASK {
            return f64::NAN;
        }
        if (xb & F64_ABS_MASK) == 0 && (yb & F64_ABS_MASK) == 0 {
            return f64::from_bits(xb | yb);
        }
        if x < y { x } else { y }
    }

    /// 2 値の最大値を返します（片方でも `NaN` なら `NaN`、`max(-0.0, +0.0) == +0.0`）。
    pub const fn max(x: f64, y: f64) -> f64 {
        let xb = x.to_bits();
        let yb = y.to_bits();
        if (xb & F64_ABS_MASK) > F64_EXP_MASK || (yb & F64_ABS_MASK) > F64_EXP_MASK {
            return f64::NAN;
        }
        if (xb & F64_ABS_MASK) == 0 && (yb & F64_ABS_MASK) == 0 {
            return f64::from_bits(xb & yb);
        }
        if x > y { x } else { y }
    }

    /// 絶対値が小さい方の値を返します（同絶対値時は符号比較、`.NET` `MinMagnitude` 準拠）。
    pub const fn min_magnitude(x: f64, y: f64) -> f64 {
        let ax = Self::abs(x);
        let ay = Self::abs(y);
        if (ax.to_bits() > F64_EXP_MASK) || (ay.to_bits() > F64_EXP_MASK) {
            return f64::NAN;
        }
        if ax < ay {
            x
        } else if ay < ax {
            y
        } else {
            Self::min(x, y)
        }
    }

    /// 絶対値が大きい方の値を返します（同絶対値時は符号比較、`.NET` `MaxMagnitude` 準拠）。
    pub const fn max_magnitude(x: f64, y: f64) -> f64 {
        let ax = Self::abs(x);
        let ay = Self::abs(y);
        if (ax.to_bits() > F64_EXP_MASK) || (ay.to_bits() > F64_EXP_MASK) {
            return f64::NAN;
        }
        if ax > ay {
            x
        } else if ay > ax {
            y
        } else {
            Self::max(x, y)
        }
    }

    /// `value` を `[min, max]` の範囲へ収めます（`min > max` 時は `Err(MathError)`）。
    pub const fn try_clamp(value: f64, min: f64, max: f64) -> Result<f64, MathError> {
        if min > max {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "clamp の最小値が最大値を上回っています",
            ));
        }
        if (value.to_bits() & F64_ABS_MASK) > F64_EXP_MASK
            || (min.to_bits() & F64_ABS_MASK) > F64_EXP_MASK
            || (max.to_bits() & F64_ABS_MASK) > F64_EXP_MASK
        {
            return Ok(f64::NAN);
        }
        Ok(Self::min(Self::max(value, min), max))
    }

    /// `value` を `[min, max]` の範囲へ収めます（`min > max` 時は `NaN` を返します）。
    pub const fn clamp(value: f64, min: f64, max: f64) -> f64 {
        match Self::try_clamp(value, min, max) {
            Ok(v) => v,
            Err(_) => f64::NAN,
        }
    }

    /// 32 ビット符号付き整数の商と剰余を返します（ゼロ除算・`MIN / -1` は `Err`）。
    pub const fn div_rem_i32(a: i32, b: i32) -> Result<(i32, i32), MathError> {
        if b == 0 {
            return Err(MathError::new(
                MathErrorKind::DivideByZero,
                "32ビット整数除算でゼロ除算が発生しました",
            ));
        }
        let Some(q) = a.checked_div(b) else {
            return Err(MathError::new(
                MathErrorKind::Overflow,
                "32ビット整数除算がオーバーフローしました",
            ));
        };
        let r = a.wrapping_rem(b);
        Ok((q, r))
    }

    /// 64 ビット符号付き整数の商と剰余を返します（ゼロ除算・`MIN / -1` は `Err`）。
    pub const fn div_rem_i64(a: i64, b: i64) -> Result<(i64, i64), MathError> {
        if b == 0 {
            return Err(MathError::new(
                MathErrorKind::DivideByZero,
                "64ビット整数除算でゼロ除算が発生しました",
            ));
        }
        let Some(q) = a.checked_div(b) else {
            return Err(MathError::new(
                MathErrorKind::Overflow,
                "64ビット整数除算がオーバーフローしました",
            ));
        };
        let r = a.wrapping_rem(b);
        Ok((q, r))
    }

    /// 128 ビット符号付き整数の商と剰余を返します（ゼロ除算・`MIN / -1` は `Err`）。
    pub const fn div_rem_i128(a: i128, b: i128) -> Result<(i128, i128), MathError> {
        if b == 0 {
            return Err(MathError::new(
                MathErrorKind::DivideByZero,
                "128ビット整数除算でゼロ除算が発生しました",
            ));
        }
        let Some(q) = a.checked_div(b) else {
            return Err(MathError::new(
                MathErrorKind::Overflow,
                "128ビット整数除算がオーバーフローしました",
            ));
        };
        let r = a.wrapping_rem(b);
        Ok((q, r))
    }

    /// 2 つの `i64` の完全積を `i128` として返します（`.NET` `BigMul` 相当）。
    pub const fn big_mul(a: i64, b: i64) -> i128 {
        (a as i128) * (b as i128)
    }

    /// 2 つの `u64` の完全積を `u128` として返します。
    pub const fn big_mul_u64(a: u64, b: u64) -> u128 {
        (a as u128) * (b as u128)
    }

    /// 2 つの `u64` の最大公約数（GCD）を返します。
    pub const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
        while b != 0 {
            let r = a % b;
            a = b;
            b = r;
        }
        a
    }

    /// 2 つの `u64` の最小公倍数（LCM）を返します（オーバーフロー時は `None`）。
    pub const fn lcm_u64(a: u64, b: u64) -> Option<u64> {
        if a == 0 || b == 0 {
            return Some(0);
        }
        let g = Self::gcd_u64(a, b);
        (a / g).checked_mul(b)
    }
}
