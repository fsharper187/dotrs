use crate::error::{MathError, MathErrorKind, MidpointRounding};
use crate::ieee_bits::{
    F32_ABS_MASK, F32_EXP_BIAS, F32_EXP_FIELD_MASK, F32_EXP_MASK, F32_MANT_BITS, F32_MANT_MASK,
    F32_ONE_BITS, F32_SIGN_MASK, fma_f32, scale_b_f32, sqrt_f32_const, unpack_f32_normal,
};

const fn round_ties_f32(x: f32, away_from_zero: bool) -> f32 {
    let bits = x.to_bits();
    let sign = bits & F32_SIGN_MASK;
    let exp = (((bits >> F32_MANT_BITS) & F32_EXP_FIELD_MASK) as i32) - F32_EXP_BIAS;

    if exp >= F32_MANT_BITS as i32 {
        return x;
    }
    if exp < -1 {
        return f32::from_bits(sign);
    }
    if exp == -1 {
        if away_from_zero || (bits & F32_MANT_MASK) != 0 {
            return f32::from_bits(sign | F32_ONE_BITS);
        }
        return f32::from_bits(sign);
    }

    let shift = F32_MANT_BITS - (exp as u32);
    let frac_mask = (1u32 << shift) - 1;
    let frac = bits & frac_mask;
    let half_bit = 1u32 << (shift - 1);
    let low_mask = half_bit - 1;
    let int_bits = bits & !frac_mask;
    let is_odd = if exp == 0 {
        true
    } else {
        (int_bits & (1u32 << shift)) != 0
    };

    if (frac & half_bit) != 0 && (away_from_zero || (frac & low_mask) != 0 || is_odd) {
        f32::from_bits(int_bits.wrapping_add(1u32 << shift))
    } else {
        f32::from_bits(int_bits)
    }
}

/// 単精度浮動小数点数（`f32`）向け数学関数群（.NET の `System.MathF` 相当）。
pub struct MathF;

impl MathF {
    pub const PI: f32 = core::f32::consts::PI;
    pub const E: f32 = core::f32::consts::E;
    pub const TAU: f32 = core::f32::consts::TAU;
    pub const FRAC_PI_2: f32 = core::f32::consts::FRAC_PI_2;
    pub const FRAC_PI_4: f32 = core::f32::consts::FRAC_PI_4;
    pub const LN_2: f32 = core::f32::consts::LN_2;
    pub const LN_10: f32 = core::f32::consts::LN_10;
    pub const LOG2_E: f32 = core::f32::consts::LOG2_E;
    pub const LOG10_E: f32 = core::f32::consts::LOG10_E;
    pub const SQRT_2: f32 = core::f32::consts::SQRT_2;

    /// 絶対値を返します（`-0.0` は `+0.0`）。
    pub const fn abs(x: f32) -> f32 {
        f32::from_bits(x.to_bits() & F32_ABS_MASK)
    }

    /// `x` の絶対値と `y` の符号を組み合わせた値を返します（v1.0 互換）。
    pub const fn copysign(x: f32, y: f32) -> f32 {
        f32::from_bits((x.to_bits() & F32_ABS_MASK) | (y.to_bits() & F32_SIGN_MASK))
    }

    /// `x` の絶対値と `y` の符号を組み合わせた値を返します（`.NET` `CopySign` 別名）。
    pub const fn copy_sign(x: f32, y: f32) -> f32 {
        Self::copysign(x, y)
    }

    /// 符号を表す値（`1.0` / `-1.0` / `NaN`）を返します。
    pub const fn signum(x: f32) -> f32 {
        let bits = x.to_bits();
        if (bits & F32_ABS_MASK) > F32_EXP_MASK {
            f32::NAN
        } else {
            f32::from_bits(F32_ONE_BITS | (bits & F32_SIGN_MASK))
        }
    }

    /// 0 方向へ切り捨てた整数部を返します（`-0.0` の符号を保持します）。
    pub const fn trunc(x: f32) -> f32 {
        let bits = x.to_bits();
        let sign = bits & F32_SIGN_MASK;
        let exp = (((bits >> F32_MANT_BITS) & F32_EXP_FIELD_MASK) as i32) - F32_EXP_BIAS;

        if exp < 0 {
            return f32::from_bits(sign);
        }
        if exp >= F32_MANT_BITS as i32 {
            return x;
        }

        let shift = F32_MANT_BITS - (exp as u32);
        let frac_mask = (1u32 << shift) - 1;
        f32::from_bits(bits & !frac_mask)
    }

    /// 負の無限大方向へ切り下げた最大の整数を返します。
    pub const fn floor(x: f32) -> f32 {
        let bits = x.to_bits();
        let sign = bits & F32_SIGN_MASK;
        let exp = (((bits >> F32_MANT_BITS) & F32_EXP_FIELD_MASK) as i32) - F32_EXP_BIAS;

        if exp >= F32_MANT_BITS as i32 || (bits & F32_ABS_MASK) == 0 {
            return x;
        }
        if exp < 0 {
            return if sign != 0 { -1.0 } else { 0.0 };
        }

        let shift = F32_MANT_BITS - (exp as u32);
        let frac_mask = (1u32 << shift) - 1;
        if (bits & frac_mask) == 0 {
            return x;
        }
        let int_bits = bits & !frac_mask;
        if sign != 0 {
            f32::from_bits(int_bits.wrapping_add(1u32 << shift))
        } else {
            f32::from_bits(int_bits)
        }
    }

    /// 正の無限大方向へ切り上げた最小の整数を返します。
    pub const fn ceil(x: f32) -> f32 {
        let bits = x.to_bits();
        let sign = bits & F32_SIGN_MASK;
        let exp = (((bits >> F32_MANT_BITS) & F32_EXP_FIELD_MASK) as i32) - F32_EXP_BIAS;

        if exp >= F32_MANT_BITS as i32 || (bits & F32_ABS_MASK) == 0 {
            return x;
        }
        if exp < 0 {
            return if sign != 0 {
                f32::from_bits(F32_SIGN_MASK)
            } else {
                1.0
            };
        }

        let shift = F32_MANT_BITS - (exp as u32);
        let frac_mask = (1u32 << shift) - 1;
        if (bits & frac_mask) == 0 {
            return x;
        }
        let int_bits = bits & !frac_mask;
        if sign == 0 {
            f32::from_bits(int_bits.wrapping_add(1u32 << shift))
        } else {
            f32::from_bits(int_bits)
        }
    }

    /// 最近接偶数丸め（`MidpointRounding::ToEven`）を行います。
    pub const fn round(x: f32) -> f32 {
        round_ties_f32(x, false)
    }

    /// 四捨五入（`MidpointRounding::AwayFromZero`）を行います。
    pub const fn round_away_from_zero(x: f32) -> f32 {
        round_ties_f32(x, true)
    }

    /// 指定した丸めモードに従って整数へ丸めます。
    pub const fn round_with_mode(x: f32, mode: MidpointRounding) -> f32 {
        match mode {
            MidpointRounding::ToEven => Self::round(x),
            MidpointRounding::AwayFromZero => Self::round_away_from_zero(x),
            MidpointRounding::ToZero => Self::trunc(x),
            MidpointRounding::ToNegativeInfinity => Self::floor(x),
            MidpointRounding::ToPositiveInfinity => Self::ceil(x),
        }
    }

    /// 小数部を返します（無限大は `NaN` を返します）。
    pub const fn fract(x: f32) -> f32 {
        let abs_bits = x.to_bits() & F32_ABS_MASK;
        if abs_bits > F32_EXP_MASK {
            x
        } else if abs_bits == F32_EXP_MASK {
            f32::NAN
        } else {
            x - Self::trunc(x)
        }
    }

    /// IEEE 754 準拠（0.5 ULP 精度）で平方根を算出します。
    pub const fn sqrt(x: f32) -> f32 {
        sqrt_f32_const(x)
    }

    /// 単一丸め（0 ULP 厳密）の積和演算 `(x * y) + z` を返します。
    pub const fn fused_multiply_add(x: f32, y: f32, z: f32) -> f32 {
        fma_f32(x, y, z)
    }

    /// 単一丸め積和演算 `fma(x, y, z)` の短縮別名です。
    pub const fn fma(x: f32, y: f32, z: f32) -> f32 {
        fma_f32(x, y, z)
    }

    /// `x` より大きい最小の表現可能な `f32` 値を返します。
    pub const fn bit_increment(x: f32) -> f32 {
        let bits = x.to_bits();
        if (bits & F32_ABS_MASK) > F32_EXP_MASK || bits == F32_EXP_MASK {
            return x;
        }
        if (bits & F32_ABS_MASK) == 0 {
            return f32::from_bits(1);
        }
        let next = if (bits & F32_SIGN_MASK) == 0 {
            bits + 1
        } else {
            bits - 1
        };
        f32::from_bits(next)
    }

    /// `x` より小さい最大の表現可能な `f32` 値を返します。
    pub const fn bit_decrement(x: f32) -> f32 {
        let bits = x.to_bits();
        if (bits & F32_ABS_MASK) > F32_EXP_MASK || bits == (F32_SIGN_MASK | F32_EXP_MASK) {
            return x;
        }
        if (bits & F32_ABS_MASK) == 0 {
            return f32::from_bits(F32_SIGN_MASK | 1);
        }
        let next = if (bits & F32_SIGN_MASK) == 0 {
            bits - 1
        } else {
            bits + 1
        };
        f32::from_bits(next)
    }

    /// 底 2 の整数指数部を返します（`.NET` `ILogB` 完全準拠）。
    pub const fn ilog_b(x: f32) -> i32 {
        let bits = x.to_bits();
        let abs_bits = bits & F32_ABS_MASK;
        if abs_bits == 0 {
            return i32::MIN;
        }
        if abs_bits >= F32_EXP_MASK {
            return i32::MAX;
        }
        let (_, exp, _) = unpack_f32_normal(bits);
        exp
    }

    /// `x * 2^n` を正確に計算して返します。
    pub const fn scale_b(x: f32, n: i32) -> f32 {
        scale_b_f32(x, n)
    }

    /// IEEE 754 剰余を返します（`f64` 厳密計算経由で 0 ULP 完全一致）。
    pub const fn ieee_remainder(x: f32, y: f32) -> f32 {
        crate::math_basic::Math::ieee_remainder(x as f64, y as f64) as f32
    }

    /// 2 値の最小値を返します（`NaN` 伝播、`min(-0.0, +0.0) == -0.0`）。
    pub const fn min(x: f32, y: f32) -> f32 {
        let xb = x.to_bits();
        let yb = y.to_bits();
        if (xb & F32_ABS_MASK) > F32_EXP_MASK || (yb & F32_ABS_MASK) > F32_EXP_MASK {
            return f32::NAN;
        }
        if (xb & F32_ABS_MASK) == 0 && (yb & F32_ABS_MASK) == 0 {
            return f32::from_bits(xb | yb);
        }
        if x < y { x } else { y }
    }

    /// 2 値の最大値を返します（`NaN` 伝播、`max(-0.0, +0.0) == +0.0`）。
    pub const fn max(x: f32, y: f32) -> f32 {
        let xb = x.to_bits();
        let yb = y.to_bits();
        if (xb & F32_ABS_MASK) > F32_EXP_MASK || (yb & F32_ABS_MASK) > F32_EXP_MASK {
            return f32::NAN;
        }
        if (xb & F32_ABS_MASK) == 0 && (yb & F32_ABS_MASK) == 0 {
            return f32::from_bits(xb & yb);
        }
        if x > y { x } else { y }
    }

    /// 絶対値が小さい方の値を返します。
    pub const fn min_magnitude(x: f32, y: f32) -> f32 {
        let ax = Self::abs(x);
        let ay = Self::abs(y);
        if (ax.to_bits() > F32_EXP_MASK) || (ay.to_bits() > F32_EXP_MASK) {
            return f32::NAN;
        }
        if ax < ay {
            x
        } else if ay < ax {
            y
        } else {
            Self::min(x, y)
        }
    }

    /// 絶対値が大きい方の値を返します。
    pub const fn max_magnitude(x: f32, y: f32) -> f32 {
        let ax = Self::abs(x);
        let ay = Self::abs(y);
        if (ax.to_bits() > F32_EXP_MASK) || (ay.to_bits() > F32_EXP_MASK) {
            return f32::NAN;
        }
        if ax > ay {
            x
        } else if ay > ax {
            y
        } else {
            Self::max(x, y)
        }
    }

    /// `value` を `[min, max]` へ収めます（`min > max` 時は `Err(MathError)`）。
    pub const fn try_clamp(value: f32, min: f32, max: f32) -> Result<f32, MathError> {
        if min > max {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "clamp の最小値が最大値を上回っています",
            ));
        }
        if (value.to_bits() & F32_ABS_MASK) > F32_EXP_MASK
            || (min.to_bits() & F32_ABS_MASK) > F32_EXP_MASK
            || (max.to_bits() & F32_ABS_MASK) > F32_EXP_MASK
        {
            return Ok(f32::NAN);
        }
        Ok(Self::min(Self::max(value, min), max))
    }

    /// `value` を `[min, max]` へ収めます（`min > max` 時は `NaN`）。
    pub const fn clamp(value: f32, min: f32, max: f32) -> f32 {
        match Self::try_clamp(value, min, max) {
            Ok(v) => v,
            Err(_) => f32::NAN,
        }
    }
}
