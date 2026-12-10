/// 中間値（0.5 など）の丸め規則（.NET の `System.MidpointRounding` に相当）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MidpointRounding {
    /// 最近接偶数丸め（銀行丸め、.NET 既定）
    #[default]
    ToEven,
    /// 絶対値が大きい側へ丸め（四捨五入）
    AwayFromZero,
    /// 0 方向へ切り捨て（`trunc`）
    ToZero,
    /// 負の無限大方向へ切り下げ（`floor`）
    ToNegativeInfinity,
    /// 正の無限大方向へ切り上げ（`ceil`）
    ToPositiveInfinity,
}

const F64_MANT_BITS: u32 = 52;
const F64_EXP_FIELD_MASK: u64 = 0x7FF;
const F64_EXP_BIAS: i32 = 1023;
const F64_SIGN_MASK: u64 = 1u64 << 63;
const F64_ABS_MASK: u64 = !F64_SIGN_MASK;
const F64_EXP_MASK: u64 = F64_EXP_FIELD_MASK << F64_MANT_BITS;
const F64_MANT_MASK: u64 = (1u64 << F64_MANT_BITS) - 1;
const F64_ONE_BITS: u64 = (F64_EXP_BIAS as u64) << F64_MANT_BITS;

const F32_MANT_BITS: u32 = 23;
const F32_EXP_FIELD_MASK: u32 = 0xFF;
const F32_EXP_BIAS: i32 = 127;
const F32_SIGN_MASK: u32 = 1u32 << 31;
const F32_ABS_MASK: u32 = !F32_SIGN_MASK;
const F32_EXP_MASK: u32 = F32_EXP_FIELD_MASK << F32_MANT_BITS;
const F32_MANT_MASK: u32 = (1u32 << F32_MANT_BITS) - 1;
const F32_ONE_BITS: u32 = (F32_EXP_BIAS as u32) << F32_MANT_BITS;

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

/// 倍精度浮動小数点数（`f64`）向け基本数学関数群（.NET の `System.Math` 基本部）。
pub struct Math;

impl Math {
    pub const PI: f64 = core::f64::consts::PI;
    pub const E: f64 = core::f64::consts::E;
    pub const TAU: f64 = core::f64::consts::TAU;
    pub const SQRT_2: f64 = core::f64::consts::SQRT_2;
    pub const LN_2: f64 = core::f64::consts::LN_2;
    pub const LN_10: f64 = core::f64::consts::LN_10;

    /// 絶対値を返します。
    pub const fn abs(x: f64) -> f64 {
        f64::from_bits(x.to_bits() & F64_ABS_MASK)
    }

    /// `x` の絶対値と `y` の符号を組み合わせた値を返します。
    pub const fn copysign(x: f64, y: f64) -> f64 {
        f64::from_bits((x.to_bits() & F64_ABS_MASK) | (y.to_bits() & F64_SIGN_MASK))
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
        let bits = x.to_bits();
        let abs_bits = bits & F64_ABS_MASK;
        if abs_bits > F64_EXP_MASK {
            return x;
        }
        if abs_bits == 0 {
            return x;
        }
        if (bits & F64_SIGN_MASK) != 0 {
            return f64::NAN;
        }
        let exp_biased = ((bits >> F64_MANT_BITS) & F64_EXP_FIELD_MASK) as i32;
        if exp_biased == F64_EXP_FIELD_MASK as i32 {
            return x;
        }

        let mant_raw = bits & F64_MANT_MASK;
        let (mut exp, mut mant) = if exp_biased == 0 {
            let shift = mant_raw.leading_zeros() - 11;
            (-1022 - (shift as i32), mant_raw << shift)
        } else {
            (
                exp_biased - F64_EXP_BIAS,
                mant_raw | (1u64 << F64_MANT_BITS),
            )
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
}

/// 単精度浮動小数点数（`f32`）向け基本数学関数群（.NET の `System.MathF` 基本部）。
pub struct MathF;

impl MathF {
    pub const PI: f32 = core::f32::consts::PI;
    pub const E: f32 = core::f32::consts::E;
    pub const TAU: f32 = core::f32::consts::TAU;
    pub const SQRT_2: f32 = core::f32::consts::SQRT_2;
    pub const LN_2: f32 = core::f32::consts::LN_2;
    pub const LN_10: f32 = core::f32::consts::LN_10;

    /// 絶対値を返します。
    pub const fn abs(x: f32) -> f32 {
        f32::from_bits(x.to_bits() & F32_ABS_MASK)
    }

    /// `x` の絶対値と `y` の符号を組み合わせた値を返します。
    pub const fn copysign(x: f32, y: f32) -> f32 {
        f32::from_bits((x.to_bits() & F32_ABS_MASK) | (y.to_bits() & F32_SIGN_MASK))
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
        let bits = x.to_bits();
        let abs_bits = bits & F32_ABS_MASK;
        if abs_bits > F32_EXP_MASK {
            return x;
        }
        if abs_bits == 0 {
            return x;
        }
        if (bits & F32_SIGN_MASK) != 0 {
            return f32::NAN;
        }
        let exp_biased = ((bits >> F32_MANT_BITS) & F32_EXP_FIELD_MASK) as i32;
        if exp_biased == F32_EXP_FIELD_MASK as i32 {
            return x;
        }

        let mant_raw = bits & F32_MANT_MASK;
        let (mut exp, mut mant) = if exp_biased == 0 {
            let shift = mant_raw.leading_zeros() - 8;
            (-126 - (shift as i32), mant_raw << shift)
        } else {
            (
                exp_biased - F32_EXP_BIAS,
                mant_raw | (1u32 << F32_MANT_BITS),
            )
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
}
