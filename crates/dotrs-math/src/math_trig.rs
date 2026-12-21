use crate::ieee_bits::{F64_SIGN_MASK, HiLo, fma_f64};
use crate::math_basic::Math;
use crate::rem_pio2::rem_pio2;

/// `sin(r)` の偶数次テイラー展開係数 `(-1)^k / (2k + 1)!` (`k = 1..=9`)。
const S1: f64 = f64::from_bits(0xBFC5_5555_5555_5555);
const S2: f64 = f64::from_bits(0x3F81_1111_1111_1111);
const S3: f64 = f64::from_bits(0xBF2A_01A0_1A01_A01A);
const S4: f64 = f64::from_bits(0x3EC7_1DE3_A556_C734);
const S5: f64 = f64::from_bits(0xBE5A_E645_67F5_44E4);
const S6: f64 = f64::from_bits(0x3DE6_1246_13A8_6D09);
const S7: f64 = f64::from_bits(0xBD6A_E7F3_E733_B81F);
const S8: f64 = f64::from_bits(0x3CE9_52C7_7030_AD4A);
const S9: f64 = f64::from_bits(0xBC62_F49B_4681_4157);

/// `cos(r)` の偶数次テイラー展開係数 `(-1)^k / (2k)!` (`k = 1..=9`)。
const C1: f64 = -0.5;
const C2: f64 = f64::from_bits(0x3FA5_5555_5555_5555);
const C3: f64 = f64::from_bits(0xBF56_C16C_16C1_6C17);
const C4: f64 = f64::from_bits(0x3EFA_01A0_1A01_A01A);
const C5: f64 = f64::from_bits(0xBE92_7E4F_B778_9F5C);
const C6: f64 = f64::from_bits(0x3E21_EED8_EFF8_D898);
const C7: f64 = f64::from_bits(0xBDA9_3974_A8C0_7C9D);
const C8: f64 = f64::from_bits(0x3D2A_E7F3_E733_B81F);
const C9: f64 = f64::from_bits(0xBCA6_8278_63B9_7D97);

/// `|r| <= π/4` 上で `sin(r)` を倍精度拡張 `HiLo` で評価する。
pub(crate) fn kernel_sin_hilo(r: HiLo) -> HiLo {
    let x = r.hi;
    let x2 = HiLo::two_prod(x, x).add_f64(2.0 * x * r.lo);
    let z = x2.hi;
    let mut p = fma_f64(S9, z, S8);
    p = fma_f64(p, z, S7);
    p = fma_f64(p, z, S6);
    p = fma_f64(p, z, S5);
    p = fma_f64(p, z, S4);
    p = fma_f64(p, z, S3);
    p = fma_f64(p, z, S2);
    // S1 = -1/6 の誤差補正込みで上位項を倍精度拡張結合
    let s1_term = HiLo {
        hi: S1,
        lo: f64::from_bits(0xBC65_5555_5555_5555),
    };
    let tail = x2.mul(s1_term.add_f64(z * p));
    r.add(r.mul(tail))
}

/// `|r| <= π/4` 上で `cos(r)` を倍精度拡張 `HiLo` で評価する。
pub(crate) fn kernel_cos_hilo(r: HiLo) -> HiLo {
    let x = r.hi;
    let x2 = HiLo::two_prod(x, x).add_f64(2.0 * x * r.lo);
    let z = x2.hi;
    let mut p = fma_f64(C9, z, C8);
    p = f64::from_bits(fma_f64(p, z, C7).to_bits());
    p = fma_f64(p, z, C6);
    p = fma_f64(p, z, C5);
    p = fma_f64(p, z, C4);
    p = fma_f64(p, z, C3);
    p = fma_f64(p, z, C2);
    let half_x2 = HiLo {
        hi: C1 * x2.hi,
        lo: C1 * x2.lo,
    };
    let higher = x2.mul(x2).mul_f64(p);
    HiLo::from_f64(1.0).add(half_x2).add(higher)
}

/// `x` が `x * π` の半整数・整数縮小のために `rem_pi_half(x)` を行う（`|r| <= 0.25`）。
/// 返り値は `(q_mod_4, r)` で、`x = q * 0.5 + r` を厳密に満たす。
fn reduce_half_turns(x: f64) -> (i32, f64) {
    let abs_x = Math::abs(x);
    if abs_x >= 4_503_599_627_370_496.0 {
        // 2^52 以上はすべて整数（2^53 以上は偶数）
        if abs_x >= 9_007_199_254_740_992.0 {
            return (0, 0.0);
        }
        let is_odd = (x.to_bits() & 1) != 0;
        return (if is_odd { 2 } else { 0 }, 0.0);
    }
    let doubled = 2.0 * x;
    let q_f = Math::round(doubled);
    let r = (doubled - q_f) * 0.5;
    // q_f は |q_f| < 2^53 なので i64 へ厳密変換可能
    let q = (q_f as i64).rem_euclid(4) as i32;
    (q, r)
}

impl Math {
    /// 正弦 `sin(x)`（ラジアン）を返します。
    pub fn sin(x: f64) -> f64 {
        if !x.is_finite() {
            return f64::NAN;
        }
        if x == 0.0 {
            return x;
        }
        let (q, r) = rem_pio2(x);
        let val = match q & 3 {
            0 => kernel_sin_hilo(r).to_f64(),
            1 => kernel_cos_hilo(r).to_f64(),
            2 => -kernel_sin_hilo(r).to_f64(),
            _ => -kernel_cos_hilo(r).to_f64(),
        };
        val
    }

    /// 余弦 `cos(x)`（ラジアン）を返します。
    pub fn cos(x: f64) -> f64 {
        if !x.is_finite() {
            return f64::NAN;
        }
        if x == 0.0 {
            return 1.0;
        }
        let (q, r) = rem_pio2(x);
        match q & 3 {
            0 => kernel_cos_hilo(r).to_f64(),
            1 => -kernel_sin_hilo(r).to_f64(),
            2 => -kernel_cos_hilo(r).to_f64(),
            _ => kernel_sin_hilo(r).to_f64(),
        }
    }

    /// 正弦と余弦の組 `(sin(x), cos(x))` を返します（`.NET` `SinCos` 相当）。
    pub fn sin_cos(x: f64) -> (f64, f64) {
        if !x.is_finite() {
            return (f64::NAN, f64::NAN);
        }
        if x == 0.0 {
            return (x, 1.0);
        }
        let (q, r) = rem_pio2(x);
        let s = kernel_sin_hilo(r).to_f64();
        let c = kernel_cos_hilo(r).to_f64();
        match q & 3 {
            0 => (s, c),
            1 => (c, -s),
            2 => (-s, -c),
            _ => (-c, s),
        }
    }

    /// 正接 `tan(x)`（ラジアン）を返します。
    pub fn tan(x: f64) -> f64 {
        if !x.is_finite() {
            return f64::NAN;
        }
        if x == 0.0 {
            return x;
        }
        let (q, r) = rem_pio2(x);
        let s = kernel_sin_hilo(r);
        let c = kernel_cos_hilo(r);
        if (q & 1) == 0 {
            s.div(c).to_f64()
        } else {
            c.neg().div(s).to_f64()
        }
    }

    /// `sin(x * π)` を返します（整数点で厳密に `±0.0`、`.NET` `SinPi` 準拠）。
    pub fn sin_pi(x: f64) -> f64 {
        if !x.is_finite() {
            return f64::NAN;
        }
        if x == 0.0 {
            return x;
        }
        let (q, r) = reduce_half_turns(x);
        if r == 0.0 && (q & 1) == 0 {
            return f64::from_bits(x.to_bits() & F64_SIGN_MASK);
        }
        let r_rad = HiLo::from_f64(r).mul(crate::rem_pio2::PI_HALF_HILO.mul_f64(2.0));
        match q & 3 {
            0 => kernel_sin_hilo(r_rad).to_f64(),
            1 => kernel_cos_hilo(r_rad).to_f64(),
            2 => -kernel_sin_hilo(r_rad).to_f64(),
            _ => -kernel_cos_hilo(r_rad).to_f64(),
        }
    }

    /// `cos(x * π)` を返します（半整数点で厳密に `+0.0`、`.NET` `CosPi` 準拠）。
    pub fn cos_pi(x: f64) -> f64 {
        if !x.is_finite() {
            return f64::NAN;
        }
        if x == 0.0 {
            return 1.0;
        }
        let (q, r) = reduce_half_turns(x);
        if r == 0.0 && (q & 1) == 1 {
            return 0.0;
        }
        let r_rad = HiLo::from_f64(r).mul(crate::rem_pio2::PI_HALF_HILO.mul_f64(2.0));
        match q & 3 {
            0 => kernel_cos_hilo(r_rad).to_f64(),
            1 => -kernel_sin_hilo(r_rad).to_f64(),
            2 => -kernel_cos_hilo(r_rad).to_f64(),
            _ => kernel_sin_hilo(r_rad).to_f64(),
        }
    }

    /// `tan(x * π)` を返します（IEEE 754 `tanPi` / `.NET` `TanPi` 準拠）。
    pub fn tan_pi(x: f64) -> f64 {
        if !x.is_finite() {
            return f64::NAN;
        }
        if x == 0.0 {
            return x;
        }
        let (q, r) = reduce_half_turns(x);
        if r == 0.0 {
            return match q & 3 {
                0 => f64::from_bits(x.to_bits() & F64_SIGN_MASK),
                2 => f64::from_bits((x.to_bits() & F64_SIGN_MASK) ^ F64_SIGN_MASK),
                1 => f64::INFINITY,
                _ => f64::NEG_INFINITY,
            };
        }
        let r_rad = HiLo::from_f64(r).mul(crate::rem_pio2::PI_HALF_HILO.mul_f64(2.0));
        let s = kernel_sin_hilo(r_rad);
        let c = kernel_cos_hilo(r_rad);
        if (q & 1) == 0 {
            s.div(c).to_f64()
        } else {
            c.neg().div(s).to_f64()
        }
    }
}
