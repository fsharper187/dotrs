use crate::ieee_bits::{HiLo, fma_f64, scale_b_f64, unpack_f64_normal};
use crate::math_basic::Math;

pub(crate) const LN2_HILO: HiLo = HiLo {
    hi: f64::from_bits(0x3FE6_2E42_FEFA_39EF),
    lo: f64::from_bits(0x3C7A_BC9E_3B39_803F),
};
#[cfg(feature = "numerics")]
pub(crate) const LN10_HILO: HiLo = HiLo {
    hi: f64::from_bits(0x4002_6BB1_BBB5_5516),
    lo: f64::from_bits(0xBCAF_48AD_494E_A3E9),
};
pub(crate) const LOG2_E_HILO: HiLo = HiLo {
    hi: f64::from_bits(0x3FF7_1547_652B_82FE),
    lo: f64::from_bits(0x3C77_77D0_FFDA_0D24),
};
const LOG10_E_HILO: HiLo = HiLo {
    hi: f64::from_bits(0x3FDB_CB7B_1526_E50E),
    lo: f64::from_bits(0x3C69_5355_BAAA_FAD3),
};
const LN2_CW_HI: f64 = f64::from_bits(0x3FE6_2E42_FEE0_0000);
const LN2_CW_LO: f64 = f64::from_bits(0x3DEA_39EF_3579_3C76);
const INV_LN2: f64 = core::f64::consts::LOG2_E;

/// `|r| <= ln(2)/2` 上で `exp(r) - 1` を倍精度拡張 `HiLo` で評価する。
fn kernel_expm1_hilo(r: HiLo) -> HiLo {
    // 4 回半角縮小: s = r / 16 にして |s| <= 0.022 へ抑え、テイラー 12 項で > 106 bit 精度を確保
    let s = HiLo {
        hi: scale_b_f64(r.hi, -4),
        lo: scale_b_f64(r.lo, -4),
    };
    let mut e = HiLo::from_f64(1.0 / 479_001_600.0); // 1/12!
    let coeffs = [
        1.0 / 39_916_800.0,
        1.0 / 3_628_800.0,
        1.0 / 362_880.0,
        1.0 / 40_320.0,
        1.0 / 5_040.0,
        1.0 / 720.0,
        1.0 / 120.0,
        1.0 / 24.0,
        1.0 / 6.0,
        0.5,
        1.0,
    ];
    for c in coeffs {
        e = e.mul(s).add_f64(c);
    }
    // y = exp(s) - 1 = s * e
    let mut y = s.mul(e);
    // 倍角公式: exp(2t) - 1 = y * (y + 2) を 4 回繰り返す
    for _ in 0..4 {
        y = y.mul(y.add_f64(2.0));
    }
    y
}

/// `exp(x) * 2^extra_pow2` を高精度に計算する（`sinh`/`cosh` の大引数境界用にも共用）。
pub(crate) fn exp_scaled(x: f64, extra_pow2: i32) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x > 710.5 {
        return f64::INFINITY;
    }
    if x < -746.0 {
        return 0.0;
    }
    let k_f = Math::round(x * INV_LN2);
    let k = k_f as i32;
    let r = HiLo::two_sum(x - k_f * LN2_CW_HI, -k_f * LN2_CW_LO);
    let em1 = kernel_expm1_hilo(r);
    let val = em1.add_f64(1.0).to_f64();
    scale_b_f64(val, k.saturating_add(extra_pow2))
}

/// `2^x` を高精度 `HiLo` 指数縮小で計算する（`pow` 用にも共用）。
pub(crate) fn exp2_hilo(x: HiLo) -> f64 {
    let total = x.to_f64();
    if total.is_nan() {
        return f64::NAN;
    }
    if total > 1024.5 {
        return f64::INFINITY;
    }
    if total < -1075.5 {
        return 0.0;
    }
    let k_f = Math::round(x.hi);
    let k = k_f as i32;
    let f = x.add_f64(-k_f);
    if f.hi == 0.0 && f.lo == 0.0 {
        return scale_b_f64(1.0, k);
    }
    let r = f.mul(LN2_HILO);
    let val = kernel_expm1_hilo(r).add_f64(1.0).to_f64();
    scale_b_f64(val, k)
}

/// `|t| <= 0.2` 付近で `ln(1 + t)` を倍精度拡張 `HiLo` で評価する。
fn kernel_ln1p_hilo(t: HiLo) -> HiLo {
    // u = t / (t + 2) => ln(1 + t) = 2 * atanh(u) = 2u * (1 + u^2/3 + u^4/5 + ...)
    let u = t.div(t.add_f64(2.0));
    let u2 = u.mul(u);
    let z = u2.hi;
    let mut p = 1.0 / 25.0;
    p = fma_f64(p, z, 1.0 / 23.0);
    p = fma_f64(p, z, 1.0 / 21.0);
    p = fma_f64(p, z, 1.0 / 19.0);
    p = fma_f64(p, z, 1.0 / 17.0);
    p = fma_f64(p, z, 1.0 / 15.0);
    p = fma_f64(p, z, 1.0 / 13.0);
    p = fma_f64(p, z, 1.0 / 11.0);
    p = fma_f64(p, z, 1.0 / 9.0);
    p = fma_f64(p, z, 1.0 / 7.0);
    p = fma_f64(p, z, 1.0 / 5.0);
    let c1 = HiLo {
        hi: f64::from_bits(0x3FD5_5555_5555_5555),
        lo: f64::from_bits(0x3C75_5555_5555_5555),
    };
    let tail = u2.mul(c1.add_f64(z * p));
    u.add(u.mul(tail)).mul_f64(2.0)
}

/// 正の有限値 `x` の自然対数 `ln(x)` を倍精度拡張 `HiLo` で計算する。
pub(crate) fn ln_hilo(x: f64) -> HiLo {
    let (_, mut k, mant) = unpack_f64_normal(x.to_bits());
    // m in [1, 2)
    let mut m = f64::from_bits(0x3FF0_0000_0000_0000 | (mant & 0x000F_FFFF_FFFF_FFFF));
    if m > core::f64::consts::SQRT_2 {
        m *= 0.5;
        k += 1;
    }
    // ここで m in [sqrt(2)/2, sqrt(2)] => |u| <= 0.1716
    let t = HiLo::from_f64(m - 1.0);
    let l_m = kernel_ln1p_hilo(t);
    if k == 0 {
        return l_m;
    }
    LN2_HILO.mul_f64(k as f64).add(l_m)
}

/// `[1, 2]` 区間の正規化 `HiLo` 仮数 `m` と 2 進指数 `k` から `ln(m * 2^k)` を `HiLo` で計算する。
#[cfg(feature = "numerics")]
pub(crate) fn ln_mantissa_exp_hilo(mut m: HiLo, mut k: i32) -> HiLo {
    if m.hi > core::f64::consts::SQRT_2 {
        m = HiLo {
            hi: m.hi * 0.5,
            lo: m.lo * 0.5,
        };
        k = k.saturating_add(1);
    }
    let t = m.add_f64(-1.0);
    let l_m = kernel_ln1p_hilo(t);
    if k == 0 {
        return l_m;
    }
    LN2_HILO.mul_f64(k as f64).add(l_m)
}

impl Math {
    /// 指数関数 `e^x` を返します。
    pub fn exp(x: f64) -> f64 {
        if x.is_nan() {
            return f64::NAN;
        }
        if x == 0.0 {
            return 1.0;
        }
        exp_scaled(x, 0)
    }

    /// 2 の累乗 `2^x` を返します（整数べきは 0 ULP 完全一致）。
    pub fn exp2(x: f64) -> f64 {
        if x.is_nan() {
            return f64::NAN;
        }
        if x == 0.0 {
            return 1.0;
        }
        if x >= 1024.0 {
            return f64::INFINITY;
        }
        if x <= -1075.0 {
            return 0.0;
        }
        if Self::trunc(x) == x {
            return scale_b_f64(1.0, x as i32);
        }
        exp2_hilo(HiLo::from_f64(x))
    }

    /// 10 の累乗 `10^x` を返します（`0..=22` の整数べきは 0 ULP 完全一致）。
    pub fn exp10(x: f64) -> f64 {
        if x.is_nan() {
            return f64::NAN;
        }
        if x == 0.0 {
            return 1.0;
        }
        if x > 308.254_715_559_916_75 {
            return f64::INFINITY;
        }
        if x < -324.0 {
            return 0.0;
        }
        if x > 0.0 && x <= 22.0 && Self::trunc(x) == x {
            let mut acc = 1.0;
            let n = x as i32;
            for _ in 0..n {
                acc *= 10.0;
            }
            return acc;
        }
        let log2_10 = HiLo {
            hi: f64::from_bits(0x400A_934F_0979_A371),
            lo: f64::from_bits(0x3CA7_F249_5FB7_FA6D),
        };
        exp2_hilo(HiLo::from_f64(x).mul(log2_10))
    }

    /// `e^x - 1` を微小引数で桁落ちなく返します（`-0.0` の符号を保持します）。
    pub fn exp_m1(x: f64) -> f64 {
        if x.is_nan() {
            return f64::NAN;
        }
        if x == 0.0 {
            return x;
        }
        if x > 709.782_712_893_384 {
            return f64::INFINITY;
        }
        if x < -37.5 {
            return -1.0;
        }
        if Self::abs(x) < 0.346_573_590_279_972_64 {
            return kernel_expm1_hilo(HiLo::from_f64(x)).to_f64();
        }
        let k_f = Math::round(x * INV_LN2);
        let k = k_f as i32;
        let r = HiLo::two_sum(x - k_f * LN2_CW_HI, -k_f * LN2_CW_LO);
        let em1 = kernel_expm1_hilo(r);
        if k == 0 {
            return em1.to_f64();
        }
        let scaled = scale_b_f64(em1.add_f64(1.0).to_f64(), k);
        scaled - 1.0
    }

    /// 自然対数 `ln(x)` を返します。
    pub fn ln(x: f64) -> f64 {
        if x.is_nan() || x < 0.0 {
            return f64::NAN;
        }
        if x == 0.0 {
            return f64::NEG_INFINITY;
        }
        if x.is_infinite() {
            return f64::INFINITY;
        }
        if x == 1.0 {
            return 0.0;
        }
        ln_hilo(x).to_f64()
    }

    /// 自然対数 `ln(x)` の `.NET` `Log` 互換別名です。
    pub fn log(x: f64) -> f64 {
        Self::ln(x)
    }

    /// 任意の底 `new_base` に対する対数を返します（`.NET 11` `Log(x, newBase)` 準拠）。
    pub fn log_with_base(x: f64, new_base: f64) -> f64 {
        if x.is_nan() || new_base.is_nan() {
            return f64::NAN;
        }
        if new_base == 1.0 || x < 0.0 || new_base < 0.0 {
            return f64::NAN;
        }
        if x == 1.0 {
            return if new_base < 1.0 { -0.0 } else { 0.0 };
        }
        if x == 0.0 {
            return if new_base == 0.0 {
                f64::NAN
            } else if new_base.is_infinite() {
                f64::NAN
            } else if new_base > 1.0 {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            };
        }
        if x.is_infinite() {
            return if new_base == 0.0 || new_base.is_infinite() {
                f64::NAN
            } else if new_base > 1.0 {
                f64::INFINITY
            } else {
                f64::NEG_INFINITY
            };
        }
        if new_base == 0.0 || new_base.is_infinite() {
            return f64::NAN;
        }
        if x == new_base {
            return 1.0;
        }
        ln_hilo(x).div(ln_hilo(new_base)).to_f64()
    }

    /// `ln(1 + x)` を微小引数で桁落ちなく返します（`-0.0` の符号を保持します）。
    pub fn ln_1p(x: f64) -> f64 {
        if x.is_nan() || x < -1.0 {
            return f64::NAN;
        }
        if x == -1.0 {
            return f64::NEG_INFINITY;
        }
        if x == 0.0 {
            return x;
        }
        if x.is_infinite() {
            return f64::INFINITY;
        }
        if Self::abs(x) < 0.25 {
            return kernel_ln1p_hilo(HiLo::from_f64(x)).to_f64();
        }
        ln_hilo(1.0 + x).to_f64()
    }

    /// 2 を底とする対数 `log2(x)` を返します（2 のべき乗は 0 ULP 完全一致）。
    pub fn log2(x: f64) -> f64 {
        if x.is_nan() || x < 0.0 {
            return f64::NAN;
        }
        if x == 0.0 {
            return f64::NEG_INFINITY;
        }
        if x.is_infinite() {
            return f64::INFINITY;
        }
        let (_, k, mant) = unpack_f64_normal(x.to_bits());
        if mant == (1u64 << 52) {
            return k as f64;
        }
        ln_hilo(x).mul(LOG2_E_HILO).to_f64()
    }

    /// 10 を底とする対数 `log10(x)` を返します（`10^n` の厳密整数べきは 0 ULP 完全一致）。
    pub fn log10(x: f64) -> f64 {
        if x.is_nan() || x < 0.0 {
            return f64::NAN;
        }
        if x == 0.0 {
            return f64::NEG_INFINITY;
        }
        if x.is_infinite() {
            return f64::INFINITY;
        }
        if x == 1.0 {
            return 0.0;
        }
        if x >= 10.0 && x <= 1e22 {
            let mut p = 10.0;
            let mut e = 1;
            while e <= 22 {
                if x == p {
                    return e as f64;
                }
                p *= 10.0;
                e += 1;
            }
        }
        ln_hilo(x).mul(LOG10_E_HILO).to_f64()
    }
}
