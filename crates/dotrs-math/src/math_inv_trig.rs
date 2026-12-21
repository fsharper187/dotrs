use crate::ieee_bits::{F64_SIGN_MASK, HiLo, fma_f64};
use crate::math_basic::Math;
use crate::rem_pio2::PI_HALF_HILO;

const PI_HILO: HiLo = HiLo {
    hi: f64::from_bits(0x4009_21FB_5444_2D18),
    lo: f64::from_bits(0x3CA1_A626_3314_5C07),
};
const PI_QUARTER_HILO: HiLo = HiLo {
    hi: f64::from_bits(0x3FE9_21FB_5444_2D18),
    lo: f64::from_bits(0x3C81_A626_3314_5C07),
};

const ATAN_0_25: HiLo = HiLo {
    hi: f64::from_bits(0x3FCF_5B75_F92C_80DD),
    lo: f64::from_bits(0x3C68_AB6E_3CF7_AFBD),
};
const ATAN_0_5: HiLo = HiLo {
    hi: f64::from_bits(0x3FDD_AC67_0561_BB4F),
    lo: f64::from_bits(0x3C7A_2B7F_222F_65E2),
};
const ATAN_1_0: HiLo = PI_QUARTER_HILO;
const ATAN_1_5: HiLo = HiLo {
    hi: f64::from_bits(0x3FEF_730B_D281_F69B),
    lo: f64::from_bits(0x3C70_0788_7AF0_CBBD),
};
const ATAN_2_0: HiLo = HiLo {
    hi: f64::from_bits(0x3FF1_B6E1_92EB_BE44),
    lo: f64::from_bits(0x3C9B_1B46_6A88_828E),
};
const ATAN_4_0: HiLo = HiLo {
    hi: f64::from_bits(0x3FF5_368C_951E_9CFD),
    lo: f64::from_bits(0xBC99_6F47_948A_99F1),
};

/// `|t| <= 0.25` で `atan(t) = t * (1 + sum_{k=1..14} (-1)^k t^(2k) / (2k+1))` を高精度評価する。
fn kernel_atan_hilo(t: HiLo) -> HiLo {
    let t2 = t.mul(t);
    let z = t2.hi;
    let mut p = -1.0 / 31.0;
    p = fma_f64(p, z, 1.0 / 29.0);
    p = fma_f64(p, z, -1.0 / 27.0);
    p = fma_f64(p, z, 1.0 / 25.0);
    p = fma_f64(p, z, -1.0 / 23.0);
    p = fma_f64(p, z, 1.0 / 21.0);
    p = fma_f64(p, z, -1.0 / 19.0);
    p = fma_f64(p, z, 1.0 / 17.0);
    p = fma_f64(p, z, -1.0 / 15.0);
    p = fma_f64(p, z, 1.0 / 13.0);
    p = fma_f64(p, z, -1.0 / 11.0);
    p = fma_f64(p, z, 1.0 / 9.0);
    p = fma_f64(p, z, -1.0 / 7.0);
    p = fma_f64(p, z, 1.0 / 5.0);
    let a1 = HiLo {
        hi: f64::from_bits(0xBFD5_5555_5555_5555),
        lo: f64::from_bits(0xBC75_5555_5555_5555),
    };
    let s = a1.add_f64(z * p);
    t.add(t.mul(t2.mul(s)))
}

/// `|x| <= 0.5` で `asin(x)` のテイラー展開 `x + sum c_k x^(2k+1)` を高精度評価する。
fn kernel_asin_hilo(x: HiLo) -> HiLo {
    let x2 = x.mul(x);
    let z = x2.hi;
    // c_k = (2k)! / (4^k * (k!)^2 * (2k+1)), k = 1..20 (at x=0.5, 0.25^20/41 ~ 1e-14; wait need k up to 26)
    let mut p = 0.0;
    let mut k = 28i32;
    while k >= 2 {
        let kf = k as f64;
        let ratio = ((2.0 * kf - 1.0) * (2.0 * kf - 1.0)) / ((2.0 * kf) * (2.0 * kf + 1.0));
        // 上から計算すると c_k を直接使わずに Horner できる:
        // c_k / c_{k-1} = (2k-1)^2 / (2k * (2k+1))
        p = fma_f64(p, z, 1.0) * ratio;
        k -= 1;
    }
    // c_1 = 1/6 の正確な倍精度拡張値
    let c1 = HiLo {
        hi: f64::from_bits(0x3FC5_5555_5555_5555),
        lo: f64::from_bits(0x3C65_5555_5555_5555),
    };
    let poly = c1.mul(HiLo::from_f64(1.0).add_f64(z * p));
    x.add(x.mul(x2.mul(poly)))
}

fn atan_positive_hilo(x: f64) -> HiLo {
    if x > 4.0 {
        let inv = HiLo::from_f64(1.0).div(HiLo::from_f64(x));
        let sub = if x > 1e18 { inv } else { kernel_atan_hilo(inv) };
        return PI_HALF_HILO.sub(sub);
    }
    let (center, base) = if x <= 0.25 {
        return kernel_atan_hilo(HiLo::from_f64(x));
    } else if x <= 0.375 {
        (0.25, ATAN_0_25)
    } else if x <= 0.75 {
        (0.5, ATAN_0_5)
    } else if x <= 1.25 {
        (1.0, ATAN_1_0)
    } else if x <= 1.75 {
        (1.5, ATAN_1_5)
    } else if x <= 3.0 {
        (2.0, ATAN_2_0)
    } else {
        (4.0, ATAN_4_0)
    };
    let num = HiLo::from_f64(x - center);
    let den = HiLo::from_f64(1.0).add(HiLo::two_prod(x, center));
    let t = num.div(den);
    base.add(kernel_atan_hilo(t))
}

impl Math {
    /// 逆正弦 `asin(x)`（`[-π/2, π/2]`）を返します。
    pub fn asin(x: f64) -> f64 {
        if x.is_nan() {
            return f64::NAN;
        }
        let abs_x = Self::abs(x);
        if abs_x > 1.0 {
            return f64::NAN;
        }
        if x == 0.0 {
            return x;
        }
        if abs_x == 1.0 {
            return Self::copysign(Self::FRAC_PI_2, x);
        }
        let mag = if abs_x <= 0.5 {
            kernel_asin_hilo(HiLo::from_f64(abs_x)).to_f64()
        } else {
            let t = HiLo::from_f64((1.0 - abs_x) * 0.5);
            let s = t.sqrt_hilo();
            let a = kernel_asin_hilo(s);
            PI_HALF_HILO.sub(a.mul_f64(2.0)).to_f64()
        };
        Self::copysign(mag, x)
    }

    /// 逆余弦 `acos(x)`（`[0, π]`）を返します。
    pub fn acos(x: f64) -> f64 {
        if x.is_nan() {
            return f64::NAN;
        }
        let abs_x = Self::abs(x);
        if abs_x > 1.0 {
            return f64::NAN;
        }
        if x == 1.0 {
            return 0.0;
        }
        if x == -1.0 {
            return Self::PI;
        }
        if x == 0.0 {
            return Self::FRAC_PI_2;
        }
        if abs_x <= 0.5 {
            let a = kernel_asin_hilo(HiLo::from_f64(abs_x));
            if x > 0.0 {
                PI_HALF_HILO.sub(a).to_f64()
            } else {
                PI_HALF_HILO.add(a).to_f64()
            }
        } else if x > 0.0 {
            let s = HiLo::from_f64((1.0 - x) * 0.5).sqrt_hilo();
            kernel_asin_hilo(s).mul_f64(2.0).to_f64()
        } else {
            let s = HiLo::from_f64((1.0 + x) * 0.5).sqrt_hilo();
            let a = kernel_asin_hilo(s).mul_f64(2.0);
            PI_HILO.sub(a).to_f64()
        }
    }

    /// 逆正接 `atan(x)`（`[-π/2, π/2]`）を返します。
    pub fn atan(x: f64) -> f64 {
        if x.is_nan() {
            return f64::NAN;
        }
        if x == 0.0 {
            return x;
        }
        if x.is_infinite() {
            return Self::copysign(Self::FRAC_PI_2, x);
        }
        let mag = atan_positive_hilo(Self::abs(x)).to_f64();
        Self::copysign(mag, x)
    }

    /// 2 引数逆正接 `atan2(y, x)`（`[-π, π]`、IEEE 754 / `.NET 11` 完全準拠）を返します。
    pub fn atan2(y: f64, x: f64) -> f64 {
        if x.is_nan() || y.is_nan() {
            return f64::NAN;
        }
        let y_neg = (y.to_bits() & F64_SIGN_MASK) != 0;
        let x_neg = (x.to_bits() & F64_SIGN_MASK) != 0;

        if y == 0.0 {
            return if x_neg {
                Self::copysign(Self::PI, y)
            } else {
                y
            };
        }
        if x == 0.0 {
            return if y_neg {
                -Self::FRAC_PI_2
            } else {
                Self::FRAC_PI_2
            };
        }
        if y.is_infinite() {
            if x.is_infinite() {
                let mag = if x_neg {
                    3.0 * Self::FRAC_PI_4
                } else {
                    Self::FRAC_PI_4
                };
                return if y_neg { -mag } else { mag };
            }
            return if y_neg {
                -Self::FRAC_PI_2
            } else {
                Self::FRAC_PI_2
            };
        }
        if x.is_infinite() {
            return if x_neg {
                Self::copysign(Self::PI, y)
            } else {
                Self::copysign(0.0, y)
            };
        }

        let ay = Self::abs(y);
        let ax = Self::abs(x);
        // 極大・極小比によるオーバーフロー/アンダーフローを回避
        let ratio_hilo = if ay > ax {
            let inv = HiLo::from_f64(ax).div(HiLo::from_f64(ay));
            let base = if inv.hi < 1e-18 {
                inv
            } else {
                atan_positive_hilo(inv.hi)
            };
            PI_HALF_HILO.sub(base)
        } else {
            let ratio = ax / ay;
            if ratio > 1e18 {
                HiLo::from_f64(ay).div(HiLo::from_f64(ax))
            } else {
                atan_positive_hilo(ay / ax)
            }
        };

        let angle = if x_neg {
            PI_HILO.sub(ratio_hilo).to_f64()
        } else {
            ratio_hilo.to_f64()
        };
        if y_neg { -angle } else { angle }
    }
}
