use crate::ieee_bits::{F64_SIGN_MASK, HiLo, scale_b_f64, unpack_f64_normal};
use crate::math_basic::Math;
use crate::math_exp_log::{LN2_HILO, LOG2_E_HILO, exp_scaled, exp2_hilo, ln_hilo};

/// `y` が整数か、また奇数整数かを判定する（`0`: 非整数, `1`: 奇整数, `2`: 偶整数）。
fn classify_int(y: f64) -> u8 {
    if !y.is_finite() || Math::trunc(y) != y {
        return 0;
    }
    let abs_y = Math::abs(y);
    if abs_y >= 9_007_199_254_740_992.0 {
        return 2;
    }
    if Math::trunc(abs_y * 0.5) * 2.0 == abs_y {
        2
    } else {
        1
    }
}

impl Math {
    /// べき乗 `x^y`（IEEE 754 / `.NET 11` 特殊値完全準拠）を返します。
    pub fn pow(x: f64, y: f64) -> f64 {
        // IEEE 754: x == 1.0 または y == ±0.0 は他方が NaN でも 1.0
        if y == 0.0 || x == 1.0 {
            return 1.0;
        }
        if x.is_nan() || y.is_nan() {
            return f64::NAN;
        }
        let y_class = classify_int(y);
        let x_neg = (x.to_bits() & F64_SIGN_MASK) != 0;

        if x == 0.0 {
            return if y < 0.0 {
                if x_neg && y_class == 1 {
                    f64::NEG_INFINITY
                } else {
                    f64::INFINITY
                }
            } else if x_neg && y_class == 1 {
                -0.0
            } else {
                0.0
            };
        }
        if y.is_infinite() {
            let ax = Self::abs(x);
            if ax == 1.0 {
                return 1.0;
            }
            return if (ax < 1.0) == (y < 0.0) {
                f64::INFINITY
            } else {
                0.0
            };
        }
        if x.is_infinite() {
            return if y < 0.0 {
                if x_neg && y_class == 1 { -0.0 } else { 0.0 }
            } else if x_neg && y_class == 1 {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            };
        }
        if x_neg && y_class == 0 {
            return f64::NAN;
        }

        let ax = Self::abs(x);
        if ax == 2.0 && y_class != 0 && Self::abs(y) <= 2000.0 {
            let mag = scale_b_f64(1.0, y as i32);
            return if x_neg && y_class == 1 { -mag } else { mag };
        }
        // 小さい整数指数はバイナリ累乗で高精度化
        if y_class != 0 && Self::abs(y) <= 64.0 {
            let mag = Self::powi(ax, y as i32);
            return if x_neg && y_class == 1 { -mag } else { mag };
        }

        let log2_ax = ln_hilo(ax).mul(LOG2_E_HILO);
        let mag = exp2_hilo(log2_ax.mul_f64(y));
        if x_neg && y_class == 1 { -mag } else { mag }
    }

    /// 整数指数によるべき乗 `x^n`（バイナリ累乗法）を返します。
    pub fn powi(mut x: f64, n: i32) -> f64 {
        if n == 0 {
            return 1.0;
        }
        let mut exp = n.unsigned_abs();
        let neg_exp = n < 0;
        if neg_exp {
            x = 1.0 / x;
        }
        let mut acc = 1.0;
        while exp != 0 {
            if (exp & 1) != 0 {
                acc *= x;
            }
            exp >>= 1;
            if exp != 0 {
                x *= x;
            }
        }
        acc
    }

    /// 立方根 `cbrt(x)`（負数・サブノーマル対応、`-0.0` 符号保持）を返します。
    pub fn cbrt(x: f64) -> f64 {
        if x.is_nan() || x.is_infinite() || x == 0.0 {
            return x;
        }
        let bits = x.to_bits();
        let sign = bits & F64_SIGN_MASK;
        let abs_x = Self::abs(x);
        let (_, exp, mant) = unpack_f64_normal(abs_x.to_bits());
        let q = exp.div_euclid(3);
        let r = exp.rem_euclid(3);
        // normalized m in [1, 8)
        let m = scale_b_f64(
            f64::from_bits(0x3FF0_0000_0000_0000 | (mant & 0x000F_FFFF_FFFF_FFFF)),
            r,
        );
        // 初期値（多項式近似）＋ Halley 反復
        let mut y = 1.0 + (m - 1.0) * (1.0 / 3.0) - (m - 1.0) * (m - 1.0) * 0.025;
        let mh = HiLo::from_f64(m);
        for _ in 0..5 {
            let y2 = y * y;
            let y3 = y2 * y;
            y *= (y3 + 2.0 * m) / (2.0 * y3 + m);
        }
        // HiLo Halley 1 回仕上げで 1 ULP 未満へ収束
        let yh = HiLo::from_f64(y);
        let y3h = yh.mul(yh).mul(yh);
        let num = y3h.add(mh.mul_f64(2.0));
        let den = y3h.mul_f64(2.0).add(mh);
        let refined = yh.mul(num).div(den).to_f64();
        let res = scale_b_f64(refined, q);
        f64::from_bits(res.to_bits() | sign)
    }

    /// ユークリッドノルム `sqrt(x^2 + y^2)` をオーバーフロー/アンダーフローなしで返します。
    ///
    /// IEEE 754 準拠: 片方が `±∞` なら他方が `NaN` でも `+∞` を返します。
    pub fn hypot(x: f64, y: f64) -> f64 {
        if x.is_infinite() || y.is_infinite() {
            return f64::INFINITY;
        }
        if x.is_nan() || y.is_nan() {
            return f64::NAN;
        }
        let mut ax = Self::abs(x);
        let mut ay = Self::abs(y);
        if ax < ay {
            core::mem::swap(&mut ax, &mut ay);
        }
        if ax == 0.0 || ay == 0.0 {
            return ax;
        }
        let scale = Self::ilog_b(ax);
        let sx = scale_b_f64(ax, -scale);
        let sy = scale_b_f64(ay, -scale);
        let sum_sq = HiLo::two_prod(sx, sx).add(HiLo::two_prod(sy, sy));
        let root = sum_sq.sqrt_hilo().to_f64();
        scale_b_f64(root, scale)
    }

    /// 双曲線正弦 `sinh(x)`（大引数 `709.78 <= |x| <= 710.48` でも有限値を正確に返します）。
    pub fn sinh(x: f64) -> f64 {
        if x.is_nan() || x.is_infinite() || x == 0.0 {
            return x;
        }
        let ax = Self::abs(x);
        if ax > 710.475_860_073_944 {
            return Self::copysign(f64::INFINITY, x);
        }
        if ax >= 22.0 {
            // (1/2) * e^|x| = e^|x| * 2^-1 で exp(|x|) の早期 +∞ 飽和を回避
            let mag = exp_scaled(ax, -1);
            return Self::copysign(mag, x);
        }
        let e_m1 = Self::exp_m1(ax);
        let mag = if ax < 1.0 {
            let t = HiLo::from_f64(e_m1);
            let sum = t.add(t.div(t.add_f64(1.0)));
            sum.to_f64() * 0.5
        } else {
            let e = e_m1 + 1.0;
            (e - 1.0 / e) * 0.5
        };
        Self::copysign(mag, x)
    }

    /// 双曲線余弦 `cosh(x)`（大引数 `709.78 <= |x| <= 710.48` でも有限値を正確に返します）。
    pub fn cosh(x: f64) -> f64 {
        if x.is_nan() {
            return f64::NAN;
        }
        if x.is_infinite() {
            return f64::INFINITY;
        }
        let ax = Self::abs(x);
        if ax > 710.475_860_073_944 {
            return f64::INFINITY;
        }
        if ax >= 22.0 {
            return exp_scaled(ax, -1);
        }
        if ax == 0.0 {
            return 1.0;
        }
        let e = Self::exp(ax);
        (e + 1.0 / e) * 0.5
    }

    /// 双曲線正接 `tanh(x)`（`-0.0` の符号を保持します）。
    pub fn tanh(x: f64) -> f64 {
        if x.is_nan() || x == 0.0 {
            return x;
        }
        let ax = Self::abs(x);
        if ax >= 22.0 {
            return Self::copysign(1.0, x);
        }
        let e2m1 = Self::exp_m1(2.0 * ax);
        let mag = e2m1 / (e2m1 + 2.0);
        Self::copysign(mag, x)
    }

    /// 逆双曲線正弦 `asinh(x)`（`-0.0` の符号を保持します）。
    pub fn asinh(x: f64) -> f64 {
        if x.is_nan() || x.is_infinite() || x == 0.0 {
            return x;
        }
        let ax = Self::abs(x);
        let mag = if ax < 1e-8 {
            ax
        } else if ax > 1e8 {
            ln_hilo(ax).add(LN2_HILO).to_f64()
        } else if ax < 2.0 {
            let t = ax * ax / (1.0 + Self::sqrt(1.0 + ax * ax));
            Self::ln_1p(ax + t)
        } else {
            Self::ln(ax + Self::sqrt(ax * ax + 1.0))
        };
        Self::copysign(mag, x)
    }

    /// 逆双曲線余弦 `acosh(x)`（`x < 1.0` は `NaN`）。
    pub fn acosh(x: f64) -> f64 {
        if x.is_nan() || x < 1.0 {
            return f64::NAN;
        }
        if x.is_infinite() {
            return f64::INFINITY;
        }
        if x == 1.0 {
            return 0.0;
        }
        if x > 1e8 {
            return ln_hilo(x).add(LN2_HILO).to_f64();
        }
        let t = x - 1.0;
        if x < 2.0 {
            Self::ln_1p(t + Self::sqrt(2.0 * t + t * t))
        } else {
            Self::ln(x + Self::sqrt(x * x - 1.0))
        }
    }

    /// 逆双曲線正接 `atanh(x)`（`-0.0` の符号を保持、`±1.0` は `±∞`）。
    pub fn atanh(x: f64) -> f64 {
        if x.is_nan() || x == 0.0 {
            return x;
        }
        let ax = Self::abs(x);
        if ax > 1.0 {
            return f64::NAN;
        }
        if ax == 1.0 {
            return Self::copysign(f64::INFINITY, x);
        }
        let mag = 0.5 * Self::ln_1p((2.0 * ax) / (1.0 - ax));
        Self::copysign(mag, x)
    }
}
