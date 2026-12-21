use crate::math_basic::Math;
use crate::num_complex::Complex;

/// Hull-Fairgrieve-Tang アルゴリズムによる `asin` / `acos` の耐オーバーフロー補助値 `(a, b)`。
fn asin_acos_core(z: Complex) -> (f64, f64) {
    let x = Math::abs(z.real);
    let y = Math::abs(z.imaginary);
    let r = Math::hypot(x + 1.0, y);
    let s = Math::hypot(x - 1.0, y);
    let a = 0.5 * (r + s);
    let b = x / a;
    let y2 = y * y;
    const A_CROSSOVER: f64 = 1.5;
    const B_CROSSOVER: f64 = 0.6417;

    let real_part = if b <= B_CROSSOVER {
        Math::asin(b)
    } else if x <= 1.0 {
        let d = 0.5 * (a + x) * (y2 / (r + x + 1.0) + (s + (1.0 - x)));
        Math::atan(x / Math::sqrt(d))
    } else {
        let apx = a + x;
        let d = 0.5 * (apx / (r + x + 1.0) + apx / (s + (x - 1.0)));
        Math::atan(x / (y * Math::sqrt(d)))
    };

    let imag_part = if a <= A_CROSSOVER {
        let am1 = if x < 1.0 {
            0.5 * (y2 / (r + (x + 1.0)) + y2 / (s + (1.0 - x)))
        } else {
            0.5 * (y2 / (r + (x + 1.0)) + (s + (x - 1.0)))
        };
        Math::ln_1p(am1 + Math::sqrt(am1 * (a + 1.0)))
    } else {
        Math::ln(a + Math::sqrt(a * a - 1.0))
    };

    (real_part, imag_part)
}

impl Complex {
    /// 複素平方根 `sqrt(z)`（主枝: 実部非負）。
    pub fn sqrt(self) -> Self {
        if self.imaginary == 0.0 {
            if self.real < 0.0 {
                return Self::new(0.0, Math::copysign(Math::sqrt(-self.real), self.imaginary));
            }
            return Self::new(Math::sqrt(self.real), self.imaginary);
        }
        if self.real.is_nan() || self.imaginary.is_nan() {
            return Self::NAN;
        }
        let mag = self.abs();
        let abs_re = Math::abs(self.real);
        if self.real >= 0.0 {
            let re = Math::sqrt(0.5 * (mag + abs_re));
            let im = self.imaginary / (2.0 * re);
            Self::new(re, im)
        } else {
            let im_mag = Math::sqrt(0.5 * (mag + abs_re));
            let im = Math::copysign(im_mag, self.imaginary);
            let re = Math::abs(self.imaginary) / (2.0 * im_mag);
            Self::new(re, im)
        }
    }

    /// 複素指数関数 `e^z`。
    pub fn exp(self) -> Self {
        let er = Math::exp(self.real);
        let (s, c) = Math::sin_cos(self.imaginary);
        Self::new(er * c, er * s)
    }

    /// 複素自然対数 `ln(z)`（主値）。
    pub fn ln(self) -> Self {
        Self::new(Math::ln(self.abs()), self.phase())
    }

    /// 複素自然対数 `ln(z)` の `.NET` `Log` 互換別名。
    pub fn log(self) -> Self {
        self.ln()
    }

    /// 任意の正の実数底に対する複素対数。
    pub fn log_with_base(self, base_value: f64) -> Self {
        self.ln() / Math::ln(base_value)
    }

    /// 常用複素対数 `log10(z)`。
    pub fn log10(self) -> Self {
        self.ln() * Math::LOG10_E
    }

    /// 複素べき乗 `self^power`。
    pub fn pow(self, power: Self) -> Self {
        if power.real == 0.0 && power.imaginary == 0.0 {
            return Self::ONE;
        }
        if self.real == 0.0 && self.imaginary == 0.0 {
            return Self::ZERO;
        }
        let abs_v = self.abs();
        let phase_v = self.phase();
        let rho = power.real * Math::ln(abs_v) - power.imaginary * phase_v;
        let theta = power.imaginary * Math::ln(abs_v) + power.real * phase_v;
        let scale = Math::exp(rho);
        let (s, c) = Math::sin_cos(theta);
        Self::new(scale * c, scale * s)
    }

    /// 実数指数による複素べき乗 `self^power`。
    pub fn pow_f64(self, power: f64) -> Self {
        self.pow(Self::new(power, 0.0))
    }

    /// 複素正弦 `sin(z)`。
    pub fn sin(self) -> Self {
        let (sx, cx) = Math::sin_cos(self.real);
        Self::new(
            sx * Math::cosh(self.imaginary),
            cx * Math::sinh(self.imaginary),
        )
    }

    /// 複素余弦 `cos(z)`。
    pub fn cos(self) -> Self {
        let (sx, cx) = Math::sin_cos(self.real);
        Self::new(
            cx * Math::cosh(self.imaginary),
            -sx * Math::sinh(self.imaginary),
        )
    }

    /// 複素正接 `tan(z)`（大虚部で飽和回避）。
    pub fn tan(self) -> Self {
        if Math::abs(self.imaginary) > 20.0 {
            return Self::new(0.0, Math::copysign(1.0, self.imaginary));
        }
        self.sin() / self.cos()
    }

    /// 複素双曲線正弦 `sinh(z)`。
    pub fn sinh(self) -> Self {
        let (sy, cy) = Math::sin_cos(self.imaginary);
        Self::new(Math::sinh(self.real) * cy, Math::cosh(self.real) * sy)
    }

    /// 複素双曲線余弦 `cosh(z)`。
    pub fn cosh(self) -> Self {
        let (sy, cy) = Math::sin_cos(self.imaginary);
        Self::new(Math::cosh(self.real) * cy, Math::sinh(self.real) * sy)
    }

    /// 複素双曲線正接 `tanh(z)`（大実部で飽和回避）。
    pub fn tanh(self) -> Self {
        if Math::abs(self.real) > 20.0 {
            return Self::new(Math::copysign(1.0, self.real), 0.0);
        }
        self.sinh() / self.cosh()
    }

    /// 複素逆正弦 `asin(z)`（Hull-Fairgrieve-Tang 耐オーバーフロー実装）。
    pub fn asin(self) -> Self {
        if self.is_nan() {
            return Self::NAN;
        }
        if Math::abs(self.real) < 1e-8 && Math::abs(self.imaginary) < 1e-8 {
            return self;
        }
        let (re, im) = asin_acos_core(self);
        Self::new(
            Math::copysign(re, self.real),
            Math::copysign(im, self.imaginary),
        )
    }

    /// 複素逆余弦 `acos(z)`（Hull-Fairgrieve-Tang 耐オーバーフロー実装）。
    pub fn acos(self) -> Self {
        if self.is_nan() {
            return Self::NAN;
        }
        let (re, im) = asin_acos_core(self);
        let out_re = if self.real < 0.0 {
            Math::FRAC_PI_2 + re
        } else {
            Math::FRAC_PI_2 - re
        };
        let out_im = -Math::copysign(im, self.imaginary);
        Self::new(out_re, out_im)
    }

    /// 複素逆正接 `atan(z)`。
    pub fn atan(self) -> Self {
        let two = Self::new(2.0, 0.0);
        let i_z = Self::new(-self.imaginary, self.real);
        let log_part = ((Self::ONE - i_z).ln() - (Self::ONE + i_z).ln()) / two;
        Self::new(-log_part.imaginary, log_part.real)
    }
}
