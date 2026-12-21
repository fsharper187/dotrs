use core::ops::{Add, AddAssign, Div, DivAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use crate::math_basic::Math;

/// 倍精度複素数（.NET の `System.Numerics.Complex` 相当）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Complex {
    pub real: f64,
    pub imaginary: f64,
}

impl Complex {
    pub const ZERO: Self = Self {
        real: 0.0,
        imaginary: 0.0,
    };
    pub const ONE: Self = Self {
        real: 1.0,
        imaginary: 0.0,
    };
    pub const IMAGINARY_ONE: Self = Self {
        real: 0.0,
        imaginary: 1.0,
    };
    pub const NAN: Self = Self {
        real: f64::NAN,
        imaginary: f64::NAN,
    };
    pub const INFINITY: Self = Self {
        real: f64::INFINITY,
        imaginary: f64::INFINITY,
    };

    pub const fn new(real: f64, imaginary: f64) -> Self {
        Self { real, imaginary }
    }

    pub fn from_polar_coordinates(magnitude: f64, phase: f64) -> Self {
        let (s, c) = Math::sin_cos(phase);
        Self::new(magnitude * c, magnitude * s)
    }

    pub fn abs(self) -> f64 {
        Math::hypot(self.real, self.imaginary)
    }

    pub fn magnitude(self) -> f64 {
        self.abs()
    }

    pub fn phase(self) -> f64 {
        Math::atan2(self.imaginary, self.real)
    }

    pub const fn conjugate(self) -> Self {
        Self::new(self.real, -self.imaginary)
    }

    pub fn reciprocal(self) -> Self {
        if self.real == 0.0 && self.imaginary == 0.0 {
            return Self::INFINITY;
        }
        Self::ONE / self
    }

    pub fn is_finite(self) -> bool {
        self.real.is_finite() && self.imaginary.is_finite()
    }

    pub fn is_infinite(self) -> bool {
        self.real.is_infinite() || self.imaginary.is_infinite()
    }

    pub fn is_nan(self) -> bool {
        !self.is_infinite() && !self.is_finite()
    }
}

/// 指数スケーリング付き Smith 法による耐オーバーフロー複素除算。
fn smith_div(a: Complex, b: Complex) -> Complex {
    let (ar, ai, br, bi) = (a.real, a.imaginary, b.real, b.imaginary);
    if Math::abs(br) >= Math::abs(bi) {
        if br == 0.0 {
            return div_by_zero(ar, ai);
        }
        let r = bi / br;
        let denom = br + bi * r;
        Complex::new((ar + ai * r) / denom, (ai - ar * r) / denom)
    } else {
        let r = br / bi;
        let denom = bi + br * r;
        Complex::new((ar * r + ai) / denom, (ai * r - ar) / denom)
    }
}

fn div_by_zero(ar: f64, ai: f64) -> Complex {
    Complex::new(ar / 0.0, ai / 0.0)
}

/// 複素除算で指数溢れ・アンダーフローが生じる可能性がある場合にスケーリングしてから除算する。
fn safe_div(a: Complex, b: Complex) -> Complex {
    if b.is_infinite() && a.is_finite() {
        return Complex::ZERO;
    }
    if a.is_nan() || b.is_nan() {
        return Complex::NAN;
    }
    let scale = Math::max(Math::abs(b.real), Math::abs(b.imaginary));
    if scale > 1e150 || (scale > 0.0 && scale < 1e-150) {
        let exp = Math::ilog_b(scale);
        let sa = Complex::new(
            Math::scale_b(a.real, -exp),
            Math::scale_b(a.imaginary, -exp),
        );
        let sb = Complex::new(
            Math::scale_b(b.real, -exp),
            Math::scale_b(b.imaginary, -exp),
        );
        return smith_div(sa, sb);
    }
    smith_div(a, b)
}

impl Add for Complex {
    type Output = Self;
    fn add(self, r: Self) -> Self {
        Self::new(self.real + r.real, self.imaginary + r.imaginary)
    }
}
impl Add<f64> for Complex {
    type Output = Self;
    fn add(self, r: f64) -> Self {
        Self::new(self.real + r, self.imaginary)
    }
}
impl Add<Complex> for f64 {
    type Output = Complex;
    fn add(self, r: Complex) -> Complex {
        Complex::new(self + r.real, r.imaginary)
    }
}
impl AddAssign for Complex {
    fn add_assign(&mut self, r: Self) {
        *self = *self + r;
    }
}
impl Sub for Complex {
    type Output = Self;
    fn sub(self, r: Self) -> Self {
        Self::new(self.real - r.real, self.imaginary - r.imaginary)
    }
}
impl Sub<f64> for Complex {
    type Output = Self;
    fn sub(self, r: f64) -> Self {
        Self::new(self.real - r, self.imaginary)
    }
}
impl Sub<Complex> for f64 {
    type Output = Complex;
    fn sub(self, r: Complex) -> Complex {
        Complex::new(self - r.real, -r.imaginary)
    }
}
impl SubAssign for Complex {
    fn sub_assign(&mut self, r: Self) {
        *self = *self - r;
    }
}
impl Mul for Complex {
    type Output = Self;
    fn mul(self, r: Self) -> Self {
        let re = self.real * r.real - self.imaginary * r.imaginary;
        let im = self.real * r.imaginary + self.imaginary * r.real;
        Self::new(re, im)
    }
}
impl Mul<f64> for Complex {
    type Output = Self;
    fn mul(self, s: f64) -> Self {
        Self::new(self.real * s, self.imaginary * s)
    }
}
impl Mul<Complex> for f64 {
    type Output = Complex;
    fn mul(self, r: Complex) -> Complex {
        Complex::new(self * r.real, self * r.imaginary)
    }
}
impl MulAssign for Complex {
    fn mul_assign(&mut self, r: Self) {
        *self = *self * r;
    }
}
impl Div for Complex {
    type Output = Self;
    fn div(self, r: Self) -> Self {
        safe_div(self, r)
    }
}
impl Div<f64> for Complex {
    type Output = Self;
    fn div(self, s: f64) -> Self {
        Self::new(self.real / s, self.imaginary / s)
    }
}
impl Div<Complex> for f64 {
    type Output = Complex;
    fn div(self, r: Complex) -> Complex {
        safe_div(Complex::new(self, 0.0), r)
    }
}
impl DivAssign for Complex {
    fn div_assign(&mut self, r: Self) {
        *self = *self / r;
    }
}
impl Neg for Complex {
    type Output = Self;
    fn neg(self) -> Self {
        Self::new(-self.real, -self.imaginary)
    }
}
