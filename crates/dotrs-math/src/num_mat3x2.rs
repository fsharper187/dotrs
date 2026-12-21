use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use crate::mathf_basic::MathF;
use crate::num_vec2::Vector2;

/// 3×2 単精度アフィン変換行列（.NET の `System.Numerics.Matrix3x2` 相当、行ベクトル規約）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Matrix3x2 {
    pub m11: f32,
    pub m12: f32,
    pub m21: f32,
    pub m22: f32,
    pub m31: f32,
    pub m32: f32,
}

impl Matrix3x2 {
    pub const IDENTITY: Self = Self {
        m11: 1.0,
        m12: 0.0,
        m21: 0.0,
        m22: 1.0,
        m31: 0.0,
        m32: 0.0,
    };

    pub const fn new(m11: f32, m12: f32, m21: f32, m22: f32, m31: f32, m32: f32) -> Self {
        Self {
            m11,
            m12,
            m21,
            m22,
            m31,
            m32,
        }
    }

    pub const fn get(self, row: usize, col: usize) -> Option<f32> {
        match (row, col) {
            (0, 0) => Some(self.m11),
            (0, 1) => Some(self.m12),
            (1, 0) => Some(self.m21),
            (1, 1) => Some(self.m22),
            (2, 0) => Some(self.m31),
            (2, 1) => Some(self.m32),
            _ => None,
        }
    }

    pub const fn to_array(self) -> [f32; 6] {
        [self.m11, self.m12, self.m21, self.m22, self.m31, self.m32]
    }

    pub const fn from_array(values: [f32; 6]) -> Self {
        let [m11, m12, m21, m22, m31, m32] = values;
        Self {
            m11,
            m12,
            m21,
            m22,
            m31,
            m32,
        }
    }

    pub fn is_identity(self) -> bool {
        self.m11 == 1.0
            && self.m22 == 1.0
            && self.m12 == 0.0
            && self.m21 == 0.0
            && self.m31 == 0.0
            && self.m32 == 0.0
    }

    pub const fn translation(self) -> Vector2 {
        Vector2::new(self.m31, self.m32)
    }

    pub fn set_translation(&mut self, value: Vector2) {
        self.m31 = value.x;
        self.m32 = value.y;
    }

    pub const fn get_determinant(self) -> f32 {
        self.m11 * self.m22 - self.m21 * self.m12
    }

    pub fn invert(&self) -> Option<Self> {
        let det = self.get_determinant();
        if MathF::abs(det) < f32::EPSILON * 1e-6 || det == 0.0 || !det.is_finite() {
            return None;
        }
        let inv_det = 1.0 / det;
        Some(Self {
            m11: self.m22 * inv_det,
            m12: -self.m12 * inv_det,
            m21: -self.m21 * inv_det,
            m22: self.m11 * inv_det,
            m31: (self.m21 * self.m32 - self.m31 * self.m22) * inv_det,
            m32: (self.m31 * self.m12 - self.m11 * self.m32) * inv_det,
        })
    }

    pub const fn lerp(self, other: Self, amount: f32) -> Self {
        Self {
            m11: self.m11 + (other.m11 - self.m11) * amount,
            m12: self.m12 + (other.m12 - self.m12) * amount,
            m21: self.m21 + (other.m21 - self.m21) * amount,
            m22: self.m22 + (other.m22 - self.m22) * amount,
            m31: self.m31 + (other.m31 - self.m31) * amount,
            m32: self.m32 + (other.m32 - self.m32) * amount,
        }
    }

    pub const fn create_translation(position: Vector2) -> Self {
        Self::new(1.0, 0.0, 0.0, 1.0, position.x, position.y)
    }

    pub const fn create_translation_xy(x_position: f32, y_position: f32) -> Self {
        Self::new(1.0, 0.0, 0.0, 1.0, x_position, y_position)
    }

    pub const fn create_scale(x_scale: f32, y_scale: f32) -> Self {
        Self::new(x_scale, 0.0, 0.0, y_scale, 0.0, 0.0)
    }

    pub const fn create_scale_uniform(scale: f32) -> Self {
        Self::create_scale(scale, scale)
    }

    pub const fn create_scale_center(x_scale: f32, y_scale: f32, center_point: Vector2) -> Self {
        let tx = center_point.x * (1.0 - x_scale);
        let ty = center_point.y * (1.0 - y_scale);
        Self::new(x_scale, 0.0, 0.0, y_scale, tx, ty)
    }

    pub const fn create_scale_vec_center(scales: Vector2, center_point: Vector2) -> Self {
        Self::create_scale_center(scales.x, scales.y, center_point)
    }

    pub fn create_skew(radians_x: f32, radians_y: f32) -> Self {
        let x_tan = MathF::tan(radians_x);
        let y_tan = MathF::tan(radians_y);
        Self::new(1.0, y_tan, x_tan, 1.0, 0.0, 0.0)
    }

    pub fn create_skew_center(radians_x: f32, radians_y: f32, center_point: Vector2) -> Self {
        let x_tan = MathF::tan(radians_x);
        let y_tan = MathF::tan(radians_y);
        let tx = -center_point.y * x_tan;
        let ty = -center_point.x * y_tan;
        Self::new(1.0, y_tan, x_tan, 1.0, tx, ty)
    }

    pub fn create_rotation(radians: f32) -> Self {
        Self::create_rotation_center(radians, Vector2::ZERO)
    }

    pub fn create_rotation_center(radians: f32, center_point: Vector2) -> Self {
        let (s, c) = MathF::sin_cos(radians);
        let x = center_point.x * (1.0 - c) + center_point.y * s;
        let y = center_point.y * (1.0 - c) - center_point.x * s;
        Self::new(c, s, -s, c, x, y)
    }
}

impl Add for Matrix3x2 {
    type Output = Self;
    fn add(self, r: Self) -> Self {
        Self::new(
            self.m11 + r.m11,
            self.m12 + r.m12,
            self.m21 + r.m21,
            self.m22 + r.m22,
            self.m31 + r.m31,
            self.m32 + r.m32,
        )
    }
}
impl AddAssign for Matrix3x2 {
    fn add_assign(&mut self, r: Self) {
        *self = *self + r;
    }
}
impl Sub for Matrix3x2 {
    type Output = Self;
    fn sub(self, r: Self) -> Self {
        Self::new(
            self.m11 - r.m11,
            self.m12 - r.m12,
            self.m21 - r.m21,
            self.m22 - r.m22,
            self.m31 - r.m31,
            self.m32 - r.m32,
        )
    }
}
impl SubAssign for Matrix3x2 {
    fn sub_assign(&mut self, r: Self) {
        *self = *self - r;
    }
}
impl Mul for Matrix3x2 {
    type Output = Self;
    fn mul(self, r: Self) -> Self {
        Self::new(
            self.m11 * r.m11 + self.m12 * r.m21,
            self.m11 * r.m12 + self.m12 * r.m22,
            self.m21 * r.m11 + self.m22 * r.m21,
            self.m21 * r.m12 + self.m22 * r.m22,
            self.m31 * r.m11 + self.m32 * r.m21 + r.m31,
            self.m31 * r.m12 + self.m32 * r.m22 + r.m32,
        )
    }
}
impl Mul<f32> for Matrix3x2 {
    type Output = Self;
    fn mul(self, s: f32) -> Self {
        Self::new(
            self.m11 * s,
            self.m12 * s,
            self.m21 * s,
            self.m22 * s,
            self.m31 * s,
            self.m32 * s,
        )
    }
}
impl MulAssign for Matrix3x2 {
    fn mul_assign(&mut self, r: Self) {
        *self = *self * r;
    }
}
impl MulAssign<f32> for Matrix3x2 {
    fn mul_assign(&mut self, s: f32) {
        *self = *self * s;
    }
}
impl Neg for Matrix3x2 {
    type Output = Self;
    fn neg(self) -> Self {
        Self::new(
            -self.m11, -self.m12, -self.m21, -self.m22, -self.m31, -self.m32,
        )
    }
}
