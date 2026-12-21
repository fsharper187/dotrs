use core::ops::{Add, AddAssign, Div, DivAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use crate::mathf_basic::MathF;
use crate::num_mat4x4_core::Matrix4x4;
use crate::num_quat::Quaternion;
use crate::num_vec2::Vector2;
use crate::num_vec3::Vector3;

/// 4 次元単精度浮動小数点ベクトル（.NET の `System.Numerics.Vector4` 相当）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Vector4 {
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub w: f32,
}

impl Vector4 {
    pub const ZERO: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        w: 0.0,
    };
    pub const ONE: Self = Self {
        x: 1.0,
        y: 1.0,
        z: 1.0,
        w: 1.0,
    };
    pub const UNIT_X: Self = Self {
        x: 1.0,
        y: 0.0,
        z: 0.0,
        w: 0.0,
    };
    pub const UNIT_Y: Self = Self {
        x: 0.0,
        y: 1.0,
        z: 0.0,
        w: 0.0,
    };
    pub const UNIT_Z: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 1.0,
        w: 0.0,
    };
    pub const UNIT_W: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        w: 1.0,
    };

    pub const fn new(x: f32, y: f32, z: f32, w: f32) -> Self {
        Self { x, y, z, w }
    }

    pub const fn from_vec2(v: Vector2, z: f32, w: f32) -> Self {
        Self {
            x: v.x,
            y: v.y,
            z,
            w,
        }
    }

    pub const fn from_vec3(v: Vector3, w: f32) -> Self {
        Self {
            x: v.x,
            y: v.y,
            z: v.z,
            w,
        }
    }

    pub const fn splat(value: f32) -> Self {
        Self {
            x: value,
            y: value,
            z: value,
            w: value,
        }
    }

    pub const fn get(self, index: usize) -> Option<f32> {
        match index {
            0 => Some(self.x),
            1 => Some(self.y),
            2 => Some(self.z),
            3 => Some(self.w),
            _ => None,
        }
    }

    pub const fn to_array(self) -> [f32; 4] {
        [self.x, self.y, self.z, self.w]
    }

    pub const fn from_array(values: [f32; 4]) -> Self {
        let [x, y, z, w] = values;
        Self { x, y, z, w }
    }

    pub fn try_from_slice(slice: &[f32]) -> Option<Self> {
        match slice {
            [x, y, z, w, ..] => Some(Self {
                x: *x,
                y: *y,
                z: *z,
                w: *w,
            }),
            _ => None,
        }
    }

    pub const fn dot(self, other: Self) -> f32 {
        self.x * other.x + self.y * other.y + self.z * other.z + self.w * other.w
    }

    pub const fn length_squared(self) -> f32 {
        self.dot(self)
    }

    pub const fn length(self) -> f32 {
        MathF::sqrt(self.length_squared())
    }

    pub const fn distance_squared(self, other: Self) -> f32 {
        let dx = self.x - other.x;
        let dy = self.y - other.y;
        let dz = self.z - other.z;
        let dw = self.w - other.w;
        dx * dx + dy * dy + dz * dz + dw * dw
    }

    pub const fn distance(self, other: Self) -> f32 {
        MathF::sqrt(self.distance_squared(other))
    }

    /// 正規化ベクトル（`.NET` 互換: `self / self.length()`）。
    pub const fn normalize(self) -> Self {
        let len = self.length();
        Self {
            x: self.x / len,
            y: self.y / len,
            z: self.z / len,
            w: self.w / len,
        }
    }

    /// 長さが有限かつ非ゼロの場合のみ正規化ベクトルを返します。
    pub const fn try_normalize(self) -> Option<Self> {
        let len = self.length();
        if len == 0.0 || !len.is_finite() {
            return None;
        }
        Some(Self {
            x: self.x / len,
            y: self.y / len,
            z: self.z / len,
            w: self.w / len,
        })
    }

    pub const fn min(self, other: Self) -> Self {
        Self {
            x: if self.x < other.x { self.x } else { other.x },
            y: if self.y < other.y { self.y } else { other.y },
            z: if self.z < other.z { self.z } else { other.z },
            w: if self.w < other.w { self.w } else { other.w },
        }
    }

    pub const fn max(self, other: Self) -> Self {
        Self {
            x: if self.x > other.x { self.x } else { other.x },
            y: if self.y > other.y { self.y } else { other.y },
            z: if self.z > other.z { self.z } else { other.z },
            w: if self.w > other.w { self.w } else { other.w },
        }
    }

    pub const fn clamp(self, min: Self, max: Self) -> Self {
        self.min(max).max(min)
    }

    pub const fn lerp(self, other: Self, amount: f32) -> Self {
        let inv = 1.0 - amount;
        Self {
            x: self.x * inv + other.x * amount,
            y: self.y * inv + other.y * amount,
            z: self.z * inv + other.z * amount,
            w: self.w * inv + other.w * amount,
        }
    }

    pub const fn abs(self) -> Self {
        Self {
            x: MathF::abs(self.x),
            y: MathF::abs(self.y),
            z: MathF::abs(self.z),
            w: MathF::abs(self.w),
        }
    }

    pub const fn sqrt(self) -> Self {
        Self {
            x: MathF::sqrt(self.x),
            y: MathF::sqrt(self.y),
            z: MathF::sqrt(self.z),
            w: MathF::sqrt(self.w),
        }
    }

    pub const fn fma(left: Self, right: Self, addend: Self) -> Self {
        Self {
            x: MathF::fma(left.x, right.x, addend.x),
            y: MathF::fma(left.y, right.y, addend.y),
            z: MathF::fma(left.z, right.z, addend.z),
            w: MathF::fma(left.w, right.w, addend.w),
        }
    }

    pub const fn multiply_add_estimate(left: Self, right: Self, addend: Self) -> Self {
        Self::fma(left, right, addend)
    }

    /// 行ベクトル規約 `v' = v * Matrix4x4` による変換。
    pub const fn transform_mat4x4(self, matrix: Matrix4x4) -> Self {
        Self {
            x: self.x * matrix.m11
                + self.y * matrix.m21
                + self.z * matrix.m31
                + self.w * matrix.m41,
            y: self.x * matrix.m12
                + self.y * matrix.m22
                + self.z * matrix.m32
                + self.w * matrix.m42,
            z: self.x * matrix.m13
                + self.y * matrix.m23
                + self.z * matrix.m33
                + self.w * matrix.m43,
            w: self.x * matrix.m14
                + self.y * matrix.m24
                + self.z * matrix.m34
                + self.w * matrix.m44,
        }
    }

    /// 四元数による回転（`w` 成分は保持）。
    pub const fn transform_quat(self, rotation: Quaternion) -> Self {
        let rotated = Vector3::new(self.x, self.y, self.z).transform_quat(rotation);
        Self {
            x: rotated.x,
            y: rotated.y,
            z: rotated.z,
            w: self.w,
        }
    }
}

impl Add for Vector4 {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self::new(
            self.x + rhs.x,
            self.y + rhs.y,
            self.z + rhs.z,
            self.w + rhs.w,
        )
    }
}
impl AddAssign for Vector4 {
    fn add_assign(&mut self, rhs: Self) {
        self.x += rhs.x;
        self.y += rhs.y;
        self.z += rhs.z;
        self.w += rhs.w;
    }
}
impl Sub for Vector4 {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self::new(
            self.x - rhs.x,
            self.y - rhs.y,
            self.z - rhs.z,
            self.w - rhs.w,
        )
    }
}
impl SubAssign for Vector4 {
    fn sub_assign(&mut self, rhs: Self) {
        self.x -= rhs.x;
        self.y -= rhs.y;
        self.z -= rhs.z;
        self.w -= rhs.w;
    }
}
impl Mul for Vector4 {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self::new(
            self.x * rhs.x,
            self.y * rhs.y,
            self.z * rhs.z,
            self.w * rhs.w,
        )
    }
}
impl Mul<f32> for Vector4 {
    type Output = Self;
    fn mul(self, rhs: f32) -> Self {
        Self::new(self.x * rhs, self.y * rhs, self.z * rhs, self.w * rhs)
    }
}
impl Mul<Vector4> for f32 {
    type Output = Vector4;
    fn mul(self, rhs: Vector4) -> Vector4 {
        Vector4::new(self * rhs.x, self * rhs.y, self * rhs.z, self * rhs.w)
    }
}
impl MulAssign for Vector4 {
    fn mul_assign(&mut self, rhs: Self) {
        self.x *= rhs.x;
        self.y *= rhs.y;
        self.z *= rhs.z;
        self.w *= rhs.w;
    }
}
impl MulAssign<f32> for Vector4 {
    fn mul_assign(&mut self, rhs: f32) {
        self.x *= rhs;
        self.y *= rhs;
        self.z *= rhs;
        self.w *= rhs;
    }
}
impl Div for Vector4 {
    type Output = Self;
    fn div(self, rhs: Self) -> Self {
        Self::new(
            self.x / rhs.x,
            self.y / rhs.y,
            self.z / rhs.z,
            self.w / rhs.w,
        )
    }
}
impl Div<f32> for Vector4 {
    type Output = Self;
    fn div(self, rhs: f32) -> Self {
        Self::new(self.x / rhs, self.y / rhs, self.z / rhs, self.w / rhs)
    }
}
impl DivAssign for Vector4 {
    fn div_assign(&mut self, rhs: Self) {
        self.x /= rhs.x;
        self.y /= rhs.y;
        self.z /= rhs.z;
        self.w /= rhs.w;
    }
}
impl DivAssign<f32> for Vector4 {
    fn div_assign(&mut self, rhs: f32) {
        self.x /= rhs;
        self.y /= rhs;
        self.z /= rhs;
        self.w /= rhs;
    }
}
impl Neg for Vector4 {
    type Output = Self;
    fn neg(self) -> Self {
        Self::new(-self.x, -self.y, -self.z, -self.w)
    }
}
