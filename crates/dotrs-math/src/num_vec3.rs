use core::ops::{Add, AddAssign, Div, DivAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use crate::mathf_basic::MathF;
use crate::num_mat4x4_core::Matrix4x4;
use crate::num_quat::Quaternion;

/// 3 次元単精度浮動小数点ベクトル（.NET の `System.Numerics.Vector3` 相当）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Vector3 {
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

impl Vector3 {
    pub const ZERO: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 0.0,
    };
    pub const ONE: Self = Self {
        x: 1.0,
        y: 1.0,
        z: 1.0,
    };
    pub const UNIT_X: Self = Self {
        x: 1.0,
        y: 0.0,
        z: 0.0,
    };
    pub const UNIT_Y: Self = Self {
        x: 0.0,
        y: 1.0,
        z: 0.0,
    };
    pub const UNIT_Z: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 1.0,
    };

    pub const fn new(x: f32, y: f32, z: f32) -> Self {
        Self { x, y, z }
    }

    pub const fn splat(value: f32) -> Self {
        Self {
            x: value,
            y: value,
            z: value,
        }
    }

    pub const fn get(self, index: usize) -> Option<f32> {
        match index {
            0 => Some(self.x),
            1 => Some(self.y),
            2 => Some(self.z),
            _ => None,
        }
    }

    pub const fn to_array(self) -> [f32; 3] {
        [self.x, self.y, self.z]
    }

    pub const fn from_array(values: [f32; 3]) -> Self {
        let [x, y, z] = values;
        Self { x, y, z }
    }

    pub fn try_from_slice(slice: &[f32]) -> Option<Self> {
        match slice {
            [x, y, z, ..] => Some(Self {
                x: *x,
                y: *y,
                z: *z,
            }),
            _ => None,
        }
    }

    pub const fn dot(self, other: Self) -> f32 {
        self.x * other.x + self.y * other.y + self.z * other.z
    }

    pub const fn cross(self, other: Self) -> Self {
        Self {
            x: self.y * other.z - self.z * other.y,
            y: self.z * other.x - self.x * other.z,
            z: self.x * other.y - self.y * other.x,
        }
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
        dx * dx + dy * dy + dz * dz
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
        })
    }

    pub const fn reflect(self, normal: Self) -> Self {
        let k = 2.0 * self.dot(normal);
        Self {
            x: self.x - k * normal.x,
            y: self.y - k * normal.y,
            z: self.z - k * normal.z,
        }
    }

    pub const fn min(self, other: Self) -> Self {
        Self {
            x: if self.x < other.x { self.x } else { other.x },
            y: if self.y < other.y { self.y } else { other.y },
            z: if self.z < other.z { self.z } else { other.z },
        }
    }

    pub const fn max(self, other: Self) -> Self {
        Self {
            x: if self.x > other.x { self.x } else { other.x },
            y: if self.y > other.y { self.y } else { other.y },
            z: if self.z > other.z { self.z } else { other.z },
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
        }
    }

    pub const fn abs(self) -> Self {
        Self {
            x: MathF::abs(self.x),
            y: MathF::abs(self.y),
            z: MathF::abs(self.z),
        }
    }

    pub const fn sqrt(self) -> Self {
        Self {
            x: MathF::sqrt(self.x),
            y: MathF::sqrt(self.y),
            z: MathF::sqrt(self.z),
        }
    }

    pub const fn fma(left: Self, right: Self, addend: Self) -> Self {
        Self {
            x: MathF::fma(left.x, right.x, addend.x),
            y: MathF::fma(left.y, right.y, addend.y),
            z: MathF::fma(left.z, right.z, addend.z),
        }
    }

    pub const fn multiply_add_estimate(left: Self, right: Self, addend: Self) -> Self {
        Self::fma(left, right, addend)
    }

    /// 行ベクトル規約 `v' = (x, y, z, 1) * Matrix4x4` による点変換。
    pub const fn transform_mat4x4(self, matrix: Matrix4x4) -> Self {
        Self {
            x: self.x * matrix.m11 + self.y * matrix.m21 + self.z * matrix.m31 + matrix.m41,
            y: self.x * matrix.m12 + self.y * matrix.m22 + self.z * matrix.m32 + matrix.m42,
            z: self.x * matrix.m13 + self.y * matrix.m23 + self.z * matrix.m33 + matrix.m43,
        }
    }

    /// 行ベクトル規約による方向ベクトル変換（平行移動成分を除く）。
    pub const fn transform_normal_mat4x4(self, matrix: Matrix4x4) -> Self {
        Self {
            x: self.x * matrix.m11 + self.y * matrix.m21 + self.z * matrix.m31,
            y: self.x * matrix.m12 + self.y * matrix.m22 + self.z * matrix.m32,
            z: self.x * matrix.m13 + self.y * matrix.m23 + self.z * matrix.m33,
        }
    }

    /// 四元数による 3D ベクトル回転。
    pub const fn transform_quat(self, rotation: Quaternion) -> Self {
        let x2 = rotation.x + rotation.x;
        let y2 = rotation.y + rotation.y;
        let z2 = rotation.z + rotation.z;
        let wx2 = rotation.w * x2;
        let wy2 = rotation.w * y2;
        let wz2 = rotation.w * z2;
        let xx2 = rotation.x * x2;
        let xy2 = rotation.x * y2;
        let xz2 = rotation.x * z2;
        let yy2 = rotation.y * y2;
        let yz2 = rotation.y * z2;
        let zz2 = rotation.z * z2;
        Self {
            x: self.x * (1.0 - yy2 - zz2) + self.y * (xy2 - wz2) + self.z * (xz2 + wy2),
            y: self.x * (xy2 + wz2) + self.y * (1.0 - xx2 - zz2) + self.z * (yz2 - wx2),
            z: self.x * (xz2 - wy2) + self.y * (yz2 + wx2) + self.z * (1.0 - xx2 - yy2),
        }
    }
}

impl Add for Vector3 {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self::new(self.x + rhs.x, self.y + rhs.y, self.z + rhs.z)
    }
}
impl AddAssign for Vector3 {
    fn add_assign(&mut self, rhs: Self) {
        self.x += rhs.x;
        self.y += rhs.y;
        self.z += rhs.z;
    }
}
impl Sub for Vector3 {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self::new(self.x - rhs.x, self.y - rhs.y, self.z - rhs.z)
    }
}
impl SubAssign for Vector3 {
    fn sub_assign(&mut self, rhs: Self) {
        self.x -= rhs.x;
        self.y -= rhs.y;
        self.z -= rhs.z;
    }
}
impl Mul for Vector3 {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self::new(self.x * rhs.x, self.y * rhs.y, self.z * rhs.z)
    }
}
impl Mul<f32> for Vector3 {
    type Output = Self;
    fn mul(self, rhs: f32) -> Self {
        Self::new(self.x * rhs, self.y * rhs, self.z * rhs)
    }
}
impl Mul<Vector3> for f32 {
    type Output = Vector3;
    fn mul(self, rhs: Vector3) -> Vector3 {
        Vector3::new(self * rhs.x, self * rhs.y, self * rhs.z)
    }
}
impl MulAssign for Vector3 {
    fn mul_assign(&mut self, rhs: Self) {
        self.x *= rhs.x;
        self.y *= rhs.y;
        self.z *= rhs.z;
    }
}
impl MulAssign<f32> for Vector3 {
    fn mul_assign(&mut self, rhs: f32) {
        self.x *= rhs;
        self.y *= rhs;
        self.z *= rhs;
    }
}
impl Div for Vector3 {
    type Output = Self;
    fn div(self, rhs: Self) -> Self {
        Self::new(self.x / rhs.x, self.y / rhs.y, self.z / rhs.z)
    }
}
impl Div<f32> for Vector3 {
    type Output = Self;
    fn div(self, rhs: f32) -> Self {
        Self::new(self.x / rhs, self.y / rhs, self.z / rhs)
    }
}
impl DivAssign for Vector3 {
    fn div_assign(&mut self, rhs: Self) {
        self.x /= rhs.x;
        self.y /= rhs.y;
        self.z /= rhs.z;
    }
}
impl DivAssign<f32> for Vector3 {
    fn div_assign(&mut self, rhs: f32) {
        self.x /= rhs;
        self.y /= rhs;
        self.z /= rhs;
    }
}
impl Neg for Vector3 {
    type Output = Self;
    fn neg(self) -> Self {
        Self::new(-self.x, -self.y, -self.z)
    }
}
