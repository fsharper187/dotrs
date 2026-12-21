use core::ops::{Add, AddAssign, Div, DivAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use crate::mathf_basic::MathF;
use crate::num_mat4x4_core::Matrix4x4;
use crate::num_vec3::Vector3;

/// 単精度四元数（.NET の `System.Numerics.Quaternion` 相当）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Quaternion {
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub w: f32,
}

impl Quaternion {
    pub const ZERO: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        w: 0.0,
    };
    pub const IDENTITY: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        w: 1.0,
    };

    pub const fn new(x: f32, y: f32, z: f32, w: f32) -> Self {
        Self { x, y, z, w }
    }

    pub const fn from_vec3(vector_part: Vector3, scalar_part: f32) -> Self {
        Self {
            x: vector_part.x,
            y: vector_part.y,
            z: vector_part.z,
            w: scalar_part,
        }
    }

    pub fn is_identity(self) -> bool {
        self == Self::IDENTITY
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

    pub const fn normalize(self) -> Self {
        let len = self.length();
        Self::new(self.x / len, self.y / len, self.z / len, self.w / len)
    }

    pub const fn try_normalize(self) -> Option<Self> {
        let len = self.length();
        if len == 0.0 || !len.is_finite() {
            return None;
        }
        Some(Self::new(
            self.x / len,
            self.y / len,
            self.z / len,
            self.w / len,
        ))
    }

    pub const fn conjugate(self) -> Self {
        Self::new(-self.x, -self.y, -self.z, self.w)
    }

    pub const fn inverse(self) -> Self {
        let ls = self.length_squared();
        let inv = 1.0 / ls;
        Self::new(-self.x * inv, -self.y * inv, -self.z * inv, self.w * inv)
    }

    pub const fn try_inverse(self) -> Option<Self> {
        let ls = self.length_squared();
        if ls == 0.0 || !ls.is_finite() {
            return None;
        }
        let inv = 1.0 / ls;
        Some(Self::new(
            -self.x * inv,
            -self.y * inv,
            -self.z * inv,
            self.w * inv,
        ))
    }

    pub fn create_from_axis_angle(axis: Vector3, angle: f32) -> Self {
        let half = angle * 0.5;
        let (s, c) = MathF::sin_cos(half);
        Self::new(axis.x * s, axis.y * s, axis.z * s, c)
    }

    pub fn create_from_yaw_pitch_roll(yaw: f32, pitch: f32, roll: f32) -> Self {
        let (sr, cr) = MathF::sin_cos(roll * 0.5);
        let (sp, cp) = MathF::sin_cos(pitch * 0.5);
        let (sy, cy) = MathF::sin_cos(yaw * 0.5);
        Self::new(
            cy * sp * cr + sy * cp * sr,
            sy * cp * cr - cy * sp * sr,
            cy * cp * sr - sy * sp * cr,
            cy * cp * cr + sy * sp * sr,
        )
    }

    /// 行ベクトル規約の回転行列から四元数を生成します（.NET 互換符号: `m23 - m32 == +4xw`）。
    pub fn create_from_rotation_matrix(matrix: Matrix4x4) -> Self {
        let trace = matrix.m11 + matrix.m22 + matrix.m33;
        if trace > 0.0 {
            let s = MathF::sqrt(trace + 1.0);
            let inv = 0.5 / s;
            Self::new(
                (matrix.m23 - matrix.m32) * inv,
                (matrix.m31 - matrix.m13) * inv,
                (matrix.m12 - matrix.m21) * inv,
                s * 0.5,
            )
        } else if matrix.m11 >= matrix.m22 && matrix.m11 >= matrix.m33 {
            let s = MathF::sqrt(1.0 + matrix.m11 - matrix.m22 - matrix.m33);
            let inv = 0.5 / s;
            Self::new(
                0.5 * s,
                (matrix.m12 + matrix.m21) * inv,
                (matrix.m13 + matrix.m31) * inv,
                (matrix.m23 - matrix.m32) * inv,
            )
        } else if matrix.m22 > matrix.m33 {
            let s = MathF::sqrt(1.0 + matrix.m22 - matrix.m11 - matrix.m33);
            let inv = 0.5 / s;
            Self::new(
                (matrix.m21 + matrix.m12) * inv,
                0.5 * s,
                (matrix.m32 + matrix.m23) * inv,
                (matrix.m31 - matrix.m13) * inv,
            )
        } else {
            let s = MathF::sqrt(1.0 + matrix.m33 - matrix.m11 - matrix.m22);
            let inv = 0.5 / s;
            Self::new(
                (matrix.m31 + matrix.m13) * inv,
                (matrix.m32 + matrix.m23) * inv,
                0.5 * s,
                (matrix.m12 - matrix.m21) * inv,
            )
        }
    }

    /// 球面線形補間（`.NET` `Slerp` 準拠）。
    pub fn slerp(quaternion1: Self, quaternion2: Self, amount: f32) -> Self {
        const EPS: f32 = 1e-6;
        let mut cos_omega = quaternion1.dot(quaternion2);
        let flip = cos_omega < 0.0;
        if flip {
            cos_omega = -cos_omega;
        }
        let (s1, s2) = if cos_omega > (1.0 - EPS) {
            let a = 1.0 - amount;
            (a, if flip { -amount } else { amount })
        } else {
            let omega = MathF::acos(cos_omega);
            let inv_sin = 1.0 / MathF::sin(omega);
            let a = MathF::sin((1.0 - amount) * omega) * inv_sin;
            let b = MathF::sin(amount * omega) * inv_sin;
            (a, if flip { -b } else { b })
        };
        Self::new(
            s1 * quaternion1.x + s2 * quaternion2.x,
            s1 * quaternion1.y + s2 * quaternion2.y,
            s1 * quaternion1.z + s2 * quaternion2.z,
            s1 * quaternion1.w + s2 * quaternion2.w,
        )
    }

    /// 正規化付き線形補間（`.NET` `Lerp` 準拠）。
    pub fn lerp(quaternion1: Self, quaternion2: Self, amount: f32) -> Self {
        let t1 = 1.0 - amount;
        let dot = quaternion1.dot(quaternion2);
        let t2 = if dot >= 0.0 { amount } else { -amount };
        Self::new(
            t1 * quaternion1.x + t2 * quaternion2.x,
            t1 * quaternion1.y + t2 * quaternion2.y,
            t1 * quaternion1.z + t2 * quaternion2.z,
            t1 * quaternion1.w + t2 * quaternion2.w,
        )
        .normalize()
    }

    /// 回転を連結します（`.NET` 仕様: `value1` の後に `value2` を適用 = `value2 * value1`）。
    pub const fn concatenate(value1: Self, value2: Self) -> Self {
        let q1x = value2.x;
        let q1y = value2.y;
        let q1z = value2.z;
        let q1w = value2.w;
        let q2x = value1.x;
        let q2y = value1.y;
        let q2z = value1.z;
        let q2w = value1.w;
        let cx = q1y * q2z - q1z * q2y;
        let cy = q1z * q2x - q1x * q2z;
        let cz = q1x * q2y - q1y * q2x;
        let dot = q1x * q2x + q1y * q2y + q1z * q2z;
        Self::new(
            q1x * q2w + q2x * q1w + cx,
            q1y * q2w + q2y * q1w + cy,
            q1z * q2w + q2z * q1w + cz,
            q1w * q2w - dot,
        )
    }
}

impl Add for Quaternion {
    type Output = Self;
    fn add(self, r: Self) -> Self {
        Self::new(self.x + r.x, self.y + r.y, self.z + r.z, self.w + r.w)
    }
}
impl AddAssign for Quaternion {
    fn add_assign(&mut self, r: Self) {
        *self = *self + r;
    }
}
impl Sub for Quaternion {
    type Output = Self;
    fn sub(self, r: Self) -> Self {
        Self::new(self.x - r.x, self.y - r.y, self.z - r.z, self.w - r.w)
    }
}
impl SubAssign for Quaternion {
    fn sub_assign(&mut self, r: Self) {
        *self = *self - r;
    }
}
impl Mul for Quaternion {
    type Output = Self;
    fn mul(self, r: Self) -> Self {
        let cx = self.y * r.z - self.z * r.y;
        let cy = self.z * r.x - self.x * r.z;
        let cz = self.x * r.y - self.y * r.x;
        let dot = self.x * r.x + self.y * r.y + self.z * r.z;
        Self::new(
            self.x * r.w + r.x * self.w + cx,
            self.y * r.w + r.y * self.w + cy,
            self.z * r.w + r.z * self.w + cz,
            self.w * r.w - dot,
        )
    }
}
impl Mul<f32> for Quaternion {
    type Output = Self;
    fn mul(self, s: f32) -> Self {
        Self::new(self.x * s, self.y * s, self.z * s, self.w * s)
    }
}
impl MulAssign for Quaternion {
    fn mul_assign(&mut self, r: Self) {
        *self = *self * r;
    }
}
impl MulAssign<f32> for Quaternion {
    fn mul_assign(&mut self, s: f32) {
        *self = *self * s;
    }
}
impl Div for Quaternion {
    type Output = Self;
    fn div(self, r: Self) -> Self {
        self * r.inverse()
    }
}
impl DivAssign for Quaternion {
    fn div_assign(&mut self, r: Self) {
        *self = *self / r;
    }
}
impl Neg for Quaternion {
    type Output = Self;
    fn neg(self) -> Self {
        Self::new(-self.x, -self.y, -self.z, -self.w)
    }
}
