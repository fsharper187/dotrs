use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use crate::mathf_basic::MathF;
use crate::num_mat3x2::Matrix3x2;
use crate::num_quat::Quaternion;
use crate::num_vec3::Vector3;

/// 4×4 単精度行列（.NET の `System.Numerics.Matrix4x4` 相当、行ベクトル規約）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Matrix4x4 {
    pub m11: f32,
    pub m12: f32,
    pub m13: f32,
    pub m14: f32,
    pub m21: f32,
    pub m22: f32,
    pub m23: f32,
    pub m24: f32,
    pub m31: f32,
    pub m32: f32,
    pub m33: f32,
    pub m34: f32,
    pub m41: f32,
    pub m42: f32,
    pub m43: f32,
    pub m44: f32,
}

impl Matrix4x4 {
    pub const IDENTITY: Self = Self {
        m11: 1.0,
        m12: 0.0,
        m13: 0.0,
        m14: 0.0,
        m21: 0.0,
        m22: 1.0,
        m23: 0.0,
        m24: 0.0,
        m31: 0.0,
        m32: 0.0,
        m33: 1.0,
        m34: 0.0,
        m41: 0.0,
        m42: 0.0,
        m43: 0.0,
        m44: 1.0,
    };

    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        m11: f32,
        m12: f32,
        m13: f32,
        m14: f32,
        m21: f32,
        m22: f32,
        m23: f32,
        m24: f32,
        m31: f32,
        m32: f32,
        m33: f32,
        m34: f32,
        m41: f32,
        m42: f32,
        m43: f32,
        m44: f32,
    ) -> Self {
        Self {
            m11,
            m12,
            m13,
            m14,
            m21,
            m22,
            m23,
            m24,
            m31,
            m32,
            m33,
            m34,
            m41,
            m42,
            m43,
            m44,
        }
    }

    pub const fn from_mat3x2(value: Matrix3x2) -> Self {
        Self {
            m11: value.m11,
            m12: value.m12,
            m13: 0.0,
            m14: 0.0,
            m21: value.m21,
            m22: value.m22,
            m23: 0.0,
            m24: 0.0,
            m31: 0.0,
            m32: 0.0,
            m33: 1.0,
            m34: 0.0,
            m41: value.m31,
            m42: value.m32,
            m43: 0.0,
            m44: 1.0,
        }
    }

    pub const fn get(self, row: usize, col: usize) -> Option<f32> {
        match (row, col) {
            (0, 0) => Some(self.m11),
            (0, 1) => Some(self.m12),
            (0, 2) => Some(self.m13),
            (0, 3) => Some(self.m14),
            (1, 0) => Some(self.m21),
            (1, 1) => Some(self.m22),
            (1, 2) => Some(self.m23),
            (1, 3) => Some(self.m24),
            (2, 0) => Some(self.m31),
            (2, 1) => Some(self.m32),
            (2, 2) => Some(self.m33),
            (2, 3) => Some(self.m34),
            (3, 0) => Some(self.m41),
            (3, 1) => Some(self.m42),
            (3, 2) => Some(self.m43),
            (3, 3) => Some(self.m44),
            _ => None,
        }
    }

    pub const fn to_array(self) -> [f32; 16] {
        [
            self.m11, self.m12, self.m13, self.m14, self.m21, self.m22, self.m23, self.m24,
            self.m31, self.m32, self.m33, self.m34, self.m41, self.m42, self.m43, self.m44,
        ]
    }

    pub const fn from_array(values: [f32; 16]) -> Self {
        let [
            m11,
            m12,
            m13,
            m14,
            m21,
            m22,
            m23,
            m24,
            m31,
            m32,
            m33,
            m34,
            m41,
            m42,
            m43,
            m44,
        ] = values;
        Self {
            m11,
            m12,
            m13,
            m14,
            m21,
            m22,
            m23,
            m24,
            m31,
            m32,
            m33,
            m34,
            m41,
            m42,
            m43,
            m44,
        }
    }

    pub fn is_identity(self) -> bool {
        self.m11 == 1.0
            && self.m22 == 1.0
            && self.m33 == 1.0
            && self.m44 == 1.0
            && self.m12 == 0.0
            && self.m13 == 0.0
            && self.m14 == 0.0
            && self.m21 == 0.0
            && self.m23 == 0.0
            && self.m24 == 0.0
            && self.m31 == 0.0
            && self.m32 == 0.0
            && self.m34 == 0.0
            && self.m41 == 0.0
            && self.m42 == 0.0
            && self.m43 == 0.0
    }

    pub const fn translation(self) -> Vector3 {
        Vector3::new(self.m41, self.m42, self.m43)
    }

    pub fn set_translation(&mut self, value: Vector3) {
        self.m41 = value.x;
        self.m42 = value.y;
        self.m43 = value.z;
    }

    pub const fn transpose(self) -> Self {
        Self::new(
            self.m11, self.m21, self.m31, self.m41, self.m12, self.m22, self.m32, self.m42,
            self.m13, self.m23, self.m33, self.m43, self.m14, self.m24, self.m34, self.m44,
        )
    }

    pub const fn get_determinant(self) -> f32 {
        let a = self.m11;
        let b = self.m12;
        let c = self.m13;
        let d = self.m14;
        let e = self.m21;
        let f = self.m22;
        let g = self.m23;
        let h = self.m24;
        let i = self.m31;
        let j = self.m32;
        let k = self.m33;
        let l = self.m34;
        let m = self.m41;
        let n = self.m42;
        let o = self.m43;
        let p = self.m44;

        let kp_lo = k * p - l * o;
        let jp_ln = j * p - l * n;
        let jo_kn = j * o - k * n;
        let ip_lm = i * p - l * m;
        let io_km = i * o - k * m;
        let in_jm = i * n - j * m;

        a * (f * kp_lo - g * jp_ln + h * jo_kn) - b * (e * kp_lo - g * ip_lm + h * io_km)
            + c * (e * jp_ln - f * ip_lm + h * in_jm)
            - d * (e * jo_kn - f * io_km + g * in_jm)
    }

    pub fn invert(&self) -> Option<Self> {
        let a = self.m11;
        let b = self.m12;
        let c = self.m13;
        let d = self.m14;
        let e = self.m21;
        let f = self.m22;
        let g = self.m23;
        let h = self.m24;
        let i = self.m31;
        let j = self.m32;
        let k = self.m33;
        let l = self.m34;
        let m = self.m41;
        let n = self.m42;
        let o = self.m43;
        let p = self.m44;

        let kp_lo = k * p - l * o;
        let jp_ln = j * p - l * n;
        let jo_kn = j * o - k * n;
        let ip_lm = i * p - l * m;
        let io_km = i * o - k * m;
        let in_jm = i * n - j * m;

        let a11 = f * kp_lo - g * jp_ln + h * jo_kn;
        let a12 = -(e * kp_lo - g * ip_lm + h * io_km);
        let a13 = e * jp_ln - f * ip_lm + h * in_jm;
        let a14 = -(e * jo_kn - f * io_km + g * in_jm);

        let det = a * a11 + b * a12 + c * a13 + d * a14;
        if det == 0.0 || !det.is_finite() || MathF::abs(det) < 1e-30 {
            return None;
        }
        let inv_det = 1.0 / det;

        let gp_ho = g * p - h * o;
        let fp_hn = f * p - h * n;
        let fo_gn = f * o - g * n;
        let ep_hm = e * p - h * m;
        let eo_gm = e * o - g * m;
        let en_fm = e * n - f * m;
        let gl_hk = g * l - h * k;
        let fl_hj = f * l - h * j;
        let fk_gj = f * k - g * j;
        let el_hi = e * l - h * i;
        let ek_gi = e * k - g * i;
        let ej_fi = e * j - f * i;

        Some(Self {
            m11: a11 * inv_det,
            m21: a12 * inv_det,
            m31: a13 * inv_det,
            m41: a14 * inv_det,
            m12: -(b * kp_lo - c * jp_ln + d * jo_kn) * inv_det,
            m22: (a * kp_lo - c * ip_lm + d * io_km) * inv_det,
            m32: -(a * jp_ln - b * ip_lm + d * in_jm) * inv_det,
            m42: (a * jo_kn - b * io_km + c * in_jm) * inv_det,
            m13: (b * gp_ho - c * fp_hn + d * fo_gn) * inv_det,
            m23: -(a * gp_ho - c * ep_hm + d * eo_gm) * inv_det,
            m33: (a * fp_hn - b * ep_hm + d * en_fm) * inv_det,
            m43: -(a * fo_gn - b * eo_gm + c * en_fm) * inv_det,
            m14: -(b * gl_hk - c * fl_hj + d * fk_gj) * inv_det,
            m24: (a * gl_hk - c * el_hi + d * ek_gi) * inv_det,
            m34: -(a * fl_hj - b * el_hi + d * ej_fi) * inv_det,
            m44: (a * fk_gj - b * ek_gi + c * ej_fi) * inv_det,
        })
    }

    /// アフィン行列を `(scale, rotation, translation)` へ分解します（`.NET` `Decompose` 準拠）。
    pub fn decompose(&self) -> Option<(Vector3, Quaternion, Vector3)> {
        const DECOMPOSE_EPSILON: f32 = 0.0001;

        let translation = self.translation();
        let r0 = Vector3::new(self.m11, self.m12, self.m13);
        let r1 = Vector3::new(self.m21, self.m22, self.m23);
        let r2 = Vector3::new(self.m31, self.m32, self.m33);

        let sx = r0.length();
        let sy = r1.length();
        let sz = r2.length();
        if !sx.is_finite()
            || !sy.is_finite()
            || !sz.is_finite()
            || !translation.x.is_finite()
            || !translation.y.is_finite()
            || !translation.z.is_finite()
        {
            return None;
        }

        let mut scales = (sx, sy, sz);
        let mut axes = (r0, r1, r2);
        let (a, b, c) = decompose_rank3(sx, sy, sz);

        if get_f3(&scales, a) < DECOMPOSE_EPSILON {
            set_v3(&mut axes, a, canonical_basis(a));
        }
        let na = get_v3(&axes, a).try_normalize()?;
        set_v3(&mut axes, a, na);

        if get_f3(&scales, b) < DECOMPOSE_EPSILON {
            let va = get_v3(&axes, a);
            let (_, _, cc) = decompose_rank3(MathF::abs(va.x), MathF::abs(va.y), MathF::abs(va.z));
            set_v3(&mut axes, b, va.cross(canonical_basis(cc)));
        }
        let nb = get_v3(&axes, b).try_normalize()?;
        set_v3(&mut axes, b, nb);

        if get_f3(&scales, c) < DECOMPOSE_EPSILON {
            let va = get_v3(&axes, a);
            let vb = get_v3(&axes, b);
            set_v3(&mut axes, c, va.cross(vb));
        }
        let nc = get_v3(&axes, c).try_normalize()?;
        set_v3(&mut axes, c, nc);

        let mut det = axes.0.dot(axes.1.cross(axes.2));
        if det < 0.0 {
            let neg_sa = -get_f3(&scales, a);
            let neg_va = -get_v3(&axes, a);
            set_f3(&mut scales, a, neg_sa);
            set_v3(&mut axes, a, neg_va);
            det = -det;
        }
        det -= 1.0;
        det *= det;
        if DECOMPOSE_EPSILON < det || !det.is_finite() {
            return None;
        }

        let rot_mat = Self::new(
            axes.0.x, axes.0.y, axes.0.z, 0.0, axes.1.x, axes.1.y, axes.1.z, 0.0, axes.2.x,
            axes.2.y, axes.2.z, 0.0, 0.0, 0.0, 0.0, 1.0,
        );
        let rotation = Quaternion::create_from_rotation_matrix(rot_mat);
        Some((
            Vector3::new(scales.0, scales.1, scales.2),
            rotation,
            translation,
        ))
    }

    /// 行列に四元数回転を適用して返します（`.NET` `Matrix4x4.Transform(Matrix4x4, Quaternion)` 相当）。
    pub const fn transform(value: Self, rotation: Quaternion) -> Self {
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
        let q11 = 1.0 - yy2 - zz2;
        let q21 = xy2 - wz2;
        let q31 = xz2 + wy2;
        let q12 = xy2 + wz2;
        let q22 = 1.0 - xx2 - zz2;
        let q32 = yz2 - wx2;
        let q13 = xz2 - wy2;
        let q23 = yz2 + wx2;
        let q33 = 1.0 - xx2 - yy2;
        Self::new(
            value.m11 * q11 + value.m12 * q21 + value.m13 * q31,
            value.m11 * q12 + value.m12 * q22 + value.m13 * q32,
            value.m11 * q13 + value.m12 * q23 + value.m13 * q33,
            value.m14,
            value.m21 * q11 + value.m22 * q21 + value.m23 * q31,
            value.m21 * q12 + value.m22 * q22 + value.m23 * q32,
            value.m21 * q13 + value.m22 * q23 + value.m23 * q33,
            value.m24,
            value.m31 * q11 + value.m32 * q21 + value.m33 * q31,
            value.m31 * q12 + value.m32 * q22 + value.m33 * q32,
            value.m31 * q13 + value.m32 * q23 + value.m33 * q33,
            value.m34,
            value.m41 * q11 + value.m42 * q21 + value.m43 * q31,
            value.m41 * q12 + value.m42 * q22 + value.m43 * q32,
            value.m41 * q13 + value.m42 * q23 + value.m43 * q33,
            value.m44,
        )
    }

    pub const fn lerp(self, other: Self, amount: f32) -> Self {
        let inv = 1.0 - amount;
        Self::new(
            self.m11 * inv + other.m11 * amount,
            self.m12 * inv + other.m12 * amount,
            self.m13 * inv + other.m13 * amount,
            self.m14 * inv + other.m14 * amount,
            self.m21 * inv + other.m21 * amount,
            self.m22 * inv + other.m22 * amount,
            self.m23 * inv + other.m23 * amount,
            self.m24 * inv + other.m24 * amount,
            self.m31 * inv + other.m31 * amount,
            self.m32 * inv + other.m32 * amount,
            self.m33 * inv + other.m33 * amount,
            self.m34 * inv + other.m34 * amount,
            self.m41 * inv + other.m41 * amount,
            self.m42 * inv + other.m42 * amount,
            self.m43 * inv + other.m43 * amount,
            self.m44 * inv + other.m44 * amount,
        )
    }
}

const fn decompose_rank3(x: f32, y: f32, z: f32) -> (u8, u8, u8) {
    if x < y {
        if y < z {
            (2, 1, 0)
        } else if x < z {
            (1, 2, 0)
        } else {
            (1, 0, 2)
        }
    } else if x < z {
        (2, 0, 1)
    } else if y < z {
        (0, 2, 1)
    } else {
        (0, 1, 2)
    }
}

const fn canonical_basis(idx: u8) -> Vector3 {
    match idx {
        0 => Vector3::UNIT_X,
        1 => Vector3::UNIT_Y,
        _ => Vector3::UNIT_Z,
    }
}

const fn get_f3(t: &(f32, f32, f32), idx: u8) -> f32 {
    match idx {
        0 => t.0,
        1 => t.1,
        _ => t.2,
    }
}

fn set_f3(t: &mut (f32, f32, f32), idx: u8, val: f32) {
    match idx {
        0 => t.0 = val,
        1 => t.1 = val,
        _ => t.2 = val,
    }
}

const fn get_v3(t: &(Vector3, Vector3, Vector3), idx: u8) -> Vector3 {
    match idx {
        0 => t.0,
        1 => t.1,
        _ => t.2,
    }
}

fn set_v3(t: &mut (Vector3, Vector3, Vector3), idx: u8, val: Vector3) {
    match idx {
        0 => t.0 = val,
        1 => t.1 = val,
        _ => t.2 = val,
    }
}

impl Add for Matrix4x4 {
    type Output = Self;
    fn add(self, r: Self) -> Self {
        Self::new(
            self.m11 + r.m11,
            self.m12 + r.m12,
            self.m13 + r.m13,
            self.m14 + r.m14,
            self.m21 + r.m21,
            self.m22 + r.m22,
            self.m23 + r.m23,
            self.m24 + r.m24,
            self.m31 + r.m31,
            self.m32 + r.m32,
            self.m33 + r.m33,
            self.m34 + r.m34,
            self.m41 + r.m41,
            self.m42 + r.m42,
            self.m43 + r.m43,
            self.m44 + r.m44,
        )
    }
}
impl AddAssign for Matrix4x4 {
    fn add_assign(&mut self, r: Self) {
        *self = *self + r;
    }
}
impl Sub for Matrix4x4 {
    type Output = Self;
    fn sub(self, r: Self) -> Self {
        Self::new(
            self.m11 - r.m11,
            self.m12 - r.m12,
            self.m13 - r.m13,
            self.m14 - r.m14,
            self.m21 - r.m21,
            self.m22 - r.m22,
            self.m23 - r.m23,
            self.m24 - r.m24,
            self.m31 - r.m31,
            self.m32 - r.m32,
            self.m33 - r.m33,
            self.m34 - r.m34,
            self.m41 - r.m41,
            self.m42 - r.m42,
            self.m43 - r.m43,
            self.m44 - r.m44,
        )
    }
}
impl SubAssign for Matrix4x4 {
    fn sub_assign(&mut self, r: Self) {
        *self = *self - r;
    }
}
impl Mul for Matrix4x4 {
    type Output = Self;
    fn mul(self, r: Self) -> Self {
        Self::new(
            self.m11 * r.m11 + self.m12 * r.m21 + self.m13 * r.m31 + self.m14 * r.m41,
            self.m11 * r.m12 + self.m12 * r.m22 + self.m13 * r.m32 + self.m14 * r.m42,
            self.m11 * r.m13 + self.m12 * r.m23 + self.m13 * r.m33 + self.m14 * r.m43,
            self.m11 * r.m14 + self.m12 * r.m24 + self.m13 * r.m34 + self.m14 * r.m44,
            self.m21 * r.m11 + self.m22 * r.m21 + self.m23 * r.m31 + self.m24 * r.m41,
            self.m21 * r.m12 + self.m22 * r.m22 + self.m23 * r.m32 + self.m24 * r.m42,
            self.m21 * r.m13 + self.m22 * r.m23 + self.m23 * r.m33 + self.m24 * r.m43,
            self.m21 * r.m14 + self.m22 * r.m24 + self.m23 * r.m34 + self.m24 * r.m44,
            self.m31 * r.m11 + self.m32 * r.m21 + self.m33 * r.m31 + self.m34 * r.m41,
            self.m31 * r.m12 + self.m32 * r.m22 + self.m33 * r.m32 + self.m34 * r.m42,
            self.m31 * r.m13 + self.m32 * r.m23 + self.m33 * r.m33 + self.m34 * r.m43,
            self.m31 * r.m14 + self.m32 * r.m24 + self.m33 * r.m34 + self.m34 * r.m44,
            self.m41 * r.m11 + self.m42 * r.m21 + self.m43 * r.m31 + self.m44 * r.m41,
            self.m41 * r.m12 + self.m42 * r.m22 + self.m43 * r.m32 + self.m44 * r.m42,
            self.m41 * r.m13 + self.m42 * r.m23 + self.m43 * r.m33 + self.m44 * r.m43,
            self.m41 * r.m14 + self.m42 * r.m24 + self.m43 * r.m34 + self.m44 * r.m44,
        )
    }
}
impl Mul<f32> for Matrix4x4 {
    type Output = Self;
    fn mul(self, s: f32) -> Self {
        Self::new(
            self.m11 * s,
            self.m12 * s,
            self.m13 * s,
            self.m14 * s,
            self.m21 * s,
            self.m22 * s,
            self.m23 * s,
            self.m24 * s,
            self.m31 * s,
            self.m32 * s,
            self.m33 * s,
            self.m34 * s,
            self.m41 * s,
            self.m42 * s,
            self.m43 * s,
            self.m44 * s,
        )
    }
}
impl MulAssign for Matrix4x4 {
    fn mul_assign(&mut self, r: Self) {
        *self = *self * r;
    }
}
impl MulAssign<f32> for Matrix4x4 {
    fn mul_assign(&mut self, s: f32) {
        *self = *self * s;
    }
}
impl Neg for Matrix4x4 {
    type Output = Self;
    fn neg(self) -> Self {
        Self::new(
            -self.m11, -self.m12, -self.m13, -self.m14, -self.m21, -self.m22, -self.m23, -self.m24,
            -self.m31, -self.m32, -self.m33, -self.m34, -self.m41, -self.m42, -self.m43, -self.m44,
        )
    }
}
