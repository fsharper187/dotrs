use crate::mathf_basic::MathF;
use crate::num_mat4x4_core::Matrix4x4;
use crate::num_quat::Quaternion;
use crate::num_vec3::Vector3;
use crate::num_vec4::Vector4;

/// 3D 平面 `normal · p + d = 0`（.NET の `System.Numerics.Plane` 相当）。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Plane {
    pub normal: Vector3,
    pub d: f32,
}

impl Plane {
    pub const fn new(normal: Vector3, d: f32) -> Self {
        Self { normal, d }
    }

    pub const fn from_xyzd(x: f32, y: f32, z: f32, d: f32) -> Self {
        Self {
            normal: Vector3::new(x, y, z),
            d,
        }
    }

    pub const fn from_vec4(value: Vector4) -> Self {
        Self {
            normal: Vector3::new(value.x, value.y, value.z),
            d: value.w,
        }
    }

    /// 3 頂点から反時計回り外積法線に基づく平面を生成します（`.NET` `CreateFromVertices` 準拠）。
    pub const fn create_from_vertices(point1: Vector3, point2: Vector3, point3: Vector3) -> Self {
        let ax = point2.x - point1.x;
        let ay = point2.y - point1.y;
        let az = point2.z - point1.z;
        let bx = point3.x - point1.x;
        let by = point3.y - point1.y;
        let bz = point3.z - point1.z;
        let nx = ay * bz - az * by;
        let ny = az * bx - ax * bz;
        let nz = ax * by - ay * bx;
        let inv_norm = 1.0 / MathF::sqrt(nx * nx + ny * ny + nz * nz);
        let normal = Vector3::new(nx * inv_norm, ny * inv_norm, nz * inv_norm);
        let d = -(normal.x * point1.x + normal.y * point1.y + normal.z * point1.z);
        Self { normal, d }
    }

    pub const fn normalize(self) -> Self {
        const FLT_EPS: f32 = 1.192_092_9e-7;
        let f = self.normal.length_squared();
        if MathF::abs(f - 1.0) < FLT_EPS {
            return self;
        }
        let inv = 1.0 / MathF::sqrt(f);
        Self {
            normal: Vector3::new(
                self.normal.x * inv,
                self.normal.y * inv,
                self.normal.z * inv,
            ),
            d: self.d * inv,
        }
    }

    pub const fn dot(self, value: Vector4) -> f32 {
        self.normal.x * value.x
            + self.normal.y * value.y
            + self.normal.z * value.z
            + self.d * value.w
    }

    pub const fn dot_coordinate(self, value: Vector3) -> f32 {
        self.normal.x * value.x + self.normal.y * value.y + self.normal.z * value.z + self.d
    }

    pub const fn dot_normal(self, value: Vector3) -> f32 {
        self.normal.x * value.x + self.normal.y * value.y + self.normal.z * value.z
    }

    /// 逆転置行列を用いて平面を変換します（特異行列時は `None`）。
    pub fn try_transform_mat4x4(self, matrix: Matrix4x4) -> Option<Self> {
        let m = matrix.invert()?;
        let x = self.normal.x;
        let y = self.normal.y;
        let z = self.normal.z;
        let w = self.d;
        Some(Self {
            normal: Vector3::new(
                x * m.m11 + y * m.m12 + z * m.m13 + w * m.m14,
                x * m.m21 + y * m.m22 + z * m.m23 + w * m.m24,
                x * m.m31 + y * m.m32 + z * m.m33 + w * m.m34,
            ),
            d: x * m.m41 + y * m.m42 + z * m.m43 + w * m.m44,
        })
    }

    /// 逆転置行列を用いて平面を変換します（特異行列時はゼロ平面ではなく `NaN` 平面を返します）。
    pub fn transform_mat4x4(self, matrix: Matrix4x4) -> Self {
        match self.try_transform_mat4x4(matrix) {
            Some(p) => p,
            None => Self::from_xyzd(f32::NAN, f32::NAN, f32::NAN, f32::NAN),
        }
    }

    /// 四元数で平面の法線ベクトルを回転します（`d` は保持）。
    pub const fn transform_quat(self, rotation: Quaternion) -> Self {
        Self {
            normal: self.normal.transform_quat(rotation),
            d: self.d,
        }
    }
}
