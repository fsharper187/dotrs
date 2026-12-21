use crate::error::{MathError, MathErrorKind};
use crate::mathf_basic::MathF;
use crate::num_mat4x4_core::Matrix4x4;
use crate::num_plane::Plane;
use crate::num_quat::Quaternion;
use crate::num_vec3::Vector3;

impl Matrix4x4 {
    pub const fn create_translation(position: Vector3) -> Self {
        Self::create_translation_xyz(position.x, position.y, position.z)
    }

    pub const fn create_translation_xyz(x: f32, y: f32, z: f32) -> Self {
        Self::new(
            1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, x, y, z, 1.0,
        )
    }

    pub const fn create_scale(x: f32, y: f32, z: f32) -> Self {
        Self::new(
            x, 0.0, 0.0, 0.0, 0.0, y, 0.0, 0.0, 0.0, 0.0, z, 0.0, 0.0, 0.0, 0.0, 1.0,
        )
    }

    pub const fn create_scale_uniform(scale: f32) -> Self {
        Self::create_scale(scale, scale, scale)
    }

    pub const fn create_scale_vec(scales: Vector3) -> Self {
        Self::create_scale(scales.x, scales.y, scales.z)
    }

    pub const fn create_scale_center(x: f32, y: f32, z: f32, center: Vector3) -> Self {
        let tx = center.x * (1.0 - x);
        let ty = center.y * (1.0 - y);
        let tz = center.z * (1.0 - z);
        Self::new(
            x, 0.0, 0.0, 0.0, 0.0, y, 0.0, 0.0, 0.0, 0.0, z, 0.0, tx, ty, tz, 1.0,
        )
    }

    pub fn create_rotation_x(radians: f32) -> Self {
        Self::create_rotation_x_center(radians, Vector3::ZERO)
    }

    pub fn create_rotation_x_center(radians: f32, center: Vector3) -> Self {
        let (s, c) = MathF::sin_cos(radians);
        let y = center.y * (1.0 - c) + center.z * s;
        let z = center.z * (1.0 - c) - center.y * s;
        Self::new(
            1.0, 0.0, 0.0, 0.0, 0.0, c, s, 0.0, 0.0, -s, c, 0.0, 0.0, y, z, 1.0,
        )
    }

    pub fn create_rotation_y(radians: f32) -> Self {
        Self::create_rotation_y_center(radians, Vector3::ZERO)
    }

    pub fn create_rotation_y_center(radians: f32, center: Vector3) -> Self {
        let (s, c) = MathF::sin_cos(radians);
        let x = center.x * (1.0 - c) - center.z * s;
        let z = center.z * (1.0 - c) + center.x * s;
        Self::new(
            c, 0.0, -s, 0.0, 0.0, 1.0, 0.0, 0.0, s, 0.0, c, 0.0, x, 0.0, z, 1.0,
        )
    }

    pub fn create_rotation_z(radians: f32) -> Self {
        Self::create_rotation_z_center(radians, Vector3::ZERO)
    }

    pub fn create_rotation_z_center(radians: f32, center: Vector3) -> Self {
        let (s, c) = MathF::sin_cos(radians);
        let x = center.x * (1.0 - c) + center.y * s;
        let y = center.y * (1.0 - c) - center.x * s;
        Self::new(
            c, s, 0.0, 0.0, -s, c, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, x, y, 0.0, 1.0,
        )
    }

    pub fn create_from_axis_angle(axis: Vector3, angle: f32) -> Self {
        let (x, y, z) = (axis.x, axis.y, axis.z);
        let (sa, ca) = MathF::sin_cos(angle);
        let xx = x * x;
        let yy = y * y;
        let zz = z * z;
        let xy = x * y;
        let xz = x * z;
        let yz = y * z;
        Self::new(
            xx + ca * (1.0 - xx),
            xy - ca * xy + sa * z,
            xz - ca * xz - sa * y,
            0.0,
            xy - ca * xy - sa * z,
            yy + ca * (1.0 - yy),
            yz - ca * yz + sa * x,
            0.0,
            xz - ca * xz + sa * y,
            yz - ca * yz - sa * x,
            zz + ca * (1.0 - zz),
            0.0,
            0.0,
            0.0,
            0.0,
            1.0,
        )
    }

    pub fn create_from_quaternion(quaternion: Quaternion) -> Self {
        let xx = quaternion.x * quaternion.x;
        let yy = quaternion.y * quaternion.y;
        let zz = quaternion.z * quaternion.z;
        let xy = quaternion.x * quaternion.y;
        let wz = quaternion.z * quaternion.w;
        let xz = quaternion.z * quaternion.x;
        let wy = quaternion.y * quaternion.w;
        let yz = quaternion.y * quaternion.z;
        let wx = quaternion.x * quaternion.w;
        Self::new(
            1.0 - 2.0 * (yy + zz),
            2.0 * (xy + wz),
            2.0 * (xz - wy),
            0.0,
            2.0 * (xy - wz),
            1.0 - 2.0 * (zz + xx),
            2.0 * (yz + wx),
            0.0,
            2.0 * (xz + wy),
            2.0 * (yz - wx),
            1.0 - 2.0 * (yy + xx),
            0.0,
            0.0,
            0.0,
            0.0,
            1.0,
        )
    }

    pub fn create_from_yaw_pitch_roll(yaw: f32, pitch: f32, roll: f32) -> Self {
        Self::create_from_quaternion(Quaternion::create_from_yaw_pitch_roll(yaw, pitch, roll))
    }

    pub fn create_world(position: Vector3, forward: Vector3, up: Vector3) -> Self {
        let zaxis = (-forward).normalize();
        let xaxis = up.cross(zaxis).normalize();
        let yaxis = zaxis.cross(xaxis);
        Self::new(
            xaxis.x, xaxis.y, xaxis.z, 0.0, yaxis.x, yaxis.y, yaxis.z, 0.0, zaxis.x, zaxis.y,
            zaxis.z, 0.0, position.x, position.y, position.z, 1.0,
        )
    }

    pub fn create_billboard(
        object_position: Vector3,
        camera_position: Vector3,
        camera_up_vector: Vector3,
        camera_forward_vector: Vector3,
    ) -> Self {
        const EPS: f32 = 1e-4;
        let mut zaxis = object_position - camera_position;
        let norm = zaxis.length_squared();
        if norm < EPS {
            zaxis = -camera_forward_vector;
        } else {
            zaxis /= MathF::sqrt(norm);
        }
        let xaxis = camera_up_vector.cross(zaxis).normalize();
        let yaxis = zaxis.cross(xaxis);
        Self::new(
            xaxis.x,
            xaxis.y,
            xaxis.z,
            0.0,
            yaxis.x,
            yaxis.y,
            yaxis.z,
            0.0,
            zaxis.x,
            zaxis.y,
            zaxis.z,
            0.0,
            object_position.x,
            object_position.y,
            object_position.z,
            1.0,
        )
    }

    pub fn create_constrained_billboard(
        object_position: Vector3,
        camera_position: Vector3,
        rotate_axis: Vector3,
        camera_forward_vector: Vector3,
        object_forward_vector: Vector3,
    ) -> Self {
        const EPS: f32 = 1e-4;
        const MIN_ANGLE: f32 = 0.998_254_7; // cos(約 3.4 度)
        let mut face_dir = object_position - camera_position;
        let norm = face_dir.length_squared();
        if norm < EPS {
            face_dir = -camera_forward_vector;
        } else {
            face_dir /= MathF::sqrt(norm);
        }
        let yaxis = rotate_axis;
        let dot = yaxis.dot(face_dir);
        let zaxis = if MathF::abs(dot) > MIN_ANGLE {
            let candidate = object_forward_vector;
            let dot2 = yaxis.dot(candidate);
            if MathF::abs(dot2) > MIN_ANGLE {
                if MathF::abs(yaxis.z) > MIN_ANGLE {
                    Vector3::new(1.0, 0.0, 0.0)
                } else {
                    Vector3::new(0.0, 0.0, -1.0)
                }
            } else {
                candidate
            }
        } else {
            face_dir
        };
        let xaxis = yaxis.cross(zaxis).normalize();
        let final_z = xaxis.cross(yaxis).normalize();
        Self::new(
            xaxis.x,
            xaxis.y,
            xaxis.z,
            0.0,
            yaxis.x,
            yaxis.y,
            yaxis.z,
            0.0,
            final_z.x,
            final_z.y,
            final_z.z,
            0.0,
            object_position.x,
            object_position.y,
            object_position.z,
            1.0,
        )
    }

    pub fn create_look_to(
        camera_position: Vector3,
        camera_direction: Vector3,
        camera_up_vector: Vector3,
    ) -> Self {
        let zaxis = (-camera_direction).normalize();
        let xaxis = camera_up_vector.cross(zaxis).normalize();
        let yaxis = zaxis.cross(xaxis);
        Self::new(
            xaxis.x,
            yaxis.x,
            zaxis.x,
            0.0,
            xaxis.y,
            yaxis.y,
            zaxis.y,
            0.0,
            xaxis.z,
            yaxis.z,
            zaxis.z,
            0.0,
            -xaxis.dot(camera_position),
            -yaxis.dot(camera_position),
            -zaxis.dot(camera_position),
            1.0,
        )
    }

    pub fn create_look_to_left_handed(
        camera_position: Vector3,
        camera_direction: Vector3,
        camera_up_vector: Vector3,
    ) -> Self {
        let zaxis = camera_direction.normalize();
        let xaxis = camera_up_vector.cross(zaxis).normalize();
        let yaxis = zaxis.cross(xaxis);
        Self::new(
            xaxis.x,
            yaxis.x,
            zaxis.x,
            0.0,
            xaxis.y,
            yaxis.y,
            zaxis.y,
            0.0,
            xaxis.z,
            yaxis.z,
            zaxis.z,
            0.0,
            -xaxis.dot(camera_position),
            -yaxis.dot(camera_position),
            -zaxis.dot(camera_position),
            1.0,
        )
    }

    pub fn create_look_at(
        camera_position: Vector3,
        camera_target: Vector3,
        camera_up_vector: Vector3,
    ) -> Self {
        Self::create_look_to(
            camera_position,
            camera_target - camera_position,
            camera_up_vector,
        )
    }

    pub fn create_look_at_left_handed(
        camera_position: Vector3,
        camera_target: Vector3,
        camera_up_vector: Vector3,
    ) -> Self {
        Self::create_look_to_left_handed(
            camera_position,
            camera_target - camera_position,
            camera_up_vector,
        )
    }

    pub fn create_perspective_field_of_view(
        fov: f32,
        aspect_ratio: f32,
        near_plane: f32,
        far_plane: f32,
    ) -> Result<Self, MathError> {
        if fov <= 0.0 || fov >= MathF::PI || !fov.is_finite() {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "視野角 fov は (0, π) の範囲で指定してください",
            ));
        }
        if near_plane <= 0.0
            || far_plane <= 0.0
            || near_plane >= far_plane
            || aspect_ratio <= 0.0
            || !aspect_ratio.is_finite()
        {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "透視投影の near / far / aspect_ratio が不正です",
            ));
        }
        let height = 1.0 / MathF::tan(fov * 0.5);
        let width = height / aspect_ratio;
        let (m33, m43) = if far_plane.is_infinite() {
            (-1.0, -near_plane)
        } else {
            let neg_range = near_plane - far_plane;
            (far_plane / neg_range, near_plane * far_plane / neg_range)
        };
        Ok(Self::new(
            width, 0.0, 0.0, 0.0, 0.0, height, 0.0, 0.0, 0.0, 0.0, m33, -1.0, 0.0, 0.0, m43, 0.0,
        ))
    }

    pub fn create_perspective_field_of_view_left_handed(
        fov: f32,
        aspect_ratio: f32,
        near_plane: f32,
        far_plane: f32,
    ) -> Result<Self, MathError> {
        if fov <= 0.0 || fov >= MathF::PI || !fov.is_finite() {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "視野角 fov は (0, π) の範囲で指定してください",
            ));
        }
        if near_plane <= 0.0
            || far_plane <= 0.0
            || near_plane >= far_plane
            || aspect_ratio <= 0.0
            || !aspect_ratio.is_finite()
        {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "左手系透視投影の near / far / aspect_ratio が不正です",
            ));
        }
        let height = 1.0 / MathF::tan(fov * 0.5);
        let width = height / aspect_ratio;
        let (m33, m43) = if far_plane.is_infinite() {
            (1.0, -near_plane)
        } else {
            let range = far_plane - near_plane;
            (far_plane / range, -near_plane * far_plane / range)
        };
        Ok(Self::new(
            width, 0.0, 0.0, 0.0, 0.0, height, 0.0, 0.0, 0.0, 0.0, m33, 1.0, 0.0, 0.0, m43, 0.0,
        ))
    }

    pub fn create_perspective(
        width: f32,
        height: f32,
        near_plane: f32,
        far_plane: f32,
    ) -> Result<Self, MathError> {
        if width <= 0.0 || height <= 0.0 || near_plane <= 0.0 || far_plane <= 0.0 {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "透視投影の幅・高さ・クリップ距離は正の値にしてください",
            ));
        }
        if near_plane >= far_plane {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "near_plane は far_plane より小さく指定してください",
            ));
        }
        let (m33, m43) = if far_plane.is_infinite() {
            (-1.0, -near_plane)
        } else {
            let neg_range = near_plane - far_plane;
            (far_plane / neg_range, near_plane * far_plane / neg_range)
        };
        Ok(Self::new(
            2.0 * near_plane / width,
            0.0,
            0.0,
            0.0,
            0.0,
            2.0 * near_plane / height,
            0.0,
            0.0,
            0.0,
            0.0,
            m33,
            -1.0,
            0.0,
            0.0,
            m43,
            0.0,
        ))
    }

    pub fn create_perspective_left_handed(
        width: f32,
        height: f32,
        near_plane: f32,
        far_plane: f32,
    ) -> Result<Self, MathError> {
        if width <= 0.0 || height <= 0.0 || near_plane <= 0.0 || far_plane <= 0.0 {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "左手系透視投影の幅・高さ・クリップ距離は正の値にしてください",
            ));
        }
        if near_plane >= far_plane {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "near_plane は far_plane より小さく指定してください",
            ));
        }
        let (m33, m43) = if far_plane.is_infinite() {
            (1.0, -near_plane)
        } else {
            let range = far_plane - near_plane;
            (far_plane / range, -near_plane * far_plane / range)
        };
        Ok(Self::new(
            2.0 * near_plane / width,
            0.0,
            0.0,
            0.0,
            0.0,
            2.0 * near_plane / height,
            0.0,
            0.0,
            0.0,
            0.0,
            m33,
            1.0,
            0.0,
            0.0,
            m43,
            0.0,
        ))
    }

    pub fn create_perspective_off_center(
        left: f32,
        right: f32,
        bottom: f32,
        top: f32,
        near_plane: f32,
        far_plane: f32,
    ) -> Result<Self, MathError> {
        if near_plane <= 0.0 || far_plane <= 0.0 || near_plane >= far_plane {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "オフセンター透視投影の near / far が不正です",
            ));
        }
        if right == left || top == bottom {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "オフセンター透視投影の幅または高さが 0 です",
            ));
        }
        let (m33, m43) = if far_plane.is_infinite() {
            (-1.0, -near_plane)
        } else {
            let neg_range = near_plane - far_plane;
            (far_plane / neg_range, near_plane * far_plane / neg_range)
        };
        Ok(Self::new(
            2.0 * near_plane / (right - left),
            0.0,
            0.0,
            0.0,
            0.0,
            2.0 * near_plane / (top - bottom),
            0.0,
            0.0,
            (left + right) / (right - left),
            (top + bottom) / (top - bottom),
            m33,
            -1.0,
            0.0,
            0.0,
            m43,
            0.0,
        ))
    }

    pub fn create_perspective_off_center_left_handed(
        left: f32,
        right: f32,
        bottom: f32,
        top: f32,
        near_plane: f32,
        far_plane: f32,
    ) -> Result<Self, MathError> {
        if near_plane <= 0.0 || far_plane <= 0.0 || near_plane >= far_plane {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "左手系オフセンター透視投影の near / far が不正です",
            ));
        }
        if right == left || top == bottom {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "左手系オフセンター透視投影の幅または高さが 0 です",
            ));
        }
        let (m33, m43) = if far_plane.is_infinite() {
            (1.0, -near_plane)
        } else {
            let range = far_plane - near_plane;
            (far_plane / range, -near_plane * far_plane / range)
        };
        Ok(Self::new(
            2.0 * near_plane / (right - left),
            0.0,
            0.0,
            0.0,
            0.0,
            2.0 * near_plane / (top - bottom),
            0.0,
            0.0,
            (left + right) / (left - right),
            (top + bottom) / (bottom - top),
            m33,
            1.0,
            0.0,
            0.0,
            m43,
            0.0,
        ))
    }

    pub fn create_orthographic(
        width: f32,
        height: f32,
        z_near_plane: f32,
        z_far_plane: f32,
    ) -> Result<Self, MathError> {
        if width == 0.0 || height == 0.0 || z_near_plane == z_far_plane {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "正射影の幅・高さ・奥行き差は非ゼロにしてください",
            ));
        }
        let dz = z_near_plane - z_far_plane;
        Ok(Self::new(
            2.0 / width,
            0.0,
            0.0,
            0.0,
            0.0,
            2.0 / height,
            0.0,
            0.0,
            0.0,
            0.0,
            1.0 / dz,
            0.0,
            0.0,
            0.0,
            z_near_plane / dz,
            1.0,
        ))
    }

    pub fn create_orthographic_left_handed(
        width: f32,
        height: f32,
        z_near_plane: f32,
        z_far_plane: f32,
    ) -> Result<Self, MathError> {
        if width == 0.0 || height == 0.0 || z_near_plane == z_far_plane {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "左手系正射影の幅・高さ・奥行き差は非ゼロにしてください",
            ));
        }
        let dz = z_far_plane - z_near_plane;
        Ok(Self::new(
            2.0 / width,
            0.0,
            0.0,
            0.0,
            0.0,
            2.0 / height,
            0.0,
            0.0,
            0.0,
            0.0,
            1.0 / dz,
            0.0,
            0.0,
            0.0,
            -z_near_plane / dz,
            1.0,
        ))
    }

    pub fn create_orthographic_off_center(
        left: f32,
        right: f32,
        bottom: f32,
        top: f32,
        z_near_plane: f32,
        z_far_plane: f32,
    ) -> Result<Self, MathError> {
        if right == left || top == bottom || z_near_plane == z_far_plane {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "オフセンター正射影の範囲指定が不正です",
            ));
        }
        let dz = z_near_plane - z_far_plane;
        Ok(Self::new(
            2.0 / (right - left),
            0.0,
            0.0,
            0.0,
            0.0,
            2.0 / (top - bottom),
            0.0,
            0.0,
            0.0,
            0.0,
            1.0 / dz,
            0.0,
            (left + right) / (left - right),
            (top + bottom) / (bottom - top),
            z_near_plane / dz,
            1.0,
        ))
    }

    pub fn create_orthographic_off_center_left_handed(
        left: f32,
        right: f32,
        bottom: f32,
        top: f32,
        z_near_plane: f32,
        z_far_plane: f32,
    ) -> Result<Self, MathError> {
        if right == left || top == bottom || z_near_plane == z_far_plane {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "左手系オフセンター正射影の範囲指定が不正です",
            ));
        }
        let dz = z_far_plane - z_near_plane;
        Ok(Self::new(
            2.0 / (right - left),
            0.0,
            0.0,
            0.0,
            0.0,
            2.0 / (top - bottom),
            0.0,
            0.0,
            0.0,
            0.0,
            1.0 / dz,
            0.0,
            (left + right) / (left - right),
            (top + bottom) / (bottom - top),
            -z_near_plane / dz,
            1.0,
        ))
    }

    pub fn create_shadow(light_direction: Vector3, plane: Plane) -> Self {
        let p = plane.normalize();
        let dot = p.dot_normal(light_direction);
        let a = -p.normal.x;
        let b = -p.normal.y;
        let c = -p.normal.z;
        let d = -p.d;
        Self::new(
            a * light_direction.x + dot,
            a * light_direction.y,
            a * light_direction.z,
            0.0,
            b * light_direction.x,
            b * light_direction.y + dot,
            b * light_direction.z,
            0.0,
            c * light_direction.x,
            c * light_direction.y,
            c * light_direction.z + dot,
            0.0,
            d * light_direction.x,
            d * light_direction.y,
            d * light_direction.z,
            dot,
        )
    }

    pub fn create_reflection(value: Plane) -> Self {
        let p = value.normalize();
        let a = p.normal.x;
        let b = p.normal.y;
        let c = p.normal.z;
        let fa = -2.0 * a;
        let fb = -2.0 * b;
        let fc = -2.0 * c;
        Self::new(
            fa * a + 1.0,
            fb * a,
            fc * a,
            0.0,
            fa * b,
            fb * b + 1.0,
            fc * b,
            0.0,
            fa * c,
            fb * c,
            fc * c + 1.0,
            0.0,
            fa * p.d,
            fb * p.d,
            fc * p.d,
            1.0,
        )
    }
}
