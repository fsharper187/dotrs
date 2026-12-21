use dotrs::System::Numerics::{Matrix3x2, Matrix4x4, Plane, Quaternion, Vector2, Vector3, Vector4};
use dotrs::System::{Console, MathErrorKind, MathF};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

fn approx(a: f32, b: f32, tol: f32) -> bool {
    a.is_finite() && b.is_finite() && MathF::abs(a - b) <= tol
}

fn vec3_approx(a: Vector3, b: Vector3, tol: f32) -> bool {
    approx(a.x, b.x, tol) && approx(a.y, b.y, tol) && approx(a.z, b.z, tol)
}

fn mat4_approx(a: Matrix4x4, b: Matrix4x4, tol: f32) -> bool {
    a.to_array()
        .iter()
        .zip(b.to_array().iter())
        .all(|(&x, &y)| approx(x, y, tol))
}

fn quat_same_rot(a: Quaternion, b: Quaternion, tol: f32) -> bool {
    approx(MathF::abs(a.dot(b)), 1.0, tol)
}

pub fn run() {
    test_vectors();
    test_matrix3x2();
    test_matrix4x4_core();
    test_matrix4x4_views_and_projections();
    test_quaternion_and_plane();
}

fn test_vectors() {
    let v2 = Vector2::new(3.0, 4.0);
    check(
        v2.length() == 5.0 && v2.length_squared() == 25.0 && v2.distance(Vector2::ZERO) == 5.0,
        "Vector2 長さ・距離",
    );
    check(
        v2.get(0) == Some(3.0)
            && v2.get(2).is_none()
            && Vector2::try_from_slice(&[7.0, 8.0]) == Some(Vector2::new(7.0, 8.0))
            && Vector2::try_from_slice(&[7.0]).is_none(),
        "Vector2 Panic-Free get / try_from_slice",
    );
    check(
        Vector2::ZERO.try_normalize().is_none()
            && approx(v2.normalize().length(), 1.0, 1e-6)
            && Vector2::UNIT_X.reflect(Vector2::new(0.0, 1.0)) == Vector2::UNIT_X,
        "Vector2 normalize / try_normalize / reflect",
    );
    let mut v2m = v2;
    v2m += Vector2::ONE;
    let v2_rot = Vector2::UNIT_X.transform_quat(Quaternion::create_from_axis_angle(
        Vector3::UNIT_Z,
        MathF::FRAC_PI_2,
    ));
    check(
        v2m == Vector2::new(4.0, 5.0)
            && Vector2::fma(Vector2::splat(2.0), Vector2::splat(3.0), Vector2::ONE)
                == Vector2::splat(7.0),
        "Vector2 演算子・fma",
    );
    check(
        approx(v2_rot.x, 0.0, 1e-5) && approx(v2_rot.y, 1.0, 1e-5),
        "Vector2 四元数回転",
    );

    check(
        Vector3::UNIT_X.cross(Vector3::UNIT_Y) == Vector3::UNIT_Z
            && Vector3::UNIT_X.dot(Vector3::UNIT_Y) == 0.0,
        "Vector3 外積・内積",
    );
    let r = Vector3::new(1.0, -1.0, 0.0).reflect(Vector3::UNIT_Y);
    check(
        vec3_approx(r, Vector3::new(1.0, 1.0, 0.0), 1e-6),
        "Vector3 reflect",
    );
    let mut v3 = Vector3::new(1.0, 2.0, 3.0);
    v3 *= 2.0;
    check(
        v3 == Vector3::new(2.0, 4.0, 6.0)
            && Vector3::ZERO.try_normalize().is_none()
            && Vector3::new(1.0, 2.0, 3.0).clamp(Vector3::splat(1.5), Vector3::splat(2.5))
                == Vector3::new(1.5, 2.0, 2.5),
        "Vector3 スカラー乗算・try_normalize・clamp",
    );
    check(
        Vector3::ZERO.lerp(Vector3::splat(10.0), 0.25) == Vector3::splat(2.5)
            && Vector3::new(-4.0, 9.0, 16.0).abs().sqrt() == Vector3::new(2.0, 3.0, 4.0),
        "Vector3 lerp / abs / sqrt",
    );

    let v4 = Vector4::from_vec3(Vector3::new(1.0, 2.0, 3.0), 4.0);
    check(
        Vector4::from_array(v4.to_array()) == v4 && v4.get(3) == Some(4.0) && v4.get(4).is_none(),
        "Vector4 配列往復・Panic-Free get",
    );
    check(
        v4.dot(Vector4::ONE) == 10.0
            && Vector4::from_vec2(Vector2::new(5.0, 6.0), 7.0, 8.0)
                == Vector4::new(5.0, 6.0, 7.0, 8.0),
        "Vector4 内積・from_vec2",
    );
    check(
        (2.0 * Vector4::ONE) == Vector4::splat(2.0)
            && Vector4::multiply_add_estimate(
                Vector4::ONE,
                Vector4::splat(2.0),
                Vector4::splat(3.0),
            ) == Vector4::splat(5.0),
        "Vector4 スカラー演算・multiply_add_estimate",
    );
}

fn test_matrix3x2() {
    let t = Matrix3x2::create_translation_xy(10.0, 20.0);
    let s = Matrix3x2::create_scale_center(2.0, 3.0, Vector2::new(1.0, 1.0));
    let r = Matrix3x2::create_rotation(MathF::FRAC_PI_2);
    let sk = Matrix3x2::create_skew_center(0.2, 0.0, Vector2::new(0.0, 5.0));
    let combined = s * r * t * sk;
    check(
        Matrix3x2::IDENTITY.is_identity() && t.translation() == Vector2::new(10.0, 20.0),
        "Matrix3x2 IDENTITY・平行移動成分",
    );
    let inv_ok = combined.invert().is_some_and(|inv| {
        (combined * inv)
            .to_array()
            .iter()
            .zip(Matrix3x2::IDENTITY.to_array().iter())
            .all(|(&a, &b)| approx(a, b, 1e-4))
    });
    check(inv_ok, "Matrix3x2 複合行列の逆行列 M*M^-1 ≈ I");
    check(
        Matrix3x2::new(1.0, 2.0, 2.0, 4.0, 5.0, 6.0)
            .invert()
            .is_none(),
        "Matrix3x2 特異行列 invert -> None",
    );
    let p_trans = Vector2::new(1.0, 0.0).transform_mat3x2(r * t);
    let n_trans = Vector2::new(1.0, 0.0).transform_normal_mat3x2(r * t);
    check(
        approx(p_trans.x, 10.0, 1e-5) && approx(p_trans.y, 21.0, 1e-5),
        "Matrix3x2 行ベクトル点変換",
    );
    check(
        approx(n_trans.x, 0.0, 1e-5) && approx(n_trans.y, 1.0, 1e-5),
        "Matrix3x2 法線ベクトル変換",
    );
    let lerp_a = Matrix3x2::new(2.0, 0.5, -0.25, 1.5, 10.0, -4.0);
    let lerp_b = Matrix3x2::new(0.75, -1.0, 0.5, 2.0, -3.0, 7.0);
    check(
        Matrix3x2::IDENTITY
            .lerp(Matrix3x2::create_scale_uniform(3.0), 0.5)
            .m11
            == 2.0
            && lerp_a.lerp(lerp_b, 0.4).m32.to_bits() == 0x3ECC_CCC8,
        "Matrix3x2 lerp 補間・演算順(.NET 11 互換)",
    );
}

fn test_matrix4x4_core() {
    let scale = Vector3::new(2.0, 3.0, 4.0);
    let rot = Quaternion::create_from_yaw_pitch_roll(0.5, -0.3, 0.2).normalize();
    let trans = Vector3::new(10.0, -5.0, 7.5);
    let mat = Matrix4x4::create_scale_vec(scale)
        * Matrix4x4::create_from_quaternion(rot)
        * Matrix4x4::create_translation(trans);

    check(
        Matrix4x4::IDENTITY.is_identity() && mat.translation() == trans,
        "Matrix4x4 IDENTITY・平行移動成分",
    );
    check(
        mat.invert()
            .is_some_and(|inv| mat4_approx(mat * inv, Matrix4x4::IDENTITY, 1e-4)),
        "Matrix4x4 逆行列 M*M^-1 ≈ I",
    );
    let decomp_ok = mat.decompose().is_some_and(|(ds, dr, dt)| {
        vec3_approx(ds, scale, 1e-4) && quat_same_rot(dr, rot, 1e-4) && vec3_approx(dt, trans, 1e-4)
    });
    check(decomp_ok, "Matrix4x4 decompose (S,R,T) 往復");
    let zero_row = Matrix4x4::new(
        0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 1.0, 2.0, 3.0, 1.0,
    );
    let all_zero_scale = Matrix4x4::new(
        0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 2.0, 3.0, 1.0,
    );
    let non_finite_mat = Matrix4x4::new(
        f32::NAN,
        0.0,
        0.0,
        0.0,
        0.0,
        1.0,
        0.0,
        0.0,
        0.0,
        0.0,
        1.0,
        0.0,
        0.0,
        0.0,
        0.0,
        1.0,
    );
    let shear_mat = Matrix4x4::new(
        1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0,
    );
    check(
        zero_row.decompose().is_some_and(|(s, r, t)| {
            s == Vector3::new(0.0, 1.0, 1.0)
                && quat_same_rot(r, Quaternion::IDENTITY, 1e-5)
                && t == Vector3::new(1.0, 2.0, 3.0)
        }) && all_zero_scale.decompose().is_some_and(|(s, r, t)| {
            s == Vector3::ZERO
                && r == Quaternion::new(1.0, 0.0, 0.0, 0.0)
                && t == Vector3::new(1.0, 2.0, 3.0)
        }) && non_finite_mat.decompose().is_none()
            && shear_mat.decompose().is_none(),
        "Matrix4x4 decompose ゼロスケール補完・異常行列 None",
    );
    let singular = Matrix4x4::new(
        1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0,
    );
    check(
        singular.invert().is_none(),
        "Matrix4x4 特異行列 invert -> None",
    );
    let p_rot = Vector3::UNIT_X.transform_mat4x4(Matrix4x4::create_rotation_y(MathF::FRAC_PI_2));
    let p_rot_q = Vector3::UNIT_X.transform_quat(Quaternion::create_from_axis_angle(
        Vector3::UNIT_Y,
        MathF::FRAC_PI_2,
    ));
    check(
        vec3_approx(p_rot, Vector3::new(0.0, 0.0, -1.0), 1e-5) && vec3_approx(p_rot, p_rot_q, 1e-5),
        "Matrix4x4 行ベクトル Y 軸回転と四元数一致",
    );
    check(
        Matrix4x4::from_mat3x2(Matrix3x2::create_translation_xy(3.0, 4.0)).translation()
            == Vector3::new(3.0, 4.0, 0.0),
        "Matrix4x4 from_mat3x2 変換",
    );
    check(
        mat4_approx(
            Matrix4x4::create_rotation_x(0.4).transpose(),
            Matrix4x4::create_rotation_x(-0.4),
            1e-5,
        ),
        "Matrix4x4 回転行列 transpose == 逆行列",
    );
    let q_z = Quaternion::create_from_axis_angle(Vector3::UNIT_Z, MathF::FRAC_PI_2);
    let mt = Matrix4x4::transform(Matrix4x4::IDENTITY, q_z);
    check(
        mat4_approx(mt, Matrix4x4::create_from_quaternion(q_z), 1e-5),
        "Matrix4x4::transform(M, Q) 検証",
    );
    check(
        Matrix4x4::IDENTITY.get(0, 0) == Some(1.0) && Matrix4x4::IDENTITY.get(4, 0).is_none(),
        "Matrix4x4 Panic-Free get",
    );
}

fn test_matrix4x4_views_and_projections() {
    let eye = Vector3::new(0.0, 0.0, 10.0);
    let target = Vector3::ZERO;
    let up = Vector3::UNIT_Y;

    let view_rh = Matrix4x4::create_look_at(eye, target, up);
    let view_lh = Matrix4x4::create_look_at_left_handed(eye, target, up);
    check(
        vec3_approx(
            target.transform_mat4x4(view_rh),
            Vector3::new(0.0, 0.0, -10.0),
            1e-5,
        ),
        "Matrix4x4 右手系 LookAt 変換",
    );
    check(
        vec3_approx(
            target.transform_mat4x4(view_lh),
            Vector3::new(0.0, 0.0, 10.0),
            1e-5,
        ),
        "Matrix4x4 左手系 LookAt 変換",
    );

    let persp_rh =
        Matrix4x4::create_perspective_field_of_view(MathF::FRAC_PI_2, 16.0 / 9.0, 0.1, 100.0);
    let persp_inf =
        Matrix4x4::create_perspective_field_of_view(MathF::FRAC_PI_2, 1.0, 1.0, f32::INFINITY);
    let persp_lh =
        Matrix4x4::create_perspective_field_of_view_left_handed(MathF::FRAC_PI_2, 1.0, 1.0, 100.0);
    check(
        persp_rh.is_ok_and(|p| approx(p.m34, -1.0, 1e-6))
            && persp_inf.is_ok_and(|p| approx(p.m33, -1.0, 1e-6) && approx(p.m43, -1.0, 1e-6)),
        "Matrix4x4 右手系 PerspectiveFov (有限・無限遠)",
    );
    check(
        persp_lh.is_ok_and(|p| approx(p.m34, 1.0, 1e-6)),
        "Matrix4x4 左手系 PerspectiveFov",
    );
    check(
        Matrix4x4::create_perspective_field_of_view(0.0, 1.0, 0.1, 10.0)
            .err()
            .is_some_and(|e| e.kind() == MathErrorKind::InvalidRange),
        "Matrix4x4 PerspectiveFov 不正引数 Err",
    );
    check(
        Matrix4x4::create_perspective(2.0, 2.0, 1.0, 10.0).is_ok()
            && Matrix4x4::create_perspective_left_handed(2.0, 2.0, 1.0, 10.0).is_ok()
            && Matrix4x4::create_perspective_off_center(-1.0, 1.0, -1.0, 1.0, 1.0, 10.0).is_ok()
            && Matrix4x4::create_perspective_off_center_left_handed(
                -1.0, 1.0, -1.0, 1.0, 1.0, 10.0,
            )
            .is_ok(),
        "Matrix4x4 Perspective / OffCenter (RH/LH)",
    );
    let ortho_ok = match (
        Matrix4x4::create_orthographic(10.0, 10.0, 1.0, 101.0),
        Matrix4x4::create_orthographic_left_handed(10.0, 10.0, 1.0, 101.0),
        Matrix4x4::create_orthographic_off_center(-5.0, 5.0, -5.0, 5.0, 1.0, 101.0),
        Matrix4x4::create_orthographic_off_center_left_handed(-5.0, 5.0, -5.0, 5.0, 1.0, 101.0),
    ) {
        (Ok(or), Ok(ol), Ok(oo), Ok(ool)) => {
            mat4_approx(or, oo, 1e-5) && mat4_approx(ol, ool, 1e-5)
        }
        _ => false,
    };
    check(ortho_ok, "Matrix4x4 Orthographic / OffCenter (RH/LH) 一致");

    let bb = Matrix4x4::create_billboard(Vector3::ZERO, eye, up, Vector3::new(0.0, 0.0, -1.0));
    let cbb = Matrix4x4::create_constrained_billboard(
        Vector3::ZERO,
        eye,
        Vector3::UNIT_Y,
        Vector3::new(0.0, 0.0, -1.0),
        Vector3::new(0.0, 0.0, 1.0),
    );
    let world = Matrix4x4::create_world(
        Vector3::new(1.0, 2.0, 3.0),
        Vector3::new(0.0, 0.0, -1.0),
        up,
    );
    check(
        approx(bb.get_determinant(), 1.0, 1e-4)
            && approx(cbb.get_determinant(), 1.0, 1e-4)
            && world.translation() == Vector3::new(1.0, 2.0, 3.0),
        "Matrix4x4 World / Billboard / ConstrainedBillboard",
    );

    let ground = Plane::new(Vector3::UNIT_Y, 0.0);
    let refl = Matrix4x4::create_reflection(ground);
    let shadow = Matrix4x4::create_shadow(Vector3::new(0.0, 1.0, 0.0), ground);
    let shadow_pt = Vector4::new(2.0, 5.0, -3.0, 1.0).transform_mat4x4(shadow);
    check(
        vec3_approx(
            Vector3::new(2.0, 5.0, -3.0).transform_mat4x4(refl),
            Vector3::new(2.0, -5.0, -3.0),
            1e-5,
        ),
        "Matrix4x4 create_reflection 鏡像変換",
    );
    check(
        approx(shadow_pt.y / shadow_pt.w, 0.0, 1e-5),
        "Matrix4x4 create_shadow 平面投影",
    );
}

fn test_quaternion_and_plane() {
    let qx = Quaternion::create_from_axis_angle(Vector3::UNIT_X, MathF::FRAC_PI_2);
    let qy = Quaternion::create_from_axis_angle(Vector3::UNIT_Y, MathF::FRAC_PI_2);
    let qc = Quaternion::concatenate(qx, qy);
    check(
        Quaternion::IDENTITY.is_identity()
            && Quaternion::ZERO.try_normalize().is_none()
            && Quaternion::ZERO.try_inverse().is_none(),
        "Quaternion IDENTITY・ゼロ安全性",
    );
    check(
        quat_same_rot(qc, qy * qx, 1e-5)
            && vec3_approx(
                Vector3::UNIT_Y.transform_quat(qx).transform_quat(qy),
                Vector3::UNIT_Y.transform_quat(qc),
                1e-5,
            ),
        "Quaternion concatenate 適用順序 (value2 * value1)",
    );
    let sl = Quaternion::slerp(Quaternion::IDENTITY, qy, 0.5);
    let sl_exp = Quaternion::create_from_axis_angle(Vector3::UNIT_Y, MathF::FRAC_PI_4);
    check(
        quat_same_rot(sl, sl_exp, 1e-5),
        "Quaternion slerp 中間角精度",
    );
    let round_q = Quaternion::create_from_rotation_matrix(Matrix4x4::create_from_quaternion(qc));
    check(
        quat_same_rot(round_q, qc, 1e-5),
        "Quaternion <-> Matrix4x4 往復",
    );
    check(
        quat_same_rot((qx * qy) / qy, qx, 1e-5)
            && quat_same_rot(
                Quaternion::lerp(Quaternion::IDENTITY, qy, 0.0),
                Quaternion::IDENTITY,
                1e-5,
            ),
        "Quaternion 除算・lerp",
    );

    let pl = Plane::create_from_vertices(
        Vector3::new(0.0, 3.0, 0.0),
        Vector3::new(1.0, 3.0, 0.0),
        Vector3::new(0.0, 3.0, -1.0),
    );
    check(
        vec3_approx(pl.normal, Vector3::UNIT_Y, 1e-5) && approx(pl.d, -3.0, 1e-5),
        "Plane 3頂点生成",
    );
    let scale_mat =
        Matrix4x4::create_scale(2.0, 4.0, 1.0) * Matrix4x4::create_translation_xyz(0.0, 1.0, 0.0);
    let orig_pt = Vector3::new(0.0, 3.0, 0.0);
    let trans_pt = orig_pt.transform_mat4x4(scale_mat);
    check(
        approx(pl.dot_coordinate(orig_pt), 0.0, 1e-5)
            && approx(
                pl.transform_mat4x4(scale_mat).dot_coordinate(trans_pt),
                0.0,
                1e-5,
            ),
        "Plane 逆転置行列変換 transform_mat4x4",
    );
    check(
        pl.try_transform_mat4x4(Matrix4x4::create_scale(0.0, 1.0, 1.0))
            .is_none(),
        "Plane 特異行列変換 None",
    );
    let pl_q = pl.transform_quat(Quaternion::create_from_axis_angle(
        Vector3::UNIT_Z,
        MathF::FRAC_PI_2,
    ));
    check(
        vec3_approx(pl_q.normal, Vector3::new(-1.0, 0.0, 0.0), 1e-5),
        "Plane 四元数回転",
    );
}
