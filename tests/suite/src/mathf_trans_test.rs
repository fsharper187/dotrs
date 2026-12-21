use dotrs::System::{Console, MathErrorKind, MathF, MidpointRounding};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

fn same_f32(a: f32, b: f32) -> bool {
    a.to_bits() == b.to_bits()
}

fn approx_f32(a: f32, b: f32, tol: f32) -> bool {
    a.is_finite()
        && b.is_finite()
        && MathF::abs(a - b) <= tol * MathF::max(1.0, MathF::max(MathF::abs(a), MathF::abs(b)))
}

fn ulp_f32(a: f32, b: f32) -> u64 {
    let ord = |bits: u32| -> i64 {
        if (bits & (1u32 << 31)) == 0 {
            bits as i64
        } else {
            -((bits & 0x7FFF_FFFF) as i64)
        }
    };
    (ord(a.to_bits()) - ord(b.to_bits())).unsigned_abs()
}

pub fn run() {
    test_mathf_basic_and_fma();
    test_mathf_trig_and_inv();
    test_mathf_exp_log_pow();
    test_mathf_hyp_and_signed_zero();
}

fn test_mathf_basic_and_fma() {
    check(
        same_f32(MathF::FRAC_PI_2, core::f32::consts::FRAC_PI_2)
            && same_f32(MathF::FRAC_PI_4, core::f32::consts::FRAC_PI_4),
        "MathF 定数 FRAC_PI_2 / FRAC_PI_4",
    );
    check(
        same_f32(MathF::LOG2_E, core::f32::consts::LOG2_E)
            && same_f32(MathF::LOG10_E, core::f32::consts::LOG10_E),
        "MathF 定数 LOG2_E / LOG10_E",
    );
    check(
        same_f32(MathF::copy_sign(3.0, -0.0), -3.0)
            && same_f32(MathF::round_with_mode(2.5, MidpointRounding::ToEven), 2.0),
        "MathF::copy_sign / round_with_mode v1.0 互換",
    );
    let eps32 = f32::from_bits(0x3400_0000); // 2^-23
    let a32 = 1.0_f32 + eps32;
    let rem32 = MathF::fma(a32, a32, -(1.0_f32 + 2.0_f32 * eps32));
    check(
        same_f32(rem32, f32::from_bits(0x2880_0000)),
        "MathF::fma 桁落ち相殺 0 ULP 厳密回復",
    );
    let sub32 = f32::from_bits(1);
    check(
        same_f32(MathF::fma(sub32, 0.5, 0.0), 0.0)
            && same_f32(MathF::fma(sub32, 1.5, 0.0), f32::from_bits(2))
            && same_f32(MathF::fused_multiply_add(-0.0, 0.0, -0.0), -0.0),
        "MathF::fma サブノーマル・負ゼロ丸め",
    );
    check(
        MathF::fma(f32::INFINITY, 0.0, 5.0).is_nan()
            && MathF::fma(f32::INFINITY, 1.0, f32::NEG_INFINITY).is_nan(),
        "MathF::fma 無限大特殊値 NaN",
    );
    check(
        same_f32(MathF::bit_increment(0.0), sub32)
            && same_f32(MathF::bit_decrement(0.0), -sub32)
            && same_f32(MathF::bit_increment(f32::MAX), f32::INFINITY)
            && same_f32(MathF::bit_decrement(f32::MIN), f32::NEG_INFINITY),
        "MathF::bit_increment / bit_decrement 境界",
    );
    check(
        MathF::ilog_b(0.0) == i32::MIN
            && MathF::ilog_b(-0.0) == i32::MIN
            && MathF::ilog_b(f32::NAN) == i32::MAX
            && MathF::ilog_b(f32::INFINITY) == i32::MAX
            && MathF::ilog_b(sub32) == -149,
        "MathF::ilog_b 特殊値・非正規指数",
    );
    check(
        same_f32(MathF::scale_b(1.5, 3), 12.0)
            && same_f32(MathF::scale_b(1.0, -149), sub32)
            && same_f32(MathF::ieee_remainder(3.0, 2.0), -1.0)
            && same_f32(MathF::ieee_remainder(-4.0, 2.0), -0.0),
        "MathF::scale_b / ieee_remainder 精度",
    );
    check(
        same_f32(MathF::min(-0.0, 0.0), -0.0)
            && same_f32(MathF::max(-0.0, 0.0), 0.0)
            && MathF::min(f32::NAN, 1.0).is_nan()
            && same_f32(MathF::min_magnitude(-2.0, 2.0), -2.0)
            && same_f32(MathF::max_magnitude(-2.0, 2.0), 2.0)
            && MathF::clamp(9.0, 0.0, 3.0) == 3.0
            && MathF::try_clamp(1.0, 5.0, 2.0)
                .err()
                .is_some_and(|e| e.kind() == MathErrorKind::InvalidRange),
        "MathF::min / max / magnitude / clamp / try_clamp",
    );
}

fn test_mathf_trig_and_inv() {
    let (s, c) = MathF::sin_cos(1.0);
    check(
        approx_f32(s, 0.841_470_96, 1e-6) && approx_f32(c, 0.540_302_3, 1e-6),
        "MathF::sin_cos 基本精度",
    );
    check(
        approx_f32(MathF::sin(1.0), 0.841_470_96, 1e-6)
            && approx_f32(MathF::cos(1.0), 0.540_302_3, 1e-6)
            && approx_f32(MathF::tan(MathF::FRAC_PI_4), 1.0, 1e-6),
        "MathF::sin / cos / tan 精度",
    );
    check(
        same_f32(MathF::sin_pi(-0.0), -0.0)
            && same_f32(MathF::tan_pi(-0.0), -0.0)
            && same_f32(MathF::cos_pi(0.5), 0.0)
            && same_f32(MathF::tan_pi(0.5), f32::INFINITY)
            && same_f32(MathF::tan_pi(1.5), f32::NEG_INFINITY),
        "MathF::sin_pi / cos_pi / tan_pi 境界",
    );
    check(
        approx_f32(MathF::sin(MathF::asin(0.6)), 0.6, 1e-6)
            && approx_f32(MathF::cos(MathF::acos(-0.6)), -0.6, 1e-6),
        "MathF::asin / acos 往復精度",
    );
    check(
        approx_f32(MathF::atan(1.0), MathF::FRAC_PI_4, 1e-6)
            && approx_f32(MathF::atan2(1.0, 1.0), MathF::FRAC_PI_4, 1e-6)
            && same_f32(MathF::atan2(-0.0, -0.0), -MathF::PI),
        "MathF::atan / atan2 精度・負ゼロ",
    );
}

fn test_mathf_exp_log_pow() {
    check(
        approx_f32(MathF::exp(1.0), MathF::E, 1e-6)
            && same_f32(MathF::exp2(8.0), 256.0)
            && same_f32(MathF::exp10(4.0), 10_000.0),
        "MathF::exp / exp2 / exp10 精度",
    );
    check(
        ulp_f32(MathF::exp_m1(1e-5), f32::from_bits(0x3727_C5E3)) <= 1
            && ulp_f32(MathF::exp_m1(-1e-5), f32::from_bits(0xB727_C575)) <= 1
            && ulp_f32(MathF::ln_1p(1e-5), f32::from_bits(0x3727_C575)) <= 1,
        "MathF::exp_m1 / ln_1p 微小引数(<=1ULP)",
    );
    check(
        approx_f32(MathF::ln(MathF::E), 1.0, 1e-6)
            && approx_f32(MathF::log(MathF::E), 1.0, 1e-6)
            && same_f32(MathF::log2(64.0), 6.0)
            && same_f32(MathF::log10(1000.0), 3.0),
        "MathF::ln / log / log2 / log10 精度",
    );
    check(
        approx_f32(MathF::log_with_base(27.0, 3.0), 3.0, 1e-6)
            && same_f32(MathF::log_with_base(1.0, 0.0), -0.0)
            && same_f32(MathF::log_with_base(1.0, f32::INFINITY), 0.0)
            && MathF::log_with_base(2.0, 0.0).is_nan()
            && MathF::log_with_base(2.0, f32::INFINITY).is_nan()
            && MathF::log_with_base(2.0, 1.0).is_nan(),
        "MathF::log_with_base (.NET 11 特殊値・x=1境界符号)",
    );
    check(
        same_f32(MathF::pow(1.0, f32::NAN), 1.0)
            && same_f32(MathF::pow(-2.0, 3.0), -8.0)
            && same_f32(MathF::powi(2.0, -3), 0.125)
            && approx_f32(MathF::cbrt(-27.0), -3.0, 1e-6),
        "MathF::pow / powi / cbrt 特殊値・精度",
    );
    check(
        same_f32(MathF::hypot(f32::INFINITY, f32::NAN), f32::INFINITY)
            && approx_f32(MathF::hypot(3.0, 4.0), 5.0, 1e-6)
            && MathF::hypot(f32::MAX * 0.5, f32::MAX * 0.5).is_finite(),
        "MathF::hypot ∞×NaN・極大スケール",
    );
}

fn test_mathf_hyp_and_signed_zero() {
    let sh_big = MathF::sinh(89.0_f32);
    let ch_big = MathF::cosh(89.0_f32);
    check(
        sh_big.is_finite() && ch_big.is_finite() && sh_big > 1e38_f32,
        "MathF::sinh / cosh 89.0 非オーバーフロー境界",
    );
    check(
        approx_f32(MathF::asinh(MathF::sinh(1.5)), 1.5, 1e-6)
            && approx_f32(MathF::acosh(MathF::cosh(1.5)), 1.5, 1e-6)
            && approx_f32(MathF::atanh(MathF::tanh(0.5)), 0.5, 1e-6),
        "MathF 双曲線・逆双曲線往復",
    );
    check(
        same_f32(MathF::sin(-0.0), -0.0)
            && same_f32(MathF::tan(-0.0), -0.0)
            && same_f32(MathF::asin(-0.0), -0.0)
            && same_f32(MathF::atan(-0.0), -0.0),
        "MathF 三角・逆三角 -0.0 符号保持",
    );
    check(
        same_f32(MathF::exp_m1(-0.0), -0.0)
            && same_f32(MathF::ln_1p(-0.0), -0.0)
            && same_f32(MathF::cbrt(-0.0), -0.0),
        "MathF exp_m1 / ln_1p / cbrt -0.0 符号保持",
    );
    check(
        same_f32(MathF::sinh(-0.0), -0.0)
            && same_f32(MathF::tanh(-0.0), -0.0)
            && same_f32(MathF::asinh(-0.0), -0.0)
            && same_f32(MathF::atanh(-0.0), -0.0),
        "MathF 双曲線・逆双曲線 -0.0 符号保持",
    );
}
