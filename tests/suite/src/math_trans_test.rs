use dotrs::System::{Console, Math, MathErrorKind, MidpointRounding};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

fn same_f64(a: f64, b: f64) -> bool {
    a.to_bits() == b.to_bits()
}

fn approx_f64(a: f64, b: f64, tol: f64) -> bool {
    if !a.is_finite() || !b.is_finite() {
        return false;
    }
    Math::abs(a - b) <= tol * Math::max(1.0, Math::max(Math::abs(a), Math::abs(b)))
}

fn ulp_f64(a: f64, b: f64) -> u128 {
    let ord = |bits: u64| -> i128 {
        if (bits & (1u64 << 63)) == 0 {
            bits as i128
        } else {
            -((bits & 0x7FFF_FFFF_FFFF_FFFF) as i128)
        }
    };
    (ord(a.to_bits()) - ord(b.to_bits())).unsigned_abs()
}

pub fn run() {
    test_constants_and_v1_compat();
    test_fma_exact();
    test_ieee_ops_and_int_helpers();
    test_trig_and_payne_hanek();
    test_inv_trig_and_atan2();
    test_exp_log_specials();
    test_pow_cbrt_hypot_hyperbolic();
}

fn test_constants_and_v1_compat() {
    check(
        same_f64(Math::FRAC_PI_2, core::f64::consts::FRAC_PI_2)
            && same_f64(Math::FRAC_PI_4, core::f64::consts::FRAC_PI_4),
        "Math 定数 FRAC_PI_2 / FRAC_PI_4",
    );
    check(
        same_f64(Math::LOG2_E, core::f64::consts::LOG2_E)
            && same_f64(Math::LOG10_E, core::f64::consts::LOG10_E),
        "Math 定数 LOG2_E / LOG10_E",
    );
    check(
        same_f64(Math::copy_sign(3.0, -0.0), -3.0) && same_f64(Math::copysign(-5.0, 0.0), 5.0),
        "Math::copy_sign / copysign 互換",
    );
    check(
        same_f64(Math::round_with_mode(2.5, MidpointRounding::ToEven), 2.0)
            && same_f64(
                Math::round_with_mode(2.5, MidpointRounding::AwayFromZero),
                3.0,
            ),
        "Math::round_with_mode v1.0 回帰",
    );
}

fn test_fma_exact() {
    let eps = f64::from_bits(0x3CB0_0000_0000_0000); // 2^-52
    let a = 1.0 + eps;
    let exact_rem = Math::fma(a, a, -(1.0 + 2.0 * eps));
    let expected_rem = f64::from_bits(0x3970_0000_0000_0000); // 2^-104
    check(
        same_f64(exact_rem, expected_rem),
        "Math::fma 桁落ち相殺の 0 ULP 厳密回復",
    );

    let min_sub = f64::from_bits(1);
    let two_sub = f64::from_bits(2);
    check(
        same_f64(Math::fma(min_sub, 0.5, min_sub), two_sub),
        "Math::fma サブノーマル 1.5*min_sub 偶数丸め",
    );
    check(
        same_f64(Math::fma(min_sub, 0.5, 0.0), 0.0)
            && same_f64(Math::fma(min_sub, 1.5, 0.0), two_sub),
        "Math::fma サブノーマル中間値丸め境界",
    );
    check(
        same_f64(Math::fma(-0.0, 0.0, -0.0), -0.0) && same_f64(Math::fma(3.0, 2.0, -6.0), 0.0),
        "Math::fma 符号付きゼロ・完全相殺",
    );
    check(
        Math::fma(f64::INFINITY, 0.0, 1.0).is_nan()
            && Math::fma(f64::INFINITY, 2.0, f64::NEG_INFINITY).is_nan(),
        "Math::fma 無限大×ゼロ・無限大相殺 NaN",
    );
    check(
        Math::fused_multiply_add(2.0, 3.0, 4.0) == 10.0,
        "Math::fused_multiply_add 別名一致",
    );
}

fn test_ieee_ops_and_int_helpers() {
    let min_sub = f64::from_bits(1);
    check(
        same_f64(Math::bit_increment(0.0), min_sub) && same_f64(Math::bit_increment(-0.0), min_sub),
        "Math::bit_increment ±0.0 -> min_subnormal",
    );
    check(
        same_f64(Math::bit_decrement(0.0), -min_sub)
            && same_f64(Math::bit_decrement(-0.0), -min_sub),
        "Math::bit_decrement ±0.0 -> -min_subnormal",
    );
    check(
        same_f64(Math::bit_increment(f64::MAX), f64::INFINITY)
            && same_f64(Math::bit_decrement(f64::MIN), f64::NEG_INFINITY)
            && same_f64(Math::bit_increment(f64::NEG_INFINITY), f64::MIN)
            && same_f64(Math::bit_decrement(f64::INFINITY), f64::MAX)
            && Math::bit_increment(f64::NAN).is_nan(),
        "Math::bit_increment / bit_decrement 極値・無限大・NaN",
    );
    check(
        Math::ilog_b(0.0) == i32::MIN
            && Math::ilog_b(-0.0) == i32::MIN
            && Math::ilog_b(f64::NAN) == i32::MAX
            && Math::ilog_b(f64::INFINITY) == i32::MAX
            && Math::ilog_b(f64::NEG_INFINITY) == i32::MAX,
        "Math::ilog_b 特殊値 (.NET 11 準拠)",
    );
    check(
        Math::ilog_b(1.0) == 0 && Math::ilog_b(8.0) == 3 && Math::ilog_b(min_sub) == -1074,
        "Math::ilog_b 正規・非正規指数",
    );
    check(
        same_f64(Math::scale_b(1.5, 4), 24.0)
            && same_f64(Math::scale_b(1.0, -1074), min_sub)
            && same_f64(Math::scale_b(-0.0, 100), -0.0),
        "Math::scale_b スケーリング・サブノーマル・負ゼロ",
    );
    check(
        same_f64(Math::ieee_remainder(3.0, 2.0), -1.0)
            && same_f64(Math::ieee_remainder(4.0, 2.0), 0.0)
            && same_f64(Math::ieee_remainder(5.0, 2.0), 1.0)
            && same_f64(Math::ieee_remainder(-4.0, 2.0), -0.0),
        "Math::ieee_remainder 偶数丸め商と負ゼロ保持",
    );
    check(
        same_f64(Math::ieee_remainder(0.25, 1.0), 0.25)
            && same_f64(Math::ieee_remainder(0.75, 1.0), -0.25)
            && same_f64(Math::ieee_remainder(0.5, 1.0), 0.5)
            && same_f64(Math::ieee_remainder(1.5, 1.0), -0.5)
            && Math::ieee_remainder(f64::INFINITY, 2.0).is_nan()
            && Math::ieee_remainder(2.0, 0.0).is_nan(),
        "Math::ieee_remainder 分数境界・無限大・ゼロ除算",
    );
    check(
        same_f64(Math::min(-0.0, 0.0), -0.0)
            && same_f64(Math::max(-0.0, 0.0), 0.0)
            && Math::min(1.0, f64::NAN).is_nan()
            && Math::max(f64::NAN, 1.0).is_nan(),
        "Math::min / max NaN 伝播と符号付きゼロ",
    );
    check(
        same_f64(Math::min_magnitude(-2.0, 2.0), -2.0)
            && same_f64(Math::max_magnitude(-2.0, 2.0), 2.0)
            && same_f64(Math::min_magnitude(-1.0, 2.0), -1.0)
            && same_f64(Math::max_magnitude(-3.0, 2.0), -3.0),
        "Math::min_magnitude / max_magnitude 比較",
    );
    check(
        Math::clamp(5.0, 0.0, 3.0) == 3.0
            && Math::clamp(-1.0, 0.0, 3.0) == 0.0
            && Math::try_clamp(1.0, 5.0, 2.0)
                .err()
                .is_some_and(|e| e.kind() == MathErrorKind::InvalidRange),
        "Math::clamp / try_clamp 範囲制御とエラー",
    );
    check(
        Math::div_rem_i32(7, 3) == Ok((2, 1))
            && Math::div_rem_i32(7, 0)
                .err()
                .is_some_and(|e| e.kind() == MathErrorKind::DivideByZero)
            && Math::div_rem_i32(i32::MIN, -1)
                .err()
                .is_some_and(|e| e.kind() == MathErrorKind::Overflow),
        "Math::div_rem_i32 正常・ゼロ除算・オーバーフロー",
    );
    check(
        Math::div_rem_i64(i64::MIN, -1).is_err()
            && Math::div_rem_i128(i128::MIN, -1).is_err()
            && Math::big_mul(i64::MAX, 2) == (i64::MAX as i128) * 2
            && Math::big_mul_u64(u64::MAX, u64::MAX) == (u64::MAX as u128) * (u64::MAX as u128),
        "Math::div_rem_i64/i128 / big_mul / big_mul_u64",
    );
    check(
        Math::gcd_u64(48, 18) == 6
            && Math::lcm_u64(12, 18) == Some(36)
            && Math::lcm_u64(u64::MAX, u64::MAX - 1).is_none(),
        "Math::gcd_u64 / lcm_u64 オーバーフロー保護",
    );
}

fn test_trig_and_payne_hanek() {
    let nz = -0.0_f64;
    check(
        same_f64(Math::sin(nz), nz) && same_f64(Math::tan(nz), nz) && same_f64(Math::cos(0.0), 1.0),
        "Math::sin / cos / tan ゼロ符号保持",
    );
    check(
        same_f64(Math::sin_pi(nz), nz)
            && same_f64(Math::tan_pi(nz), nz)
            && same_f64(Math::cos_pi(0.5), 0.0)
            && same_f64(Math::sin_pi(1.0), 0.0)
            && same_f64(Math::sin_pi(-1.0), -0.0),
        "Math::sin_pi / cos_pi / tan_pi ゼロ・整数・半整数境界",
    );
    check(
        same_f64(Math::tan_pi(0.5), f64::INFINITY)
            && same_f64(Math::tan_pi(1.5), f64::NEG_INFINITY)
            && same_f64(Math::tan_pi(1.0), -0.0)
            && same_f64(Math::tan_pi(2.0), 0.0),
        "Math::tan_pi IEEE 754 極限・周期 2 符号",
    );
    let (s, c) = Math::sin_cos(Math::FRAC_PI_4);
    check(
        approx_f64(s, Math::SQRT_2 * 0.5, 1e-15)
            && approx_f64(c, Math::SQRT_2 * 0.5, 1e-15)
            && approx_f64(Math::tan(Math::FRAC_PI_4), 1.0, 1e-15),
        "Math::sin_cos / tan π/4 精度",
    );
    check(
        approx_f64(Math::sin(Math::PI / 6.0), 0.5, 1e-15)
            && approx_f64(Math::cos(Math::PI / 3.0), 0.5, 1e-15)
            && Math::sin(f64::INFINITY).is_nan(),
        "Math::sin / cos 標準角と無限大 NaN",
    );

    let large_args = [1e15_f64, -1e15, 1e50, 1e200, 1e300, f64::MAX, -f64::MAX];
    let mut ph_ok = true;
    for x in large_args {
        let (sv, cv) = Math::sin_cos(x);
        let sum_sq = sv * sv + cv * cv;
        if !sv.is_finite() || !cv.is_finite() || Math::abs(sum_sq - 1.0) > 1e-14 {
            ph_ok = false;
        }
        if Math::abs(Math::sin(x) - sv) > 0.0 || Math::abs(Math::cos(x) - cv) > 0.0 {
            ph_ok = false;
        }
    }
    check(ph_ok, "Math Payne-Hanek 大引数 (1e15〜f64::MAX) 恒等式");
    check(
        approx_f64(Math::sin(1e22), -0.852_200_849_767_188_8, 1e-14)
            && approx_f64(Math::cos(1e22), 0.523_214_785_395_138_9, 1e-14),
        "Math Payne-Hanek 1e22 基準値一致",
    );
    check(
        approx_f64(
            Math::sin(1000.0) * Math::sin(1000.0) + Math::cos(1000.0) * Math::cos(1000.0),
            1.0,
            1e-15,
        ) && approx_f64(Math::sin(1000.0), 0.826_879_540_532_002_5, 1e-14),
        "Math Cody-Waite 中引数 (1000.0) 精度一致",
    );
}

fn test_inv_trig_and_atan2() {
    let nz = -0.0_f64;
    check(
        same_f64(Math::asin(nz), nz)
            && same_f64(Math::atan(nz), nz)
            && Math::asin(1.1).is_nan()
            && Math::acos(-1.1).is_nan(),
        "Math::asin / acos / atan 負ゼロと定義域外 NaN",
    );
    check(
        same_f64(Math::acos(1.0), 0.0)
            && same_f64(Math::acos(-1.0), Math::PI)
            && approx_f64(
                Math::asin(0.9999),
                Math::FRAC_PI_2 - Math::acos(0.9999),
                1e-15,
            ),
        "Math::asin / acos 端点精度",
    );
    check(
        approx_f64(Math::sin(Math::asin(0.75)), 0.75, 1e-15)
            && approx_f64(Math::cos(Math::acos(-0.8)), -0.8, 1e-15)
            && approx_f64(Math::atan(1.0), Math::FRAC_PI_4, 1e-15)
            && approx_f64(Math::tan(Math::atan(3.5)), 3.5, 1e-14)
            && same_f64(Math::atan(f64::INFINITY), Math::FRAC_PI_2)
            && same_f64(Math::atan(f64::NEG_INFINITY), -Math::FRAC_PI_2),
        "Math 逆三角往復・無限大極限",
    );
    check(
        same_f64(Math::atan2(0.0, 0.0), 0.0)
            && same_f64(Math::atan2(nz, 0.0), nz)
            && same_f64(Math::atan2(0.0, nz), Math::PI)
            && same_f64(Math::atan2(nz, nz), -Math::PI),
        "Math::atan2 ±0.0 全 4 組み合わせ",
    );
    check(
        same_f64(Math::atan2(1.0, 0.0), Math::FRAC_PI_2)
            && same_f64(Math::atan2(-1.0, 0.0), -Math::FRAC_PI_2)
            && approx_f64(
                Math::atan2(f64::INFINITY, f64::INFINITY),
                Math::FRAC_PI_4,
                1e-15,
            )
            && approx_f64(
                Math::atan2(f64::INFINITY, f64::NEG_INFINITY),
                3.0 * Math::FRAC_PI_4,
                1e-15,
            )
            && approx_f64(
                Math::atan2(f64::NEG_INFINITY, f64::NEG_INFINITY),
                -3.0 * Math::FRAC_PI_4,
                1e-15,
            ),
        "Math::atan2 軸上・無限大象限",
    );
}

fn test_exp_log_specials() {
    let nz = -0.0_f64;
    check(
        same_f64(Math::exp(0.0), 1.0) && approx_f64(Math::exp(1.0), Math::E, 1e-15),
        "Math::exp 基本値",
    );
    check(
        same_f64(Math::exp2(10.0), 1024.0)
            && same_f64(Math::exp2(-10.0), 1.0 / 1024.0)
            && same_f64(Math::exp10(6.0), 1_000_000.0)
            && same_f64(Math::exp10(22.0), 1e22),
        "Math::exp2 / exp10 厳密整数べき",
    );
    check(
        same_f64(Math::exp_m1(nz), nz)
            && ulp_f64(Math::exp_m1(1e-12), f64::from_bits(0x3D71_9799_812D_F3BD)) <= 1
            && ulp_f64(Math::exp_m1(-1e-12), f64::from_bits(0xBD71_9799_812D_E065)) <= 1
            && same_f64(Math::ln_1p(nz), nz)
            && ulp_f64(Math::ln_1p(1e-12), f64::from_bits(0x3D71_9799_812D_E065)) <= 1
            && ulp_f64(Math::ln_1p(-1e-12), f64::from_bits(0xBD71_9799_812D_F3BD)) <= 1,
        "Math::exp_m1 / ln_1p 微小引数(<=1ULP)・負ゼロ符号",
    );
    check(
        approx_f64(Math::log(Math::E), 1.0, 1e-15)
            && same_f64(Math::log2(1024.0), 10.0)
            && same_f64(Math::log10(1e15), 15.0)
            && approx_f64(Math::ln(Math::exp(3.7)), 3.7, 1e-14),
        "Math::ln / log / log2 / log10 精度",
    );
    check(
        Math::log_with_base(8.0, 2.0) == 3.0 && same_f64(Math::log_with_base(5.0, 5.0), 1.0),
        "Math::log_with_base 正常底計算",
    );
    check(
        Math::log_with_base(10.0, 1.0).is_nan()
            && Math::log_with_base(-1.0, 2.0).is_nan()
            && Math::log_with_base(2.0, -2.0).is_nan()
            && same_f64(Math::log_with_base(1.0, 0.0), -0.0)
            && same_f64(Math::log_with_base(1.0, 0.5), -0.0)
            && same_f64(Math::log_with_base(1.0, f64::INFINITY), 0.0)
            && same_f64(Math::log_with_base(1.0, 2.0), 0.0)
            && Math::log_with_base(2.0, 0.0).is_nan()
            && Math::log_with_base(2.0, f64::INFINITY).is_nan()
            && Math::log_with_base(0.0, 0.0).is_nan()
            && same_f64(Math::log_with_base(0.0, 2.0), f64::NEG_INFINITY)
            && same_f64(Math::log_with_base(0.0, 0.5), f64::INFINITY),
        "Math::log_with_base (.NET 11 全特殊値・x=1境界符号)",
    );
}

fn test_pow_cbrt_hypot_hyperbolic() {
    check(
        same_f64(Math::pow(1.0, f64::NAN), 1.0)
            && same_f64(Math::pow(1.0, f64::INFINITY), 1.0)
            && same_f64(Math::pow(1.0, f64::NEG_INFINITY), 1.0)
            && same_f64(Math::pow(f64::NAN, 0.0), 1.0)
            && same_f64(Math::pow(f64::NAN, -0.0), 1.0)
            && same_f64(Math::pow(-1.0, f64::INFINITY), 1.0)
            && same_f64(Math::pow(-1.0, f64::NEG_INFINITY), 1.0),
        "Math::pow IEEE 754 1.0/NaN/±∞ 特殊値",
    );
    check(
        same_f64(Math::pow(-2.0, 3.0), -8.0)
            && same_f64(Math::pow(-2.0, 4.0), 16.0)
            && Math::pow(-2.0, 2.5).is_nan()
            && same_f64(Math::pow(-0.0, -3.0), f64::NEG_INFINITY)
            && same_f64(Math::pow(-0.0, -2.0), f64::INFINITY)
            && same_f64(Math::pow(-0.0, 3.0), -0.0),
        "Math::pow 負底奇偶指数・非整数 NaN・-0.0 累乗",
    );
    check(
        same_f64(Math::powi(2.0, -3), 0.125)
            && approx_f64(Math::pow(3.5, 2.7), 29.443_112_593_031_977, 1e-14),
        "Math::pow / powi 一般値精度",
    );
    let min_sub = f64::from_bits(1);
    check(
        same_f64(Math::cbrt(-0.0), -0.0)
            && approx_f64(Math::cbrt(27.0), 3.0, 1e-15)
            && approx_f64(Math::cbrt(-8.0), -2.0, 1e-15)
            && Math::cbrt(min_sub) > 0.0,
        "Math::cbrt 負ゼロ・負数・サブノーマル",
    );
    check(
        same_f64(Math::hypot(f64::INFINITY, f64::NAN), f64::INFINITY)
            && same_f64(Math::hypot(f64::NAN, f64::NEG_INFINITY), f64::INFINITY)
            && approx_f64(Math::hypot(3.0, 4.0), 5.0, 1e-15)
            && approx_f64(
                Math::hypot(f64::MAX * 0.5, f64::MAX * 0.5),
                f64::MAX * 0.5 * Math::SQRT_2,
                1e-14,
            )
            && Math::hypot(min_sub, min_sub) > 0.0,
        "Math::hypot ∞×NaN・極大/極小スケール",
    );
    let sh_big = Math::sinh(710.0);
    let ch_big = Math::cosh(710.0);
    check(
        sh_big.is_finite()
            && ch_big.is_finite()
            && approx_f64(sh_big, 1.116_997_383_080_855_5e308, 1e-13)
            && approx_f64(ch_big, 1.116_997_383_080_855_5e308, 1e-13)
            && Math::sinh(-710.0) == -sh_big
            && Math::sinh(710.5).is_infinite(),
        "Math::sinh / cosh 710.0 非オーバーフロー境界",
    );
    check(
        same_f64(Math::sinh(-0.0), -0.0)
            && same_f64(Math::tanh(-0.0), -0.0)
            && same_f64(Math::asinh(-0.0), -0.0)
            && same_f64(Math::atanh(-0.0), -0.0),
        "Math 双曲線関数 -0.0 符号保持",
    );
    check(
        same_f64(Math::atanh(1.0), f64::INFINITY)
            && same_f64(Math::atanh(-1.0), f64::NEG_INFINITY)
            && Math::acosh(0.5).is_nan()
            && approx_f64(Math::asinh(Math::sinh(2.5)), 2.5, 1e-14)
            && approx_f64(Math::acosh(Math::cosh(2.5)), 2.5, 1e-14)
            && approx_f64(Math::atanh(Math::tanh(0.75)), 0.75, 1e-14),
        "Math 逆双曲線関数 端点・往復恒等式",
    );
}
