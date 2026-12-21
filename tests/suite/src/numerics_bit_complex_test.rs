use dotrs::System::Numerics::{BitOperations, Complex};
use dotrs::System::{Console, Math};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

fn approx(a: f64, b: f64, tol: f64) -> bool {
    a.is_finite() && b.is_finite() && Math::abs(a - b) <= tol * Math::max(1.0, Math::abs(b))
}

fn capprox(a: Complex, b: Complex, tol: f64) -> bool {
    approx(a.real, b.real, tol) && approx(a.imaginary, b.imaginary, tol)
}

pub fn run() {
    test_bit_operations();
    test_complex_arith_and_overflow();
    test_complex_transcendentals();
}

fn test_bit_operations() {
    check(
        BitOperations::leading_zero_count_u32(0) == 32
            && BitOperations::leading_zero_count_u32(1) == 31
            && BitOperations::leading_zero_count_u32(u32::MAX) == 0,
        "BitOperations leading_zero_count_u32 境界",
    );
    check(
        BitOperations::leading_zero_count_u64(0) == 64
            && BitOperations::leading_zero_count_usize(0) == usize::BITS as i32,
        "BitOperations leading_zero_count u64/usize 境界",
    );
    check(
        BitOperations::trailing_zero_count_u32(0) == 32
            && BitOperations::trailing_zero_count_u32(0x10) == 4
            && BitOperations::trailing_zero_count_u64(0) == 64
            && BitOperations::trailing_zero_count_usize(8) == 3,
        "BitOperations trailing_zero_count 全幅境界",
    );
    check(
        BitOperations::pop_count_u32(0xA5A5_0F0F) == 16
            && BitOperations::pop_count_u64(u64::MAX) == 64
            && BitOperations::pop_count_usize(0b10110) == 3,
        "BitOperations pop_count 全幅境界",
    );
    check(
        BitOperations::rotate_left_u32(0x8000_0001, 1) == 0x0000_0003
            && BitOperations::rotate_right_u32(0x8000_0001, 1) == 0xC000_0000
            && BitOperations::rotate_left_u32(1, 33) == 2,
        "BitOperations rotate u32 マスク仕様",
    );
    check(
        BitOperations::rotate_left_u64(1, 65) == 2
            && BitOperations::rotate_right_u64(1, 1) == (1u64 << 63)
            && BitOperations::rotate_left_usize(1, 2) == 4
            && BitOperations::rotate_right_usize(4, 2) == 1,
        "BitOperations rotate u64/usize マスク仕様",
    );
    check(
        !BitOperations::is_pow2_u32(0)
            && BitOperations::is_pow2_u32(1)
            && BitOperations::is_pow2_u32(1024)
            && !BitOperations::is_pow2_u32(1023),
        "BitOperations is_pow2 u32 境界",
    );
    check(
        !BitOperations::is_pow2_i32(0)
            && !BitOperations::is_pow2_i32(-8)
            && !BitOperations::is_pow2_i32(i32::MIN)
            && BitOperations::is_pow2_i64(1i64 << 40)
            && !BitOperations::is_pow2_i64(i64::MIN),
        "BitOperations is_pow2 符号付き境界",
    );
    check(
        BitOperations::log2_u32(0) == 0
            && BitOperations::log2_u32(1) == 0
            && BitOperations::log2_u32(1023) == 9
            && BitOperations::log2_u32(1024) == 10
            && BitOperations::log2_u64(u64::MAX) == 63,
        "BitOperations log2 境界 (0 -> 0)",
    );
    check(
        BitOperations::round_up_to_power_of_2_u32(0) == 0
            && BitOperations::round_up_to_power_of_2_u32(5) == 8
            && BitOperations::round_up_to_power_of_2_u32((1u32 << 31) + 1) == 0
            && BitOperations::checked_round_up_to_power_of_2_u32((1u32 << 31) + 1).is_none()
            && BitOperations::round_up_to_power_of_2_u64((1u64 << 63) + 1) == 0
            && BitOperations::checked_round_up_to_power_of_2_u64(9) == Some(16),
        "BitOperations round_up_to_power_of_2 ラップ・checked 版",
    );
}

fn test_complex_arith_and_overflow() {
    let a = Complex::new(3.0, 4.0);
    let b = Complex::new(1.0, -2.0);
    check(
        approx(a.abs(), 5.0, 1e-15)
            && approx(a.magnitude(), 5.0, 1e-15)
            && a.conjugate() == Complex::new(3.0, -4.0),
        "Complex abs / magnitude / conjugate",
    );
    check(
        (a + b) == Complex::new(4.0, 2.0)
            && (a - b) == Complex::new(2.0, 6.0)
            && capprox((a * b) / b, a, 1e-14),
        "Complex 四則演算往復",
    );
    let huge_q = Complex::new(1e250, 2e250) / Complex::new(2e250, -1e250);
    let tiny_q = Complex::new(1e-250, 2e-250) / Complex::new(2e-250, -1e-250);
    check(
        capprox(huge_q, Complex::IMAGINARY_ONE, 1e-14)
            && capprox(tiny_q, Complex::IMAGINARY_ONE, 1e-14),
        "Complex Smith 法 極大・極小指数除算",
    );
    let polar = Complex::from_polar_coordinates(5.0, Math::atan2(4.0, 3.0));
    check(
        capprox(polar, a, 1e-14) && (2.0 + a * 3.0 - 1.0) == Complex::new(10.0, 12.0),
        "Complex 極座標構築・f64 混合演算",
    );
    check(
        capprox(a.reciprocal() * a, Complex::ONE, 1e-14)
            && Complex::ZERO.reciprocal() == Complex::INFINITY,
        "Complex reciprocal (.NET 11 ゼロ逆数 -> INFINITY)",
    );
    check(
        Complex::NAN.is_nan()
            && Complex::INFINITY.is_infinite()
            && !Complex::new(f64::INFINITY, f64::NAN).is_nan()
            && a.is_finite(),
        "Complex is_nan / is_infinite / is_finite 判定",
    );
}

fn test_complex_transcendentals() {
    let theta = 1.23456_f64;
    check(
        capprox(
            Complex::new(0.0, theta).exp(),
            Complex::new(Math::cos(theta), Math::sin(theta)),
            1e-14,
        ),
        "Complex オイラーの公式 e^(iθ)",
    );
    check(
        capprox(
            Complex::new(0.0, Math::PI).exp(),
            Complex::new(-1.0, 0.0),
            1e-14,
        ),
        "Complex オイラーの等式 e^(iπ) = -1",
    );
    let z = Complex::new(0.6, -0.8);
    let z2 = Complex::new(1.5, 2.25);
    let s = z.sqrt();
    check(
        capprox(s * s, z, 1e-14)
            && capprox(
                Complex::new(-4.0, 0.0).sqrt(),
                Complex::new(0.0, 2.0),
                1e-14,
            ),
        "Complex sqrt 主枝・負実数",
    );
    check(
        capprox(z.ln().exp(), z, 1e-14)
            && capprox(
                Complex::new(100.0, 0.0).log10(),
                Complex::new(2.0, 0.0),
                1e-14,
            )
            && capprox(
                Complex::new(8.0, 0.0).log_with_base(2.0),
                Complex::new(3.0, 0.0),
                1e-14,
            ),
        "Complex ln / log10 / log_with_base",
    );
    check(
        capprox(z.pow(Complex::new(2.0, 0.0)), z * z, 1e-14)
            && capprox(z.pow_f64(3.0), z * z * z, 1e-14),
        "Complex pow / pow_f64",
    );
    check(
        capprox(z.sin() * z.sin() + z.cos() * z.cos(), Complex::ONE, 1e-13)
            && capprox(z.tan(), z.sin() / z.cos(), 1e-14),
        "Complex 三角関数恒等式",
    );
    check(
        capprox(
            z.cosh() * z.cosh() - z.sinh() * z.sinh(),
            Complex::ONE,
            1e-13,
        ) && capprox(z.tanh(), z.sinh() / z.cosh(), 1e-14),
        "Complex 双曲線関数恒等式",
    );
    check(capprox(z2.asin().sin(), z2, 1e-13), "Complex asin 往復");
    check(capprox(z2.acos().cos(), z2, 1e-13), "Complex acos 往復");
    check(capprox(z.atan().tan(), z, 1e-13), "Complex atan 往復");
    check(
        approx(Complex::new(1e50, 1e50).asin().real, Math::FRAC_PI_4, 1e-12),
        "Complex asin Hull-Fairgrieve-Tang 大引数耐オーバーフロー",
    );
}
