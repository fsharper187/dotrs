use alloc::string::ToString;
use alloc::vec;
use dotrs::System::Numerics::BigInteger;
use dotrs::System::{Console, Math, MathErrorKind};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

pub fn run() {
    test_primitives_and_float();
    test_twos_comp_bytes_and_bit_length();
    test_karatsuba_and_knuth_div();
    test_mod_pow_rsa_and_gcd_log();
    test_twos_comp_bitwise_and_format();
    test_machin_pi_cross_check();
}

fn test_primitives_and_float() {
    check(
        BigInteger::ZERO.is_zero()
            && BigInteger::ZERO.sign() == 0
            && BigInteger::ONE.is_one()
            && BigInteger::ONE.sign() == 1
            && BigInteger::MINUS_ONE.sign() == -1,
        "BigInteger 定数 ZERO / ONE / MINUS_ONE・符号",
    );
    let i_min = BigInteger::from(i128::MIN);
    let i_max = BigInteger::from(i128::MAX);
    let u_max = BigInteger::from(u128::MAX);
    let u_over = &u_max + BigInteger::ONE;
    check(
        i_min.try_to_i128() == Some(i128::MIN)
            && i_max.try_to_i128() == Some(i128::MAX)
            && u_max.try_to_u128() == Some(u128::MAX)
            && u_over.try_to_u128().is_none()
            && i_min.try_to_u128().is_none(),
        "BigInteger i128/u128 境界往復と範囲外 None",
    );
    check(
        !BigInteger::from(-1).is_even()
            && BigInteger::from(0).is_even()
            && (BigInteger::ONE << 200u32).is_power_of_two()
            && !BigInteger::from(-8).is_power_of_two()
            && !BigInteger::ZERO.is_power_of_two(),
        "BigInteger is_even / is_power_of_two 境界",
    );
    check(
        BigInteger::from(42).try_clamp(&BigInteger::from(10), &BigInteger::from(20))
            == Ok(BigInteger::from(20))
            && BigInteger::from(1)
                .try_clamp(&BigInteger::from(5), &BigInteger::from(2))
                .err()
                .is_some_and(|e| e.kind() == MathErrorKind::InvalidRange),
        "BigInteger try_clamp 正常・不正範囲 Err",
    );
    check(
        BigInteger::from(123456).to_f64() == 123456.0
            && (BigInteger::ONE << 1024u32).to_f64().is_infinite()
            && (-(BigInteger::ONE << 1024u32)).to_f64() == f64::NEG_INFINITY,
        "BigInteger to_f64 丸め・オーバーフロー ±∞",
    );
}

fn test_twos_comp_bytes_and_bit_length() {
    let cases = [
        (BigInteger::ZERO, vec![0x00u8], 0usize, "0"),
        (BigInteger::from(127), vec![0x7Fu8], 7usize, "127"),
        (BigInteger::from(128), vec![0x80u8, 0x00u8], 8usize, "128"),
        (BigInteger::from(255), vec![0xFFu8, 0x00u8], 8usize, "255"),
        (BigInteger::from(-1), vec![0xFFu8], 0usize, "-1"),
        (BigInteger::from(-128), vec![0x80u8], 7usize, "-128"),
        (BigInteger::from(-129), vec![0x7Fu8, 0xFFu8], 8usize, "-129"),
    ];
    for (val, expected_le, expected_bits, label) in cases {
        let got_le = val.to_bytes_le(false);
        let mut expected_be = expected_le.clone();
        expected_be.reverse();
        let got_be = val.to_bytes_be(false);
        check(
            got_le == expected_le
                && got_be == expected_be
                && val.get_byte_count(false) == Ok(expected_le.len())
                && val.get_bit_length() == expected_bits
                && BigInteger::from_bytes_le(&got_le, false) == val
                && BigInteger::from_bytes_be(&got_be, false) == val,
            &alloc::format!("BigInteger 2の補数バイト列往復・bit長 ({label})"),
        );
    }
    let unsigned_128 = BigInteger::from(128);
    check(
        unsigned_128.to_bytes_le(true) == vec![0x80u8]
            && unsigned_128.get_byte_count(true) == Ok(1)
            && BigInteger::MINUS_ONE
                .get_byte_count(true)
                .err()
                .is_some_and(|e| e.kind() == MathErrorKind::Overflow)
            && BigInteger::from(-129)
                .get_byte_count(true)
                .err()
                .is_some_and(|e| e.kind() == MathErrorKind::Overflow)
            && BigInteger::MINUS_ONE.try_to_bytes_le(true).is_err(),
        "BigInteger 符号なしバイト列と負数拒否",
    );
}

fn test_karatsuba_and_knuth_div() {
    let a = (BigInteger::from(0x1234_5678_9ABC_DEF0u64) << 1200u32)
        + (BigInteger::from(0xFEDC_BA98_7654_3210u64) << 600u32)
        + BigInteger::from(987_654_321u64);
    let b = (BigInteger::from(0xCAFE_BABE_DEAD_BEEFu64) << 1100u32)
        + (BigInteger::from(0x0123_4567_89AB_CDEFu64) << 500u32)
        + BigInteger::from(123_456_789u64);

    let prod_k = &a * &b;
    let prod_s = a.mul_schoolbook_for_verify(&b);
    check(
        prod_k == prod_s,
        "BigInteger Karatsuba vs 筆算 大桁完全一致",
    );
    check(
        prod_k.div_rem(&b).is_ok_and(|(q, r)| q == a && r.is_zero()),
        "BigInteger Knuth D 多倍長厳密除算往復",
    );

    let dividend = &prod_k + BigInteger::from(12345678901234567890u128);
    let sign_ok = [
        (&dividend, &b),
        (&(-&dividend), &b),
        (&dividend, &(-&b)),
        (&(-&dividend), &(-&b)),
    ]
    .iter()
    .all(|&(x, y)| {
        x.div_rem(y).is_ok_and(|(q, r)| {
            &q * y + &r == *x && r.abs() < y.abs() && (r.is_zero() || r.sign() == x.sign())
        })
    });
    check(sign_ok, "BigInteger div_rem 全 4 符号パターン恒等式");
    check(
        a.div_rem(&BigInteger::ZERO)
            .err()
            .is_some_and(|e| e.kind() == MathErrorKind::DivideByZero)
            && a.checked_div(&BigInteger::ZERO).is_none()
            && a.checked_rem(&BigInteger::ZERO).is_none(),
        "BigInteger ゼロ除算 Panic-Free Err / None",
    );
}

fn test_mod_pow_rsa_and_gcd_log() {
    let p_str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF";
    let g = BigInteger::from(2);
    let mod_1024_ok = match (
        BigInteger::parse_hex(p_str, true),
        BigInteger::from(65537).pow(1),
    ) {
        (Ok(modulus), Ok(e)) => {
            BigInteger::mod_pow(&g, &e, &modulus).is_ok_and(|v| v > BigInteger::ZERO && v < modulus)
        }
        _ => false,
    };
    check(mod_1024_ok, "BigInteger mod_pow RSA級 1024-bit");
    let n2048 = (BigInteger::ONE << 2048u32) - BigInteger::from(159u32);
    check(
        BigInteger::mod_pow(
            &BigInteger::from(0x0102_0304_0506_0708u64),
            &BigInteger::from(17u32),
            &n2048,
        )
        .is_ok_and(|v| v > BigInteger::ZERO && v < n2048),
        "BigInteger mod_pow RSA級 2048-bit",
    );
    check(
        BigInteger::mod_pow(&g, &BigInteger::ZERO, &BigInteger::from(13)) == Ok(BigInteger::ONE)
            && BigInteger::mod_pow(&g, &BigInteger::from(5), &BigInteger::ONE)
                == Ok(BigInteger::ZERO)
            && BigInteger::mod_pow(
                &BigInteger::from(-2),
                &BigInteger::from(3),
                &BigInteger::from(5),
            ) == Ok(BigInteger::from(-3))
            && BigInteger::mod_pow(&g, &BigInteger::MINUS_ONE, &BigInteger::from(7))
                .err()
                .is_some_and(|er| er.kind() == MathErrorKind::DomainError)
            && BigInteger::mod_pow(&g, &BigInteger::from(3), &BigInteger::ZERO)
                .err()
                .is_some_and(|er| er.kind() == MathErrorKind::DivideByZero),
        "BigInteger mod_pow 特殊値・負底符号・エラー分類",
    );
    check(
        BigInteger::greatest_common_divisor(&BigInteger::from(-48), &BigInteger::from(18))
            == BigInteger::from(6)
            && BigInteger::greatest_common_divisor(&BigInteger::ZERO, &BigInteger::from(-7))
                == BigInteger::from(7),
        "BigInteger greatest_common_divisor 非負保証",
    );
    let ulp_f64 = |a: f64, b: f64| -> u128 {
        let ord = |bits: u64| -> i128 {
            if (bits & (1u64 << 63)) == 0 {
                bits as i128
            } else {
                -((bits & 0x7FFF_FFFF_FFFF_FFFF) as i128)
            }
        };
        (ord(a.to_bits()) - ord(b.to_bits())).unsigned_abs()
    };
    let mut huge_str = alloc::string::String::with_capacity(800);
    for _ in 0..80 {
        huge_str.push_str("9876543210");
    }
    let huge_log_ok = BigInteger::parse(&huge_str).is_ok_and(|v| {
        ulp_f64(v.ln(), f64::from_bits(0x409C_C838_FCCE_225D)) <= 1
            && ulp_f64(v.log(3.0), f64::from_bits(0x409A_32D8_622A_0770)) <= 1
            && ulp_f64(v.log(10.0), f64::from_bits(0x4088_FFF4_F373_1590)) <= 1
            && ulp_f64(v.log10(), f64::from_bits(0x4088_FFF4_F373_1590)) <= 1
            && ulp_f64(v.log2(), f64::from_bits(0x40A4_C30C_9257_97A0)) <= 1
    });
    let one_log_ok = BigInteger::ONE.log(0.0).to_bits() == (-0.0_f64).to_bits()
        && BigInteger::ONE.log(f64::INFINITY).to_bits() == 0.0_f64.to_bits();
    let log_ok = BigInteger::from(10).pow(100).is_ok_and(|v| {
        Math::abs(v.log10() - 100.0) < 1e-12
            && Math::abs(v.log2() - 100.0 * Math::ln(10.0) / Math::LN_2) < 1e-11
            && Math::abs(v.log(10.0) - 100.0) < 1e-11
            && BigInteger::MINUS_ONE.ln().is_nan()
            && BigInteger::ZERO.log10() == f64::NEG_INFINITY
    }) && huge_log_ok
        && one_log_ok;
    check(
        log_ok,
        "BigInteger 大桁(2600-bit級) ln / log / log2 / log10",
    );
}

fn test_twos_comp_bitwise_and_format() {
    let a = BigInteger::from(-123456789012345678901234567890i128);
    let b = BigInteger::from(98765432109876543210987654321i128);
    check(
        !(&a | &b) == (!&a) & (!&b) && !&a == -(&a + BigInteger::ONE),
        "BigInteger 2の補数 ド・モルガン法則・NOT 恒等式",
    );
    check(
        (&a ^ &a).is_zero()
            && (BigInteger::from(-1) & BigInteger::from(0x55)) == BigInteger::from(0x55),
        "BigInteger 2の補数 XOR / 負数 AND",
    );
    check(
        (&a >> 200u32) == BigInteger::MINUS_ONE
            && (BigInteger::from(-1) >> 10u32) == BigInteger::MINUS_ONE
            && (BigInteger::from(-9) >> 2u32) == BigInteger::from(-3)
            && ((&a << 77u32) >> 77u32) == a,
        "BigInteger 算術右シフト(-1収束)と左シフト往復",
    );
    check(
        "  -1234567890123456789012345678901234567890  "
            .parse::<BigInteger>()
            .is_ok_and(|v| v.to_string() == "-1234567890123456789012345678901234567890")
            && BigInteger::parse("12a").is_err(),
        "BigInteger 10進 parse / Display 往復・異常系拒否",
    );
    let hex_pos_msb = BigInteger::from(0xFFu32);
    let hex_neg = BigInteger::from(-1i32);
    let hex_neg129 = BigInteger::from(-129i32);
    check(
        hex_pos_msb.to_hex_string(false) == "0FF"
            && hex_pos_msb.to_hex_string(true) == "FF"
            && BigInteger::parse_hex("0FF", false) == Ok(hex_pos_msb.clone())
            && BigInteger::parse_hex("00FF", false) == Ok(hex_pos_msb.clone())
            && BigInteger::parse_hex("FF", true) == Ok(hex_pos_msb)
            && hex_neg.to_hex_string(false) == "F"
            && BigInteger::parse_hex("FF", false) == Ok(hex_neg)
            && hex_neg129.to_hex_string(false) == "F7F"
            && BigInteger::parse_hex("F7F", false) == Ok(hex_neg129)
            && BigInteger::parse_hex("0x12", false)
                .err()
                .is_some_and(|e| e.kind() == MathErrorKind::FormatError)
            && BigInteger::parse_hex("0XFF", true)
                .err()
                .is_some_and(|e| e.kind() == MathErrorKind::FormatError),
        "BigInteger 16進 2の補数ニブル規約往復・0x接頭辞拒否",
    );
}

fn arctan_inv_big(k: u32, scale: &BigInteger) -> BigInteger {
    let k_big = BigInteger::from(k);
    let k2_big = BigInteger::from(k * k);
    let mut term = scale.checked_div(&k_big).unwrap_or(BigInteger::ZERO);
    let mut total = term.clone();
    let mut n = 1u32;
    while !term.is_zero() {
        term = term.checked_div(&k2_big).unwrap_or(BigInteger::ZERO);
        let add = term
            .checked_div(&BigInteger::from(2 * n + 1))
            .unwrap_or(BigInteger::ZERO);
        if n % 2 == 1 {
            total -= add;
        } else {
            total += add;
        }
        n += 1;
    }
    total
}

fn test_machin_pi_cross_check() {
    // Machin の公式で小数点以下 128 bit 相当の 2/π 先頭 64 bit を自己検算
    let scale = BigInteger::ONE << 192u32;
    let a5 = arctan_inv_big(5, &scale);
    let a239 = arctan_inv_big(239, &scale);
    let pi_scaled = (a5 * BigInteger::from(4u32) - a239) * BigInteger::from(4u32);
    let two_over_pi_num = BigInteger::ONE << (192u32 + 65u32);
    let two_over_pi_64 = two_over_pi_num
        .checked_div(&pi_scaled)
        .unwrap_or(BigInteger::ZERO)
        .try_to_u64();
    check(
        two_over_pi_64 == Some(0xA2F9_836E_4E44_1529),
        "BigInteger Machin 公式による Payne-Hanek 2/π 先頭64bit 自己検算",
    );
}
