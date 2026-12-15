use alloc::string::ToString;
use core::cmp::Ordering;
use core::convert::TryFrom;
use dotrs_core::System::Collections::Dictionary;
use dotrs_core::System::Text::Json::{JsonSerializer, JsonValue};
use dotrs_core::System::{Console, Decimal, DecimalParseError, MidpointRounding};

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
    // 1. メモリレイアウトと定数の検証
    let layout_ok = core::mem::size_of::<Decimal>() == 16
        && core::mem::align_of::<Decimal>() == 4
        && Decimal::MAX_SCALE == 28
        && Decimal::ZERO.is_zero()
        && !Decimal::ONE.is_zero()
        && Decimal::MINUS_ONE.is_negative()
        && Decimal::TWO.mantissa_i128() == 2
        && Decimal::TEN.mantissa_i128() == 10
        && Decimal::ONE_HUNDRED.mantissa_i128() == 100
        && Decimal::ONE_THOUSAND.mantissa_i128() == 1000
        && Decimal::MAX.mantissa_u128() == (1u128 << 96) - 1
        && Decimal::MIN.is_negative();
    check(
        layout_ok,
        "System::Decimal メモリレイアウト (16バイト) と定数群",
    );

    // 2. 生パーツ / GetBits 互換往復と不正入力拒否の検証
    let bits_roundtrip_ok = match Decimal::from_parts(-123456, 789, 1, true, 5) {
        Some(d) => {
            let (lo, mid, hi, neg, scale) = d.to_parts();
            let bits = d.to_bits();
            let from_b = Decimal::from_bits(bits);
            lo == -123456 && mid == 789 && hi == 1 && neg && scale == 5 && from_b == Some(d)
        }
        None => false,
    };
    let u32_roundtrip_ok = match Decimal::from_u32_parts(u32::MAX, 42, 7, false, 28) {
        Some(d) => {
            let (lo, mid, hi, neg, scale) = d.to_u32_parts();
            lo == u32::MAX && mid == 42 && hi == 7 && !neg && scale == 28
        }
        None => false,
    };
    let neg_zero_raw_ok = match Decimal::from_parts(0, 0, 0, true, 2) {
        Some(nz) => {
            let (_, _, _, raw_neg, raw_scale) = nz.to_parts();
            raw_neg
                && raw_scale == 2
                && nz.is_zero()
                && !nz.is_negative()
                && nz.signum() == 0
                && nz == Decimal::ZERO
        }
        None => false,
    };
    let invalid_rejected_ok = Decimal::from_parts(1, 0, 0, false, 29).is_none()
        && Decimal::from_u32_parts(1, 0, 0, false, 29).is_none()
        && Decimal::from_bits([1, 0, 0, (29i32) << 16]).is_none()
        && Decimal::from_bits([1, 0, 0, 0x0000_0001]).is_none()
        && Decimal::from_bits([1, 0, 0, 0x0100_0000]).is_none()
        && Decimal::from_bits([1, 0, 0, 0x4000_0000]).is_none()
        && Decimal::from_i128_with_scale(1i128 << 96, 0).is_none()
        && Decimal::from_u128_with_scale(1u128 << 96, false, 0).is_none()
        && Decimal::try_from(1i128 << 96).is_err()
        && Decimal::try_from(1u128 << 96).is_err()
        && Decimal::try_from(-123_i128).is_ok()
        && Decimal::from(42_i32) == Decimal::from_i64(42)
        && Decimal::from(42_u64) == Decimal::from_u64(42)
        && Decimal::default() == Decimal::ZERO;
    check(
        bits_roundtrip_ok && u32_roundtrip_ok && neg_zero_raw_ok && invalid_rejected_ok,
        "System::Decimal 生パーツ / GetBits 往復と不正入力拒否",
    );

    // 3. 正規化・比較・Hash (Dictionary) 契約の検証
    let d_01 = Decimal::new(1, 1);
    let d_02 = Decimal::new(2, 1);
    let d_03 = Decimal::new(3, 1);
    let d_150 = Decimal::new(150, 2);
    let d_15 = Decimal::new(15, 1);
    let d_neg_zero = Decimal::new(0, 2).and_then(|d| Decimal::from_parts(0, 0, 0, true, d.scale()));

    let eq_hash_ok = match (d_01, d_02, d_03, d_150, d_15, d_neg_zero) {
        (Some(v01), Some(v02), Some(v03), Some(v150), Some(v15), Some(vnz)) => {
            let mut dict: Dictionary<Decimal, &str> = Dictionary::new();
            dict.insert(v150, "one-point-five");
            dict.insert(vnz, "zero");

            let sum_03 = v01.checked_add(v02);
            let norm_150 = v150.normalize();
            sum_03 == Some(v03)
                && v150 == v15
                && norm_150.scale() == 1
                && norm_150.mantissa_i128() == 15
                && vnz == Decimal::ZERO
                && dict.get(&v15) == Some(&"one-point-five")
                && dict.get(&Decimal::ZERO) == Some(&"zero")
                && Decimal::from_i64(-5).cmp(&Decimal::from_i64(5)) == Ordering::Less
                && Decimal::from_i64(-5).abs() == Decimal::from_i64(5)
                && Decimal::from_i64(10).is_integer()
                && !v15.is_integer()
                && !v150.is_integer()
        }
        _ => false,
    };
    let int_norm_ok = match Decimal::new(200, 2) {
        Some(v200) => v200.is_integer() && v200.normalize() == Decimal::TWO,
        None => false,
    };
    check(
        eq_hash_ok && int_norm_ok,
        "System::Decimal 0.1+0.2==0.3 / 1.50==1.5 / Dictionary Hash 一致",
    );

    // 4. 96 bit 境界付近の checked_add / checked_sub と大スケール演算
    let d_04 = Decimal::new(4, 1);
    let d_05 = Decimal::new(5, 1);
    let d_06 = Decimal::new(6, 1);
    let max_minus_one = Decimal::MAX.checked_sub(Decimal::ONE);
    let small_high = Decimal::new(1, 28);
    let small_high_2 = Decimal::new(3, 28);
    let big_scale_one = Decimal::from_i128_with_scale(1_000_000_000_000_000_000_000_000_000, 27);

    let add_sub_boundary_ok = match (
        d_04,
        d_05,
        d_06,
        max_minus_one,
        small_high,
        small_high_2,
        big_scale_one,
    ) {
        (Some(v04), Some(v05), Some(v06), Some(mmo), Some(sh1), Some(sh2), Some(bso)) => {
            let max_plus_1 = Decimal::MAX.checked_add(Decimal::ONE);
            let max_plus_04 = Decimal::MAX.checked_add(v04);
            let max_plus_05 = Decimal::MAX.checked_add(v05);
            let mmo_plus_05 = mmo.checked_add(v05);
            let mmo_plus_06 = mmo.checked_add(v06);
            let min_minus_1 = Decimal::MIN.checked_sub(Decimal::ONE);
            let min_minus_04 = Decimal::MIN.checked_sub(v04);
            let high_diff = bso.checked_sub(sh1);
            let high_sum = sh1.checked_add(sh2);
            let expected_high_sum = Decimal::new(4, 28);

            max_plus_1.is_none()
                && max_plus_04 == Some(Decimal::MAX)
                && max_plus_05.is_none()
                && mmo_plus_05 == Some(mmo)
                && mmo_plus_06 == Some(Decimal::MAX)
                && min_minus_1.is_none()
                && min_minus_04 == Some(Decimal::MIN)
                && high_sum == expected_high_sum
                && high_diff.is_some()
        }
        _ => false,
    };
    check(
        add_sub_boundary_ok,
        "System::Decimal 96bit 境界加減算 (MAX+0.4 / MAX+1 / 大スケール減算)",
    );

    // 5. checked_mul (28 桁超 ToEven 丸め) と算術演算子の飽和動作
    let d_25 = Decimal::new(25, 1);
    let d_35 = Decimal::new(35, 1);
    let e_m28 = Decimal::new(1, 28);
    let mul_round_ok = match (d_25, d_35, e_m28) {
        (Some(v25), Some(v35), Some(em28)) => {
            let r_even_down = v25.checked_mul(em28);
            let r_even_up = v35.checked_mul(em28);
            let exp_2 = Decimal::new(2, 28);
            let exp_4 = Decimal::new(4, 28);
            r_even_down == exp_2
                && r_even_up == exp_4
                && Decimal::MAX.checked_mul(Decimal::TWO).is_none()
                && Decimal::MIN.checked_mul(Decimal::TWO).is_none()
        }
        _ => false,
    };

    let mut acc = Decimal::from_i64(10);
    acc += &Decimal::TWO;
    acc -= Decimal::ONE;
    acc *= Decimal::TWO;
    let sat_ops_ok = acc == Decimal::from_i64(22)
        && (Decimal::MAX + Decimal::ONE) == Decimal::MAX
        && (Decimal::MIN - Decimal::ONE) == Decimal::MIN
        && (Decimal::MAX * Decimal::TWO) == Decimal::MAX
        && (Decimal::MAX * -Decimal::TWO) == Decimal::MIN
        && (&Decimal::TEN + &Decimal::TWO) == Decimal::from_i64(12);
    check(
        mul_round_ok && sat_ops_ok,
        "System::Decimal checked_mul (28桁超 ToEven 丸め) と飽和演算子",
    );

    // 6. checked_div / checked_div_with_rounding / 除算演算子
    let three = Decimal::from_i64(3);
    let div_1_3 = Decimal::ONE.checked_div(three);
    let div_2_3_even = Decimal::TWO.checked_div(three);
    let div_2_3_zero = Decimal::TWO.checked_div_with_rounding(three, MidpointRounding::ToZero);
    let div_exact = match (Decimal::try_parse("10"), Decimal::try_parse("0.25")) {
        (Some(a), Some(b)) => a.checked_div(b),
        _ => None,
    };
    let div_norm = match (Decimal::try_parse("1.000"), Decimal::try_parse("2.5")) {
        (Some(a), Some(b)) => a.checked_div(b),
        _ => None,
    };
    let div_max_overflow = Decimal::try_parse("0.1").and_then(|d| Decimal::MAX.checked_div(d));
    let sat_div_overflow = match Decimal::try_parse("0.1") {
        Some(d) => Decimal::MAX / d == Decimal::MAX && Decimal::MAX / (-d) == Decimal::MIN,
        None => false,
    };
    let mut div_assign_val = Decimal::TEN;
    div_assign_val /= Decimal::TWO;
    let div_ok = div_1_3
        .is_some_and(|v| v.scale() == 28 && v.to_string() == "0.3333333333333333333333333333")
        && div_2_3_even
            .is_some_and(|v| v.scale() == 28 && v.to_string() == "0.6666666666666666666666666667")
        && div_2_3_zero
            .is_some_and(|v| v.scale() == 28 && v.to_string() == "0.6666666666666666666666666666")
        && div_exact
            .is_some_and(|v| v == Decimal::from_i64(40) && v.scale() == 0 && v.to_string() == "40")
        && div_norm.is_some_and(|v| v.scale() == 1 && v.to_string() == "0.4")
        && Decimal::ONE.checked_div(Decimal::ZERO).is_none()
        && div_max_overflow.is_none()
        && (Decimal::ONE / Decimal::ZERO) == Decimal::ZERO
        && sat_div_overflow
        && div_assign_val == Decimal::from_i64(5);
    check(
        div_ok,
        "System::Decimal checked_div (1/3, 2/3, 10/0.25) と飽和/ゼロ除算保護",
    );

    // 7. checked_rem / 剰余演算子
    let rem_pos = Decimal::try_parse("10.5").and_then(|a| a.checked_rem(three));
    let rem_neg = Decimal::try_parse("-10.5").and_then(|a| a.checked_rem(three));
    let rem_neg_rhs = Decimal::try_parse("10.5").and_then(|a| a.checked_rem(-three));
    let rem_max_01 = Decimal::try_parse("0.1").and_then(|d| Decimal::MAX.checked_rem(d));
    let rem_max_minus1_03 = match (
        Decimal::MAX.checked_sub(Decimal::ONE),
        Decimal::try_parse("0.3"),
        Decimal::try_parse("0.2"),
    ) {
        (Some(m), Some(d03), Some(d02)) => m.checked_rem(d03) == Some(d02),
        _ => false,
    };
    let mut rem_assign_val = Decimal::from_i64(10);
    rem_assign_val %= three;
    let rem_ok = rem_pos.is_some_and(|v| v.to_string() == "1.5")
        && rem_neg.is_some_and(|v| v.to_string() == "-1.5")
        && rem_neg_rhs.is_some_and(|v| v.to_string() == "1.5")
        && rem_max_01 == Some(Decimal::ZERO)
        && rem_max_minus1_03
        && Decimal::ONE.checked_rem(Decimal::ZERO).is_none()
        && (Decimal::ONE % Decimal::ZERO) == Decimal::ZERO
        && rem_assign_val == Decimal::ONE;
    check(
        rem_ok,
        "System::Decimal checked_rem (10.5%3 / -10.5%3 / MAX%0.1 オーバーフローなし)",
    );

    // 8. MidpointRounding 全 5 モード丸め・trunc/floor/ceil/fract・数値変換
    let round_modes_ok = match (
        Decimal::try_parse("2.5"),
        Decimal::try_parse("3.5"),
        Decimal::try_parse("-2.5"),
        Decimal::try_parse("12.345"),
        Decimal::try_parse("12.355"),
        Decimal::try_parse("-2.75"),
    ) {
        (Some(v25), Some(v35), Some(vn25), Some(v12345), Some(v12355), Some(vn275)) => {
            v25.round_with_mode(0, MidpointRounding::ToEven) == Decimal::TWO
                && v35.round_with_mode(0, MidpointRounding::ToEven) == Decimal::from_i64(4)
                && v25.round_with_mode(0, MidpointRounding::AwayFromZero) == three
                && v25.round_with_mode(0, MidpointRounding::ToZero) == Decimal::TWO
                && v25.round_with_mode(0, MidpointRounding::ToNegativeInfinity) == Decimal::TWO
                && v25.round_with_mode(0, MidpointRounding::ToPositiveInfinity) == three
                && vn25.round_with_mode(0, MidpointRounding::ToEven) == Decimal::from_i64(-2)
                && vn25.round_with_mode(0, MidpointRounding::AwayFromZero) == Decimal::from_i64(-3)
                && vn25.round_with_mode(0, MidpointRounding::ToZero) == Decimal::from_i64(-2)
                && vn25.round_with_mode(0, MidpointRounding::ToNegativeInfinity)
                    == Decimal::from_i64(-3)
                && vn25.round_with_mode(0, MidpointRounding::ToPositiveInfinity)
                    == Decimal::from_i64(-2)
                && v12345.round(2).to_string() == "12.34"
                && v12355.round(2).to_string() == "12.36"
                && vn275.trunc() == Decimal::from_i64(-2)
                && vn275.floor() == Decimal::from_i64(-3)
                && vn275.ceil() == Decimal::from_i64(-2)
                && vn275.fract().to_string() == "-0.75"
        }
        _ => false,
    };
    let conv_ok = match (
        Decimal::try_parse("-0.9"),
        Decimal::try_from_f64(0.1),
        Decimal::try_parse("12.5"),
    ) {
        (Some(vn09), Some(f01), Some(d125)) => {
            Decimal::from_i64(i64::MIN).to_i64() == Some(i64::MIN)
                && Decimal::MAX.to_i64().is_none()
                && Decimal::from_u64(u64::MAX).to_u64() == Some(u64::MAX)
                && vn09.to_u64() == Some(0)
                && Decimal::MINUS_ONE.to_u64().is_none()
                && Decimal::from_i64(-12345).to_i128() == Some(-12345)
                && f01.to_string() == "0.1"
                && Decimal::try_from_f64(f64::NAN).is_none()
                && Decimal::try_from_f64(f64::INFINITY).is_none()
                && (d125.to_f64() - 12.5).abs() < 1e-12
        }
        _ => false,
    };
    check(
        round_modes_ok && conv_ok,
        "System::Decimal MidpointRounding 全5モード / floor・ceil・trunc・fract / 数値変換",
    );

    // 9. 文字列パース・フォーマット往復と DecimalParseError
    let parse_format_ok = match (
        Decimal::try_parse("12.50"),
        Decimal::try_parse("0.005"),
        Decimal::try_parse("-0.00"),
        Decimal::try_parse(".5"),
        Decimal::try_parse("100."),
        Decimal::try_parse("1.25e-3"),
        Decimal::try_parse("1e-100"),
        "12345678901234567890123456789".parse::<Decimal>(),
    ) {
        (Some(p1), Some(p2), Some(p3), Some(p4), Some(p5), Some(p6), Some(p7), Ok(p8)) => {
            p1.scale() == 2
                && p1.to_string() == "12.50"
                && p2.to_string() == "0.005"
                && p3.scale() == 2
                && p3.to_string() == "0.00"
                && !p3.is_negative()
                && p4.to_string() == "0.5"
                && p5.to_string() == "100"
                && p6.to_string() == "0.00125"
                && p7 == Decimal::ZERO
                && p7.to_string() == "0"
                && p8.to_string() == "12345678901234567890123456789"
        }
        _ => false,
    };
    let parse_err_ok = Decimal::parse("  ") == Err(DecimalParseError::Empty)
        && Decimal::parse("abc") == Err(DecimalParseError::InvalidFormat)
        && Decimal::parse("79228162514264337593543950336") == Err(DecimalParseError::Overflow);
    check(
        parse_format_ok && parse_err_ok,
        "System::Decimal 文字列パース / 固定小数点フォーマット / DecimalParseError",
    );

    // 10. JSON シリアライズ / デシリアライズ往復（文字列・数値双方受理）
    let json_ok = match (
        Decimal::try_parse("12345678901234567890.123456789"),
        Decimal::try_parse("12.50"),
    ) {
        (Some(big), Some(d1250)) => {
            let ser_big = JsonSerializer::serialize(&big);
            let de_big = match &ser_big {
                Ok(s) => JsonSerializer::deserialize::<Decimal>(s),
                Err(_) => Err(dotrs_core::System::Text::Json::JsonError::invalid_value(
                    "serialize failed",
                )),
            };
            let ser_1250 = JsonSerializer::serialize(&d1250);
            let de_1250 = match &ser_1250 {
                Ok(s) => JsonSerializer::deserialize::<Decimal>(s),
                Err(_) => Err(dotrs_core::System::Text::Json::JsonError::invalid_value(
                    "serialize failed",
                )),
            };
            let from_num_f = JsonSerializer::deserialize::<Decimal>("19.99");
            let from_num_u = JsonSerializer::deserialize::<Decimal>("18446744073709551615");
            let val_obj = dotrs::json!({ "price": d1250 });

            ser_big.as_deref() == Ok("\"12345678901234567890.123456789\"")
                && de_big == Ok(big)
                && ser_1250.as_deref() == Ok("\"12.50\"")
                && de_1250.is_ok_and(|v| v.scale() == 2 && v.to_string() == "12.50")
                && match Decimal::new(1999, 2) {
                    Some(expected) => from_num_f == Ok(expected),
                    None => false,
                }
                && from_num_u == Ok(Decimal::from_u64(u64::MAX))
                && val_obj.get("price") == Some(&JsonValue::from(d1250))
        }
        _ => false,
    };
    check(
        json_ok,
        "System::Decimal JSON 往復 (29桁精度保護・JSON Number デシリアライズ)",
    );

    // 11. dotrs::System::Decimal / DecimalParseError / dotrs::prelude::Decimal 再公開確認
    let prelude_val: dotrs::prelude::Decimal = dotrs::System::Decimal::ONE;
    let err_reexport: dotrs::System::DecimalParseError = DecimalParseError::InvalidFormat;
    check(
        prelude_val == Decimal::ONE && err_reexport == DecimalParseError::InvalidFormat,
        "dotrs::System::Decimal / DecimalParseError / dotrs::prelude::Decimal 再公開",
    );

    // 12. スケール付きゼロ (0.00) の trunc/floor/ceil/fract および加算スケール保持確認
    let zero_scaled_ok = match (
        Decimal::try_parse("0.00"),
        Decimal::try_parse("1"),
    ) {
        (Some(z00), Some(one)) => {
            let t = z00.trunc();
            let f = z00.floor();
            let c = z00.ceil();
            let fr = z00.fract();
            let sum = one.checked_add(z00);
            t.scale() == 0
                && t.to_string() == "0"
                && t.to_bits() == [0, 0, 0, 0]
                && f.scale() == 0
                && f.to_string() == "0"
                && f.to_bits() == [0, 0, 0, 0]
                && c.scale() == 0
                && c.to_string() == "0"
                && c.to_bits() == [0, 0, 0, 0]
                && fr.scale() == 2
                && fr.to_string() == "0.00"
                && fr.to_bits() == [0, 0, 0, 2 << 16]
                && sum.is_some_and(|v| v.scale() == 2 && v.to_string() == "1.00")
        }
        _ => false,
    };
    check(
        zero_scaled_ok,
        "System::Decimal スケール付きゼロ (0.00) の trunc/floor/ceil/fract スケール整合",
    );
}
