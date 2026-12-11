use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use dotrs_core::System::Collections::HashSet;
use dotrs_core::System::Console;
use dotrs_core::System::Diagnostics::Stopwatch;
use dotrs_core::System::Threading::{CancellationToken, CancellationTokenSource, Task, block_on};
use dotrs_core::System::{
    Convert, ConvertError, DateOnly, DayOfWeek, Guid, JstDateTime, Math, MathF, MidpointRounding,
    OffsetDateTime, Random, SemVer, TimeOnly, TimeSpan, UtcDateTime, Version, VersionParseError,
    local_utc_offset, local_utc_offset_minutes,
};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

pub fn run_step3a() {
    // 1. TimeSpan の加減算・負数・文字列フォーマット検証
    let ts = TimeSpan::from_hours(1)
        + TimeSpan::from_minutes(2)
        + TimeSpan::from_secs(3)
        + TimeSpan::from_millis(456);
    let neg_ts = TimeSpan::from_millis(-1500);
    check(
        ts.total_millis() == 3_723_456
            && ts.to_string() == "01:02:03.456"
            && neg_ts.is_negative()
            && neg_ts.to_string() == "-00:00:01.500"
            && neg_ts.to_duration().is_none()
            && ts.to_duration().is_some(),
        "System::TimeSpan (加減算 / 表示形式 / Duration変換)",
    );

    // 2. UtcDateTime の暦計算・うるう年・ISO 8601・現在時刻検証
    let dt = UtcDateTime::from_ymd_hms(2026, 12, 1, 10, 40, 30).unwrap();
    let parsed = UtcDateTime::parse_iso8601("2026-12-01T10:40:30.250Z").unwrap();
    let leap_ok = UtcDateTime::from_ymd_hms(2024, 2, 29, 0, 0, 0).is_some();
    let leap_ng = UtcDateTime::from_ymd_hms(2026, 2, 29, 0, 0, 0).is_none();
    let pre_epoch = UtcDateTime::from_ymd_hms(1969, 12, 31, 23, 59, 59).unwrap();
    let now = UtcDateTime::now();
    check(
        dt.to_iso8601() == "2026-12-01T10:40:30Z"
            && parsed.subsec_millis() == 250
            && (dt.add_days(1) - dt) == TimeSpan::from_hours(24)
            && leap_ok
            && leap_ng
            && pre_epoch.unix_secs() == -1
            && pre_epoch.to_iso8601() == "1969-12-31T23:59:59Z"
            && now.year() >= 2026,
        "System::UtcDateTime (UTC現在時刻 / うるう年 / ISO8601変換)",
    );

    // 3. Guid (UUID v4) の生成・一意性・パース検証
    let g1 = Guid::create().unwrap();
    let g2 = Guid::create().unwrap();
    let g1_str = g1.to_string();
    let roundtrip = Guid::try_parse(&g1_str);
    let compact = Guid::try_parse("00112233445566778899aabbccddeeff");
    check(
        !g1.is_empty()
            && g1 != g2
            && g1_str.len() == 36
            && g1_str.as_bytes()[14] == b'4'
            && roundtrip == Some(g1)
            && compact.is_some(),
        "System::Guid (OS暗号乱数 UUID v4 生成 / パース)",
    );

    // 4. Random の OS 乱数初期化・シード再現性・範囲指定・境界安全契約・暗号乱数バイト埋め検証
    let mut os_rng = Random::new();
    let _ = os_rng.next_u64();
    let mut rng1 = Random::from_seed(20261201);
    let mut rng2 = Random::from_seed(20261201);
    let same_seq = rng1.next_u64() == rng2.next_u64() && rng1.next_u64() == rng2.next_u64();
    let mut in_range = true;
    for _ in 0..100 {
        let v = rng1.next_i32(10, 20);
        let f = rng1.next_f64();
        if !(10..20).contains(&v) || !(0.0..1.0).contains(&f) {
            in_range = false;
        }
    }
    let panic_free_bounds = rng1.try_next_i64(10, 10).is_none()
        && rng1.try_next_i32(10, 10).is_none()
        && rng1.next_i64(10, 5) == 10
        && rng1.next_i32(10, 5) == 10;
    let mut buf = [0u8; 20];
    rng1.fill_bytes(&mut buf);
    let mut secure_buf = [0u8; 32];
    let secure_ok = Random::fill_secure_bytes(&mut secure_buf) && secure_buf != [0u8; 32];
    check(
        same_seq && in_range && panic_free_bounds && buf != [0u8; 20] && secure_ok,
        "System::Random (Xoshiro256** / 範囲乱数 / 境界無パニック / 暗号乱数)",
    );

    // 5. Stopwatch の計測・停止・リセット検証
    let mut sw = Stopwatch::start_new();
    dotrs_pal::sleep_ms(15);
    sw.stop();
    let stopped_ns = sw.elapsed_nanos();
    dotrs_pal::sleep_ms(5);
    let still_stopped_ns = sw.elapsed_nanos();
    sw.reset();
    check(
        stopped_ns >= 10_000_000 && stopped_ns == still_stopped_ns && sw.elapsed_nanos() == 0,
        "System::Diagnostics::Stopwatch (高精度計測 / 停止・リセット)",
    );

    // 6. System::Threading 再公開の検証
    let _cts_type: Option<CancellationTokenSource> = None;
    let _tok_type: Option<CancellationToken> = None;
    let computed = block_on(async { Task::run(|| 21 * 2).await });
    check(
        computed == 42,
        "System::Threading 再公開 (block_on / Task / CancellationToken)",
    );

    run_step8_01();
}

fn same_f64_bits(a: f64, b: f64) -> bool {
    a.to_bits() == b.to_bits()
}

fn same_f32_bits(a: f32, b: f32) -> bool {
    a.to_bits() == b.to_bits()
}

fn run_step8_01() {
    // 1. Math (f64) 基本演算・丸め・二重丸め境界・平方根検証
    const CONST_SQRT_2: f64 = Math::sqrt(2.0);
    const CONST_ROUND: f64 = Math::round(2.5);
    let neg_zero = -0.0_f64;
    let pos_zero = 0.0_f64;
    let just_below_half = f64::from_bits(0x3FDF_FFFF_FFFF_FFFF); // 0.49999999999999994
    let neg_just_below_half = f64::from_bits(0xBFDF_FFFF_FFFF_FFFF);
    let subnormal = 1.0e-310_f64;
    let min_subnormal = f64::from_bits(1);
    let sqrt_min_subnormal_expected = f64::from_bits(486u64 << 52);

    let math_basic_ok = (Math::PI - core::f64::consts::PI).abs() == 0.0
        && (Math::E - core::f64::consts::E).abs() == 0.0
        && (Math::TAU - core::f64::consts::TAU).abs() == 0.0
        && (Math::LN_2 - core::f64::consts::LN_2).abs() == 0.0
        && (Math::LN_10 - core::f64::consts::LN_10).abs() == 0.0
        && same_f64_bits(CONST_SQRT_2, Math::SQRT_2)
        && same_f64_bits(CONST_ROUND, 2.0)
        && same_f64_bits(Math::abs(-3.5), 3.5)
        && same_f64_bits(Math::abs(neg_zero), pos_zero)
        && same_f64_bits(Math::copysign(3.0, neg_zero), -3.0)
        && same_f64_bits(Math::copysign(-3.0, pos_zero), 3.0)
        && same_f64_bits(Math::signum(neg_zero), -1.0)
        && same_f64_bits(Math::signum(pos_zero), 1.0)
        && Math::signum(f64::NAN).is_nan();

    let math_floor_ceil_trunc_ok = same_f64_bits(Math::floor(2.9), 2.0)
        && same_f64_bits(Math::floor(-2.1), -3.0)
        && same_f64_bits(Math::floor(neg_zero), neg_zero)
        && Math::floor(f64::NAN).is_nan()
        && same_f64_bits(Math::floor(f64::INFINITY), f64::INFINITY)
        && same_f64_bits(Math::ceil(2.1), 3.0)
        && same_f64_bits(Math::ceil(-0.5), neg_zero)
        && same_f64_bits(Math::ceil(neg_zero), neg_zero)
        && Math::ceil(f64::NAN).is_nan()
        && same_f64_bits(Math::ceil(f64::NEG_INFINITY), f64::NEG_INFINITY)
        && same_f64_bits(Math::trunc(2.9), 2.0)
        && same_f64_bits(Math::trunc(-2.9), -2.0)
        && same_f64_bits(Math::trunc(-0.5), neg_zero)
        && (Math::fract(3.25) - 0.25).abs() < 1e-15
        && (Math::fract(-3.25) + 0.25).abs() < 1e-15
        && Math::fract(f64::INFINITY).is_nan()
        && Math::fract(f64::NAN).is_nan();

    let math_round_ok = same_f64_bits(Math::round(0.5), 0.0)
        && same_f64_bits(Math::round(-0.5), neg_zero)
        && same_f64_bits(Math::round(1.5), 2.0)
        && same_f64_bits(Math::round(-1.5), -2.0)
        && same_f64_bits(Math::round(2.5), 2.0)
        && same_f64_bits(Math::round(-2.5), -2.0)
        && same_f64_bits(Math::round(3.5), 4.0)
        && same_f64_bits(Math::round(just_below_half), 0.0)
        && same_f64_bits(Math::round(neg_just_below_half), neg_zero)
        && same_f64_bits(Math::round_away_from_zero(0.5), 1.0)
        && same_f64_bits(Math::round_away_from_zero(-0.5), -1.0)
        && same_f64_bits(Math::round_away_from_zero(2.5), 3.0)
        && same_f64_bits(Math::round_away_from_zero(-2.5), -3.0)
        && same_f64_bits(Math::round_away_from_zero(just_below_half), 0.0)
        && same_f64_bits(Math::round_with_mode(2.5, MidpointRounding::ToZero), 2.0)
        && same_f64_bits(
            Math::round_with_mode(-2.5, MidpointRounding::ToNegativeInfinity),
            -3.0,
        )
        && same_f64_bits(
            Math::round_with_mode(2.1, MidpointRounding::ToPositiveInfinity),
            3.0,
        );

    let sq_sub = Math::sqrt(subnormal);
    let math_sqrt_ok = same_f64_bits(Math::sqrt(0.0), 0.0)
        && same_f64_bits(Math::sqrt(neg_zero), neg_zero)
        && same_f64_bits(Math::sqrt(2.0), Math::SQRT_2)
        && same_f64_bits(Math::sqrt(9.0), 3.0)
        && Math::sqrt(-1.0).is_nan()
        && same_f64_bits(Math::sqrt(f64::INFINITY), f64::INFINITY)
        && Math::sqrt(f64::NAN).is_nan()
        && (sq_sub * sq_sub - subnormal).abs() <= subnormal * 1e-15
        && same_f64_bits(Math::sqrt(min_subnormal), sqrt_min_subnormal_expected);

    check(
        math_basic_ok && math_floor_ceil_trunc_ok && math_round_ok && math_sqrt_ok,
        "System::Math / MidpointRounding (基本演算 / 5種丸め / 二重丸め防止 / 0.5ULP sqrt)",
    );

    // 2. MathF (f32) 基本演算・丸め・平方根検証
    let neg_zero_f32 = -0.0_f32;
    let just_below_half_f32 = f32::from_bits(0x3EFF_FFFF); // 0.49999997f32
    let min_subnormal_f32 = f32::from_bits(1);
    let mathf_ok = (MathF::PI - core::f32::consts::PI).abs() == 0.0
        && same_f32_bits(MathF::floor(-1.25), -2.0)
        && same_f32_bits(MathF::ceil(-0.5), neg_zero_f32)
        && same_f32_bits(MathF::trunc(-0.5), neg_zero_f32)
        && same_f32_bits(MathF::round(2.5), 2.0)
        && same_f32_bits(MathF::round(just_below_half_f32), 0.0)
        && same_f32_bits(MathF::round_away_from_zero(-2.5), -3.0)
        && same_f32_bits(
            MathF::round_with_mode(2.5, MidpointRounding::AwayFromZero),
            3.0,
        )
        && same_f32_bits(MathF::sqrt(0.0), 0.0)
        && same_f32_bits(MathF::sqrt(neg_zero_f32), neg_zero_f32)
        && same_f32_bits(MathF::sqrt(2.0), MathF::SQRT_2)
        && MathF::sqrt(-1.0).is_nan()
        && MathF::sqrt(min_subnormal_f32) > 0.0;

    check(
        mathf_ok,
        "System::MathF (f32 丸め / 二重丸め防止 / sqrt / 非正規化数)",
    );

    // 3. Version パース・比較・表示検証
    let v_1_2 = Version::try_parse("1.2");
    let v_1_2_0 = Version::try_parse("1.2.0");
    let v_1_2_0_0 = Version::try_parse(" 1.2.0.0 ");
    let v_1_2_0_1 = Version::try_parse("1.2.0.1");
    let v_1_2_1 = Version::try_parse("1.2.1");
    let version_order_ok = match (v_1_2, v_1_2_0, v_1_2_0_0, v_1_2_0_1, v_1_2_1) {
        (Some(a), Some(b), Some(c), Some(d), Some(e)) => {
            a < b
                && b < c
                && c < d
                && d < e
                && a.to_string() == "1.2"
                && b.to_string() == "1.2.0"
                && c.to_string() == "1.2.0.0"
                && a == Version::new(1, 2)
                && b == Version::with_build(1, 2, 0)
                && d == Version::with_revision(1, 2, 0, 1)
        }
        _ => false,
    };
    let version_err_ok = "".parse::<Version>() == Err(VersionParseError::Empty)
        && "1".parse::<Version>() == Err(VersionParseError::InvalidComponentCount)
        && "1.2.3.4.5".parse::<Version>() == Err(VersionParseError::InvalidComponentCount)
        && "1.+2".parse::<Version>() == Err(VersionParseError::InvalidNumber)
        && Version::try_parse("1.2.a").is_none();

    check(
        version_order_ok && version_err_ok,
        "System::Version (2〜4要素パース / 順序比較 / エラー分類)",
    );

    // 4. SemVer (SemVer 2.0.0) パース・先行ゼロ拒否・優先順位・ビルドメタデータ・互換判定
    let sv_invalid_ok = SemVer::try_parse("01.0.0").is_none()
        && SemVer::try_parse("1.01.0").is_none()
        && SemVer::try_parse("1.0.01").is_none()
        && SemVer::try_parse("1.0.0-01").is_none()
        && SemVer::try_parse("1.0.0-").is_none()
        && SemVer::try_parse("1.0.0+").is_none()
        && SemVer::try_parse("1.0").is_none()
        && "".parse::<SemVer>() == Err(VersionParseError::Empty);

    let sv_1 = SemVer::try_parse("1.0.0-1");
    let sv_alpha = SemVer::try_parse("1.0.0-alpha");
    let sv_alpha_1 = SemVer::try_parse("1.0.0-alpha.1");
    let sv_alpha_beta = SemVer::try_parse("1.0.0-alpha.beta");
    let sv_beta = SemVer::try_parse("1.0.0-beta");
    let sv_beta_2 = SemVer::try_parse("1.0.0-beta.2");
    let sv_beta_11 = SemVer::try_parse("1.0.0-beta.11");
    let sv_rel = SemVer::try_parse("1.0.0");

    let sv_order_ok = match (
        sv_1,
        sv_alpha,
        sv_alpha_1,
        sv_alpha_beta,
        sv_beta,
        sv_beta_2,
        sv_beta_11,
        sv_rel,
    ) {
        (Some(v1), Some(v2), Some(v3), Some(v4), Some(v5), Some(v6), Some(v7), Some(v8)) => {
            v1 < v2
                && v2 < v3
                && v3 < v4
                && v4 < v5
                && v5 < v6
                && v6 < v7
                && v7 < v8
                && v1.is_prerelease()
                && !v8.is_prerelease()
                && v3.pre_release() == Some("alpha.1")
        }
        _ => false,
    };

    let sv_b1 = SemVer::try_parse("1.2.3+build.001");
    let sv_b2 = SemVer::try_parse("1.2.3+build.002");
    let sv_b1_dup = SemVer::new(1, 2, 3).with_build_metadata("build.001");
    let mut sv_set = HashSet::new();
    let meta_ok = match (sv_b1, sv_b2, sv_b1_dup) {
        (Some(a), Some(b), Some(c)) => {
            let to_str_ok =
                a.to_string() == "1.2.3+build.001" && a.build_metadata() == Some("build.001");
            let eq_ok = a == b && !a.exact_eq(&b) && a.exact_eq(&c);
            sv_set.add(a);
            let hash_ok = !sv_set.add(b) && sv_set.count() == 1;
            to_str_ok && eq_ok && hash_ok
        }
        _ => false,
    };

    let compat_ok = match (
        SemVer::try_parse("1.5.0"),
        SemVer::try_parse("1.2.0"),
        SemVer::try_parse("2.0.0"),
        SemVer::try_parse("0.2.5"),
        SemVer::try_parse("0.2.0"),
        SemVer::try_parse("0.3.0"),
    ) {
        (Some(c15), Some(r12), Some(c20), Some(c025), Some(r020), Some(c030)) => {
            c15.is_compatible_with(&r12)
                && !c20.is_compatible_with(&r12)
                && c025.is_compatible_with(&r020)
                && !c030.is_compatible_with(&r020)
        }
        _ => false,
    };

    // 5. dotrs::System / dotrs::prelude 再公開確認
    let _: dotrs::prelude::MidpointRounding = MidpointRounding::ToEven;
    let prelude_ver = dotrs::prelude::Version::new(1, 0);
    let prelude_sv = dotrs::prelude::SemVer::new(1, 0, 0);
    let _math_type: Option<dotrs::System::Math> = None;
    let _mathf_type: Option<dotrs::System::MathF> = None;
    let _err_type: Option<dotrs::System::VersionParseError> = None;

    check(
        sv_invalid_ok
            && sv_order_ok
            && meta_ok
            && compat_ok
            && prelude_ver.major() == 1
            && prelude_sv.major() == 1,
        "System::SemVer / dotrs::prelude 再公開 (SemVer 2.0.0 優先順位・互換判定)",
    );

    run_step8_04();
}

fn run_step8_04() {
    // 1. TimeSpan::try_parse と単位・要素ゲッター検証
    let ts_colon = TimeSpan::try_parse("-1.02:03:04.500");
    let ts_10s = TimeSpan::try_parse("10s");
    let ts_250ms = TimeSpan::try_parse("250ms");
    let ts_2h = TimeSpan::try_parse("2h");
    let ts_micro = TimeSpan::try_parse("100µs");
    let ts_nano = TimeSpan::try_parse("00:00:01.002003004");
    let ts_parse_ok = match (ts_colon, ts_10s, ts_250ms, ts_2h, ts_micro, ts_nano) {
        (Some(c), Some(s10), Some(ms250), Some(h2), Some(us100), Some(nano)) => {
            c.days() == -1
                && c.hours() == -2
                && c.minutes() == -3
                && c.seconds() == -4
                && c.milliseconds() == -500
                && s10.total_secs() == 10
                && ms250.total_millis() == 250
                && (h2.total_hours_f64() - 2.0).abs() < 1e-12
                && (h2.total_minutes_f64() - 120.0).abs() < 1e-12
                && (TimeSpan::from_hours(12).total_days_f64() - 0.5).abs() < 1e-12
                && us100.microseconds() == 100
                && nano.seconds() == 1
                && nano.milliseconds() == 2
                && nano.microseconds() == 3
                && nano.nanoseconds() == 4
                && "01:30:00".parse::<TimeSpan>() == Ok(TimeSpan::from_minutes(90))
        }
        _ => false,
    };
    let ts_invalid_ok = TimeSpan::try_parse("").is_none()
        && TimeSpan::try_parse("10").is_none()
        && TimeSpan::try_parse("25:00:00").is_none()
        && TimeSpan::try_parse("1.5ns").is_none();

    check(
        ts_parse_ok && ts_invalid_ok,
        "System::TimeSpan::try_parse (コロン/単位記法・要素ゲッター)",
    );

    // 2. UtcDateTime::day_of_week / day_of_year / HTTP-date 往復検証
    let epoch_dow = UtcDateTime::UNIX_EPOCH.day_of_week();
    let leap_end = UtcDateTime::from_ymd_hms(2024, 12, 31, 0, 0, 0);
    let normal_end = UtcDateTime::from_ymd_hms(2025, 12, 31, 0, 0, 0);
    let http_sample = UtcDateTime::from_ymd_hms(2026, 12, 1, 10, 40, 30);
    let utc_ext_ok = match (leap_end, normal_end, http_sample) {
        (Some(le), Some(ne), Some(hs)) => {
            let http_str = hs.to_http_date();
            let http_round = UtcDateTime::parse_http_date(&http_str);
            let bad_wday = UtcDateTime::parse_http_date("Mon, 01 Dec 2026 10:40:30 GMT");
            epoch_dow == DayOfWeek::Thursday
                && DayOfWeek::Thursday.number_from_sunday() == 4
                && DayOfWeek::Sunday.iso_weekday_number() == 7
                && le.day_of_year() == 366
                && ne.day_of_year() == 365
                && http_str == "Tue, 01 Dec 2026 10:40:30 GMT"
                && http_round == Some(hs)
                && bad_wday.is_none()
        }
        _ => false,
    };
    check(
        utc_ext_ok,
        "System::UtcDateTime (DayOfWeek / day_of_year / HTTP-date 往復)",
    );

    // 3. DateOnly / TimeOnly 検証
    let d_jan_leap = DateOnly::from_ymd(2024, 1, 31);
    let d_jan_norm = DateOnly::from_ymd(2025, 1, 31);
    let d_leap_day = DateOnly::from_ymd(2024, 2, 29);
    let t_late = TimeOnly::from_hms(23, 30, 0);
    let t_early = TimeOnly::from_hms(0, 30, 0);
    let civil_ok = match (d_jan_leap, d_jan_norm, d_leap_day, t_late, t_early) {
        (Some(dl), Some(dn), Some(d29), Some(tl), Some(te)) => {
            let feb_leap = dl.add_months(1);
            let feb_norm = dn.add_months(1);
            let next_yr = d29.add_years(1);
            let (wrap_fwd, days_fwd) = tl.add_wrapping(TimeSpan::from_hours(1));
            let (wrap_bwd, days_bwd) = te.add_wrapping(TimeSpan::from_hours(-1));
            let elapsed = te.elapsed_since(tl);
            let parsed_t = TimeOnly::try_parse("09:05:06.123456789");
            let parsed_t_hm = TimeOnly::try_parse("09:05");
            let parsed_d = DateOnly::try_parse("2026-12-01");
            let jst_combined = parsed_d.and_then(|d| parsed_t_hm.map(|t| d.and_time_jst(t)));
            let utc_combined = parsed_d.and_then(|d| parsed_t_hm.map(|t| d.and_time_utc(t)));
            feb_leap == DateOnly::from_ymd(2024, 2, 29)
                && feb_norm == DateOnly::from_ymd(2025, 2, 28)
                && next_yr == DateOnly::from_ymd(2025, 2, 28)
                && Some(DateOnly::default()) == DateOnly::from_ymd(1970, 1, 1)
                && DateOnly::MIN.add_days(-1).is_none()
                && DateOnly::MAX.add_days(1).is_none()
                && wrap_fwd == te
                && days_fwd == 1
                && wrap_bwd == tl
                && days_bwd == -1
                && elapsed == TimeSpan::from_hours(1)
                && parsed_t.map(|t| t.nanosecond()) == Some(123_456_789)
                && parsed_t_hm.map(|t| (t.hour(), t.minute(), t.second())) == Some((9, 5, 0))
                && parsed_d.map(|d| d.to_iso8601()) == Some("2026-12-01".to_string())
                && jst_combined.map(|j| (j.to_utc().hour(), j.hour())) == Some((0, 9))
                && utc_combined.map(|u| (Some(u.date()), Some(u.time())))
                    == Some((parsed_d, parsed_t_hm))
        }
        _ => false,
    };
    check(
        civil_ok,
        "System::DateOnly / TimeOnly (月末クランプ / 日またぎ折り返し / ISO8601)",
    );

    // 4. JstDateTime / OffsetDateTime / local_utc_offset / prelude 再公開検証
    let utc_mid = UtcDateTime::from_ymd_hms(2026, 12, 1, 0, 0, 0);
    let jst_9 = JstDateTime::from_ymd_hms(2026, 12, 1, 9, 0, 0);
    let utc_yearend = UtcDateTime::from_ymd_hms(2026, 12, 31, 20, 0, 0);
    let jst_local = JstDateTime::parse_local_jst("2026-12-01 19:40:30");
    let odt_utc = OffsetDateTime::parse_iso8601("2026-12-01T00:00:00Z");
    let odt_jst = OffsetDateTime::parse_iso8601("2026-12-01T09:00:00+09:00");
    let odt_ny = OffsetDateTime::parse_iso8601("2026-11-30T19:00:00-0500");

    let offset_mins = local_utc_offset_minutes();
    let offset_span = local_utc_offset();
    let local_now = UtcDateTime::now().to_local();

    let tz_ok = match (
        utc_mid,
        jst_9,
        utc_yearend,
        jst_local,
        odt_utc,
        odt_jst,
        odt_ny,
    ) {
        (Some(um), Some(j9), Some(uye), Some(jl), Some(ou), Some(oj), Some(ony)) => {
            let mut set = HashSet::new();
            set.add(ou);
            let same_hash = !set.add(oj) && set.count() == 1;
            let jst_yearend = uye.to_jst();
            um.to_jst() == j9
                && j9.to_utc() == um
                && j9.to_iso8601() == "2026-12-01T09:00:00+09:00"
                && jst_yearend.year() == 2027
                && jst_yearend.month() == 1
                && jst_yearend.day() == 1
                && jst_yearend.hour() == 5
                && jl.hour() == 19
                && jl.minute() == 40
                && ou == oj
                && oj == ony
                && !ou.exact_eq(&oj)
                && ou.exact_eq(&ou)
                && same_hash
                && OffsetDateTime::parse_iso8601("2026-12-01T00:00:00+15:00").is_none()
                && (-840..=840).contains(&offset_mins)
                && offset_span == TimeSpan::from_minutes(offset_mins as i64)
                && local_now.offset_minutes() == offset_mins
        }
        _ => false,
    };

    let _prelude_dow: dotrs::prelude::DayOfWeek = DayOfWeek::Monday;
    let _prelude_date: dotrs::prelude::DateOnly = DateOnly::MIN;
    let _prelude_time: dotrs::prelude::TimeOnly = TimeOnly::MIDNIGHT;
    let _prelude_jst: dotrs::prelude::JstDateTime = JstDateTime::default();
    let _prelude_odt: dotrs::prelude::OffsetDateTime = OffsetDateTime::default();

    check(
        tz_ok,
        "System::JstDateTime / OffsetDateTime / local_utc_offset (時差変換 / 異オフセット比較)",
    );

    run_step8_05();
}

fn run_step8_05() {
    // 1. Guid::create_v7 単調増加・フォーマット・括弧パース検証
    let mut v7_list = Vec::with_capacity(50);
    let mut v7_gen_ok = true;
    for _ in 0..50 {
        match Guid::create_v7() {
            Ok(g) => v7_list.push(g),
            Err(_) => {
                v7_gen_ok = false;
                break;
            }
        }
    }
    let v7_mono_ok = v7_list.len() == 50
        && v7_list
            .iter()
            .all(|g| g.version() == 7 && g.timestamp_millis_v7().is_some())
        && v7_list.windows(2).all(|w| match w {
            [a, b] => a < b && a.to_string() < b.to_string(),
            _ => false,
        });

    let ts_utc = UtcDateTime::from_ymd_hms(2026, 12, 11, 0, 0, 0);
    let v7_ts_ok = match (
        ts_utc,
        ts_utc.and_then(|u| Guid::create_v7_with_timestamp(u).ok()),
    ) {
        (Some(u), Some(g)) => {
            g.version() == 7 && g.timestamp_millis_v7() == Some(u.unix_millis() as u64)
        }
        _ => false,
    };

    let v4_ok = match Guid::create() {
        Ok(g) => g.version() == 4 && g.timestamp_millis_v7().is_none(),
        Err(_) => false,
    };

    let guid_fmt_ok = match v7_list.first().copied() {
        Some(g) => {
            let n_str = g.to_string_n();
            let b_str = g.to_string_b();
            let p_str = format!("({g})");
            let d_str = g.to_string();
            let mismatch_1 = d_str.replace('-', "-");
            let bad_b = format!("{{{d_str})");
            let bad_p = format!("({d_str}}}");
            let bad_sq = format!("[{d_str}]");
            n_str.len() == 32
                && b_str.len() == 38
                && b_str.starts_with('{')
                && b_str.ends_with('}')
                && Guid::try_parse(&n_str) == Some(g)
                && Guid::try_parse(&b_str) == Some(g)
                && Guid::try_parse(&p_str) == Some(g)
                && d_str.parse::<Guid>() == Ok(g)
                && mismatch_1.parse::<Guid>() == Ok(g)
                && Guid::try_parse(&bad_b).is_none()
                && Guid::try_parse(&bad_p).is_none()
                && Guid::try_parse(&bad_sq).is_none()
        }
        None => false,
    };

    check(
        v7_gen_ok && v7_mono_ok && v7_ts_ok && v4_ok && guid_fmt_ok,
        "System::Guid::create_v7 (単調増加 / N・B・P 書式 / 括弧パース)",
    );

    // 2. Random 拡張メソッド検証
    let mut rng = Random::from_seed(805);
    let mut arr = [1i32, 2, 3, 4, 5, 6, 7, 8];
    rng.shuffle(&mut arr);
    let order_changed = arr != [1, 2, 3, 4, 5, 6, 7, 8];
    let mut sorted = arr;
    sorted.sort();
    let set_preserved = sorted == [1, 2, 3, 4, 5, 6, 7, 8];
    let mut empty_slice: [i32; 0] = [];
    let mut single_slice = [99i32];
    rng.shuffle(&mut empty_slice);
    rng.shuffle(&mut single_slice);

    let choose_empty_ok =
        rng.choose(&empty_slice).is_none() && rng.choose_mut(&mut empty_slice).is_none();
    let mut nums = [10i32, 20, 30];
    let choose_some_ok = rng.choose(&nums).is_some();
    if let Some(slot) = rng.choose_mut(&mut nums) {
        *slot = 99;
    }
    let choose_mut_ok = nums.contains(&99);

    let hex_lower = rng.get_hex_string(16, true);
    let hex_odd = rng.get_hex_string(15, false);
    let hex_empty = rng.get_hex_string(0, true);
    let sec_hex_ok = match Random::create_secure_hex_string(32, false) {
        Ok(s) => {
            s.len() == 32
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        }
        Err(_) => false,
    };
    let rand_str_ok = match rng.get_string(&['A', 'B'], 10) {
        Some(s) => s.len() == 10 && s.chars().all(|c| c == 'A' || c == 'B'),
        None => false,
    };
    let rand_str_edge =
        rng.get_string(&[], 5).is_none() && rng.get_string(&[], 0) == Some(String::new());

    check(
        order_changed
            && set_preserved
            && single_slice == [99]
            && choose_empty_ok
            && choose_some_ok
            && choose_mut_ok
            && hex_lower.len() == 16
            && hex_lower
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && hex_odd.len() == 15
            && hex_odd
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
            && hex_empty.is_empty()
            && sec_hex_ok
            && rand_str_ok
            && rand_str_edge,
        "System::Random 拡充 (shuffle / choose / hex / get_string)",
    );

    // 3. System::Convert (Base64 / Base64Url / Hex) 検証
    let _: fn(&[u8]) -> String = dotrs::prelude::Convert::to_base64_string;
    let _err_check: Option<dotrs::System::ConvertError> = None;

    let b64_round_ok = [
        b"".as_slice(),
        b"f".as_slice(),
        b"fo".as_slice(),
        b"foo".as_slice(),
        b"foob".as_slice(),
        b"fooba".as_slice(),
        b"foobar".as_slice(),
    ]
    .iter()
    .all(|&raw| Convert::from_base64(&Convert::to_base64_string(raw)) == Ok(raw.to_vec()));

    let b64_cases_ok = Convert::to_base64_string(b"foobar") == "Zm9vYmFy"
        && Convert::from_base64("SGVs\r\n bG8=\t ") == Ok(b"Hello".to_vec())
        && Convert::from_base64("AA==") == Ok(vec![0])
        && Convert::from_base64("AB==") == Err(ConvertError::InvalidPadding)
        && Convert::from_base64("AAB=") == Err(ConvertError::InvalidPadding)
        && Convert::from_base64("====") == Err(ConvertError::InvalidPadding)
        && Convert::from_base64("Zm9vCg=") == Err(ConvertError::InvalidLength)
        && Convert::from_base64("SGVs!G8=") == Err(ConvertError::InvalidCharacter);

    let url_raw = [0xFB_u8, 0xFF];
    let url_enc = Convert::to_base64_url_string(&url_raw);
    let url_ok = url_enc == "-_8"
        && Convert::from_base64_url(&url_enc) == Ok(url_raw.to_vec())
        && Convert::from_base64_url("-_8=") == Ok(url_raw.to_vec())
        && Convert::from_base64_url("A") == Err(ConvertError::InvalidLength)
        && Convert::from_base64_url("+/8=") == Err(ConvertError::InvalidCharacter);

    let hex_raw = [0x0A_u8, 0xFE, 0x19];
    let hex_ok = Convert::to_hex_string(&hex_raw) == "0AFE19"
        && Convert::to_hex_string_lower(&hex_raw) == "0afe19"
        && Convert::from_hex("0aFe19") == Ok(hex_raw.to_vec())
        && Convert::from_hex("") == Ok(Vec::new())
        && Convert::from_hex("0AF") == Err(ConvertError::InvalidLength)
        && Convert::from_hex("0AZ1") == Err(ConvertError::InvalidCharacter);

    check(
        b64_round_ok && b64_cases_ok && url_ok && hex_ok,
        "System::Convert (Base64 / Base64Url / Hex 変換・エラー検証)",
    );
}
