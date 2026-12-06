use alloc::string::ToString;
use dotrs_core::System::Console;
use dotrs_core::System::Diagnostics::Stopwatch;
use dotrs_core::System::Threading::{CancellationToken, CancellationTokenSource, Task, block_on};
use dotrs_core::System::{Guid, Random, TimeSpan, UtcDateTime};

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
}
