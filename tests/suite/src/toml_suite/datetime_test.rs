use alloc::string::String;
use dotrs::System::Text::Toml::*;
use dotrs::System::{DateOnly, JstDateTime, OffsetDateTime, TimeOnly, UtcDateTime};

use super::TestHarness;

pub(crate) fn run(h: &mut TestHarness) {
    test_datetime_variants_and_separators(h);
    test_calendar_and_time_validation(h);
    test_leap_second_and_nanos_truncation(h);
    test_dotrs_bidirectional_conversion(h);
}

fn test_datetime_variants_and_separators(h: &mut TestHarness) {
    let input = concat!(
        "odt1 = 1979-05-27T07:32:00Z\n",
        "odt2 = 1979-05-27t07:32:00z\n",
        "odt3 = 1979-05-27 07:32:00+09:00\n",
        "odt4 = 1979-05-27T00:32:00.999999-07:00\n",
        "ldt = 1979-05-27T07:32:00\n",
        "ld = 1979-05-27\n",
        "lt = 07:32:00.123\n",
    );
    let ok = match parse(input) {
        Ok(t) => {
            t.get("odt1")
                .and_then(TomlValue::as_datetime)
                .is_some_and(|d| {
                    matches!(
                        d,
                        TomlDateTime::OffsetDateTime {
                            offset: TomlOffset::Z,
                            ..
                        }
                    )
                })
                && t.get("odt2")
                    .and_then(TomlValue::as_datetime)
                    .is_some_and(|d| {
                        matches!(
                            d,
                            TomlDateTime::OffsetDateTime {
                                offset: TomlOffset::Z,
                                ..
                            }
                        )
                    })
                && t.get("odt3")
                    .and_then(TomlValue::as_datetime)
                    .is_some_and(|d| {
                        matches!(
                            d,
                            TomlDateTime::OffsetDateTime {
                                offset: TomlOffset::Custom { minutes: 540 },
                                ..
                            }
                        )
                    })
                && t.get("odt4")
                    .and_then(TomlValue::as_datetime)
                    .is_some_and(|d| {
                        matches!(
                            d,
                            TomlDateTime::OffsetDateTime {
                                offset: TomlOffset::Custom { minutes: -420 },
                                ..
                            }
                        )
                    })
                && t.get("ldt")
                    .and_then(TomlValue::as_datetime)
                    .is_some_and(|d| matches!(d, TomlDateTime::LocalDateTime { .. }))
                && t.get("ld")
                    .and_then(TomlValue::as_datetime)
                    .is_some_and(|d| matches!(d, TomlDateTime::LocalDate(_)))
                && t.get("lt")
                    .and_then(TomlValue::as_datetime)
                    .is_some_and(|d| matches!(d, TomlDateTime::LocalTime(_)))
        }
        Err(_) => false,
    };
    h.check(ok, "RFC 3339 日時 4 種・小文字 t/z・単一半角スペース区切り");

    h.check_err(
        &parse("bad = 1979-05-27  07:32:00Z\n"),
        "日付と時刻の 2 連続半角スペース区切り拒否",
    );
}

fn test_calendar_and_time_validation(h: &mut TestHarness) {
    h.check(
        parse("d = 2000-02-29\n").is_ok(),
        "グレゴリオ暦閏年 2000-02-29 受理",
    );
    h.check_err_kind(
        &parse("d = 1900-02-29\n"),
        TomlErrorKind::InvalidDateTime,
        "グレゴリオ暦非閏年 1900-02-29 拒否",
    );
    h.check_err_kind(
        &parse("d = 2026-02-29\n"),
        TomlErrorKind::InvalidDateTime,
        "グレゴリオ暦非閏年 2026-02-29 拒否",
    );
    h.check_err_kind(
        &parse("d = 2026-04-31\n"),
        TomlErrorKind::InvalidDateTime,
        "月末日超過 2026-04-31 拒否",
    );
    h.check_err_kind(
        &parse("t = 24:00:00\n"),
        TomlErrorKind::InvalidDateTime,
        "時刻 24:00:00 拒否",
    );
    h.check_err_kind(
        &parse("dt = 2026-01-01T12:00:00+24:00\n"),
        TomlErrorKind::InvalidDateTime,
        "オフセット時超過 +24:00 拒否",
    );
    h.check_err_kind(
        &parse("dt = 2026-01-01T12:00:00-05:60\n"),
        TomlErrorKind::InvalidDateTime,
        "オフセット分超過 -05:60 拒否",
    );
}

fn test_leap_second_and_nanos_truncation(h: &mut TestHarness) {
    let leap_input = "dt = 2016-12-31T23:59:60Z\n";
    let allow_ok = match parse_with(
        leap_input,
        &ParseOptions::default().with_leap_second_policy(LeapSecondPolicy::Allow),
    ) {
        Ok(t) => match t.get("dt").and_then(TomlValue::as_datetime) {
            Some(dt @ TomlDateTime::OffsetDateTime { time, .. }) => {
                time.second == 60
                    && dt.to_offset_date_time().is_err()
                    && dt
                        .to_offset_date_time_clamped_leap()
                        .is_ok_and(|o| o.second() == 59)
            }
            _ => false,
        },
        Err(_) => false,
    };
    h.check(
        allow_ok,
        "閏秒 :60 の Allow 保持・厳密変換エラー・59 秒丸め変換",
    );

    let clamp_ok = parse_with(
        leap_input,
        &ParseOptions::default().with_leap_second_policy(LeapSecondPolicy::ClampTo59),
    )
    .ok()
    .and_then(|t| t.get("dt").and_then(TomlValue::as_datetime).copied())
    .is_some_and(|dt| matches!(dt, TomlDateTime::OffsetDateTime { time, .. } if time.second == 59));
    h.check(clamp_ok, "閏秒 :60 の ClampTo59 パース丸め");

    h.check_err_kind(
        &parse_with(
            leap_input,
            &ParseOptions::default().with_leap_second_policy(LeapSecondPolicy::Reject),
        ),
        TomlErrorKind::InvalidDateTime,
        "閏秒 :60 の Reject 拒否",
    );

    // 12 桁小数秒がオーバーフローせず先頭 9 桁ナノ秒へ切り捨てられること
    let frac_ok = parse("t = 12:34:56.123456789987\n")
        .ok()
        .and_then(|t| t.get("t").and_then(TomlValue::as_datetime).copied())
        .is_some_and(|dt| match dt {
            TomlDateTime::LocalTime(tm) => tm.nanosecond == 123_456_789,
            _ => false,
        });
    h.check(frac_ok, "12 桁小数秒のナノ秒 9 桁安全切り捨て");
}

fn test_dotrs_bidirectional_conversion(h: &mut TestHarness) {
    let odt = OffsetDateTime::from_ymd_hms_nano_offset(2026, 12, 21, 9, 15, 30, 123_456_789, 540);
    let utc = UtcDateTime::from_ymd_hms_nano(2026, 12, 21, 0, 15, 30, 123_456_789);
    let jst = JstDateTime::from_ymd_hms_nano(2026, 12, 21, 9, 15, 30, 987_654_321);
    let date = DateOnly::from_ymd(2026, 12, 21);
    let time = TimeOnly::from_hms_nano(14, 15, 16, 250_000_000);

    let ok = match (odt, utc, jst, date, time) {
        (Some(o), Some(u), Some(j), Some(d), Some(tm)) => {
            let o_back = OffsetDateTime::try_from(TomlDateTime::from(o))
                .map(|x| x.exact_eq(&o))
                .unwrap_or(false);
            let u_back = UtcDateTime::try_from(TomlDateTime::from(u))
                .map(|x| x == u)
                .unwrap_or(false);
            let j_back = JstDateTime::try_from(TomlDateTime::from(j))
                .map(|x| x == j)
                .unwrap_or(false);
            let d_back = DateOnly::try_from(TomlDateTime::from(d))
                .map(|x| x == d)
                .unwrap_or(false);
            let t_back = TimeOnly::try_from(TomlDateTime::from(tm))
                .map(|x| x == tm)
                .unwrap_or(false);
            let s_roundtrip = TomlDateTime::from(o).to_rfc3339()
                == String::from("2026-12-21T09:15:30.123456789+09:00");
            o_back && u_back && j_back && d_back && t_back && s_roundtrip
        }
        _ => false,
    };
    h.check(
        ok,
        "dotrs 日時型 5 種 (OffsetDateTime/UtcDateTime/JstDateTime/DateOnly/TimeOnly) 双方向往復",
    );
}
