use alloc::format;
use alloc::string::String;
use core::fmt;
use core::ops::{Add, Sub};

use super::{
    DateOnly, DayOfWeek, JstDateTime, NANOS_PER_MILLI, NANOS_PER_SEC, OffsetDateTime, TimeOnly,
    TimeSpan, day_of_year_from_ymd, is_leap_year, local_utc_offset_minutes,
    parse_iso_datetime_prefix, parse_u32_digits, unix_secs_to_ymd_hms, ymd_hms_to_unix_nanos,
};

/// タイムゾーン混在バグを排した UTC 専用の絶対時刻型
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcDateTime {
    unix_nanos: i128,
}

impl UtcDateTime {
    pub const UNIX_EPOCH: Self = Self { unix_nanos: 0 };

    /// OS から現在の UTC 時刻を取得します。
    pub fn now() -> Self {
        Self {
            unix_nanos: dotrs_pal::utc_now_nanos(),
        }
    }

    pub const fn from_unix_secs(secs: i64) -> Self {
        Self {
            unix_nanos: (secs as i128) * NANOS_PER_SEC,
        }
    }

    pub const fn from_unix_millis(millis: i64) -> Self {
        Self {
            unix_nanos: (millis as i128) * NANOS_PER_MILLI,
        }
    }

    pub const fn from_unix_nanos(nanos: i128) -> Self {
        Self { unix_nanos: nanos }
    }

    pub fn from_ymd_hms(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Option<Self> {
        Self::from_ymd_hms_nano(year, month, day, hour, minute, second, 0)
    }

    pub fn from_ymd_hms_nano(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        nano: u32,
    ) -> Option<Self> {
        let unix_nanos = ymd_hms_to_unix_nanos(year, month, day, hour, minute, second, nano)?;
        Some(Self { unix_nanos })
    }

    pub const fn unix_secs(&self) -> i64 {
        self.unix_nanos.div_euclid(NANOS_PER_SEC) as i64
    }

    pub const fn unix_millis(&self) -> i64 {
        self.unix_nanos.div_euclid(NANOS_PER_MILLI) as i64
    }

    pub const fn unix_nanos(&self) -> i128 {
        self.unix_nanos
    }

    pub const fn subsec_nanos(&self) -> u32 {
        self.unix_nanos.rem_euclid(NANOS_PER_SEC) as u32
    }

    pub const fn subsec_millis(&self) -> u16 {
        (self.subsec_nanos() / 1_000_000) as u16
    }

    /// (年, 月, 日, 時, 分, 秒) に分解して返します。
    pub fn to_ymd_hms(&self) -> (i32, u8, u8, u8, u8, u8) {
        unix_secs_to_ymd_hms(self.unix_secs())
    }

    pub fn year(&self) -> i32 {
        self.to_ymd_hms().0
    }

    pub fn month(&self) -> u8 {
        self.to_ymd_hms().1
    }

    pub fn day(&self) -> u8 {
        self.to_ymd_hms().2
    }

    pub fn hour(&self) -> u8 {
        self.to_ymd_hms().3
    }

    pub fn minute(&self) -> u8 {
        self.to_ymd_hms().4
    }

    pub fn second(&self) -> u8 {
        self.to_ymd_hms().5
    }

    pub fn day_of_week(&self) -> DayOfWeek {
        DayOfWeek::from_epoch_days(self.unix_secs().div_euclid(86_400))
    }

    pub fn day_of_year(&self) -> u16 {
        let (year, month, day, _, _, _) = self.to_ymd_hms();
        day_of_year_from_ymd(year, month, day)
    }

    pub fn date(&self) -> DateOnly {
        DateOnly::from_epoch_days_clamped(self.unix_secs().div_euclid(86_400))
    }

    pub fn time(&self) -> TimeOnly {
        let sec_of_day = self.unix_secs().rem_euclid(86_400) as u64;
        TimeOnly::from_day_nanos_clamped(sec_of_day * 1_000_000_000 + (self.subsec_nanos() as u64))
    }

    pub const fn to_jst(self) -> JstDateTime {
        JstDateTime::from_utc(self)
    }

    pub const fn to_offset(self, offset_minutes: i16) -> Option<OffsetDateTime> {
        OffsetDateTime::from_utc(self, offset_minutes)
    }

    pub fn to_local(self) -> OffsetDateTime {
        OffsetDateTime::from_utc_clamped(self, local_utc_offset_minutes())
    }

    pub fn add_days(self, days: i64) -> Self {
        self + TimeSpan::from_days(days)
    }

    pub fn add_hours(self, hours: i64) -> Self {
        self + TimeSpan::from_hours(hours)
    }

    pub fn add_minutes(self, minutes: i64) -> Self {
        self + TimeSpan::from_minutes(minutes)
    }

    pub fn add_secs(self, secs: i64) -> Self {
        self + TimeSpan::from_secs(secs)
    }

    pub fn add_millis(self, millis: i64) -> Self {
        self + TimeSpan::from_millis(millis)
    }

    /// ISO 8601 / RFC 3339 (UTC) 形式の文字列を生成します（例: "2026-12-01T10:40:30Z"）。
    pub fn to_iso8601(&self) -> String {
        format!("{self}")
    }

    /// UTC 末尾 'Z' の ISO 8601 文字列をパースします。
    pub fn parse_iso8601(text: &str) -> Option<Self> {
        let (year, month, day, hour, minute, second, nano, rest) =
            parse_iso_datetime_prefix(text.as_bytes())?;
        if !matches!(rest, [b'Z' | b'z']) {
            return None;
        }
        Self::from_ymd_hms_nano(year, month, day, hour, minute, second, nano)
    }

    /// RFC 9110 / RFC 1123 HTTP-date 文字列（例: `"Tue, 01 Dec 2026 10:40:30 GMT"`）を生成します。
    pub fn to_http_date(&self) -> String {
        let (year, month, day, hour, minute, second) = self.to_ymd_hms();
        let wday = match self.day_of_week() {
            DayOfWeek::Sunday => "Sun",
            DayOfWeek::Monday => "Mon",
            DayOfWeek::Tuesday => "Tue",
            DayOfWeek::Wednesday => "Wed",
            DayOfWeek::Thursday => "Thu",
            DayOfWeek::Friday => "Fri",
            DayOfWeek::Saturday => "Sat",
        };
        let mon = match month {
            1 => "Jan",
            2 => "Feb",
            3 => "Mar",
            4 => "Apr",
            5 => "May",
            6 => "Jun",
            7 => "Jul",
            8 => "Aug",
            9 => "Sep",
            10 => "Oct",
            11 => "Nov",
            12 => "Dec",
            _ => "Jan",
        };
        format!("{wday}, {day:02} {mon} {year:04} {hour:02}:{minute:02}:{second:02} GMT")
    }

    /// IMF-fixdate (RFC 1123) 形式の HTTP-date をパースします。
    pub fn parse_http_date(text: &str) -> Option<Self> {
        let bytes = text.trim().as_bytes();
        if bytes.len() != 29 {
            return None;
        }
        if bytes.get(3..5) != Some(b", ")
            || bytes.get(7) != Some(&b' ')
            || bytes.get(11) != Some(&b' ')
            || bytes.get(16) != Some(&b' ')
            || bytes.get(19) != Some(&b':')
            || bytes.get(22) != Some(&b':')
            || bytes.get(25..29) != Some(b" GMT")
        {
            return None;
        }

        let expected_wday = match bytes.get(0..3)? {
            b"Sun" => DayOfWeek::Sunday,
            b"Mon" => DayOfWeek::Monday,
            b"Tue" => DayOfWeek::Tuesday,
            b"Wed" => DayOfWeek::Wednesday,
            b"Thu" => DayOfWeek::Thursday,
            b"Fri" => DayOfWeek::Friday,
            b"Sat" => DayOfWeek::Saturday,
            _ => return None,
        };
        let day = parse_u32_digits(bytes.get(5..7)?)? as u8;
        let month = match bytes.get(8..11)? {
            b"Jan" => 1u8,
            b"Feb" => 2,
            b"Mar" => 3,
            b"Apr" => 4,
            b"May" => 5,
            b"Jun" => 6,
            b"Jul" => 7,
            b"Aug" => 8,
            b"Sep" => 9,
            b"Oct" => 10,
            b"Nov" => 11,
            b"Dec" => 12,
            _ => return None,
        };
        let year = parse_u32_digits(bytes.get(12..16)?)? as i32;
        let hour = parse_u32_digits(bytes.get(17..19)?)? as u8;
        let minute = parse_u32_digits(bytes.get(20..22)?)? as u8;
        let second = parse_u32_digits(bytes.get(23..25)?)? as u8;

        let dt = Self::from_ymd_hms(year, month, day, hour, minute, second)?;
        if dt.day_of_week() != expected_wday {
            return None;
        }
        Some(dt)
    }

    pub const fn is_leap_year(year: i32) -> bool {
        is_leap_year(year)
    }
}

impl Add<TimeSpan> for UtcDateTime {
    type Output = Self;

    fn add(self, rhs: TimeSpan) -> Self::Output {
        Self {
            unix_nanos: self.unix_nanos.saturating_add(rhs.total_nanos()),
        }
    }
}

impl Sub<TimeSpan> for UtcDateTime {
    type Output = Self;

    fn sub(self, rhs: TimeSpan) -> Self::Output {
        Self {
            unix_nanos: self.unix_nanos.saturating_sub(rhs.total_nanos()),
        }
    }
}

impl Sub<UtcDateTime> for UtcDateTime {
    type Output = TimeSpan;

    fn sub(self, rhs: UtcDateTime) -> Self::Output {
        TimeSpan::from_nanos(self.unix_nanos.saturating_sub(rhs.unix_nanos))
    }
}

impl fmt::Display for UtcDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (year, month, day, hour, minute, second) = self.to_ymd_hms();
        let nanos = self.subsec_nanos();
        if nanos == 0 {
            write!(
                f,
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
            )
        } else if nanos.is_multiple_of(1_000_000) {
            let millis = nanos / 1_000_000;
            write!(
                f,
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
            )
        } else {
            write!(
                f,
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z"
            )
        }
    }
}
