use alloc::format;
use alloc::string::String;
use core::fmt;
use core::ops::{Add, AddAssign, Neg, Sub, SubAssign};
use core::time::Duration;

/// 時間間隔を表す値型（.NET の System.TimeSpan 相当・符号付きナノ秒精度）
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeSpan {
    nanos: i128,
}

impl TimeSpan {
    pub const ZERO: Self = Self { nanos: 0 };

    pub const fn from_nanos(nanos: i128) -> Self {
        Self { nanos }
    }

    pub const fn from_micros(micros: i64) -> Self {
        Self {
            nanos: (micros as i128) * 1_000,
        }
    }

    pub const fn from_millis(millis: i64) -> Self {
        Self {
            nanos: (millis as i128) * 1_000_000,
        }
    }

    pub const fn from_secs(secs: i64) -> Self {
        Self {
            nanos: (secs as i128) * 1_000_000_000,
        }
    }

    pub const fn from_minutes(minutes: i64) -> Self {
        Self {
            nanos: (minutes as i128) * 60_000_000_000,
        }
    }

    pub const fn from_hours(hours: i64) -> Self {
        Self {
            nanos: (hours as i128) * 3_600_000_000_000,
        }
    }

    pub const fn from_days(days: i64) -> Self {
        Self {
            nanos: (days as i128) * 86_400_000_000_000,
        }
    }

    pub const fn total_nanos(&self) -> i128 {
        self.nanos
    }

    pub const fn total_micros(&self) -> i64 {
        (self.nanos / 1_000) as i64
    }

    pub const fn total_millis(&self) -> i64 {
        (self.nanos / 1_000_000) as i64
    }

    pub fn total_secs_f64(&self) -> f64 {
        let secs = (self.nanos / 1_000_000_000) as i64;
        let rem_nanos = (self.nanos % 1_000_000_000) as i64;
        (secs as f64) + (rem_nanos as f64) / 1_000_000_000.0
    }

    pub const fn is_negative(&self) -> bool {
        self.nanos < 0
    }

    pub const fn abs(&self) -> Self {
        Self {
            nanos: self.nanos.saturating_abs(),
        }
    }

    /// 非負の範囲であれば core::time::Duration へ変換します。
    pub const fn to_duration(&self) -> Option<Duration> {
        if self.nanos < 0 {
            return None;
        }
        let secs = self.nanos / 1_000_000_000;
        if secs > (u64::MAX as i128) {
            return None;
        }
        let subsec_nanos = (self.nanos % 1_000_000_000) as u32;
        Some(Duration::new(secs as u64, subsec_nanos))
    }
}

impl From<Duration> for TimeSpan {
    fn from(d: Duration) -> Self {
        let nanos = (d.as_secs() as i128) * 1_000_000_000 + (d.subsec_nanos() as i128);
        Self { nanos }
    }
}

impl Add for TimeSpan {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        Self {
            nanos: self.nanos.saturating_add(rhs.nanos),
        }
    }
}

impl AddAssign for TimeSpan {
    fn add_assign(&mut self, rhs: Self) {
        self.nanos = self.nanos.saturating_add(rhs.nanos);
    }
}

impl Sub for TimeSpan {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        Self {
            nanos: self.nanos.saturating_sub(rhs.nanos),
        }
    }
}

impl SubAssign for TimeSpan {
    fn sub_assign(&mut self, rhs: Self) {
        self.nanos = self.nanos.saturating_sub(rhs.nanos);
    }
}

impl Neg for TimeSpan {
    type Output = Self;

    fn neg(self) -> Self::Output {
        Self {
            nanos: self.nanos.saturating_neg(),
        }
    }
}

impl fmt::Display for TimeSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.nanos < 0 { "-" } else { "" };
        let abs_nanos = self.nanos.unsigned_abs();
        let total_secs = abs_nanos / 1_000_000_000;
        let millis = ((abs_nanos % 1_000_000_000) / 1_000_000) as u32;
        let secs = (total_secs % 60) as u32;
        let total_mins = total_secs / 60;
        let mins = (total_mins % 60) as u32;
        let total_hours = total_mins / 60;
        let hours = (total_hours % 24) as u32;
        let days = total_hours / 24;

        if days > 0 {
            write!(f, "{sign}{days}.{hours:02}:{mins:02}:{secs:02}.{millis:03}")
        } else {
            write!(f, "{sign}{hours:02}:{mins:02}:{secs:02}.{millis:03}")
        }
    }
}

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
            unix_nanos: (secs as i128) * 1_000_000_000,
        }
    }

    pub const fn from_unix_millis(millis: i64) -> Self {
        Self {
            unix_nanos: (millis as i128) * 1_000_000,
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
        if !(1..=9999).contains(&year)
            || !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second > 59
            || nano >= 1_000_000_000
        {
            return None;
        }

        let days = days_from_civil(year, month, day);
        let day_secs = (hour as i64) * 3_600 + (minute as i64) * 60 + (second as i64);
        let total_secs = days * 86_400 + day_secs;
        let unix_nanos = (total_secs as i128) * 1_000_000_000 + (nano as i128);
        Some(Self { unix_nanos })
    }

    pub const fn unix_secs(&self) -> i64 {
        self.unix_nanos.div_euclid(1_000_000_000) as i64
    }

    pub const fn unix_millis(&self) -> i64 {
        self.unix_nanos.div_euclid(1_000_000) as i64
    }

    pub const fn unix_nanos(&self) -> i128 {
        self.unix_nanos
    }

    pub const fn subsec_nanos(&self) -> u32 {
        self.unix_nanos.rem_euclid(1_000_000_000) as u32
    }

    pub const fn subsec_millis(&self) -> u16 {
        (self.subsec_nanos() / 1_000_000) as u16
    }

    /// (年, 月, 日, 時, 分, 秒) に分解して返します。
    pub fn to_ymd_hms(&self) -> (i32, u8, u8, u8, u8, u8) {
        let total_secs = self.unix_secs();
        let days = total_secs.div_euclid(86_400);
        let sec_of_day = total_secs.rem_euclid(86_400) as u32;

        let (year, month, day) = civil_from_days(days);
        let hour = (sec_of_day / 3_600) as u8;
        let minute = ((sec_of_day % 3_600) / 60) as u8;
        let second = (sec_of_day % 60) as u8;
        (year, month, day, hour, minute, second)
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
        let bytes = text.as_bytes();
        if bytes.len() < 20 {
            return None;
        }
        let last = *bytes.last()?;
        if last != b'Z' && last != b'z' {
            return None;
        }
        if bytes.get(4) != Some(&b'-')
            || bytes.get(7) != Some(&b'-')
            || !matches!(bytes.get(10), Some(b'T' | b't' | b' '))
            || bytes.get(13) != Some(&b':')
            || bytes.get(16) != Some(&b':')
        {
            return None;
        }

        let year = parse_u32_digits(bytes.get(0..4)?)? as i32;
        let month = parse_u32_digits(bytes.get(5..7)?)? as u8;
        let day = parse_u32_digits(bytes.get(8..10)?)? as u8;
        let hour = parse_u32_digits(bytes.get(11..13)?)? as u8;
        let minute = parse_u32_digits(bytes.get(14..16)?)? as u8;
        let second = parse_u32_digits(bytes.get(17..19)?)? as u8;

        let mut nano: u32 = 0;
        if bytes.len() > 20 {
            if bytes.get(19) != Some(&b'.') {
                return None;
            }
            let frac = bytes.get(20..bytes.len().saturating_sub(1))?;
            if frac.is_empty() || frac.len() > 9 {
                return None;
            }
            let mut scale: u32 = 100_000_000;
            for &b in frac {
                if !b.is_ascii_digit() {
                    return None;
                }
                nano = nano.saturating_add(((b - b'0') as u32).saturating_mul(scale));
                scale /= 10;
            }
        }

        Self::from_ymd_hms_nano(year, month, day, hour, minute, second, nano)
    }

    pub const fn is_leap_year(year: i32) -> bool {
        (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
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

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if UtcDateTime::is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u8, d as u8)
}

fn parse_u32_digits(bytes: &[u8]) -> Option<u32> {
    let mut value: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(value)
}
