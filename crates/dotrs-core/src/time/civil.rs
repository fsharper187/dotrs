use alloc::format;
use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use super::{
    JstDateTime, MAX_DAYS_SINCE_EPOCH, MIN_DAYS_SINCE_EPOCH, NANOS_PER_DAY, NANOS_PER_DAY_U64,
    NANOS_PER_MINUTE, TimeSpan, UtcDateTime, civil_from_days, day_of_year_from_ymd,
    days_from_civil, days_in_month, parse_subsec_nanos, parse_u32_digits,
};

/// 曜日（.NET の `System.DayOfWeek` に相当）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DayOfWeek {
    Sunday = 0,
    Monday = 1,
    Tuesday = 2,
    Wednesday = 3,
    Thursday = 4,
    Friday = 5,
    Saturday = 6,
}

impl DayOfWeek {
    /// 日曜日を `0` とする曜日番号（`0..=6`）を返します。
    pub const fn number_from_sunday(self) -> u8 {
        self as u8
    }

    /// ISO 8601 準拠の曜日番号（月曜 `1` 〜 日曜 `7`）を返します。
    pub const fn iso_weekday_number(self) -> u8 {
        match self {
            Self::Sunday => 7,
            Self::Monday => 1,
            Self::Tuesday => 2,
            Self::Wednesday => 3,
            Self::Thursday => 4,
            Self::Friday => 5,
            Self::Saturday => 6,
        }
    }

    pub(super) const fn from_epoch_days(days: i64) -> Self {
        // 1970-01-01（days = 0）は木曜日（4）
        match (days.rem_euclid(7) + 4) % 7 {
            0 => Self::Sunday,
            1 => Self::Monday,
            2 => Self::Tuesday,
            3 => Self::Wednesday,
            4 => Self::Thursday,
            5 => Self::Friday,
            _ => Self::Saturday,
        }
    }
}

/// 時刻・タイムゾーンを持たない純粋な暦日（1..=9999 年、.NET `System.DateOnly` 相当）
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DateOnly {
    days_since_unix_epoch: i32,
}

impl DateOnly {
    pub const MIN: Self = Self {
        days_since_unix_epoch: MIN_DAYS_SINCE_EPOCH,
    };
    pub const MAX: Self = Self {
        days_since_unix_epoch: MAX_DAYS_SINCE_EPOCH,
    };

    pub(super) const fn from_epoch_days_clamped(days: i64) -> Self {
        let clamped = if days < (MIN_DAYS_SINCE_EPOCH as i64) {
            MIN_DAYS_SINCE_EPOCH as i64
        } else if days > (MAX_DAYS_SINCE_EPOCH as i64) {
            MAX_DAYS_SINCE_EPOCH as i64
        } else {
            days
        };
        Self {
            days_since_unix_epoch: clamped as i32,
        }
    }

    pub const fn from_ymd(year: i32, month: u8, day: u8) -> Option<Self> {
        if year < 1 || year > 9999 || month < 1 || month > 12 || day == 0 {
            return None;
        }
        if day > days_in_month(year, month) {
            return None;
        }
        Some(Self {
            days_since_unix_epoch: days_from_civil(year, month, day) as i32,
        })
    }

    pub fn today_utc() -> Self {
        UtcDateTime::now().date()
    }

    pub fn today_jst() -> Self {
        JstDateTime::now().date()
    }

    pub const fn to_ymd(&self) -> (i32, u8, u8) {
        civil_from_days(self.days_since_unix_epoch as i64)
    }

    pub const fn year(&self) -> i32 {
        self.to_ymd().0
    }

    pub const fn month(&self) -> u8 {
        self.to_ymd().1
    }

    pub const fn day(&self) -> u8 {
        self.to_ymd().2
    }

    pub const fn day_of_week(&self) -> DayOfWeek {
        DayOfWeek::from_epoch_days(self.days_since_unix_epoch as i64)
    }

    pub const fn day_of_year(&self) -> u16 {
        let (y, m, d) = self.to_ymd();
        day_of_year_from_ymd(y, m, d)
    }

    pub const fn days_in_month(year: i32, month: u8) -> u8 {
        days_in_month(year, month)
    }

    pub const fn add_days(self, days: i64) -> Option<Self> {
        let Some(next) = (self.days_since_unix_epoch as i64).checked_add(days) else {
            return None;
        };
        if next < (MIN_DAYS_SINCE_EPOCH as i64) || next > (MAX_DAYS_SINCE_EPOCH as i64) {
            return None;
        }
        Some(Self {
            days_since_unix_epoch: next as i32,
        })
    }

    /// 月末日を超える場合は対象月の最終日へ安全クランプします（例: 1/31 + 1ヶ月 -> 2/28 または 2/29）。
    pub const fn add_months(self, months: i32) -> Option<Self> {
        let (year, month, day) = self.to_ymd();
        let total_months = (year as i64) * 12 + ((month as i64) - 1) + (months as i64);
        let new_year_i64 = total_months.div_euclid(12);
        let new_month = (total_months.rem_euclid(12) + 1) as u8;
        if new_year_i64 < 1 || new_year_i64 > 9999 {
            return None;
        }
        let new_year = new_year_i64 as i32;
        let max_day = days_in_month(new_year, new_month);
        let clamped_day = if day < max_day { day } else { max_day };
        Self::from_ymd(new_year, new_month, clamped_day)
    }

    pub const fn add_years(self, years: i32) -> Option<Self> {
        let (year, month, day) = self.to_ymd();
        let Some(new_year) = year.checked_add(years) else {
            return None;
        };
        if new_year < 1 || new_year > 9999 {
            return None;
        }
        let max_day = days_in_month(new_year, month);
        let clamped_day = if day < max_day { day } else { max_day };
        Self::from_ymd(new_year, month, clamped_day)
    }

    pub const fn days_since(self, other: Self) -> i64 {
        (self.days_since_unix_epoch as i64) - (other.days_since_unix_epoch as i64)
    }

    pub const fn days_since_unix_epoch(self) -> i32 {
        self.days_since_unix_epoch
    }

    pub const fn and_time_utc(self, time: TimeOnly) -> UtcDateTime {
        let unix_nanos = (self.days_since_unix_epoch as i128) * NANOS_PER_DAY
            + (time.nanos_since_midnight() as i128);
        UtcDateTime::from_unix_nanos(unix_nanos)
    }

    pub const fn and_time_jst(self, time: TimeOnly) -> JstDateTime {
        let local_nanos = (self.days_since_unix_epoch as i128) * NANOS_PER_DAY
            + (time.nanos_since_midnight() as i128);
        let utc_nanos = local_nanos - (JstDateTime::OFFSET_MINUTES as i128) * NANOS_PER_MINUTE;
        JstDateTime::from_utc(UtcDateTime::from_unix_nanos(utc_nanos))
    }

    pub fn to_iso8601(&self) -> String {
        format!("{self}")
    }

    pub fn try_parse(text: &str) -> Option<Self> {
        let bytes = text.trim().as_bytes();
        if bytes.len() != 10 {
            return None;
        }
        if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
            return None;
        }
        let year = parse_u32_digits(bytes.get(0..4)?)? as i32;
        let month = parse_u32_digits(bytes.get(5..7)?)? as u8;
        let day = parse_u32_digits(bytes.get(8..10)?)? as u8;
        Self::from_ymd(year, month, day)
    }
}

impl fmt::Display for DateOnly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (year, month, day) = self.to_ymd();
        write!(f, "{year:04}-{month:02}-{day:02}")
    }
}

impl FromStr for DateOnly {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_parse(s).ok_or(())
    }
}

/// 日付を持たない 00:00:00.000000000 〜 23:59:59.999999999 の時刻型（.NET `System.TimeOnly` 相当）
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeOnly {
    nanos: u64,
}

impl TimeOnly {
    pub const MIDNIGHT: Self = Self { nanos: 0 };
    pub const MAX: Self = Self {
        nanos: NANOS_PER_DAY_U64 - 1,
    };

    pub(super) const fn from_day_nanos_clamped(nanos: u64) -> Self {
        Self {
            nanos: nanos % NANOS_PER_DAY_U64,
        }
    }

    pub const fn from_hms(hour: u8, minute: u8, second: u8) -> Option<Self> {
        Self::from_hms_nano(hour, minute, second, 0)
    }

    pub const fn from_hms_milli(hour: u8, minute: u8, second: u8, milli: u16) -> Option<Self> {
        if milli > 999 {
            return None;
        }
        Self::from_hms_nano(hour, minute, second, (milli as u32) * 1_000_000)
    }

    pub const fn from_hms_nano(hour: u8, minute: u8, second: u8, nano: u32) -> Option<Self> {
        if hour > 23 || minute > 59 || second > 59 || nano >= 1_000_000_000 {
            return None;
        }
        let secs = (hour as u64) * 3_600 + (minute as u64) * 60 + (second as u64);
        Some(Self {
            nanos: secs * 1_000_000_000 + (nano as u64),
        })
    }

    pub const fn from_nanos_since_midnight(nanos: u64) -> Option<Self> {
        if nanos >= NANOS_PER_DAY_U64 {
            return None;
        }
        Some(Self { nanos })
    }

    pub const fn nanos_since_midnight(&self) -> u64 {
        self.nanos
    }

    pub const fn hour(&self) -> u8 {
        ((self.nanos / 3_600_000_000_000) % 24) as u8
    }

    pub const fn minute(&self) -> u8 {
        ((self.nanos / 60_000_000_000) % 60) as u8
    }

    pub const fn second(&self) -> u8 {
        ((self.nanos / 1_000_000_000) % 60) as u8
    }

    pub const fn millisecond(&self) -> u16 {
        ((self.nanos % 1_000_000_000) / 1_000_000) as u16
    }

    pub const fn nanosecond(&self) -> u32 {
        (self.nanos % 1_000_000_000) as u32
    }

    /// 時刻を加算し、日またぎ回数（負数含む）と折り返し後の時刻を返します。
    pub fn add_wrapping(self, delta: TimeSpan) -> (Self, i64) {
        let sum = (self.nanos as i128).saturating_add(delta.total_nanos());
        let wrapped_days = sum.div_euclid(NANOS_PER_DAY);
        let rem = sum.rem_euclid(NANOS_PER_DAY) as u64;
        let days = wrapped_days.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        (Self { nanos: rem }, days)
    }

    pub fn add(self, delta: TimeSpan) -> Self {
        self.add_wrapping(delta).0
    }

    /// `earlier` から `self` までの正の折り返し経過時間を返します。
    pub fn elapsed_since(self, earlier: Self) -> TimeSpan {
        let diff = if self.nanos >= earlier.nanos {
            self.nanos - earlier.nanos
        } else {
            NANOS_PER_DAY_U64 - earlier.nanos + self.nanos
        };
        TimeSpan::from_nanos(diff as i128)
    }

    pub fn to_iso8601(&self) -> String {
        format!("{self}")
    }

    pub fn try_parse(text: &str) -> Option<Self> {
        let bytes = text.trim().as_bytes();
        if bytes.len() < 5 || bytes.get(2) != Some(&b':') {
            return None;
        }
        let hour = parse_u32_digits(bytes.get(0..2)?)? as u8;
        let minute = parse_u32_digits(bytes.get(3..5)?)? as u8;
        if bytes.len() == 5 {
            return Self::from_hms(hour, minute, 0);
        }
        if bytes.len() < 8 || bytes.get(5) != Some(&b':') {
            return None;
        }
        let second = parse_u32_digits(bytes.get(6..8)?)? as u8;
        if bytes.len() == 8 {
            return Self::from_hms(hour, minute, second);
        }
        if bytes.get(8) != Some(&b'.') {
            return None;
        }
        let frac = bytes.get(9..)?;
        let nano = parse_subsec_nanos(frac)?;
        Self::from_hms_nano(hour, minute, second, nano)
    }
}

impl fmt::Display for TimeOnly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hour = self.hour();
        let minute = self.minute();
        let second = self.second();
        let nanos = self.nanosecond();
        if nanos == 0 {
            write!(f, "{hour:02}:{minute:02}:{second:02}")
        } else if nanos.is_multiple_of(1_000_000) {
            let millis = nanos / 1_000_000;
            write!(f, "{hour:02}:{minute:02}:{second:02}.{millis:03}")
        } else {
            write!(f, "{hour:02}:{minute:02}:{second:02}.{nanos:09}")
        }
    }
}

impl FromStr for TimeOnly {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_parse(s).ok_or(())
    }
}
