use alloc::format;
use alloc::string::String;
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::ops::{Add, Sub};
use core::str::FromStr;

use super::{
    DateOnly, DayOfWeek, NANOS_PER_MILLI, NANOS_PER_MINUTE, NANOS_PER_SEC, TimeOnly, TimeSpan,
    UtcDateTime, day_of_year_from_ymd, parse_iso_datetime_prefix, parse_u32_digits,
    unix_secs_to_ymd_hms, ymd_hms_to_unix_nanos,
};

/// 現在の OS ローカルタイムゾーンにおける UTC オフセット（分、`-840..=840`）を返します。
pub fn local_utc_offset_minutes() -> i16 {
    dotrs_pal::local_utc_offset_minutes().clamp(-840, 840) as i16
}

/// 現在の OS ローカルタイムゾーンにおける UTC オフセットを `TimeSpan` として返します。
pub fn local_utc_offset() -> TimeSpan {
    TimeSpan::from_minutes(local_utc_offset_minutes() as i64)
}

/// 固定 UTC オフセット（-14:00 〜 +14:00）を保持する日時型（.NET `DateTimeOffset` 相当）。
/// `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash` は UTC 絶対瞬間を基準に比較します。
#[derive(Copy, Clone, Debug, Default)]
pub struct OffsetDateTime {
    utc_nanos: i128,
    offset_minutes: i16,
}

impl PartialEq for OffsetDateTime {
    fn eq(&self, other: &Self) -> bool {
        self.utc_nanos == other.utc_nanos
    }
}

impl Eq for OffsetDateTime {}

impl PartialOrd for OffsetDateTime {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OffsetDateTime {
    fn cmp(&self, other: &Self) -> Ordering {
        self.utc_nanos.cmp(&other.utc_nanos)
    }
}

impl Hash for OffsetDateTime {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.utc_nanos.hash(state);
    }
}

impl OffsetDateTime {
    pub const MIN_OFFSET_MINUTES: i16 = -840;
    pub const MAX_OFFSET_MINUTES: i16 = 840;

    pub(super) const fn from_utc_clamped(utc: UtcDateTime, offset_minutes: i16) -> Self {
        let clamped = if offset_minutes < Self::MIN_OFFSET_MINUTES {
            Self::MIN_OFFSET_MINUTES
        } else if offset_minutes > Self::MAX_OFFSET_MINUTES {
            Self::MAX_OFFSET_MINUTES
        } else {
            offset_minutes
        };
        Self {
            utc_nanos: utc.unix_nanos(),
            offset_minutes: clamped,
        }
    }

    pub fn now_utc() -> Self {
        Self {
            utc_nanos: dotrs_pal::utc_now_nanos(),
            offset_minutes: 0,
        }
    }

    pub fn now_local() -> Self {
        Self {
            utc_nanos: dotrs_pal::utc_now_nanos(),
            offset_minutes: local_utc_offset_minutes(),
        }
    }

    pub const fn from_utc(utc: UtcDateTime, offset_minutes: i16) -> Option<Self> {
        if offset_minutes < Self::MIN_OFFSET_MINUTES || offset_minutes > Self::MAX_OFFSET_MINUTES {
            return None;
        }
        Some(Self {
            utc_nanos: utc.unix_nanos(),
            offset_minutes,
        })
    }

    pub fn from_ymd_hms_offset(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        offset_minutes: i16,
    ) -> Option<Self> {
        Self::from_ymd_hms_nano_offset(year, month, day, hour, minute, second, 0, offset_minutes)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_ymd_hms_nano_offset(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        nano: u32,
        offset_minutes: i16,
    ) -> Option<Self> {
        if !(Self::MIN_OFFSET_MINUTES..=Self::MAX_OFFSET_MINUTES).contains(&offset_minutes) {
            return None;
        }
        let local_nanos = ymd_hms_to_unix_nanos(year, month, day, hour, minute, second, nano)?;
        let utc_nanos = local_nanos.saturating_sub((offset_minutes as i128) * NANOS_PER_MINUTE);
        Some(Self {
            utc_nanos,
            offset_minutes,
        })
    }

    pub const fn to_utc(&self) -> UtcDateTime {
        UtcDateTime::from_unix_nanos(self.utc_nanos)
    }

    pub const fn to_jst(&self) -> JstDateTime {
        JstDateTime::from_utc(self.to_utc())
    }

    pub const fn with_offset(&self, offset_minutes: i16) -> Option<Self> {
        Self::from_utc(self.to_utc(), offset_minutes)
    }

    pub const fn offset_minutes(&self) -> i16 {
        self.offset_minutes
    }

    pub const fn offset(&self) -> TimeSpan {
        TimeSpan::from_minutes(self.offset_minutes as i64)
    }

    pub const fn unix_secs(&self) -> i64 {
        self.utc_nanos.div_euclid(NANOS_PER_SEC) as i64
    }

    pub const fn unix_millis(&self) -> i64 {
        self.utc_nanos.div_euclid(NANOS_PER_MILLI) as i64
    }

    pub const fn unix_nanos(&self) -> i128 {
        self.utc_nanos
    }

    pub const fn subsec_nanos(&self) -> u32 {
        self.utc_nanos.rem_euclid(NANOS_PER_SEC) as u32
    }

    pub const fn subsec_millis(&self) -> u16 {
        (self.subsec_nanos() / 1_000_000) as u16
    }

    fn local_unix_secs(&self) -> i64 {
        let local_nanos = self
            .utc_nanos
            .saturating_add((self.offset_minutes as i128) * NANOS_PER_MINUTE);
        local_nanos.div_euclid(NANOS_PER_SEC) as i64
    }

    pub fn to_ymd_hms(&self) -> (i32, u8, u8, u8, u8, u8) {
        unix_secs_to_ymd_hms(self.local_unix_secs())
    }

    pub fn date(&self) -> DateOnly {
        DateOnly::from_epoch_days_clamped(self.local_unix_secs().div_euclid(86_400))
    }

    pub fn time(&self) -> TimeOnly {
        let sec_of_day = self.local_unix_secs().rem_euclid(86_400) as u64;
        TimeOnly::from_day_nanos_clamped(sec_of_day * 1_000_000_000 + (self.subsec_nanos() as u64))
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
        DayOfWeek::from_epoch_days(self.local_unix_secs().div_euclid(86_400))
    }

    pub fn day_of_year(&self) -> u16 {
        let (year, month, day, _, _, _) = self.to_ymd_hms();
        day_of_year_from_ymd(year, month, day)
    }

    /// UTC 絶対瞬間とオフセット値の双方が一致する場合に `true` を返します。
    pub fn exact_eq(&self, other: &Self) -> bool {
        self.utc_nanos == other.utc_nanos && self.offset_minutes == other.offset_minutes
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

    pub fn to_iso8601(&self) -> String {
        format!("{self}")
    }

    pub fn parse_iso8601(text: &str) -> Option<Self> {
        let (year, month, day, hour, minute, second, nano, rest) =
            parse_iso_datetime_prefix(text.as_bytes())?;
        let offset_minutes = parse_offset_suffix(rest)?;
        Self::from_ymd_hms_nano_offset(year, month, day, hour, minute, second, nano, offset_minutes)
    }
}

fn parse_offset_suffix(rest: &[u8]) -> Option<i16> {
    if matches!(rest, [b'Z' | b'z']) {
        return Some(0);
    }
    let sign: i16 = match rest.first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let (oh, om) = match rest.len() {
        6 => {
            if rest.get(3) != Some(&b':') {
                return None;
            }
            (
                parse_u32_digits(rest.get(1..3)?)? as i16,
                parse_u32_digits(rest.get(4..6)?)? as i16,
            )
        }
        5 => (
            parse_u32_digits(rest.get(1..3)?)? as i16,
            parse_u32_digits(rest.get(3..5)?)? as i16,
        ),
        _ => return None,
    };
    if om > 59 {
        return None;
    }
    let total = sign * (oh * 60 + om);
    if !(OffsetDateTime::MIN_OFFSET_MINUTES..=OffsetDateTime::MAX_OFFSET_MINUTES).contains(&total) {
        return None;
    }
    Some(total)
}

impl Add<TimeSpan> for OffsetDateTime {
    type Output = Self;

    fn add(self, rhs: TimeSpan) -> Self::Output {
        Self {
            utc_nanos: self.utc_nanos.saturating_add(rhs.total_nanos()),
            offset_minutes: self.offset_minutes,
        }
    }
}

impl Sub<TimeSpan> for OffsetDateTime {
    type Output = Self;

    fn sub(self, rhs: TimeSpan) -> Self::Output {
        Self {
            utc_nanos: self.utc_nanos.saturating_sub(rhs.total_nanos()),
            offset_minutes: self.offset_minutes,
        }
    }
}

impl Sub<OffsetDateTime> for OffsetDateTime {
    type Output = TimeSpan;

    fn sub(self, rhs: OffsetDateTime) -> Self::Output {
        TimeSpan::from_nanos(self.utc_nanos.saturating_sub(rhs.utc_nanos))
    }
}

impl fmt::Display for OffsetDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (year, month, day, hour, minute, second) = self.to_ymd_hms();
        let nanos = self.subsec_nanos();
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}"
        )?;
        if nanos != 0 {
            if nanos.is_multiple_of(1_000_000) {
                let millis = nanos / 1_000_000;
                write!(f, ".{millis:03}")?;
            } else {
                write!(f, ".{nanos:09}")?;
            }
        }
        if self.offset_minutes == 0 {
            f.write_str("Z")
        } else {
            let sign = if self.offset_minutes < 0 { '-' } else { '+' };
            let abs = self.offset_minutes.unsigned_abs();
            let oh = abs / 60;
            let om = abs % 60;
            write!(f, "{sign}{oh:02}:{om:02}")
        }
    }
}

impl FromStr for OffsetDateTime {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_iso8601(s).ok_or(())
    }
}

/// 日本標準時（JST: UTC+09:00 固定）専用の日時型。
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JstDateTime {
    utc_nanos: i128,
}

impl JstDateTime {
    pub const OFFSET_MINUTES: i16 = 540;

    pub fn now() -> Self {
        Self {
            utc_nanos: dotrs_pal::utc_now_nanos(),
        }
    }

    pub const fn from_utc(utc: UtcDateTime) -> Self {
        Self {
            utc_nanos: utc.unix_nanos(),
        }
    }

    pub const fn to_utc(&self) -> UtcDateTime {
        UtcDateTime::from_unix_nanos(self.utc_nanos)
    }

    pub const fn to_offset_date_time(&self) -> OffsetDateTime {
        OffsetDateTime::from_utc_clamped(self.to_utc(), Self::OFFSET_MINUTES)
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
        let local_nanos = ymd_hms_to_unix_nanos(year, month, day, hour, minute, second, nano)?;
        let utc_nanos =
            local_nanos.saturating_sub((Self::OFFSET_MINUTES as i128) * NANOS_PER_MINUTE);
        Some(Self { utc_nanos })
    }

    pub const fn unix_secs(&self) -> i64 {
        self.utc_nanos.div_euclid(NANOS_PER_SEC) as i64
    }

    pub const fn unix_millis(&self) -> i64 {
        self.utc_nanos.div_euclid(NANOS_PER_MILLI) as i64
    }

    pub const fn unix_nanos(&self) -> i128 {
        self.utc_nanos
    }

    pub const fn subsec_nanos(&self) -> u32 {
        self.utc_nanos.rem_euclid(NANOS_PER_SEC) as u32
    }

    pub const fn subsec_millis(&self) -> u16 {
        (self.subsec_nanos() / 1_000_000) as u16
    }

    pub fn to_ymd_hms(&self) -> (i32, u8, u8, u8, u8, u8) {
        self.to_offset_date_time().to_ymd_hms()
    }

    pub fn date(&self) -> DateOnly {
        self.to_offset_date_time().date()
    }

    pub fn time(&self) -> TimeOnly {
        self.to_offset_date_time().time()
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
        self.to_offset_date_time().day_of_week()
    }

    pub fn day_of_year(&self) -> u16 {
        self.to_offset_date_time().day_of_year()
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

    pub fn to_iso8601(&self) -> String {
        format!("{self}")
    }

    /// Z または ±HH:MM 付きの ISO 8601 文字列をパースし、JST 瞬間へ変換します。
    pub fn parse_iso8601(text: &str) -> Option<Self> {
        OffsetDateTime::parse_iso8601(text).map(|odt| odt.to_jst())
    }

    /// オフセット表記のない `"2026-12-01 19:40:30"` / `"2026-12-01T19:40:30"` を JST としてパースします。
    pub fn parse_local_jst(text: &str) -> Option<Self> {
        let (year, month, day, hour, minute, second, nano, rest) =
            parse_iso_datetime_prefix(text.trim().as_bytes())?;
        if !rest.is_empty() {
            return None;
        }
        Self::from_ymd_hms_nano(year, month, day, hour, minute, second, nano)
    }
}

impl Add<TimeSpan> for JstDateTime {
    type Output = Self;

    fn add(self, rhs: TimeSpan) -> Self::Output {
        Self {
            utc_nanos: self.utc_nanos.saturating_add(rhs.total_nanos()),
        }
    }
}

impl Sub<TimeSpan> for JstDateTime {
    type Output = Self;

    fn sub(self, rhs: TimeSpan) -> Self::Output {
        Self {
            utc_nanos: self.utc_nanos.saturating_sub(rhs.total_nanos()),
        }
    }
}

impl Sub<JstDateTime> for JstDateTime {
    type Output = TimeSpan;

    fn sub(self, rhs: JstDateTime) -> Self::Output {
        TimeSpan::from_nanos(self.utc_nanos.saturating_sub(rhs.utc_nanos))
    }
}

impl fmt::Display for JstDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.to_offset_date_time().fmt(f)
    }
}

impl FromStr for JstDateTime {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_iso8601(s)
            .or_else(|| Self::parse_local_jst(s))
            .ok_or(())
    }
}
