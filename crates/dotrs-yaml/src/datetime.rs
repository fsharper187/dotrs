use alloc::format;
use alloc::string::String;
use core::fmt;
use dotrs_core::System::{DateOnly, JstDateTime, OffsetDateTime, TimeOnly, UtcDateTime};

use crate::error::{YamlError, YamlErrorKind, YamlResult};

/// グレゴリオ暦の閏年判定
pub const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// 指定年・月の末日（28..=31）を返します。不正な月は `0` を返します。
pub const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// YAML 暦日（`YYYY-MM-DD`）
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct YamlDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl YamlDate {
    /// 実カレンダー検証を行って `YamlDate` を生成します。
    pub fn create(year: u16, month: u8, day: u8) -> YamlResult<Self> {
        let max_day = days_in_month(year, month);
        if max_day == 0 || day == 0 || day > max_day {
            return Err(YamlError::new(
                YamlErrorKind::InvalidDateTime,
                "暦日が実カレンダー上で有効ではありません",
            ));
        }
        Ok(Self { year, month, day })
    }

    /// `dotrs::System::DateOnly` へ変換します。
    pub fn to_date_only(self) -> YamlResult<DateOnly> {
        if self.year == 0 || self.year > 9999 {
            return Err(YamlError::new(
                YamlErrorKind::ValueOutOfRange,
                "DateOnly が表現できる年は 1..=9999 の範囲です",
            ));
        }
        DateOnly::from_ymd(self.year as i32, self.month, self.day).ok_or_else(|| {
            YamlError::new(
                YamlErrorKind::InvalidDateTime,
                "DateOnly への変換に失敗しました",
            )
        })
    }
}

impl fmt::Display for YamlDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// YAML 時刻（`HH:MM:SS[.nnnnnnnnn]`）
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct YamlTime {
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanosecond: u32,
}

impl YamlTime {
    /// 時刻範囲を検証して `YamlTime` を生成します。
    pub fn create(hour: u8, minute: u8, second: u8, nanosecond: u32) -> YamlResult<Self> {
        if hour > 23 {
            return Err(YamlError::new(
                YamlErrorKind::InvalidDateTime,
                "時刻の時は 00..=23 の範囲でなければなりません",
            ));
        }
        if minute > 59 {
            return Err(YamlError::new(
                YamlErrorKind::InvalidDateTime,
                "時刻の分は 00..=59 の範囲でなければなりません",
            ));
        }
        if second > 59 {
            return Err(YamlError::new(
                YamlErrorKind::InvalidDateTime,
                "時刻の秒は 00..=59 の範囲でなければなりません",
            ));
        }
        if nanosecond >= 1_000_000_000 {
            return Err(YamlError::new(
                YamlErrorKind::InvalidDateTime,
                "ナノ秒は 0..=999_999_999 の範囲でなければなりません",
            ));
        }
        Ok(Self {
            hour,
            minute,
            second,
            nanosecond,
        })
    }

    /// `dotrs::System::TimeOnly` へ変換します。
    pub fn to_time_only(self) -> YamlResult<TimeOnly> {
        TimeOnly::from_hms_nano(self.hour, self.minute, self.second, self.nanosecond).ok_or_else(
            || {
                YamlError::new(
                    YamlErrorKind::InvalidDateTime,
                    "TimeOnly への変換に失敗しました",
                )
            },
        )
    }
}

impl fmt::Display for YamlTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}:{:02}", self.hour, self.minute, self.second)?;
        if self.nanosecond != 0 {
            let mut frac = self.nanosecond;
            let mut digits: u32 = 9;
            while digits > 1 && frac.is_multiple_of(10) {
                frac /= 10;
                digits = digits.saturating_sub(1);
            }
            match digits {
                1 => write!(f, ".{frac:01}")?,
                2 => write!(f, ".{frac:02}")?,
                3 => write!(f, ".{frac:03}")?,
                4 => write!(f, ".{frac:04}")?,
                5 => write!(f, ".{frac:05}")?,
                6 => write!(f, ".{frac:06}")?,
                7 => write!(f, ".{frac:07}")?,
                8 => write!(f, ".{frac:08}")?,
                _ => write!(f, ".{frac:09}")?,
            }
        }
        Ok(())
    }
}

/// RFC 3339 UTC オフセット表現
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum YamlOffset {
    /// `Z` / `z`
    Z,
    /// `±HH:MM`（分単位 `-1439..=1439`）
    Custom { minutes: i16 },
}

impl YamlOffset {
    /// オフセット（分）を返します。
    pub const fn total_minutes(self) -> i16 {
        match self {
            Self::Z => 0,
            Self::Custom { minutes } => minutes,
        }
    }

    /// 時・分から `YamlOffset` を生成します（時 `00..=23`、分 `00..=59` 検証）。
    pub fn create(negative: bool, hours: u8, mins: u8) -> YamlResult<Self> {
        if hours > 23 || mins > 59 {
            return Err(YamlError::new(
                YamlErrorKind::InvalidDateTime,
                "タイムゾーンオフセットは ±00:00..=±23:59 の範囲でなければなりません",
            ));
        }
        let abs = (hours as i16)
            .saturating_mul(60)
            .saturating_add(mins as i16);
        let minutes = if negative { -abs } else { abs };
        Ok(Self::Custom { minutes })
    }
}

impl fmt::Display for YamlOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Z => f.write_str("Z"),
            Self::Custom { minutes } => {
                let sign = if minutes < 0 { '-' } else { '+' };
                let abs = minutes.unsigned_abs();
                let hh = abs / 60;
                let mm = abs % 60;
                write!(f, "{sign}{hh:02}:{mm:02}")
            }
        }
    }
}

/// RFC 3339 / YAML Timestamp 日時型（4 種）
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum YamlDateTime {
    OffsetDateTime {
        date: YamlDate,
        time: YamlTime,
        offset: YamlOffset,
    },
    LocalDateTime {
        date: YamlDate,
        time: YamlTime,
    },
    LocalDate(YamlDate),
    LocalTime(YamlTime),
}

impl YamlDateTime {
    /// RFC 3339 / YAML Timestamp 文字列を厳格解析します。
    pub fn parse(text: &str) -> YamlResult<Self> {
        let bytes = text.as_bytes();
        if bytes.len() >= 10 && bytes.get(4) == Some(&b'-') && bytes.get(7) == Some(&b'-') {
            let year = parse_fixed_u16(bytes, 0, 4)?;
            let month = parse_fixed_u8(bytes, 5, 2)?;
            let day = parse_fixed_u8(bytes, 8, 2)?;
            let date = YamlDate::create(year, month, day)?;
            let Some(rest) = bytes.get(10..) else {
                return Ok(Self::LocalDate(date));
            };
            if rest.is_empty() {
                return Ok(Self::LocalDate(date));
            }
            let Some(&sep) = rest.first() else {
                return Ok(Self::LocalDate(date));
            };
            if !matches!(sep, b'T' | b't' | b' ') {
                return Err(YamlError::new(
                    YamlErrorKind::InvalidDateTime,
                    "日付と時刻の区切りは T / t / 単一半角スペースでなければなりません",
                ));
            }
            let Some(time_and_off) = rest.get(1..) else {
                return Err(YamlError::new(
                    YamlErrorKind::InvalidDateTime,
                    "日付区切りの後に時刻が必要です",
                ));
            };
            let (time, mut tail) = parse_time_prefix(time_and_off)?;
            while let Some(&b) = tail.first() {
                if matches!(b, b' ' | b'\t') {
                    tail = tail.get(1..).unwrap_or(&[]);
                } else {
                    break;
                }
            }
            if tail.is_empty() {
                return Ok(Self::LocalDateTime { date, time });
            }
            let offset = parse_offset_exact(tail)?;
            return Ok(Self::OffsetDateTime { date, time, offset });
        }

        let (time, tail) = parse_time_prefix(bytes)?;
        if !tail.is_empty() {
            return Err(YamlError::new(
                YamlErrorKind::InvalidDateTime,
                "ローカル時刻の末尾に余分な文字があります",
            ));
        }
        Ok(Self::LocalTime(time))
    }

    /// `dotrs::System::OffsetDateTime` へ変換します。
    pub fn to_offset_date_time(&self) -> YamlResult<OffsetDateTime> {
        let Self::OffsetDateTime { date, time, offset } = *self else {
            return Err(YamlError::new(
                YamlErrorKind::TypeMismatch,
                "OffsetDateTime への変換にはオフセット付き日時が必要です",
            ));
        };
        if date.year == 0 || date.year > 9999 {
            return Err(YamlError::new(
                YamlErrorKind::ValueOutOfRange,
                "dotrs の日時型が表現できる年は 1..=9999 の範囲です",
            ));
        }
        let mins = offset.total_minutes();
        if !(OffsetDateTime::MIN_OFFSET_MINUTES..=OffsetDateTime::MAX_OFFSET_MINUTES)
            .contains(&mins)
        {
            return Err(YamlError::new(
                YamlErrorKind::ValueOutOfRange,
                "dotrs_core::System::OffsetDateTime のオフセット範囲 (-14:00..=+14:00) を超えています",
            ));
        }
        OffsetDateTime::from_ymd_hms_nano_offset(
            date.year as i32,
            date.month,
            date.day,
            time.hour,
            time.minute,
            time.second,
            time.nanosecond,
            mins,
        )
        .ok_or_else(|| {
            YamlError::new(
                YamlErrorKind::InvalidDateTime,
                "OffsetDateTime への変換に失敗しました",
            )
        })
    }

    /// `dotrs::System::UtcDateTime` へ変換します。
    pub fn to_utc_date_time(&self) -> YamlResult<UtcDateTime> {
        Ok(self.to_offset_date_time()?.to_utc())
    }

    /// `dotrs::System::JstDateTime` へ変換します。
    pub fn to_jst_date_time(&self) -> YamlResult<JstDateTime> {
        Ok(self.to_offset_date_time()?.to_jst())
    }

    /// `dotrs::System::DateOnly` へ変換します（`LocalDate` 必須）。
    pub fn to_date_only(&self) -> YamlResult<DateOnly> {
        let Self::LocalDate(date) = *self else {
            return Err(YamlError::new(
                YamlErrorKind::TypeMismatch,
                "DateOnly への変換にはローカル日付が必要です",
            ));
        };
        date.to_date_only()
    }

    /// `dotrs::System::TimeOnly` へ変換します（`LocalTime` 必須）。
    pub fn to_time_only(&self) -> YamlResult<TimeOnly> {
        let Self::LocalTime(time) = *self else {
            return Err(YamlError::new(
                YamlErrorKind::TypeMismatch,
                "TimeOnly への変換にはローカル時刻が必要です",
            ));
        };
        time.to_time_only()
    }

    /// 正規 RFC 3339 文字列へ変換します。
    pub fn to_rfc3339(&self) -> String {
        format!("{self}")
    }
}

/// 文字列が `YYYY-MM-DD...` または `HH:MM:SS...` の日時形状であるかを判定します。
///
/// `CoreWithTimestamp` スキーマやシリアライザでの自動判定に用います。
/// `"10:30"`（`HH:MM` のみ）や `"2026-release"` は `false` を返します。
pub(crate) fn is_timestamp_candidate(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() >= 10
        && is_all_digits(b.get(0..4))
        && b.get(4) == Some(&b'-')
        && is_all_digits(b.get(5..7))
        && b.get(7) == Some(&b'-')
        && is_all_digits(b.get(8..10))
    {
        if b.len() == 10 {
            return true;
        }
        if matches!(b.get(10), Some(b'T' | b't' | b' '))
            && b.len() >= 19
            && is_time_shape(b.get(11..19))
        {
            return true;
        }
        return false;
    }
    b.len() >= 8 && is_time_shape(b.get(0..8)) && check_time_tail_shape(b.get(8..))
}

fn is_all_digits(slice: Option<&[u8]>) -> bool {
    match slice {
        Some(s) if !s.is_empty() => s.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

fn is_time_shape(slice: Option<&[u8]>) -> bool {
    match slice {
        Some(s) if s.len() == 8 => {
            is_all_digits(s.get(0..2))
                && s.get(2) == Some(&b':')
                && is_all_digits(s.get(3..5))
                && s.get(5) == Some(&b':')
                && is_all_digits(s.get(6..8))
        }
        _ => false,
    }
}

fn check_time_tail_shape(tail: Option<&[u8]>) -> bool {
    let Some(rest) = tail else {
        return true;
    };
    if rest.is_empty() {
        return true;
    }
    if rest.first() == Some(&b'.') {
        let Some(after) = rest.get(1..) else {
            return false;
        };
        return !after.is_empty() && after.iter().all(u8::is_ascii_digit);
    }
    false
}

impl fmt::Display for YamlDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::OffsetDateTime { date, time, offset } => write!(f, "{date}T{time}{offset}"),
            Self::LocalDateTime { date, time } => write!(f, "{date}T{time}"),
            Self::LocalDate(date) => write!(f, "{date}"),
            Self::LocalTime(time) => write!(f, "{time}"),
        }
    }
}

impl From<OffsetDateTime> for YamlDateTime {
    fn from(dt: OffsetDateTime) -> Self {
        let (y, m, d, hh, mm, ss) = dt.to_ymd_hms();
        let mins = dt.offset_minutes();
        let offset = if mins == 0 {
            YamlOffset::Z
        } else {
            YamlOffset::Custom { minutes: mins }
        };
        Self::OffsetDateTime {
            date: YamlDate {
                year: y.clamp(0, u16::MAX as i32) as u16,
                month: m,
                day: d,
            },
            time: YamlTime {
                hour: hh,
                minute: mm,
                second: ss,
                nanosecond: dt.subsec_nanos(),
            },
            offset,
        }
    }
}

impl From<UtcDateTime> for YamlDateTime {
    fn from(dt: UtcDateTime) -> Self {
        let (y, m, d, hh, mm, ss) = dt.to_ymd_hms();
        Self::OffsetDateTime {
            date: YamlDate {
                year: y.clamp(0, u16::MAX as i32) as u16,
                month: m,
                day: d,
            },
            time: YamlTime {
                hour: hh,
                minute: mm,
                second: ss,
                nanosecond: dt.subsec_nanos(),
            },
            offset: YamlOffset::Z,
        }
    }
}

impl From<JstDateTime> for YamlDateTime {
    fn from(dt: JstDateTime) -> Self {
        Self::from(dt.to_offset_date_time())
    }
}

impl From<DateOnly> for YamlDateTime {
    fn from(d: DateOnly) -> Self {
        let (y, m, day) = d.to_ymd();
        Self::LocalDate(YamlDate {
            year: y.clamp(0, u16::MAX as i32) as u16,
            month: m,
            day,
        })
    }
}

impl From<TimeOnly> for YamlDateTime {
    fn from(t: TimeOnly) -> Self {
        Self::LocalTime(YamlTime {
            hour: t.hour(),
            minute: t.minute(),
            second: t.second(),
            nanosecond: t.nanosecond(),
        })
    }
}

impl TryFrom<YamlDateTime> for OffsetDateTime {
    type Error = YamlError;

    fn try_from(value: YamlDateTime) -> Result<Self, Self::Error> {
        value.to_offset_date_time()
    }
}

impl TryFrom<&YamlDateTime> for OffsetDateTime {
    type Error = YamlError;

    fn try_from(value: &YamlDateTime) -> Result<Self, Self::Error> {
        value.to_offset_date_time()
    }
}

impl TryFrom<YamlDateTime> for UtcDateTime {
    type Error = YamlError;

    fn try_from(value: YamlDateTime) -> Result<Self, Self::Error> {
        value.to_utc_date_time()
    }
}

impl TryFrom<&YamlDateTime> for UtcDateTime {
    type Error = YamlError;

    fn try_from(value: &YamlDateTime) -> Result<Self, Self::Error> {
        value.to_utc_date_time()
    }
}

impl TryFrom<YamlDateTime> for JstDateTime {
    type Error = YamlError;

    fn try_from(value: YamlDateTime) -> Result<Self, Self::Error> {
        value.to_jst_date_time()
    }
}

impl TryFrom<&YamlDateTime> for JstDateTime {
    type Error = YamlError;

    fn try_from(value: &YamlDateTime) -> Result<Self, Self::Error> {
        value.to_jst_date_time()
    }
}

impl TryFrom<YamlDateTime> for DateOnly {
    type Error = YamlError;

    fn try_from(value: YamlDateTime) -> Result<Self, Self::Error> {
        value.to_date_only()
    }
}

impl TryFrom<&YamlDateTime> for DateOnly {
    type Error = YamlError;

    fn try_from(value: &YamlDateTime) -> Result<Self, Self::Error> {
        value.to_date_only()
    }
}

impl TryFrom<YamlDateTime> for TimeOnly {
    type Error = YamlError;

    fn try_from(value: YamlDateTime) -> Result<Self, Self::Error> {
        value.to_time_only()
    }
}

impl TryFrom<&YamlDateTime> for TimeOnly {
    type Error = YamlError;

    fn try_from(value: &YamlDateTime) -> Result<Self, Self::Error> {
        value.to_time_only()
    }
}

fn parse_fixed_u16(bytes: &[u8], start: usize, len: usize) -> YamlResult<u16> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| YamlError::new(YamlErrorKind::InvalidDateTime, "日時桁範囲が不正です"))?;
    let slice = bytes.get(start..end).ok_or_else(|| {
        YamlError::new(YamlErrorKind::InvalidDateTime, "日時の桁数が不足しています")
    })?;
    let mut val: u16 = 0;
    for &b in slice {
        if !b.is_ascii_digit() {
            return Err(YamlError::new(
                YamlErrorKind::InvalidDateTime,
                "日時に非数字文字が含まれています",
            ));
        }
        val = val
            .saturating_mul(10)
            .saturating_add((b.saturating_sub(b'0')) as u16);
    }
    Ok(val)
}

fn parse_fixed_u8(bytes: &[u8], start: usize, len: usize) -> YamlResult<u8> {
    let val = parse_fixed_u16(bytes, start, len)?;
    if val > (u8::MAX as u16) {
        return Err(YamlError::new(
            YamlErrorKind::InvalidDateTime,
            "日時要素が範囲外です",
        ));
    }
    Ok(val as u8)
}

fn parse_time_prefix(bytes: &[u8]) -> YamlResult<(YamlTime, &[u8])> {
    if bytes.len() < 8 || bytes.get(2) != Some(&b':') || bytes.get(5) != Some(&b':') {
        return Err(YamlError::new(
            YamlErrorKind::InvalidDateTime,
            "時刻は HH:MM:SS 形式で指定してください",
        ));
    }
    let hour = parse_fixed_u8(bytes, 0, 2)?;
    let minute = parse_fixed_u8(bytes, 3, 2)?;
    let second = parse_fixed_u8(bytes, 6, 2)?;
    let mut pos: usize = 8;
    let mut ns: u32 = 0;
    if bytes.get(pos) == Some(&b'.') {
        pos = pos.saturating_add(1);
        let frac_start = pos;
        let mut weight: u32 = 100_000_000;
        while let Some(&b) = bytes.get(pos) {
            if !b.is_ascii_digit() {
                break;
            }
            if weight > 0 {
                ns = ns.saturating_add((b.saturating_sub(b'0') as u32).saturating_mul(weight));
                weight /= 10;
            }
            pos = pos.saturating_add(1);
        }
        if pos == frac_start {
            return Err(YamlError::new(
                YamlErrorKind::InvalidDateTime,
                "小数秒の小数点の後ろに数字が必要です",
            ));
        }
    }
    let time = YamlTime::create(hour, minute, second, ns)?;
    let tail = bytes.get(pos..).unwrap_or(&[]);
    Ok((time, tail))
}

fn parse_offset_exact(bytes: &[u8]) -> YamlResult<YamlOffset> {
    if matches!(bytes, [b'Z' | b'z']) {
        return Ok(YamlOffset::Z);
    }
    if bytes.len() != 6 || bytes.get(3) != Some(&b':') {
        return Err(YamlError::new(
            YamlErrorKind::InvalidDateTime,
            "タイムゾーンオフセットは Z または ±HH:MM 形式で指定してください",
        ));
    }
    let negative = match bytes.first() {
        Some(&b'+') => false,
        Some(&b'-') => true,
        _ => {
            return Err(YamlError::new(
                YamlErrorKind::InvalidDateTime,
                "タイムゾーンオフセットの符号が不正です",
            ));
        }
    };
    let hh = parse_fixed_u8(bytes, 1, 2)?;
    let mm = parse_fixed_u8(bytes, 4, 2)?;
    YamlOffset::create(negative, hh, mm)
}
