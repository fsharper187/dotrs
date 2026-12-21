use alloc::string::String;
use core::fmt;
use dotrs_core::System::{DateOnly, JstDateTime, OffsetDateTime, TimeOnly, UtcDateTime};

use crate::error::{TomlError, TomlErrorKind, TomlResult};
use crate::options::{LeapSecondPolicy, TomlVersion};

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

/// TOML 暦日（`YYYY-MM-DD`）
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TomlDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl TomlDate {
    /// 実カレンダー検証を行って `TomlDate` を生成します。
    pub fn create(year: u16, month: u8, day: u8) -> TomlResult<Self> {
        let max_day = days_in_month(year, month);
        if max_day == 0 || day == 0 || day > max_day {
            return Err(TomlError::new(
                TomlErrorKind::InvalidDateTime,
                "暦日が実カレンダー上で有効ではありません",
            ));
        }
        Ok(Self { year, month, day })
    }

    /// `dotrs::System::DateOnly` へ変換します。
    pub fn to_date_only(self) -> TomlResult<DateOnly> {
        if self.year == 0 || self.year > 9999 {
            return Err(TomlError::new(
                TomlErrorKind::ValueOutOfRange,
                "DateOnly が表現できる年は 1..=9999 の範囲です",
            ));
        }
        DateOnly::from_ymd(self.year as i32, self.month, self.day).ok_or_else(|| {
            TomlError::new(
                TomlErrorKind::InvalidDateTime,
                "DateOnly への変換に失敗しました",
            )
        })
    }
}

impl fmt::Display for TomlDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// TOML 時刻（`HH:MM:SS[.nnnnnnnnn]`、RFC 3339 閏秒 `60` 保持対応）
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TomlTime {
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanosecond: u32,
}

impl TomlTime {
    /// 時刻範囲を検証して `TomlTime` を生成します（`second == 60` は `leap_policy` で制御）。
    pub fn create(
        hour: u8,
        minute: u8,
        second: u8,
        nanosecond: u32,
        leap_policy: LeapSecondPolicy,
    ) -> TomlResult<Self> {
        if hour > 23 {
            return Err(TomlError::new(
                TomlErrorKind::InvalidDateTime,
                "時刻の時は 00..=23 の範囲でなければなりません",
            ));
        }
        if minute > 59 {
            return Err(TomlError::new(
                TomlErrorKind::InvalidDateTime,
                "時刻の分は 00..=59 の範囲でなければなりません",
            ));
        }
        if nanosecond >= 1_000_000_000 {
            return Err(TomlError::new(
                TomlErrorKind::InvalidDateTime,
                "ナノ秒は 0..=999_999_999 の範囲でなければなりません",
            ));
        }
        let adj_second = if second == 60 {
            match leap_policy {
                LeapSecondPolicy::Allow => 60,
                LeapSecondPolicy::ClampTo59 => 59,
                LeapSecondPolicy::Reject => {
                    return Err(TomlError::new(
                        TomlErrorKind::InvalidDateTime,
                        "閏秒 :60 は設定により拒否されました",
                    ));
                }
            }
        } else if second <= 59 {
            second
        } else {
            return Err(TomlError::new(
                TomlErrorKind::InvalidDateTime,
                "時刻の秒は 00..=60 の範囲でなければなりません",
            ));
        };
        Ok(Self {
            hour,
            minute,
            second: adj_second,
            nanosecond,
        })
    }

    /// `dotrs::System::TimeOnly` へ厳密変換します（閏秒 `:60` はエラー）。
    pub fn to_time_only(self) -> TomlResult<TimeOnly> {
        if self.second == 60 {
            return Err(TomlError::new(
                TomlErrorKind::ValueOutOfRange,
                "閏秒 :60 は dotrs_core::System::TimeOnly へ厳密変換できません",
            ));
        }
        TimeOnly::from_hms_nano(self.hour, self.minute, self.second, self.nanosecond).ok_or_else(
            || {
                TomlError::new(
                    TomlErrorKind::InvalidDateTime,
                    "TimeOnly への変換に失敗しました",
                )
            },
        )
    }

    /// 閏秒 `:60` を `59` 秒へ安全丸めして `dotrs::System::TimeOnly` へ変換します。
    pub fn to_time_only_clamped_leap(self) -> TomlResult<TimeOnly> {
        let sec = if self.second == 60 { 59 } else { self.second };
        TimeOnly::from_hms_nano(self.hour, self.minute, sec, self.nanosecond).ok_or_else(|| {
            TomlError::new(
                TomlErrorKind::InvalidDateTime,
                "TimeOnly への変換に失敗しました",
            )
        })
    }
}

impl fmt::Display for TomlTime {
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
pub enum TomlOffset {
    /// `Z` / `z`
    Z,
    /// `±HH:MM`（分単位 `-1439..=1439`）
    Custom { minutes: i16 },
}

impl TomlOffset {
    /// オフセット（分）を返します。
    pub const fn total_minutes(self) -> i16 {
        match self {
            Self::Z => 0,
            Self::Custom { minutes } => minutes,
        }
    }

    /// 時・分から `TomlOffset` を生成します（時 `00..=23`、分 `00..=59` 検証）。
    pub fn create(negative: bool, hours: u8, mins: u8) -> TomlResult<Self> {
        if hours > 23 || mins > 59 {
            return Err(TomlError::new(
                TomlErrorKind::InvalidDateTime,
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

impl fmt::Display for TomlOffset {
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

/// RFC 3339 準拠の TOML 日時 4 種
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TomlDateTime {
    OffsetDateTime {
        date: TomlDate,
        time: TomlTime,
        offset: TomlOffset,
    },
    LocalDateTime {
        date: TomlDate,
        time: TomlTime,
    },
    LocalDate(TomlDate),
    LocalTime(TomlTime),
}

impl TomlDateTime {
    /// RFC 3339 文字列を解析します（バージョンと閏秒ポリシーに従う）。
    pub fn parse_with(
        text: &str,
        version: TomlVersion,
        leap_policy: LeapSecondPolicy,
    ) -> TomlResult<Self> {
        let bytes = text.as_bytes();
        if bytes.len() >= 10 && bytes.get(4) == Some(&b'-') && bytes.get(7) == Some(&b'-') {
            let year = parse_fixed_u16(bytes, 0, 4)?;
            let month = parse_fixed_u8(bytes, 5, 2)?;
            let day = parse_fixed_u8(bytes, 8, 2)?;
            let date = TomlDate::create(year, month, day)?;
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
                return Err(TomlError::new(
                    TomlErrorKind::InvalidDateTime,
                    "日付と時刻の区切りは T / t / 単一半角スペースでなければなりません",
                ));
            }
            let Some(time_and_off) = rest.get(1..) else {
                return Err(TomlError::new(
                    TomlErrorKind::InvalidDateTime,
                    "日付区切りの後に時刻が必要です",
                ));
            };
            let (time, tail) = parse_time_prefix(time_and_off, version, leap_policy)?;
            if tail.is_empty() {
                return Ok(Self::LocalDateTime { date, time });
            }
            let offset = parse_offset_exact(tail)?;
            return Ok(Self::OffsetDateTime { date, time, offset });
        }

        let (time, tail) = parse_time_prefix(bytes, version, leap_policy)?;
        if !tail.is_empty() {
            return Err(TomlError::new(
                TomlErrorKind::InvalidDateTime,
                "ローカル時刻の末尾に余分な文字があります",
            ));
        }
        Ok(Self::LocalTime(time))
    }

    /// `dotrs::System::OffsetDateTime` へ厳密変換します（閏秒 `:60` やオフセット範囲外はエラー）。
    pub fn to_offset_date_time(&self) -> TomlResult<OffsetDateTime> {
        self.convert_to_offset_dt(false)
    }

    /// 閏秒 `:60` を `59` 秒へ安全丸めして `OffsetDateTime` へ変換します。
    pub fn to_offset_date_time_clamped_leap(&self) -> TomlResult<OffsetDateTime> {
        self.convert_to_offset_dt(true)
    }

    fn convert_to_offset_dt(&self, clamp_leap: bool) -> TomlResult<OffsetDateTime> {
        let Self::OffsetDateTime { date, time, offset } = *self else {
            return Err(TomlError::new(
                TomlErrorKind::TypeMismatch,
                "OffsetDateTime への変換にはオフセット付き日時が必要です",
            ));
        };
        if date.year == 0 || date.year > 9999 {
            return Err(TomlError::new(
                TomlErrorKind::ValueOutOfRange,
                "dotrs の日時型が表現できる年は 1..=9999 の範囲です",
            ));
        }
        let sec = if time.second == 60 {
            if clamp_leap {
                59
            } else {
                return Err(TomlError::new(
                    TomlErrorKind::ValueOutOfRange,
                    "閏秒 :60 は dotrs_core::System::OffsetDateTime へ厳密変換できません",
                ));
            }
        } else {
            time.second
        };
        let mins = offset.total_minutes();
        if !(OffsetDateTime::MIN_OFFSET_MINUTES..=OffsetDateTime::MAX_OFFSET_MINUTES)
            .contains(&mins)
        {
            return Err(TomlError::new(
                TomlErrorKind::ValueOutOfRange,
                "dotrs_core::System::OffsetDateTime のオフセット範囲 (-14:00..=+14:00) を超えています",
            ));
        }
        OffsetDateTime::from_ymd_hms_nano_offset(
            date.year as i32,
            date.month,
            date.day,
            time.hour,
            time.minute,
            sec,
            time.nanosecond,
            mins,
        )
        .ok_or_else(|| {
            TomlError::new(
                TomlErrorKind::InvalidDateTime,
                "OffsetDateTime への変換に失敗しました",
            )
        })
    }

    /// `dotrs::System::UtcDateTime` へ厳密変換します。
    pub fn to_utc_date_time(&self) -> TomlResult<UtcDateTime> {
        Ok(self.to_offset_date_time()?.to_utc())
    }

    /// 閏秒 `:60` を `59` 秒へ丸めて `UtcDateTime` へ変換します。
    pub fn to_utc_date_time_clamped_leap(&self) -> TomlResult<UtcDateTime> {
        Ok(self.to_offset_date_time_clamped_leap()?.to_utc())
    }

    /// `dotrs::System::JstDateTime` へ厳密変換します。
    pub fn to_jst_date_time(&self) -> TomlResult<JstDateTime> {
        Ok(self.to_offset_date_time()?.to_jst())
    }

    /// 閏秒 `:60` を `59` 秒へ丸めて `JstDateTime` へ変換します。
    pub fn to_jst_date_time_clamped_leap(&self) -> TomlResult<JstDateTime> {
        Ok(self.to_offset_date_time_clamped_leap()?.to_jst())
    }

    /// `dotrs::System::DateOnly` へ変換します（`LocalDate` 必須）。
    pub fn to_date_only(&self) -> TomlResult<DateOnly> {
        let Self::LocalDate(date) = *self else {
            return Err(TomlError::new(
                TomlErrorKind::TypeMismatch,
                "DateOnly への変換にはローカル日付が必要です",
            ));
        };
        date.to_date_only()
    }

    /// `dotrs::System::TimeOnly` へ厳密変換します（`LocalTime` 必須、`:60` はエラー）。
    pub fn to_time_only(&self) -> TomlResult<TimeOnly> {
        let Self::LocalTime(time) = *self else {
            return Err(TomlError::new(
                TomlErrorKind::TypeMismatch,
                "TimeOnly への変換にはローカル時刻が必要です",
            ));
        };
        time.to_time_only()
    }

    /// 閏秒 `:60` を `59` 秒へ丸めて `TimeOnly` へ変換します。
    pub fn to_time_only_clamped_leap(&self) -> TomlResult<TimeOnly> {
        let Self::LocalTime(time) = *self else {
            return Err(TomlError::new(
                TomlErrorKind::TypeMismatch,
                "TimeOnly への変換にはローカル時刻が必要です",
            ));
        };
        time.to_time_only_clamped_leap()
    }

    /// 正規 RFC 3339 文字列へ変換します。
    pub fn to_rfc3339(&self) -> String {
        alloc::format!("{self}")
    }
}

impl fmt::Display for TomlDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::OffsetDateTime { date, time, offset } => write!(f, "{date}T{time}{offset}"),
            Self::LocalDateTime { date, time } => write!(f, "{date}T{time}"),
            Self::LocalDate(date) => write!(f, "{date}"),
            Self::LocalTime(time) => write!(f, "{time}"),
        }
    }
}

impl From<OffsetDateTime> for TomlDateTime {
    fn from(dt: OffsetDateTime) -> Self {
        let (y, m, d, hh, mm, ss) = dt.to_ymd_hms();
        let mins = dt.offset_minutes();
        let offset = if mins == 0 {
            TomlOffset::Z
        } else {
            TomlOffset::Custom { minutes: mins }
        };
        Self::OffsetDateTime {
            date: TomlDate {
                year: y.clamp(0, u16::MAX as i32) as u16,
                month: m,
                day: d,
            },
            time: TomlTime {
                hour: hh,
                minute: mm,
                second: ss,
                nanosecond: dt.subsec_nanos(),
            },
            offset,
        }
    }
}

impl From<UtcDateTime> for TomlDateTime {
    fn from(dt: UtcDateTime) -> Self {
        let (y, m, d, hh, mm, ss) = dt.to_ymd_hms();
        Self::OffsetDateTime {
            date: TomlDate {
                year: y.clamp(0, u16::MAX as i32) as u16,
                month: m,
                day: d,
            },
            time: TomlTime {
                hour: hh,
                minute: mm,
                second: ss,
                nanosecond: dt.subsec_nanos(),
            },
            offset: TomlOffset::Z,
        }
    }
}

impl From<JstDateTime> for TomlDateTime {
    fn from(dt: JstDateTime) -> Self {
        Self::from(dt.to_offset_date_time())
    }
}

impl From<DateOnly> for TomlDateTime {
    fn from(d: DateOnly) -> Self {
        let (y, m, day) = d.to_ymd();
        Self::LocalDate(TomlDate {
            year: y.clamp(0, u16::MAX as i32) as u16,
            month: m,
            day,
        })
    }
}

impl From<TimeOnly> for TomlDateTime {
    fn from(t: TimeOnly) -> Self {
        Self::LocalTime(TomlTime {
            hour: t.hour(),
            minute: t.minute(),
            second: t.second(),
            nanosecond: t.nanosecond(),
        })
    }
}

impl TryFrom<TomlDateTime> for OffsetDateTime {
    type Error = TomlError;

    fn try_from(value: TomlDateTime) -> Result<Self, Self::Error> {
        value.to_offset_date_time()
    }
}

impl TryFrom<&TomlDateTime> for OffsetDateTime {
    type Error = TomlError;

    fn try_from(value: &TomlDateTime) -> Result<Self, Self::Error> {
        value.to_offset_date_time()
    }
}

impl TryFrom<TomlDateTime> for UtcDateTime {
    type Error = TomlError;

    fn try_from(value: TomlDateTime) -> Result<Self, Self::Error> {
        value.to_utc_date_time()
    }
}

impl TryFrom<&TomlDateTime> for UtcDateTime {
    type Error = TomlError;

    fn try_from(value: &TomlDateTime) -> Result<Self, Self::Error> {
        value.to_utc_date_time()
    }
}

impl TryFrom<TomlDateTime> for JstDateTime {
    type Error = TomlError;

    fn try_from(value: TomlDateTime) -> Result<Self, Self::Error> {
        value.to_jst_date_time()
    }
}

impl TryFrom<&TomlDateTime> for JstDateTime {
    type Error = TomlError;

    fn try_from(value: &TomlDateTime) -> Result<Self, Self::Error> {
        value.to_jst_date_time()
    }
}

impl TryFrom<TomlDateTime> for DateOnly {
    type Error = TomlError;

    fn try_from(value: TomlDateTime) -> Result<Self, Self::Error> {
        value.to_date_only()
    }
}

impl TryFrom<&TomlDateTime> for DateOnly {
    type Error = TomlError;

    fn try_from(value: &TomlDateTime) -> Result<Self, Self::Error> {
        value.to_date_only()
    }
}

impl TryFrom<TomlDateTime> for TimeOnly {
    type Error = TomlError;

    fn try_from(value: TomlDateTime) -> Result<Self, Self::Error> {
        value.to_time_only()
    }
}

impl TryFrom<&TomlDateTime> for TimeOnly {
    type Error = TomlError;

    fn try_from(value: &TomlDateTime) -> Result<Self, Self::Error> {
        value.to_time_only()
    }
}

fn parse_fixed_u16(bytes: &[u8], start: usize, len: usize) -> TomlResult<u16> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| TomlError::new(TomlErrorKind::InvalidDateTime, "日時桁範囲が不正です"))?;
    let slice = bytes.get(start..end).ok_or_else(|| {
        TomlError::new(TomlErrorKind::InvalidDateTime, "日時の桁数が不足しています")
    })?;
    let mut val: u16 = 0;
    for &b in slice {
        if !b.is_ascii_digit() {
            return Err(TomlError::new(
                TomlErrorKind::InvalidDateTime,
                "日時に非数字文字が含まれています",
            ));
        }
        val = val
            .saturating_mul(10)
            .saturating_add((b.saturating_sub(b'0')) as u16);
    }
    Ok(val)
}

fn parse_fixed_u8(bytes: &[u8], start: usize, len: usize) -> TomlResult<u8> {
    let val = parse_fixed_u16(bytes, start, len)?;
    if val > (u8::MAX as u16) {
        return Err(TomlError::new(
            TomlErrorKind::InvalidDateTime,
            "日時要素が範囲外です",
        ));
    }
    Ok(val as u8)
}

fn parse_time_prefix(
    bytes: &[u8],
    version: TomlVersion,
    leap_policy: LeapSecondPolicy,
) -> TomlResult<(TomlTime, &[u8])> {
    if bytes.len() < 5 || bytes.get(2) != Some(&b':') {
        return Err(TomlError::new(
            TomlErrorKind::InvalidDateTime,
            "時刻は HH:MM:SS 形式で指定してください",
        ));
    }
    let hour = parse_fixed_u8(bytes, 0, 2)?;
    let minute = parse_fixed_u8(bytes, 3, 2)?;
    let mut pos: usize = 5;

    let (second, nanos) = if bytes.get(pos) == Some(&b':') {
        pos = pos.saturating_add(1);
        let sec = parse_fixed_u8(bytes, pos, 2)?;
        pos = pos.saturating_add(2);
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
                return Err(TomlError::new(
                    TomlErrorKind::InvalidDateTime,
                    "小数秒の小数点の後ろに数字が必要です",
                ));
            }
        }
        (sec, ns)
    } else if version == TomlVersion::V1_1 {
        (0, 0)
    } else {
        return Err(TomlError::new(
            TomlErrorKind::InvalidDateTime,
            "TOML v1.0.0 では時刻の秒指定が必須です",
        ));
    };

    let time = TomlTime::create(hour, minute, second, nanos, leap_policy)?;
    let tail = bytes.get(pos..).unwrap_or(&[]);
    Ok((time, tail))
}

fn parse_offset_exact(bytes: &[u8]) -> TomlResult<TomlOffset> {
    if matches!(bytes, [b'Z' | b'z']) {
        return Ok(TomlOffset::Z);
    }
    if bytes.len() != 6 || bytes.get(3) != Some(&b':') {
        return Err(TomlError::new(
            TomlErrorKind::InvalidDateTime,
            "タイムゾーンオフセットは Z または ±HH:MM 形式で指定してください",
        ));
    }
    let negative = match bytes.first() {
        Some(&b'+') => false,
        Some(&b'-') => true,
        _ => {
            return Err(TomlError::new(
                TomlErrorKind::InvalidDateTime,
                "タイムゾーンオフセットの符号が不正です",
            ));
        }
    };
    let hh = parse_fixed_u8(bytes, 1, 2)?;
    let mm = parse_fixed_u8(bytes, 4, 2)?;
    TomlOffset::create(negative, hh, mm)
}
