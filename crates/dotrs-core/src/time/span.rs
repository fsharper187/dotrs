use core::fmt;
use core::ops::{Add, AddAssign, Neg, Sub, SubAssign};
use core::str::FromStr;
use core::time::Duration;

use super::{
    NANOS_PER_DAY, NANOS_PER_HOUR, NANOS_PER_MICRO, NANOS_PER_MILLI, NANOS_PER_MINUTE,
    NANOS_PER_SEC, parse_subsec_nanos, parse_u64_digits,
};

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
            nanos: (micros as i128) * NANOS_PER_MICRO,
        }
    }

    pub const fn from_millis(millis: i64) -> Self {
        Self {
            nanos: (millis as i128) * NANOS_PER_MILLI,
        }
    }

    pub const fn from_secs(secs: i64) -> Self {
        Self {
            nanos: (secs as i128) * NANOS_PER_SEC,
        }
    }

    pub const fn from_minutes(minutes: i64) -> Self {
        Self {
            nanos: (minutes as i128) * NANOS_PER_MINUTE,
        }
    }

    pub const fn from_hours(hours: i64) -> Self {
        Self {
            nanos: (hours as i128) * NANOS_PER_HOUR,
        }
    }

    pub const fn from_days(days: i64) -> Self {
        Self {
            nanos: (days as i128) * NANOS_PER_DAY,
        }
    }

    pub const fn total_nanos(&self) -> i128 {
        self.nanos
    }

    pub const fn total_micros(&self) -> i64 {
        (self.nanos / NANOS_PER_MICRO) as i64
    }

    pub const fn total_millis(&self) -> i64 {
        (self.nanos / NANOS_PER_MILLI) as i64
    }

    pub const fn total_secs(&self) -> i64 {
        (self.nanos / NANOS_PER_SEC) as i64
    }

    pub fn total_secs_f64(&self) -> f64 {
        let secs = (self.nanos / NANOS_PER_SEC) as i64;
        let rem_nanos = (self.nanos % NANOS_PER_SEC) as i64;
        (secs as f64) + (rem_nanos as f64) / 1_000_000_000.0
    }

    pub fn total_minutes_f64(&self) -> f64 {
        let mins = (self.nanos / NANOS_PER_MINUTE) as i64;
        let rem_nanos = (self.nanos % NANOS_PER_MINUTE) as i64;
        (mins as f64) + (rem_nanos as f64) / 60_000_000_000.0
    }

    pub fn total_hours_f64(&self) -> f64 {
        let hours = (self.nanos / NANOS_PER_HOUR) as i64;
        let rem_nanos = (self.nanos % NANOS_PER_HOUR) as i64;
        (hours as f64) + (rem_nanos as f64) / 3_600_000_000_000.0
    }

    pub fn total_days_f64(&self) -> f64 {
        let days = (self.nanos / NANOS_PER_DAY) as i64;
        let rem_nanos = (self.nanos % NANOS_PER_DAY) as i64;
        (days as f64) + (rem_nanos as f64) / 86_400_000_000_000.0
    }

    pub const fn days(&self) -> i64 {
        (self.nanos / NANOS_PER_DAY) as i64
    }

    pub const fn hours(&self) -> i32 {
        ((self.nanos / NANOS_PER_HOUR) % 24) as i32
    }

    pub const fn minutes(&self) -> i32 {
        ((self.nanos / NANOS_PER_MINUTE) % 60) as i32
    }

    pub const fn seconds(&self) -> i32 {
        ((self.nanos / NANOS_PER_SEC) % 60) as i32
    }

    pub const fn milliseconds(&self) -> i32 {
        ((self.nanos / NANOS_PER_MILLI) % 1_000) as i32
    }

    pub const fn microseconds(&self) -> i32 {
        ((self.nanos / NANOS_PER_MICRO) % 1_000) as i32
    }

    pub const fn nanoseconds(&self) -> i32 {
        (self.nanos % 1_000) as i32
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
        let secs = self.nanos / NANOS_PER_SEC;
        if secs > (u64::MAX as i128) {
            return None;
        }
        let subsec_nanos = (self.nanos % NANOS_PER_SEC) as u32;
        Some(Duration::new(secs as u64, subsec_nanos))
    }

    /// `"01:30:00"`, `"-1.02:03:04.500"`, `"10s"`, `"500ms"`, `"2h"` 等をパースします。
    pub fn try_parse(text: &str) -> Option<Self> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return None;
        }
        let (negative, rest) = if let Some(s) = trimmed.strip_prefix('-') {
            (true, s)
        } else if let Some(s) = trimmed.strip_prefix('+') {
            (false, s)
        } else {
            (false, trimmed)
        };
        if rest.is_empty() {
            return None;
        }

        let abs_nanos = if rest.contains(':') {
            parse_colon_span(rest)?
        } else {
            parse_unit_span(rest)?
        };

        let signed = if negative {
            abs_nanos.checked_neg()?
        } else {
            abs_nanos
        };
        Some(Self { nanos: signed })
    }
}

fn parse_colon_span(rest: &str) -> Option<i128> {
    let mut parts = rest.split(':');
    let first = parts.next()?;
    let min_str = parts.next()?;
    let sec_and_frac = parts.next();
    if parts.next().is_some() {
        return None;
    }

    let (days, hour_str) = if let Some((d_str, h_str)) = first.split_once('.') {
        (parse_u64_digits(d_str.as_bytes())? as i128, h_str)
    } else {
        (0i128, first)
    };

    if hour_str.len() > 2 || min_str.len() > 2 {
        return None;
    }
    let hours = parse_u64_digits(hour_str.as_bytes())?;
    let minutes = parse_u64_digits(min_str.as_bytes())?;
    if hours > 23 || minutes > 59 {
        return None;
    }

    let (seconds, subsec_nanos) = if let Some(sec_part) = sec_and_frac {
        if let Some((s_str, f_str)) = sec_part.split_once('.') {
            if s_str.len() > 2 {
                return None;
            }
            let s = parse_u64_digits(s_str.as_bytes())?;
            let f = parse_subsec_nanos(f_str.as_bytes())?;
            (s, f as i128)
        } else {
            if sec_part.len() > 2 {
                return None;
            }
            (parse_u64_digits(sec_part.as_bytes())?, 0i128)
        }
    } else {
        (0u64, 0i128)
    };
    if seconds > 59 {
        return None;
    }

    let total = days
        .checked_mul(NANOS_PER_DAY)?
        .checked_add((hours as i128).checked_mul(NANOS_PER_HOUR)?)?
        .checked_add((minutes as i128).checked_mul(NANOS_PER_MINUTE)?)?
        .checked_add((seconds as i128).checked_mul(NANOS_PER_SEC)?)?
        .checked_add(subsec_nanos)?;
    Some(total)
}

fn parse_unit_span(rest: &str) -> Option<i128> {
    let bytes = rest.as_bytes();
    let mut idx = 0usize;
    let mut saw_dot = false;
    while let Some(&b) = bytes.get(idx) {
        if b.is_ascii_digit() {
            idx = idx.saturating_add(1);
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
            idx = idx.saturating_add(1);
        } else {
            break;
        }
    }

    let num_part = rest.get(..idx)?;
    let unit_part = rest.get(idx..)?.trim();
    if num_part.is_empty() || unit_part.is_empty() {
        return None;
    }

    let unit_nanos: i128 = match unit_part {
        "ns" => 1,
        "us" | "µs" | "μs" => NANOS_PER_MICRO,
        "ms" => NANOS_PER_MILLI,
        "s" => NANOS_PER_SEC,
        "m" => NANOS_PER_MINUTE,
        "h" => NANOS_PER_HOUR,
        "d" => NANOS_PER_DAY,
        _ => return None,
    };

    if let Some((int_str, frac_str)) = num_part.split_once('.') {
        if unit_nanos == 1 || frac_str.is_empty() || frac_str.len() > 9 {
            return None;
        }
        let int_val = parse_u64_digits(int_str.as_bytes())? as i128;
        let frac_val = parse_u64_digits(frac_str.as_bytes())? as i128;
        let mut pow10: i128 = 1;
        for _ in 0..frac_str.len() {
            pow10 = pow10.checked_mul(10)?;
        }
        let scaled = frac_val.checked_mul(unit_nanos)?;
        let frac_nanos = scaled / pow10;
        let int_nanos = int_val.checked_mul(unit_nanos)?;
        int_nanos.checked_add(frac_nanos)
    } else {
        let int_val = parse_u64_digits(num_part.as_bytes())? as i128;
        int_val.checked_mul(unit_nanos)
    }
}

impl FromStr for TimeSpan {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_parse(s).ok_or(())
    }
}

impl From<Duration> for TimeSpan {
    fn from(d: Duration) -> Self {
        let nanos = (d.as_secs() as i128) * NANOS_PER_SEC + (d.subsec_nanos() as i128);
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
