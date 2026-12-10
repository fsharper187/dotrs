mod civil;
mod offset;
mod span;
mod utc;

pub use civil::{DateOnly, DayOfWeek, TimeOnly};
pub use offset::{JstDateTime, OffsetDateTime, local_utc_offset, local_utc_offset_minutes};
pub use span::TimeSpan;
pub use utc::UtcDateTime;

pub(super) const NANOS_PER_MICRO: i128 = 1_000;
pub(super) const NANOS_PER_MILLI: i128 = 1_000_000;
pub(super) const NANOS_PER_SEC: i128 = 1_000_000_000;
pub(super) const NANOS_PER_MINUTE: i128 = 60_000_000_000;
pub(super) const NANOS_PER_HOUR: i128 = 3_600_000_000_000;
pub(super) const NANOS_PER_DAY: i128 = 86_400_000_000_000;
pub(super) const NANOS_PER_DAY_U64: u64 = 86_400_000_000_000;

pub(super) const MIN_DAYS_SINCE_EPOCH: i32 = -719_162; // 0001-01-01
pub(super) const MAX_DAYS_SINCE_EPOCH: i32 = 2_932_896; // 9999-12-31

pub(super) const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

pub(super) const fn days_in_month(year: i32, month: u8) -> u8 {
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

pub(super) const fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

pub(super) const fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days.saturating_add(719_468);
    let era = if z >= 0 { z } else { z.saturating_sub(146_096) } / 146_097;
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

pub(super) const fn day_of_year_from_ymd(year: i32, month: u8, day: u8) -> u16 {
    let mut total: u16 = 0;
    let mut m: u8 = 1;
    while m < month {
        total += days_in_month(year, m) as u16;
        m += 1;
    }
    total + (day as u16)
}

pub(super) fn ymd_hms_to_unix_nanos(
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    nano: u32,
) -> Option<i128> {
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
    Some((total_secs as i128) * NANOS_PER_SEC + (nano as i128))
}

pub(super) fn unix_secs_to_ymd_hms(total_secs: i64) -> (i32, u8, u8, u8, u8, u8) {
    let days = total_secs.div_euclid(86_400);
    let sec_of_day = total_secs.rem_euclid(86_400) as u32;

    let (year, month, day) = civil_from_days(days);
    let hour = (sec_of_day / 3_600) as u8;
    let minute = ((sec_of_day % 3_600) / 60) as u8;
    let second = (sec_of_day % 60) as u8;
    (year, month, day, hour, minute, second)
}

pub(super) fn parse_u32_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut value: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(value)
}

pub(super) fn parse_u64_digits(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(value)
}

pub(super) fn parse_subsec_nanos(frac: &[u8]) -> Option<u32> {
    if frac.is_empty() || frac.len() > 9 {
        return None;
    }
    let mut nano: u32 = 0;
    let mut scale: u32 = 100_000_000;
    for &b in frac {
        if !b.is_ascii_digit() {
            return None;
        }
        nano = nano.saturating_add(((b - b'0') as u32).saturating_mul(scale));
        scale /= 10;
    }
    Some(nano)
}

pub(super) fn parse_iso_datetime_prefix(
    bytes: &[u8],
) -> Option<(i32, u8, u8, u8, u8, u8, u32, &[u8])> {
    if bytes.len() < 19 {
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
    let mut rest_idx: usize = 19;
    if bytes.get(19) == Some(&b'.') {
        let after_dot = bytes.get(20..)?;
        let digit_len = after_dot.iter().take_while(|b| b.is_ascii_digit()).count();
        let frac = after_dot.get(..digit_len)?;
        nano = parse_subsec_nanos(frac)?;
        rest_idx = 20usize.saturating_add(digit_len);
    }

    let rest = bytes.get(rest_idx..)?;
    Some((year, month, day, hour, minute, second, nano, rest))
}
