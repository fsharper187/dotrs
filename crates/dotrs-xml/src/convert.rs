use alloc::format;
use alloc::string::String;
use dotrs_core::System::{DateOnly, JstDateTime, OffsetDateTime, TimeOnly, TimeSpan, UtcDateTime};

use crate::char_rules::{
    is_name_char, is_name_start_char, is_nc_name_char, is_nc_name_start_char, trim_xml_whitespace,
    validate_name, validate_nc_name, validate_xml_text_chars,
};
use crate::error::{XmlError, XmlErrorKind, XmlResult};

/// `.NET` `System.Xml.XmlConvert` 互換の名前エスケープ・XSD 型変換ユーティリティ
pub struct XmlConvert;

impl XmlConvert {
    /// XML `Name`（コロン `:` を許容）として不正な文字を `_xHHHH_` / `_xHHHHHHHH_` 形式へ可逆変換します。
    pub fn encode_name(name: &str) -> String {
        encode_name_impl(name, false)
    }

    /// XML `NCName`（コロン `:` もエスケープ対象）として不正な文字を可逆変換します。
    pub fn encode_local_name(name: &str) -> String {
        encode_name_impl(name, true)
    }

    /// `encode_name` / `encode_local_name` で変換された `_xHHHH_` / `_xHHHHHHHH_` を復元します。
    pub fn decode_name(name: &str) -> String {
        let mut out = String::with_capacity(name.len());
        let mut pos = 0usize;
        while let Some(rest) = name.get(pos..) {
            if let Some((decoded_ch, consumed)) = try_decode_hex_escape(rest) {
                if (0xD800..=0xDBFF).contains(&decoded_ch)
                    && let Some(after_hi) = rest.get(consumed..)
                    && let Some((lo_code, lo_consumed)) = try_decode_hex_escape(after_hi)
                    && (0xDC00..=0xDFFF).contains(&lo_code)
                {
                    let cp = 0x10000u32
                        .saturating_add((decoded_ch.saturating_sub(0xD800)) << 10)
                        .saturating_add(lo_code.saturating_sub(0xDC00));
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                        pos = pos.saturating_add(consumed).saturating_add(lo_consumed);
                        continue;
                    }
                }
                if let Some(ch) = char::from_u32(decoded_ch) {
                    out.push(ch);
                    pos = pos.saturating_add(consumed);
                    continue;
                }
            }
            let Some(ch) = rest.chars().next() else {
                break;
            };
            out.push(ch);
            pos = pos.saturating_add(ch.len_utf8());
        }
        out
    }

    /// 文字列が XML 1.0 `Name` として有効か検証し、そのまま返します。
    pub fn verify_name(name: &str) -> XmlResult<&str> {
        validate_name(name, 65_536)?;
        Ok(name)
    }

    /// 文字列が Namespaces in XML 1.0 `NCName` として有効か検証し、そのまま返します。
    pub fn verify_nc_name(name: &str) -> XmlResult<&str> {
        validate_nc_name(name, 65_536)?;
        Ok(name)
    }

    /// 文字列内の全文字が XML 1.0 許容文字か検証し、そのまま返します。
    pub fn verify_xml_chars(text: &str) -> XmlResult<&str> {
        validate_xml_text_chars(text)?;
        Ok(text)
    }

    /// XSD `boolean`（`"true"`, `"false"`, `"1"`, `"0"`）を厳格解析します。
    pub fn to_boolean(s: &str) -> XmlResult<bool> {
        match trim_xml_whitespace(s) {
            "true" | "1" => Ok(true),
            "false" | "0" => Ok(false),
            other => Err(XmlError::new(
                XmlErrorKind::InvalidValue,
                format!("XSD boolean として不正な値です: '{other}'"),
            )),
        }
    }

    pub const fn format_boolean(value: bool) -> &'static str {
        if value { "true" } else { "false" }
    }

    pub fn to_i32(s: &str) -> XmlResult<i32> {
        let trimmed = trim_xml_whitespace(s);
        trimmed.parse::<i32>().map_err(|_| {
            XmlError::new(
                XmlErrorKind::InvalidValue,
                format!("XSD int (i32) として不正な値です: '{trimmed}'"),
            )
        })
    }

    pub fn format_i32(value: i32) -> String {
        format!("{value}")
    }

    pub fn to_i64(s: &str) -> XmlResult<i64> {
        let trimmed = trim_xml_whitespace(s);
        trimmed.parse::<i64>().map_err(|_| {
            XmlError::new(
                XmlErrorKind::InvalidValue,
                format!("XSD long (i64) として不正な値です: '{trimmed}'"),
            )
        })
    }

    pub fn format_i64(value: i64) -> String {
        format!("{value}")
    }

    pub fn to_u64(s: &str) -> XmlResult<u64> {
        let trimmed = trim_xml_whitespace(s);
        trimmed.parse::<u64>().map_err(|_| {
            XmlError::new(
                XmlErrorKind::InvalidValue,
                format!("XSD unsignedLong (u64) として不正な値です: '{trimmed}'"),
            )
        })
    }

    pub fn format_u64(value: u64) -> String {
        format!("{value}")
    }

    /// XSD `float`（`"INF"`, `"-INF"`, `"NaN"` 対応）を厳格解析します。
    pub fn to_f32(s: &str) -> XmlResult<f32> {
        let trimmed = trim_xml_whitespace(s);
        match trimmed {
            "INF" => Ok(f32::INFINITY),
            "-INF" => Ok(f32::NEG_INFINITY),
            "NaN" => Ok(f32::NAN),
            _ => {
                if !is_xsd_float_lexical(trimmed) {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidValue,
                        format!("XSD float として不正な字句です: '{trimmed}'"),
                    ));
                }
                trimmed.parse::<f32>().map_err(|_| {
                    XmlError::new(
                        XmlErrorKind::InvalidValue,
                        format!("XSD float の変換に失敗しました: '{trimmed}'"),
                    )
                })
            }
        }
    }

    pub fn format_f32(value: f32) -> String {
        if value.is_nan() {
            String::from("NaN")
        } else if value.is_infinite() {
            if value.is_sign_negative() {
                String::from("-INF")
            } else {
                String::from("INF")
            }
        } else if value == 0.0 && value.is_sign_negative() {
            String::from("-0")
        } else {
            format!("{value}")
        }
    }

    /// XSD `double`（`"INF"`, `"-INF"`, `"NaN"` 対応）を厳格解析します。
    pub fn to_f64(s: &str) -> XmlResult<f64> {
        let trimmed = trim_xml_whitespace(s);
        match trimmed {
            "INF" => Ok(f64::INFINITY),
            "-INF" => Ok(f64::NEG_INFINITY),
            "NaN" => Ok(f64::NAN),
            _ => {
                if !is_xsd_float_lexical(trimmed) {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidValue,
                        format!("XSD double として不正な字句です: '{trimmed}'"),
                    ));
                }
                trimmed.parse::<f64>().map_err(|_| {
                    XmlError::new(
                        XmlErrorKind::InvalidValue,
                        format!("XSD double の変換に失敗しました: '{trimmed}'"),
                    )
                })
            }
        }
    }

    pub fn format_f64(value: f64) -> String {
        if value.is_nan() {
            String::from("NaN")
        } else if value.is_infinite() {
            if value.is_sign_negative() {
                String::from("-INF")
            } else {
                String::from("INF")
            }
        } else if value == 0.0 && value.is_sign_negative() {
            String::from("-0")
        } else {
            format!("{value}")
        }
    }

    pub fn to_utc_date_time(s: &str) -> XmlResult<UtcDateTime> {
        let trimmed = trim_xml_whitespace(s);
        UtcDateTime::parse_iso8601(trimmed)
            .or_else(|| OffsetDateTime::parse_iso8601(trimmed).map(|o| o.to_utc()))
            .ok_or_else(|| {
                XmlError::new(
                    XmlErrorKind::InvalidValue,
                    format!("XSD dateTime (UTC) として不正な値です: '{trimmed}'"),
                )
            })
    }

    pub fn format_utc_date_time(value: UtcDateTime) -> String {
        value.to_iso8601()
    }

    pub fn to_offset_date_time(s: &str) -> XmlResult<OffsetDateTime> {
        let trimmed = trim_xml_whitespace(s);
        OffsetDateTime::parse_iso8601(trimmed).ok_or_else(|| {
            XmlError::new(
                XmlErrorKind::InvalidValue,
                format!("XSD dateTimeOffset として不正な値です: '{trimmed}'"),
            )
        })
    }

    pub fn format_offset_date_time(value: OffsetDateTime) -> String {
        value.to_iso8601()
    }

    pub fn to_jst_date_time(s: &str) -> XmlResult<JstDateTime> {
        let trimmed = trim_xml_whitespace(s);
        JstDateTime::parse_iso8601(trimmed)
            .or_else(|| JstDateTime::parse_local_jst(trimmed))
            .ok_or_else(|| {
                XmlError::new(
                    XmlErrorKind::InvalidValue,
                    format!("JST 日時として不正な値です: '{trimmed}'"),
                )
            })
    }

    pub fn format_jst_date_time(value: JstDateTime) -> String {
        value.to_iso8601()
    }

    pub fn to_date_only(s: &str) -> XmlResult<DateOnly> {
        let trimmed = trim_xml_whitespace(s);
        DateOnly::try_parse(trimmed).ok_or_else(|| {
            XmlError::new(
                XmlErrorKind::InvalidValue,
                format!("XSD date として不正な値です: '{trimmed}'"),
            )
        })
    }

    pub fn format_date_only(value: DateOnly) -> String {
        value.to_iso8601()
    }

    pub fn to_time_only(s: &str) -> XmlResult<TimeOnly> {
        let trimmed = trim_xml_whitespace(s);
        TimeOnly::try_parse(trimmed).ok_or_else(|| {
            XmlError::new(
                XmlErrorKind::InvalidValue,
                format!("XSD time として不正な値です: '{trimmed}'"),
            )
        })
    }

    pub fn format_time_only(value: TimeOnly) -> String {
        value.to_iso8601()
    }

    /// ISO 8601 期間表記 `[-]P[nD][T[nH][nM][n[.f...]S]]` を `TimeSpan` へ変換します。
    pub fn to_time_span(s: &str) -> XmlResult<TimeSpan> {
        let trimmed = trim_xml_whitespace(s);
        parse_xsd_duration(trimmed).ok_or_else(|| {
            XmlError::new(
                XmlErrorKind::InvalidValue,
                format!("XSD duration として不正な値です: '{trimmed}'"),
            )
        })
    }

    /// `TimeSpan` を ISO 8601 期間表記（例: `"PT1H30M"`, `"-P2DT3H4M5.5S"`, `"PT0S"`）へ整形します。
    pub fn format_time_span(value: TimeSpan) -> String {
        let total_nanos = value.total_nanos();
        if total_nanos == 0 {
            return String::from("PT0S");
        }
        let neg = total_nanos < 0;
        let abs = total_nanos.unsigned_abs();
        let total_secs = abs / 1_000_000_000;
        let rem_nanos = (abs % 1_000_000_000) as u32;
        let days = total_secs / 86_400;
        let day_rem = total_secs % 86_400;
        let hours = day_rem / 3_600;
        let mins = (day_rem % 3_600) / 60;
        let secs = day_rem % 60;

        let mut out = String::new();
        if neg {
            out.push('-');
        }
        out.push('P');
        if days > 0 {
            out.push_str(&format!("{days}D"));
        }
        if hours > 0 || mins > 0 || secs > 0 || rem_nanos > 0 {
            out.push('T');
            if hours > 0 {
                out.push_str(&format!("{hours}H"));
            }
            if mins > 0 {
                out.push_str(&format!("{mins}M"));
            }
            if secs > 0 || rem_nanos > 0 {
                out.push_str(&format!("{secs}"));
                if rem_nanos > 0 {
                    let mut frac = rem_nanos;
                    let mut width = 9usize;
                    while width > 1 && frac.is_multiple_of(10) {
                        frac /= 10;
                        width = width.saturating_sub(1);
                    }
                    let frac_str = format!("{frac:09}");
                    if let Some(trimmed_frac) = frac_str.get(9usize.saturating_sub(width)..) {
                        out.push('.');
                        out.push_str(trimmed_frac);
                    }
                }
                out.push('S');
            }
        }
        out
    }
}

fn encode_name_impl(name: &str, local_only: bool) -> String {
    let mut out = String::with_capacity(name.len());
    let mut is_first = true;
    let mut pos = 0usize;
    while let Some(rest) = name.get(pos..) {
        let Some(ch) = rest.chars().next() else {
            break;
        };
        let valid = if local_only {
            if is_first {
                is_nc_name_start_char(ch)
            } else {
                is_nc_name_char(ch)
            }
        } else if is_first {
            is_name_start_char(ch)
        } else {
            is_name_char(ch)
        };
        let cp = ch as u32;
        if cp >= 0x10000 {
            out.push_str(&format!("_x{cp:08X}_"));
        } else if !valid {
            out.push_str(&format!("_x{cp:04X}_"));
        } else if ch == '_' && is_escape_collision_prefix(rest) {
            out.push_str("_x005F_");
        } else {
            out.push(ch);
        }
        pos = pos.saturating_add(ch.len_utf8());
        is_first = false;
    }
    out
}

fn is_escape_collision_prefix(rest: &str) -> bool {
    let Some(after) = rest.strip_prefix("_x") else {
        return false;
    };
    if let Some(h4) = after.get(..4)
        && h4.bytes().all(|b| b.is_ascii_hexdigit())
        && after.get(4..5) == Some("_")
    {
        return true;
    }
    if let Some(h8) = after.get(..8)
        && h8.bytes().all(|b| b.is_ascii_hexdigit())
        && after.get(8..9) == Some("_")
    {
        return true;
    }
    false
}

fn try_decode_hex_escape(rest: &str) -> Option<(u32, usize)> {
    let after = rest.strip_prefix("_x")?;
    if let Some(h4) = after.get(..4)
        && h4.bytes().all(|b| b.is_ascii_hexdigit())
        && after.get(4..5) == Some("_")
        && let Ok(val) = u32::from_str_radix(h4, 16)
    {
        return Some((val, 7));
    }
    if let Some(h8) = after.get(..8)
        && h8.bytes().all(|b| b.is_ascii_hexdigit())
        && after.get(8..9) == Some("_")
        && let Ok(val) = u32::from_str_radix(h8, 16)
    {
        return Some((val, 11));
    }
    None
}

fn is_xsd_float_lexical(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let body = s
        .strip_prefix('+')
        .or_else(|| s.strip_prefix('-'))
        .unwrap_or(s);
    if body.is_empty() {
        return false;
    }
    // 16 進や "infinity" / "inf" / "nan" 等の Rust 独自形式を排除
    body.bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
        && body.bytes().any(|b| b.is_ascii_digit())
}

fn parse_xsd_duration(s: &str) -> Option<TimeSpan> {
    let (neg, rest) = if let Some(after) = s.strip_prefix('-') {
        (true, after)
    } else {
        (false, s)
    };
    let after_p = rest.strip_prefix('P')?;
    if after_p.is_empty() {
        return None;
    }
    let (date_part, time_part) = match after_p.split_once('T') {
        Some((d, t)) => {
            if t.is_empty() {
                return None;
            }
            (d, Some(t))
        }
        None => (after_p, None),
    };
    let mut total_nanos: i128 = 0;
    let mut saw_any = false;
    if !date_part.is_empty() {
        let mut pos = 0usize;
        let mut stage = 0u8; // 0: Y, 1: M, 2: D
        while pos < date_part.len() {
            let rem = date_part.get(pos..)?;
            let digits_len = rem.bytes().take_while(u8::is_ascii_digit).count();
            if digits_len == 0 {
                return None;
            }
            let num_str = rem.get(..digits_len)?;
            let unit = rem.get(digits_len..digits_len.saturating_add(1))?;
            let num = num_str.parse::<i128>().ok()?;
            match unit {
                "Y" if stage == 0 => {
                    total_nanos = total_nanos
                        .checked_add(num.checked_mul(365)?.checked_mul(86_400_000_000_000)?)?;
                    stage = 1;
                    saw_any = true;
                }
                "M" if stage <= 1 => {
                    total_nanos = total_nanos
                        .checked_add(num.checked_mul(30)?.checked_mul(86_400_000_000_000)?)?;
                    stage = 2;
                    saw_any = true;
                }
                "D" if stage <= 2 => {
                    total_nanos = total_nanos.checked_add(num.checked_mul(86_400_000_000_000)?)?;
                    stage = 3;
                    saw_any = true;
                }
                _ => return None,
            }
            pos = pos.saturating_add(digits_len).saturating_add(1);
        }
    }
    if let Some(tp) = time_part {
        let mut pos = 0usize;
        let mut stage = 0u8; // 0: H, 1: M, 2: S
        while pos < tp.len() {
            let rem = tp.get(pos..)?;
            let int_len = rem.bytes().take_while(u8::is_ascii_digit).count();
            if int_len == 0 {
                return None;
            }
            let int_str = rem.get(..int_len)?;
            let after_int = rem.get(int_len..)?;
            let (frac_nanos, after_num_offset) =
                if let Some(after_dot) = after_int.strip_prefix('.') {
                    let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
                    if frac_len == 0 {
                        return None;
                    }
                    let frac_str = after_dot.get(..frac_len)?;
                    let mut fn_acc: i128 = 0;
                    let mut scale: i128 = 100_000_000;
                    for b in frac_str.bytes() {
                        if scale > 0 {
                            fn_acc = fn_acc.saturating_add(
                                ((b.saturating_sub(b'0')) as i128).saturating_mul(scale),
                            );
                            scale /= 10;
                        }
                    }
                    (
                        Some(fn_acc),
                        int_len.saturating_add(1).saturating_add(frac_len),
                    )
                } else {
                    (None, int_len)
                };
            let unit = rem.get(after_num_offset..after_num_offset.saturating_add(1))?;
            let num = int_str.parse::<i128>().ok()?;
            match unit {
                "H" if stage == 0 && frac_nanos.is_none() => {
                    total_nanos = total_nanos.checked_add(num.checked_mul(3_600_000_000_000)?)?;
                    stage = 1;
                    saw_any = true;
                }
                "M" if stage <= 1 && frac_nanos.is_none() => {
                    total_nanos = total_nanos.checked_add(num.checked_mul(60_000_000_000)?)?;
                    stage = 2;
                    saw_any = true;
                }
                "S" if stage <= 2 => {
                    total_nanos = total_nanos
                        .checked_add(num.checked_mul(1_000_000_000)?)?
                        .checked_add(frac_nanos.unwrap_or(0))?;
                    stage = 3;
                    saw_any = true;
                }
                _ => return None,
            }
            pos = pos.saturating_add(after_num_offset).saturating_add(1);
        }
    }
    if !saw_any {
        return None;
    }
    let signed = if neg {
        total_nanos.checked_neg()?
    } else {
        total_nanos
    };
    Some(TimeSpan::from_nanos(signed))
}
