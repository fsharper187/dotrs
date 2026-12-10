use core::fmt;
use core::str::FromStr;

use crate::math::MidpointRounding;

use super::arith::{U192, fit_u192_with_sticky};
use super::{Decimal, MAX_MANTISSA};

/// `Decimal` 文字列の構文解析エラー
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecimalParseError {
    Empty,
    InvalidFormat,
    Overflow,
}

impl fmt::Display for DecimalParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("数値文字列が空です"),
            Self::InvalidFormat => f.write_str("Decimal の数値形式が不正です"),
            Self::Overflow => f.write_str("Decimal の表現範囲を超えています"),
        }
    }
}

impl core::error::Error for DecimalParseError {}

impl Decimal {
    /// 文字列を `Decimal` へパースし、失敗時は `None` を返します。
    pub fn try_parse(text: &str) -> Option<Self> {
        Self::parse(text).ok()
    }

    /// 10 進数値文字列（符号・小数点・指数表記対応）を `Decimal` へ構文解析します。
    pub fn parse(text: &str) -> Result<Self, DecimalParseError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(DecimalParseError::Empty);
        }

        let bytes = trimmed.as_bytes();
        let mut idx = 0usize;
        let is_negative = match bytes.get(idx) {
            Some(&b'-') => {
                idx += 1;
                true
            }
            Some(&b'+') => {
                idx += 1;
                false
            }
            _ => false,
        };

        let mut seen_dot = false;
        let mut int_digits: usize = 0;
        let mut frac_digits: usize = 0;
        let mut acc = U192::from_u128(0);
        let mut sig_digits: usize = 0;
        let mut seen_nonzero = false;
        let mut dropped_digits: i64 = 0;
        let mut extra_sticky = false;

        while let Some(&b) = bytes.get(idx) {
            if b == b'.' {
                if seen_dot {
                    return Err(DecimalParseError::InvalidFormat);
                }
                seen_dot = true;
                idx += 1;
                continue;
            }
            if !b.is_ascii_digit() {
                break;
            }
            if seen_dot {
                frac_digits = frac_digits.saturating_add(1);
            } else {
                int_digits = int_digits.saturating_add(1);
            }
            let d = (b - b'0') as u64;
            if d != 0 {
                seen_nonzero = true;
            }
            if seen_nonzero {
                if sig_digits < 38 {
                    if let Some(scaled) = acc.mul_u64(10) {
                        let (sum, carry) = scaled.add(U192::from_u128(d as u128));
                        if !carry {
                            acc = sum;
                            sig_digits += 1;
                        } else {
                            dropped_digits = dropped_digits.saturating_add(1);
                            if d != 0 {
                                extra_sticky = true;
                            }
                        }
                    } else {
                        dropped_digits = dropped_digits.saturating_add(1);
                        if d != 0 {
                            extra_sticky = true;
                        }
                    }
                } else {
                    dropped_digits = dropped_digits.saturating_add(1);
                    if d != 0 {
                        extra_sticky = true;
                    }
                }
            }
            idx += 1;
        }

        if int_digits == 0 && frac_digits == 0 {
            return Err(DecimalParseError::InvalidFormat);
        }

        let mut parsed_exp: i64 = 0;
        if let Some(&b'e' | &b'E') = bytes.get(idx) {
            idx += 1;
            let exp_neg = match bytes.get(idx) {
                Some(&b'-') => {
                    idx += 1;
                    true
                }
                Some(&b'+') => {
                    idx += 1;
                    false
                }
                _ => false,
            };
            let mut exp_digits = 0usize;
            let mut exp_abs: i64 = 0;
            while let Some(&b) = bytes.get(idx) {
                if !b.is_ascii_digit() {
                    break;
                }
                exp_digits += 1;
                exp_abs = exp_abs
                    .saturating_mul(10)
                    .saturating_add((b - b'0') as i64)
                    .min(1_000_000_000);
                idx += 1;
            }
            if exp_digits == 0 {
                return Err(DecimalParseError::InvalidFormat);
            }
            parsed_exp = if exp_neg { -exp_abs } else { exp_abs };
        }

        if idx != bytes.len() {
            return Err(DecimalParseError::InvalidFormat);
        }

        if !seen_nonzero {
            let raw_scale = (frac_digits as i64).saturating_sub(parsed_exp);
            if parsed_exp != 0 && raw_scale > Self::MAX_SCALE as i64 {
                return Ok(Self::ZERO);
            }
            let scale = raw_scale.clamp(0, Self::MAX_SCALE as i64) as u8;
            return Ok(Self::from_raw(0, 0, 0, false, scale));
        }

        let scale_i64 = (frac_digits as i64)
            .saturating_sub(parsed_exp)
            .saturating_sub(dropped_digits);

        if scale_i64 < 0 {
            let mul_exp = -scale_i64;
            if mul_exp > Self::MAX_SCALE as i64 || dropped_digits > 0 {
                return Err(DecimalParseError::Overflow);
            }
            let scaled = acc
                .mul_pow10(mul_exp as u8)
                .ok_or(DecimalParseError::Overflow)?;
            let mantissa = scaled.to_u128().ok_or(DecimalParseError::Overflow)?;
            return Self::from_u128_with_scale(mantissa, is_negative, 0)
                .ok_or(DecimalParseError::Overflow);
        }

        if scale_i64 <= Self::MAX_SCALE as i64
            && !extra_sticky
            && let Some(m) = acc.to_u128()
            && m <= MAX_MANTISSA
        {
            return Self::from_u128_with_scale(m, is_negative, scale_i64 as u8)
                .ok_or(DecimalParseError::Overflow);
        }

        if scale_i64 > 100 {
            return Ok(Self::ZERO);
        }

        fit_u192_with_sticky(
            acc,
            scale_i64 as u32,
            extra_sticky,
            is_negative,
            MidpointRounding::ToEven,
        )
        .ok_or(DecimalParseError::Overflow)
    }
}

impl FromStr for Decimal {
    type Err = DecimalParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn push_byte(buf: &mut [u8; 64], pos: &mut usize, b: u8) {
    if let Some(slot) = buf.get_mut(*pos) {
        *slot = b;
        *pos += 1;
    }
}

/// `Decimal` を指数表記なしの固定小数点 10 進文字列としてスタックバッファへ書き込みます。
pub(super) fn format_decimal_buf<'a>(d: &Decimal, buf: &'a mut [u8; 64]) -> &'a str {
    let mut pos = 0usize;
    let scale = d.scale() as usize;

    if d.is_zero() {
        push_byte(buf, &mut pos, b'0');
        if scale > 0 {
            push_byte(buf, &mut pos, b'.');
            for _ in 0..scale {
                push_byte(buf, &mut pos, b'0');
            }
        }
        return match buf.get(..pos).and_then(|s| core::str::from_utf8(s).ok()) {
            Some(s) => s,
            None => "0",
        };
    }

    if d.is_negative() {
        push_byte(buf, &mut pos, b'-');
    }

    let mut digits = [0u8; 32];
    let mut dlen = 0usize;
    let mut m = d.mantissa_u128();
    while m > 0 {
        if let Some(slot) = digits.get_mut(dlen) {
            *slot = b'0' + ((m % 10) as u8);
            dlen += 1;
        }
        m /= 10;
    }

    if scale == 0 {
        for i in (0..dlen).rev() {
            if let Some(&ch) = digits.get(i) {
                push_byte(buf, &mut pos, ch);
            }
        }
    } else if dlen <= scale {
        push_byte(buf, &mut pos, b'0');
        push_byte(buf, &mut pos, b'.');
        for _ in 0..(scale - dlen) {
            push_byte(buf, &mut pos, b'0');
        }
        for i in (0..dlen).rev() {
            if let Some(&ch) = digits.get(i) {
                push_byte(buf, &mut pos, ch);
            }
        }
    } else {
        for i in (scale..dlen).rev() {
            if let Some(&ch) = digits.get(i) {
                push_byte(buf, &mut pos, ch);
            }
        }
        push_byte(buf, &mut pos, b'.');
        for i in (0..scale).rev() {
            if let Some(&ch) = digits.get(i) {
                push_byte(buf, &mut pos, ch);
            }
        }
    }

    match buf.get(..pos).and_then(|s| core::str::from_utf8(s).ok()) {
        Some(s) => s,
        None => "0",
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 64];
        f.write_str(format_decimal_buf(self, &mut buf))
    }
}

impl fmt::Debug for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 64];
        write!(f, "Decimal({})", format_decimal_buf(self, &mut buf))
    }
}

#[cfg(feature = "json")]
mod json_support {
    use alloc::string::{String, ToString};

    use crate::text::json::{
        JsonDeserialize, JsonError, JsonResult, JsonSerialize, JsonValue, JsonWriter,
    };

    use super::{Decimal, format_decimal_buf};

    impl JsonSerialize for Decimal {
        fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
            let mut buf = [0u8; 64];
            writer.write_str(format_decimal_buf(self, &mut buf));
            Ok(())
        }
    }

    impl From<Decimal> for JsonValue {
        fn from(value: Decimal) -> Self {
            let mut buf = [0u8; 64];
            Self::String(String::from(format_decimal_buf(&value, &mut buf)))
        }
    }

    impl JsonDeserialize for Decimal {
        fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
            match value {
                JsonValue::String(s) => Self::try_parse(s).ok_or_else(|| {
                    JsonError::invalid_value("Decimal の文字列形式または範囲が不正です")
                }),
                JsonValue::Number(n) => {
                    if let Some(u) = n.as_u64() {
                        return Ok(Self::from_u64(u));
                    }
                    if let Some(i) = n.as_i64() {
                        return Ok(Self::from_i64(i));
                    }
                    let text = n.to_string();
                    Self::try_parse(&text).ok_or_else(|| {
                        JsonError::invalid_value("JSON 数値を Decimal へ変換できません")
                    })
                }
                _ => Err(JsonError::type_mismatch("Decimal (string or number)")),
            }
        }
    }
}
