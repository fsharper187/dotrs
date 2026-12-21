use alloc::string::String;

use crate::error::{TomlError, TomlErrorKind, TomlResult};

/// TOML 整数リテラル（10 進・`0x`・`0o`・`0b`）を `i64` へ厳密解析します。
pub(crate) fn parse_toml_integer(raw: &str) -> TomlResult<i64> {
    if raw.is_empty() {
        return Err(TomlError::new(
            TomlErrorKind::InvalidNumber,
            "空の数値リテラルです",
        ));
    }
    if let Some(hex) = raw.strip_prefix("0x") {
        return parse_radix_u64_to_i64(hex, 16);
    }
    if let Some(oct) = raw.strip_prefix("0o") {
        return parse_radix_u64_to_i64(oct, 8);
    }
    if let Some(bin) = raw.strip_prefix("0b") {
        return parse_radix_u64_to_i64(bin, 2);
    }

    let (negative, digits) = if let Some(rest) = raw.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix('+') {
        (false, rest)
    } else {
        (false, raw)
    };

    if digits.is_empty() || !validate_underscores_decimal(digits) {
        return Err(TomlError::new(
            TomlErrorKind::InvalidNumber,
            "10 進整数の書式が不正です",
        ));
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return Err(TomlError::new(
            TomlErrorKind::InvalidNumber,
            "10 進整数の先頭ゼロは許可されません",
        ));
    }

    let mut acc: i64 = 0;
    for b in digits.bytes() {
        if b == b'_' {
            continue;
        }
        let d = (b.saturating_sub(b'0')) as i64;
        acc = acc.checked_mul(10).ok_or_else(|| {
            TomlError::new(
                TomlErrorKind::NumberOverflow,
                "整数値が i64 の範囲を超過しました",
            )
        })?;
        acc = if negative {
            acc.checked_sub(d)
        } else {
            acc.checked_add(d)
        }
        .ok_or_else(|| {
            TomlError::new(
                TomlErrorKind::NumberOverflow,
                "整数値が i64 の範囲を超過しました",
            )
        })?;
    }
    Ok(acc)
}

fn parse_radix_u64_to_i64(digits: &str, radix: u32) -> TomlResult<i64> {
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') {
        return Err(TomlError::new(
            TomlErrorKind::InvalidNumber,
            "基数付き整数のアンダースコア配置が不正です",
        ));
    }
    let mut prev_underscore = false;
    let mut acc: u64 = 0;
    for ch in digits.chars() {
        if ch == '_' {
            if prev_underscore {
                return Err(TomlError::new(
                    TomlErrorKind::InvalidNumber,
                    "連続するアンダースコアは許可されません",
                ));
            }
            prev_underscore = true;
            continue;
        }
        prev_underscore = false;
        let Some(d) = ch.to_digit(radix) else {
            return Err(TomlError::new(
                TomlErrorKind::InvalidNumber,
                "基数に対して無効な数字文字が含まれています",
            ));
        };
        acc = acc
            .checked_mul(radix as u64)
            .and_then(|v| v.checked_add(d as u64))
            .ok_or_else(|| {
                TomlError::new(
                    TomlErrorKind::NumberOverflow,
                    "基数付き整数が i64 の範囲を超過しました",
                )
            })?;
    }
    if acc > (i64::MAX as u64) {
        return Err(TomlError::new(
            TomlErrorKind::NumberOverflow,
            "基数付き整数が i64::MAX を超過しました",
        ));
    }
    Ok(acc as i64)
}

/// TOML 浮動小数点リテラル（通常・指数表記）を `f64` へ厳密解析します。
pub(crate) fn parse_toml_float(raw: &str) -> TomlResult<f64> {
    let body = raw
        .strip_prefix('+')
        .or_else(|| raw.strip_prefix('-'))
        .unwrap_or(raw);
    if body.is_empty() {
        return Err(TomlError::new(
            TomlErrorKind::InvalidNumber,
            "空の浮動小数点リテラルです",
        ));
    }
    let (mantissa, exp_opt) = match body.find(['e', 'E']) {
        Some(idx) => (
            body.get(..idx).unwrap_or(""),
            Some(body.get(idx.saturating_add(1)..).unwrap_or("")),
        ),
        None => (body, None),
    };
    let (int_part, frac_opt) = match mantissa.find('.') {
        Some(idx) => (
            mantissa.get(..idx).unwrap_or(""),
            Some(mantissa.get(idx.saturating_add(1)..).unwrap_or("")),
        ),
        None => (mantissa, None),
    };

    if int_part.is_empty() || !validate_underscores_decimal(int_part) {
        return Err(TomlError::new(
            TomlErrorKind::InvalidNumber,
            "浮動小数点の整数部が不正です",
        ));
    }
    if int_part.len() > 1 && int_part.starts_with('0') {
        return Err(TomlError::new(
            TomlErrorKind::InvalidNumber,
            "浮動小数点の整数部に先頭ゼロは許可されません",
        ));
    }
    if let Some(frac) = frac_opt
        && (frac.is_empty() || !validate_underscores_decimal(frac))
    {
        return Err(TomlError::new(
            TomlErrorKind::InvalidNumber,
            "浮動小数点の小数部が不正です",
        ));
    }
    if let Some(exp) = exp_opt {
        let exp_digits = exp
            .strip_prefix('+')
            .or_else(|| exp.strip_prefix('-'))
            .unwrap_or(exp);
        if exp_digits.is_empty() || !validate_underscores_decimal(exp_digits) {
            return Err(TomlError::new(
                TomlErrorKind::InvalidNumber,
                "浮動小数点の指数部が不正です",
            ));
        }
    }

    let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
    cleaned.parse::<f64>().map_err(|_| {
        TomlError::new(
            TomlErrorKind::InvalidNumber,
            "浮動小数点リテラルの解析に失敗しました",
        )
    })
}

fn validate_underscores_decimal(digits: &str) -> bool {
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') {
        return false;
    }
    let mut prev_underscore = false;
    for b in digits.bytes() {
        if b == b'_' {
            if prev_underscore {
                return false;
            }
            prev_underscore = true;
        } else if b.is_ascii_digit() {
            prev_underscore = false;
        } else {
            return false;
        }
    }
    true
}
