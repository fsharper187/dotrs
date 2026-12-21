use alloc::format;
use alloc::string::String;

use crate::datetime::{YamlDateTime, is_timestamp_candidate};
use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::options::{UnknownTagPolicy, YamlParseOptions, YamlSchema};
use crate::scalar_lex::ScalarStyle;
use crate::scanner::DirectiveState;
use crate::value::{YamlTagged, YamlValue};

/// スカラー文字列をタグ・スタイル・スキーマに従って `YamlValue` へ評価します。
pub(crate) fn eval_scalar(
    text: &str,
    style: ScalarStyle,
    raw_tag: Option<&str>,
    directives: &DirectiveState,
    options: &YamlParseOptions,
) -> YamlResult<YamlValue> {
    if let Some(tag_token) = raw_tag {
        if tag_token == "!" {
            // 非特定タグ `!` は常に文字列として強制
            return Ok(YamlValue::String(String::from(text)));
        }
        let resolved = directives.resolve_tag(tag_token);
        return match resolved.as_str() {
            "tag:yaml.org,2002:str" => Ok(YamlValue::String(String::from(text))),
            "tag:yaml.org,2002:null" => eval_explicit_null(text),
            "tag:yaml.org,2002:bool" => eval_explicit_bool(text),
            "tag:yaml.org,2002:int" => eval_explicit_int(text),
            "tag:yaml.org,2002:float" => eval_explicit_float(text),
            "tag:yaml.org,2002:timestamp" => {
                let dt = YamlDateTime::parse(text)?;
                Ok(YamlValue::DateTime(dt))
            }
            "tag:yaml.org,2002:seq" | "tag:yaml.org,2002:map" => Err(YamlError::new(
                YamlErrorKind::TypeMismatch,
                format!("コレクションタグ '{resolved}' はスカラー値には適用できません"),
            )),
            _ => match options.unknown_tag_policy {
                UnknownTagPolicy::Preserve => {
                    let inner = match style {
                        ScalarStyle::Plain => eval_plain_by_schema(text, options.schema)?,
                        _ => YamlValue::String(String::from(text)),
                    };
                    Ok(YamlValue::from(YamlTagged::new(resolved, inner)))
                }
                UnknownTagPolicy::Reject => Err(YamlError::new(
                    YamlErrorKind::UnknownTag,
                    format!(
                        "未知のタグ '{resolved}' は UnknownTagPolicy::Reject により拒否されました"
                    ),
                )),
            },
        };
    }

    match style {
        ScalarStyle::Plain => eval_plain_by_schema(text, options.schema),
        ScalarStyle::SingleQuoted
        | ScalarStyle::DoubleQuoted
        | ScalarStyle::LiteralBlock
        | ScalarStyle::FoldedBlock => Ok(YamlValue::String(String::from(text))),
    }
}

/// コレクション値（Sequence / Mapping）に付与されたタグを検証・適用します。
pub(crate) fn apply_collection_tag(
    value: YamlValue,
    raw_tag: Option<&str>,
    directives: &DirectiveState,
    options: &YamlParseOptions,
) -> YamlResult<YamlValue> {
    let Some(tag_token) = raw_tag else {
        return Ok(value);
    };
    if tag_token == "!" {
        return Ok(value);
    }
    let resolved = directives.resolve_tag(tag_token);
    match resolved.as_str() {
        "tag:yaml.org,2002:seq" => {
            if value.is_sequence() {
                Ok(value)
            } else {
                Err(YamlError::new(
                    YamlErrorKind::TypeMismatch,
                    "!!seq タグはシーケンス以外の値には適用できません",
                ))
            }
        }
        "tag:yaml.org,2002:map" => {
            if value.is_mapping() {
                Ok(value)
            } else {
                Err(YamlError::new(
                    YamlErrorKind::TypeMismatch,
                    "!!map タグはマッピング以外の値には適用できません",
                ))
            }
        }
        "tag:yaml.org,2002:str"
        | "tag:yaml.org,2002:null"
        | "tag:yaml.org,2002:bool"
        | "tag:yaml.org,2002:int"
        | "tag:yaml.org,2002:float"
        | "tag:yaml.org,2002:timestamp" => Err(YamlError::new(
            YamlErrorKind::TypeMismatch,
            format!("スカラータグ '{resolved}' はコレクション値には適用できません"),
        )),
        _ => match options.unknown_tag_policy {
            UnknownTagPolicy::Preserve => Ok(YamlValue::from(YamlTagged::new(resolved, value))),
            UnknownTagPolicy::Reject => Err(YamlError::new(
                YamlErrorKind::UnknownTag,
                format!("未知のタグ '{resolved}' は UnknownTagPolicy::Reject により拒否されました"),
            )),
        },
    }
}

fn eval_plain_by_schema(text: &str, schema: YamlSchema) -> YamlResult<YamlValue> {
    match schema {
        YamlSchema::Failsafe => Ok(YamlValue::String(String::from(text))),
        YamlSchema::Json => eval_json_plain(text),
        YamlSchema::Core => eval_core_plain(text, false),
        YamlSchema::CoreWithTimestamp => eval_core_plain(text, true),
    }
}

fn eval_json_plain(text: &str) -> YamlResult<YamlValue> {
    match text {
        "null" => return Ok(YamlValue::Null),
        "true" => return Ok(YamlValue::Boolean(true)),
        "false" => return Ok(YamlValue::Boolean(false)),
        _ => {}
    }
    if is_json_integer_shape(text) {
        return parse_decimal_int(text);
    }
    if is_json_float_shape(text) {
        let f = text.parse::<f64>().map_err(|_| {
            YamlError::new(
                YamlErrorKind::InvalidNumber,
                format!("不正な JSON 浮動小数点リテラル '{text}' です"),
            )
        })?;
        return Ok(YamlValue::Float(f));
    }
    Err(YamlError::new(
        YamlErrorKind::SyntaxError,
        format!("JSON Schema では未クォート文字列 '{text}' は許可されません"),
    ))
}

fn eval_core_plain(text: &str, with_timestamp: bool) -> YamlResult<YamlValue> {
    if text.is_empty() || matches!(text, "null" | "Null" | "NULL" | "~") {
        return Ok(YamlValue::Null);
    }
    if matches!(text, "true" | "True" | "TRUE") {
        return Ok(YamlValue::Boolean(true));
    }
    if matches!(text, "false" | "False" | "FALSE") {
        return Ok(YamlValue::Boolean(false));
    }
    if let Some(hex_body) = text.strip_prefix("0x") {
        if !hex_body.is_empty() && hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
            return parse_radix_uint(hex_body, 16, text);
        }
    }
    if let Some(oct_body) = text.strip_prefix("0o") {
        if !oct_body.is_empty() && oct_body.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return parse_radix_uint(oct_body, 8, text);
        }
    }
    if is_core_decimal_int_shape(text) {
        return parse_decimal_int(text);
    }
    if matches!(text, ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF") {
        return Ok(YamlValue::Float(f64::INFINITY));
    }
    if matches!(text, "-.inf" | "-.Inf" | "-.INF") {
        return Ok(YamlValue::Float(f64::NEG_INFINITY));
    }
    if matches!(text, ".nan" | ".NaN" | ".NAN") {
        return Ok(YamlValue::Float(f64::NAN));
    }
    if is_core_float_shape(text) {
        let f = text.parse::<f64>().map_err(|_| {
            YamlError::new(
                YamlErrorKind::InvalidNumber,
                format!("不正な浮動小数点リテラル '{text}' です"),
            )
        })?;
        return Ok(YamlValue::Float(f));
    }
    if with_timestamp && is_timestamp_candidate(text) {
        let dt = YamlDateTime::parse(text)?;
        return Ok(YamlValue::DateTime(dt));
    }
    Ok(YamlValue::String(String::from(text)))
}

fn eval_explicit_null(text: &str) -> YamlResult<YamlValue> {
    if text.is_empty() || matches!(text, "null" | "Null" | "NULL" | "~") {
        Ok(YamlValue::Null)
    } else {
        Err(YamlError::new(
            YamlErrorKind::InvalidNumber,
            format!("!!null タグに対して不正な値 '{text}' が指定されました"),
        ))
    }
}

fn eval_explicit_bool(text: &str) -> YamlResult<YamlValue> {
    match text {
        "true" | "True" | "TRUE" => Ok(YamlValue::Boolean(true)),
        "false" | "False" | "FALSE" => Ok(YamlValue::Boolean(false)),
        _ => Err(YamlError::new(
            YamlErrorKind::TypeMismatch,
            format!("!!bool タグに対して不正な値 '{text}' が指定されました"),
        )),
    }
}

fn eval_explicit_int(text: &str) -> YamlResult<YamlValue> {
    if let Some(hex_body) = text.strip_prefix("0x") {
        if !hex_body.is_empty() && hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
            return parse_radix_uint(hex_body, 16, text);
        }
    }
    if let Some(oct_body) = text.strip_prefix("0o") {
        if !oct_body.is_empty() && oct_body.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return parse_radix_uint(oct_body, 8, text);
        }
    }
    if is_core_decimal_int_shape(text) {
        return parse_decimal_int(text);
    }
    Err(YamlError::new(
        YamlErrorKind::InvalidNumber,
        format!("!!int タグに対して不正な整数 '{text}' が指定されました"),
    ))
}

fn eval_explicit_float(text: &str) -> YamlResult<YamlValue> {
    if matches!(text, ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF") {
        return Ok(YamlValue::Float(f64::INFINITY));
    }
    if matches!(text, "-.inf" | "-.Inf" | "-.INF") {
        return Ok(YamlValue::Float(f64::NEG_INFINITY));
    }
    if matches!(text, ".nan" | ".NaN" | ".NAN") {
        return Ok(YamlValue::Float(f64::NAN));
    }
    if is_core_float_shape(text) || is_core_decimal_int_shape(text) {
        let f = text.parse::<f64>().map_err(|_| {
            YamlError::new(
                YamlErrorKind::InvalidNumber,
                format!("!!float タグに対して不正な浮動小数点 '{text}' が指定されました"),
            )
        })?;
        return Ok(YamlValue::Float(f));
    }
    Err(YamlError::new(
        YamlErrorKind::InvalidNumber,
        format!("!!float タグに対して不正な値 '{text}' が指定されました"),
    ))
}

fn parse_radix_uint(body: &str, radix: u32, raw: &str) -> YamlResult<YamlValue> {
    let val = u64::from_str_radix(body, radix).map_err(|_| {
        YamlError::new(
            YamlErrorKind::NumberOutOfRange,
            format!("整数リテラル '{raw}' が u64 の範囲を超過しました"),
        )
    })?;
    if val <= (i64::MAX as u64) {
        Ok(YamlValue::Integer(val as i64))
    } else {
        Ok(YamlValue::UnsignedInteger(val))
    }
}

fn parse_decimal_int(text: &str) -> YamlResult<YamlValue> {
    if let Some(neg_body) = text.strip_prefix('-') {
        let val = text.parse::<i64>().map_err(|_| {
            let _ = neg_body;
            YamlError::new(
                YamlErrorKind::NumberOutOfRange,
                format!("負の整数リテラル '{text}' が i64 の範囲を超過しました"),
            )
        })?;
        return Ok(YamlValue::Integer(val));
    }
    let pos_body = text.strip_prefix('+').unwrap_or(text);
    let val = pos_body.parse::<u64>().map_err(|_| {
        YamlError::new(
            YamlErrorKind::NumberOutOfRange,
            format!("整数リテラル '{text}' が u64 の範囲を超過しました"),
        )
    })?;
    if val <= (i64::MAX as u64) {
        Ok(YamlValue::Integer(val as i64))
    } else {
        Ok(YamlValue::UnsignedInteger(val))
    }
}

/// Core Schema の 10 進整数形式（`^[-+]?(0|[1-9][0-9]*)$`）。
///
/// 先頭ゼロ複数桁（`0123` 等）は YAML 1.1 の 8 進数誤解釈を防ぐため `false` を返します。
pub(crate) fn is_core_decimal_int_shape(text: &str) -> bool {
    let body = text
        .strip_prefix('+')
        .or_else(|| text.strip_prefix('-'))
        .unwrap_or(text);
    if body == "0" {
        return true;
    }
    match body.bytes().next() {
        Some(b'1'..=b'9') => body.bytes().all(|b| b.is_ascii_digit()),
        _ => false,
    }
}

fn is_json_integer_shape(text: &str) -> bool {
    let body = text.strip_prefix('-').unwrap_or(text);
    if body == "0" {
        return true;
    }
    match body.bytes().next() {
        Some(b'1'..=b'9') => body.bytes().all(|b| b.is_ascii_digit()),
        _ => false,
    }
}

/// Core Schema の浮動小数点形式（小数点 `.` または指数 `e`/`E` を必須とし、`10:30` 等は除外）。
pub(crate) fn is_core_float_shape(text: &str) -> bool {
    let body = text
        .strip_prefix('+')
        .or_else(|| text.strip_prefix('-'))
        .unwrap_or(text);
    if body.is_empty() {
        return false;
    }
    let (mantissa, exp_opt) = if let Some(idx) = body.find(['e', 'E']) {
        (
            body.get(..idx).unwrap_or(""),
            Some(body.get(idx.saturating_add(1)..).unwrap_or("")),
        )
    } else {
        (body, None)
    };
    let has_dot = mantissa.contains('.');
    if !has_dot && exp_opt.is_none() {
        return false;
    }
    let mantissa_ok = if let Some((int_part, frac_part)) = mantissa.split_once('.') {
        if frac_part.contains('.') {
            return false;
        }
        let int_ok = int_part.is_empty() || int_part.bytes().all(|b| b.is_ascii_digit());
        let frac_ok = frac_part.is_empty() || frac_part.bytes().all(|b| b.is_ascii_digit());
        int_ok && frac_ok && (!int_part.is_empty() || !frac_part.is_empty())
    } else {
        !mantissa.is_empty() && mantissa.bytes().all(|b| b.is_ascii_digit())
    };
    if !mantissa_ok {
        return false;
    }
    match exp_opt {
        None => true,
        Some(exp) => {
            let digits = exp
                .strip_prefix('+')
                .or_else(|| exp.strip_prefix('-'))
                .unwrap_or(exp);
            !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
        }
    }
}

fn is_json_float_shape(text: &str) -> bool {
    let body = text.strip_prefix('-').unwrap_or(text);
    if body.is_empty() || body.starts_with('.') {
        return false;
    }
    if let Some((int_part, _)) = body.split_once('.') {
        if int_part.is_empty() {
            return false;
        }
        if int_part.len() > 1 && int_part.starts_with('0') {
            return false;
        }
    }
    is_core_float_shape(body)
}

/// シリアライザ用：文字列が YAML 1.2.2 Core Schema で非文字列型に誤解釈されるかを判定します。
pub(crate) fn is_core_ambiguous_scalar(text: &str) -> bool {
    if text.is_empty()
        || matches!(
            text,
            "null"
                | "Null"
                | "NULL"
                | "~"
                | "true"
                | "True"
                | "TRUE"
                | "false"
                | "False"
                | "FALSE"
                | ".inf"
                | ".Inf"
                | ".INF"
                | "+.inf"
                | "+.Inf"
                | "+.INF"
                | "-.inf"
                | "-.Inf"
                | "-.INF"
                | ".nan"
                | ".NaN"
                | ".NAN"
        )
    {
        return true;
    }
    if let Some(hex_body) = text.strip_prefix("0x")
        && !hex_body.is_empty()
        && hex_body.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }
    if let Some(oct_body) = text.strip_prefix("0o")
        && !oct_body.is_empty()
        && oct_body.bytes().all(|b| matches!(b, b'0'..=b'7'))
    {
        return true;
    }
    is_core_decimal_int_shape(text) || is_core_float_shape(text) || is_timestamp_candidate(text)
}
