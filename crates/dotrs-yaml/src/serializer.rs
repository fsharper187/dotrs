use alloc::format;
use alloc::string::String;

use crate::char_rules::{format_double_quoted, is_yaml_printable};
use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::options::{QuotePolicy, YamlEmitOptions};
use crate::scalar_eval::{
    is_core_ambiguous_scalar, is_core_decimal_int_shape, is_core_float_shape,
};
use crate::value::YamlValue;

/// 単一 `YamlValue` を既定オプション（`Yaml11CompatSafe`）で YAML 文字列へ変換します。
pub fn to_string(value: &YamlValue) -> YamlResult<String> {
    to_string_with_options(value, &YamlEmitOptions::default())
}

/// オプション付きで単一 `YamlValue` を YAML 文字列へ変換します。
pub fn to_string_with_options(value: &YamlValue, options: &YamlEmitOptions) -> YamlResult<String> {
    let mut out = String::new();
    let nl = options.line_ending.as_str();
    if options.explicit_start {
        out.push_str("---");
        out.push_str(nl);
    }
    emit_value(value, 0, 0, false, options, &mut out)?;
    out.push_str(nl);
    Ok(out)
}

/// 複数ドキュメントを `---` 区切り YAML ストリーム文字列へ変換します。
pub fn to_string_all(docs: &[YamlValue]) -> YamlResult<String> {
    to_string_all_with_options(docs, &YamlEmitOptions::default())
}

/// オプション付きで複数ドキュメントを `---` 区切り YAML ストリーム文字列へ変換します。
pub fn to_string_all_with_options(
    docs: &[YamlValue],
    options: &YamlEmitOptions,
) -> YamlResult<String> {
    let mut out = String::new();
    let nl = options.line_ending.as_str();
    for (idx, doc) in docs.iter().enumerate() {
        if idx > 0 || options.explicit_start || docs.len() > 1 {
            out.push_str("---");
            out.push_str(nl);
        }
        emit_value(doc, 0, 0, false, options, &mut out)?;
        out.push_str(nl);
    }
    Ok(out)
}

/// インライン 1 値（主に第 2 層の更新用）を整形します。
pub(crate) fn format_inline_value(
    value: &YamlValue,
    options: &YamlEmitOptions,
) -> YamlResult<String> {
    let mut out = String::new();
    emit_flow_value(value, 0, options, &mut out)?;
    Ok(out)
}

/// 単一スカラー文字列を `QuotePolicy` に従って安全にフォーマットします。
pub(crate) fn format_scalar_string(text: &str, policy: QuotePolicy) -> String {
    match policy {
        QuotePolicy::AlwaysDouble => format_double_quoted(text),
        QuotePolicy::MinimalYaml12 => {
            if needs_quote_yaml12(text) {
                format_double_quoted(text)
            } else {
                String::from(text)
            }
        }
        QuotePolicy::Yaml11CompatSafe => {
            if needs_quote_yaml11_safe(text) {
                format_double_quoted(text)
            } else {
                String::from(text)
            }
        }
    }
}

/// YAML 1.2.2 Core Schema 上でクォートが必須かを判定します。
pub(crate) fn needs_quote_yaml12(text: &str) -> bool {
    if is_core_ambiguous_scalar(text) {
        return true;
    }
    if text.starts_with([' ', '\t']) || text.ends_with([' ', '\t']) {
        return true;
    }
    if let Some(first) = text.chars().next() {
        if matches!(
            first,
            '!' | '&'
                | '*'
                | '#'
                | '{'
                | '}'
                | '['
                | ']'
                | ','
                | '|'
                | '>'
                | '\''
                | '"'
                | '%'
                | '@'
                | '`'
        ) {
            return true;
        }
        if matches!(first, '-' | '?' | ':') {
            match text.chars().nth(1) {
                None => return true,
                Some(c) if matches!(c, ' ' | '\t' | '\n' | '\r') => return true,
                _ => {}
            }
        }
    }
    if text.ends_with(':') {
        return true;
    }
    let mut prev_ch: Option<char> = None;
    for ch in text.chars() {
        if !is_yaml_printable(ch) || matches!(ch, '\n' | '\r' | '\t') {
            return true;
        }
        if matches!(ch, '{' | '}' | '[' | ']' | ',') {
            return true;
        }
        if ch == '#' && matches!(prev_ch, Some(' ' | '\t')) {
            return true;
        }
        if prev_ch == Some(':') && matches!(ch, ' ' | '\t') {
            return true;
        }
        prev_ch = Some(ch);
    }
    false
}

/// 古い YAML 1.1 パーサでも型誤変換を起こさない安全クォート判定。
pub(crate) fn needs_quote_yaml11_safe(text: &str) -> bool {
    if needs_quote_yaml12(text) {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "y" | "n" | "yes" | "no" | "on" | "off" | "<<" | "="
    ) {
        return true;
    }
    // 先頭ゼロ数字列（例: "0123", "+007", "-012"）
    if is_leading_zero_number(text) {
        return true;
    }
    // 2 進数風（0b1010 等）
    if let Some(bin) = text
        .strip_prefix("0b")
        .or_else(|| text.strip_prefix("0B"))
        .or_else(|| text.strip_prefix("-0b"))
        .or_else(|| text.strip_prefix("+0b"))
        && !bin.is_empty()
        && bin.bytes().all(|b| matches!(b, b'0' | b'1' | b'_'))
    {
        return true;
    }
    // アンダースコア付き数値風（例: "1_000", "0x1_0"）
    if text.contains('_') {
        let stripped: String = text.chars().filter(|&c| c != '_').collect();
        if is_core_decimal_int_shape(&stripped)
            || is_core_float_shape(&stripped)
            || stripped.starts_with("0x")
            || stripped.starts_with("0o")
        {
            return true;
        }
    }
    // 60 進数風（例: "10:30", "80:80", "1:20:30.5"）
    if is_sexagesimal_like(text) {
        return true;
    }
    false
}

fn is_leading_zero_number(text: &str) -> bool {
    let body = text
        .strip_prefix('+')
        .or_else(|| text.strip_prefix('-'))
        .unwrap_or(text);
    body.len() >= 2 && body.starts_with('0') && body.bytes().all(|b| b.is_ascii_digit())
}

fn is_sexagesimal_like(text: &str) -> bool {
    let body = text
        .strip_prefix('+')
        .or_else(|| text.strip_prefix('-'))
        .unwrap_or(text);
    if !body.contains(':') {
        return false;
    }
    let mut parts = body.split(':');
    let Some(first) = parts.next() else {
        return false;
    };
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut rest_count: usize = 0;
    let rest_parts: alloc::vec::Vec<&str> = parts.collect();
    let Some((last, mids)) = rest_parts.split_last() else {
        return false;
    };
    for &p in mids {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        rest_count = rest_count.saturating_add(1);
    }
    let _ = rest_count;
    if let Some((sec_int, sec_frac)) = last.split_once('.') {
        !sec_int.is_empty()
            && sec_int.bytes().all(|b| b.is_ascii_digit())
            && !sec_frac.is_empty()
            && sec_frac.bytes().all(|b| b.is_ascii_digit())
    } else {
        !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit())
    }
}

pub(crate) fn format_float(v: f64) -> String {
    if v.is_nan() {
        return String::from(".nan");
    }
    if v.is_infinite() {
        return if v.is_sign_negative() {
            String::from("-.inf")
        } else {
            String::from(".inf")
        };
    }
    if v == 0.0 && v.is_sign_negative() {
        return String::from("-0.0");
    }
    let s = format!("{v}");
    if !s.contains('.') && !s.contains(['e', 'E']) {
        format!("{s}.0")
    } else {
        s
    }
}

fn push_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn check_depth(depth: usize, max_depth: usize) -> YamlResult<()> {
    if depth > max_depth {
        return Err(YamlError::new(
            YamlErrorKind::QuotaExceeded,
            format!("シリアライズ深度 ({depth}) が max_depth ({max_depth}) を超過しました"),
        ));
    }
    Ok(())
}

fn can_use_literal_block(text: &str) -> bool {
    if !text.contains('\n') {
        return false;
    }
    text.chars().all(|ch| {
        if ch == '\n' {
            true
        } else if ch == '\r' {
            false
        } else {
            is_yaml_printable(ch)
        }
    })
}

fn emit_literal_block(
    text: &str,
    content_indent: usize,
    options: &YamlEmitOptions,
    out: &mut String,
) {
    let nl = options.line_ending.as_str();
    let chomp = if text.ends_with("\n\n") {
        "+"
    } else if text.ends_with('\n') {
        ""
    } else {
        "-"
    };
    let needs_explicit = text.starts_with(' ');
    let step = options.indent.clamp(1, 9);
    out.push('|');
    if needs_explicit {
        out.push_str(&format!("{step}"));
    }
    out.push_str(chomp);

    let body = if chomp == "" {
        text.strip_suffix('\n').unwrap_or(text)
    } else {
        text
    };
    if chomp == "+" {
        let trimmed = body.trim_end_matches('\n');
        let extra = body.len().saturating_sub(trimmed.len());
        for line in trimmed.split('\n') {
            out.push_str(nl);
            if !line.is_empty() {
                push_indent(out, content_indent);
                out.push_str(line);
            }
        }
        for _ in 0..extra.saturating_sub(1) {
            out.push_str(nl);
        }
    } else {
        for line in body.split('\n') {
            out.push_str(nl);
            if !line.is_empty() {
                push_indent(out, content_indent);
                out.push_str(line);
            }
        }
    }
}

fn emit_tag_prefix(tag: &str, out: &mut String) {
    if let Some(rest) = tag.strip_prefix("tag:yaml.org,2002:") {
        out.push_str("!!");
        out.push_str(rest);
    } else if tag.starts_with('!')
        && !tag.contains([' ', '\t', '\r', '\n', ',', '[', ']', '{', '}'])
    {
        out.push_str(tag);
    } else {
        out.push_str("!<");
        out.push_str(tag);
        out.push('>');
    }
}

pub(crate) fn emit_value(
    value: &YamlValue,
    indent: usize,
    depth: usize,
    is_block_child: bool,
    options: &YamlEmitOptions,
    out: &mut String,
) -> YamlResult<()> {
    check_depth(depth, options.max_depth)?;
    if options.flow_style {
        return emit_flow_value(value, depth, options, out);
    }
    let step = options.indent.clamp(1, 16);
    let nl = options.line_ending.as_str();

    match value {
        YamlValue::Null => out.push_str("null"),
        YamlValue::Boolean(b) => out.push_str(if *b { "true" } else { "false" }),
        YamlValue::Integer(n) => out.push_str(&format!("{n}")),
        YamlValue::UnsignedInteger(n) => out.push_str(&format!("{n}")),
        YamlValue::Float(f) => out.push_str(&format_float(*f)),
        YamlValue::String(s) => {
            if options.literal_block_strings && can_use_literal_block(s) {
                emit_literal_block(s, indent.saturating_add(step), options, out);
            } else {
                out.push_str(&format_scalar_string(s, options.quote_policy));
            }
        }
        YamlValue::DateTime(dt) => {
            out.push_str("!!timestamp ");
            out.push_str(&dt.to_rfc3339());
        }
        YamlValue::Tagged(tagged) => {
            emit_tag_prefix(&tagged.tag, out);
            match &tagged.value {
                YamlValue::Mapping(m) if !m.is_empty() => {
                    out.push_str(nl);
                    push_indent(out, indent);
                    emit_value(
                        &tagged.value,
                        indent,
                        depth.saturating_add(1),
                        false,
                        options,
                        out,
                    )?;
                }
                YamlValue::Sequence(s) if !s.is_empty() => {
                    out.push_str(nl);
                    push_indent(out, indent);
                    emit_value(
                        &tagged.value,
                        indent,
                        depth.saturating_add(1),
                        false,
                        options,
                        out,
                    )?;
                }
                _ => {
                    out.push(' ');
                    emit_value(
                        &tagged.value,
                        indent,
                        depth.saturating_add(1),
                        false,
                        options,
                        out,
                    )?;
                }
            }
        }
        YamlValue::Sequence(seq) => {
            if seq.is_empty() {
                out.push_str("[]");
                return Ok(());
            }
            let _ = is_block_child;
            for (idx, item) in seq.iter().enumerate() {
                if idx > 0 {
                    out.push_str(nl);
                    push_indent(out, indent);
                }
                out.push('-');
                match item {
                    YamlValue::Sequence(sub) if !sub.is_empty() => {
                        out.push_str(nl);
                        push_indent(out, indent.saturating_add(step));
                        emit_value(
                            item,
                            indent.saturating_add(step),
                            depth.saturating_add(1),
                            true,
                            options,
                            out,
                        )?;
                    }
                    YamlValue::Mapping(sub) if !sub.is_empty() => {
                        out.push(' ');
                        emit_value(
                            item,
                            indent.saturating_add(step),
                            depth.saturating_add(1),
                            true,
                            options,
                            out,
                        )?;
                    }
                    _ => {
                        out.push(' ');
                        emit_value(
                            item,
                            indent.saturating_add(step),
                            depth.saturating_add(1),
                            false,
                            options,
                            out,
                        )?;
                    }
                }
            }
        }
        YamlValue::Mapping(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return Ok(());
            }
            for (idx, (k, v)) in map.entries().iter().enumerate() {
                if idx > 0 {
                    out.push_str(nl);
                    push_indent(out, indent);
                }
                let complex_key = matches!(
                    k,
                    YamlValue::Sequence(_) | YamlValue::Mapping(_) | YamlValue::Tagged(_)
                ) || matches!(k, YamlValue::String(s) if s.contains(['\n', '\r']));
                if complex_key {
                    out.push_str("? ");
                    emit_flow_value(k, depth.saturating_add(1), options, out)?;
                    out.push_str(nl);
                    push_indent(out, indent);
                    out.push(':');
                } else {
                    emit_flow_key(k, options, out);
                    out.push(':');
                }
                match v {
                    YamlValue::Sequence(sub) if !sub.is_empty() => {
                        out.push_str(nl);
                        push_indent(out, indent.saturating_add(step));
                        emit_value(
                            v,
                            indent.saturating_add(step),
                            depth.saturating_add(1),
                            true,
                            options,
                            out,
                        )?;
                    }
                    YamlValue::Mapping(sub) if !sub.is_empty() => {
                        out.push_str(nl);
                        push_indent(out, indent.saturating_add(step));
                        emit_value(
                            v,
                            indent.saturating_add(step),
                            depth.saturating_add(1),
                            true,
                            options,
                            out,
                        )?;
                    }
                    YamlValue::String(s)
                        if options.literal_block_strings && can_use_literal_block(s) =>
                    {
                        out.push(' ');
                        emit_literal_block(s, indent.saturating_add(step), options, out);
                    }
                    _ => {
                        out.push(' ');
                        emit_value(
                            v,
                            indent.saturating_add(step),
                            depth.saturating_add(1),
                            false,
                            options,
                            out,
                        )?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn emit_flow_key(key: &YamlValue, options: &YamlEmitOptions, out: &mut String) {
    match key {
        YamlValue::Null => out.push_str("null"),
        YamlValue::Boolean(b) => out.push_str(if *b { "true" } else { "false" }),
        YamlValue::Integer(n) => out.push_str(&format!("{n}")),
        YamlValue::UnsignedInteger(n) => out.push_str(&format!("{n}")),
        YamlValue::Float(f) => out.push_str(&format_float(*f)),
        YamlValue::String(s) => out.push_str(&format_scalar_string(s, options.quote_policy)),
        YamlValue::DateTime(dt) => {
            out.push_str("!!timestamp ");
            out.push_str(&dt.to_rfc3339());
        }
        _ => {}
    }
}

fn emit_flow_value(
    value: &YamlValue,
    depth: usize,
    options: &YamlEmitOptions,
    out: &mut String,
) -> YamlResult<()> {
    check_depth(depth, options.max_depth)?;
    match value {
        YamlValue::Null => out.push_str("null"),
        YamlValue::Boolean(b) => out.push_str(if *b { "true" } else { "false" }),
        YamlValue::Integer(n) => out.push_str(&format!("{n}")),
        YamlValue::UnsignedInteger(n) => out.push_str(&format!("{n}")),
        YamlValue::Float(f) => out.push_str(&format_float(*f)),
        YamlValue::String(s) => out.push_str(&format_scalar_string(s, options.quote_policy)),
        YamlValue::DateTime(dt) => {
            out.push_str("!!timestamp ");
            out.push_str(&dt.to_rfc3339());
        }
        YamlValue::Tagged(t) => {
            emit_tag_prefix(&t.tag, out);
            out.push(' ');
            emit_flow_value(&t.value, depth.saturating_add(1), options, out)?;
        }
        YamlValue::Sequence(seq) => {
            out.push('[');
            for (idx, item) in seq.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                emit_flow_value(item, depth.saturating_add(1), options, out)?;
            }
            out.push(']');
        }
        YamlValue::Mapping(map) => {
            out.push('{');
            for (idx, (k, v)) in map.entries().iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                emit_flow_value(k, depth.saturating_add(1), options, out)?;
                out.push_str(": ");
                emit_flow_value(v, depth.saturating_add(1), options, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}
