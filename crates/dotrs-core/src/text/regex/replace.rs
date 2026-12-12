use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::{Regex, RegexMatch};

enum ReplPart<'a> {
    Literal(&'a str),
    WholeMatch,
    GroupNum(usize),
    BeforeMatch,
    AfterMatch,
    EntireInput,
}

/// テンプレート置換を実行します。`max_replacements == None` は全件置換です。
pub(super) fn replace_impl(
    regex: &Regex,
    input: &str,
    replacement: &str,
    max_replacements: Option<usize>,
) -> String {
    if max_replacements == Some(0) {
        return String::from(input);
    }

    if !replacement.as_bytes().contains(&b'$') {
        return replace_plain(regex, input, replacement, max_replacements);
    }

    let parts = parse_replacement_template(replacement, regex);
    let mut out = String::new();
    let mut last_end = 0usize;
    let mut count = 0usize;
    let mut matched_any = false;

    for m in regex.matches(input) {
        if let Some(limit) = max_replacements
            && count >= limit
        {
            break;
        }
        if !matched_any {
            out.reserve(input.len());
            matched_any = true;
        }
        if let Some(prefix) = input.get(last_end..m.index()) {
            out.push_str(prefix);
        }
        append_template(&mut out, &parts, input, &m);
        last_end = m.end();
        count = count.saturating_add(1);
    }

    if !matched_any {
        return String::from(input);
    }
    if let Some(tail) = input.get(last_end..) {
        out.push_str(tail);
    }
    out
}

/// `$` を含まない置換文字列用の高速パス（キャプチャスロット追跡なし）
fn replace_plain(
    regex: &Regex,
    input: &str,
    replacement: &str,
    max_replacements: Option<usize>,
) -> String {
    let mut out = String::new();
    let mut last_end = 0usize;
    let mut count = 0usize;
    let mut matched_any = false;

    for m in regex.enumerate_matches(input) {
        if let Some(limit) = max_replacements
            && count >= limit
        {
            break;
        }
        if !matched_any {
            out.reserve(input.len());
            matched_any = true;
        }
        if let Some(prefix) = input.get(last_end..m.start()) {
            out.push_str(prefix);
        }
        out.push_str(replacement);
        last_end = m.end();
        count = count.saturating_add(1);
    }

    if !matched_any {
        return String::from(input);
    }
    if let Some(tail) = input.get(last_end..) {
        out.push_str(tail);
    }
    out
}

/// 単相化肥大化を抑止するための非ジェネリック動的コールバック置換本体
pub(super) fn replace_with_dyn(
    regex: &Regex,
    input: &str,
    replacer: &mut dyn FnMut(&RegexMatch<'_>) -> String,
) -> String {
    let mut out = String::new();
    let mut last_end = 0usize;
    let mut matched_any = false;

    for m in regex.matches(input) {
        if !matched_any {
            out.reserve(input.len());
            matched_any = true;
        }
        if let Some(prefix) = input.get(last_end..m.index()) {
            out.push_str(prefix);
        }
        let replaced = replacer(&m);
        out.push_str(&replaced);
        last_end = m.end();
    }

    if !matched_any {
        return String::from(input);
    }
    if let Some(tail) = input.get(last_end..) {
        out.push_str(tail);
    }
    out
}

/// 正規表現マッチを境界として入力文字列を分割します。
pub(super) fn split_impl<'t>(regex: &Regex, input: &'t str, max_parts: usize) -> Vec<&'t str> {
    if max_parts == 1 {
        return vec![input];
    }

    let max_splits = if max_parts == 0 {
        usize::MAX
    } else {
        max_parts.saturating_sub(1)
    };

    let mut parts = Vec::new();
    let mut last_end = 0usize;
    let mut splits = 0usize;

    for m in regex.enumerate_matches(input) {
        if splits >= max_splits {
            break;
        }
        if let Some(segment) = input.get(last_end..m.start()) {
            parts.push(segment);
        }
        last_end = m.end();
        splits = splits.saturating_add(1);
    }

    if let Some(tail) = input.get(last_end..) {
        parts.push(tail);
    }
    parts
}

fn append_template(
    out: &mut String,
    parts: &[ReplPart<'_>],
    input: &str,
    m: &RegexMatch<'_>,
) {
    for part in parts {
        match part {
            ReplPart::Literal(lit) => out.push_str(lit),
            ReplPart::WholeMatch => out.push_str(m.value()),
            ReplPart::GroupNum(idx) => {
                if let Some(g) = m.group(*idx)
                    && g.success()
                {
                    out.push_str(g.value());
                }
            }
            ReplPart::BeforeMatch => {
                if let Some(before) = input.get(..m.index()) {
                    out.push_str(before);
                }
            }
            ReplPart::AfterMatch => {
                if let Some(after) = input.get(m.end()..) {
                    out.push_str(after);
                }
            }
            ReplPart::EntireInput => out.push_str(input),
        }
    }
}

fn parse_replacement_template<'a>(template: &'a str, regex: &Regex) -> Vec<ReplPart<'a>> {
    let mut parts = Vec::new();
    let bytes = template.as_bytes();
    let mut lit_start = 0usize;
    let mut pos = 0usize;
    let capture_count = regex.group_names().len();

    while pos < bytes.len() {
        let Some(&b) = bytes.get(pos) else {
            break;
        };
        if b != b'$' {
            pos = pos.saturating_add(1);
            continue;
        }

        if pos > lit_start
            && let Some(lit) = template.get(lit_start..pos)
        {
            parts.push(ReplPart::Literal(lit));
        }

        let after_dollar = pos.saturating_add(1);
        let Some(&next_b) = bytes.get(after_dollar) else {
            parts.push(ReplPart::Literal("$"));
            pos = after_dollar;
            lit_start = pos;
            continue;
        };

        match next_b {
            b'$' => {
                parts.push(ReplPart::Literal("$"));
                pos = after_dollar.saturating_add(1);
            }
            b'&' => {
                parts.push(ReplPart::WholeMatch);
                pos = after_dollar.saturating_add(1);
            }
            b'`' => {
                parts.push(ReplPart::BeforeMatch);
                pos = after_dollar.saturating_add(1);
            }
            b'\'' => {
                parts.push(ReplPart::AfterMatch);
                pos = after_dollar.saturating_add(1);
            }
            b'_' => {
                parts.push(ReplPart::EntireInput);
                pos = after_dollar.saturating_add(1);
            }
            b'{' => {
                if let Some((part_opt, end_pos)) = parse_braced_group(template, pos, regex) {
                    if let Some(part) = part_opt {
                        parts.push(part);
                    }
                    pos = end_pos;
                } else {
                    parts.push(ReplPart::Literal("$"));
                    pos = after_dollar;
                }
            }
            b'0'..=b'9' => {
                let d1 = (next_b - b'0') as usize;
                let second_pos = after_dollar.saturating_add(1);
                if let Some(&b2) = bytes.get(second_pos)
                    && b2.is_ascii_digit()
                {
                    let n2 = d1.saturating_mul(10).saturating_add((b2 - b'0') as usize);
                    if n2 < capture_count {
                        parts.push(ReplPart::GroupNum(n2));
                        pos = second_pos.saturating_add(1);
                        lit_start = pos;
                        continue;
                    }
                }
                parts.push(ReplPart::GroupNum(d1));
                pos = second_pos;
            }
            _ => {
                parts.push(ReplPart::Literal("$"));
                pos = after_dollar;
            }
        }
        lit_start = pos;
    }

    if lit_start < template.len()
        && let Some(tail) = template.get(lit_start..)
    {
        parts.push(ReplPart::Literal(tail));
    }

    parts
}

fn parse_braced_group<'a>(
    template: &'a str,
    dollar_pos: usize,
    regex: &Regex,
) -> Option<(Option<ReplPart<'a>>, usize)> {
    let inner_start = dollar_pos.saturating_add(2);
    let rest = template.get(inner_start..)?;
    let rel_close = rest.find('}')?;
    let inner = rest.get(..rel_close)?;
    if inner.is_empty() {
        return None;
    }

    let end_pos = inner_start.saturating_add(rel_close).saturating_add(1);
    if inner.bytes().all(|b| b.is_ascii_digit()) {
        let idx = match inner.parse::<usize>() {
            Ok(v) => v,
            Err(_) => usize::MAX,
        };
        return Some((Some(ReplPart::GroupNum(idx)), end_pos));
    }

    if is_valid_group_name(inner) {
        let part = regex.group_index(inner).map(ReplPart::GroupNum);
        return Some((part, end_pos));
    }

    let raw = template.get(dollar_pos..end_pos)?;
    Some((Some(ReplPart::Literal(raw)), end_pos))
}

fn is_valid_group_name(name: &str) -> bool {
    let mut chars = name.chars();
    let valid_head = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    let valid_tail = chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    valid_head && valid_tail
}
