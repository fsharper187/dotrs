use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::key_value::{KeyValueError, KvEntry, KvNode, QuoteStyle};

fn split_leading_ws(s: &str) -> (&str, &str) {
    let rest = s.trim_start_matches([' ', '\t']);
    (s.strip_suffix(rest).unwrap_or(""), rest)
}

fn split_assignment(
    line_no: usize,
    assignment: &str,
    forbid_space_in_key: bool,
) -> Result<(&str, String, &str), KeyValueError> {
    let Some((raw_lhs, raw_rhs)) = assignment.split_once('=') else {
        return Err(KeyValueError::new(
            line_no,
            "エントリに '=' が見つかりません",
        ));
    };
    let key = raw_lhs.trim_end_matches([' ', '\t']);
    if key.is_empty() || (forbid_space_in_key && key.contains([' ', '\t'])) {
        return Err(KeyValueError::new(line_no, "キー名が空または不正です"));
    }
    let sep_left = raw_lhs.strip_prefix(key).unwrap_or("");
    let (sep_right, rhs_after_ws) = split_leading_ws(raw_rhs);
    Ok((key, format!("{sep_left}={sep_right}"), rhs_after_ws))
}

fn parse_quoted_rhs(
    line_no: usize,
    rhs: &str,
    allow_semicolon_comment: bool,
    dotenv_dollar: bool,
) -> Result<Option<(String, QuoteStyle, Option<String>)>, KeyValueError> {
    let (val, style, tail) = if let Some(after_q) = rhs.strip_prefix('\'') {
        let Some((inner, tail)) = after_q.split_once('\'') else {
            return Err(KeyValueError::new(
                line_no,
                "単一引用符が閉じられていません",
            ));
        };
        (String::from(inner), QuoteStyle::Single, tail)
    } else if let Some(after_q) = rhs.strip_prefix('"') {
        let (val, tail) = parse_double_quoted(line_no, after_q, dotenv_dollar)?;
        (val, QuoteStyle::Double, tail)
    } else {
        return Ok(None);
    };

    let tail_trimmed = tail.trim_ascii();
    let valid_comment =
        tail_trimmed.starts_with('#') || (allow_semicolon_comment && tail_trimmed.starts_with(';'));
    if !tail_trimmed.is_empty() && !valid_comment {
        return Err(KeyValueError::new(
            line_no,
            "引用符の後ろに不正な文字があります",
        ));
    }
    let comment = (!tail_trimmed.is_empty()).then(|| String::from(tail));
    Ok(Some((val, style, comment)))
}

fn push_entry(
    nodes: &mut Vec<KvNode>,
    section: Option<String>,
    prefix: &str,
    key: &str,
    separator: String,
    parsed: (String, QuoteStyle, Option<String>),
    raw_line: &str,
) {
    nodes.push(KvNode::Entry(KvEntry {
        section,
        prefix: String::from(prefix),
        key: String::from(key),
        value: parsed.0,
        separator,
        quote_style: parsed.1,
        inline_comment: parsed.2,
        raw: Some(String::from(raw_line)),
    }));
}

pub(super) fn parse_ini_lines(
    lines: &[&str],
    nodes: &mut Vec<KvNode>,
) -> Result<(), KeyValueError> {
    let mut current_section: Option<String> = None;

    for (idx, &line) in lines.iter().enumerate() {
        let line_no = idx.saturating_add(1);
        let trimmed = line.trim_ascii();
        if trimmed.is_empty() || trimmed.starts_with([';', '#']) {
            nodes.push(KvNode::CommentOrBlank(String::from(line)));
            continue;
        }
        if let Some(after_open) = trimmed.strip_prefix('[') {
            let Some((raw_sec, after_close)) = after_open.split_once(']') else {
                return Err(KeyValueError::new(
                    line_no,
                    "INI セクションヘッダの閉じ括弧 ']' がありません",
                ));
            };
            let tail = after_close.trim_ascii();
            if !tail.is_empty() && !tail.starts_with([';', '#']) {
                return Err(KeyValueError::new(
                    line_no,
                    "INI セクションヘッダの後ろに不正な文字があります",
                ));
            }
            let name = raw_sec.trim_ascii();
            if name.is_empty() {
                return Err(KeyValueError::new(line_no, "INI セクション名が空です"));
            }
            let sec_name = String::from(name);
            current_section = Some(sec_name.clone());
            nodes.push(KvNode::SectionHeader {
                raw: String::from(line),
                name: sec_name,
            });
            continue;
        }
        let (prefix, after_ws) = split_leading_ws(line);
        let (key, separator, rhs) = split_assignment(line_no, after_ws, false)?;
        let parsed = match parse_quoted_rhs(line_no, rhs, true, false)? {
            Some(p) => p,
            None => (
                String::from(rhs.trim_end_matches([' ', '\t'])),
                QuoteStyle::None,
                None,
            ),
        };
        push_entry(
            nodes,
            current_section.clone(),
            prefix,
            key,
            separator,
            parsed,
            line,
        );
    }
    Ok(())
}

pub(super) fn parse_dotenv_lines(
    lines: &[&str],
    nodes: &mut Vec<KvNode>,
) -> Result<(), KeyValueError> {
    for (idx, &line) in lines.iter().enumerate() {
        let line_no = idx.saturating_add(1);
        let trimmed = line.trim_ascii();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            nodes.push(KvNode::CommentOrBlank(String::from(line)));
            continue;
        }
        let (leading_ws, after_ws) = split_leading_ws(line);
        let (prefix, assignment) = if let Some(after_exp) = after_ws.strip_prefix("export")
            && after_exp.starts_with([' ', '\t'])
        {
            let rest = after_exp.trim_start_matches([' ', '\t']);
            (line.strip_suffix(rest).unwrap_or(leading_ws), rest)
        } else {
            (leading_ws, after_ws)
        };
        let (key, separator, rhs) = split_assignment(line_no, assignment, true)?;
        let parsed = match parse_quoted_rhs(line_no, rhs, false, true)? {
            Some(p) => p,
            None => parse_dotenv_unquoted(rhs),
        };
        push_entry(nodes, None, prefix, key, separator, parsed, line);
    }
    Ok(())
}

fn parse_dotenv_unquoted(rhs: &str) -> (String, QuoteStyle, Option<String>) {
    let mut prev_space = false;
    let mut comment_pos = None;
    for (byte_idx, ch) in rhs.char_indices() {
        if ch == '#' && prev_space {
            comment_pos = Some(byte_idx);
            break;
        }
        prev_space = matches!(ch, ' ' | '\t');
    }
    let Some(pos) = comment_pos else {
        return (
            String::from(rhs.trim_end_matches([' ', '\t'])),
            QuoteStyle::None,
            None,
        );
    };
    let before = rhs.get(..pos).unwrap_or("");
    let val_trimmed = before.trim_end_matches([' ', '\t']);
    let ws_gap = before.strip_prefix(val_trimmed).unwrap_or("");
    let comment_text = rhs.get(pos..).unwrap_or("");
    (
        String::from(val_trimmed),
        QuoteStyle::None,
        Some(format!("{ws_gap}{comment_text}")),
    )
}

fn parse_double_quoted(
    line_no: usize,
    after_open: &str,
    dotenv_dollar: bool,
) -> Result<(String, &str), KeyValueError> {
    let mut out = String::new();
    let mut chars = after_open.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, after_open.get(idx.saturating_add(1)..).unwrap_or(""))),
            '\\' => match chars.next() {
                Some((_, 'n')) => out.push('\n'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 't')) => out.push('\t'),
                Some((_, '"')) => out.push('"'),
                Some((_, '\\')) => out.push('\\'),
                Some((_, '$')) if dotenv_dollar => out.push('$'),
                Some((_, other)) => {
                    out.push('\\');
                    out.push(other);
                }
                None => {
                    return Err(KeyValueError::new(
                        line_no,
                        "二重引用符内のエスケープが途中で終了しています",
                    ));
                }
            },
            c => out.push(c),
        }
    }
    Err(KeyValueError::new(
        line_no,
        "二重引用符が閉じられていません",
    ))
}

fn has_odd_trailing_backslashes(s: &str) -> bool {
    s.chars().rev().take_while(|&c| c == '\\').count() % 2 == 1
}

pub(super) fn parse_properties_lines(
    lines: &[&str],
    use_crlf: bool,
    nodes: &mut Vec<KvNode>,
) -> Result<(), KeyValueError> {
    let nl = if use_crlf { "\r\n" } else { "\n" };
    let mut idx = 0usize;

    while let Some(&line) = lines.get(idx) {
        let start_line_no = idx.saturating_add(1);
        let trimmed_start = line.trim_start_matches([' ', '\t', '\x0C']);
        if trimmed_start.is_empty() || trimmed_start.starts_with(['#', '!']) {
            nodes.push(KvNode::CommentOrBlank(String::from(line)));
            idx = idx.saturating_add(1);
            continue;
        }

        let mut raw_buf = String::from(line);
        let mut logical = String::new();
        if has_odd_trailing_backslashes(line) {
            logical.push_str(line.strip_suffix('\\').unwrap_or(line));
            loop {
                idx = idx.saturating_add(1);
                let Some(&next_line) = lines.get(idx) else {
                    break;
                };
                raw_buf.push_str(nl);
                raw_buf.push_str(next_line);
                let cont = next_line.trim_start_matches([' ', '\t', '\x0C']);
                if has_odd_trailing_backslashes(cont) {
                    logical.push_str(cont.strip_suffix('\\').unwrap_or(cont));
                } else {
                    logical.push_str(cont);
                    break;
                }
            }
        } else {
            logical.push_str(line);
        }

        let trimmed_logical = logical.trim_start_matches([' ', '\t', '\x0C']);
        let prefix = logical.strip_suffix(trimmed_logical).unwrap_or("");
        let (key, separator, value) = parse_properties_kv(start_line_no, trimmed_logical)?;
        nodes.push(KvNode::Entry(KvEntry {
            section: None,
            prefix: String::from(prefix),
            key,
            value,
            separator,
            quote_style: QuoteStyle::None,
            inline_comment: None,
            raw: Some(raw_buf),
        }));
        idx = idx.saturating_add(1);
    }
    Ok(())
}

fn parse_properties_kv(
    line_no: usize,
    text: &str,
) -> Result<(String, String, String), KeyValueError> {
    let mut chars = text.char_indices().peekable();
    let mut key = String::new();
    let mut sep_start = None;

    while let Some(&(idx, ch)) = chars.peek() {
        if matches!(ch, '=' | ':' | ' ' | '\t' | '\x0C') {
            sep_start = Some(idx);
            break;
        }
        let _ = chars.next();
        if ch == '\\' {
            push_properties_escape(line_no, &mut chars, &mut key)?;
        } else {
            key.push(ch);
        }
    }
    if key.is_empty() {
        return Err(KeyValueError::new(line_no, "プロパティキー名が空です"));
    }
    let Some(s_start) = sep_start else {
        return Ok((key, String::from("="), String::new()));
    };

    skip_prop_ws(&mut chars);
    if matches!(chars.peek(), Some(&(_, '=' | ':'))) {
        let _ = chars.next();
        skip_prop_ws(&mut chars);
    }

    let val_start = chars.peek().map_or(text.len(), |&(idx, _)| idx);
    let raw_sep = text.get(s_start..val_start).unwrap_or("=");
    let separator = if raw_sep.contains(['\r', '\n']) {
        String::from("=")
    } else {
        String::from(raw_sep)
    };

    let mut value = String::new();
    while let Some((_, ch)) = chars.next() {
        if ch == '\\' {
            push_properties_escape(line_no, &mut chars, &mut value)?;
        } else {
            value.push(ch);
        }
    }
    Ok((key, separator, value))
}

fn skip_prop_ws(chars: &mut core::iter::Peekable<core::str::CharIndices<'_>>) {
    while matches!(chars.peek(), Some(&(_, ' ' | '\t' | '\x0C'))) {
        let _ = chars.next();
    }
}

fn push_properties_escape(
    line_no: usize,
    chars: &mut core::iter::Peekable<core::str::CharIndices<'_>>,
    out: &mut String,
) -> Result<(), KeyValueError> {
    let Some((_, esc)) = chars.next() else {
        return Ok(());
    };
    match esc {
        'n' => out.push('\n'),
        'r' => out.push('\r'),
        't' => out.push('\t'),
        'f' => out.push('\x0C'),
        'u' => {
            let code = read_hex4(line_no, chars)?;
            let scalar = if (0xD800..=0xDBFF).contains(&code) {
                if !matches!(chars.next(), Some((_, '\\')))
                    || !matches!(chars.next(), Some((_, 'u')))
                {
                    return Err(KeyValueError::new(
                        line_no,
                        "上位サロゲートの後に下位サロゲート '\\uXXXX' がありません",
                    ));
                }
                let low = read_hex4(line_no, chars)?;
                if !(0xDC00..=0xDFFF).contains(&low) {
                    return Err(KeyValueError::new(
                        line_no,
                        "不正な下位サロゲート '\\uXXXX' です",
                    ));
                }
                0x10000u32
                    .saturating_add((u32::from(code).saturating_sub(0xD800)) << 10)
                    .saturating_add(u32::from(low).saturating_sub(0xDC00))
            } else if (0xDC00..=0xDFFF).contains(&code) {
                return Err(KeyValueError::new(
                    line_no,
                    "孤立した下位サロゲート '\\uXXXX' です",
                ));
            } else {
                u32::from(code)
            };
            let ch = char::from_u32(scalar)
                .ok_or_else(|| KeyValueError::new(line_no, "Unicode コードポイントが不正です"))?;
            out.push(ch);
        }
        other => out.push(other),
    }
    Ok(())
}

fn read_hex4(
    line_no: usize,
    chars: &mut core::iter::Peekable<core::str::CharIndices<'_>>,
) -> Result<u16, KeyValueError> {
    let mut val = 0u16;
    for _ in 0..4 {
        let Some((_, ch)) = chars.next() else {
            return Err(KeyValueError::new(
                line_no,
                "Unicode エスケープ '\\uXXXX' の桁数が不足しています",
            ));
        };
        let Some(digit) = ch.to_digit(16) else {
            return Err(KeyValueError::new(
                line_no,
                "Unicode エスケープ '\\uXXXX' に 16 進以外の文字が含まれています",
            ));
        };
        val = (val << 4) | (digit as u16);
    }
    Ok(val)
}
