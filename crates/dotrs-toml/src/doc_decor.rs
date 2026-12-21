use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::doc_model::{DocInlineField, DocValue};
use crate::error::{TomlError, TomlErrorKind, TomlResult};
use crate::path;
use crate::value::TomlValue;

pub(crate) fn set_in_doc_inline(
    target: &mut DocValue,
    sub_path: &[String],
    value: TomlValue,
    max_depth: usize,
) -> TomlResult<()> {
    if sub_path.len() > max_depth {
        return Err(TomlError::new(
            TomlErrorKind::QuotaExceeded,
            "インラインテーブル編集時のネスト深度が上限を超過しました",
        ));
    }
    let last_idx = sub_path
        .len()
        .checked_sub(1)
        .ok_or_else(|| TomlError::new(TomlErrorKind::InvalidPath, "空のサブパスです"))?;
    let current = target;
    for (depth, seg) in sub_path.iter().enumerate() {
        let is_last = depth == last_idx;
        if let Some(ref mut repr) = current.inline_table {
            let found_idx = repr
                .fields
                .iter()
                .position(|f| f.key_segments.len() == 1 && f.key_segments.first() == Some(seg));
            if let Some(fidx) = found_idx {
                if is_last {
                    if let Some(field) = repr.fields.get_mut(fidx) {
                        field.value = DocValue::from_formatted(value.clone());
                    }
                    if let Some(tbl) = current.value.as_table_mut() {
                        tbl.insert(seg.clone(), value);
                    }
                    return Ok(());
                }
                if let Some(field) = repr.fields.get_mut(fidx) {
                    if let Some(tbl) = current.value.as_table_mut() {
                        path::set_in_table(
                            tbl,
                            sub_path.get(depth..).unwrap_or(&[]),
                            value.clone(),
                        )?;
                    }
                    let next_sub = sub_path.get(depth.saturating_add(1)..).unwrap_or(&[]);
                    return set_in_doc_inline(&mut field.value, next_sub, value, max_depth);
                }
            }
            if is_last {
                let has_trailing_comma = repr
                    .trailing_sep
                    .trim_start_matches([' ', '\t', '\r', '\n'])
                    .starts_with(',');
                let leading_sep = if repr.fields.is_empty() {
                    String::from(" ")
                } else if has_trailing_comma {
                    String::from(" ")
                } else {
                    String::from(", ")
                };
                if repr.fields.is_empty() {
                    repr.trailing_sep = String::from(" ");
                }
                repr.fields.push(DocInlineField {
                    leading_sep,
                    key_segments: vec![seg.clone()],
                    key_raw: path::format_key_segment(seg),
                    eq_raw: String::from(" = "),
                    value: DocValue::from_formatted(value.clone()),
                });
                if let Some(tbl) = current.value.as_table_mut() {
                    tbl.insert(seg.clone(), value);
                }
                return Ok(());
            }
            if let Some(tbl) = current.value.as_table_mut() {
                path::set_in_table(tbl, sub_path.get(depth..).unwrap_or(&[]), value)?;
            }
            current.inline_table = None;
            current.raw = None;
            return Ok(());
        } else {
            let Some(tbl) = current.value.as_table_mut() else {
                return Err(TomlError::new(
                    TomlErrorKind::KeyConflict,
                    "インラインテーブルでない値へ子キーを設定できません",
                ));
            };
            path::set_in_table(tbl, sub_path.get(depth..).unwrap_or(&[]), value)?;
            current.raw = None;
            return Ok(());
        }
    }
    Ok(())
}

pub(crate) fn remove_in_doc_inline(
    target: &mut DocValue,
    sub_path: &[String],
) -> Option<TomlValue> {
    let seg = sub_path.first()?;
    if sub_path.len() == 1
        && let Some(ref mut repr) = target.inline_table
        && let Some(fidx) = repr
            .fields
            .iter()
            .position(|f| f.key_segments.len() == 1 && f.key_segments.first() == Some(seg))
    {
        let removed = repr.fields.remove(fidx);
        if fidx == 0
            && let Some(first) = repr.fields.first_mut()
            && let Some(after_comma) = first.leading_sep.strip_prefix(',')
        {
            first.leading_sep = String::from(after_comma);
        }
        if let Some(tbl) = target.value.as_table_mut() {
            let _ = tbl.remove(seg);
        }
        return Some(removed.value.value);
    }
    let tbl = target.value.as_table_mut()?;
    let removed = path::remove_in_table(tbl, sub_path);
    if removed.is_some() {
        target.inline_table = None;
        target.raw = None;
    }
    removed
}

pub(crate) fn extract_comment_lines(decor: &str) -> Option<String> {
    let mut lines: Vec<&str> = Vec::new();
    for raw_line in decor.split('\n') {
        let line = raw_line
            .strip_suffix('\r')
            .unwrap_or(raw_line)
            .trim_start_matches([' ', '\t']);
        if let Some(after_hash) = line.strip_prefix('#') {
            lines.push(after_hash.strip_prefix(' ').unwrap_or(after_hash));
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

pub(crate) fn format_comment_block(text: &str, nl: &str) -> TomlResult<String> {
    let mut out = String::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        validate_comment_line_chars(line)?;
        if line.starts_with('#') {
            out.push_str(line);
        } else {
            out.push_str("# ");
            out.push_str(line);
        }
        out.push_str(nl);
    }
    Ok(out)
}

pub(crate) fn replace_comment_in_decor(existing: &str, new_comment_block: Option<&str>) -> String {
    let mut prefix_blanks = String::new();
    let mut rest = existing;
    while let Some(pos) = rest.find('\n') {
        let line_with_nl = rest.get(..pos.saturating_add(1)).unwrap_or("");
        let no_nl = line_with_nl.strip_suffix('\n').unwrap_or(line_with_nl);
        let line_body = no_nl.strip_suffix('\r').unwrap_or(no_nl);
        if line_body.trim_matches([' ', '\t']).is_empty() {
            prefix_blanks.push_str(line_with_nl);
            rest = rest.get(pos.saturating_add(1)..).unwrap_or("");
        } else {
            break;
        }
    }
    if let Some(block) = new_comment_block {
        prefix_blanks.push_str(block);
    }
    prefix_blanks
}

fn validate_comment_line_chars(line: &str) -> TomlResult<()> {
    for ch in line.chars() {
        let code = ch as u32;
        if code <= 0x08 || (code >= 0x0A && code <= 0x1F) || code == 0x7F {
            return Err(TomlError::new(
                TomlErrorKind::InvalidControlChar,
                "コメント文字列に禁止制御文字または改行が含まれています",
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_inline_comment(text: &str) -> TomlResult<()> {
    if text.contains(['\n', '\r']) {
        return Err(TomlError::new(
            TomlErrorKind::InvalidControlChar,
            "インラインコメントに改行を含めることはできません",
        ));
    }
    validate_comment_line_chars(text)
}

pub(crate) fn validate_decor_text(decor: &str) -> TomlResult<()> {
    let mut rest = decor;
    while !rest.is_empty() {
        let line_end = rest.find('\n').unwrap_or(rest.len());
        let has_nl = line_end < rest.len();
        let raw_line = rest.get(..line_end).unwrap_or("");
        let line = if let Some(stripped) = raw_line.strip_suffix('\r') {
            if !has_nl {
                return Err(TomlError::new(
                    TomlErrorKind::InvalidControlChar,
                    "トリビア末尾の単独 CR は許可されません",
                ));
            }
            stripped
        } else {
            raw_line
        };
        let trimmed = line.trim_start_matches([' ', '\t']);
        if !trimmed.is_empty() {
            if !trimmed.starts_with('#') {
                return Err(TomlError::new(
                    TomlErrorKind::SyntaxError,
                    "トリビアには空白・改行・'#' コメントのみ指定できます",
                ));
            }
            validate_comment_line_chars(trimmed)?;
        }
        rest = if has_nl {
            rest.get(line_end.saturating_add(1)..).unwrap_or("")
        } else {
            ""
        };
    }
    Ok(())
}
