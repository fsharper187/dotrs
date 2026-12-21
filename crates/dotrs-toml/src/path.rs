use alloc::string::String;
use alloc::vec::Vec;

use crate::error::{TomlError, TomlErrorKind, TomlResult};
use crate::table::TomlTable;
use crate::value::TomlValue;

/// 裸キー（ASCII `A-Za-z0-9_-` のみ、非空）として有効かを判定します。
pub(crate) fn is_bare_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// 単一キーセグメントを TOML 表記（必要時は基本文字列クォート）へ整形します。
pub(crate) fn format_key_segment(key: &str) -> String {
    if is_bare_key(key) {
        String::from(key)
    } else {
        format_basic_string(key)
    }
}

/// キーセグメント列をドット区切りパス表記へ整形します。
pub(crate) fn format_dotted_path(segments: &[String]) -> String {
    let mut out = String::new();
    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            out.push('.');
        }
        out.push_str(&format_key_segment(seg));
    }
    out
}

/// 文字列を TOML 基本文字列リテラル `"..."` へエスケープ整形します。
pub(crate) fn format_basic_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\u{0008}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) <= 0x1F || c == '\u{007F}' => {
                let code = c as u32;
                out.push_str(&alloc::format!("\\u{code:04X}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// クォート対応ドットパス（例: `server."api.v1".'host name'`）をセグメント列へ解析します。
pub(crate) fn parse_dotted_path(input: &str) -> TomlResult<Vec<String>> {
    if input.is_empty() {
        return Err(TomlError::new(
            TomlErrorKind::InvalidPath,
            "空のドットパスは指定できません",
        ));
    }
    let mut segments: Vec<String> = Vec::new();
    let mut pos: usize = 0;

    loop {
        pos = skip_inline_ws(input, pos);
        let rest = input.get(pos..).ok_or_else(|| {
            TomlError::new(TomlErrorKind::InvalidPath, "ドットパスの解析範囲が不正です")
        })?;
        let Some(first) = rest.chars().next() else {
            return Err(TomlError::new(
                TomlErrorKind::InvalidPath,
                "ドットパスの末尾に空のセグメントがあります",
            ));
        };

        let (seg, next_pos) = match first {
            '"' => parse_quoted_basic_segment(input, pos)?,
            '\'' => parse_quoted_literal_segment(input, pos)?,
            _ => parse_bare_segment(input, pos)?,
        };
        segments.push(seg);

        pos = skip_inline_ws(input, next_pos);
        let after = input.get(pos..).unwrap_or("");
        if after.is_empty() {
            break;
        }
        if let Some(ch) = after.chars().next() {
            if ch == '.' {
                pos = pos.saturating_add(1);
                continue;
            }
            return Err(TomlError::new(
                TomlErrorKind::InvalidPath,
                "ドットパスのセグメント間に予期しない文字があります",
            ));
        }
    }

    if segments.is_empty() {
        return Err(TomlError::new(
            TomlErrorKind::InvalidPath,
            "ドットパスに有効なキーセグメントがありません",
        ));
    }
    Ok(segments)
}

fn skip_inline_ws(input: &str, mut pos: usize) -> usize {
    while let Some(rest) = input.get(pos..) {
        match rest.chars().next() {
            Some(' ' | '\t') => pos = pos.saturating_add(1),
            _ => break,
        }
    }
    pos
}

fn parse_bare_segment(input: &str, start: usize) -> TomlResult<(String, usize)> {
    let rest = input
        .get(start..)
        .ok_or_else(|| TomlError::new(TomlErrorKind::InvalidPath, "ドットパス範囲が不正です"))?;
    let mut len: usize = 0;
    for ch in rest.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            len = len.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    if len == 0 {
        return Err(TomlError::new(
            TomlErrorKind::InvalidPath,
            "ドットパスに空または不正なキー文字が含まれています",
        ));
    }
    let end = start.saturating_add(len);
    let seg = input.get(start..end).ok_or_else(|| {
        TomlError::new(
            TomlErrorKind::InvalidPath,
            "ドットパス切り出しに失敗しました",
        )
    })?;
    Ok((String::from(seg), end))
}

fn parse_quoted_basic_segment(input: &str, start: usize) -> TomlResult<(String, usize)> {
    let inner_start = start.saturating_add(1);
    let rest = input.get(inner_start..).ok_or_else(|| {
        TomlError::new(
            TomlErrorKind::InvalidPath,
            "クォートキーが途中で終了しました",
        )
    })?;
    let mut chars = rest.char_indices();
    let mut out = String::new();
    while let Some((off, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, inner_start.saturating_add(off).saturating_add(1))),
            '\\' => {
                let (_, esc) = chars.next().ok_or_else(|| {
                    TomlError::new(
                        TomlErrorKind::InvalidEscape,
                        "エスケープが途中で終了しました",
                    )
                })?;
                match esc {
                    'b' => out.push('\u{0008}'),
                    't' => out.push('\t'),
                    'n' => out.push('\n'),
                    'f' => out.push('\u{000C}'),
                    'r' => out.push('\r'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'u' => out.push(parse_hex_scalar(&mut chars, 4)?),
                    'U' => out.push(parse_hex_scalar(&mut chars, 8)?),
                    _ => {
                        return Err(TomlError::new(
                            TomlErrorKind::InvalidEscape,
                            "ドットパスのクォートキーに不正なエスケープがあります",
                        ));
                    }
                }
            }
            c if is_disallowed_control(c) => {
                return Err(TomlError::new(
                    TomlErrorKind::InvalidControlChar,
                    "ドットパスのクォートキーに禁止制御文字が含まれています",
                ));
            }
            c => out.push(c),
        }
    }
    Err(TomlError::new(
        TomlErrorKind::InvalidPath,
        "基本文字列キーの閉じクォートが見つかりません",
    ))
}

fn parse_quoted_literal_segment(input: &str, start: usize) -> TomlResult<(String, usize)> {
    let inner_start = start.saturating_add(1);
    let rest = input.get(inner_start..).ok_or_else(|| {
        TomlError::new(
            TomlErrorKind::InvalidPath,
            "生文字列キーが途中で終了しました",
        )
    })?;
    let mut out = String::new();
    for (off, ch) in rest.char_indices() {
        if ch == '\'' {
            return Ok((out, inner_start.saturating_add(off).saturating_add(1)));
        }
        if is_disallowed_control(ch) {
            return Err(TomlError::new(
                TomlErrorKind::InvalidControlChar,
                "ドットパスの生文字列キーに禁止制御文字が含まれています",
            ));
        }
        out.push(ch);
    }
    Err(TomlError::new(
        TomlErrorKind::InvalidPath,
        "生文字列キーの閉じクォートが見つかりません",
    ))
}

fn parse_hex_scalar(chars: &mut core::str::CharIndices<'_>, digits: usize) -> TomlResult<char> {
    let mut val: u32 = 0;
    for _ in 0..digits {
        let (_, ch) = chars.next().ok_or_else(|| {
            TomlError::new(
                TomlErrorKind::InvalidEscape,
                "Unicode エスケープの桁数が不足しています",
            )
        })?;
        let d = ch.to_digit(16).ok_or_else(|| {
            TomlError::new(
                TomlErrorKind::InvalidEscape,
                "Unicode エスケープに非 16 進文字があります",
            )
        })?;
        val = (val << 4) | d;
    }
    if (0xD800..=0xDFFF).contains(&val) {
        return Err(TomlError::new(
            TomlErrorKind::InvalidEscape,
            "サロゲートコードポイントは許可されません",
        ));
    }
    char::from_u32(val).ok_or_else(|| {
        TomlError::new(
            TomlErrorKind::InvalidEscape,
            "Unicode スカラー値の範囲外です",
        )
    })
}

fn is_disallowed_control(ch: char) -> bool {
    let code = ch as u32;
    (code <= 0x08) || (0x0A..=0x1F).contains(&code) || code == 0x7F
}

/// 非再帰で `TomlTable` からドットパス参照を行います。
pub(crate) fn get_in_table<'a>(table: &'a TomlTable, segments: &[String]) -> Option<&'a TomlValue> {
    let last_idx = segments.len().checked_sub(1)?;
    let mut current = table;
    for (idx, seg) in segments.iter().enumerate() {
        let val = current.get(seg)?;
        if idx == last_idx {
            return Some(val);
        }
        current = val.as_table()?;
    }
    None
}

/// 非再帰で `TomlTable` からドットパスの可変参照を取得します。
pub(crate) fn get_in_table_mut<'a>(
    table: &'a mut TomlTable,
    segments: &[String],
) -> Option<&'a mut TomlValue> {
    let last_idx = segments.len().checked_sub(1)?;
    let mut current = table;
    for (idx, seg) in segments.iter().enumerate() {
        if idx == last_idx {
            return current.get_mut(seg);
        }
        current = current.get_mut(seg)?.as_table_mut()?;
    }
    None
}

/// 非再帰で `TomlTable` へドットパス設定を行います（途中の未定義テーブルを自動生成）。
pub(crate) fn set_in_table(
    table: &mut TomlTable,
    segments: &[String],
    value: TomlValue,
) -> TomlResult<()> {
    let last_idx = segments.len().checked_sub(1).ok_or_else(|| {
        TomlError::new(TomlErrorKind::InvalidPath, "空のドットパスは設定できません")
    })?;
    let mut current = table;
    for (idx, seg) in segments.iter().enumerate() {
        if idx == last_idx {
            current.insert(seg.clone(), value);
            return Ok(());
        }
        if !current.contains_key(seg) {
            current.insert(seg.clone(), TomlValue::Table(TomlTable::new()));
        }
        let Some(next) = current.get_mut(seg) else {
            return Err(TomlError::new(
                TomlErrorKind::KeyNotFound,
                "中間テーブルの作成または参照に失敗しました",
            ));
        };
        match next {
            TomlValue::Table(sub) => {
                current = sub;
            }
            _ => {
                let prefix = segments.get(..=idx).unwrap_or(segments);
                return Err(TomlError::new(
                    TomlErrorKind::KeyConflict,
                    "途中キーがテーブルではないため子キーを設定できません",
                )
                .with_key_path(format_dotted_path(prefix)));
            }
        }
    }
    Ok(())
}

/// 非再帰で `TomlTable` からドットパスのキーを削除します。
pub(crate) fn remove_in_table(table: &mut TomlTable, segments: &[String]) -> Option<TomlValue> {
    let last_idx = segments.len().checked_sub(1)?;
    let mut current = table;
    for (idx, seg) in segments.iter().enumerate() {
        if idx == last_idx {
            return current.remove(seg);
        }
        current = current.get_mut(seg)?.as_table_mut()?;
    }
    None
}
