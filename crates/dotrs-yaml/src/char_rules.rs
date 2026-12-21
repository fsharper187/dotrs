use alloc::format;
use alloc::string::String;
use core::str::CharIndices;

use crate::error::{YamlError, YamlErrorKind, YamlResult};

/// YAML 1.2.2 §5.1 `c-printable` 文字集合に属するかを判定します。
///
/// NUL (`0x00`) 等の非許容制御文字・サロゲート・非文字 (`U+FFFE`, `U+FFFF`) を厳格除外します。
pub const fn is_yaml_printable(ch: char) -> bool {
    let code = ch as u32;
    matches!(
        code,
        0x09 | 0x0A
            | 0x0D
            | 0x20..=0x7E
            | 0x85
            | 0xA0..=0xD7FF
            | 0xE000..=0xFFFD
            | 0x10000..=0x10FFFF
    )
}

/// 空白文字（スペースまたは水平タブ）かを判定します。
pub const fn is_yaml_ws(ch: char) -> bool {
    matches!(ch, ' ' | '\t')
}

/// YAML 1.2.2 Flow インジケータ文字（`,` `[` `]` `{` `}`）かを判定します。
pub const fn is_flow_indicator(ch: char) -> bool {
    matches!(ch, ',' | '[' | ']' | '{' | '}')
}

/// アンカー・エイリアス名（`ns-anchor-char`）に使用可能な文字かを判定します。
pub const fn is_anchor_char(ch: char) -> bool {
    !matches!(ch, ' ' | '\t' | '\r' | '\n' | '\u{FEFF}') && !is_flow_indicator(ch)
}

/// タグサフィックス（`ns-tag-char`）に使用可能な文字かを判定します。
pub const fn is_tag_char(ch: char) -> bool {
    !matches!(ch, ' ' | '\t' | '\r' | '\n' | '\u{FEFF}') && !is_flow_indicator(ch)
}

/// 生バイト列先頭の UTF-16 / UTF-32 BOM を検出し、拒否します。
pub fn check_non_utf8_bom(bytes: &[u8]) -> YamlResult<()> {
    match bytes {
        [0x00, 0x00, 0xFE, 0xFF, ..] => Err(YamlError::new(
            YamlErrorKind::UnexpectedBom,
            "UTF-32 BE BOM が検出されました。UTF-8 入力のみサポートされます",
        )
        .with_position(1, 1, 0)),
        [0xFF, 0xFE, 0x00, 0x00, ..] => Err(YamlError::new(
            YamlErrorKind::UnexpectedBom,
            "UTF-32 LE BOM が検出されました。UTF-8 入力のみサポートされます",
        )
        .with_position(1, 1, 0)),
        [0xFE, 0xFF, ..] => Err(YamlError::new(
            YamlErrorKind::UnexpectedBom,
            "UTF-16 BE BOM が検出されました。UTF-8 入力のみサポートされます",
        )
        .with_position(1, 1, 0)),
        [0xFF, 0xFE, ..] => Err(YamlError::new(
            YamlErrorKind::UnexpectedBom,
            "UTF-16 LE BOM が検出されました。UTF-8 入力のみサポートされます",
        )
        .with_position(1, 1, 0)),
        _ => Ok(()),
    }
}

/// 二重引用符文字列内のバックスラッシュエスケープを YAML 1.2.2 §5.7 に準拠してデコードします。
pub(crate) fn decode_double_escape(
    esc: char,
    chars: &mut CharIndices<'_>,
) -> YamlResult<(char, bool)> {
    match esc {
        '0' => Ok(('\0', false)),
        'a' => Ok(('\u{0007}', false)),
        'b' => Ok(('\u{0008}', false)),
        't' | '\t' => Ok(('\t', false)),
        'n' => Ok(('\n', false)),
        'v' => Ok(('\u{000B}', false)),
        'f' => Ok(('\u{000C}', false)),
        'r' => Ok(('\r', false)),
        'e' => Ok(('\u{001B}', false)),
        ' ' => Ok((' ', false)),
        '"' => Ok(('"', false)),
        '/' => Ok(('/', false)),
        '\\' => Ok(('\\', false)),
        'N' => Ok(('\u{0085}', false)),
        '_' => Ok(('\u{00A0}', false)),
        'L' => Ok(('\u{2028}', false)),
        'P' => Ok(('\u{2029}', false)),
        'x' => Ok((parse_hex_char(chars, 2)?, false)),
        'u' => Ok((parse_hex_char(chars, 4)?, false)),
        'U' => Ok((parse_hex_char(chars, 8)?, false)),
        '\n' | '\r' => Ok(('\n', true)),
        _ => Err(YamlError::new(
            YamlErrorKind::InvalidEscape,
            format!("未対応の二重引用符エスケープシーケンス '\\{esc}' です"),
        )),
    }
}

fn parse_hex_char(chars: &mut CharIndices<'_>, digits: usize) -> YamlResult<char> {
    let mut code: u32 = 0;
    for _ in 0..digits {
        let Some((_, ch)) = chars.next() else {
            return Err(YamlError::new(
                YamlErrorKind::InvalidEscape,
                "16 進エスケープの桁数が不足しています",
            ));
        };
        let Some(d) = ch.to_digit(16) else {
            return Err(YamlError::new(
                YamlErrorKind::InvalidEscape,
                "16 進エスケープに不正な文字が含まれています",
            ));
        };
        code = (code << 4) | d;
    }
    if (0xD800..=0xDFFF).contains(&code) {
        return Err(YamlError::new(
            YamlErrorKind::InvalidEscape,
            "サロゲートコードポイント (U+D800..=U+DFFF) のエスケープは禁止されています",
        ));
    }
    char::from_u32(code).ok_or_else(|| {
        YamlError::new(
            YamlErrorKind::InvalidEscape,
            "有効な Unicode スカラー値の範囲外です",
        )
    })
}

/// 文字列を二重引用符 `"..."` 形式へ安全にエスケープ整形します。
pub fn format_double_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\0' => out.push_str("\\0"),
            '\u{0007}' => out.push_str("\\a"),
            '\u{0008}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{000B}' => out.push_str("\\v"),
            '\u{000C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\u{001B}' => out.push_str("\\e"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0085}' => out.push_str("\\N"),
            '\u{00A0}' => out.push_str("\\_"),
            '\u{2028}' => out.push_str("\\L"),
            '\u{2029}' => out.push_str("\\P"),
            c if (c as u32) <= 0x1F || c == '\u{007F}' || (0x80..=0x9F).contains(&(c as u32)) => {
                let code = c as u32;
                out.push_str(&format!("\\x{code:02X}"));
            }
            c if matches!(c as u32, 0xD800..=0xDFFF | 0xFFFE | 0xFFFF) => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04X}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
