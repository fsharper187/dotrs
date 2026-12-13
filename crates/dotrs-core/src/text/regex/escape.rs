use alloc::string::String;

use super::syntax::AnchorKind;
use super::{RegexError, RegexErrorKind};

pub(super) enum ParsedEscape {
    Char(char),
    Shorthand(char),
    Anchor(AnchorKind),
}

pub(super) fn err(kind: RegexErrorKind, offset: usize, message: &'static str) -> RegexError {
    RegexError::new(kind, offset, message)
}

pub(super) fn next_char_at(src: &str, pos: usize) -> Option<char> {
    src.get(pos..)?.chars().next()
}

pub(super) fn decode_simple_escape(esc: char) -> Option<char> {
    match esc {
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        '0' => Some('\0'),
        'a' => Some('\x07'),
        'f' => Some('\x0c'),
        'v' => Some('\x0b'),
        'e' => Some('\x1b'),
        _ => None,
    }
}

/// 正規表現のメタ文字および空白類をバックスラッシュでエスケープします（.NET `Regex.Escape` 準拠）。
pub(super) fn escape_str(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\x0c' => out.push_str("\\f"),
            '\\' | '*' | '+' | '?' | '|' | '{' | '[' | '(' | ')' | '^' | '$' | '.' | '#' | ' ' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// エスケープされた正規表現文字リテラルを元の文字列へ復元します（.NET `Regex.Unescape` 準拠）。
pub(super) fn unescape_str(text: &str) -> Result<String, RegexError> {
    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;

    while let Some(ch) = next_char_at(text, pos) {
        let ch_len = ch.len_utf8();
        if ch != '\\' {
            out.push(ch);
            pos = pos.saturating_add(ch_len);
            continue;
        }

        let esc_offset = pos;
        let after_slash = pos.saturating_add(ch_len);
        let Some(esc) = next_char_at(text, after_slash) else {
            return Err(err(
                RegexErrorKind::InvalidEscape,
                esc_offset,
                "エスケープ文字 '\\' の直後に入力が終了しています",
            ));
        };
        let after_esc = after_slash.saturating_add(esc.len_utf8());

        match esc {
            'x' => {
                let (decoded, next_pos) = parse_x_escape(text, esc_offset, after_esc)?;
                out.push(decoded);
                pos = next_pos;
            }
            'u' => {
                let (decoded, next_pos) = parse_u_escape(text, esc_offset, after_esc)?;
                out.push(decoded);
                pos = next_pos;
            }
            _ => {
                if let Some(simple) = decode_simple_escape(esc) {
                    out.push(simple);
                } else if esc.is_ascii_alphanumeric() {
                    return Err(err(
                        RegexErrorKind::InvalidEscape,
                        esc_offset,
                        "未定義のエスケープシーケンスが指定されました",
                    ));
                } else {
                    out.push(esc);
                }
                pos = after_esc;
            }
        }
    }

    Ok(out)
}

/// パターン構文内の `\` エスケープ（クラス内外共用）を解析します。
pub(super) fn parse_pattern_escape(
    src: &str,
    esc_offset: usize,
    in_class: bool,
) -> Result<(ParsedEscape, usize), RegexError> {
    let after_slash = esc_offset.saturating_add(1);
    let Some(esc) = next_char_at(src, after_slash) else {
        return Err(err(
            RegexErrorKind::InvalidEscape,
            esc_offset,
            "エスケープ文字 '\\' の直後に入力が終了しています",
        ));
    };
    let after_esc = after_slash.saturating_add(esc.len_utf8());

    match esc {
        '1'..='9' | 'k' | 'p' | 'P' => Err(err(
            RegexErrorKind::UnsupportedFeature,
            esc_offset,
            "後方参照 (\\1..\\9, \\k<...>) および Unicode プロパティ (\\p{...}) は非対応です",
        )),
        'd' | 'D' | 'w' | 'W' | 's' | 'S' => Ok((ParsedEscape::Shorthand(esc), after_esc)),
        'A' if !in_class => Ok((ParsedEscape::Anchor(AnchorKind::StartText), after_esc)),
        'z' if !in_class => Ok((ParsedEscape::Anchor(AnchorKind::EndText), after_esc)),
        'b' if !in_class => Ok((ParsedEscape::Anchor(AnchorKind::WordBoundary), after_esc)),
        'B' if !in_class => Ok((ParsedEscape::Anchor(AnchorKind::NonWordBoundary), after_esc)),
        'b' if in_class => Ok((ParsedEscape::Char('\x08'), after_esc)),
        'x' => {
            let (ch, next_pos) = parse_x_escape(src, esc_offset, after_esc)?;
            Ok((ParsedEscape::Char(ch), next_pos))
        }
        'u' => {
            let (ch, next_pos) = parse_u_escape(src, esc_offset, after_esc)?;
            Ok((ParsedEscape::Char(ch), next_pos))
        }
        _ => {
            if let Some(simple) = decode_simple_escape(esc) {
                Ok((ParsedEscape::Char(simple), after_esc))
            } else if esc.is_ascii_alphanumeric() {
                Err(err(
                    RegexErrorKind::InvalidEscape,
                    esc_offset,
                    "未定義のエスケープシーケンスが指定されました",
                ))
            } else {
                Ok((ParsedEscape::Char(esc), after_esc))
            }
        }
    }
}

fn hex_digit_value(ch: char) -> Option<u32> {
    match ch {
        '0'..='9' => Some((ch as u32) - ('0' as u32)),
        'a'..='f' => Some((ch as u32) - ('a' as u32) + 10),
        'A'..='F' => Some((ch as u32) - ('A' as u32) + 10),
        _ => None,
    }
}

fn parse_fixed_hex(
    src: &str,
    esc_offset: usize,
    mut pos: usize,
    digits: usize,
) -> Result<(u32, usize), RegexError> {
    let mut value = 0u32;
    for _ in 0..digits {
        let Some(ch) = next_char_at(src, pos) else {
            return Err(err(
                RegexErrorKind::InvalidHexEscape,
                esc_offset,
                "16進エスケープの桁数が不足しています",
            ));
        };
        let Some(digit) = hex_digit_value(ch) else {
            return Err(err(
                RegexErrorKind::InvalidHexEscape,
                esc_offset,
                "16進エスケープに不正な文字が含まれています",
            ));
        };
        value = (value << 4) | digit;
        pos = pos.saturating_add(ch.len_utf8());
    }
    Ok((value, pos))
}

fn parse_x_escape(src: &str, esc_offset: usize, pos: usize) -> Result<(char, usize), RegexError> {
    let (val, next_pos) = parse_fixed_hex(src, esc_offset, pos, 2)?;
    let Some(ch) = char::from_u32(val) else {
        return Err(err(
            RegexErrorKind::InvalidHexEscape,
            esc_offset,
            "16進エスケープが有効な Unicode スカラー値ではありません",
        ));
    };
    Ok((ch, next_pos))
}

fn parse_u_escape(src: &str, esc_offset: usize, pos: usize) -> Result<(char, usize), RegexError> {
    if next_char_at(src, pos) == Some('{') {
        let mut cur = pos.saturating_add(1);
        let mut val = 0u32;
        let mut count = 0usize;
        loop {
            let Some(ch) = next_char_at(src, cur) else {
                return Err(err(
                    RegexErrorKind::InvalidHexEscape,
                    esc_offset,
                    "\\u{...} エスケープの閉じ括弧 '}' が見つかりません",
                ));
            };
            if ch == '}' {
                if count == 0 {
                    return Err(err(
                        RegexErrorKind::InvalidHexEscape,
                        esc_offset,
                        "\\u{} の中身が空です",
                    ));
                }
                cur = cur.saturating_add(1);
                break;
            }
            let Some(digit) = hex_digit_value(ch) else {
                return Err(err(
                    RegexErrorKind::InvalidHexEscape,
                    esc_offset,
                    "\\u{...} エスケープに不正な16進文字が含まれています",
                ));
            };
            count += 1;
            if count > 6 {
                return Err(err(
                    RegexErrorKind::InvalidHexEscape,
                    esc_offset,
                    "\\u{...} エスケープは最大 6 桁までです",
                ));
            }
            val = (val << 4) | digit;
            cur = cur.saturating_add(ch.len_utf8());
        }
        let Some(decoded) = char::from_u32(val) else {
            return Err(err(
                RegexErrorKind::InvalidHexEscape,
                esc_offset,
                "\\u{...} が有効な Unicode スカラー値ではありません",
            ));
        };
        Ok((decoded, cur))
    } else {
        let (val, next_pos) = parse_fixed_hex(src, esc_offset, pos, 4)?;
        let Some(decoded) = char::from_u32(val) else {
            return Err(err(
                RegexErrorKind::InvalidHexEscape,
                esc_offset,
                "\\uXXXX が有効な Unicode スカラー値ではありません",
            ));
        };
        Ok((decoded, next_pos))
    }
}
