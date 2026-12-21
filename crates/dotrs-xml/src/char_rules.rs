use alloc::format;

use crate::error::{XmlError, XmlErrorKind, XmlResult};

/// W3C XML 1.0 第 5 版の `Char` 生成規則に適合するコードポイントかを判定します。
pub const fn is_xml_char_u32(cp: u32) -> bool {
    cp == 0x9
        || cp == 0xA
        || cp == 0xD
        || (cp >= 0x20 && cp <= 0xD7FF)
        || (cp >= 0xE000 && cp <= 0xFFFD)
        || (cp >= 0x10000 && cp <= 0x10FFFF)
}

/// `char` が XML 1.0 第 5 版の許容文字かを判定します。
pub const fn is_xml_char(c: char) -> bool {
    is_xml_char_u32(c as u32)
}

/// XML 1.0 空白文字（`S ::= (#x20 | #x9 | #xD | #xA)+`）かを判定します。
pub const fn is_xml_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// 文字列が XML 1.0 空白文字のみで構成されているかを判定します。
pub fn is_all_xml_whitespace(s: &str) -> bool {
    s.chars().all(is_xml_whitespace)
}

/// 文字列前後の XML 1.0 空白文字のみをトリムします。
pub fn trim_xml_whitespace(s: &str) -> &str {
    s.trim_matches(is_xml_whitespace)
}

/// XML 1.0 第 5 版 `NameStartChar`（`':'` を含む）かを判定します。
pub const fn is_name_start_char(c: char) -> bool {
    c == ':' || is_nc_name_start_char(c)
}

/// Namespaces in XML 1.0 `NCNameStartChar`（`':'` を除外）かを判定します。
pub const fn is_nc_name_start_char(c: char) -> bool {
    let cp = c as u32;
    (cp >= b'A' as u32 && cp <= b'Z' as u32)
        || cp == b'_' as u32
        || (cp >= b'a' as u32 && cp <= b'z' as u32)
        || (cp >= 0xC0 && cp <= 0xD6)
        || (cp >= 0xD8 && cp <= 0xF6)
        || (cp >= 0xF8 && cp <= 0x2FF)
        || (cp >= 0x370 && cp <= 0x37D)
        || (cp >= 0x37F && cp <= 0x1FFF)
        || (cp >= 0x200C && cp <= 0x200D)
        || (cp >= 0x2070 && cp <= 0x218F)
        || (cp >= 0x2C00 && cp <= 0x2FEF)
        || (cp >= 0x3001 && cp <= 0xD7FF)
        || (cp >= 0xF900 && cp <= 0xFDCF)
        || (cp >= 0xFDF0 && cp <= 0xFFFD)
        || (cp >= 0x10000 && cp <= 0xEFFFF)
}

/// XML 1.0 第 5 版 `NameChar`（`':'` を含む）かを判定します。
pub const fn is_name_char(c: char) -> bool {
    c == ':' || is_nc_name_char(c)
}

/// Namespaces in XML 1.0 `NCNameChar`（`':'` を除外）かを判定します。
pub const fn is_nc_name_char(c: char) -> bool {
    if is_nc_name_start_char(c) {
        return true;
    }
    let cp = c as u32;
    cp == b'-' as u32
        || cp == b'.' as u32
        || (cp >= b'0' as u32 && cp <= b'9' as u32)
        || cp == 0xB7
        || (cp >= 0x0300 && cp <= 0x036F)
        || (cp >= 0x203F && cp <= 0x2040)
}

/// 文字列に XML 非許容文字が含まれていないか検証します。
pub fn validate_xml_text_chars(s: &str) -> XmlResult<()> {
    for c in s.chars() {
        if !is_xml_char(c) {
            return Err(XmlError::new(
                XmlErrorKind::InvalidCharacter,
                format!("XML 非許容文字 U+{:04X} が含まれています", c as u32),
            ));
        }
    }
    Ok(())
}

/// XML 1.0 `Name` として妥当か検証します。
pub fn validate_name(name: &str, max_len: usize) -> XmlResult<()> {
    if name.is_empty() {
        return Err(XmlError::new(
            XmlErrorKind::InvalidName,
            "XML 名が空文字列です",
        ));
    }
    if max_len > 0 && name.len() > max_len {
        return Err(XmlError::new(
            XmlErrorKind::QuotaExceeded,
            format!(
                "XML 名の長さ ({}) が上限 ({max_len}) を超過しました",
                name.len()
            ),
        ));
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(XmlError::new(
            XmlErrorKind::InvalidName,
            "XML 名が空文字列です",
        ));
    };
    if !is_name_start_char(first) {
        return Err(XmlError::new(
            XmlErrorKind::InvalidName,
            format!(
                "XML 名の先頭文字 '{first}' (U+{:04X}) が不正です",
                first as u32
            ),
        ));
    }
    for ch in chars {
        if !is_name_char(ch) {
            return Err(XmlError::new(
                XmlErrorKind::InvalidName,
                format!("XML 名の文字 '{ch}' (U+{:04X}) が不正です", ch as u32),
            ));
        }
    }
    Ok(())
}

/// Namespaces in XML 1.0 `NCName` として妥当か検証します。
pub fn validate_nc_name(name: &str, max_len: usize) -> XmlResult<()> {
    if name.is_empty() {
        return Err(XmlError::new(
            XmlErrorKind::InvalidName,
            "NCName が空文字列です",
        ));
    }
    if max_len > 0 && name.len() > max_len {
        return Err(XmlError::new(
            XmlErrorKind::QuotaExceeded,
            format!(
                "NCName の長さ ({}) が上限 ({max_len}) を超過しました",
                name.len()
            ),
        ));
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(XmlError::new(
            XmlErrorKind::InvalidName,
            "NCName が空文字列です",
        ));
    };
    if !is_nc_name_start_char(first) {
        return Err(XmlError::new(
            XmlErrorKind::InvalidName,
            format!(
                "NCName の先頭文字 '{first}' (U+{:04X}) が不正です",
                first as u32
            ),
        ));
    }
    for ch in chars {
        if !is_nc_name_char(ch) {
            return Err(XmlError::new(
                XmlErrorKind::InvalidName,
                format!("NCName の文字 '{ch}' (U+{:04X}) が不正です", ch as u32),
            ));
        }
    }
    Ok(())
}

/// 名前空間有効時の `QName` を検証し、`(Option<接頭辞>, ローカル名)` に分割します。
pub fn split_and_validate_qname(name: &str, max_len: usize) -> XmlResult<(Option<&str>, &str)> {
    if name.is_empty() {
        return Err(XmlError::new(
            XmlErrorKind::InvalidName,
            "QName が空文字列です",
        ));
    }
    if max_len > 0 && name.len() > max_len {
        return Err(XmlError::new(
            XmlErrorKind::QuotaExceeded,
            format!(
                "QName の長さ ({}) が上限 ({max_len}) を超過しました",
                name.len()
            ),
        ));
    }
    match name.split_once(':') {
        None => {
            validate_nc_name(name, max_len)?;
            Ok((None, name))
        }
        Some((prefix, local)) => {
            if local.contains(':') {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidName,
                    format!("QName '{name}' に複数のコロン ':' が含まれています"),
                ));
            }
            if prefix.is_empty() || local.is_empty() {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidName,
                    format!("QName '{name}' の先頭または末尾にコロン ':' は指定できません"),
                ));
            }
            validate_nc_name(prefix, max_len)?;
            validate_nc_name(local, max_len)?;
            Ok((Some(prefix), local))
        }
    }
}

/// XML 1.0 §2.11 改行正規化（`\r\n` および単独 `\r` を `\n` に変換）をバッファへ追記します。
pub fn push_normalized_newlines(text: &str, out: &mut alloc::string::String) {
    let mut prev_cr = false;
    for ch in text.chars() {
        if ch == '\r' {
            out.push('\n');
            prev_cr = true;
        } else if ch == '\n' {
            if !prev_cr {
                out.push('\n');
            }
            prev_cr = false;
        } else {
            out.push(ch);
            prev_cr = false;
        }
    }
}
