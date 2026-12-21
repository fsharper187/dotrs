use alloc::format;
use alloc::string::String;

use crate::char_rules::{is_xml_char, validate_name, validate_nc_name};
use crate::error::{XmlError, XmlErrorKind, XmlResult};

/// テキスト中の `&`, `<`, `>`, `\r` をエスケープして追記します（`.NET` `XmlWriter` 整合）。
pub(crate) fn escape_xml_text_into(
    text: &str,
    check_characters: bool,
    out: &mut String,
) -> XmlResult<()> {
    for ch in text.chars() {
        if check_characters && !is_xml_char(ch) {
            return Err(XmlError::new(
                XmlErrorKind::InvalidCharacter,
                format!(
                    "出力テキストに XML 非許容文字 U+{:04X} が含まれています",
                    ch as u32
                ),
            ));
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
    Ok(())
}

/// 属性値中の `&`, `<`, `>`, 引用符, `\t`, `\n`, `\r` をエスケープして追記します。
pub(crate) fn escape_xml_attr_into(
    value: &str,
    quote: char,
    check_characters: bool,
    out: &mut String,
) -> XmlResult<()> {
    for ch in value.chars() {
        if check_characters && !is_xml_char(ch) {
            return Err(XmlError::new(
                XmlErrorKind::InvalidCharacter,
                format!(
                    "出力属性値に XML 非許容文字 U+{:04X} が含まれています",
                    ch as u32
                ),
            ));
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if quote == '"' => out.push_str("&quot;"),
            '\'' if quote == '\'' => out.push_str("&apos;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
    Ok(())
}

/// CDATA 本文の妥当性を検証します（`]]>` 混入および非 XML 文字を拒否）。
pub(crate) fn validate_cdata_text(text: &str, check_characters: bool) -> XmlResult<()> {
    if text.contains("]]>") {
        return Err(XmlError::new(
            XmlErrorKind::InvalidCData,
            "CDATA 本文に終端列 ']]>' は含められません",
        ));
    }
    if check_characters {
        for ch in text.chars() {
            if !is_xml_char(ch) {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidCharacter,
                    format!(
                        "CDATA に XML 非許容文字 U+{:04X} が含まれています",
                        ch as u32
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// コメント本文の妥当性を検証します（`--` 混入・末尾 `-`・非 XML 文字を拒否）。
pub(crate) fn validate_comment_text(text: &str, check_characters: bool) -> XmlResult<()> {
    if text.contains("--") {
        return Err(XmlError::new(
            XmlErrorKind::InvalidComment,
            "XML コメントに '--' は含められません",
        ));
    }
    if text.ends_with('-') {
        return Err(XmlError::new(
            XmlErrorKind::InvalidComment,
            "XML コメントは '-' で終端できません",
        ));
    }
    if check_characters {
        for ch in text.chars() {
            if !is_xml_char(ch) {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidCharacter,
                    format!(
                        "XML コメントに非許容文字 U+{:04X} が含まれています",
                        ch as u32
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// 処理命令のターゲットおよびデータ部を検証します。
pub(crate) fn validate_pi(target: &str, data: &str, check_characters: bool) -> XmlResult<()> {
    if target.eq_ignore_ascii_case("xml") {
        return Err(XmlError::new(
            XmlErrorKind::InvalidProcessingInstruction,
            "処理命令ターゲットに 'xml'（大小文字無視）は指定できません",
        ));
    }
    validate_nc_name(target, 65_536)?;
    if data.contains("?>") {
        return Err(XmlError::new(
            XmlErrorKind::InvalidProcessingInstruction,
            "処理命令データに終端列 '?>' は含められません",
        ));
    }
    if check_characters {
        for ch in data.chars() {
            if !is_xml_char(ch) {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidCharacter,
                    format!(
                        "処理命令データに非許容文字 U+{:04X} が含まれています",
                        ch as u32
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// DOCTYPE 宣言のルート要素名・識別子・サブセットを検証します。
pub(crate) fn validate_doctype(
    name: &str,
    pub_id: Option<&str>,
    sys_id: Option<&str>,
    subset: Option<&str>,
) -> XmlResult<()> {
    validate_name(name, 65_536)?;
    if let Some(p) = pub_id
        && p.contains('"')
    {
        return Err(XmlError::new(
            XmlErrorKind::SyntaxError,
            "DOCTYPE PUBLIC 識別子にダブルクォートを含めることはできません",
        ));
    }
    if let Some(s) = sys_id
        && s.contains('"')
    {
        return Err(XmlError::new(
            XmlErrorKind::SyntaxError,
            "DOCTYPE SYSTEM 識別子にダブルクォートを含めることはできません",
        ));
    }
    if let Some(sub) = subset
        && sub.contains("]>")
    {
        return Err(XmlError::new(
            XmlErrorKind::SyntaxError,
            "DOCTYPE 内部サブセットに ']〉' は含められません",
        ));
    }
    Ok(())
}
