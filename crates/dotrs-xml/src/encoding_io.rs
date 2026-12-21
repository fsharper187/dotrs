use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::char_rules::trim_xml_whitespace;
use crate::error::{XmlError, XmlErrorKind, XmlResult};
use crate::options::{BomPolicy, XmlEncoding};

/// バイト列から自動判別・デコードされた XML 入力テキスト情報
#[derive(Clone, Debug)]
pub(crate) struct DecodedXmlBytes {
    pub(crate) text: String,
    pub(crate) detected_encoding: XmlEncoding,
    pub(crate) raw_bom: Vec<u8>,
}

/// BOM・2 バイト境界・XML 宣言 `encoding` 属性から文字コードを自動判別し、UTF-8 へデコードします。
pub(crate) fn decode_xml_bytes(
    bytes: &[u8],
    bom_policy: BomPolicy,
    max_chars: usize,
) -> XmlResult<DecodedXmlBytes> {
    if bytes.starts_with(b"\xFF\xFE\x00\x00") || bytes.starts_with(b"\x00\x00\xFE\xFF") {
        if bom_policy == BomPolicy::Reject {
            return Err(XmlError::new(
                XmlErrorKind::UnexpectedBom,
                "先頭に UTF-32 BOM が検出されました",
            )
            .with_position(1, 1, 0));
        }
        return Err(XmlError::new(
            XmlErrorKind::UnsupportedEncoding,
            "UTF-32 エンコーディングは現在サポートされていません",
        )
        .with_position(1, 1, 0));
    }

    let (raw_bom, body, bom_enc) = if bytes.starts_with(b"\xEF\xBB\xBF") {
        if bom_policy == BomPolicy::Reject {
            return Err(XmlError::new(
                XmlErrorKind::UnexpectedBom,
                "先頭に UTF-8 BOM が検出されました",
            )
            .with_position(1, 1, 0));
        }
        (
            bytes.get(..3).unwrap_or(&[]).to_vec(),
            bytes.get(3..).unwrap_or(&[]),
            Some(XmlEncoding::Utf8Bom),
        )
    } else if bytes.starts_with(b"\xFF\xFE") {
        if bom_policy == BomPolicy::Reject {
            return Err(XmlError::new(
                XmlErrorKind::UnexpectedBom,
                "先頭に UTF-16LE BOM が検出されました",
            )
            .with_position(1, 1, 0));
        }
        (
            bytes.get(..2).unwrap_or(&[]).to_vec(),
            bytes.get(2..).unwrap_or(&[]),
            Some(XmlEncoding::Utf16LeBom),
        )
    } else if bytes.starts_with(b"\xFE\xFF") {
        if bom_policy == BomPolicy::Reject {
            return Err(XmlError::new(
                XmlErrorKind::UnexpectedBom,
                "先頭に UTF-16BE BOM が検出されました",
            )
            .with_position(1, 1, 0));
        }
        (
            bytes.get(..2).unwrap_or(&[]).to_vec(),
            bytes.get(2..).unwrap_or(&[]),
            Some(XmlEncoding::Utf16BeBom),
        )
    } else {
        (Vec::new(), bytes, None)
    };

    let (detected_enc, text) = match bom_enc {
        Some(XmlEncoding::Utf8Bom) => {
            let s = decode_with_encoding(XmlEncoding::Utf8, body)?;
            if let Some(decl_label) = extract_xml_decl_encoding(&s) {
                let decl_enc = XmlEncoding::from_label(&decl_label).ok_or_else(|| {
                    XmlError::new(
                        XmlErrorKind::UnsupportedEncoding,
                        format!("未対応の encoding 宣言です: '{decl_label}'"),
                    )
                    .with_position(1, 1, 0)
                })?;
                if !matches!(decl_enc, XmlEncoding::Utf8 | XmlEncoding::Utf8Bom) {
                    return Err(XmlError::new(
                        XmlErrorKind::EncodingMismatch,
                        format!("UTF-8 BOM と XML 宣言の encoding='{decl_label}' が矛盾しています"),
                    )
                    .with_position(1, 1, 0));
                }
            }
            (XmlEncoding::Utf8Bom, s)
        }
        Some(XmlEncoding::Utf16LeBom) => {
            let s = decode_with_encoding(XmlEncoding::Utf16Le, body)?;
            verify_utf16_decl(&s, true, "UTF-16LE BOM")?;
            (XmlEncoding::Utf16LeBom, s)
        }
        Some(XmlEncoding::Utf16BeBom) => {
            let s = decode_with_encoding(XmlEncoding::Utf16Be, body)?;
            verify_utf16_decl(&s, false, "UTF-16BE BOM")?;
            (XmlEncoding::Utf16BeBom, s)
        }
        _ => {
            if is_utf16le_no_bom(body) {
                let s = decode_with_encoding(XmlEncoding::Utf16Le, body)?;
                verify_utf16_decl(&s, true, "BOM なし UTF-16LE")?;
                (XmlEncoding::Utf16Le, s)
            } else if is_utf16be_no_bom(body) {
                let s = decode_with_encoding(XmlEncoding::Utf16Be, body)?;
                verify_utf16_decl(&s, false, "BOM なし UTF-16BE")?;
                (XmlEncoding::Utf16Be, s)
            } else if let Some(decl_label) = extract_ascii_xml_decl_encoding(body) {
                let decl_enc = XmlEncoding::from_label(&decl_label).ok_or_else(|| {
                    XmlError::new(
                        XmlErrorKind::UnsupportedEncoding,
                        format!("未対応の encoding 宣言です: '{decl_label}'"),
                    )
                    .with_position(1, 1, 0)
                })?;
                if matches!(
                    decl_enc,
                    XmlEncoding::Utf16Le
                        | XmlEncoding::Utf16LeBom
                        | XmlEncoding::Utf16Be
                        | XmlEncoding::Utf16BeBom
                ) {
                    return Err(XmlError::new(
                        XmlErrorKind::EncodingMismatch,
                        format!(
                            "ASCII 互換の先頭バイト列と encoding='{decl_label}' が矛盾しています"
                        ),
                    )
                    .with_position(1, 1, 0));
                }
                let s = decode_with_encoding(decl_enc, body)?;
                (decl_enc, s)
            } else {
                let s = decode_with_encoding(XmlEncoding::Utf8, body)?;
                (XmlEncoding::Utf8, s)
            }
        }
    };

    if max_chars > 0 && text.len() > max_chars {
        return Err(XmlError::new(
            XmlErrorKind::QuotaExceeded,
            format!(
                "デコード後の文書長 ({}) が max_characters_in_document ({max_chars}) を超過しました",
                text.len()
            ),
        ));
    }

    Ok(DecodedXmlBytes {
        text,
        detected_encoding: detected_enc,
        raw_bom,
    })
}

fn is_utf16le_no_bom(body: &[u8]) -> bool {
    if body.starts_with(b"\x3C\x00\x3F\x00") {
        return true;
    }
    body.len() >= 2 && body.first() == Some(&0x3C) && body.get(1) == Some(&0x00)
}

fn is_utf16be_no_bom(body: &[u8]) -> bool {
    if body.starts_with(b"\x00\x3C\x00\x3F") {
        return true;
    }
    body.len() >= 2 && body.first() == Some(&0x00) && body.get(1) == Some(&0x3C)
}

fn verify_utf16_decl(text: &str, little_endian: bool, source_desc: &str) -> XmlResult<()> {
    let Some(decl_label) = extract_xml_decl_encoding(text) else {
        return Ok(());
    };
    let Some(decl_enc) = XmlEncoding::from_label(&decl_label) else {
        return Err(XmlError::new(
            XmlErrorKind::UnsupportedEncoding,
            format!("未対応の encoding 宣言です: '{decl_label}'"),
        )
        .with_position(1, 1, 0));
    };
    let lower = decl_label.to_ascii_lowercase();
    let is_generic_utf16 = lower == "utf-16" || lower == "utf16" || lower == "unicode";
    let ok = if is_generic_utf16 {
        true
    } else if little_endian {
        matches!(decl_enc, XmlEncoding::Utf16Le | XmlEncoding::Utf16LeBom)
    } else {
        matches!(decl_enc, XmlEncoding::Utf16Be | XmlEncoding::Utf16BeBom)
    };
    if !ok {
        return Err(XmlError::new(
            XmlErrorKind::EncodingMismatch,
            format!("{source_desc} と XML 宣言の encoding='{decl_label}' が矛盾しています"),
        )
        .with_position(1, 1, 0));
    }
    Ok(())
}

/// ASCII 互換バイト列の先頭から `<?xml ... encoding="..." ?>` を抽出します。
fn extract_ascii_xml_decl_encoding(bytes: &[u8]) -> Option<String> {
    if !bytes.starts_with(b"<?xml") {
        return None;
    }
    let after = bytes.get(5).copied()?;
    if !matches!(after, b' ' | b'\t' | b'\r' | b'\n') {
        return None;
    }
    let limit = bytes.len().min(256);
    let head = bytes.get(..limit)?;
    let end = head.windows(2).position(|w| w == b"?>")?;
    let decl_bytes = head.get(..end.saturating_add(2))?;
    let mut ascii = String::with_capacity(decl_bytes.len());
    for &b in decl_bytes {
        if b > 0x7F {
            return None;
        }
        ascii.push(b as char);
    }
    extract_xml_decl_encoding(&ascii)
}

/// UTF-8 テキスト先頭の `<?xml ... encoding="..." ?>` から `encoding` 値を取り出します。
pub(crate) fn extract_xml_decl_encoding(text: &str) -> Option<String> {
    let rest = text.strip_prefix("<?xml")?;
    let first = rest.chars().next()?;
    if !matches!(first, ' ' | '\t' | '\r' | '\n') {
        return None;
    }
    let end = rest.find("?>")?;
    let inner = rest.get(..end)?;
    find_decl_attr_value(inner, "encoding")
}

fn find_decl_attr_value(inner: &str, attr_name: &str) -> Option<String> {
    let mut pos = 0usize;
    while let Some(rest) = inner.get(pos..) {
        let trimmed = rest.trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
        let ws_len = rest.len().saturating_sub(trimmed.len());
        pos = pos.saturating_add(ws_len);
        if trimmed.is_empty() {
            return None;
        }
        let name_len = trimmed
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        if name_len == 0 {
            return None;
        }
        let name = trimmed.get(..name_len)?;
        let after_name = trimmed.get(name_len..)?;
        let after_ws =
            after_name.trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
        let after_eq = after_ws.strip_prefix('=')?;
        let after_eq_ws =
            after_eq.trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
        let quote = after_eq_ws.chars().next()?;
        if quote != '"' && quote != '\'' {
            return None;
        }
        let val_start = after_eq_ws.get(1..)?;
        let val_end = val_start.find(quote)?;
        let val = val_start.get(..val_end)?;
        if name == attr_name {
            return Some(String::from(trim_xml_whitespace(val)));
        }
        let consumed = name_len
            .saturating_add(after_name.len().saturating_sub(after_ws.len()))
            .saturating_add(1)
            .saturating_add(after_eq.len().saturating_sub(after_eq_ws.len()))
            .saturating_add(1)
            .saturating_add(val_end)
            .saturating_add(1);
        pos = pos.saturating_add(consumed);
    }
    None
}

/// UTF-8 XML 文字列の先頭 XML 宣言 `encoding="..."` を指定文字コード名に自動整合します。
pub(crate) fn rewrite_xml_decl_encoding(xml_utf8: &str, target: XmlEncoding) -> String {
    let Some(rest) = xml_utf8.strip_prefix("<?xml") else {
        return String::from(xml_utf8);
    };
    let Some(first) = rest.chars().next() else {
        return String::from(xml_utf8);
    };
    if !matches!(first, ' ' | '\t' | '\r' | '\n') {
        return String::from(xml_utf8);
    }
    let Some(end) = rest.find("?>") else {
        return String::from(xml_utf8);
    };
    let Some(inner) = rest.get(..end) else {
        return String::from(xml_utf8);
    };
    let Some(tail) = rest.get(end..) else {
        return String::from(xml_utf8);
    };
    let target_name = target.header_name();
    if let Some(updated_inner) = replace_encoding_attr(inner, target_name) {
        let mut out = String::with_capacity(xml_utf8.len().saturating_add(16));
        out.push_str("<?xml");
        out.push_str(&updated_inner);
        out.push_str(tail);
        out
    } else {
        String::from(xml_utf8)
    }
}

fn replace_encoding_attr(inner: &str, new_val: &str) -> Option<String> {
    let mut pos = 0usize;
    while let Some(rest) = inner.get(pos..) {
        let trimmed = rest.trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
        let ws_len = rest.len().saturating_sub(trimmed.len());
        pos = pos.saturating_add(ws_len);
        if trimmed.is_empty() {
            return None;
        }
        let name_len = trimmed
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        if name_len == 0 {
            return None;
        }
        let name = trimmed.get(..name_len)?;
        let after_name = trimmed.get(name_len..)?;
        let after_ws =
            after_name.trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
        let after_eq = after_ws.strip_prefix('=')?;
        let after_eq_ws =
            after_eq.trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
        let quote = after_eq_ws.chars().next()?;
        if quote != '"' && quote != '\'' {
            return None;
        }
        let val_start = after_eq_ws.get(1..)?;
        let val_end = val_start.find(quote)?;
        let val_offset = pos
            .saturating_add(name_len)
            .saturating_add(after_name.len().saturating_sub(after_ws.len()))
            .saturating_add(1)
            .saturating_add(after_eq.len().saturating_sub(after_eq_ws.len()))
            .saturating_add(1);
        let val_abs_end = val_offset.saturating_add(val_end);
        if name == "encoding" {
            let mut out = String::with_capacity(inner.len().saturating_add(new_val.len()));
            out.push_str(inner.get(..val_offset)?);
            out.push_str(new_val);
            out.push_str(inner.get(val_abs_end..)?);
            return Some(out);
        }
        pos = val_abs_end.saturating_add(1);
    }
    None
}

/// UTF-8 XML 文字列を指定 `XmlEncoding`（および BOM 有無）へ変換してバイト列を返します。
pub(crate) fn encode_xml_string(
    xml_utf8: &str,
    target: XmlEncoding,
    write_utf8_bom: bool,
) -> XmlResult<Vec<u8>> {
    let adjusted = rewrite_xml_decl_encoding(xml_utf8, target);
    encode_raw_text(&adjusted, target, write_utf8_bom)
}

/// XML 宣言を書き換えずに UTF-8 テキストを指定 `XmlEncoding` バイト列へ変換します。
pub(crate) fn encode_raw_text(
    text: &str,
    target: XmlEncoding,
    write_utf8_bom: bool,
) -> XmlResult<Vec<u8>> {
    let mut out = Vec::new();
    match target {
        XmlEncoding::Utf8 => {
            if write_utf8_bom {
                out.extend_from_slice(b"\xEF\xBB\xBF");
            }
            out.extend_from_slice(text.as_bytes());
            Ok(out)
        }
        XmlEncoding::Utf8Bom => {
            out.extend_from_slice(b"\xEF\xBB\xBF");
            out.extend_from_slice(text.as_bytes());
            Ok(out)
        }
        XmlEncoding::Utf16Le => encode_into_with_encoding(XmlEncoding::Utf16Le, text, out),
        XmlEncoding::Utf16LeBom => {
            out.extend_from_slice(b"\xFF\xFE");
            encode_into_with_encoding(XmlEncoding::Utf16Le, text, out)
        }
        XmlEncoding::Utf16Be => encode_into_with_encoding(XmlEncoding::Utf16Be, text, out),
        XmlEncoding::Utf16BeBom => {
            out.extend_from_slice(b"\xFE\xFF");
            encode_into_with_encoding(XmlEncoding::Utf16Be, text, out)
        }
        XmlEncoding::ShiftJis
        | XmlEncoding::EucJp
        | XmlEncoding::Iso2022Jp
        | XmlEncoding::Latin1
        | XmlEncoding::Ascii => encode_into_with_encoding(target, text, out),
    }
}

#[cfg(feature = "encoding")]
fn to_dotrs_encoding(enc: XmlEncoding) -> dotrs_core::System::Text::Encoding {
    use dotrs_core::System::Text::Encoding;
    match enc {
        XmlEncoding::Utf8 | XmlEncoding::Utf8Bom => Encoding::Utf8,
        XmlEncoding::Utf16Le | XmlEncoding::Utf16LeBom => Encoding::Utf16Le,
        XmlEncoding::Utf16Be | XmlEncoding::Utf16BeBom => Encoding::Utf16Be,
        XmlEncoding::ShiftJis => Encoding::ShiftJis,
        XmlEncoding::EucJp => Encoding::EucJp,
        XmlEncoding::Iso2022Jp => Encoding::Iso2022Jp,
        XmlEncoding::Latin1 => Encoding::Latin1,
        XmlEncoding::Ascii => Encoding::Ascii,
    }
}

#[cfg(feature = "encoding")]
fn decode_with_encoding(enc: XmlEncoding, bytes: &[u8]) -> XmlResult<String> {
    let opts = dotrs_core::System::Text::EncodingOptions::new().with_strip_bom_on_decode(false);
    to_dotrs_encoding(enc)
        .decode_with_options(bytes, opts)
        .map_err(|e| XmlError::new(XmlErrorKind::InvalidEncoding, format!("{e}")))
}

#[cfg(feature = "encoding")]
fn encode_into_with_encoding(
    enc: XmlEncoding,
    text: &str,
    mut prefix: Vec<u8>,
) -> XmlResult<Vec<u8>> {
    let opts = dotrs_core::System::Text::EncodingOptions::new().with_strip_bom_on_decode(false);
    let encoded = to_dotrs_encoding(enc)
        .encode_with_options(text, opts)
        .map_err(|e| XmlError::new(XmlErrorKind::InvalidEncoding, format!("{e}")))?;
    prefix.extend_from_slice(&encoded);
    Ok(prefix)
}

#[cfg(not(feature = "encoding"))]
fn decode_with_encoding(enc: XmlEncoding, bytes: &[u8]) -> XmlResult<String> {
    match enc {
        XmlEncoding::Utf8 | XmlEncoding::Utf8Bom => core::str::from_utf8(bytes)
            .map(String::from)
            .map_err(|_| XmlError::new(XmlErrorKind::InvalidEncoding, "不正な UTF-8 バイト列です")),
        XmlEncoding::Utf16Le | XmlEncoding::Utf16LeBom => decode_utf16_min(bytes, true),
        XmlEncoding::Utf16Be | XmlEncoding::Utf16BeBom => decode_utf16_min(bytes, false),
        XmlEncoding::Ascii => {
            if !bytes.is_ascii() {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidEncoding,
                    "US-ASCII 範囲外のバイトが含まれています",
                ));
            }
            core::str::from_utf8(bytes)
                .map(String::from)
                .map_err(|_| XmlError::new(XmlErrorKind::InvalidEncoding, "不正な ASCII 列です"))
        }
        XmlEncoding::Latin1 => {
            let mut out = String::with_capacity(bytes.len());
            for &b in bytes {
                out.push(b as char);
            }
            Ok(out)
        }
        XmlEncoding::ShiftJis | XmlEncoding::EucJp | XmlEncoding::Iso2022Jp => Err(XmlError::new(
            XmlErrorKind::UnsupportedEncoding,
            "日本語エンコーディングを利用するには dotrs-xml の encoding Feature を有効にしてください",
        )),
    }
}

#[cfg(not(feature = "encoding"))]
fn encode_into_with_encoding(enc: XmlEncoding, text: &str, mut out: Vec<u8>) -> XmlResult<Vec<u8>> {
    match enc {
        XmlEncoding::Utf8 | XmlEncoding::Utf8Bom => {
            out.extend_from_slice(text.as_bytes());
            Ok(out)
        }
        XmlEncoding::Utf16Le | XmlEncoding::Utf16LeBom => {
            let mut buf = [0u16; 2];
            for ch in text.chars() {
                for &mut u in ch.encode_utf16(&mut buf) {
                    out.extend_from_slice(&u.to_le_bytes());
                }
            }
            Ok(out)
        }
        XmlEncoding::Utf16Be | XmlEncoding::Utf16BeBom => {
            let mut buf = [0u16; 2];
            for ch in text.chars() {
                for &mut u in ch.encode_utf16(&mut buf) {
                    out.extend_from_slice(&u.to_be_bytes());
                }
            }
            Ok(out)
        }
        XmlEncoding::Ascii => {
            if !text.is_ascii() {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidEncoding,
                    "US-ASCII で表現できない文字が含まれています",
                ));
            }
            out.extend_from_slice(text.as_bytes());
            Ok(out)
        }
        XmlEncoding::Latin1 => {
            for ch in text.chars() {
                let cp = ch as u32;
                if cp > 0xFF {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidEncoding,
                        "ISO-8859-1 で表現できない文字が含まれています",
                    ));
                }
                out.push(cp as u8);
            }
            Ok(out)
        }
        XmlEncoding::ShiftJis | XmlEncoding::EucJp | XmlEncoding::Iso2022Jp => Err(XmlError::new(
            XmlErrorKind::UnsupportedEncoding,
            "日本語エンコーディングを利用するには dotrs-xml の encoding Feature を有効にしてください",
        )),
    }
}

#[cfg(not(feature = "encoding"))]
fn decode_utf16_min(bytes: &[u8], little_endian: bool) -> XmlResult<String> {
    if !bytes.len().is_multiple_of(2) {
        return Err(XmlError::new(
            XmlErrorKind::InvalidEncoding,
            "UTF-16 バイト列が 2 バイト境界ではありません",
        ));
    }
    let mut out = String::with_capacity(bytes.len() / 2);
    let mut iter = bytes.chunks_exact(2);
    while let Some(pair) = iter.next() {
        let u1 = match *pair {
            [b0, b1] if little_endian => u16::from_le_bytes([b0, b1]),
            [b0, b1] => u16::from_be_bytes([b0, b1]),
            _ => continue,
        };
        if (0xD800..=0xDBFF).contains(&u1) {
            let Some(next_pair) = iter.next() else {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidEncoding,
                    "UTF-16 孤立した上位サロゲートが含まれています",
                ));
            };
            let u2 = match *next_pair {
                [b0, b1] if little_endian => u16::from_le_bytes([b0, b1]),
                [b0, b1] => u16::from_be_bytes([b0, b1]),
                _ => continue,
            };
            if !(0xDC00..=0xDFFF).contains(&u2) {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidEncoding,
                    "UTF-16 サロゲートペアが不正です",
                ));
            }
            let cp = 0x10000u32
                .saturating_add(((u1 as u32).saturating_sub(0xD800)) << 10)
                .saturating_add((u2 as u32).saturating_sub(0xDC00));
            let Some(ch) = char::from_u32(cp) else {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidEncoding,
                    "UTF-16 コードポイントが不正です",
                ));
            };
            out.push(ch);
        } else if (0xDC00..=0xDFFF).contains(&u1) {
            return Err(XmlError::new(
                XmlErrorKind::InvalidEncoding,
                "UTF-16 孤立した下位サロゲートが含まれています",
            ));
        } else if let Some(ch) = char::from_u32(u1 as u32) {
            out.push(ch);
        }
    }
    Ok(out)
}
