use alloc::string::String;
use alloc::vec::Vec;

use super::{
    DecodeFallback, EncodeFallback, Encoding, EncodingError, EncodingErrorKind, EncodingOptions,
    apply_decode_fallback, apply_encode_fallback,
};

pub(super) fn decode_utf8(
    encoding: Encoding,
    bytes: &[u8],
    options: EncodingOptions,
    mut fallback: DecodeFallback<'_>,
) -> Result<String, EncodingError> {
    let mut cursor = if options.strip_bom_on_decode && bytes.starts_with(b"\xEF\xBB\xBF") {
        3
    } else {
        0
    };
    let initial = bytes.get(cursor..).unwrap_or(&[]);
    if let Ok(valid) = core::str::from_utf8(initial) {
        return Ok(String::from(valid));
    }

    let mut out = String::with_capacity(initial.len());
    while let Some(rest) = bytes.get(cursor..) {
        if rest.is_empty() {
            break;
        }
        match core::str::from_utf8(rest) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0
                    && let Some(valid_bytes) = rest.get(..valid_len)
                    && let Ok(valid_str) = core::str::from_utf8(valid_bytes)
                {
                    out.push_str(valid_str);
                }
                let err_offset = cursor.saturating_add(valid_len);
                let (bad_len, kind, msg) = match err.error_len() {
                    Some(len) => (
                        len,
                        EncodingErrorKind::InvalidByteSequence,
                        "不正な UTF-8 バイト列が含まれています",
                    ),
                    None => (
                        rest.len().saturating_sub(valid_len),
                        EncodingErrorKind::UnexpectedEof,
                        "UTF-8 バイト列が途中で終了しています",
                    ),
                };
                let bad_end = err_offset.saturating_add(bad_len);
                let bad_slice = bytes.get(err_offset..bad_end).unwrap_or(&[]);
                apply_decode_fallback(
                    encoding,
                    &mut fallback,
                    err_offset,
                    bad_slice,
                    kind,
                    msg,
                    &mut out,
                )?;
                cursor = bad_end;
            }
        }
    }
    Ok(out)
}

pub(super) fn decode_utf16(
    encoding: Encoding,
    bytes: &[u8],
    little_endian: bool,
    options: EncodingOptions,
    mut fallback: DecodeFallback<'_>,
) -> Result<String, EncodingError> {
    let bom: &[u8] = if little_endian {
        b"\xFF\xFE"
    } else {
        b"\xFE\xFF"
    };
    let mut cursor = if options.strip_bom_on_decode && bytes.starts_with(bom) {
        2
    } else {
        0
    };
    let mut out = String::with_capacity(bytes.len().saturating_sub(cursor) / 2);

    while cursor < bytes.len() {
        let rem = bytes.len().saturating_sub(cursor);
        if rem == 1 {
            let bad = bytes.get(cursor..).unwrap_or(&[]);
            apply_decode_fallback(
                encoding,
                &mut fallback,
                cursor,
                bad,
                EncodingErrorKind::UnexpectedEof,
                "UTF-16 バイト列が 1 バイト不足して終了しています",
                &mut out,
            )?;
            break;
        }
        let b0 = *bytes.get(cursor).unwrap_or(&0);
        let b1 = *bytes.get(cursor.saturating_add(1)).unwrap_or(&0);
        let u1 = if little_endian {
            u16::from_le_bytes([b0, b1])
        } else {
            u16::from_be_bytes([b0, b1])
        };

        if (0xD800..=0xDBFF).contains(&u1) {
            let next_pos = cursor.saturating_add(2);
            let rem_after = bytes.len().saturating_sub(next_pos);
            if rem_after == 0 {
                let bad = bytes.get(cursor..next_pos).unwrap_or(&[]);
                apply_decode_fallback(
                    encoding,
                    &mut fallback,
                    cursor,
                    bad,
                    EncodingErrorKind::UnexpectedEof,
                    "UTF-16 上位サロゲートの後続が不足しています",
                    &mut out,
                )?;
                cursor = next_pos;
            } else if rem_after == 1 {
                let bad = bytes.get(cursor..next_pos).unwrap_or(&[]);
                apply_decode_fallback(
                    encoding,
                    &mut fallback,
                    cursor,
                    bad,
                    EncodingErrorKind::InvalidByteSequence,
                    "UTF-16 孤立した上位サロゲートが含まれています",
                    &mut out,
                )?;
                cursor = next_pos;
            } else {
                let nb0 = *bytes.get(next_pos).unwrap_or(&0);
                let nb1 = *bytes.get(next_pos.saturating_add(1)).unwrap_or(&0);
                let u2 = if little_endian {
                    u16::from_le_bytes([nb0, nb1])
                } else {
                    u16::from_be_bytes([nb0, nb1])
                };
                if (0xDC00..=0xDFFF).contains(&u2) {
                    let hi = (u1 as u32).saturating_sub(0xD800);
                    let lo = (u2 as u32).saturating_sub(0xDC00);
                    let cp = 0x10000u32.saturating_add((hi << 10) | lo);
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                    }
                    cursor = cursor.saturating_add(4);
                } else {
                    let bad = bytes.get(cursor..next_pos).unwrap_or(&[]);
                    apply_decode_fallback(
                        encoding,
                        &mut fallback,
                        cursor,
                        bad,
                        EncodingErrorKind::InvalidByteSequence,
                        "UTF-16 孤立した上位サロゲートが含まれています",
                        &mut out,
                    )?;
                    cursor = next_pos;
                }
            }
        } else if (0xDC00..=0xDFFF).contains(&u1) {
            let next_pos = cursor.saturating_add(2);
            let bad = bytes.get(cursor..next_pos).unwrap_or(&[]);
            apply_decode_fallback(
                encoding,
                &mut fallback,
                cursor,
                bad,
                EncodingErrorKind::InvalidByteSequence,
                "UTF-16 孤立した下位サロゲートが含まれています",
                &mut out,
            )?;
            cursor = next_pos;
        } else {
            if let Some(ch) = char::from_u32(u1 as u32) {
                out.push(ch);
            }
            cursor = cursor.saturating_add(2);
        }
    }

    Ok(out)
}

pub(super) fn decode_utf32(
    encoding: Encoding,
    bytes: &[u8],
    little_endian: bool,
    options: EncodingOptions,
    mut fallback: DecodeFallback<'_>,
) -> Result<String, EncodingError> {
    let bom: &[u8] = if little_endian {
        b"\xFF\xFE\x00\x00"
    } else {
        b"\x00\x00\xFE\xFF"
    };
    let mut cursor = if options.strip_bom_on_decode && bytes.starts_with(bom) {
        4
    } else {
        0
    };
    let mut out = String::with_capacity(bytes.len().saturating_sub(cursor) / 4);

    while cursor < bytes.len() {
        let rem = bytes.len().saturating_sub(cursor);
        if rem < 4 {
            let bad = bytes.get(cursor..).unwrap_or(&[]);
            apply_decode_fallback(
                encoding,
                &mut fallback,
                cursor,
                bad,
                EncodingErrorKind::UnexpectedEof,
                "UTF-32 バイト列が 4 バイト境界で終了していません",
                &mut out,
            )?;
            break;
        }
        let next_pos = cursor.saturating_add(4);
        let slice = bytes.get(cursor..next_pos).unwrap_or(&[]);
        let cp = if let [b0, b1, b2, b3] = *slice {
            if little_endian {
                u32::from_le_bytes([b0, b1, b2, b3])
            } else {
                u32::from_be_bytes([b0, b1, b2, b3])
            }
        } else {
            u32::MAX
        };

        if let Some(ch) = char::from_u32(cp) {
            out.push(ch);
        } else {
            apply_decode_fallback(
                encoding,
                &mut fallback,
                cursor,
                slice,
                EncodingErrorKind::InvalidByteSequence,
                "UTF-32 スカラー値が有効範囲外またはサロゲートです",
                &mut out,
            )?;
        }
        cursor = next_pos;
    }

    Ok(out)
}

pub(super) fn decode_ascii(
    encoding: Encoding,
    bytes: &[u8],
    mut fallback: DecodeFallback<'_>,
) -> Result<String, EncodingError> {
    if bytes.is_ascii()
        && let Ok(valid) = core::str::from_utf8(bytes)
    {
        return Ok(String::from(valid));
    }

    let mut out = String::with_capacity(bytes.len());
    for (idx, &b) in bytes.iter().enumerate() {
        if b <= 0x7F {
            out.push(b as char);
        } else {
            let bad = bytes.get(idx..idx.saturating_add(1)).unwrap_or(&[]);
            apply_decode_fallback(
                encoding,
                &mut fallback,
                idx,
                bad,
                EncodingErrorKind::InvalidByteSequence,
                "ASCII 範囲外のバイトが含まれています",
                &mut out,
            )?;
        }
    }
    Ok(out)
}

pub(super) fn decode_latin1(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        out.push(b as char);
    }
    out
}

pub(super) fn encode_utf8(text: &str, with_bom: bool) -> Vec<u8> {
    let extra = if with_bom { 3 } else { 0 };
    let mut out = Vec::with_capacity(text.len().saturating_add(extra));
    if with_bom {
        out.extend_from_slice(b"\xEF\xBB\xBF");
    }
    out.extend_from_slice(text.as_bytes());
    out
}

pub(super) fn encode_utf16(text: &str, little_endian: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len().saturating_mul(2));
    push_utf16_bytes(text, little_endian, &mut out);
    out
}

pub(super) fn encode_utf32(text: &str, little_endian: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.chars().count().saturating_mul(4));
    push_utf32_bytes(text, little_endian, &mut out);
    out
}

pub(super) fn encode_ascii(
    encoding: Encoding,
    text: &str,
    options: EncodingOptions,
    mut fallback: EncodeFallback<'_>,
) -> Result<Vec<u8>, EncodingError> {
    if text.is_ascii() {
        return Ok(Vec::from(text.as_bytes()));
    }
    let mut out = Vec::with_capacity(text.len());
    encode_ascii_into(encoding, text, options, &mut fallback, &mut out)?;
    Ok(out)
}

pub(super) fn encode_ascii_into(
    encoding: Encoding,
    text: &str,
    options: EncodingOptions,
    fallback: &mut EncodeFallback<'_>,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    if text.is_ascii() {
        out.extend_from_slice(text.as_bytes());
        return Ok(());
    }
    for (offset, ch) in text.char_indices() {
        if ch.is_ascii() {
            out.push(ch as u8);
        } else {
            apply_encode_fallback(
                encoding,
                options,
                fallback,
                offset,
                ch,
                "ASCII で表現できない文字が含まれています",
                out,
            )?;
        }
    }
    Ok(())
}

pub(super) fn encode_latin1(
    encoding: Encoding,
    text: &str,
    options: EncodingOptions,
    mut fallback: EncodeFallback<'_>,
) -> Result<Vec<u8>, EncodingError> {
    let mut out = Vec::with_capacity(text.len());
    encode_latin1_into(encoding, text, options, &mut fallback, &mut out)?;
    Ok(out)
}

pub(super) fn encode_latin1_into(
    encoding: Encoding,
    text: &str,
    options: EncodingOptions,
    fallback: &mut EncodeFallback<'_>,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    for (offset, ch) in text.char_indices() {
        let code = ch as u32;
        if code <= 0xFF {
            out.push(code as u8);
        } else {
            apply_encode_fallback(
                encoding,
                options,
                fallback,
                offset,
                ch,
                "Latin-1 (ISO-8859-1) で表現できない文字が含まれています",
                out,
            )?;
        }
    }
    Ok(())
}

pub(super) fn encode_strict_into(
    encoding: Encoding,
    s: &str,
    _options: EncodingOptions,
    source_offset: usize,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    match encoding {
        Encoding::Utf8 | Encoding::Utf8Bom => {
            out.extend_from_slice(s.as_bytes());
            Ok(())
        }
        Encoding::Utf16Le => {
            push_utf16_bytes(s, true, out);
            Ok(())
        }
        Encoding::Utf16Be => {
            push_utf16_bytes(s, false, out);
            Ok(())
        }
        Encoding::Utf32Le => {
            push_utf32_bytes(s, true, out);
            Ok(())
        }
        Encoding::Utf32Be => {
            push_utf32_bytes(s, false, out);
            Ok(())
        }
        Encoding::Ascii => {
            for ch in s.chars() {
                if ch.is_ascii() {
                    out.push(ch as u8);
                } else {
                    return Err(EncodingError::new(
                        EncodingErrorKind::UnmappableChar(ch),
                        encoding,
                        source_offset,
                        ch.len_utf8(),
                        "代替文字列に ASCII で表現できない文字が含まれています",
                    ));
                }
            }
            Ok(())
        }
        Encoding::Latin1 => {
            for ch in s.chars() {
                let code = ch as u32;
                if code <= 0xFF {
                    out.push(code as u8);
                } else {
                    return Err(EncodingError::new(
                        EncodingErrorKind::UnmappableChar(ch),
                        encoding,
                        source_offset,
                        ch.len_utf8(),
                        "代替文字列に Latin-1 で表現できない文字が含まれています",
                    ));
                }
            }
            Ok(())
        }
        Encoding::ShiftJis | Encoding::EucJp | Encoding::Iso2022Jp => {
            super::japanese::encode_strict_into(encoding, s, _options, source_offset, None, out)
        }
        Encoding::Cp930 | Encoding::Cp939 => {
            super::ebcdic::encode_strict_into(encoding, s, _options, source_offset, None, out)
        }
    }
}

pub(super) fn push_utf16_bytes(text: &str, little_endian: bool, out: &mut Vec<u8>) {
    let mut buf = [0u16; 2];
    for ch in text.chars() {
        let units = ch.encode_utf16(&mut buf);
        for &mut unit in units {
            if little_endian {
                out.extend_from_slice(&unit.to_le_bytes());
            } else {
                out.extend_from_slice(&unit.to_be_bytes());
            }
        }
    }
}

pub(super) fn push_utf32_bytes(text: &str, little_endian: bool, out: &mut Vec<u8>) {
    for ch in text.chars() {
        let code = ch as u32;
        if little_endian {
            out.extend_from_slice(&code.to_le_bytes());
        } else {
            out.extend_from_slice(&code.to_be_bytes());
        }
    }
}
