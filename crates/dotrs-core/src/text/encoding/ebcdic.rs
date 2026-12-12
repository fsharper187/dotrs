use alloc::string::String;
use alloc::vec::Vec;

use super::japanese::{to_jis_standard_symbol, to_windows31j_symbol};
use super::tables::{
    compat_symbol_partner, decode_ebcdic_dbcs, decode_ebcdic_sbcs, encode_ebcdic_dbcs,
    encode_ebcdic_sbcs,
};
use super::{
    DecodeFallback, EncodeFallback, EncodeSink, Encoding, EncodingError, EncodingErrorKind,
    EncodingOptions, GlyphStyle, SinkShiftState, UnmappedChar, apply_decode_fallback,
};

const SO: u8 = 0x0E;
const SI: u8 = 0x0F;
const EBCDIC_QMARK: u8 = 0x6F;

pub(super) fn apply_ebcdic_glyph_style(ch: char, style: GlyphStyle) -> char {
    match style {
        GlyphStyle::Standard => ch,
        GlyphStyle::PreferWindows31J => to_windows31j_symbol(ch),
        GlyphStyle::PreferJisStandard => to_jis_standard_symbol(ch),
    }
}

fn map_lookup_decode<'a>(fallback: &DecodeFallback<'a>, bytes: &[u8]) -> Option<&'a str> {
    if let DecodeFallback::Map(map) = fallback {
        map.lookup(bytes)
    } else {
        None
    }
}

fn map_lookup_encode<'a>(fallback: &EncodeFallback<'a>, ch: char) -> Option<&'a str> {
    if let EncodeFallback::Map(map) = fallback {
        map.lookup(ch)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn fail_decode(
    encoding: Encoding,
    fallback: &mut DecodeFallback<'_>,
    bytes: &[u8],
    cursor: usize,
    len: usize,
    kind: EncodingErrorKind,
    message: &'static str,
    out: &mut String,
) -> Result<(), EncodingError> {
    let end = cursor.saturating_add(len);
    let bad = bytes.get(cursor..end).unwrap_or(&[]);
    apply_decode_fallback(encoding, fallback, cursor, bad, kind, message, out)
}

pub(super) fn decode_ebcdic(
    encoding: Encoding,
    bytes: &[u8],
    options: EncodingOptions,
    mut fallback: DecodeFallback<'_>,
) -> Result<String, EncodingError> {
    let is_cp939 = encoding == Encoding::Cp939;
    let mut out = String::with_capacity(bytes.len());
    let mut in_dbcs = false;
    let mut cursor = 0usize;

    while let Some(&b1) = bytes.get(cursor) {
        if !in_dbcs {
            if b1 == SO {
                in_dbcs = true;
                cursor = cursor.saturating_add(1);
                continue;
            }
            if b1 == SI {
                fail_decode(
                    encoding,
                    &mut fallback,
                    bytes,
                    cursor,
                    1,
                    EncodingErrorKind::InvalidByteSequence,
                    "EBCDIC シフト外で孤立した SI (0x0F) が検出されました",
                    &mut out,
                )?;
                cursor = cursor.saturating_add(1);
                continue;
            }
            if let Some(ch) = decode_ebcdic_sbcs(is_cp939, b1) {
                out.push(ch);
            } else {
                fail_decode(
                    encoding,
                    &mut fallback,
                    bytes,
                    cursor,
                    1,
                    EncodingErrorKind::UndefinedCode,
                    "EBCDIC SBCS の未定義バイトです",
                    &mut out,
                )?;
            }
            cursor = cursor.saturating_add(1);
            continue;
        }

        if b1 == SI {
            in_dbcs = false;
            cursor = cursor.saturating_add(1);
            continue;
        }
        if b1 == SO {
            fail_decode(
                encoding,
                &mut fallback,
                bytes,
                cursor,
                1,
                EncodingErrorKind::InvalidByteSequence,
                "EBCDIC DBCS シフト中に二重の SO (0x0E) が検出されました",
                &mut out,
            )?;
            cursor = cursor.saturating_add(1);
            continue;
        }

        let Some(&b2) = bytes.get(cursor.saturating_add(1)) else {
            let bad = bytes.get(cursor..).unwrap_or(&[]);
            apply_decode_fallback(
                encoding,
                &mut fallback,
                cursor,
                bad,
                EncodingErrorKind::UnexpectedEof,
                "EBCDIC DBCS 2 バイト文字の後続バイトが不足しています",
                &mut out,
            )?;
            in_dbcs = false;
            break;
        };

        if b2 == SI {
            fail_decode(
                encoding,
                &mut fallback,
                bytes,
                cursor,
                1,
                EncodingErrorKind::InvalidByteSequence,
                "EBCDIC DBCS 2 バイト目の位置に SI (0x0F) が出現しました",
                &mut out,
            )?;
            cursor = cursor.saturating_add(1);
            continue;
        }
        if b2 == SO {
            fail_decode(
                encoding,
                &mut fallback,
                bytes,
                cursor,
                2,
                EncodingErrorKind::InvalidByteSequence,
                "EBCDIC DBCS 2 バイト目の位置に SO (0x0E) が出現しました",
                &mut out,
            )?;
            cursor = cursor.saturating_add(2);
            continue;
        }

        let pair_end = cursor.saturating_add(2);
        if let Some(raw) = decode_ebcdic_dbcs(b1, b2) {
            if ('\u{E000}'..='\u{F8FF}').contains(&raw)
                && let Some(pair_slice) = bytes.get(cursor..pair_end)
                && let Some(rep) = map_lookup_decode(&fallback, pair_slice)
            {
                out.push_str(rep);
                cursor = pair_end;
                continue;
            }
            out.push(apply_ebcdic_glyph_style(raw, options.decode_glyph_style));
        } else {
            fail_decode(
                encoding,
                &mut fallback,
                bytes,
                cursor,
                2,
                EncodingErrorKind::UndefinedCode,
                "EBCDIC DBCS (CCSID 300) の未定義コード領域です",
                &mut out,
            )?;
        }
        cursor = pair_end;
    }

    if in_dbcs {
        apply_decode_fallback(
            encoding,
            &mut fallback,
            bytes.len(),
            &[],
            EncodingErrorKind::UnexpectedEof,
            "EBCDIC DBCS シフト状態 (SO: 0x0E) が閉じられないまま終了しています",
            &mut out,
        )?;
    }

    Ok(out)
}

#[derive(Clone, Copy)]
enum EbcdicCode {
    Sbcs(u8),
    Dbcs(u8, u8),
}

fn lookup_ebcdic_code(
    is_cp939: bool,
    ch: char,
    accept_compat: bool,
) -> Option<EbcdicCode> {
    if let Some(b) = encode_ebcdic_sbcs(is_cp939, ch, accept_compat) {
        return Some(EbcdicCode::Sbcs(b));
    }
    if let Some((b1, b2)) = encode_ebcdic_dbcs(ch, accept_compat) {
        return Some(EbcdicCode::Dbcs(b1, b2));
    }
    if accept_compat && let Some(partner) = compat_symbol_partner(ch) {
        if let Some(b) = encode_ebcdic_sbcs(is_cp939, partner, true) {
            return Some(EbcdicCode::Sbcs(b));
        }
        if let Some((b1, b2)) = encode_ebcdic_dbcs(partner, true) {
            return Some(EbcdicCode::Dbcs(b1, b2));
        }
    }
    None
}

fn push_ebcdic_code(code: EbcdicCode, in_dbcs: &mut bool, out: &mut Vec<u8>) {
    match code {
        EbcdicCode::Sbcs(b) => {
            if *in_dbcs {
                out.push(SI);
                *in_dbcs = false;
            }
            out.push(b);
        }
        EbcdicCode::Dbcs(b1, b2) => {
            if !*in_dbcs {
                out.push(SO);
                *in_dbcs = true;
            }
            out.push(b1);
            out.push(b2);
        }
    }
}

pub(super) fn encode_ebcdic(
    encoding: Encoding,
    text: &str,
    options: EncodingOptions,
    mut fallback: EncodeFallback<'_>,
) -> Result<Vec<u8>, EncodingError> {
    let mut out = Vec::with_capacity(text.len().saturating_mul(2));
    let mut in_dbcs = false;
    encode_ebcdic_into(
        encoding,
        text,
        options,
        &mut fallback,
        &mut in_dbcs,
        true,
        None,
        &mut out,
    )?;
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_ebcdic_into(
    encoding: Encoding,
    text: &str,
    options: EncodingOptions,
    fallback: &mut EncodeFallback<'_>,
    in_dbcs: &mut bool,
    finalize_si: bool,
    source_offset_override: Option<usize>,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    let is_cp939 = encoding == Encoding::Cp939;
    let accept_compat = options.accept_compat_variants_on_encode;

    for (local_offset, ch) in text.char_indices() {
        let offset = source_offset_override.unwrap_or(local_offset);
        if ('\u{E000}'..='\u{F8FF}').contains(&ch)
            && let Some(rep) = map_lookup_encode(fallback, ch)
        {
            encode_strict_into(encoding, rep, options, offset, Some(in_dbcs), out)?;
            continue;
        }
        if let Some(code) = lookup_ebcdic_code(is_cp939, ch, accept_compat) {
            push_ebcdic_code(code, in_dbcs, out);
            continue;
        }
        apply_ebcdic_encode_fallback(
            encoding,
            options,
            fallback,
            offset,
            ch,
            in_dbcs,
            out,
        )?;
    }

    if finalize_si && *in_dbcs {
        out.push(SI);
        *in_dbcs = false;
    }
    Ok(())
}

pub(super) fn encode_strict_into(
    encoding: Encoding,
    s: &str,
    options: EncodingOptions,
    source_offset: usize,
    in_dbcs: Option<&mut bool>,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    let mut strict = EncodeFallback::Strict;
    if let Some(state) = in_dbcs {
        encode_ebcdic_into(
            encoding,
            s,
            options,
            &mut strict,
            state,
            false,
            Some(source_offset),
            out,
        )
    } else {
        let mut local_dbcs = false;
        encode_ebcdic_into(
            encoding,
            s,
            options,
            &mut strict,
            &mut local_dbcs,
            true,
            Some(source_offset),
            out,
        )
    }
}

pub(super) fn sink_write_raw_sbcs(
    encoding: Encoding,
    source_offset: usize,
    in_dbcs: &mut bool,
    bytes: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    if bytes.contains(&SO) || bytes.contains(&SI) {
        return Err(EncodingError::new(
            EncodingErrorKind::InvalidByteSequence,
            encoding,
            source_offset,
            bytes.len(),
            "EBCDIC 生 SBCS バイト列にシフト制御バイト (0x0E/0x0F) は指定できません",
        ));
    }
    if bytes.is_empty() {
        return Ok(());
    }
    if *in_dbcs {
        out.push(SI);
        *in_dbcs = false;
    }
    out.extend_from_slice(bytes);
    Ok(())
}

pub(super) fn sink_write_raw_dbcs_pair(
    encoding: Encoding,
    source_offset: usize,
    in_dbcs: &mut bool,
    b1: u8,
    b2: u8,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    let valid = (b1 == 0x40 && b2 == 0x40)
        || ((0x41..=0xFE).contains(&b1) && (0x41..=0xFE).contains(&b2));
    if !valid {
        return Err(EncodingError::new(
            EncodingErrorKind::InvalidByteSequence,
            encoding,
            source_offset,
            2,
            "EBCDIC 生 DBCS ペアは 0x4040 または 0x41..=0xFE の範囲で指定してください",
        ));
    }
    if !*in_dbcs {
        out.push(SO);
        *in_dbcs = true;
    }
    out.extend_from_slice(&[b1, b2]);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_ebcdic_encode_fallback(
    encoding: Encoding,
    options: EncodingOptions,
    fallback: &mut EncodeFallback<'_>,
    offset: usize,
    ch: char,
    in_dbcs: &mut bool,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    match fallback {
        EncodeFallback::Strict => Err(EncodingError::new(
            EncodingErrorKind::UnmappableChar(ch),
            encoding,
            offset,
            ch.len_utf8(),
            "EBCDIC (CP930/CP939) で表現できない文字が含まれています",
        )),
        EncodeFallback::Replace(rep) => {
            if *rep == "?" {
                push_ebcdic_code(EbcdicCode::Sbcs(EBCDIC_QMARK), in_dbcs, out);
                Ok(())
            } else {
                encode_strict_into(encoding, rep, options, offset, Some(in_dbcs), out)
            }
        }
        EncodeFallback::Map(map) => {
            if let Some(rep) = map.lookup(ch) {
                encode_strict_into(encoding, rep, options, offset, Some(in_dbcs), out)
            } else {
                Err(EncodingError::new(
                    EncodingErrorKind::UnmappableChar(ch),
                    encoding,
                    offset,
                    ch.len_utf8(),
                    "EBCDIC (CP930/CP939) で表現できない文字が含まれています",
                ))
            }
        }
        EncodeFallback::Hook(hook) => {
            let mut sink = EncodeSink::with_shift_state(
                encoding,
                options,
                offset,
                out,
                SinkShiftState::Ebcdic(in_dbcs),
            );
            hook(UnmappedChar { offset, ch }, &mut sink)
        }
    }
}
