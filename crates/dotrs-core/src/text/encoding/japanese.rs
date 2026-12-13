use alloc::string::String;
use alloc::vec::Vec;

use super::tables::{
    COMPAT_SYMBOL_PAIRS, decode_cp932_pointer, decode_jis0208, decode_jis0212, encode_cp932_dbcs,
    encode_jis0208_kuten, pointer_to_sjis_pair, sjis_pair_to_pointer,
};
use super::{
    DecodeFallback, EncodeFallback, EncodeSink, Encoding, EncodingError, EncodingErrorKind,
    EncodingOptions, GlyphStyle, UnmappedChar, apply_decode_fallback,
};

/// ISO-2022-JP のシフト状態
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IsoState {
    Ascii,
    JisRoman,
    HalfKana,
    Jis0208,
}

pub(super) fn to_windows31j_symbol(ch: char) -> char {
    for &(jis_ch, cp932_ch, _) in &COMPAT_SYMBOL_PAIRS {
        if ch == jis_ch {
            return cp932_ch;
        }
    }
    ch
}

pub(super) fn to_jis_standard_symbol(ch: char) -> char {
    for &(jis_ch, cp932_ch, _) in &COMPAT_SYMBOL_PAIRS {
        if ch == cp932_ch {
            return jis_ch;
        }
    }
    ch
}

pub(super) fn apply_decode_glyph_style(
    ch: char,
    is_cp932_default: bool,
    style: GlyphStyle,
) -> char {
    match style {
        GlyphStyle::Standard => {
            if is_cp932_default {
                to_windows31j_symbol(ch)
            } else {
                to_jis_standard_symbol(ch)
            }
        }
        GlyphStyle::PreferWindows31J => to_windows31j_symbol(ch),
        GlyphStyle::PreferJisStandard => to_jis_standard_symbol(ch),
    }
}

/// 日本語記号（波ダッシュ・全角チルダ・マイナス・ダッシュ等 7 組）を指定スタイルへ正規化します。
pub fn normalize_japanese_symbols(text: &str, style: GlyphStyle) -> String {
    if style == GlyphStyle::Standard || text.is_ascii() {
        return String::from(text);
    }
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let mapped = match style {
            GlyphStyle::Standard => ch,
            GlyphStyle::PreferWindows31J => to_windows31j_symbol(ch),
            GlyphStyle::PreferJisStandard => to_jis_standard_symbol(ch),
        };
        out.push(mapped);
    }
    out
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

fn eof_decode(
    encoding: Encoding,
    fallback: &mut DecodeFallback<'_>,
    bytes: &[u8],
    cursor: usize,
    message: &'static str,
    out: &mut String,
) -> Result<(), EncodingError> {
    let bad = bytes.get(cursor..).unwrap_or(&[]);
    apply_decode_fallback(
        encoding,
        fallback,
        cursor,
        bad,
        EncodingErrorKind::UnexpectedEof,
        message,
        out,
    )
}

pub(super) fn decode_shift_jis(
    bytes: &[u8],
    options: EncodingOptions,
    mut fallback: DecodeFallback<'_>,
) -> Result<String, EncodingError> {
    if bytes.is_ascii()
        && let Ok(valid) = core::str::from_utf8(bytes)
    {
        return Ok(String::from(valid));
    }

    let mut out = String::with_capacity(bytes.len());
    let mut cursor = 0usize;
    while let Some(&b1) = bytes.get(cursor) {
        if b1 <= 0x7F {
            out.push(b1 as char);
            cursor = cursor.saturating_add(1);
            continue;
        }
        if (0xA1..=0xDF).contains(&b1) {
            let cp = 0xFF61u32.saturating_add((b1 - 0xA1) as u32);
            if let Some(ch) = char::from_u32(cp) {
                out.push(ch);
            }
            cursor = cursor.saturating_add(1);
            continue;
        }
        if (0x81..=0x9F).contains(&b1) || (0xE0..=0xFC).contains(&b1) {
            let Some(&b2) = bytes.get(cursor.saturating_add(1)) else {
                eof_decode(
                    Encoding::ShiftJis,
                    &mut fallback,
                    bytes,
                    cursor,
                    "Shift_JIS (CP932) 2 バイト文字の後続バイトが不足しています",
                    &mut out,
                )?;
                break;
            };

            if let Some(ptr) = sjis_pair_to_pointer(b1, b2) {
                let pair_end = cursor.saturating_add(2);
                let pair_slice = bytes.get(cursor..pair_end).unwrap_or(&[]);
                if (8836..=10715).contains(&ptr)
                    && let Some(rep) = map_lookup_decode(&fallback, pair_slice)
                {
                    out.push_str(rep);
                    cursor = pair_end;
                    continue;
                }
                if let Some(raw) = decode_cp932_pointer(ptr) {
                    out.push(apply_decode_glyph_style(
                        raw,
                        true,
                        options.decode_glyph_style,
                    ));
                } else {
                    fail_decode(
                        Encoding::ShiftJis,
                        &mut fallback,
                        bytes,
                        cursor,
                        2,
                        EncodingErrorKind::UndefinedCode,
                        "Shift_JIS (CP932) の未定義コード領域です",
                        &mut out,
                    )?;
                }
                cursor = pair_end;
            } else {
                // WHATWG 準拠: b2 が ASCII 範囲 (<= 0x7F) なら先行 1 バイトのみ不正とし b2 を再解釈する
                let bad_len = if b2 <= 0x7F { 1 } else { 2 };
                fail_decode(
                    Encoding::ShiftJis,
                    &mut fallback,
                    bytes,
                    cursor,
                    bad_len,
                    EncodingErrorKind::InvalidByteSequence,
                    "Shift_JIS (CP932) の 2 バイト目として不正なバイトです",
                    &mut out,
                )?;
                cursor = cursor.saturating_add(bad_len);
            }
            continue;
        }

        fail_decode(
            Encoding::ShiftJis,
            &mut fallback,
            bytes,
            cursor,
            1,
            EncodingErrorKind::InvalidByteSequence,
            "Shift_JIS (CP932) の先行バイトとして不正なバイトです",
            &mut out,
        )?;
        cursor = cursor.saturating_add(1);
    }

    Ok(out)
}

pub(super) fn encode_shift_jis(
    text: &str,
    options: EncodingOptions,
    mut fallback: EncodeFallback<'_>,
) -> Result<Vec<u8>, EncodingError> {
    if text.is_ascii() {
        return Ok(Vec::from(text.as_bytes()));
    }
    let mut out = Vec::with_capacity(text.len().saturating_mul(2));
    encode_shift_jis_into(text, options, &mut fallback, None, &mut out)?;
    Ok(out)
}

pub(super) fn encode_shift_jis_into(
    text: &str,
    options: EncodingOptions,
    fallback: &mut EncodeFallback<'_>,
    source_offset_override: Option<usize>,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    for (local_offset, ch) in text.char_indices() {
        let offset = source_offset_override.unwrap_or(local_offset);
        if ch.is_ascii() {
            out.push(ch as u8);
            continue;
        }
        let cp = ch as u32;
        if (0xFF61..=0xFF9F).contains(&cp) {
            out.push((cp - 0xFF61 + 0xA1) as u8);
            continue;
        }
        if (0xE000..=0xE757).contains(&cp) {
            if let Some(rep) = map_lookup_encode(fallback, ch) {
                encode_strict_into(Encoding::ShiftJis, rep, options, offset, None, out)?;
                continue;
            }
            if let Some((b1, b2)) =
                pointer_to_sjis_pair(8836usize.saturating_add((cp - 0xE000) as usize))
            {
                out.push(b1);
                out.push(b2);
                continue;
            }
        }
        if let Some((b1, b2)) = encode_cp932_dbcs(ch, options.accept_compat_variants_on_encode) {
            out.push(b1);
            out.push(b2);
            continue;
        }
        apply_japanese_encode_fallback(
            Encoding::ShiftJis,
            options,
            fallback,
            offset,
            ch,
            "Shift_JIS (CP932) で表現できない文字が含まれています",
            None,
            out,
        )?;
    }
    Ok(())
}

pub(super) fn decode_euc_jp(
    bytes: &[u8],
    options: EncodingOptions,
    mut fallback: DecodeFallback<'_>,
) -> Result<String, EncodingError> {
    if bytes.is_ascii()
        && let Ok(valid) = core::str::from_utf8(bytes)
    {
        return Ok(String::from(valid));
    }

    let mut out = String::with_capacity(bytes.len());
    let mut cursor = 0usize;
    while let Some(&b1) = bytes.get(cursor) {
        if b1 <= 0x7F {
            out.push(b1 as char);
            cursor = cursor.saturating_add(1);
            continue;
        }
        if b1 == 0x8E {
            let Some(&b2) = bytes.get(cursor.saturating_add(1)) else {
                eof_decode(
                    Encoding::EucJp,
                    &mut fallback,
                    bytes,
                    cursor,
                    "EUC-JP 半角カナ (0x8E) の後続バイトが不足しています",
                    &mut out,
                )?;
                break;
            };
            if (0xA1..=0xDF).contains(&b2) {
                if let Some(ch) = char::from_u32(0xFF61u32.saturating_add((b2 - 0xA1) as u32)) {
                    out.push(ch);
                }
                cursor = cursor.saturating_add(2);
            } else {
                let bad_len = if b2 <= 0x7F { 1 } else { 2 };
                fail_decode(
                    Encoding::EucJp,
                    &mut fallback,
                    bytes,
                    cursor,
                    bad_len,
                    EncodingErrorKind::InvalidByteSequence,
                    "EUC-JP 半角カナの後続バイトが不正です",
                    &mut out,
                )?;
                cursor = cursor.saturating_add(bad_len);
            }
            continue;
        }
        if b1 == 0x8F {
            let Some(&b2) = bytes.get(cursor.saturating_add(1)) else {
                eof_decode(
                    Encoding::EucJp,
                    &mut fallback,
                    bytes,
                    cursor,
                    "EUC-JP 補助漢字 (0x8F) の後続バイトが不足しています",
                    &mut out,
                )?;
                break;
            };
            if !(0xA1..=0xFE).contains(&b2) {
                let bad_len = if b2 <= 0x7F { 1 } else { 2 };
                fail_decode(
                    Encoding::EucJp,
                    &mut fallback,
                    bytes,
                    cursor,
                    bad_len,
                    EncodingErrorKind::InvalidByteSequence,
                    "EUC-JP 補助漢字の 2 バイト目が不正です",
                    &mut out,
                )?;
                cursor = cursor.saturating_add(bad_len);
                continue;
            }
            let Some(&b3) = bytes.get(cursor.saturating_add(2)) else {
                eof_decode(
                    Encoding::EucJp,
                    &mut fallback,
                    bytes,
                    cursor,
                    "EUC-JP 補助漢字 (0x8F) の 3 バイト目が不足しています",
                    &mut out,
                )?;
                break;
            };
            if !(0xA1..=0xFE).contains(&b3) {
                let bad_len = if b3 <= 0x7F { 2 } else { 3 };
                fail_decode(
                    Encoding::EucJp,
                    &mut fallback,
                    bytes,
                    cursor,
                    bad_len,
                    EncodingErrorKind::InvalidByteSequence,
                    "EUC-JP 補助漢字の 3 バイト目が不正です",
                    &mut out,
                )?;
                cursor = cursor.saturating_add(bad_len);
                continue;
            }
            if let Some(ch) = decode_jis0212(b2 - 0xA0, b3 - 0xA0) {
                out.push(ch);
            } else {
                fail_decode(
                    Encoding::EucJp,
                    &mut fallback,
                    bytes,
                    cursor,
                    3,
                    EncodingErrorKind::UndefinedCode,
                    "EUC-JP (JIS X 0212) の未定義コード領域です",
                    &mut out,
                )?;
            }
            cursor = cursor.saturating_add(3);
            continue;
        }
        if (0xA1..=0xFE).contains(&b1) {
            let Some(&b2) = bytes.get(cursor.saturating_add(1)) else {
                eof_decode(
                    Encoding::EucJp,
                    &mut fallback,
                    bytes,
                    cursor,
                    "EUC-JP 2 バイト文字の後続バイトが不足しています",
                    &mut out,
                )?;
                break;
            };
            if !(0xA1..=0xFE).contains(&b2) {
                let bad_len = if b2 <= 0x7F { 1 } else { 2 };
                fail_decode(
                    Encoding::EucJp,
                    &mut fallback,
                    bytes,
                    cursor,
                    bad_len,
                    EncodingErrorKind::InvalidByteSequence,
                    "EUC-JP 2 バイト目の範囲が不正です",
                    &mut out,
                )?;
                cursor = cursor.saturating_add(bad_len);
                continue;
            }
            if let Some(raw) = decode_jis0208(b1 - 0xA0, b2 - 0xA0) {
                out.push(apply_decode_glyph_style(
                    raw,
                    false,
                    options.decode_glyph_style,
                ));
            } else {
                fail_decode(
                    Encoding::EucJp,
                    &mut fallback,
                    bytes,
                    cursor,
                    2,
                    EncodingErrorKind::UndefinedCode,
                    "EUC-JP (JIS X 0208) の未定義コード領域です",
                    &mut out,
                )?;
            }
            cursor = cursor.saturating_add(2);
            continue;
        }

        fail_decode(
            Encoding::EucJp,
            &mut fallback,
            bytes,
            cursor,
            1,
            EncodingErrorKind::InvalidByteSequence,
            "EUC-JP の先行バイトとして不正なバイトです",
            &mut out,
        )?;
        cursor = cursor.saturating_add(1);
    }

    Ok(out)
}

pub(super) fn encode_euc_jp(
    text: &str,
    options: EncodingOptions,
    mut fallback: EncodeFallback<'_>,
) -> Result<Vec<u8>, EncodingError> {
    if text.is_ascii() {
        return Ok(Vec::from(text.as_bytes()));
    }
    let mut out = Vec::with_capacity(text.len().saturating_mul(2));
    encode_euc_jp_into(text, options, &mut fallback, None, &mut out)?;
    Ok(out)
}

pub(super) fn encode_euc_jp_into(
    text: &str,
    options: EncodingOptions,
    fallback: &mut EncodeFallback<'_>,
    source_offset_override: Option<usize>,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    for (local_offset, ch) in text.char_indices() {
        let offset = source_offset_override.unwrap_or(local_offset);
        if ch.is_ascii() {
            out.push(ch as u8);
            continue;
        }
        let cp = ch as u32;
        if (0xFF61..=0xFF9F).contains(&cp) {
            out.push(0x8E);
            out.push((cp - 0xFF61 + 0xA1) as u8);
            continue;
        }
        if let Some((ku, ten)) = encode_jis0208_kuten(ch, options.accept_compat_variants_on_encode)
        {
            out.push(0xA0u8.saturating_add(ku));
            out.push(0xA0u8.saturating_add(ten));
            continue;
        }
        apply_japanese_encode_fallback(
            Encoding::EucJp,
            options,
            fallback,
            offset,
            ch,
            "EUC-JP で表現できない文字が含まれています",
            None,
            out,
        )?;
    }
    Ok(())
}

pub(super) fn decode_iso2022_jp(
    bytes: &[u8],
    options: EncodingOptions,
    mut fallback: DecodeFallback<'_>,
) -> Result<String, EncodingError> {
    let mut out = String::with_capacity(bytes.len());
    let mut state = IsoState::Ascii;
    let mut cursor = 0usize;

    while let Some(&b1) = bytes.get(cursor) {
        if b1 >= 0x80 {
            fail_decode(
                Encoding::Iso2022Jp,
                &mut fallback,
                bytes,
                cursor,
                1,
                EncodingErrorKind::InvalidByteSequence,
                "ISO-2022-JP では 0x80 以上のバイトは許可されていません",
                &mut out,
            )?;
            cursor = cursor.saturating_add(1);
            continue;
        }

        if b1 == 0x1B {
            let Some(&b2) = bytes.get(cursor.saturating_add(1)) else {
                eof_decode(
                    Encoding::Iso2022Jp,
                    &mut fallback,
                    bytes,
                    cursor,
                    "ISO-2022-JP エスケープシーケンスが途中で終了しています",
                    &mut out,
                )?;
                break;
            };
            if b2 == b'(' || b2 == b'$' {
                let Some(&b3) = bytes.get(cursor.saturating_add(2)) else {
                    eof_decode(
                        Encoding::Iso2022Jp,
                        &mut fallback,
                        bytes,
                        cursor,
                        "ISO-2022-JP エスケープシーケンスの終端バイトが不足しています",
                        &mut out,
                    )?;
                    break;
                };
                let next_state = match (b2, b3) {
                    (b'(', b'B') => Some(IsoState::Ascii),
                    (b'(', b'J') => Some(IsoState::JisRoman),
                    (b'(', b'I') => Some(IsoState::HalfKana),
                    (b'$', b'@') | (b'$', b'B') => Some(IsoState::Jis0208),
                    _ => None,
                };
                if let Some(st) = next_state {
                    state = st;
                    cursor = cursor.saturating_add(3);
                } else {
                    let bad_len = if b3 < 0x80 && b3 != 0x1B { 3 } else { 2 };
                    fail_decode(
                        Encoding::Iso2022Jp,
                        &mut fallback,
                        bytes,
                        cursor,
                        bad_len,
                        EncodingErrorKind::InvalidByteSequence,
                        "ISO-2022-JP の未知または不正なエスケープシーケンスです",
                        &mut out,
                    )?;
                    cursor = cursor.saturating_add(bad_len);
                }
            } else {
                fail_decode(
                    Encoding::Iso2022Jp,
                    &mut fallback,
                    bytes,
                    cursor,
                    1,
                    EncodingErrorKind::InvalidByteSequence,
                    "ISO-2022-JP の不正なエスケープ開始バイトです",
                    &mut out,
                )?;
                cursor = cursor.saturating_add(1);
            }
            continue;
        }

        if b1 == 0x0E || b1 == 0x0F {
            fail_decode(
                Encoding::Iso2022Jp,
                &mut fallback,
                bytes,
                cursor,
                1,
                EncodingErrorKind::InvalidByteSequence,
                "ISO-2022-JP で SO/SI シフト制御文字は許可されていません",
                &mut out,
            )?;
            cursor = cursor.saturating_add(1);
            continue;
        }

        match state {
            IsoState::Ascii => {
                out.push(b1 as char);
                cursor = cursor.saturating_add(1);
            }
            IsoState::JisRoman => {
                out.push(match b1 {
                    0x5C => '\u{00A5}',
                    0x7E => '\u{203E}',
                    _ => b1 as char,
                });
                cursor = cursor.saturating_add(1);
            }
            IsoState::HalfKana => {
                if (0x21..=0x5F).contains(&b1) {
                    if let Some(ch) = char::from_u32(0xFF61u32.saturating_add((b1 - 0x21) as u32)) {
                        out.push(ch);
                    }
                } else {
                    fail_decode(
                        Encoding::Iso2022Jp,
                        &mut fallback,
                        bytes,
                        cursor,
                        1,
                        EncodingErrorKind::InvalidByteSequence,
                        "ISO-2022-JP 半角カナ状態 (ESC ( I) の範囲外バイトです",
                        &mut out,
                    )?;
                }
                cursor = cursor.saturating_add(1);
            }
            IsoState::Jis0208 => {
                if !(0x21..=0x7E).contains(&b1) {
                    fail_decode(
                        Encoding::Iso2022Jp,
                        &mut fallback,
                        bytes,
                        cursor,
                        1,
                        EncodingErrorKind::InvalidByteSequence,
                        "ISO-2022-JP 漢字状態 (ESC $ B) の 1 バイト目が範囲外です",
                        &mut out,
                    )?;
                    cursor = cursor.saturating_add(1);
                    continue;
                }
                let Some(&b2) = bytes.get(cursor.saturating_add(1)) else {
                    eof_decode(
                        Encoding::Iso2022Jp,
                        &mut fallback,
                        bytes,
                        cursor,
                        "ISO-2022-JP 2 バイト文字の後続バイトが不足しています",
                        &mut out,
                    )?;
                    break;
                };
                if !(0x21..=0x7E).contains(&b2) {
                    let bad_len = if b2 < 0x20 || b2 >= 0x80 { 1 } else { 2 };
                    fail_decode(
                        Encoding::Iso2022Jp,
                        &mut fallback,
                        bytes,
                        cursor,
                        bad_len,
                        EncodingErrorKind::InvalidByteSequence,
                        "ISO-2022-JP 漢字状態 (ESC $ B) の 2 バイト目が範囲外です",
                        &mut out,
                    )?;
                    cursor = cursor.saturating_add(bad_len);
                    continue;
                }
                if let Some(raw) = decode_jis0208(b1 - 0x20, b2 - 0x20) {
                    out.push(apply_decode_glyph_style(
                        raw,
                        false,
                        options.decode_glyph_style,
                    ));
                } else {
                    fail_decode(
                        Encoding::Iso2022Jp,
                        &mut fallback,
                        bytes,
                        cursor,
                        2,
                        EncodingErrorKind::UndefinedCode,
                        "ISO-2022-JP (JIS X 0208) の未定義コード領域です",
                        &mut out,
                    )?;
                }
                cursor = cursor.saturating_add(2);
            }
        }
    }

    Ok(out)
}

pub(super) fn encode_iso2022_jp(
    text: &str,
    options: EncodingOptions,
    mut fallback: EncodeFallback<'_>,
) -> Result<Vec<u8>, EncodingError> {
    let mut out = Vec::with_capacity(text.len().saturating_mul(2));
    let mut state = IsoState::Ascii;
    encode_iso2022_jp_into(
        text,
        options,
        &mut fallback,
        &mut state,
        true,
        None,
        &mut out,
    )?;
    Ok(out)
}

pub(super) fn switch_iso_state(state: &mut IsoState, target: IsoState, out: &mut Vec<u8>) {
    if *state == target {
        return;
    }
    let seq: &[u8] = match target {
        IsoState::Ascii => b"\x1B(B",
        IsoState::JisRoman => b"\x1B(J",
        IsoState::HalfKana => b"\x1B(I",
        IsoState::Jis0208 => b"\x1B$B",
    };
    out.extend_from_slice(seq);
    *state = target;
}

pub(super) fn encode_iso2022_jp_into(
    text: &str,
    options: EncodingOptions,
    fallback: &mut EncodeFallback<'_>,
    state: &mut IsoState,
    finalize_ascii: bool,
    source_offset_override: Option<usize>,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    for (local_offset, ch) in text.char_indices() {
        let offset = source_offset_override.unwrap_or(local_offset);
        if ch.is_ascii() {
            let b = ch as u8;
            if b == 0x0E || b == 0x0F || b == 0x1B {
                apply_japanese_encode_fallback(
                    Encoding::Iso2022Jp,
                    options,
                    fallback,
                    offset,
                    ch,
                    "ISO-2022-JP では制御文字 0x0E/0x0F/0x1B を直接エンコードできません",
                    Some(state),
                    out,
                )?;
                continue;
            }
            switch_iso_state(state, IsoState::Ascii, out);
            out.push(b);
            continue;
        }
        if ch == '\u{00A5}' || ch == '\u{203E}' {
            switch_iso_state(state, IsoState::JisRoman, out);
            out.push(if ch == '\u{00A5}' { 0x5C } else { 0x7E });
            continue;
        }
        let cp = ch as u32;
        if (0xFF61..=0xFF9F).contains(&cp) {
            switch_iso_state(state, IsoState::HalfKana, out);
            out.push((cp - 0xFF61 + 0x21) as u8);
            continue;
        }
        if let Some((ku, ten)) = encode_jis0208_kuten(ch, options.accept_compat_variants_on_encode)
        {
            switch_iso_state(state, IsoState::Jis0208, out);
            out.push(0x20u8.saturating_add(ku));
            out.push(0x20u8.saturating_add(ten));
            continue;
        }
        apply_japanese_encode_fallback(
            Encoding::Iso2022Jp,
            options,
            fallback,
            offset,
            ch,
            "ISO-2022-JP で表現できない文字が含まれています",
            Some(state),
            out,
        )?;
    }

    if finalize_ascii {
        switch_iso_state(state, IsoState::Ascii, out);
    }
    Ok(())
}

pub(super) fn sink_write_replacement(
    encoding: Encoding,
    s: &str,
    options: EncodingOptions,
    source_offset: usize,
    iso_state: Option<&mut IsoState>,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    match encoding {
        Encoding::ShiftJis | Encoding::EucJp | Encoding::Iso2022Jp => {
            encode_strict_into(encoding, s, options, source_offset, iso_state, out)
        }
        _ => super::utf::encode_strict_into(encoding, s, options, source_offset, out),
    }
}

pub(super) fn sink_write_raw_sbcs(
    iso_state: Option<&mut IsoState>,
    bytes: &[u8],
    out: &mut Vec<u8>,
) {
    if let Some(st) = iso_state {
        switch_iso_state(st, IsoState::Ascii, out);
    }
    out.extend_from_slice(bytes);
}

pub(super) fn sink_write_raw_dbcs_pair(
    iso_state: Option<&mut IsoState>,
    b1: u8,
    b2: u8,
    out: &mut Vec<u8>,
) {
    if let Some(st) = iso_state {
        switch_iso_state(st, IsoState::Jis0208, out);
    }
    out.extend_from_slice(&[b1, b2]);
}

pub(super) fn encode_strict_into(
    encoding: Encoding,
    s: &str,
    options: EncodingOptions,
    source_offset: usize,
    iso_state: Option<&mut IsoState>,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    let mut strict = EncodeFallback::Strict;
    match encoding {
        Encoding::ShiftJis => {
            encode_shift_jis_into(s, options, &mut strict, Some(source_offset), out)
        }
        Encoding::EucJp => encode_euc_jp_into(s, options, &mut strict, Some(source_offset), out),
        Encoding::Iso2022Jp => {
            if let Some(st) = iso_state {
                encode_iso2022_jp_into(s, options, &mut strict, st, false, Some(source_offset), out)
            } else {
                let mut local_state = IsoState::Ascii;
                encode_iso2022_jp_into(
                    s,
                    options,
                    &mut strict,
                    &mut local_state,
                    false,
                    Some(source_offset),
                    out,
                )
            }
        }
        _ => Err(EncodingError::new(
            EncodingErrorKind::InvalidConfiguration,
            encoding,
            source_offset,
            0,
            "指定されたエンコーディングは日本語コーデック対象外です",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_japanese_encode_fallback(
    encoding: Encoding,
    options: EncodingOptions,
    fallback: &mut EncodeFallback<'_>,
    offset: usize,
    ch: char,
    message: &'static str,
    iso_state: Option<&mut IsoState>,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    match fallback {
        EncodeFallback::Strict => Err(EncodingError::new(
            EncodingErrorKind::UnmappableChar(ch),
            encoding,
            offset,
            ch.len_utf8(),
            message,
        )),
        EncodeFallback::Replace(rep) => {
            encode_strict_into(encoding, rep, options, offset, iso_state, out)
        }
        EncodeFallback::Map(map) => {
            if let Some(rep) = map.lookup(ch) {
                encode_strict_into(encoding, rep, options, offset, iso_state, out)
            } else {
                Err(EncodingError::new(
                    EncodingErrorKind::UnmappableChar(ch),
                    encoding,
                    offset,
                    ch.len_utf8(),
                    message,
                ))
            }
        }
        EncodeFallback::Hook(hook) => {
            let shift = match iso_state {
                Some(st) => super::SinkShiftState::Iso(st),
                None => super::SinkShiftState::None,
            };
            let mut sink = EncodeSink::with_shift_state(encoding, options, offset, out, shift);
            hook(UnmappedChar { offset, ch }, &mut sink)
        }
    }
}
