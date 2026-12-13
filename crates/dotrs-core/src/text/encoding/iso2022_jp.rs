use alloc::string::String;
use alloc::vec::Vec;

use super::japanese::{
    IsoState, apply_decode_glyph_style, apply_japanese_encode_fallback, eof_decode, fail_decode,
};
use super::tables::{decode_jis0208, encode_jis0208_kuten};
use super::{
    DecodeFallback, EncodeFallback, Encoding, EncodingError, EncodingErrorKind, EncodingOptions,
};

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
