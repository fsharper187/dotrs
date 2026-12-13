use super::Encoding;
use super::tables::{
    decode_cp932_pointer, decode_jis0208, decode_jis0212, encode_jis0208_kuten,
    sjis_pair_to_pointer,
};

/// 文字コード自動推定の詳細結果
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetectedEncoding {
    pub encoding: Encoding,
    pub confidence: u8,
    pub has_bom: bool,
}

impl DetectedEncoding {
    const fn new(encoding: Encoding, confidence: u8, has_bom: bool) -> Self {
        Self {
            encoding,
            confidence,
            has_bom,
        }
    }
}

impl Encoding {
    /// バイト列から文字エンコーディングを自動推定します。
    pub fn detect(bytes: &[u8]) -> Self {
        Self::detect_detailed(bytes).encoding
    }

    /// バイト列から文字エンコーディングを信頼度（`0..=100`）・BOM 有無付きで自動推定します。
    pub fn detect_detailed(bytes: &[u8]) -> DetectedEncoding {
        // Stage 1: BOM 判定（4 バイト UTF-32LE を 2 バイト UTF-16LE より先に検査）
        if let Some(bom_hit) = detect_bom(bytes) {
            return bom_hit;
        }

        // Stage 2: 空入力・ISO-2022-JP・NUL なし純粋 ASCII
        if bytes.is_empty() {
            return DetectedEncoding::new(Encoding::Utf8, 50, false);
        }
        if is_valid_iso2022_jp_with_esc(bytes) {
            return DetectedEncoding::new(Encoding::Iso2022Jp, 98, false);
        }
        if bytes.is_ascii() && !bytes.contains(&0x00) {
            return DetectedEncoding::new(Encoding::Ascii, 95, false);
        }

        // Stage 3: BOM なし UTF-32 / UTF-16 の NUL 周期性判定
        if bytes.contains(&0x00) {
            if let Some(utf32_hit) = detect_utf32_no_bom(bytes) {
                return utf32_hit;
            }
            if let Some(utf16_hit) = detect_utf16_nul_periodic(bytes) {
                return utf16_hit;
            }
            if bytes.is_ascii() {
                return DetectedEncoding::new(Encoding::Ascii, 85, false);
            }
        }

        // Stage 4: UTF-8 妥当性および Shift_JIS / EUC-JP / 純日本語 UTF-16 のスコアリング
        if let Ok(text) = core::str::from_utf8(bytes) {
            let mb_count = text.chars().filter(|ch| !ch.is_ascii()).count();
            if mb_count > 0 {
                let bonus = mb_count.min(3) as u8;
                return DetectedEncoding::new(Encoding::Utf8, 96u8.saturating_add(bonus), false);
            }
        }

        let sjis_score = score_shift_jis(bytes);
        let euc_score = score_euc_jp(bytes);
        let jp_utf16 = detect_japanese_utf16_no_nul(bytes);

        let mut best: Option<(Encoding, u32, u8)> = None;
        if let Some((score, units)) = sjis_score {
            best = Some((Encoding::ShiftJis, score, calc_jp_confidence(score, units)));
        }
        if let Some((score, units)) = euc_score {
            let replace = match best {
                Some((_, best_score, _)) => score > best_score,
                None => true,
            };
            if replace {
                best = Some((Encoding::EucJp, score, calc_jp_confidence(score, units)));
            }
        }
        if let Some((enc, score)) = jp_utf16 {
            let replace = match best {
                Some((_, best_score, _)) => score > best_score,
                None => true,
            };
            if replace {
                best = Some((enc, score, 88));
            }
        }

        if let Some((enc, _, conf)) = best {
            return DetectedEncoding::new(enc, conf, false);
        }

        DetectedEncoding::new(Encoding::Latin1, 40, false)
    }
}

fn detect_bom(bytes: &[u8]) -> Option<DetectedEncoding> {
    if bytes.starts_with(b"\xFF\xFE\x00\x00") {
        return Some(DetectedEncoding::new(Encoding::Utf32Le, 100, true));
    }
    if bytes.starts_with(b"\x00\x00\xFE\xFF") {
        return Some(DetectedEncoding::new(Encoding::Utf32Be, 100, true));
    }
    if bytes.starts_with(b"\xEF\xBB\xBF") {
        return Some(DetectedEncoding::new(Encoding::Utf8Bom, 100, true));
    }
    if bytes.starts_with(b"\xFF\xFE") {
        return Some(DetectedEncoding::new(Encoding::Utf16Le, 100, true));
    }
    if bytes.starts_with(b"\xFE\xFF") {
        return Some(DetectedEncoding::new(Encoding::Utf16Be, 100, true));
    }
    None
}

fn is_valid_iso2022_jp_with_esc(bytes: &[u8]) -> bool {
    if !bytes.contains(&0x1B) || !bytes.is_ascii() {
        return false;
    }
    let mut has_jis_escape = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i).copied() == Some(0x1B) {
            let b2 = bytes.get(i.saturating_add(1)).copied();
            let b3 = bytes.get(i.saturating_add(2)).copied();
            if matches!(
                (b2, b3),
                (Some(b'$'), Some(b'B' | b'@')) | (Some(b'('), Some(b'B' | b'J' | b'I'))
            ) {
                has_jis_escape = true;
                i = i.saturating_add(3);
                continue;
            }
            return false;
        }
        i = i.saturating_add(1);
    }
    has_jis_escape && Encoding::Iso2022Jp.decode_strict(bytes).is_ok()
}

fn is_allowed_control_or_text(ch: char) -> bool {
    let cp = ch as u32;
    cp >= 0x20 || cp == 0x09 || cp == 0x0A || cp == 0x0D
}

fn is_printable_ascii_or_jp_char(ch: char) -> bool {
    let cp = ch as u32;
    (0x20..=0x7E).contains(&cp)
        || cp == 0x09
        || cp == 0x0A
        || cp == 0x0D
        || (0x3000..=0x30FF).contains(&cp)
        || (0x4E00..=0x9FFF).contains(&cp)
        || (0xFF01..=0xFF9F).contains(&cp)
        || cp >= 0x10000
}

fn eval_utf32_candidate(bytes: &[u8], little_endian: bool) -> Option<u32> {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut total = 0usize;
    let mut good = 0usize;
    let mut non_zero = false;
    for chunk in bytes.chunks_exact(4) {
        let [b0, b1, b2, b3] = *chunk else {
            return None;
        };
        let cp = if little_endian {
            u32::from_le_bytes([b0, b1, b2, b3])
        } else {
            u32::from_be_bytes([b0, b1, b2, b3])
        };
        let ch = char::from_u32(cp)?;
        if cp != 0 {
            non_zero = true;
            if !is_allowed_control_or_text(ch) {
                return None;
            }
        }
        total = total.saturating_add(1);
        if is_printable_ascii_or_jp_char(ch) {
            good = good.saturating_add(1);
        }
    }
    if non_zero && total > 0 && good.saturating_mul(100) >= total.saturating_mul(80) {
        Some(good as u32)
    } else {
        None
    }
}

fn detect_utf32_no_bom(bytes: &[u8]) -> Option<DetectedEncoding> {
    let le = eval_utf32_candidate(bytes, true);
    let be = eval_utf32_candidate(bytes, false);
    match (le, be) {
        (Some(ls), Some(bs)) => {
            if ls >= bs {
                Some(DetectedEncoding::new(Encoding::Utf32Le, 92, false))
            } else {
                Some(DetectedEncoding::new(Encoding::Utf32Be, 92, false))
            }
        }
        (Some(_), None) => Some(DetectedEncoding::new(Encoding::Utf32Le, 92, false)),
        (None, Some(_)) => Some(DetectedEncoding::new(Encoding::Utf32Be, 92, false)),
        (None, None) => None,
    }
}

fn eval_utf16_nul_candidate(bytes: &[u8], little_endian: bool) -> Option<u32> {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut cursor = 0usize;
    let mut ascii_units = 0usize;
    let mut good = 0usize;
    let mut total = 0usize;
    while cursor < bytes.len() {
        let b0 = *bytes.get(cursor)?;
        let b1 = *bytes.get(cursor.saturating_add(1))?;
        let u1 = if little_endian {
            u16::from_le_bytes([b0, b1])
        } else {
            u16::from_be_bytes([b0, b1])
        };
        if (0xDC00..=0xDFFF).contains(&u1) {
            return None;
        }
        let ch = if (0xD800..=0xDBFF).contains(&u1) {
            let nb0 = *bytes.get(cursor.saturating_add(2))?;
            let nb1 = *bytes.get(cursor.saturating_add(3))?;
            let u2 = if little_endian {
                u16::from_le_bytes([nb0, nb1])
            } else {
                u16::from_be_bytes([nb0, nb1])
            };
            if !(0xDC00..=0xDFFF).contains(&u2) {
                return None;
            }
            let hi = (u1 as u32).saturating_sub(0xD800);
            let lo = (u2 as u32).saturating_sub(0xDC00);
            cursor = cursor.saturating_add(4);
            char::from_u32(0x10000u32.saturating_add((hi << 10) | lo))?
        } else {
            cursor = cursor.saturating_add(2);
            let ch = char::from_u32(u1 as u32)?;
            if !is_allowed_control_or_text(ch) {
                return None;
            }
            if (0x09..=0x7E).contains(&u1) && (u1 >= 0x20 || u1 == 0x09 || u1 == 0x0A || u1 == 0x0D)
            {
                ascii_units = ascii_units.saturating_add(1);
            }
            ch
        };
        total = total.saturating_add(1);
        if is_printable_ascii_or_jp_char(ch) {
            good = good.saturating_add(1);
        }
    }
    if ascii_units > 0 && total > 0 && good.saturating_mul(100) >= total.saturating_mul(80) {
        Some((good.saturating_add(ascii_units)) as u32)
    } else {
        None
    }
}

fn detect_utf16_nul_periodic(bytes: &[u8]) -> Option<DetectedEncoding> {
    let le = eval_utf16_nul_candidate(bytes, true);
    let be = eval_utf16_nul_candidate(bytes, false);
    match (le, be) {
        (Some(ls), Some(bs)) => {
            if ls >= bs {
                Some(DetectedEncoding::new(Encoding::Utf16Le, 90, false))
            } else {
                Some(DetectedEncoding::new(Encoding::Utf16Be, 90, false))
            }
        }
        (Some(_), None) => Some(DetectedEncoding::new(Encoding::Utf16Le, 90, false)),
        (None, Some(_)) => Some(DetectedEncoding::new(Encoding::Utf16Be, 90, false)),
        (None, None) => None,
    }
}

fn eval_japanese_utf16_pure(bytes: &[u8], little_endian: bool) -> Option<u32> {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut count = 0u32;
    for chunk in bytes.chunks_exact(2) {
        let [b0, b1] = *chunk else {
            return None;
        };
        let u = if little_endian {
            u16::from_le_bytes([b0, b1])
        } else {
            u16::from_be_bytes([b0, b1])
        };
        if (0xD800..=0xDFFF).contains(&u) || (0xE000..=0xF8FF).contains(&u) {
            return None;
        }
        let ch = char::from_u32(u as u32)?;
        if !is_allowed_control_or_text(ch) {
            return None;
        }
        let cp = ch as u32;
        let is_jp = (0x3000..=0x30FF).contains(&cp)
            || (0xFF01..=0xFF9F).contains(&cp)
            || encode_jis0208_kuten(ch, true).is_some();
        if !is_jp {
            return None;
        }
        count = count.saturating_add(1);
    }
    if count >= 2 {
        Some(count.saturating_mul(9))
    } else {
        None
    }
}

fn detect_japanese_utf16_no_nul(bytes: &[u8]) -> Option<(Encoding, u32)> {
    let le = eval_japanese_utf16_pure(bytes, true);
    let be = eval_japanese_utf16_pure(bytes, false);
    match (le, be) {
        (Some(ls), Some(bs)) => {
            if ls >= bs {
                Some((Encoding::Utf16Le, ls))
            } else {
                Some((Encoding::Utf16Be, bs))
            }
        }
        (Some(ls), None) => Some((Encoding::Utf16Le, ls)),
        (None, Some(bs)) => Some((Encoding::Utf16Be, bs)),
        (None, None) => None,
    }
}

fn score_shift_jis(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut cursor = 0usize;
    let mut score = 0u32;
    let mut units = 0u32;
    while let Some(&b1) = bytes.get(cursor) {
        if b1 <= 0x7F {
            score = score.saturating_add(1);
            units = units.saturating_add(1);
            cursor = cursor.saturating_add(1);
            continue;
        }
        if (0xA1..=0xDF).contains(&b1) {
            score = score.saturating_add(1);
            units = units.saturating_add(1);
            cursor = cursor.saturating_add(1);
            continue;
        }
        if (0x81..=0x9F).contains(&b1) || (0xE0..=0xFC).contains(&b1) {
            let b2 = *bytes.get(cursor.saturating_add(1))?;
            let ptr = sjis_pair_to_pointer(b1, b2)?;
            decode_cp932_pointer(ptr)?;
            let code = ((b1 as u16) << 8) | (b2 as u16);
            let pts = if (0x829F..=0x82F1).contains(&code) {
                10
            } else if (0x8340..=0x8396).contains(&code) && b2 != 0x7F {
                9
            } else if (0x8140..=0x81AC).contains(&code)
                || (0x824F..=0x829A).contains(&code)
                || (0x889F..=0x9872).contains(&code)
            {
                8
            } else if (8836..=10715).contains(&ptr) {
                1
            } else {
                4
            };
            score = score.saturating_add(pts);
            units = units.saturating_add(1);
            cursor = cursor.saturating_add(2);
            continue;
        }
        return None;
    }
    Some((score, units))
}

fn score_euc_jp(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut cursor = 0usize;
    let mut score = 0u32;
    let mut units = 0u32;
    while let Some(&b1) = bytes.get(cursor) {
        if b1 <= 0x7F {
            score = score.saturating_add(1);
            units = units.saturating_add(1);
            cursor = cursor.saturating_add(1);
            continue;
        }
        if b1 == 0x8E {
            let b2 = *bytes.get(cursor.saturating_add(1))?;
            if !(0xA1..=0xDF).contains(&b2) {
                return None;
            }
            score = score.saturating_add(9);
            units = units.saturating_add(1);
            cursor = cursor.saturating_add(2);
            continue;
        }
        if b1 == 0x8F {
            let b2 = *bytes.get(cursor.saturating_add(1))?;
            let b3 = *bytes.get(cursor.saturating_add(2))?;
            if !(0xA1..=0xFE).contains(&b2) || !(0xA1..=0xFE).contains(&b3) {
                return None;
            }
            decode_jis0212(b2 - 0xA0, b3 - 0xA0)?;
            score = score.saturating_add(4);
            units = units.saturating_add(1);
            cursor = cursor.saturating_add(3);
            continue;
        }
        if (0xA1..=0xFE).contains(&b1) {
            let b2 = *bytes.get(cursor.saturating_add(1))?;
            if !(0xA1..=0xFE).contains(&b2) {
                return None;
            }
            decode_jis0208(b1 - 0xA0, b2 - 0xA0)?;
            let code = ((b1 as u16) << 8) | (b2 as u16);
            let pts = if (0xA4A1..=0xA4F3).contains(&code) {
                10
            } else if (0xA5A1..=0xA5F6).contains(&code) {
                9
            } else if (0xA1A1..=0xA1FE).contains(&code)
                || (0xA3B0..=0xA3FA).contains(&code)
                || (0xB0A1..=0xCFE5).contains(&code)
            {
                8
            } else {
                4
            };
            score = score.saturating_add(pts);
            units = units.saturating_add(1);
            cursor = cursor.saturating_add(2);
            continue;
        }
        return None;
    }
    Some((score, units))
}

fn calc_jp_confidence(score: u32, units: u32) -> u8 {
    if units == 0 {
        return 75;
    }
    let avg = score.saturating_mul(10) / units;
    let base = 75u32.saturating_add(avg / 5);
    base.clamp(75, 95) as u8
}
