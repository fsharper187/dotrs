mod ebcdic_dbcs_dec;
mod ebcdic_dbcs_enc;
mod ebcdic_sbcs;
mod jis_dec;
mod jis_enc_hi;
mod jis_enc_lo;

use ebcdic_dbcs_dec::{EBCDIC_DBCS_DEC_BYTES, EBCDIC_DBCS_DEC_L1};
use ebcdic_dbcs_enc::{EBCDIC_DBCS_ENC_BYTES, EBCDIC_DBCS_ENC_L1};
use ebcdic_sbcs::{
    CP290_DEC, CP290_ENC_L1, CP290_ENC_PAGES, CP1027_DEC, CP1027_ENC_L1, CP1027_ENC_PAGES,
};

use jis_dec::{
    CP932_IBM_EXT_DEC, CP932_NEC_IBM_DEC, CP932_NEC_ROW13_DEC, JIS0208_DEC, JIS0212_DEC_ROWS,
    JIS0212_ROW_L1,
};
use jis_enc_hi::JIS_ENC_HI_PAGES;
use jis_enc_lo::{JIS_ENC_L1, JIS_ENC_LO_COUNT, JIS_ENC_LO_PAGES};

const FLAG_JIS0208: u16 = 0x4000;
const PTR_MASK: u16 = 0x3FFF;

/// 7 組の記号揺れ対象: `(JIS 標準文字, CP932/Windows-31J 文字, JIS X 0208 ポインタ)`
pub(super) const COMPAT_SYMBOL_PAIRS: [(char, char, usize); 7] = [
    ('\u{2014}', '\u{2015}', 28),  // 1区29点 (0x815C): ダッシュ / ホリゾンタルバー
    ('\u{301C}', '\u{FF5E}', 32),  // 1区33点 (0x8160): 波ダッシュ / 全角チルダ
    ('\u{2016}', '\u{2225}', 33),  // 1区34点 (0x8161): 平行記号
    ('\u{2212}', '\u{FF0D}', 60),  // 1区61点 (0x817C): 負号 / 全角ハイフンマイナス
    ('\u{00A2}', '\u{FFE0}', 80),  // 1区81点 (0x8191): セント記号
    ('\u{00A3}', '\u{FFE1}', 81),  // 1区82点 (0x8192): ポンド記号
    ('\u{00AC}', '\u{FFE2}', 137), // 2区44点 (0x81CA): 否定記号
];

/// Shift_JIS 2 バイト組 `(b1, b2)` を 0-based WHATWG ポインタへ変換します。
pub(super) const fn sjis_pair_to_pointer(b1: u8, b2: u8) -> Option<usize> {
    let row_pair = match b1 {
        0x81..=0x9F => (b1 - 0x81) as usize,
        0xE0..=0xFC => (b1 - 0xE0 + 31) as usize,
        _ => return None,
    };
    let t = match b2 {
        0x40..=0x7E => (b2 - 0x40) as usize,
        0x80..=0xFC => (b2 - 0x41) as usize,
        _ => return None,
    };
    Some(row_pair * 188 + t)
}

/// 0-based WHATWG ポインタを Shift_JIS 2 バイト組 `(b1, b2)` へ変換します。
pub(super) const fn pointer_to_sjis_pair(pointer: usize) -> Option<(u8, u8)> {
    if pointer >= 11280 {
        return None;
    }
    let row_pair = pointer / 188;
    let t = pointer % 188;
    let b1 = if row_pair < 31 {
        (0x81 + row_pair) as u8
    } else {
        (0xE0 + row_pair - 31) as u8
    };
    let b2 = if t < 63 {
        (0x40 + t) as u8
    } else {
        (0x41 + t) as u8
    };
    Some((b1, b2))
}

/// JIS X 0208 の 1-based `(ku, ten)` を Unicode 文字へデコードします。
pub(super) fn decode_jis0208(ku: u8, ten: u8) -> Option<char> {
    if !(1..=94).contains(&ku) || !(1..=94).contains(&ten) {
        return None;
    }
    let idx = ((ku - 1) as usize) * 94 + ((ten - 1) as usize);
    let code = JIS0208_DEC.get(idx).copied().unwrap_or(0);
    if code == 0 {
        None
    } else {
        char::from_u32(code as u32)
    }
}

/// CP932 0-based ポインタを Unicode 文字へデコードします（外字 PUA `8836..=10715` 含む）。
pub(super) fn decode_cp932_pointer(pointer: usize) -> Option<char> {
    if (8836..=10715).contains(&pointer) {
        let offset = (pointer - 8836) as u32;
        return char::from_u32(0xE000u32.saturating_add(offset));
    }
    let code = if (1128..=1221).contains(&pointer) {
        CP932_NEC_ROW13_DEC
            .get(pointer - 1128)
            .copied()
            .unwrap_or(0)
    } else if (8272..=8647).contains(&pointer) {
        CP932_NEC_IBM_DEC.get(pointer - 8272).copied().unwrap_or(0)
    } else if (10716..=11103).contains(&pointer) {
        CP932_IBM_EXT_DEC
            .get(pointer - 10716)
            .copied()
            .unwrap_or(0)
    } else if pointer < 8836 {
        JIS0208_DEC.get(pointer).copied().unwrap_or(0)
    } else {
        0
    };
    if code == 0 {
        None
    } else {
        char::from_u32(code as u32)
    }
}

/// JIS X 0212 補助漢字の 1-based `(ku, ten)` を Unicode 文字へデコードします。
pub(super) fn decode_jis0212(ku: u8, ten: u8) -> Option<char> {
    if !(1..=94).contains(&ku) || !(1..=94).contains(&ten) {
        return None;
    }
    let row_id = JIS0212_ROW_L1.get((ku - 1) as usize).copied().unwrap_or(0);
    if row_id == 0 {
        return None;
    }
    let row = JIS0212_DEC_ROWS.get((row_id - 1) as usize)?;
    let code = row.get((ten - 1) as usize).copied().unwrap_or(0);
    if code == 0 {
        None
    } else {
        char::from_u32(code as u32)
    }
}

fn lookup_compat_symbol_pointer(
    ch: char,
    is_cp932: bool,
    accept_compat: bool,
) -> Option<Option<usize>> {
    for &(jis_ch, cp932_ch, ptr) in &COMPAT_SYMBOL_PAIRS {
        if ch == jis_ch {
            return Some(if !is_cp932 || accept_compat {
                Some(ptr)
            } else {
                None
            });
        }
        if ch == cp932_ch {
            return Some(if is_cp932 || accept_compat {
                Some(ptr)
            } else {
                None
            });
        }
    }
    None
}

fn lookup_enc_entry(ch: char) -> u16 {
    let cp = ch as u32;
    if cp > 0xFFFF {
        return 0;
    }
    let hi = ((cp >> 8) & 0xFF) as usize;
    let lo = (cp & 0xFF) as usize;
    let page_id = JIS_ENC_L1.get(hi).copied().unwrap_or(0) as usize;
    if page_id == 0 {
        return 0;
    }
    let page = if page_id <= JIS_ENC_LO_COUNT {
        JIS_ENC_LO_PAGES.get(page_id - 1)
    } else {
        JIS_ENC_HI_PAGES.get(page_id - 1 - JIS_ENC_LO_COUNT)
    };
    page.and_then(|p| p.get(lo).copied()).unwrap_or(0)
}

/// Unicode 文字を CP932 2 バイト組 `(b1, b2)` へエンコードします（ASCII・半角カナ・PUA 除く）。
pub(super) fn encode_cp932_dbcs(ch: char, accept_compat: bool) -> Option<(u8, u8)> {
    if let Some(res) = lookup_compat_symbol_pointer(ch, true, accept_compat) {
        return res.and_then(pointer_to_sjis_pair);
    }
    let entry = lookup_enc_entry(ch);
    if entry == 0 {
        return None;
    }
    let pointer = ((entry & PTR_MASK) as usize).checked_sub(1)?;
    pointer_to_sjis_pair(pointer)
}

/// Unicode 文字を JIS X 0208 1-based `(ku, ten)` へエンコードします（CP932 専用拡張は除外）。
pub(super) fn encode_jis0208_kuten(ch: char, accept_compat: bool) -> Option<(u8, u8)> {
    if let Some(res) = lookup_compat_symbol_pointer(ch, false, accept_compat) {
        return res.and_then(|ptr| {
            if ptr < 8836 {
                Some((((ptr / 94) + 1) as u8, ((ptr % 94) + 1) as u8))
            } else {
                None
            }
        });
    }
    let entry = lookup_enc_entry(ch);
    if (entry & FLAG_JIS0208) == 0 {
        return None;
    }
    let pointer = ((entry & PTR_MASK) as usize).checked_sub(1)?;
    if pointer >= 8836 {
        return None;
    }
    Some((((pointer / 94) + 1) as u8, ((pointer % 94) + 1) as u8))
}

const EBCDIC_SBCS_UNDEF: u16 = 0xFFFF;
const EBCDIC_SBCS_FLAG_RT: u16 = 0x0100;
const EBCDIC_SBCS_FLAG_FB: u16 = 0x0200;

/// 7 組の互換記号ペアについて反対側の文字を返します。
pub(super) fn compat_symbol_partner(ch: char) -> Option<char> {
    for &(jis_ch, cp932_ch, _) in &COMPAT_SYMBOL_PAIRS {
        if ch == jis_ch {
            return Some(cp932_ch);
        }
        if ch == cp932_ch {
            return Some(jis_ch);
        }
    }
    None
}

/// EBCDIC SBCS (CP290 / CP1027) 1 バイトを Unicode 文字へデコードします。
pub(super) fn decode_ebcdic_sbcs(is_cp939: bool, b: u8) -> Option<char> {
    let table = if is_cp939 { &CP1027_DEC } else { &CP290_DEC };
    let code = table.get(b as usize).copied().unwrap_or(EBCDIC_SBCS_UNDEF);
    if code == EBCDIC_SBCS_UNDEF {
        None
    } else {
        char::from_u32(code as u32)
    }
}

/// Unicode 文字を EBCDIC SBCS (CP290 / CP1027) 1 バイトへエンコードします。
pub(super) fn encode_ebcdic_sbcs(is_cp939: bool, ch: char, accept_fallback: bool) -> Option<u8> {
    let cp = ch as u32;
    if cp > 0xFFFF {
        return None;
    }
    let hi = ((cp >> 8) & 0xFF) as usize;
    let lo = (cp & 0xFF) as usize;
    let (l1, pages): (&[u8; 256], &[[u16; 256]]) = if is_cp939 {
        (&CP1027_ENC_L1, &CP1027_ENC_PAGES)
    } else {
        (&CP290_ENC_L1, &CP290_ENC_PAGES)
    };
    let page_id = l1.get(hi).copied().unwrap_or(0) as usize;
    if page_id == 0 {
        return None;
    }
    let entry = pages
        .get(page_id - 1)
        .and_then(|p| p.get(lo).copied())
        .unwrap_or(0);
    if entry == 0 {
        return None;
    }
    if (entry & EBCDIC_SBCS_FLAG_RT) != 0
        || (accept_fallback && (entry & EBCDIC_SBCS_FLAG_FB) != 0)
    {
        Some((entry & 0xFF) as u8)
    } else {
        None
    }
}

/// CCSID 300 DBCS 2 バイト組 `(b1, b2)` を Unicode 文字へデコードします。
pub(super) fn decode_ebcdic_dbcs(b1: u8, b2: u8) -> Option<char> {
    if b1 == 0x40 && b2 == 0x40 {
        return Some('\u{3000}');
    }
    if !(0x41..=0xFE).contains(&b1) || !(0x41..=0xFE).contains(&b2) {
        return None;
    }
    let row_id = EBCDIC_DBCS_DEC_L1.get(b1 as usize).copied().unwrap_or(0) as usize;
    if row_id == 0 {
        return None;
    }
    let offset = ((row_id - 1) * 190 + ((b2 - 0x41) as usize)) * 2;
    let lo = EBCDIC_DBCS_DEC_BYTES.get(offset).copied()?;
    let hi = EBCDIC_DBCS_DEC_BYTES.get(offset + 1).copied()?;
    let code = u16::from_le_bytes([lo, hi]);
    if code == 0 {
        None
    } else {
        char::from_u32(code as u32)
    }
}

/// Unicode 文字を CCSID 300 DBCS 2 バイト組 `(b1, b2)` へエンコードします。
pub(super) fn encode_ebcdic_dbcs(ch: char, accept_fallback: bool) -> Option<(u8, u8)> {
    let cp = ch as u32;
    if cp > 0xFFFF {
        return None;
    }
    let hi = ((cp >> 8) & 0xFF) as usize;
    let lo = (cp & 0xFF) as usize;
    let page_id = EBCDIC_DBCS_ENC_L1.get(hi).copied().unwrap_or(0) as usize;
    if page_id == 0 {
        return None;
    }
    let offset = ((page_id - 1) * 256 + lo) * 2;
    let b1 = EBCDIC_DBCS_ENC_BYTES.get(offset).copied()?;
    let b2 = EBCDIC_DBCS_ENC_BYTES.get(offset + 1).copied()?;
    if b1 == 0 {
        return None;
    }
    if !accept_fallback && decode_ebcdic_dbcs(b1, b2) != Some(ch) {
        return None;
    }
    Some((b1, b2))
}
