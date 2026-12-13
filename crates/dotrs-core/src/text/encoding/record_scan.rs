use super::japanese::IsoState;
use super::record::{EBCDIC_SI, EBCDIC_SO, TruncateScan, eof_err, inv_err, undef_err};
use super::tables::{
    decode_cp932_pointer, decode_ebcdic_dbcs, decode_ebcdic_sbcs, decode_jis0208, decode_jis0212,
    sjis_pair_to_pointer,
};
use super::{Encoding, EncodingError};

pub(super) fn scan_shift_jis(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<TruncateScan, EncodingError> {
    let enc = Encoding::ShiftJis;
    let mut cursor = 0usize;
    while cursor < max_bytes && cursor < bytes.len() {
        let b1 = *bytes.get(cursor).unwrap_or(&0);
        if b1 <= 0x7F || (0xA1..=0xDF).contains(&b1) {
            cursor = cursor.saturating_add(1);
            continue;
        }
        if (0x81..=0x9F).contains(&b1) || (0xE0..=0xFC).contains(&b1) {
            let Some(&b2) = bytes.get(cursor.saturating_add(1)) else {
                return Err(eof_err(
                    enc,
                    cursor,
                    1,
                    "Shift_JIS (CP932) 2 バイト文字の後続バイトが不足しています",
                ));
            };
            let Some(ptr) = sjis_pair_to_pointer(b1, b2) else {
                let bad_len = if b2 <= 0x7F { 1 } else { 2 };
                return Err(inv_err(
                    enc,
                    cursor,
                    bad_len,
                    "Shift_JIS (CP932) の 2 バイト目として不正なバイトです",
                ));
            };
            if decode_cp932_pointer(ptr).is_none() {
                return Err(undef_err(
                    enc,
                    cursor,
                    2,
                    "Shift_JIS (CP932) の未定義コード領域です",
                ));
            }
            if cursor.saturating_add(2) > max_bytes {
                break;
            }
            cursor = cursor.saturating_add(2);
            continue;
        }
        return Err(inv_err(
            enc,
            cursor,
            1,
            "Shift_JIS (CP932) の先行バイトとして不正なバイトです",
        ));
    }

    Ok(TruncateScan::plain(cursor))
}

pub(super) fn scan_euc_jp(bytes: &[u8], max_bytes: usize) -> Result<TruncateScan, EncodingError> {
    let enc = Encoding::EucJp;
    let mut cursor = 0usize;
    while cursor < max_bytes && cursor < bytes.len() {
        let b1 = *bytes.get(cursor).unwrap_or(&0);
        if b1 <= 0x7F {
            cursor = cursor.saturating_add(1);
            continue;
        }
        if b1 == 0x8E {
            let Some(&b2) = bytes.get(cursor.saturating_add(1)) else {
                return Err(eof_err(
                    enc,
                    cursor,
                    1,
                    "EUC-JP 半角カナ (0x8E) の後続バイトが不足しています",
                ));
            };
            if !(0xA1..=0xDF).contains(&b2) {
                let bad_len = if b2 <= 0x7F { 1 } else { 2 };
                return Err(inv_err(
                    enc,
                    cursor,
                    bad_len,
                    "EUC-JP 半角カナの後続バイトが不正です",
                ));
            }
            if cursor.saturating_add(2) > max_bytes {
                break;
            }
            cursor = cursor.saturating_add(2);
            continue;
        }
        if b1 == 0x8F {
            let Some(&b2) = bytes.get(cursor.saturating_add(1)) else {
                return Err(eof_err(
                    enc,
                    cursor,
                    1,
                    "EUC-JP 補助漢字 (0x8F) の後続バイトが不足しています",
                ));
            };
            if !(0xA1..=0xFE).contains(&b2) {
                let bad_len = if b2 <= 0x7F { 1 } else { 2 };
                return Err(inv_err(
                    enc,
                    cursor,
                    bad_len,
                    "EUC-JP 補助漢字の 2 バイト目が不正です",
                ));
            }
            let Some(&b3) = bytes.get(cursor.saturating_add(2)) else {
                return Err(eof_err(
                    enc,
                    cursor,
                    2,
                    "EUC-JP 補助漢字 (0x8F) の 3 バイト目が不足しています",
                ));
            };
            if !(0xA1..=0xFE).contains(&b3) {
                let bad_len = if b3 <= 0x7F { 2 } else { 3 };
                return Err(inv_err(
                    enc,
                    cursor,
                    bad_len,
                    "EUC-JP 補助漢字の 3 バイト目が不正です",
                ));
            }
            if decode_jis0212(b2 - 0xA0, b3 - 0xA0).is_none() {
                return Err(undef_err(
                    enc,
                    cursor,
                    3,
                    "EUC-JP (JIS X 0212) の未定義コード領域です",
                ));
            }
            if cursor.saturating_add(3) > max_bytes {
                break;
            }
            cursor = cursor.saturating_add(3);
            continue;
        }
        if (0xA1..=0xFE).contains(&b1) {
            let Some(&b2) = bytes.get(cursor.saturating_add(1)) else {
                return Err(eof_err(
                    enc,
                    cursor,
                    1,
                    "EUC-JP 2 バイト文字の後続バイトが不足しています",
                ));
            };
            if !(0xA1..=0xFE).contains(&b2) {
                let bad_len = if b2 <= 0x7F { 1 } else { 2 };
                return Err(inv_err(
                    enc,
                    cursor,
                    bad_len,
                    "EUC-JP 2 バイト目の範囲が不正です",
                ));
            }
            if decode_jis0208(b1 - 0xA0, b2 - 0xA0).is_none() {
                return Err(undef_err(
                    enc,
                    cursor,
                    2,
                    "EUC-JP (JIS X 0208) の未定義コード領域です",
                ));
            }
            if cursor.saturating_add(2) > max_bytes {
                break;
            }
            cursor = cursor.saturating_add(2);
            continue;
        }
        return Err(inv_err(
            enc,
            cursor,
            1,
            "EUC-JP の先行バイトとして不正なバイトです",
        ));
    }

    Ok(TruncateScan::plain(cursor))
}

pub(super) fn scan_iso2022_jp(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<TruncateScan, EncodingError> {
    let enc = Encoding::Iso2022Jp;
    let mut cursor = 0usize;
    let mut state = IsoState::Ascii;
    let mut last_ascii_pos = 0usize;
    let mut last_closable_pos: Option<usize> = None;

    while cursor < max_bytes && cursor < bytes.len() {
        let b1 = *bytes.get(cursor).unwrap_or(&0);
        if b1 >= 0x80 {
            return Err(inv_err(
                enc,
                cursor,
                1,
                "ISO-2022-JP では 0x80 以上のバイトは許可されていません",
            ));
        }
        if b1 == EBCDIC_SO || b1 == EBCDIC_SI {
            return Err(inv_err(
                enc,
                cursor,
                1,
                "ISO-2022-JP で SO/SI シフト制御文字は許可されていません",
            ));
        }
        if b1 == 0x1B {
            let Some(&b2) = bytes.get(cursor.saturating_add(1)) else {
                return Err(eof_err(
                    enc,
                    cursor,
                    1,
                    "ISO-2022-JP エスケープシーケンスが途中で終了しています",
                ));
            };
            if b2 != b'(' && b2 != b'$' {
                return Err(inv_err(
                    enc,
                    cursor,
                    1,
                    "ISO-2022-JP の不正なエスケープ開始バイトです",
                ));
            }
            let Some(&b3) = bytes.get(cursor.saturating_add(2)) else {
                return Err(eof_err(
                    enc,
                    cursor,
                    2,
                    "ISO-2022-JP エスケープシーケンスの終端バイトが不足しています",
                ));
            };
            let next_state = match (b2, b3) {
                (b'(', b'B') => Some(IsoState::Ascii),
                (b'(', b'J') => Some(IsoState::JisRoman),
                (b'(', b'I') => Some(IsoState::HalfKana),
                (b'$', b'@') | (b'$', b'B') => Some(IsoState::Jis0208),
                _ => None,
            };
            let Some(st) = next_state else {
                let bad_len = if b3 < 0x80 && b3 != 0x1B { 3 } else { 2 };
                return Err(inv_err(
                    enc,
                    cursor,
                    bad_len,
                    "ISO-2022-JP の未知または不正なエスケープシーケンスです",
                ));
            };
            if cursor.saturating_add(3) > max_bytes {
                break;
            }
            state = st;
            cursor = cursor.saturating_add(3);
            if state == IsoState::Ascii {
                last_ascii_pos = cursor;
                last_closable_pos = None;
            }
            continue;
        }

        match state {
            IsoState::Ascii => {
                cursor = cursor.saturating_add(1);
                last_ascii_pos = cursor;
            }
            IsoState::JisRoman => {
                cursor = cursor.saturating_add(1);
                if cursor.saturating_add(3) <= max_bytes {
                    last_closable_pos = Some(cursor);
                }
            }
            IsoState::HalfKana => {
                if !(0x21..=0x5F).contains(&b1) {
                    return Err(inv_err(
                        enc,
                        cursor,
                        1,
                        "ISO-2022-JP 半角カナ状態 (ESC ( I) の範囲外バイトです",
                    ));
                }
                cursor = cursor.saturating_add(1);
                if cursor.saturating_add(3) <= max_bytes {
                    last_closable_pos = Some(cursor);
                }
            }
            IsoState::Jis0208 => {
                if !(0x21..=0x7E).contains(&b1) {
                    return Err(inv_err(
                        enc,
                        cursor,
                        1,
                        "ISO-2022-JP 漢字状態 (ESC $ B) の 1 バイト目が範囲外です",
                    ));
                }
                let Some(&b2) = bytes.get(cursor.saturating_add(1)) else {
                    return Err(eof_err(
                        enc,
                        cursor,
                        1,
                        "ISO-2022-JP 2 バイト文字の後続バイトが不足しています",
                    ));
                };
                if !(0x21..=0x7E).contains(&b2) {
                    let bad_len = if b2 < 0x20 || b2 >= 0x80 { 1 } else { 2 };
                    return Err(inv_err(
                        enc,
                        cursor,
                        bad_len,
                        "ISO-2022-JP 漢字状態 (ESC $ B) の 2 バイト目が範囲外です",
                    ));
                }
                if decode_jis0208(b1 - 0x20, b2 - 0x20).is_none() {
                    return Err(undef_err(
                        enc,
                        cursor,
                        2,
                        "ISO-2022-JP (JIS X 0208) の未定義コード領域です",
                    ));
                }
                if cursor.saturating_add(2) > max_bytes {
                    break;
                }
                cursor = cursor.saturating_add(2);
                if cursor.saturating_add(3) <= max_bytes {
                    last_closable_pos = Some(cursor);
                }
            }
        }
    }

    Ok(TruncateScan {
        valid_len: last_ascii_pos,
        closable_end: last_closable_pos,
        closing_seq: b"\x1B(B",
    })
}

pub(super) fn scan_ebcdic(
    encoding: Encoding,
    is_cp939: bool,
    bytes: &[u8],
    max_bytes: usize,
) -> Result<TruncateScan, EncodingError> {
    let mut cursor = 0usize;
    let mut in_dbcs = false;
    let mut last_sbcs_pos = 0usize;
    let mut last_closable_pos: Option<usize> = None;

    while cursor < max_bytes && cursor < bytes.len() {
        let b1 = *bytes.get(cursor).unwrap_or(&0);
        if !in_dbcs {
            if b1 == EBCDIC_SO {
                in_dbcs = true;
                last_closable_pos = None;
                cursor = cursor.saturating_add(1);
                continue;
            }
            if b1 == EBCDIC_SI {
                return Err(inv_err(
                    encoding,
                    cursor,
                    1,
                    "EBCDIC シフト外で孤立した SI (0x0F) が検出されました",
                ));
            }
            if decode_ebcdic_sbcs(is_cp939, b1).is_none() {
                return Err(undef_err(
                    encoding,
                    cursor,
                    1,
                    "EBCDIC SBCS の未定義バイトです",
                ));
            }
            cursor = cursor.saturating_add(1);
            last_sbcs_pos = cursor;
            continue;
        }

        if b1 == EBCDIC_SI {
            in_dbcs = false;
            cursor = cursor.saturating_add(1);
            last_sbcs_pos = cursor;
            last_closable_pos = None;
            continue;
        }
        if b1 == EBCDIC_SO {
            return Err(inv_err(
                encoding,
                cursor,
                1,
                "EBCDIC DBCS シフト中に二重の SO (0x0E) が検出されました",
            ));
        }

        let Some(&b2) = bytes.get(cursor.saturating_add(1)) else {
            return Err(eof_err(
                encoding,
                cursor,
                1,
                "EBCDIC DBCS 2 バイト文字の後続バイトが不足しています",
            ));
        };
        if b2 == EBCDIC_SI {
            return Err(inv_err(
                encoding,
                cursor,
                1,
                "EBCDIC DBCS 2 バイト目の位置に SI (0x0F) が出現しました",
            ));
        }
        if b2 == EBCDIC_SO {
            return Err(inv_err(
                encoding,
                cursor,
                2,
                "EBCDIC DBCS 2 バイト目の位置に SO (0x0E) が出現しました",
            ));
        }
        if decode_ebcdic_dbcs(b1, b2).is_none() {
            return Err(undef_err(
                encoding,
                cursor,
                2,
                "EBCDIC DBCS (CCSID 300) の未定義コード領域です",
            ));
        }
        if cursor.saturating_add(2) > max_bytes {
            break;
        }
        cursor = cursor.saturating_add(2);
        if cursor.saturating_add(1) <= max_bytes {
            last_closable_pos = Some(cursor);
        }
    }

    if cursor == bytes.len() && in_dbcs {
        return Err(eof_err(
            encoding,
            bytes.len(),
            0,
            "EBCDIC DBCS シフト状態 (SO: 0x0E) が閉じられないまま終了しています",
        ));
    }

    Ok(TruncateScan {
        valid_len: last_sbcs_pos,
        closable_end: last_closable_pos,
        closing_seq: b"\x0F",
    })
}
