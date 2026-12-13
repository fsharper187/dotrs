use alloc::vec::Vec;

use super::japanese::IsoState;
use super::tables::{
    decode_cp932_pointer, decode_ebcdic_dbcs, decode_ebcdic_sbcs, decode_jis0208, decode_jis0212,
    sjis_pair_to_pointer,
};
use super::{Encoding, EncodingError, EncodingErrorKind};

const EBCDIC_SO: u8 = 0x0E;
const EBCDIC_SI: u8 = 0x0F;

/// 固定長フィールドのパディング配置方向
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PadDirection {
    /// 左詰め・右（末尾）パディング（文字列項目の標準）
    #[default]
    Right,
    /// 右詰め・左（先頭）パディング（数値・コード項目の標準）
    Left,
}

/// 固定長フィールドのパディング文字種別
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FieldPad {
    /// 半角空白（ASCII/UTF/JIS 系は `0x20`、EBCDIC `Cp930`/`Cp939` は `0x40`、UTF-16/32 は各エンディアン 2B/4B）
    #[default]
    Space,
    /// 全角空白 `U+3000`（残り 1 バイト端数など文字単位が収まらない場合は半角空白で安全補完）
    FullwidthSpace,
    /// 半角ゼロ `'0'`（ASCII/UTF/JIS 系は `0x30`、EBCDIC は `0xF0`）
    Zero,
    /// 任意の 1 バイト SBCS パディング値
    CustomSbcs(u8),
}

struct TruncateScan {
    valid_len: usize,
    closable_end: Option<usize>,
    closing_seq: &'static [u8],
}

impl TruncateScan {
    #[inline]
    const fn plain(valid_len: usize) -> Self {
        Self {
            valid_len,
            closable_end: None,
            closing_seq: b"",
        }
    }
}

#[inline]
const fn inv_err(
    encoding: Encoding,
    offset: usize,
    length: usize,
    msg: &'static str,
) -> EncodingError {
    EncodingError::new(
        EncodingErrorKind::InvalidByteSequence,
        encoding,
        offset,
        length,
        msg,
    )
}

#[inline]
const fn eof_err(
    encoding: Encoding,
    offset: usize,
    length: usize,
    msg: &'static str,
) -> EncodingError {
    EncodingError::new(
        EncodingErrorKind::UnexpectedEof,
        encoding,
        offset,
        length,
        msg,
    )
}

#[inline]
const fn undef_err(
    encoding: Encoding,
    offset: usize,
    length: usize,
    msg: &'static str,
) -> EncodingError {
    EncodingError::new(
        EncodingErrorKind::UndefinedCode,
        encoding,
        offset,
        length,
        msg,
    )
}

impl Encoding {
    /// 既にエンコード済みのバイト列から、`max_bytes` 以内で文字境界・シフト整合性を保った
    /// 最大の「そのまま切り取れるバイト長」を返します。
    pub fn valid_truncate_len(
        &self,
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<usize, EncodingError> {
        Ok(scan_truncate(*self, bytes, max_bytes)?.valid_len)
    }

    /// 既にエンコード済みのバイト列を `max_bytes` 以内で安全に切り詰め、
    /// `Cp930`/`Cp939` の `SI (0x0F)` や `Iso2022Jp` の `ESC ( B` が必要な場合は自動付与して返します。
    pub fn truncate_encoded_bytes(
        &self,
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<Vec<u8>, EncodingError> {
        let scan = scan_truncate(*self, bytes, max_bytes)?;
        if let Some(end) = scan.closable_end
            && end > scan.valid_len
        {
            let slice = bytes.get(..end).unwrap_or(&[]);
            let mut out = Vec::with_capacity(slice.len().saturating_add(scan.closing_seq.len()));
            out.extend_from_slice(slice);
            out.extend_from_slice(scan.closing_seq);
            return Ok(out);
        }
        Ok(Vec::from(bytes.get(..scan.valid_len).unwrap_or(&[])))
    }

    /// 文字列をエンコードし、`byte_len` を超える場合は文字境界・SO/SI を壊さず切り詰め、
    /// 不足する場合は指定方向へパディングして厳密に `byte_len` バイトのレコードを生成します（Strict）。
    pub fn encode_fixed_field(
        &self,
        text: &str,
        byte_len: usize,
        direction: PadDirection,
        pad: FieldPad,
    ) -> Result<Vec<u8>, EncodingError> {
        check_fixed_alignment(*self, byte_len)?;
        let encoded = self.encode(text)?;
        let body = if encoded.len() > byte_len {
            self.truncate_encoded_bytes(&encoded, byte_len)?
        } else {
            encoded
        };
        let rem = byte_len.saturating_sub(body.len());
        let mut pad_bytes = Vec::with_capacity(rem);
        build_pad_bytes(*self, rem, pad, true, &mut pad_bytes)?;
        Ok(combine_fixed_field(
            *self, &body, &pad_bytes, direction, byte_len,
        ))
    }

    /// `encode_fixed_field` の Lossy 版（マッピング不可文字は代替文字へフォールバック）。
    pub fn encode_fixed_field_lossy(
        &self,
        text: &str,
        byte_len: usize,
        direction: PadDirection,
        pad: FieldPad,
    ) -> Vec<u8> {
        let aligned_len = byte_len & !fixed_unit_size(*self).saturating_sub(1);
        let encoded = self.encode_lossy(text);
        let body = if encoded.len() > aligned_len {
            self.truncate_encoded_bytes(&encoded, aligned_len)
                .unwrap_or_default()
        } else {
            encoded
        };
        let rem = aligned_len.saturating_sub(body.len());
        let mut pad_bytes = Vec::with_capacity(rem);
        let _ = build_pad_bytes(*self, rem, pad, false, &mut pad_bytes);
        let mut out = combine_fixed_field(*self, &body, &pad_bytes, direction, byte_len);
        while out.len() < byte_len {
            out.push(0x00);
        }
        out
    }
}

fn fixed_unit_size(encoding: Encoding) -> usize {
    match encoding {
        Encoding::Utf16Le | Encoding::Utf16Be => 2,
        Encoding::Utf32Le | Encoding::Utf32Be => 4,
        _ => 1,
    }
}

fn check_fixed_alignment(encoding: Encoding, byte_len: usize) -> Result<(), EncodingError> {
    let unit = fixed_unit_size(encoding);
    if unit > 1 && !byte_len.is_multiple_of(unit) {
        return Err(EncodingError::new(
            EncodingErrorKind::InvalidConfiguration,
            encoding,
            0,
            byte_len,
            "UTF-16 / UTF-32 の固定長バイト数は文字単位 (2 または 4 の倍数) で指定してください",
        ));
    }
    Ok(())
}

fn combine_fixed_field(
    encoding: Encoding,
    body: &[u8],
    pad_bytes: &[u8],
    direction: PadDirection,
    total_cap: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(total_cap);
    match direction {
        PadDirection::Right => {
            out.extend_from_slice(body);
            out.extend_from_slice(pad_bytes);
        }
        PadDirection::Left => {
            if encoding == Encoding::Utf8Bom && body.starts_with(b"\xEF\xBB\xBF") {
                out.extend_from_slice(b"\xEF\xBB\xBF");
                out.extend_from_slice(pad_bytes);
                out.extend_from_slice(body.get(3..).unwrap_or(&[]));
            } else {
                out.extend_from_slice(pad_bytes);
                out.extend_from_slice(body);
            }
        }
    }
    out
}

fn scan_truncate(
    encoding: Encoding,
    bytes: &[u8],
    max_bytes: usize,
) -> Result<TruncateScan, EncodingError> {
    match encoding {
        Encoding::Utf8 | Encoding::Utf8Bom => scan_utf8(encoding, bytes, max_bytes),
        Encoding::Utf16Le => scan_utf16(encoding, bytes, max_bytes, true),
        Encoding::Utf16Be => scan_utf16(encoding, bytes, max_bytes, false),
        Encoding::Utf32Le => scan_utf32(encoding, bytes, max_bytes, true),
        Encoding::Utf32Be => scan_utf32(encoding, bytes, max_bytes, false),
        Encoding::Ascii => scan_ascii(encoding, bytes, max_bytes),
        Encoding::Latin1 => Ok(TruncateScan::plain(max_bytes.min(bytes.len()))),
        Encoding::ShiftJis => scan_shift_jis(bytes, max_bytes),
        Encoding::EucJp => scan_euc_jp(bytes, max_bytes),
        Encoding::Iso2022Jp => scan_iso2022_jp(bytes, max_bytes),
        Encoding::Cp930 => scan_ebcdic(Encoding::Cp930, false, bytes, max_bytes),
        Encoding::Cp939 => scan_ebcdic(Encoding::Cp939, true, bytes, max_bytes),
    }
}

fn scan_ascii(
    encoding: Encoding,
    bytes: &[u8],
    max_bytes: usize,
) -> Result<TruncateScan, EncodingError> {
    let limit = max_bytes.min(bytes.len());
    for (idx, &b) in bytes.get(..limit).unwrap_or(&[]).iter().enumerate() {
        if b > 0x7F {
            return Err(inv_err(
                encoding,
                idx,
                1,
                "ASCII 範囲外のバイトが含まれています",
            ));
        }
    }
    Ok(TruncateScan::plain(limit))
}

fn scan_utf8(
    encoding: Encoding,
    bytes: &[u8],
    max_bytes: usize,
) -> Result<TruncateScan, EncodingError> {
    let valid_prefix = match core::str::from_utf8(bytes) {
        Ok(_) => bytes,
        Err(err) => {
            let valid_len = err.valid_up_to();
            if valid_len < max_bytes || max_bytes >= bytes.len() {
                return match err.error_len() {
                    Some(len) => Err(inv_err(
                        encoding,
                        valid_len,
                        len,
                        "不正な UTF-8 バイト列が含まれています",
                    )),
                    None => Err(eof_err(
                        encoding,
                        valid_len,
                        bytes.len().saturating_sub(valid_len),
                        "UTF-8 バイト列が途中で終了しています",
                    )),
                };
            }
            bytes.get(..valid_len).unwrap_or(&[])
        }
    };

    let has_bom = encoding == Encoding::Utf8Bom && valid_prefix.starts_with(b"\xEF\xBB\xBF");
    if has_bom && max_bytes < 3 {
        return Ok(TruncateScan::plain(0));
    }
    if max_bytes >= valid_prefix.len() {
        return Ok(TruncateScan::plain(valid_prefix.len()));
    }

    let mut pos = max_bytes;
    while pos > 0 && valid_prefix.get(pos).is_some_and(|&b| (b & 0xC0) == 0x80) {
        pos = pos.saturating_sub(1);
    }
    if has_bom && pos < 3 {
        pos = 0;
    }
    Ok(TruncateScan::plain(pos))
}

fn read_u16(bytes: &[u8], pos: usize, little_endian: bool) -> Option<u16> {
    let b0 = *bytes.get(pos)?;
    let b1 = *bytes.get(pos.saturating_add(1))?;
    Some(if little_endian {
        u16::from_le_bytes([b0, b1])
    } else {
        u16::from_be_bytes([b0, b1])
    })
}

fn scan_utf16(
    encoding: Encoding,
    bytes: &[u8],
    max_bytes: usize,
    little_endian: bool,
) -> Result<TruncateScan, EncodingError> {
    let even_max = max_bytes & !1usize;
    let mut cursor = 0usize;
    while cursor < even_max && cursor < bytes.len() {
        let rem = bytes.len().saturating_sub(cursor);
        if rem == 1 {
            return Err(eof_err(
                encoding,
                cursor,
                1,
                "UTF-16 バイト列が 1 バイト不足して終了しています",
            ));
        }
        let u1 = read_u16(bytes, cursor, little_endian).unwrap_or(0);
        if (0xD800..=0xDBFF).contains(&u1) {
            if rem == 2 {
                return Err(eof_err(
                    encoding,
                    cursor,
                    2,
                    "UTF-16 上位サロゲートの後続が不足しています",
                ));
            }
            if rem == 3 {
                return Err(inv_err(
                    encoding,
                    cursor,
                    2,
                    "UTF-16 孤立した上位サロゲートが含まれています",
                ));
            }
            let u2 = read_u16(bytes, cursor.saturating_add(2), little_endian).unwrap_or(0);
            if !(0xDC00..=0xDFFF).contains(&u2) {
                return Err(inv_err(
                    encoding,
                    cursor,
                    2,
                    "UTF-16 孤立した上位サロゲートが含まれています",
                ));
            }
            if cursor.saturating_add(4) > even_max {
                break;
            }
            cursor = cursor.saturating_add(4);
        } else if (0xDC00..=0xDFFF).contains(&u1) {
            return Err(inv_err(
                encoding,
                cursor,
                2,
                "UTF-16 孤立した下位サロゲートが含まれています",
            ));
        } else {
            cursor = cursor.saturating_add(2);
        }
    }

    if cursor == bytes.len().saturating_sub(1) && cursor < even_max {
        return Err(eof_err(
            encoding,
            cursor,
            1,
            "UTF-16 バイト列が 1 バイト不足して終了しています",
        ));
    }

    Ok(TruncateScan::plain(cursor))
}

fn scan_utf32(
    encoding: Encoding,
    bytes: &[u8],
    max_bytes: usize,
    little_endian: bool,
) -> Result<TruncateScan, EncodingError> {
    let aligned_max = max_bytes & !3usize;
    let mut cursor = 0usize;
    while cursor < aligned_max && cursor < bytes.len() {
        let rem = bytes.len().saturating_sub(cursor);
        if rem < 4 {
            return Err(eof_err(
                encoding,
                cursor,
                rem,
                "UTF-32 バイト列が 4 バイト境界で終了していません",
            ));
        }
        let next = cursor.saturating_add(4);
        let slice = bytes.get(cursor..next).unwrap_or(&[]);
        let cp = if let [b0, b1, b2, b3] = *slice {
            if little_endian {
                u32::from_le_bytes([b0, b1, b2, b3])
            } else {
                u32::from_be_bytes([b0, b1, b2, b3])
            }
        } else {
            u32::MAX
        };
        if char::from_u32(cp).is_none() {
            return Err(inv_err(
                encoding,
                cursor,
                4,
                "UTF-32 スカラー値が有効範囲外またはサロゲートです",
            ));
        }
        cursor = next;
    }

    let rem = bytes.len().saturating_sub(cursor);
    if rem > 0 && rem < 4 && cursor < aligned_max {
        return Err(eof_err(
            encoding,
            cursor,
            rem,
            "UTF-32 バイト列が 4 バイト境界で終了していません",
        ));
    }

    Ok(TruncateScan::plain(cursor))
}

fn scan_shift_jis(bytes: &[u8], max_bytes: usize) -> Result<TruncateScan, EncodingError> {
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

fn scan_euc_jp(bytes: &[u8], max_bytes: usize) -> Result<TruncateScan, EncodingError> {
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

fn scan_iso2022_jp(bytes: &[u8], max_bytes: usize) -> Result<TruncateScan, EncodingError> {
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
        if b1 == 0x0E || b1 == 0x0F {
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

fn scan_ebcdic(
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

fn push_repeated_unit(out: &mut Vec<u8>, unit: &[u8], count: usize) {
    for _ in 0..count {
        out.extend_from_slice(unit);
    }
}

fn push_ascii_unit_pad(encoding: Encoding, ch_byte: u8, rem: usize, out: &mut Vec<u8>) {
    match encoding {
        Encoding::Utf16Le => push_repeated_unit(out, &[ch_byte, 0x00], rem / 2),
        Encoding::Utf16Be => push_repeated_unit(out, &[0x00, ch_byte], rem / 2),
        Encoding::Utf32Le => push_repeated_unit(out, &[ch_byte, 0x00, 0x00, 0x00], rem / 4),
        Encoding::Utf32Be => push_repeated_unit(out, &[0x00, 0x00, 0x00, ch_byte], rem / 4),
        _ => out.resize(out.len().saturating_add(rem), ch_byte),
    }
}

fn push_space_pad(encoding: Encoding, rem: usize, out: &mut Vec<u8>) {
    if encoding.is_ebcdic() {
        out.resize(out.len().saturating_add(rem), 0x40);
    } else {
        push_ascii_unit_pad(encoding, 0x20, rem, out);
    }
}

fn is_valid_custom_sbcs(encoding: Encoding, b: u8) -> bool {
    match encoding {
        Encoding::Utf8 | Encoding::Utf8Bom | Encoding::Ascii | Encoding::EucJp => b <= 0x7F,
        Encoding::ShiftJis => b <= 0x7F || (0xA1..=0xDF).contains(&b),
        Encoding::Iso2022Jp => b <= 0x7F && b != EBCDIC_SO && b != EBCDIC_SI && b != 0x1B,
        Encoding::Cp930 | Encoding::Cp939 => b != EBCDIC_SO && b != EBCDIC_SI,
        Encoding::Latin1
        | Encoding::Utf16Le
        | Encoding::Utf16Be
        | Encoding::Utf32Le
        | Encoding::Utf32Be => true,
    }
}

fn build_pad_bytes(
    encoding: Encoding,
    rem: usize,
    pad: FieldPad,
    strict: bool,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    if rem == 0 {
        return Ok(());
    }
    match pad {
        FieldPad::Space => push_space_pad(encoding, rem, out),
        FieldPad::Zero => {
            if encoding.is_ebcdic() {
                out.resize(out.len().saturating_add(rem), 0xF0);
            } else {
                push_ascii_unit_pad(encoding, 0x30, rem, out);
            }
        }
        FieldPad::FullwidthSpace => match encoding {
            Encoding::Ascii | Encoding::Latin1 => {
                if strict {
                    return Err(EncodingError::new(
                        EncodingErrorKind::UnmappableChar('\u{3000}'),
                        encoding,
                        0,
                        3,
                        "指定されたエンコーディングでは全角空白 (U+3000) をパディングに使用できません",
                    ));
                }
                push_space_pad(encoding, rem, out);
            }
            Encoding::Utf8 | Encoding::Utf8Bom => {
                push_repeated_unit(out, &[0xE3, 0x80, 0x80], rem / 3);
                push_space_pad(encoding, rem % 3, out);
            }
            Encoding::ShiftJis => {
                push_repeated_unit(out, &[0x81, 0x40], rem / 2);
                push_space_pad(encoding, rem % 2, out);
            }
            Encoding::EucJp => {
                push_repeated_unit(out, &[0xA1, 0xA1], rem / 2);
                push_space_pad(encoding, rem % 2, out);
            }
            Encoding::Cp930 | Encoding::Cp939 => {
                if rem < 4 {
                    push_space_pad(encoding, rem, out);
                } else {
                    let pairs = rem.saturating_sub(2) / 2;
                    let tail = rem.saturating_sub(2) % 2;
                    out.push(EBCDIC_SO);
                    push_repeated_unit(out, &[0x40, 0x40], pairs);
                    out.push(EBCDIC_SI);
                    push_space_pad(encoding, tail, out);
                }
            }
            Encoding::Iso2022Jp => {
                if rem < 8 {
                    push_space_pad(encoding, rem, out);
                } else {
                    let pairs = rem.saturating_sub(6) / 2;
                    let tail = rem.saturating_sub(6) % 2;
                    out.extend_from_slice(b"\x1B$B");
                    push_repeated_unit(out, &[0x21, 0x21], pairs);
                    out.extend_from_slice(b"\x1B(B");
                    push_space_pad(encoding, tail, out);
                }
            }
            Encoding::Utf16Le => push_repeated_unit(out, &[0x00, 0x30], rem / 2),
            Encoding::Utf16Be => push_repeated_unit(out, &[0x30, 0x00], rem / 2),
            Encoding::Utf32Le => push_repeated_unit(out, &[0x00, 0x30, 0x00, 0x00], rem / 4),
            Encoding::Utf32Be => push_repeated_unit(out, &[0x00, 0x00, 0x30, 0x00], rem / 4),
        },
        FieldPad::CustomSbcs(b) => {
            if !is_valid_custom_sbcs(encoding, b) {
                if strict {
                    return Err(EncodingError::new(
                        EncodingErrorKind::InvalidConfiguration,
                        encoding,
                        0,
                        1,
                        "指定された CustomSbcs パディングバイトはこのエンコーディングで不正です",
                    ));
                }
                push_space_pad(encoding, rem, out);
            } else {
                push_ascii_unit_pad(encoding, b, rem, out);
            }
        }
    }
    Ok(())
}
