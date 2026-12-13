use crate::io::IoResult;

use super::Encoding;
use super::ebcdic::apply_ebcdic_glyph_style;
use super::japanese::{IsoState, apply_decode_glyph_style};
use super::stream::{EBCDIC_SI, EBCDIC_SO, RawStreamDecoder};
use super::tables::{
    decode_cp932_pointer, decode_ebcdic_dbcs, decode_ebcdic_sbcs, decode_jis0208, decode_jis0212,
    sjis_pair_to_pointer,
};

impl RawStreamDecoder {
    pub(super) fn decode_utf8_chunk(
        &mut self,
        data: &[u8],
        mut cursor: usize,
        is_eof: bool,
    ) -> IoResult<()> {
        while let Some(rest) = data.get(cursor..) {
            if rest.is_empty() {
                break;
            }
            match core::str::from_utf8(rest) {
                Ok(valid) => {
                    self.out_buf.extend_from_slice(valid.as_bytes());
                    break;
                }
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if valid_len > 0
                        && let Some(vb) = rest.get(..valid_len)
                    {
                        self.out_buf.extend_from_slice(vb);
                    }
                    cursor = cursor.saturating_add(valid_len);
                    match err.error_len() {
                        Some(bad_len) => {
                            self.fail_or_replace("不正な UTF-8 バイト列が含まれています")?;
                            cursor = cursor.saturating_add(bad_len);
                        }
                        None => {
                            if !is_eof {
                                return self.save_pending(data.get(cursor..).unwrap_or(&[]));
                            }
                            self.fail_or_replace("UTF-8 バイト列が途中で終了しています")?;
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn decode_utf16_chunk(
        &mut self,
        data: &[u8],
        mut cursor: usize,
        le: bool,
        is_eof: bool,
    ) -> IoResult<()> {
        while cursor < data.len() {
            let rem = data.len().saturating_sub(cursor);
            if rem == 1 {
                if !is_eof {
                    return self.save_pending(data.get(cursor..).unwrap_or(&[]));
                }
                self.fail_or_replace("UTF-16 バイト列が 1 バイト不足して終了しています")?;
                break;
            }
            let b0 = *data.get(cursor).unwrap_or(&0);
            let b1 = *data.get(cursor.saturating_add(1)).unwrap_or(&0);
            let u1 = if le {
                u16::from_le_bytes([b0, b1])
            } else {
                u16::from_be_bytes([b0, b1])
            };
            if (0xD800..=0xDBFF).contains(&u1) {
                if rem < 4 {
                    if !is_eof {
                        return self.save_pending(data.get(cursor..).unwrap_or(&[]));
                    }
                    let msg = if rem == 2 {
                        "UTF-16 上位サロゲートの後続が不足しています"
                    } else {
                        "UTF-16 孤立した上位サロゲートが含まれています"
                    };
                    self.fail_or_replace(msg)?;
                    cursor = cursor.saturating_add(2);
                    continue;
                }
                let nb0 = *data.get(cursor.saturating_add(2)).unwrap_or(&0);
                let nb1 = *data.get(cursor.saturating_add(3)).unwrap_or(&0);
                let u2 = if le {
                    u16::from_le_bytes([nb0, nb1])
                } else {
                    u16::from_be_bytes([nb0, nb1])
                };
                if (0xDC00..=0xDFFF).contains(&u2) {
                    let cp = 0x10000u32.saturating_add(
                        (((u1 as u32).saturating_sub(0xD800)) << 10)
                            | (u2 as u32).saturating_sub(0xDC00),
                    );
                    if let Some(ch) = char::from_u32(cp) {
                        self.push_char(ch);
                    }
                    cursor = cursor.saturating_add(4);
                } else {
                    self.fail_or_replace("UTF-16 孤立した上位サロゲートが含まれています")?;
                    cursor = cursor.saturating_add(2);
                }
            } else if (0xDC00..=0xDFFF).contains(&u1) {
                self.fail_or_replace("UTF-16 孤立した下位サロゲートが含まれています")?;
                cursor = cursor.saturating_add(2);
            } else {
                if let Some(ch) = char::from_u32(u1 as u32) {
                    self.push_char(ch);
                }
                cursor = cursor.saturating_add(2);
            }
        }
        Ok(())
    }

    pub(super) fn decode_utf32_chunk(
        &mut self,
        data: &[u8],
        mut cursor: usize,
        le: bool,
        is_eof: bool,
    ) -> IoResult<()> {
        while cursor < data.len() {
            if data.len().saturating_sub(cursor) < 4 {
                if !is_eof {
                    return self.save_pending(data.get(cursor..).unwrap_or(&[]));
                }
                self.fail_or_replace("UTF-32 バイト列が 4 バイト境界で終了していません")?;
                break;
            }
            let next = cursor.saturating_add(4);
            let cp = if let [b0, b1, b2, b3] = *data.get(cursor..next).unwrap_or(&[]) {
                if le {
                    u32::from_le_bytes([b0, b1, b2, b3])
                } else {
                    u32::from_be_bytes([b0, b1, b2, b3])
                }
            } else {
                u32::MAX
            };
            if let Some(ch) = char::from_u32(cp) {
                self.push_char(ch);
            } else {
                self.fail_or_replace("UTF-32 スカラー値が有効範囲外またはサロゲートです")?;
            }
            cursor = next;
        }
        Ok(())
    }

    pub(super) fn decode_shift_jis_chunk(
        &mut self,
        data: &[u8],
        mut cursor: usize,
        is_eof: bool,
    ) -> IoResult<()> {
        while let Some(&b1) = data.get(cursor) {
            if b1 <= 0x7F {
                self.out_buf.push(b1);
                cursor = cursor.saturating_add(1);
            } else if (0xA1..=0xDF).contains(&b1) {
                if let Some(ch) = char::from_u32(0xFF61u32.saturating_add((b1 - 0xA1) as u32)) {
                    self.push_char(ch);
                }
                cursor = cursor.saturating_add(1);
            } else if (0x81..=0x9F).contains(&b1) || (0xE0..=0xFC).contains(&b1) {
                let Some(b2) = self.next_byte(
                    data,
                    cursor,
                    1,
                    is_eof,
                    "Shift_JIS (CP932) 2 バイト文字の後続バイトが不足しています",
                )?
                else {
                    return Ok(());
                };
                if let Some(ptr) = sjis_pair_to_pointer(b1, b2) {
                    if let Some(raw) = decode_cp932_pointer(ptr) {
                        self.push_char(apply_decode_glyph_style(
                            raw,
                            true,
                            self.options.decode_glyph_style,
                        ));
                    } else {
                        self.fail_or_replace("Shift_JIS (CP932) の未定義コード領域です")?;
                    }
                    cursor = cursor.saturating_add(2);
                } else {
                    self.fail_or_replace("Shift_JIS (CP932) の 2 バイト目として不正なバイトです")?;
                    cursor = cursor.saturating_add(if b2 <= 0x7F { 1 } else { 2 });
                }
            } else {
                self.fail_or_replace("Shift_JIS (CP932) の先行バイトとして不正なバイトです")?;
                cursor = cursor.saturating_add(1);
            }
        }
        Ok(())
    }

    pub(super) fn decode_euc_jp_chunk(
        &mut self,
        data: &[u8],
        mut cursor: usize,
        is_eof: bool,
    ) -> IoResult<()> {
        while let Some(&b1) = data.get(cursor) {
            if b1 <= 0x7F {
                self.out_buf.push(b1);
                cursor = cursor.saturating_add(1);
            } else if b1 == 0x8E {
                let Some(b2) = self.next_byte(
                    data,
                    cursor,
                    1,
                    is_eof,
                    "EUC-JP 半角カナ (0x8E) の後続バイトが不足しています",
                )?
                else {
                    return Ok(());
                };
                if (0xA1..=0xDF).contains(&b2) {
                    if let Some(ch) = char::from_u32(0xFF61u32.saturating_add((b2 - 0xA1) as u32)) {
                        self.push_char(ch);
                    }
                    cursor = cursor.saturating_add(2);
                } else {
                    self.fail_or_replace("EUC-JP 半角カナの後続バイトが不正です")?;
                    cursor = cursor.saturating_add(if b2 <= 0x7F { 1 } else { 2 });
                }
            } else if b1 == 0x8F {
                let Some(b2) = self.next_byte(
                    data,
                    cursor,
                    1,
                    is_eof,
                    "EUC-JP 補助漢字 (0x8F) の後続バイトが不足しています",
                )?
                else {
                    return Ok(());
                };
                if !(0xA1..=0xFE).contains(&b2) {
                    self.fail_or_replace("EUC-JP 補助漢字の 2 バイト目が不正です")?;
                    cursor = cursor.saturating_add(if b2 <= 0x7F { 1 } else { 2 });
                    continue;
                }
                let Some(b3) = self.next_byte(
                    data,
                    cursor,
                    2,
                    is_eof,
                    "EUC-JP 補助漢字 (0x8F) の 3 バイト目が不足しています",
                )?
                else {
                    return Ok(());
                };
                if !(0xA1..=0xFE).contains(&b3) {
                    self.fail_or_replace("EUC-JP 補助漢字の 3 バイト目が不正です")?;
                    cursor = cursor.saturating_add(if b3 <= 0x7F { 2 } else { 3 });
                    continue;
                }
                if let Some(ch) = decode_jis0212(b2 - 0xA0, b3 - 0xA0) {
                    self.push_char(ch);
                } else {
                    self.fail_or_replace("EUC-JP (JIS X 0212) の未定義コード領域です")?;
                }
                cursor = cursor.saturating_add(3);
            } else if (0xA1..=0xFE).contains(&b1) {
                let Some(b2) = self.next_byte(
                    data,
                    cursor,
                    1,
                    is_eof,
                    "EUC-JP 2 バイト文字の後続バイトが不足しています",
                )?
                else {
                    return Ok(());
                };
                if !(0xA1..=0xFE).contains(&b2) {
                    self.fail_or_replace("EUC-JP 2 バイト目の範囲が不正です")?;
                    cursor = cursor.saturating_add(if b2 <= 0x7F { 1 } else { 2 });
                    continue;
                }
                if let Some(raw) = decode_jis0208(b1 - 0xA0, b2 - 0xA0) {
                    self.push_char(apply_decode_glyph_style(
                        raw,
                        false,
                        self.options.decode_glyph_style,
                    ));
                } else {
                    self.fail_or_replace("EUC-JP (JIS X 0208) の未定義コード領域です")?;
                }
                cursor = cursor.saturating_add(2);
            } else {
                self.fail_or_replace("EUC-JP の先行バイトとして不正なバイトです")?;
                cursor = cursor.saturating_add(1);
            }
        }
        Ok(())
    }

    pub(super) fn decode_iso2022_jp_chunk(
        &mut self,
        data: &[u8],
        mut cursor: usize,
        is_eof: bool,
    ) -> IoResult<()> {
        while let Some(&b1) = data.get(cursor) {
            if b1 >= 0x80 {
                self.fail_or_replace("ISO-2022-JP では 0x80 以上のバイトは許可されていません")?;
                cursor = cursor.saturating_add(1);
                continue;
            }
            if b1 == 0x1B {
                let Some(b2) = self.next_byte(
                    data,
                    cursor,
                    1,
                    is_eof,
                    "ISO-2022-JP エスケープシーケンスが途中で終了しています",
                )?
                else {
                    return Ok(());
                };
                if b2 != b'(' && b2 != b'$' {
                    self.fail_or_replace("ISO-2022-JP の不正なエスケープ開始バイトです")?;
                    cursor = cursor.saturating_add(1);
                    continue;
                }
                let Some(b3) = self.next_byte(
                    data,
                    cursor,
                    2,
                    is_eof,
                    "ISO-2022-JP エスケープシーケンスの終端バイトが不足しています",
                )?
                else {
                    return Ok(());
                };
                match (b2, b3) {
                    (b'(', b'B') => {
                        self.iso_state = IsoState::Ascii;
                        cursor = cursor.saturating_add(3);
                    }
                    (b'(', b'J') => {
                        self.iso_state = IsoState::JisRoman;
                        cursor = cursor.saturating_add(3);
                    }
                    (b'(', b'I') => {
                        self.iso_state = IsoState::HalfKana;
                        cursor = cursor.saturating_add(3);
                    }
                    (b'$', b'@') | (b'$', b'B') => {
                        self.iso_state = IsoState::Jis0208;
                        cursor = cursor.saturating_add(3);
                    }
                    _ => {
                        self.fail_or_replace(
                            "ISO-2022-JP の未知または不正なエスケープシーケンスです",
                        )?;
                        cursor = cursor.saturating_add(if b3 < 0x80 && b3 != 0x1B { 3 } else { 2 });
                    }
                }
                continue;
            }
            if b1 == EBCDIC_SO || b1 == EBCDIC_SI {
                self.fail_or_replace("ISO-2022-JP で SO/SI シフト制御文字は許可されていません")?;
                cursor = cursor.saturating_add(1);
                continue;
            }
            match self.iso_state {
                IsoState::Ascii => {
                    self.out_buf.push(b1);
                    cursor = cursor.saturating_add(1);
                }
                IsoState::JisRoman => {
                    self.push_char(match b1 {
                        0x5C => '\u{00A5}',
                        0x7E => '\u{203E}',
                        _ => b1 as char,
                    });
                    cursor = cursor.saturating_add(1);
                }
                IsoState::HalfKana => {
                    if (0x21..=0x5F).contains(&b1) {
                        if let Some(ch) =
                            char::from_u32(0xFF61u32.saturating_add((b1 - 0x21) as u32))
                        {
                            self.push_char(ch);
                        }
                    } else {
                        self.fail_or_replace(
                            "ISO-2022-JP 半角カナ状態 (ESC ( I) の範囲外バイトです",
                        )?;
                    }
                    cursor = cursor.saturating_add(1);
                }
                IsoState::Jis0208 => {
                    if !(0x21..=0x7E).contains(&b1) {
                        self.fail_or_replace(
                            "ISO-2022-JP 漢字状態 (ESC $ B) の 1 バイト目が範囲外です",
                        )?;
                        cursor = cursor.saturating_add(1);
                        continue;
                    }
                    let Some(b2) = self.next_byte(
                        data,
                        cursor,
                        1,
                        is_eof,
                        "ISO-2022-JP 2 バイト文字の後続バイトが不足しています",
                    )?
                    else {
                        return Ok(());
                    };
                    if !(0x21..=0x7E).contains(&b2) {
                        self.fail_or_replace(
                            "ISO-2022-JP 漢字状態 (ESC $ B) の 2 バイト目が範囲外です",
                        )?;
                        cursor = cursor.saturating_add(if b2 < 0x20 || b2 >= 0x80 { 1 } else { 2 });
                        continue;
                    }
                    if let Some(raw) = decode_jis0208(b1 - 0x20, b2 - 0x20) {
                        self.push_char(apply_decode_glyph_style(
                            raw,
                            false,
                            self.options.decode_glyph_style,
                        ));
                    } else {
                        self.fail_or_replace("ISO-2022-JP (JIS X 0208) の未定義コード領域です")?;
                    }
                    cursor = cursor.saturating_add(2);
                }
            }
        }
        Ok(())
    }

    pub(super) fn decode_ebcdic_chunk(
        &mut self,
        data: &[u8],
        mut cursor: usize,
        is_eof: bool,
    ) -> IoResult<()> {
        let is_cp939 = self.encoding == Encoding::Cp939;
        while let Some(&b1) = data.get(cursor) {
            if !self.ebcdic_in_dbcs {
                if b1 == EBCDIC_SO {
                    self.ebcdic_in_dbcs = true;
                    cursor = cursor.saturating_add(1);
                    continue;
                }
                if b1 == EBCDIC_SI {
                    self.fail_or_replace("EBCDIC シフト外で孤立した SI (0x0F) が検出されました")?;
                    cursor = cursor.saturating_add(1);
                    continue;
                }
                if let Some(ch) = decode_ebcdic_sbcs(is_cp939, b1) {
                    self.push_char(ch);
                } else {
                    self.fail_or_replace("EBCDIC SBCS の未定義バイトです")?;
                }
                cursor = cursor.saturating_add(1);
                continue;
            }
            if b1 == EBCDIC_SI {
                self.ebcdic_in_dbcs = false;
                cursor = cursor.saturating_add(1);
                continue;
            }
            if b1 == EBCDIC_SO {
                self.fail_or_replace("EBCDIC DBCS シフト中に二重の SO (0x0E) が検出されました")?;
                cursor = cursor.saturating_add(1);
                continue;
            }
            let Some(b2) = self.next_byte(
                data,
                cursor,
                1,
                is_eof,
                "EBCDIC DBCS 2 バイト文字の後続バイトが不足しています",
            )?
            else {
                if is_eof {
                    self.ebcdic_in_dbcs = false;
                }
                return Ok(());
            };
            if b2 == EBCDIC_SI {
                self.fail_or_replace("EBCDIC DBCS 2 バイト目の位置に SI (0x0F) が出現しました")?;
                cursor = cursor.saturating_add(1);
                continue;
            }
            if b2 == EBCDIC_SO {
                self.fail_or_replace("EBCDIC DBCS 2 バイト目の位置に SO (0x0E) が出現しました")?;
                cursor = cursor.saturating_add(2);
                continue;
            }
            if let Some(raw) = decode_ebcdic_dbcs(b1, b2) {
                self.push_char(apply_ebcdic_glyph_style(
                    raw,
                    self.options.decode_glyph_style,
                ));
            } else {
                self.fail_or_replace("EBCDIC DBCS (CCSID 300) の未定義コード領域です")?;
            }
            cursor = cursor.saturating_add(2);
        }
        if is_eof && self.ebcdic_in_dbcs {
            self.ebcdic_in_dbcs = false;
            self.fail_or_replace(
                "EBCDIC DBCS シフト状態 (SO: 0x0E) が閉じられないまま終了しています",
            )?;
        }
        Ok(())
    }
}
