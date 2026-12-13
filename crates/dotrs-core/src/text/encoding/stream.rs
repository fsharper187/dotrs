use alloc::string::String;
use alloc::vec::Vec;

use crate::io::{IoError, IoErrorKind, IoResult, Read, Write};

use super::ebcdic::encode_ebcdic_into;
use super::japanese::{
    IsoState, encode_euc_jp_into, encode_iso2022_jp_into, encode_shift_jis_into, switch_iso_state,
};
use super::utf::{encode_ascii_into, encode_latin1_into, push_utf16_bytes, push_utf32_bytes};
use super::{EncodeFallback, Encoding, EncodingOptions};

pub(super) const EBCDIC_SO: u8 = 0x0E;
pub(super) const EBCDIC_SI: u8 = 0x0F;

/// 任意の `Read` ストリームから指定エンコーディングを逐次デコードして UTF-8 として読み取るリーダー
pub struct EncodingReader<R> {
    inner: R,
    core: RawStreamDecoder,
}

impl<R> EncodingReader<R> {
    /// 厳密モード（不正バイト列や途切れたマルチバイトでエラー）でリーダーを生成します。
    pub fn new(reader: R, encoding: Encoding) -> Self {
        Self::with_options(reader, encoding, EncodingOptions::new(), false)
    }
    /// 置換モード（不正バイト列等を `U+FFFD` へ置き換える）でリーダーを生成します。
    pub fn new_lossy(reader: R, encoding: Encoding) -> Self {
        Self::with_options(reader, encoding, EncodingOptions::new(), true)
    }
    /// 詳細オプションと厳密/置換モードを指定してリーダーを生成します。
    pub fn with_options(
        reader: R,
        encoding: Encoding,
        options: EncodingOptions,
        lossy: bool,
    ) -> Self {
        Self {
            inner: reader,
            core: RawStreamDecoder::new(encoding, options, lossy),
        }
    }
    /// 設定されている文字エンコーディングを返します。
    pub const fn encoding(&self) -> Encoding {
        self.core.encoding
    }
    /// 内部のリーダーを取り出して返します。
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> EncodingReader<R> {
    /// ストリーム終端まで逐次デコードし、`out` へ文字列を追記して読み取った UTF-8 バイト数を返します。
    pub fn read_to_string(&mut self, out: &mut String) -> IoResult<usize> {
        self.core.read_all_to_string(&mut self.inner, out)
    }
}

impl<R: Read> Read for EncodingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.core.read_from(&mut self.inner, buf)
    }
}

/// UTF-8 入力を指定エンコーディングへ逐次エンコードして任意の `Write` ストリームへ書き込むライター
pub struct EncodingWriter<W> {
    inner: W,
    core: RawStreamEncoder,
}

impl<W> EncodingWriter<W> {
    /// 厳密モード（不正 UTF-8 や変換不可文字でエラー）でライターを生成します。
    pub fn new(writer: W, encoding: Encoding) -> Self {
        Self::with_options(writer, encoding, EncodingOptions::new(), false)
    }
    /// 置換モード（変換不可文字を `?` 等へ置き換える）でライターを生成します。
    pub fn new_lossy(writer: W, encoding: Encoding) -> Self {
        Self::with_options(writer, encoding, EncodingOptions::new(), true)
    }
    /// 詳細オプションと厳密/置換モードを指定してライターを生成します。
    pub fn with_options(
        writer: W,
        encoding: Encoding,
        options: EncodingOptions,
        lossy: bool,
    ) -> Self {
        Self {
            inner: writer,
            core: RawStreamEncoder::new(encoding, options, lossy),
        }
    }
    /// 設定されている文字エンコーディングを返します。
    pub const fn encoding(&self) -> Encoding {
        self.core.encoding
    }
}

impl<W: Write> Write for EncodingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.core.write_to(&mut self.inner, buf)
    }
    fn flush(&mut self) -> IoResult<()> {
        self.core.flush_to(&mut self.inner)
    }
}

impl<W: Write> EncodingWriter<W> {
    /// `&str` をエンコードして内部ライターへ書き込みます。
    pub fn write_str(&mut self, text: &str) -> IoResult<()> {
        self.core.write_str_to(&mut self.inner, text)
    }
    /// EBCDIC (`SI: 0x0F`) や ISO-2022-JP (`ESC ( B`) のシフト状態を初期 ASCII/SBCS へ戻します。
    pub fn flush_shift_state(&mut self) -> IoResult<()> {
        self.core.flush_shift_state_to(&mut self.inner)
    }
    /// 未完 UTF-8 端数を検証し、シフト状態を閉じて内部ライターをフラッシュ返却します。
    pub fn finish(mut self) -> IoResult<W> {
        self.core.finish_to(&mut self.inner)?;
        Ok(self.inner)
    }
}

pub(super) struct RawStreamDecoder {
    pub(super) encoding: Encoding,
    pub(super) options: EncodingOptions,
    lossy: bool,
    bom_handled: bool,
    eof_reached: bool,
    pub(super) iso_state: IsoState,
    pub(super) ebcdic_in_dbcs: bool,
    in_pending: [u8; 8],
    in_len: usize,
    pub(super) out_buf: Vec<u8>,
    out_pos: usize,
}

impl RawStreamDecoder {
    const fn new(encoding: Encoding, options: EncodingOptions, lossy: bool) -> Self {
        Self {
            encoding,
            options,
            lossy,
            bom_handled: false,
            eof_reached: false,
            iso_state: IsoState::Ascii,
            ebcdic_in_dbcs: false,
            in_pending: [0u8; 8],
            in_len: 0,
            out_buf: Vec::new(),
            out_pos: 0,
        }
    }

    fn read_from(&mut self, reader: &mut dyn Read, dst: &mut [u8]) -> IoResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        loop {
            if self.out_pos < self.out_buf.len() {
                let amt = self
                    .out_buf
                    .len()
                    .saturating_sub(self.out_pos)
                    .min(dst.len());
                let end = self.out_pos.saturating_add(amt);
                if let (Some(d), Some(s)) =
                    (dst.get_mut(..amt), self.out_buf.get(self.out_pos..end))
                {
                    d.copy_from_slice(s);
                }
                self.out_pos = end;
                if self.out_pos >= self.out_buf.len() {
                    self.out_buf.clear();
                    self.out_pos = 0;
                }
                return Ok(amt);
            }
            if self.eof_reached {
                return Ok(0);
            }
            self.fill_next_chunk(reader)?;
        }
    }

    fn read_all_to_string(&mut self, reader: &mut dyn Read, out: &mut String) -> IoResult<usize> {
        let mut collected = Vec::new();
        loop {
            if self.out_pos < self.out_buf.len() {
                if let Some(rest) = self.out_buf.get(self.out_pos..) {
                    collected.extend_from_slice(rest);
                }
                self.out_buf.clear();
                self.out_pos = 0;
            }
            if self.eof_reached {
                break;
            }
            self.fill_next_chunk(reader)?;
        }
        let text = core::str::from_utf8(&collected).map_err(|_| {
            IoError::new(
                IoErrorKind::InvalidUtf8,
                "デコード結果が有効な UTF-8 ではありません",
            )
        })?;
        out.push_str(text);
        Ok(collected.len())
    }

    fn fill_next_chunk(&mut self, reader: &mut dyn Read) -> IoResult<()> {
        let mut work = [0u8; 1032];
        let pending_len = self.in_len;
        if pending_len > 0 {
            if let (Some(dp), Some(sp)) = (
                work.get_mut(..pending_len),
                self.in_pending.get(..pending_len),
            ) {
                dp.copy_from_slice(sp);
            }
            self.in_len = 0;
        }
        let Some(slot) = work.get_mut(pending_len..) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "内部保留バッファ長が不正です",
            ));
        };
        let n = reader.read(slot)?;
        if n > slot.len() {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "読み取りサイズがバッファ長を超えました",
            ));
        }
        if n == 0 {
            self.eof_reached = true;
            self.decode_chunk(work.get(..pending_len).unwrap_or(&[]), true)
        } else {
            self.decode_chunk(
                work.get(..pending_len.saturating_add(n)).unwrap_or(&[]),
                false,
            )
        }
    }

    pub(super) fn save_pending(&mut self, tail: &[u8]) -> IoResult<()> {
        let Some(slot) = self.in_pending.get_mut(..tail.len()) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "文字境界の保留バッファ容量を超過しました",
            ));
        };
        slot.copy_from_slice(tail);
        self.in_len = tail.len();
        Ok(())
    }

    pub(super) fn next_byte(
        &mut self,
        data: &[u8],
        cursor: usize,
        offset: usize,
        is_eof: bool,
        eof_msg: &'static str,
    ) -> IoResult<Option<u8>> {
        if let Some(&b) = data.get(cursor.saturating_add(offset)) {
            return Ok(Some(b));
        }
        if !is_eof {
            self.save_pending(data.get(cursor..).unwrap_or(&[]))?;
        } else {
            self.fail_or_replace(eof_msg)?;
        }
        Ok(None)
    }

    pub(super) fn push_char(&mut self, ch: char) {
        let mut buf = [0u8; 4];
        self.out_buf
            .extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    }

    pub(super) fn fail_or_replace(&mut self, msg: &'static str) -> IoResult<()> {
        if self.lossy {
            self.out_buf.extend_from_slice("\u{FFFD}".as_bytes());
            return Ok(());
        }
        let kind = match self.encoding {
            Encoding::Utf8 | Encoding::Utf8Bom => IoErrorKind::InvalidUtf8,
            _ => IoErrorKind::InvalidData,
        };
        Err(IoError::new(kind, msg))
    }

    fn decode_chunk(&mut self, data: &[u8], is_eof: bool) -> IoResult<()> {
        let mut cursor = 0usize;
        if !self.bom_handled {
            let bom = if !self.options.strip_bom_on_decode {
                b"".as_slice()
            } else if self.encoding == Encoding::Utf8 {
                b"\xEF\xBB\xBF".as_slice()
            } else {
                self.encoding.bom_bytes()
            };
            if bom.is_empty() {
                self.bom_handled = true;
            } else if data.len() < bom.len() {
                if bom.starts_with(data) && !is_eof {
                    return self.save_pending(data);
                }
                self.bom_handled = true;
            } else {
                self.bom_handled = true;
                if data.starts_with(bom) {
                    cursor = bom.len();
                }
            }
        }

        match self.encoding {
            Encoding::Utf8 | Encoding::Utf8Bom => self.decode_utf8_chunk(data, cursor, is_eof),
            Encoding::Utf16Le => self.decode_utf16_chunk(data, cursor, true, is_eof),
            Encoding::Utf16Be => self.decode_utf16_chunk(data, cursor, false, is_eof),
            Encoding::Utf32Le => self.decode_utf32_chunk(data, cursor, true, is_eof),
            Encoding::Utf32Be => self.decode_utf32_chunk(data, cursor, false, is_eof),
            Encoding::Ascii => {
                for &b in data.get(cursor..).unwrap_or(&[]) {
                    if b <= 0x7F {
                        self.out_buf.push(b);
                    } else {
                        self.fail_or_replace("ASCII 範囲外のバイトが含まれています")?;
                    }
                }
                Ok(())
            }
            Encoding::Latin1 => {
                for &b in data.get(cursor..).unwrap_or(&[]) {
                    self.push_char(b as char);
                }
                Ok(())
            }
            Encoding::ShiftJis => self.decode_shift_jis_chunk(data, cursor, is_eof),
            Encoding::EucJp => self.decode_euc_jp_chunk(data, cursor, is_eof),
            Encoding::Iso2022Jp => self.decode_iso2022_jp_chunk(data, cursor, is_eof),
            Encoding::Cp930 | Encoding::Cp939 => self.decode_ebcdic_chunk(data, cursor, is_eof),
        }
    }
}

struct RawStreamEncoder {
    encoding: Encoding,
    options: EncodingOptions,
    lossy: bool,
    bom_written: bool,
    iso_state: IsoState,
    ebcdic_in_dbcs: bool,
    pending_utf8: [u8; 4],
    pending_len: usize,
    stage_buf: Vec<u8>,
    stage_pos: usize,
}

impl RawStreamEncoder {
    const fn new(encoding: Encoding, options: EncodingOptions, lossy: bool) -> Self {
        Self {
            encoding,
            options,
            lossy,
            bom_written: false,
            iso_state: IsoState::Ascii,
            ebcdic_in_dbcs: false,
            pending_utf8: [0u8; 4],
            pending_len: 0,
            stage_buf: Vec::new(),
            stage_pos: 0,
        }
    }

    fn drain_stage(&mut self, writer: &mut dyn Write) -> IoResult<()> {
        while self.stage_pos < self.stage_buf.len() {
            let Some(rem) = self.stage_buf.get(self.stage_pos..) else {
                break;
            };
            let n = writer.write(rem)?;
            if n == 0 {
                return Err(IoError::new(
                    IoErrorKind::WriteZero,
                    "エンコード済みバイトの書き込み中に 0 バイトが返されました",
                ));
            }
            if n > rem.len() {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "書き込みサイズがバッファ長を超えました",
                ));
            }
            self.stage_pos = self.stage_pos.saturating_add(n);
        }
        self.stage_buf.clear();
        self.stage_pos = 0;
        Ok(())
    }

    fn encode_str_chunk(&mut self, text: &str) -> IoResult<()> {
        if self.stage_pos >= self.stage_buf.len() {
            self.stage_buf.clear();
            self.stage_pos = 0;
        }
        let (saved_len, saved_bom, saved_iso, saved_dbcs) = (
            self.stage_buf.len(),
            self.bom_written,
            self.iso_state,
            self.ebcdic_in_dbcs,
        );
        if self.encoding == Encoding::Utf8Bom && !self.bom_written {
            self.stage_buf.extend_from_slice(b"\xEF\xBB\xBF");
            self.bom_written = true;
        }
        let mut fallback = if self.lossy {
            EncodeFallback::Replace("?")
        } else {
            EncodeFallback::Strict
        };
        let res = match self.encoding {
            Encoding::Utf8 | Encoding::Utf8Bom => {
                self.stage_buf.extend_from_slice(text.as_bytes());
                Ok(())
            }
            Encoding::Utf16Le => {
                push_utf16_bytes(text, true, &mut self.stage_buf);
                Ok(())
            }
            Encoding::Utf16Be => {
                push_utf16_bytes(text, false, &mut self.stage_buf);
                Ok(())
            }
            Encoding::Utf32Le => {
                push_utf32_bytes(text, true, &mut self.stage_buf);
                Ok(())
            }
            Encoding::Utf32Be => {
                push_utf32_bytes(text, false, &mut self.stage_buf);
                Ok(())
            }
            Encoding::Ascii => encode_ascii_into(
                self.encoding,
                text,
                self.options,
                &mut fallback,
                &mut self.stage_buf,
            ),
            Encoding::Latin1 => encode_latin1_into(
                self.encoding,
                text,
                self.options,
                &mut fallback,
                &mut self.stage_buf,
            ),
            Encoding::ShiftJis => {
                encode_shift_jis_into(text, self.options, &mut fallback, None, &mut self.stage_buf)
            }
            Encoding::EucJp => {
                encode_euc_jp_into(text, self.options, &mut fallback, None, &mut self.stage_buf)
            }
            Encoding::Iso2022Jp => encode_iso2022_jp_into(
                text,
                self.options,
                &mut fallback,
                &mut self.iso_state,
                false,
                None,
                &mut self.stage_buf,
            ),
            Encoding::Cp930 | Encoding::Cp939 => encode_ebcdic_into(
                self.encoding,
                text,
                self.options,
                &mut fallback,
                &mut self.ebcdic_in_dbcs,
                false,
                None,
                &mut self.stage_buf,
            ),
        };
        if let Err(err) = res {
            self.stage_buf.truncate(saved_len);
            self.bom_written = saved_bom;
            self.iso_state = saved_iso;
            self.ebcdic_in_dbcs = saved_dbcs;
            return Err(IoError::from(err));
        }
        Ok(())
    }

    fn write_to(&mut self, writer: &mut dyn Write, buf: &[u8]) -> IoResult<usize> {
        self.drain_stage(writer)?;
        if buf.is_empty() {
            return Ok(0);
        }
        let total_in = buf.len();
        let mut rest = buf;

        while self.pending_len > 0 && !rest.is_empty() {
            let take = rest.len().min(4usize.saturating_sub(self.pending_len));
            let total = self.pending_len.saturating_add(take);
            let mut tmp = [0u8; 4];
            if let (Some(dp), Some(sp)) = (
                tmp.get_mut(..self.pending_len),
                self.pending_utf8.get(..self.pending_len),
            ) {
                dp.copy_from_slice(sp);
            }
            if let (Some(dr), Some(sr)) = (tmp.get_mut(self.pending_len..total), rest.get(..take)) {
                dr.copy_from_slice(sr);
            }
            let combined = tmp.get(..total).unwrap_or(&[]);
            match core::str::from_utf8(combined) {
                Ok(valid) => {
                    self.pending_len = 0;
                    self.encode_str_chunk(valid)?;
                    rest = rest.get(take..).unwrap_or(&[]);
                }
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if valid_len > 0 {
                        if let Some(vb) = combined.get(..valid_len)
                            && let Ok(vs) = core::str::from_utf8(vb)
                        {
                            self.encode_str_chunk(vs)?;
                        }
                        let consumed = valid_len.saturating_sub(self.pending_len);
                        self.pending_len = 0;
                        rest = rest.get(consumed..).unwrap_or(&[]);
                    } else if let Some(bad_len) = err.error_len() {
                        if !self.lossy {
                            self.pending_len = 0;
                            return Err(IoError::new(
                                IoErrorKind::InvalidUtf8,
                                "不正な UTF-8 バイト列が書き込まれました",
                            ));
                        }
                        self.encode_str_chunk("\u{FFFD}")?;
                        if bad_len < self.pending_len {
                            let rem_p = self.pending_len.saturating_sub(bad_len);
                            for idx in 0..rem_p {
                                if let (Some(&v), Some(s)) = (
                                    tmp.get(bad_len.saturating_add(idx)),
                                    self.pending_utf8.get_mut(idx),
                                ) {
                                    *s = v;
                                }
                            }
                            self.pending_len = rem_p;
                        } else {
                            let skip_rest = bad_len.saturating_sub(self.pending_len);
                            self.pending_len = 0;
                            rest = rest.get(skip_rest..).unwrap_or(&[]);
                        }
                    } else {
                        if let Some(slot) = self.pending_utf8.get_mut(..total) {
                            slot.copy_from_slice(combined);
                        }
                        self.pending_len = total;
                        rest = &[];
                    }
                }
            }
        }

        while !rest.is_empty() {
            match core::str::from_utf8(rest) {
                Ok(valid) => {
                    self.encode_str_chunk(valid)?;
                    break;
                }
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if valid_len > 0
                        && let Some(vb) = rest.get(..valid_len)
                        && let Ok(vs) = core::str::from_utf8(vb)
                    {
                        self.encode_str_chunk(vs)?;
                    }
                    rest = rest.get(valid_len..).unwrap_or(&[]);
                    match err.error_len() {
                        Some(bad_len) => {
                            if !self.lossy {
                                return Err(IoError::new(
                                    IoErrorKind::InvalidUtf8,
                                    "不正な UTF-8 バイト列が書き込まれました",
                                ));
                            }
                            self.encode_str_chunk("\u{FFFD}")?;
                            rest = rest.get(bad_len..).unwrap_or(&[]);
                        }
                        None => {
                            if let Some(slot) = self.pending_utf8.get_mut(..rest.len()) {
                                slot.copy_from_slice(rest);
                            }
                            self.pending_len = rest.len();
                            break;
                        }
                    }
                }
            }
        }
        self.drain_stage(writer)?;
        Ok(total_in)
    }

    fn resolve_pending_at_boundary(&mut self) -> IoResult<()> {
        if self.pending_len == 0 {
            return Ok(());
        }
        self.pending_len = 0;
        if !self.lossy {
            return Err(IoError::new(
                IoErrorKind::InvalidUtf8,
                "未完結の UTF-8 マルチバイトシーケンスが残っています",
            ));
        }
        self.encode_str_chunk("\u{FFFD}")
    }

    fn close_shift_state_into_stage(&mut self) {
        match self.encoding {
            Encoding::Iso2022Jp => {
                switch_iso_state(&mut self.iso_state, IsoState::Ascii, &mut self.stage_buf)
            }
            Encoding::Cp930 | Encoding::Cp939 if self.ebcdic_in_dbcs => {
                self.stage_buf.push(EBCDIC_SI);
                self.ebcdic_in_dbcs = false;
            }
            _ => {}
        }
    }

    fn flush_to(&mut self, writer: &mut dyn Write) -> IoResult<()> {
        self.drain_stage(writer)?;
        writer.flush()
    }

    fn write_str_to(&mut self, writer: &mut dyn Write, text: &str) -> IoResult<()> {
        self.drain_stage(writer)?;
        self.resolve_pending_at_boundary()?;
        self.encode_str_chunk(text)?;
        self.drain_stage(writer)
    }

    fn flush_shift_state_to(&mut self, writer: &mut dyn Write) -> IoResult<()> {
        self.drain_stage(writer)?;
        self.resolve_pending_at_boundary()?;
        self.close_shift_state_into_stage();
        self.drain_stage(writer)
    }

    fn finish_to(&mut self, writer: &mut dyn Write) -> IoResult<()> {
        self.drain_stage(writer)?;
        self.resolve_pending_at_boundary()?;
        if self.encoding == Encoding::Utf8Bom && !self.bom_written {
            self.stage_buf.extend_from_slice(b"\xEF\xBB\xBF");
            self.bom_written = true;
        }
        self.close_shift_state_into_stage();
        self.drain_stage(writer)?;
        writer.flush()
    }
}
