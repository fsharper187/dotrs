use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::io::{IoError, IoErrorKind, IoResult, Read, Write};

const READER_BUF_SIZE: usize = 4096;
const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// CSV / TSV 解析・出力エラーの分類
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CsvErrorKind {
    UnexpectedEofInQuote,
    InvalidQuote,
    ColumnCountMismatch { expected: usize, actual: usize },
    InvalidUtf8,
    Io(IoError),
}

/// CSV / TSV ストリーミング処理エラー
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsvError {
    kind: CsvErrorKind,
    record_number: usize,
    line: usize,
}

impl CsvError {
    pub const fn new(kind: CsvErrorKind, record_number: usize, line: usize) -> Self {
        Self {
            kind,
            record_number,
            line,
        }
    }

    pub const fn kind(&self) -> &CsvErrorKind {
        &self.kind
    }

    pub const fn record_number(&self) -> usize {
        self.record_number
    }

    pub const fn line(&self) -> usize {
        self.line
    }
}

impl fmt::Display for CsvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            CsvErrorKind::UnexpectedEofInQuote => {
                f.write_str("CSV の引用符が閉じられる前に入力が終了しました")
            }
            CsvErrorKind::InvalidQuote => f.write_str("CSV の引用符の使い方が不正です"),
            CsvErrorKind::ColumnCountMismatch { expected, actual } => write!(
                f,
                "CSV の列数が一致しません (期待値: {expected}, 実際: {actual})"
            ),
            CsvErrorKind::InvalidUtf8 => f.write_str("CSV 入力が有効な UTF-8 ではありません"),
            CsvErrorKind::Io(err) => write!(f, "CSV I/O エラー: {err}"),
        }?;
        if self.record_number > 0 || self.line > 0 {
            write!(
                f,
                " (record {}, line {})",
                self.record_number, self.line
            )?;
        }
        Ok(())
    }
}

impl core::error::Error for CsvError {}

impl From<IoError> for CsvError {
    fn from(err: IoError) -> Self {
        Self::new(CsvErrorKind::Io(err), 0, 0)
    }
}

/// CSV / TSV の読み書き設定
#[derive(Clone, Copy, Debug)]
pub struct CsvOptions {
    pub delimiter: u8,
    pub has_headers: bool,
    pub trim_whitespace: bool,
    pub flexible_column_count: bool,
    pub write_crlf: bool,
    pub write_utf8_bom: bool,
}

impl Default for CsvOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl CsvOptions {
    /// RFC 4180 既定の CSV 設定を生成します（区切り `,`・ヘッダあり・CRLF 出力）。
    pub const fn new() -> Self {
        Self {
            delimiter: b',',
            has_headers: true,
            trim_whitespace: false,
            flexible_column_count: false,
            write_crlf: true,
            write_utf8_bom: false,
        }
    }

    /// TSV（タブ区切り）用の既定設定を生成します。
    pub const fn tsv() -> Self {
        Self {
            delimiter: b'\t',
            has_headers: true,
            trim_whitespace: false,
            flexible_column_count: false,
            write_crlf: true,
            write_utf8_bom: false,
        }
    }

    pub const fn with_delimiter(mut self, delimiter: u8) -> Self {
        self.delimiter = delimiter;
        self
    }

    pub const fn with_has_headers(mut self, has_headers: bool) -> Self {
        self.has_headers = has_headers;
        self
    }

    pub const fn with_trim_whitespace(mut self, trim: bool) -> Self {
        self.trim_whitespace = trim;
        self
    }

    pub const fn with_flexible_column_count(mut self, flexible: bool) -> Self {
        self.flexible_column_count = flexible;
        self
    }

    pub const fn with_write_crlf(mut self, crlf: bool) -> Self {
        self.write_crlf = crlf;
        self
    }

    pub const fn with_write_utf8_bom(mut self, bom: bool) -> Self {
        self.write_utf8_bom = bom;
        self
    }
}

/// CSV の 1 レコード（行）を表すフィールド列
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CsvRecord {
    fields: Vec<String>,
}

impl CsvRecord {
    pub const fn new() -> Self {
        Self { fields: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.fields.len()
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    pub fn get(&self, index: usize) -> Option<&str> {
        self.fields.get(index).map(String::as_str)
    }

    pub fn try_get(&self, index: usize) -> IoResult<&str> {
        self.get(index).ok_or_else(|| {
            IoError::new(
                IoErrorKind::NotFound,
                "指定された列インデックスが範囲外です",
            )
        })
    }

    pub fn get_by_header(&self, headers: &CsvRecord, name: &str) -> Option<&str> {
        let idx = headers.fields.iter().position(|h| h == name)?;
        self.get(idx)
    }

    pub fn as_slice(&self) -> &[String] {
        &self.fields
    }

    pub fn iter(&self) -> core::slice::Iter<'_, String> {
        self.fields.iter()
    }

    pub fn into_vec(self) -> Vec<String> {
        self.fields
    }

    pub fn clear(&mut self) {
        self.fields.clear();
    }
}

impl<'a> IntoIterator for &'a CsvRecord {
    type Item = &'a String;
    type IntoIter = core::slice::Iter<'a, String>;

    fn into_iter(self) -> Self::IntoIter {
        self.fields.iter()
    }
}

impl IntoIterator for CsvRecord {
    type Item = String;
    type IntoIter = alloc::vec::IntoIter<String>;

    fn into_iter(self) -> Self::IntoIter {
        self.fields.into_iter()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldState {
    StartField,
    InUnquoted,
    InQuoted,
    AfterQuote,
    AfterQuoteTrim,
}

enum StepAction {
    Continue(FieldState),
    EndRecord,
}

struct CsvReaderCore {
    options: CsvOptions,
    buf: Box<[u8; READER_BUF_SIZE]>,
    pos: usize,
    len: usize,
    eof: bool,
    bom_checked: bool,
    headers: Option<CsvRecord>,
    headers_loaded: bool,
    expected_columns: Option<usize>,
    record_number: usize,
    line: usize,
    field_buf: Vec<u8>,
    prev_quote_cr: bool,
}

impl CsvReaderCore {
    fn new(options: CsvOptions) -> Self {
        Self {
            options,
            buf: Box::new([0u8; READER_BUF_SIZE]),
            pos: 0,
            len: 0,
            eof: false,
            bom_checked: false,
            headers: None,
            headers_loaded: false,
            expected_columns: None,
            record_number: 0,
            line: 1,
            field_buf: Vec::new(),
            prev_quote_cr: false,
        }
    }

    fn fill_buf(&mut self, reader: &mut dyn Read, record_num: usize) -> Result<bool, CsvError> {
        if self.pos < self.len {
            return Ok(true);
        }
        if self.eof {
            return Ok(false);
        }
        self.pos = 0;
        self.len = 0;
        let n = reader
            .read(self.buf.as_mut_slice())
            .map_err(|e| CsvError::new(CsvErrorKind::Io(e), record_num, self.line))?;
        if n == 0 {
            self.eof = true;
            return Ok(false);
        }
        if n > self.buf.len() {
            return Err(CsvError::new(
                CsvErrorKind::Io(IoError::new(
                    IoErrorKind::InvalidData,
                    "読み取りサイズが内部バッファ長を超えました",
                )),
                record_num,
                self.line,
            ));
        }
        self.len = n;
        Ok(true)
    }

    fn check_bom(&mut self, reader: &mut dyn Read) -> Result<(), CsvError> {
        if self.bom_checked {
            return Ok(());
        }
        self.bom_checked = true;
        while self.len < 3 && !self.eof {
            let Some(dst) = self.buf.get_mut(self.len..) else {
                break;
            };
            let n = reader
                .read(dst)
                .map_err(|e| CsvError::new(CsvErrorKind::Io(e), 0, self.line))?;
            if n == 0 {
                self.eof = true;
                break;
            }
            if n > dst.len() {
                return Err(CsvError::new(
                    CsvErrorKind::Io(IoError::new(
                        IoErrorKind::InvalidData,
                        "読み取りサイズが内部バッファ長を超えました",
                    )),
                    0,
                    self.line,
                ));
            }
            self.len = self.len.saturating_add(n);
        }
        if self.len >= 3 && self.buf.get(..3) == Some(UTF8_BOM.as_slice()) {
            self.pos = 3;
        }
        Ok(())
    }

    fn consume_record_end(
        &mut self,
        reader: &mut dyn Read,
        b: u8,
        record_num: usize,
    ) -> Result<(), CsvError> {
        self.pos = self.pos.saturating_add(1);
        if b == b'\r' && self.fill_buf(reader, record_num)? && self.buf.get(self.pos) == Some(&b'\n')
        {
            self.pos = self.pos.saturating_add(1);
        }
        self.line = self.line.saturating_add(1);
        Ok(())
    }

    fn step_after_quote(
        &mut self,
        reader: &mut dyn Read,
        out: &mut CsvRecord,
        col_idx: &mut usize,
        state: FieldState,
        b: u8,
        next_rec: usize,
    ) -> Result<StepAction, CsvError> {
        if matches!(state, FieldState::AfterQuote) && b == b'"' {
            self.pos = self.pos.saturating_add(1);
            self.field_buf.push(b'"');
            return Ok(StepAction::Continue(FieldState::InQuoted));
        }
        if b == self.options.delimiter {
            self.pos = self.pos.saturating_add(1);
            self.commit_field(out, col_idx, false, next_rec)?;
            return Ok(StepAction::Continue(FieldState::StartField));
        }
        if matches!(b, b'\n' | b'\r') {
            self.consume_record_end(reader, b, next_rec)?;
            self.commit_field(out, col_idx, false, next_rec)?;
            return Ok(StepAction::EndRecord);
        }
        if self.options.trim_whitespace && (b == b' ' || b == b'\t') {
            self.pos = self.pos.saturating_add(1);
            return Ok(StepAction::Continue(FieldState::AfterQuoteTrim));
        }
        Err(CsvError::new(
            CsvErrorKind::InvalidQuote,
            next_rec,
            self.line,
        ))
    }

    fn commit_field(
        &mut self,
        out: &mut CsvRecord,
        col_idx: &mut usize,
        trim_unquoted: bool,
        record_num: usize,
    ) -> Result<(), CsvError> {
        let raw_str = core::str::from_utf8(&self.field_buf)
            .map_err(|_| CsvError::new(CsvErrorKind::InvalidUtf8, record_num, self.line))?;
        let text = if trim_unquoted {
            raw_str.trim_matches([' ', '\t'])
        } else {
            raw_str
        };
        if let Some(slot) = out.fields.get_mut(*col_idx) {
            slot.clear();
            slot.push_str(text);
        } else {
            out.fields.push(String::from(text));
        }
        *col_idx = col_idx.saturating_add(1);
        self.field_buf.clear();
        Ok(())
    }

    fn read_raw_record(
        &mut self,
        reader: &mut dyn Read,
        out: &mut CsvRecord,
        is_header: bool,
    ) -> Result<bool, CsvError> {
        self.check_bom(reader)?;
        let next_rec = self.record_number.saturating_add(1);
        if !self.fill_buf(reader, next_rec)? {
            return Ok(false);
        }

        let record_start_line = self.line;
        let mut col_idx = 0usize;
        let mut state = FieldState::StartField;
        self.field_buf.clear();
        self.prev_quote_cr = false;

        loop {
            if !self.fill_buf(reader, next_rec)? {
                match state {
                    FieldState::StartField => {
                        self.commit_field(out, &mut col_idx, false, next_rec)?;
                    }
                    FieldState::InUnquoted => {
                        let trim = self.options.trim_whitespace;
                        self.commit_field(out, &mut col_idx, trim, next_rec)?;
                    }
                    FieldState::InQuoted => {
                        return Err(CsvError::new(
                            CsvErrorKind::UnexpectedEofInQuote,
                            next_rec,
                            self.line,
                        ));
                    }
                    FieldState::AfterQuote | FieldState::AfterQuoteTrim => {
                        self.commit_field(out, &mut col_idx, false, next_rec)?;
                    }
                }
                break;
            }

            let Some(&b) = self.buf.get(self.pos) else {
                break;
            };

            match state {
                FieldState::StartField => {
                    if b == self.options.delimiter {
                        self.pos = self.pos.saturating_add(1);
                        self.commit_field(out, &mut col_idx, false, next_rec)?;
                    } else if self.options.trim_whitespace && (b == b' ' || b == b'\t') {
                        self.pos = self.pos.saturating_add(1);
                    } else if b == b'"' {
                        self.pos = self.pos.saturating_add(1);
                        state = FieldState::InQuoted;
                    } else if matches!(b, b'\n' | b'\r') {
                        self.consume_record_end(reader, b, next_rec)?;
                        self.commit_field(out, &mut col_idx, false, next_rec)?;
                        break;
                    } else {
                        self.pos = self.pos.saturating_add(1);
                        self.field_buf.push(b);
                        state = FieldState::InUnquoted;
                    }
                }
                FieldState::InUnquoted => {
                    if b == self.options.delimiter {
                        self.pos = self.pos.saturating_add(1);
                        let trim = self.options.trim_whitespace;
                        self.commit_field(out, &mut col_idx, trim, next_rec)?;
                        state = FieldState::StartField;
                    } else if matches!(b, b'\n' | b'\r') {
                        self.consume_record_end(reader, b, next_rec)?;
                        let trim = self.options.trim_whitespace;
                        self.commit_field(out, &mut col_idx, trim, next_rec)?;
                        break;
                    } else if b == b'"' {
                        return Err(CsvError::new(
                            CsvErrorKind::InvalidQuote,
                            next_rec,
                            self.line,
                        ));
                    } else {
                        self.pos = self.pos.saturating_add(1);
                        self.field_buf.push(b);
                    }
                }
                FieldState::InQuoted => {
                    self.pos = self.pos.saturating_add(1);
                    if b == b'"' {
                        self.prev_quote_cr = false;
                        state = FieldState::AfterQuote;
                    } else {
                        self.field_buf.push(b);
                        if b == b'\r' {
                            self.line = self.line.saturating_add(1);
                            self.prev_quote_cr = true;
                        } else if b == b'\n' {
                            if !self.prev_quote_cr {
                                self.line = self.line.saturating_add(1);
                            }
                            self.prev_quote_cr = false;
                        } else {
                            self.prev_quote_cr = false;
                        }
                    }
                }
                FieldState::AfterQuote | FieldState::AfterQuoteTrim => {
                    match self.step_after_quote(reader, out, &mut col_idx, state, b, next_rec)? {
                        StepAction::Continue(next) => state = next,
                        StepAction::EndRecord => break,
                    }
                }
            }
        }

        out.fields.truncate(col_idx);
        self.record_number = next_rec;

        if is_header {
            self.expected_columns = Some(out.len());
        } else if let Some(expected) = self.expected_columns {
            if !self.options.flexible_column_count && out.len() != expected {
                return Err(CsvError::new(
                    CsvErrorKind::ColumnCountMismatch {
                        expected,
                        actual: out.len(),
                    },
                    self.record_number,
                    record_start_line,
                ));
            }
        } else {
            self.expected_columns = Some(out.len());
        }

        Ok(true)
    }

    fn ensure_headers_loaded(&mut self, reader: &mut dyn Read) -> Result<(), CsvError> {
        if self.headers_loaded {
            return Ok(());
        }
        self.headers_loaded = true;
        if !self.options.has_headers {
            return Ok(());
        }
        let mut hdr = CsvRecord::new();
        if self.read_raw_record(reader, &mut hdr, true)? {
            self.headers = Some(hdr);
        }
        Ok(())
    }
}

/// RFC 4180 準拠のストリーミング CSV / TSV リーダー
pub struct CsvReader<R> {
    reader: R,
    core: CsvReaderCore,
}

impl<R: Read> CsvReader<R> {
    /// 既定設定（`CsvOptions::new()`）でリーダーを生成します。
    pub fn new(reader: R) -> Self {
        Self::with_options(reader, CsvOptions::new())
    }

    /// 指定したオプションでリーダーを生成します。
    pub fn with_options(reader: R, options: CsvOptions) -> Self {
        Self {
            reader,
            core: CsvReaderCore::new(options),
        }
    }

    /// ヘッダ行を取得します（`has_headers == false` または空入力の場合は `None`）。
    pub fn headers(&mut self) -> Result<Option<&CsvRecord>, CsvError> {
        self.core.ensure_headers_loaded(&mut self.reader)?;
        Ok(self.core.headers.as_ref())
    }

    /// 次のレコードを読み取ります（終端到達時は `Ok(None)`）。
    pub fn read_record(&mut self) -> Result<Option<CsvRecord>, CsvError> {
        let mut rec = CsvRecord::new();
        if self.read_record_into(&mut rec)? {
            Ok(Some(rec))
        } else {
            Ok(None)
        }
    }

    /// 既存 `CsvRecord` バッファを再利用して 1 レコード読み取ります（省アロケーション）。
    pub fn read_record_into(&mut self, record: &mut CsvRecord) -> Result<bool, CsvError> {
        self.core.ensure_headers_loaded(&mut self.reader)?;
        self.core
            .read_raw_record(&mut self.reader, record, false)
    }

    /// 残りのすべてのレコードを読み取ります。
    pub fn read_all(&mut self) -> Result<Vec<CsvRecord>, CsvError> {
        let mut rows = Vec::new();
        while let Some(rec) = self.read_record()? {
            rows.push(rec);
        }
        Ok(rows)
    }

    /// 内部の `Read` インスタンスを取り出します。
    pub fn into_inner(self) -> R {
        self.reader
    }
}

impl<'a> CsvReader<&'a [u8]> {
    /// 文字列スライスから直接 `CsvReader` を生成します。
    pub fn from_str_slice(text: &'a str, options: CsvOptions) -> Self {
        Self::with_options(text.as_bytes(), options)
    }
}

fn write_bom_if_needed(
    out: &mut dyn Write,
    options: &CsvOptions,
    bom_written: &mut bool,
    record_num: usize,
) -> Result<(), CsvError> {
    if options.write_utf8_bom && !*bom_written {
        out.write_all(&UTF8_BOM)
            .map_err(|e| CsvError::new(CsvErrorKind::Io(e), record_num, 0))?;
        *bom_written = true;
    }
    Ok(())
}

fn write_field(
    out: &mut dyn Write,
    field: &str,
    options: &CsvOptions,
    is_first: bool,
    record_num: usize,
) -> Result<(), CsvError> {
    if !is_first {
        let delim = [options.delimiter];
        out.write_all(&delim)
            .map_err(|e| CsvError::new(CsvErrorKind::Io(e), record_num, 0))?;
    }

    let bytes = field.as_bytes();
    let needs_quote = bytes
        .iter()
        .any(|&b| b == options.delimiter || b == b'"' || b == b'\r' || b == b'\n')
        || bytes.first().is_some_and(|&b| b == b' ' || b == b'\t')
        || bytes.last().is_some_and(|&b| b == b' ' || b == b'\t');

    if !needs_quote {
        out.write_all(bytes)
            .map_err(|e| CsvError::new(CsvErrorKind::Io(e), record_num, 0))?;
        return Ok(());
    }

    out.write_all(b"\"")
        .map_err(|e| CsvError::new(CsvErrorKind::Io(e), record_num, 0))?;
    for (idx, part) in field.split('"').enumerate() {
        if idx > 0 {
            out.write_all(b"\"\"")
                .map_err(|e| CsvError::new(CsvErrorKind::Io(e), record_num, 0))?;
        }
        if !part.is_empty() {
            out.write_all(part.as_bytes())
                .map_err(|e| CsvError::new(CsvErrorKind::Io(e), record_num, 0))?;
        }
    }
    out.write_all(b"\"")
        .map_err(|e| CsvError::new(CsvErrorKind::Io(e), record_num, 0))?;
    Ok(())
}

fn write_line_end(
    out: &mut dyn Write,
    options: &CsvOptions,
    record_num: usize,
) -> Result<(), CsvError> {
    let nl: &[u8] = if options.write_crlf { b"\r\n" } else { b"\n" };
    out.write_all(nl)
        .map_err(|e| CsvError::new(CsvErrorKind::Io(e), record_num, 0))
}

/// RFC 4180 準拠のストリーミング CSV / TSV ライター
pub struct CsvWriter<W> {
    writer: W,
    options: CsvOptions,
    bom_written: bool,
    record_number: usize,
}

impl<W: Write> CsvWriter<W> {
    /// 既定設定（`CsvOptions::new()`）でライターを生成します。
    pub fn new(writer: W) -> Self {
        Self::with_options(writer, CsvOptions::new())
    }

    /// 指定したオプションでライターを生成します。
    pub fn with_options(writer: W, options: CsvOptions) -> Self {
        Self {
            writer,
            options,
            bom_written: false,
            record_number: 0,
        }
    }

    /// 1 レコード分のフィールド列を書き込みます。
    pub fn write_record<I, S>(&mut self, fields: I) -> Result<(), CsvError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let next_rec = self.record_number.saturating_add(1);
        write_bom_if_needed(
            &mut self.writer,
            &self.options,
            &mut self.bom_written,
            next_rec,
        )?;
        for (idx, field) in fields.into_iter().enumerate() {
            write_field(
                &mut self.writer,
                field.as_ref(),
                &self.options,
                idx == 0,
                next_rec,
            )?;
        }
        write_line_end(&mut self.writer, &self.options, next_rec)?;
        self.record_number = next_rec;
        Ok(())
    }

    /// 内部バッファをフラッシュします。
    pub fn flush(&mut self) -> Result<(), CsvError> {
        self.writer
            .flush()
            .map_err(|e| CsvError::new(CsvErrorKind::Io(e), self.record_number, 0))
    }

    /// 内部の `Write` インスタンスを取り出します。
    pub fn into_inner(self) -> W {
        self.writer
    }
}

impl CsvWriter<Vec<u8>> {
    /// ヘッダと行スライスから直接 CSV / TSV 文字列を生成します。
    pub fn write_to_string(
        options: CsvOptions,
        headers: Option<&[&str]>,
        rows: &[&[&str]],
    ) -> Result<String, CsvError> {
        let mut writer = Self::with_options(Vec::new(), options);
        if let Some(hdr) = headers {
            writer.write_record(hdr.iter().copied())?;
        }
        for row in rows {
            writer.write_record(row.iter().copied())?;
        }
        writer.flush()?;
        let bytes = writer.into_inner();
        String::from_utf8(bytes).map_err(|_| CsvError::new(CsvErrorKind::InvalidUtf8, 0, 0))
    }
}
