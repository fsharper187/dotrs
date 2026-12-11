use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use crate::io::{AsyncRead, AsyncWrite, IoError, IoErrorKind, Read, Write};

use super::error::{DEFAULT_MAX_DEPTH, JsonError, JsonErrorKind, JsonOptions, JsonResult};
use super::ser_de::{JsonDeserialize, JsonSerialize, JsonSerializer};
use super::value::{JsonObject, JsonValue};

const LINES_BUF_SIZE: usize = 4096;

fn decode_pointer_token<'a>(token: &'a str) -> Option<Cow<'a, str>> {
    if !token.contains('~') {
        return Some(Cow::Borrowed(token));
    }
    let bytes = token.as_bytes();
    let mut out = String::with_capacity(token.len());
    let mut chunk_start = 0usize;
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'~' {
            if chunk_start < i {
                let part = token.get(chunk_start..i)?;
                out.push_str(part);
            }
            let escaped = bytes.get(i.saturating_add(1))?;
            match escaped {
                b'0' => out.push('~'),
                b'1' => out.push('/'),
                _ => return None,
            }
            i = i.saturating_add(2);
            chunk_start = i;
        } else {
            i = i.saturating_add(1);
        }
    }
    if chunk_start < bytes.len() {
        let tail = token.get(chunk_start..)?;
        out.push_str(tail);
    }
    Some(Cow::Owned(out))
}

fn parse_pointer_index(token: &str) -> Option<usize> {
    let bytes = token.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes == b"0" {
        return Some(0);
    }
    let first = bytes.first()?;
    if !matches!(first, b'1'..=b'9') {
        return None;
    }
    let mut acc: usize = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(acc)
}

fn merge_patch_inner(target: &mut JsonValue, patch: &JsonValue, depth: usize) {
    let JsonValue::Object(patch_obj) = patch else {
        *target = patch.clone();
        return;
    };
    if depth >= DEFAULT_MAX_DEPTH {
        return;
    }
    if !target.is_object() {
        *target = JsonValue::Object(JsonObject::new());
    }
    let Some(target_obj) = target.as_object_mut() else {
        return;
    };
    for (key, patch_val) in patch_obj.iter() {
        if patch_val.is_null() {
            target_obj.remove(key);
        } else if let Some(existing) = target_obj.get_mut(key) {
            merge_patch_inner(existing, patch_val, depth.saturating_add(1));
        } else {
            let mut created = JsonValue::Null;
            merge_patch_inner(&mut created, patch_val, depth.saturating_add(1));
            target_obj.insert(key.clone(), created);
        }
    }
}

impl JsonValue {
    /// RFC 6901 JSON Pointer で値を参照します（例: `"/users/0/name"`, `""` はルート）。
    ///
    /// 不正なポインタ（非空かつ `'/'` 始まりでない、不正な `~` エスケープ、先行ゼロ配列添字 `"01"` 等）は `None` を返します。
    pub fn pointer(&self, pointer: &str) -> Option<&JsonValue> {
        if pointer.is_empty() {
            return Some(self);
        }
        let rest = pointer.strip_prefix('/')?;
        let mut current = self;
        for raw_token in rest.split('/') {
            let key = decode_pointer_token(raw_token)?;
            current = match current {
                Self::Object(obj) => obj.get(key.as_ref())?,
                Self::Array(arr) => {
                    let idx = parse_pointer_index(key.as_ref())?;
                    arr.get(idx)?
                }
                _ => return None,
            };
        }
        Some(current)
    }

    /// RFC 6901 JSON Pointer で可変参照を取得します。
    pub fn pointer_mut(&mut self, pointer: &str) -> Option<&mut JsonValue> {
        if pointer.is_empty() {
            return Some(self);
        }
        let rest = pointer.strip_prefix('/')?;
        let mut current = self;
        for raw_token in rest.split('/') {
            let key = decode_pointer_token(raw_token)?;
            current = match current {
                Self::Object(obj) => obj.get_mut(key.as_ref())?,
                Self::Array(arr) => {
                    let idx = parse_pointer_index(key.as_ref())?;
                    arr.get_mut(idx)?
                }
                _ => return None,
            };
        }
        Some(current)
    }

    /// RFC 7396 JSON Merge Patch を自身へインプレース適用します。
    ///
    /// `patch` がオブジェクトの場合、キー値が `Null` のプロパティは削除し、非 `Null` 値は再帰マージまたは上書きします。
    pub fn merge_patch(&mut self, patch: &JsonValue) {
        merge_patch_inner(self, patch, 0);
    }
}

fn strip_utf8_bom(text: &str) -> &str {
    text.strip_prefix('\u{FEFF}').unwrap_or(text)
}

fn encode_json_line<T: JsonSerialize + ?Sized>(
    value: &T,
    options: &JsonOptions,
) -> JsonResult<Vec<u8>> {
    let compact_opts = options.with_write_indented(false);
    let mut bytes = JsonSerializer::serialize_to_vec_with_options(value, &compact_opts)?;
    bytes.push(b'\n');
    Ok(bytes)
}

impl JsonSerializer {
    pub fn serialize_to_writer_with_options<T: JsonSerialize + ?Sized, W: Write>(
        out: &mut W,
        value: &T,
        options: &JsonOptions,
    ) -> JsonResult<()> {
        let bytes = Self::serialize_to_vec_with_options(value, options)?;
        out.write_all(&bytes)?;
        out.flush()?;
        Ok(())
    }

    pub fn deserialize_from_reader_with_options<T: JsonDeserialize, R: Read>(
        reader: &mut R,
        options: &JsonOptions,
    ) -> JsonResult<T> {
        let mut text = String::new();
        reader.read_to_string(&mut text)?;
        Self::deserialize_with_options(strip_utf8_bom(&text), options)
    }

    pub async fn serialize_to_writer_async<T: JsonSerialize + ?Sized, W: AsyncWrite>(
        out: &mut W,
        value: &T,
    ) -> JsonResult<()> {
        Self::serialize_to_writer_with_options_async(out, value, &JsonOptions::new()).await
    }

    pub async fn serialize_to_writer_with_options_async<
        T: JsonSerialize + ?Sized,
        W: AsyncWrite,
    >(
        out: &mut W,
        value: &T,
        options: &JsonOptions,
    ) -> JsonResult<()> {
        let bytes = Self::serialize_to_vec_with_options(value, options)?;
        out.write_all_async(&bytes).await?;
        out.flush_async().await?;
        Ok(())
    }

    pub async fn deserialize_from_reader_async<T: JsonDeserialize, R: AsyncRead>(
        reader: &mut R,
    ) -> JsonResult<T> {
        Self::deserialize_from_reader_with_options_async(reader, &JsonOptions::new()).await
    }

    pub async fn deserialize_from_reader_with_options_async<T: JsonDeserialize, R: AsyncRead>(
        reader: &mut R,
        options: &JsonOptions,
    ) -> JsonResult<T> {
        let mut text = String::new();
        reader.read_to_string_async(&mut text).await?;
        Self::deserialize_with_options(strip_utf8_bom(&text), options)
    }

    /// 1 行 1 JSON（NDJSON / JSON Lines）としてコンパクト JSON + `\n` を書き込みます。
    pub fn write_line<T: JsonSerialize + ?Sized, W: Write>(
        out: &mut W,
        value: &T,
    ) -> JsonResult<()> {
        Self::write_line_with_options(out, value, &JsonOptions::new())
    }

    /// オプション付きで 1 行 1 JSON（`write_indented` は常に無効）を書き込みます。
    pub fn write_line_with_options<T: JsonSerialize + ?Sized, W: Write>(
        out: &mut W,
        value: &T,
        options: &JsonOptions,
    ) -> JsonResult<()> {
        let bytes = encode_json_line(value, options)?;
        out.write_all(&bytes)?;
        out.flush()?;
        Ok(())
    }

    /// 非同期で 1 行 1 JSON（NDJSON / JSON Lines）を書き込みます。
    pub async fn write_line_async<T: JsonSerialize + ?Sized, W: AsyncWrite>(
        out: &mut W,
        value: &T,
    ) -> JsonResult<()> {
        Self::write_line_with_options_async(out, value, &JsonOptions::new()).await
    }

    /// 非同期・オプション付きで 1 行 1 JSON（`write_indented` は常に無効）を書き込みます。
    pub async fn write_line_with_options_async<T: JsonSerialize + ?Sized, W: AsyncWrite>(
        out: &mut W,
        value: &T,
        options: &JsonOptions,
    ) -> JsonResult<()> {
        let bytes = encode_json_line(value, options)?;
        out.write_all_async(&bytes).await?;
        out.flush_async().await?;
        Ok(())
    }
}

enum ScanLineOutcome {
    Complete,
    NeedMoreData,
}

struct LinesCore {
    options: JsonOptions,
    buf: Box<[u8; LINES_BUF_SIZE]>,
    pos: usize,
    len: usize,
    eof: bool,
    started: bool,
    line_number: usize,
    line_buf: Vec<u8>,
}

impl LinesCore {
    fn new(options: JsonOptions) -> Self {
        Self {
            options,
            buf: Box::new([0u8; LINES_BUF_SIZE]),
            pos: 0,
            len: 0,
            eof: false,
            started: false,
            line_number: 0,
            line_buf: Vec::new(),
        }
    }

    fn record_read_count(&mut self, n: usize) -> JsonResult<bool> {
        if n == 0 {
            self.eof = true;
            return Ok(false);
        }
        if n > self.buf.len() {
            return Err(JsonError::from(IoError::new(
                IoErrorKind::InvalidData,
                "読み取りサイズが内部バッファ長を超えました",
            ))
            .with_line_number(self.line_number.saturating_add(1)));
        }
        self.pos = 0;
        self.len = n;
        Ok(true)
    }

    fn consume_available_chunk(&mut self) -> ScanLineOutcome {
        if self.pos >= self.len {
            return ScanLineOutcome::NeedMoreData;
        }
        let Some(avail) = self.buf.get(self.pos..self.len) else {
            self.pos = self.len;
            return ScanLineOutcome::NeedMoreData;
        };
        if let Some(rel) = avail.iter().position(|&b| b == b'\n') {
            if let Some(head) = avail.get(..rel) {
                self.line_buf.extend_from_slice(head);
            }
            self.pos = self.pos.saturating_add(rel).saturating_add(1);
            ScanLineOutcome::Complete
        } else {
            self.line_buf.extend_from_slice(avail);
            self.pos = self.len;
            ScanLineOutcome::NeedMoreData
        }
    }

    fn parse_buffered_line(&mut self) -> JsonResult<Option<JsonValue>> {
        self.line_number = self.line_number.saturating_add(1);
        let text = core::str::from_utf8(&self.line_buf).map_err(|_| {
            JsonError::semantic(JsonErrorKind::InvalidUtf8).with_line_number(self.line_number)
        })?;
        let without_bom = if !self.started {
            self.started = true;
            strip_utf8_bom(text)
        } else {
            text
        };
        let clean = without_bom.strip_suffix('\r').unwrap_or(without_bom);
        if clean.trim().is_empty() {
            return Ok(None);
        }
        JsonValue::parse_with_options(clean, &self.options)
            .map(Some)
            .map_err(|e| e.with_line_number(self.line_number))
    }
}

/// 行単位で NDJSON / JSON Lines を逐次読み取りデシリアライズするストリーミングリーダー
pub struct JsonLinesReader<R> {
    reader: R,
    core: LinesCore,
}

impl<R> JsonLinesReader<R> {
    pub fn new(reader: R) -> Self {
        Self::with_options(reader, JsonOptions::new())
    }

    pub fn with_options(reader: R, options: JsonOptions) -> Self {
        Self {
            reader,
            core: LinesCore::new(options),
        }
    }

    pub fn line_number(&self) -> usize {
        self.core.line_number
    }

    pub fn into_inner(self) -> R {
        self.reader
    }
}

impl<R: Read> JsonLinesReader<R> {
    fn read_raw_line(&mut self) -> JsonResult<bool> {
        self.core.line_buf.clear();
        loop {
            match self.core.consume_available_chunk() {
                ScanLineOutcome::Complete => return Ok(true),
                ScanLineOutcome::NeedMoreData => {
                    if self.core.eof {
                        return Ok(!self.core.line_buf.is_empty());
                    }
                    let n = self
                        .reader
                        .read(self.core.buf.as_mut_slice())
                        .map_err(|e| {
                            JsonError::from(e)
                                .with_line_number(self.core.line_number.saturating_add(1))
                        })?;
                    if !self.core.record_read_count(n)? {
                        return Ok(!self.core.line_buf.is_empty());
                    }
                }
            }
        }
    }

    pub fn next_value(&mut self) -> JsonResult<Option<JsonValue>> {
        while self.read_raw_line()? {
            if let Some(val) = self.core.parse_buffered_line()? {
                return Ok(Some(val));
            }
        }
        Ok(None)
    }

    pub fn next_item<T: JsonDeserialize>(&mut self) -> JsonResult<Option<T>> {
        let Some(val) = self.next_value()? else {
            return Ok(None);
        };
        T::from_json_value_with_options(&val, &self.core.options)
            .map(Some)
            .map_err(|e| e.with_line_number(self.core.line_number))
    }
}

impl<R: AsyncRead> JsonLinesReader<R> {
    async fn read_raw_line_async(&mut self) -> JsonResult<bool> {
        self.core.line_buf.clear();
        loop {
            match self.core.consume_available_chunk() {
                ScanLineOutcome::Complete => return Ok(true),
                ScanLineOutcome::NeedMoreData => {
                    if self.core.eof {
                        return Ok(!self.core.line_buf.is_empty());
                    }
                    let n = self
                        .reader
                        .read_async(self.core.buf.as_mut_slice())
                        .await
                        .map_err(|e| {
                            JsonError::from(e)
                                .with_line_number(self.core.line_number.saturating_add(1))
                        })?;
                    if !self.core.record_read_count(n)? {
                        return Ok(!self.core.line_buf.is_empty());
                    }
                }
            }
        }
    }

    pub async fn next_value_async(&mut self) -> JsonResult<Option<JsonValue>> {
        while self.read_raw_line_async().await? {
            if let Some(val) = self.core.parse_buffered_line()? {
                return Ok(Some(val));
            }
        }
        Ok(None)
    }

    pub async fn next_item_async<T: JsonDeserialize>(&mut self) -> JsonResult<Option<T>> {
        let Some(val) = self.next_value_async().await? else {
            return Ok(None);
        };
        T::from_json_value_with_options(&val, &self.core.options)
            .map(Some)
            .map_err(|e| e.with_line_number(self.core.line_number))
    }
}
