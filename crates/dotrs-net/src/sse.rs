use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use dotrs_async::CancellationToken;
use dotrs_core::System::IO::{AsyncRead, IoError, IoErrorKind, IoResult, Read};
#[cfg(feature = "json")]
use dotrs_core::System::Text::Json::{JsonDeserialize, JsonError, JsonSerializer, JsonValue};

use crate::http::client::HttpResponseStream;

const DEFAULT_MAX_LINE_BYTES: usize = 256 * 1024;
const DEFAULT_MAX_EVENT_DATA_BYTES: usize = 4 * 1024 * 1024;
const SSE_READ_BUF_SIZE: usize = 4096;
const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Server-Sent Events (SSE) で受信した 1 件のイベント（.NET の `SseItem<string>` に相当）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SseEvent {
    event_type: String,
    data: String,
    last_event_id: Option<String>,
    retry: Option<Duration>,
}

impl SseEvent {
    /// イベント種別（`event:` 未指定時は `"message"`）を返します。
    pub fn event_type(&self) -> &str {
        &self.event_type
    }

    /// イベントデータ本体（複数行 `data:` を `\n` で結合した文字列）を返します。
    pub fn data(&self) -> &str {
        &self.data
    }

    /// このイベント確定時点の `Last-Event-ID` を返します。
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref()
    }

    /// サーバーが指定した再接続待機時間 (`retry:`) があれば返します。
    pub const fn retry(&self) -> Option<Duration> {
        self.retry
    }

    /// `data()` を `JsonValue` として解析します（`json` feature 有効時）。
    #[cfg(feature = "json")]
    pub fn parse_json(&self) -> Result<JsonValue, JsonError> {
        JsonValue::parse(&self.data)
    }

    /// `data()` を JSON として型 `T` へデシリアライズします（`json` feature 有効時）。
    #[cfg(feature = "json")]
    pub fn deserialize_json<T: JsonDeserialize>(&self) -> Result<T, JsonError> {
        JsonSerializer::deserialize(&self.data)
    }
}

/// `SseParser` / `SseReader` のメモリ保護上限設定
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SseOptions {
    /// 1 行あたりの最大バイト長（既定: 256 KiB）
    pub max_line_bytes: usize,
    /// 1 イベントあたり蓄積できる `data` の最大バイト長（既定: 4 MiB）
    pub max_event_data_bytes: usize,
}

impl Default for SseOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl SseOptions {
    /// 既定値（1 行 256 KiB・1 イベントデータ 4 MiB）で `SseOptions` を生成します。
    pub const fn new() -> Self {
        Self {
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            max_event_data_bytes: DEFAULT_MAX_EVENT_DATA_BYTES,
        }
    }

    /// 1 行あたりの最大バイト長を設定します。
    pub const fn with_max_line_bytes(mut self, max_bytes: usize) -> Self {
        self.max_line_bytes = max_bytes;
        self
    }

    /// 1 イベントあたり蓄積できる `data` の最大バイト長を設定します。
    pub const fn with_max_event_data_bytes(mut self, max_bytes: usize) -> Self {
        self.max_event_data_bytes = max_bytes;
        self
    }
}

/// チャンク境界跨ぎ・改行揺れに対応した増分 SSE パーサー（.NET の `SseParser` に相当）
pub struct SseParser {
    options: SseOptions,
    bom_checked: bool,
    bom_buf: [u8; 3],
    bom_len: usize,
    pending_cr: bool,
    line_buf: Vec<u8>,
    event_type: String,
    data_buf: String,
    has_data: bool,
    last_event_id: Option<String>,
    reconnection_time: Option<Duration>,
    events: VecDeque<SseEvent>,
}

impl fmt::Debug for SseParser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SseParser")
            .field("options", &self.options)
            .field("queued_events", &self.events.len())
            .field("last_event_id", &self.last_event_id)
            .field("reconnection_time", &self.reconnection_time)
            .finish()
    }
}

impl Default for SseParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SseParser {
    /// 既定の上限設定で新しい `SseParser` を生成します。
    pub const fn new() -> Self {
        Self::with_options(SseOptions::new())
    }

    /// 指定した `SseOptions` で新しい `SseParser` を生成します。
    pub const fn with_options(options: SseOptions) -> Self {
        Self {
            options,
            bom_checked: false,
            bom_buf: [0u8; 3],
            bom_len: 0,
            pending_cr: false,
            line_buf: Vec::new(),
            event_type: String::new(),
            data_buf: String::new(),
            has_data: false,
            last_event_id: None,
            reconnection_time: None,
            events: VecDeque::new(),
        }
    }

    /// 受信したバイト列チャンクを増分解析し、確定したイベントを内部キューへ積みます。
    pub fn push_bytes(&mut self, chunk: &[u8]) -> IoResult<()> {
        let mut rest = chunk;
        while !self.bom_checked {
            let Some((&b, tail)) = rest.split_first() else {
                return Ok(());
            };
            rest = tail;

            if UTF8_BOM.get(self.bom_len) == Some(&b) {
                if self.bom_len == 2 {
                    self.bom_checked = true;
                    self.bom_len = 0;
                } else {
                    if let Some(slot) = self.bom_buf.get_mut(self.bom_len) {
                        *slot = b;
                    }
                    self.bom_len = self.bom_len.saturating_add(1);
                }
            } else {
                self.bom_checked = true;
                let buffered = self.bom_len;
                self.bom_len = 0;
                let tmp = self.bom_buf;
                if let Some(prefix) = tmp.get(..buffered)
                    && !prefix.is_empty()
                {
                    self.feed_normalized_bytes(prefix)?;
                }
                self.feed_normalized_bytes(core::slice::from_ref(&b))?;
            }
        }

        if !rest.is_empty() {
            self.feed_normalized_bytes(rest)?;
        }
        Ok(())
    }

    /// ストリームの終端 (EOF) を通知し、未確定の行およびイベントを仕様通り破棄します。
    pub fn finish(&mut self) -> IoResult<()> {
        if !self.bom_checked {
            self.bom_checked = true;
            if self.bom_len > 0 {
                let buffered = self.bom_len;
                self.bom_len = 0;
                let tmp = self.bom_buf;
                if let Some(prefix) = tmp.get(..buffered) {
                    self.append_line_bytes(prefix)?;
                }
            }
        }

        if !self.line_buf.is_empty() && core::str::from_utf8(&self.line_buf).is_err() {
            self.clear_on_error();
            return Err(IoError::new(
                IoErrorKind::InvalidUtf8,
                "SSE ストリームに不正な UTF-8 バイト列が含まれています",
            ));
        }

        // WHATWG SSE 仕様に従い、最後の空行前に EOF へ達した未確定行・イベントは破棄する
        self.clear_pending_state();
        Ok(())
    }

    /// 解析完了済みイベントを FIFO 順で 1 件取り出します。
    pub fn pop_event(&mut self) -> Option<SseEvent> {
        self.events.pop_front()
    }

    /// 最後に有効な `id:` フィールドで更新された `Last-Event-ID` を返します。
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref()
    }

    /// 最後に有効な `retry:` フィールドで更新された再接続待機時間を返します。
    pub const fn reconnection_time(&self) -> Option<Duration> {
        self.reconnection_time
    }

    fn clear_pending_state(&mut self) {
        self.pending_cr = false;
        self.line_buf.clear();
        self.event_type.clear();
        self.data_buf.clear();
        self.has_data = false;
    }

    fn clear_on_error(&mut self) {
        self.pending_cr = false;
        self.line_buf = Vec::new();
        self.event_type = String::new();
        self.data_buf = String::new();
        self.has_data = false;
    }

    fn feed_normalized_bytes(&mut self, mut bytes: &[u8]) -> IoResult<()> {
        while !bytes.is_empty() {
            if self.pending_cr {
                self.pending_cr = false;
                if bytes.first() == Some(&b'\n') {
                    bytes = bytes.get(1..).unwrap_or(&[]);
                    continue;
                }
            }

            match bytes.iter().position(|&b| b == b'\r' || b == b'\n') {
                Some(pos) => {
                    let segment = bytes.get(..pos).unwrap_or(&[]);
                    if !segment.is_empty() {
                        self.append_line_bytes(segment)?;
                    }
                    let delim = bytes.get(pos).copied().unwrap_or(b'\n');
                    bytes = bytes.get(pos.saturating_add(1)..).unwrap_or(&[]);
                    if delim == b'\r' {
                        self.pending_cr = true;
                    }
                    self.process_complete_line()?;
                }
                None => {
                    self.append_line_bytes(bytes)?;
                    break;
                }
            }
        }
        Ok(())
    }

    fn append_line_bytes(&mut self, segment: &[u8]) -> IoResult<()> {
        let next_len = self.line_buf.len().checked_add(segment.len());
        if next_len.is_none_or(|len| len > self.options.max_line_bytes) {
            self.clear_on_error();
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "SSE の 1 行あたりの最大バイト長を超過しました",
            ));
        }
        self.line_buf.extend_from_slice(segment);
        Ok(())
    }

    fn process_complete_line(&mut self) -> IoResult<()> {
        if self.line_buf.is_empty() {
            self.dispatch_event();
            return Ok(());
        }

        let mut raw_line = core::mem::take(&mut self.line_buf);
        let res = match core::str::from_utf8(&raw_line) {
            Ok(line) => self.process_field_line(line),
            Err(_) => {
                self.clear_on_error();
                return Err(IoError::new(
                    IoErrorKind::InvalidUtf8,
                    "SSE ストリームに不正な UTF-8 バイト列が含まれています",
                ));
            }
        };
        res?;
        raw_line.clear();
        self.line_buf = raw_line;
        Ok(())
    }

    fn process_field_line(&mut self, line: &str) -> IoResult<()> {
        if line.starts_with(':') {
            return Ok(());
        }

        let (field, value) = match line.split_once(':') {
            Some((f, rest)) => (f, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line, ""),
        };

        match field {
            "event" => {
                self.event_type.clear();
                self.event_type.push_str(value);
            }
            "data" => {
                let extra = if self.has_data {
                    value.len().checked_add(1)
                } else {
                    Some(value.len())
                };
                let next_len = extra.and_then(|n| self.data_buf.len().checked_add(n));
                if next_len.is_none_or(|len| len > self.options.max_event_data_bytes) {
                    self.clear_on_error();
                    return Err(IoError::new(
                        IoErrorKind::InvalidData,
                        "SSE の 1 イベントあたりの最大データサイズを超過しました",
                    ));
                }
                if self.has_data {
                    self.data_buf.push('\n');
                }
                self.data_buf.push_str(value);
                self.has_data = true;
            }
            "id" => {
                if !value.contains('\0') {
                    self.last_event_id = Some(String::from(value));
                }
            }
            "retry" => {
                if !value.is_empty()
                    && value.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(ms) = value.parse::<u64>()
                {
                    self.reconnection_time = Some(Duration::from_millis(ms));
                }
            }
            _ => {}
        }

        Ok(())
    }

    fn dispatch_event(&mut self) {
        if self.has_data {
            let event_type = if self.event_type.is_empty() {
                String::from("message")
            } else {
                core::mem::take(&mut self.event_type)
            };
            let data = core::mem::take(&mut self.data_buf);
            self.has_data = false;
            self.events.push_back(SseEvent {
                event_type,
                data,
                last_event_id: self.last_event_id.clone(),
                retry: self.reconnection_time,
            });
        } else {
            self.event_type.clear();
            self.data_buf.clear();
        }
    }
}

/// 同期・非同期ストリームや `HttpResponseStream` から `SseEvent` を順次読み出すリーダー
#[derive(Debug)]
pub struct SseReader<R> {
    reader: R,
    parser: SseParser,
    eof: bool,
}

impl<R> SseReader<R> {
    /// 既定の `SseOptions` で `SseReader` を生成します。
    pub const fn new(reader: R) -> Self {
        Self::with_options(reader, SseOptions::new())
    }

    /// 指定した `SseOptions` で `SseReader` を生成します。
    pub const fn with_options(reader: R, options: SseOptions) -> Self {
        Self {
            reader,
            parser: SseParser::with_options(options),
            eof: false,
        }
    }

    /// 内部パーサーへの不変参照を返します。
    pub const fn parser(&self) -> &SseParser {
        &self.parser
    }

    /// 内部リーダーの所有権を取り出します。
    pub fn into_inner(self) -> R {
        self.reader
    }
}

fn next_event_dyn(
    reader: &mut dyn Read,
    parser: &mut SseParser,
    eof: &mut bool,
) -> IoResult<Option<SseEvent>> {
    if let Some(ev) = parser.pop_event() {
        return Ok(Some(ev));
    }
    if *eof {
        return Ok(None);
    }

    let mut buf = [0u8; SSE_READ_BUF_SIZE];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            *eof = true;
            parser.finish()?;
            return Ok(parser.pop_event());
        }
        let chunk = buf.get(..n).ok_or_else(|| {
            IoError::new(
                IoErrorKind::InvalidData,
                "SSE ストリームの読み取り長がバッファ上限を超えました",
            )
        })?;
        parser.push_bytes(chunk)?;
        if let Some(ev) = parser.pop_event() {
            return Ok(Some(ev));
        }
    }
}

impl<R: Read> SseReader<R> {
    /// 同期ストリームから次の `SseEvent` を 1 件読み出します。EOF 到達時は `Ok(None)` を返します。
    pub fn next_event(&mut self) -> IoResult<Option<SseEvent>> {
        next_event_dyn(&mut self.reader, &mut self.parser, &mut self.eof)
    }
}

impl<R: AsyncRead> SseReader<R> {
    /// 非同期ストリームから次の `SseEvent` を 1 件読み出します。EOF 到達時は `Ok(None)` を返します。
    pub async fn next_event_async(&mut self) -> IoResult<Option<SseEvent>> {
        if let Some(ev) = self.parser.pop_event() {
            return Ok(Some(ev));
        }
        if self.eof {
            return Ok(None);
        }

        let mut buf = [0u8; SSE_READ_BUF_SIZE];
        loop {
            let n = self.reader.read_async(&mut buf).await?;
            if n == 0 {
                self.eof = true;
                self.parser.finish()?;
                return Ok(self.parser.pop_event());
            }
            let chunk = buf.get(..n).ok_or_else(|| {
                IoError::new(
                    IoErrorKind::InvalidData,
                    "SSE ストリームの読み取り長がバッファ上限を超えました",
                )
            })?;
            self.parser.push_bytes(chunk)?;
            if let Some(ev) = self.parser.pop_event() {
                return Ok(Some(ev));
            }
        }
    }
}

impl SseReader<HttpResponseStream> {
    /// `CancellationToken` で中断可能な状態で `HttpResponseStream` から次の `SseEvent` を 1 件読み出します。
    pub async fn next_event_with_token_async(
        &mut self,
        token: &CancellationToken,
    ) -> IoResult<Option<SseEvent>> {
        if let Some(ev) = self.parser.pop_event() {
            return Ok(Some(ev));
        }
        if self.eof {
            return Ok(None);
        }

        let mut buf = [0u8; SSE_READ_BUF_SIZE];
        loop {
            let n = self.reader.read_with_token_async(&mut buf, token).await?;
            if n == 0 {
                self.eof = true;
                self.parser.finish()?;
                return Ok(self.parser.pop_event());
            }
            let chunk = buf.get(..n).ok_or_else(|| {
                IoError::new(
                    IoErrorKind::InvalidData,
                    "SSE ストリームの読み取り長がバッファ上限を超えました",
                )
            })?;
            self.parser.push_bytes(chunk)?;
            if let Some(ev) = self.parser.pop_event() {
                return Ok(Some(ev));
            }
        }
    }
}
