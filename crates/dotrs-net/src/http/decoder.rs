use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use dotrs_core::System::IO::{IoError, IoErrorKind, IoResult};

use super::headers::validate_header_name;
use super::{HttpError, HttpHeaders, HttpMethod, HttpResult, HttpStatusCode};

const DECODE_STEP_INPUT_CAP: usize = 4096;
const COMPACT_THRESHOLD_BYTES: usize = 8192;
const INTERMEDIATE_STAGE_PAD_BYTES: usize = 64 * 1024;

/// 外部圧縮クレート（`dotrs-compression` 等）を `HttpClient` へ差し込むためのデコーダトレイト
pub trait ContentDecoder: Send {
    /// `input` を逐次展開して `output` へ追記し、今回 `input` から消費したバイト数を返します。
    /// `eof == true` のときは終端フラッシュ・トレーラー整合検証まで完了させてください。
    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, eof: bool) -> IoResult<usize>;
}

/// `Content-Encoding` 名に対応する `ContentDecoder` インスタンスを生成するファクトリ関数型
pub type ContentDecoderFactory = Arc<dyn Fn() -> IoResult<Box<dyn ContentDecoder>> + Send + Sync>;

/// `HttpClient` へ登録された `ContentDecoder` ファクトリ群の管理レジストリ
#[derive(Clone)]
pub(crate) struct DecoderRegistry {
    entries: Vec<(String, ContentDecoderFactory)>,
}

impl fmt::Debug for DecoderRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.entries.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("DecoderRegistry")
            .field("encodings", &names)
            .finish()
    }
}

impl DecoderRegistry {
    pub(crate) const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub(crate) fn register<F>(&mut self, encoding: &str, factory: F) -> HttpResult<()>
    where
        F: Fn() -> IoResult<Box<dyn ContentDecoder>> + Send + Sync + 'static,
    {
        validate_header_name(encoding)?;
        if encoding.eq_ignore_ascii_case("identity") {
            return Err(HttpError::InvalidHeader(
                "identity エンコーディングは上書き登録できません",
            ));
        }

        let normalized = encoding.to_ascii_lowercase();
        let wrapped: ContentDecoderFactory = Arc::new(factory);
        if let Some((_, slot)) = self.entries.iter_mut().find(|(k, _)| k == &normalized) {
            *slot = wrapped;
        } else {
            self.entries.push((normalized, wrapped));
        }
        Ok(())
    }

    pub(crate) fn apply_accept_encoding(&self, auto_decompress: bool, headers: &mut HttpHeaders) {
        if !auto_decompress
            || self.entries.is_empty()
            || headers.contains("Accept-Encoding")
            || headers.contains("Range")
        {
            return;
        }

        let mut value = String::new();
        for (i, (name, _)) in self.entries.iter().enumerate() {
            if i > 0 {
                value.push_str(", ");
            }
            value.push_str(name);
        }
        let _ = headers.set("Accept-Encoding", &value);
    }

    pub(crate) fn prepare_pipeline(
        &self,
        auto_decompress: bool,
        request_method: HttpMethod,
        status: HttpStatusCode,
        headers: &mut HttpHeaders,
        max_output_bytes: usize,
    ) -> HttpResult<Option<DecompressPipeline>> {
        if !auto_decompress
            || self.entries.is_empty()
            || request_method == HttpMethod::Head
            || (request_method == HttpMethod::Connect && status.is_success())
            || status.is_informational()
            || status == HttpStatusCode::NO_CONTENT
            || status == HttpStatusCode::NOT_MODIFIED
        {
            return Ok(None);
        }

        if !headers.contains("Content-Encoding") {
            return Ok(None);
        }

        let mut factories: Vec<&ContentDecoderFactory> = Vec::new();
        for raw in headers.get_all("Content-Encoding") {
            for part in raw.split(',') {
                let token = part.trim_matches(|c| c == ' ' || c == '\t');
                if token.is_empty() {
                    return Ok(None);
                }
                if token.eq_ignore_ascii_case("identity") {
                    continue;
                }
                let Some((_, factory)) = self
                    .entries
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(token))
                else {
                    return Ok(None);
                };
                factories.push(factory);
            }
        }

        if factories.is_empty() {
            return Ok(None);
        }

        let mut decoders = Vec::with_capacity(factories.len());
        for factory in factories.into_iter().rev() {
            decoders.push(factory()?);
        }

        headers.remove("Content-Encoding");
        headers.remove("Content-Length");
        Ok(Some(DecompressPipeline::new(decoders, max_output_bytes)))
    }
}

pub(crate) enum DecompressError {
    BodyTooLarge,
    Io(IoError),
}

impl DecompressError {
    pub(crate) fn into_http_error(self) -> HttpError {
        match self {
            Self::BodyTooLarge => HttpError::BodyTooLarge,
            Self::Io(e) => HttpError::Io(e),
        }
    }

    pub(crate) fn into_io_error(self) -> IoError {
        match self {
            Self::BodyTooLarge => IoError::new(
                IoErrorKind::InvalidData,
                "展開後のレスポンスボディが上限サイズを超えました",
            ),
            Self::Io(e) => e,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PumpStatus {
    OutputReady,
    NeedMoreInput,
    Finished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StageProgress {
    ProducedOrConsumed,
    NeedMoreInput,
    Finished,
}

struct DecoderStage {
    decoder: Box<dyn ContentDecoder>,
    in_buf: Vec<u8>,
    in_pos: usize,
    in_eof: bool,
    done: bool,
}

impl DecoderStage {
    fn new(decoder: Box<dyn ContentDecoder>) -> Self {
        Self {
            decoder,
            in_buf: Vec::new(),
            in_pos: 0,
            in_eof: false,
            done: false,
        }
    }

    fn compact_if_needed(&mut self) {
        if self.in_pos >= self.in_buf.len() {
            self.in_buf.clear();
            self.in_pos = 0;
        } else if self.in_pos >= COMPACT_THRESHOLD_BYTES && self.in_pos >= self.in_buf.len() / 2 {
            let drain_end = self.in_pos.min(self.in_buf.len());
            self.in_buf.drain(..drain_end);
            self.in_pos = 0;
        }
    }

    fn step(&mut self, out_buf: &mut Vec<u8>, step_cap: usize) -> IoResult<StageProgress> {
        if self.done {
            return Ok(StageProgress::Finished);
        }

        let avail_len = self.in_buf.len().saturating_sub(self.in_pos);
        if avail_len == 0 {
            self.in_buf.clear();
            self.in_pos = 0;
            if !self.in_eof {
                return Ok(StageProgress::NeedMoreInput);
            }
            let consumed = self.decoder.decode(&[], out_buf, true)?;
            if consumed > 0 {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "ContentDecoder の消費バイト数が入力長を超えています",
                ));
            }
            self.done = true;
            return Ok(StageProgress::Finished);
        }

        let mut window_cap = step_cap.max(64);
        loop {
            let Some(avail) = self.in_buf.get(self.in_pos..) else {
                self.in_buf.clear();
                self.in_pos = 0;
                return Ok(StageProgress::NeedMoreInput);
            };
            let avail_total = avail.len();
            let win_len = avail_total.min(window_cap);
            let window = avail.get(..win_len).unwrap_or(&[]);
            let call_eof = self.in_eof && win_len == avail_total;

            let out_before = out_buf.len();
            let consumed = self.decoder.decode(window, out_buf, call_eof)?;
            if consumed > win_len {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "ContentDecoder の消費バイト数が入力長を超えています",
                ));
            }
            self.in_pos = self.in_pos.saturating_add(consumed);
            self.compact_if_needed();

            let produced = out_buf.len().saturating_sub(out_before);
            if consumed > 0 || produced > 0 {
                return Ok(StageProgress::ProducedOrConsumed);
            }

            if win_len < avail_total {
                window_cap = win_len.saturating_mul(2).min(avail_total);
                continue;
            }
            if !self.in_eof {
                return Ok(StageProgress::NeedMoreInput);
            }
            return Err(IoError::new(
                IoErrorKind::UnexpectedEof,
                "圧縮ストリームの終端で未消費の不完全データが残っています",
            ));
        }
    }
}

/// 1 段または複数段の `ContentDecoder` を上限ガード付きで逐次駆動するパイプライン
pub(crate) struct DecompressPipeline {
    stages: Vec<DecoderStage>,
    out_buf: Vec<u8>,
    out_pos: usize,
    total_decoded_bytes: usize,
    max_output_bytes: usize,
    step_out: Vec<u8>,
}

impl DecompressPipeline {
    fn new(decoders: Vec<Box<dyn ContentDecoder>>, max_output_bytes: usize) -> Self {
        let stages = decoders.into_iter().map(DecoderStage::new).collect();
        Self {
            stages,
            out_buf: Vec::new(),
            out_pos: 0,
            total_decoded_bytes: 0,
            max_output_bytes,
            step_out: Vec::new(),
        }
    }

    pub(crate) fn push_input(&mut self, bytes: &[u8]) {
        if !bytes.is_empty()
            && let Some(first) = self.stages.first_mut()
        {
            first.in_buf.extend_from_slice(bytes);
        }
    }

    pub(crate) fn mark_eof(&mut self) {
        if let Some(first) = self.stages.first_mut() {
            first.in_eof = true;
        }
    }

    pub(crate) fn take_output_into(&mut self, dst: &mut [u8]) -> Option<usize> {
        let avail = self.out_buf.get(self.out_pos..)?;
        if avail.is_empty() {
            return None;
        }
        let amt = dst.len().min(avail.len());
        if let (Some(out_slice), Some(src_slice)) = (dst.get_mut(..amt), avail.get(..amt)) {
            out_slice.copy_from_slice(src_slice);
        }
        self.out_pos = self.out_pos.saturating_add(amt);
        if self.out_pos >= self.out_buf.len() {
            self.out_buf.clear();
            self.out_pos = 0;
        }
        Some(amt)
    }

    pub(crate) fn pump(&mut self) -> Result<PumpStatus, DecompressError> {
        if self.out_pos < self.out_buf.len() {
            return Ok(PumpStatus::OutputReady);
        }
        self.out_buf.clear();
        self.out_pos = 0;

        let stage_count = self.stages.len();
        if stage_count == 0 {
            return Ok(PumpStatus::Finished);
        }

        let max_intermediate = self
            .max_output_bytes
            .saturating_add(INTERMEDIATE_STAGE_PAD_BYTES);

        loop {
            let mut made_progress = false;
            for idx in 0..stage_count {
                let is_last = idx + 1 == stage_count;
                self.step_out.clear();

                let progress = match self.stages.get_mut(idx) {
                    Some(stage) => stage
                        .step(&mut self.step_out, DECODE_STEP_INPUT_CAP)
                        .map_err(DecompressError::Io)?,
                    None => StageProgress::Finished,
                };

                if !self.step_out.is_empty() {
                    made_progress = true;
                    if is_last {
                        let next_total = self
                            .total_decoded_bytes
                            .checked_add(self.step_out.len())
                            .ok_or(DecompressError::BodyTooLarge)?;
                        if next_total > self.max_output_bytes {
                            return Err(DecompressError::BodyTooLarge);
                        }
                        self.total_decoded_bytes = next_total;
                        self.out_buf.extend_from_slice(&self.step_out);
                    } else if let Some(next_stage) = self.stages.get_mut(idx + 1) {
                        let pending_after = next_stage
                            .in_buf
                            .len()
                            .saturating_sub(next_stage.in_pos)
                            .saturating_add(self.step_out.len());
                        if pending_after > max_intermediate {
                            return Err(DecompressError::BodyTooLarge);
                        }
                        next_stage.in_buf.extend_from_slice(&self.step_out);
                    }
                }

                match progress {
                    StageProgress::ProducedOrConsumed => {
                        made_progress = true;
                    }
                    StageProgress::Finished => {
                        if !is_last && let Some(next_stage) = self.stages.get_mut(idx + 1) {
                            next_stage.in_eof = true;
                        }
                    }
                    StageProgress::NeedMoreInput => {}
                }
            }

            if !self.out_buf.is_empty() {
                return Ok(PumpStatus::OutputReady);
            }
            if self.stages.iter().all(|s| s.done) {
                return Ok(PumpStatus::Finished);
            }
            if !made_progress {
                return Ok(PumpStatus::NeedMoreInput);
            }
        }
    }

    pub(crate) fn decode_all(&mut self, raw_body: &[u8]) -> HttpResult<Vec<u8>> {
        self.push_input(raw_body);
        self.mark_eof();

        let mut decoded = Vec::new();
        loop {
            match self.pump().map_err(DecompressError::into_http_error)? {
                PumpStatus::OutputReady => {
                    if let Some(avail) = self.out_buf.get(self.out_pos..) {
                        decoded.extend_from_slice(avail);
                    }
                    self.out_buf.clear();
                    self.out_pos = 0;
                }
                PumpStatus::Finished => return Ok(decoded),
                PumpStatus::NeedMoreInput => {
                    return Err(HttpError::Io(IoError::new(
                        IoErrorKind::UnexpectedEof,
                        "圧縮データの終端に到達する前にデコーダが追加入力を要求しました",
                    )));
                }
            }
        }
    }
}
