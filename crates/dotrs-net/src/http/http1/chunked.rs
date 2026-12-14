use alloc::vec::Vec;
use dotrs_core::System::IO::{AsyncRead, IoError, IoErrorKind, Read};

use super::{Http1Options, find_crlf, trim_ows};
use crate::http::{HttpError, HttpResult};

const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;

/// 逐次チャンクデコーダの進行状態
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChunkStep {
    NeedMoreData,
    Progress,
    Finished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecoderPhase {
    ReadSizeLine,
    ReadData { remaining: u64 },
    ReadDataCrlf,
    ReadTrailers,
    Done,
}

/// 一括受信と `HttpResponseStream` の双方から共用する非ジェネリック逐次チャンクデコーダ
pub(crate) struct ChunkedDecoder {
    phase: DecoderPhase,
    total_decoded_bytes: u64,
    trailer_bytes: usize,
    enforce_body_limit: bool,
}

impl ChunkedDecoder {
    pub(crate) const fn new(enforce_body_limit: bool) -> Self {
        Self {
            phase: DecoderPhase::ReadSizeLine,
            total_decoded_bytes: 0,
            trailer_bytes: 0,
            enforce_body_limit,
        }
    }

    pub(crate) fn feed(
        &mut self,
        buf: &mut Vec<u8>,
        out: &mut Vec<u8>,
        options: &Http1Options,
    ) -> HttpResult<ChunkStep> {
        let out_before = out.len();

        loop {
            match self.phase {
                DecoderPhase::ReadSizeLine => {
                    let Some(line_end) = find_crlf(buf) else {
                        if buf.len() > MAX_CHUNK_LINE_BYTES {
                            return Err(HttpError::InvalidProtocol("チャンクサイズ行が長すぎます"));
                        }
                        break;
                    };
                    if line_end > MAX_CHUNK_LINE_BYTES {
                        return Err(HttpError::InvalidProtocol("チャンクサイズ行が長すぎます"));
                    }
                    let chunk_size = {
                        let Some(line) = buf.get(..line_end) else {
                            return Err(HttpError::InvalidProtocol(
                                "チャンクサイズ行の範囲が不正です",
                            ));
                        };
                        parse_chunk_size(line)?
                    };
                    let drain_end = line_end.saturating_add(2).min(buf.len());
                    buf.drain(..drain_end);

                    if chunk_size == 0 {
                        self.phase = DecoderPhase::ReadTrailers;
                    } else {
                        let next_total = self
                            .total_decoded_bytes
                            .checked_add(chunk_size)
                            .ok_or(HttpError::InvalidProtocol("チャンク合計サイズが桁あふれしています"))?;
                        if self.enforce_body_limit
                            && next_total > options.max_response_body_bytes as u64
                        {
                            return Err(HttpError::BodyTooLarge);
                        }
                        self.total_decoded_bytes = next_total;
                        self.phase = DecoderPhase::ReadData {
                            remaining: chunk_size,
                        };
                    }
                }
                DecoderPhase::ReadData { remaining } => {
                    if buf.is_empty() {
                        break;
                    }
                    let avail_u64 = (buf.len() as u64).min(remaining);
                    let avail = usize::try_from(avail_u64).unwrap_or(buf.len());
                    if avail > 0
                        && let Some(part) = buf.get(..avail)
                    {
                        out.extend_from_slice(part);
                        buf.drain(..avail);
                    }
                    let next_rem = remaining.saturating_sub(avail as u64);
                    if next_rem == 0 {
                        self.phase = DecoderPhase::ReadDataCrlf;
                    } else {
                        self.phase = DecoderPhase::ReadData {
                            remaining: next_rem,
                        };
                    }
                }
                DecoderPhase::ReadDataCrlf => {
                    if buf.len() < 2 {
                        break;
                    }
                    if buf.get(..2) != Some(b"\r\n") {
                        return Err(HttpError::InvalidProtocol("チャンク終端の CRLF が不正です"));
                    }
                    buf.drain(..2);
                    self.phase = DecoderPhase::ReadSizeLine;
                }
                DecoderPhase::ReadTrailers => {
                    let Some(tr_end) = find_crlf(buf) else {
                        if self.trailer_bytes.saturating_add(buf.len())
                            > options.max_response_headers_bytes
                        {
                            return Err(HttpError::HeadersTooLarge);
                        }
                        break;
                    };
                    let line_total = tr_end.saturating_add(2);
                    let next_tr = self
                        .trailer_bytes
                        .checked_add(line_total)
                        .ok_or(HttpError::HeadersTooLarge)?;
                    if next_tr > options.max_response_headers_bytes {
                        return Err(HttpError::HeadersTooLarge);
                    }
                    self.trailer_bytes = next_tr;

                    let drain_end = line_total.min(buf.len());
                    buf.drain(..drain_end);
                    if tr_end == 0 {
                        self.phase = DecoderPhase::Done;
                        return Ok(ChunkStep::Finished);
                    }
                }
                DecoderPhase::Done => {
                    return Ok(ChunkStep::Finished);
                }
            }
        }

        if out.len() > out_before {
            Ok(ChunkStep::Progress)
        } else {
            Ok(ChunkStep::NeedMoreData)
        }
    }

    pub(crate) fn eof_error(&self) -> HttpError {
        let msg = match self.phase {
            DecoderPhase::ReadSizeLine => "チャンクサイズ行の途中で接続が切断されました",
            DecoderPhase::ReadData { .. } => "チャンクデータの途中で接続が切断されました",
            DecoderPhase::ReadDataCrlf => "チャンク終端 CRLF の前に接続が切断されました",
            DecoderPhase::ReadTrailers => "チャンク終端トレーラーの途中で接続が切断されました",
            DecoderPhase::Done => "チャンクストリームは完了しています",
        };
        HttpError::Io(IoError::new(IoErrorKind::UnexpectedEof, msg))
    }
}

fn parse_chunk_size(line: &[u8]) -> HttpResult<u64> {
    let size_part = match line.iter().position(|&b| b == b';') {
        Some(idx) => line.get(..idx).unwrap_or(line),
        None => line,
    };
    let trimmed = trim_ows(size_part);
    if trimmed.is_empty() {
        return Err(HttpError::InvalidProtocol("チャンクサイズが空です"));
    }

    let mut size: u64 = 0;
    for &b in trimmed {
        let digit = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'f' => (b - b'a' + 10) as u64,
            b'A'..=b'F' => (b - b'A' + 10) as u64,
            _ => {
                return Err(HttpError::InvalidProtocol(
                    "チャンクサイズに 16 進数以外の文字があります",
                ));
            }
        };
        size = size
            .checked_mul(16)
            .and_then(|v| v.checked_add(digit))
            .ok_or(HttpError::InvalidProtocol(
                "チャンクサイズが桁あふれしています",
            ))?;
    }
    Ok(size)
}

pub(super) fn read_chunked_body_sync(
    stream: &mut dyn Read,
    read_buf: &mut Vec<u8>,
    options: &Http1Options,
) -> HttpResult<Vec<u8>> {
    let mut decoder = ChunkedDecoder::new(true);
    let mut body = Vec::new();
    let mut temp = [0u8; 4096];

    loop {
        match decoder.feed(read_buf, &mut body, options)? {
            ChunkStep::Finished => return Ok(body),
            ChunkStep::Progress | ChunkStep::NeedMoreData => {}
        }
        let n = stream.read(&mut temp)?;
        if n == 0 {
            return Err(decoder.eof_error());
        }
        let Some(received) = temp.get(..n) else {
            return Err(HttpError::Io(IoError::new(
                IoErrorKind::InvalidData,
                "チャンク受信サイズがバッファ長を超えました",
            )));
        };
        read_buf.extend_from_slice(received);
    }
}

pub(super) async fn read_chunked_body_async<R: AsyncRead>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    options: &Http1Options,
) -> HttpResult<Vec<u8>> {
    let mut decoder = ChunkedDecoder::new(true);
    let mut body = Vec::new();
    let mut temp = [0u8; 4096];

    loop {
        match decoder.feed(read_buf, &mut body, options)? {
            ChunkStep::Finished => return Ok(body),
            ChunkStep::Progress | ChunkStep::NeedMoreData => {}
        }
        let n = stream.read_async(&mut temp).await?;
        if n == 0 {
            return Err(decoder.eof_error());
        }
        let Some(received) = temp.get(..n) else {
            return Err(HttpError::Io(IoError::new(
                IoErrorKind::InvalidData,
                "チャンク受信サイズがバッファ長を超えました",
            )));
        };
        read_buf.extend_from_slice(received);
    }
}
