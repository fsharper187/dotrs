use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use dotrs_core::System::Convert;
use dotrs_core::System::IO::{IoError, IoErrorKind, IoResult, Read};

use super::headers::{validate_header_name, validate_header_value};
use super::{HttpContent, HttpError, HttpResult, StreamContent};

const MAX_BOUNDARY_LEN: usize = 70;

#[derive(Clone, Debug)]
enum PartBody {
    Bytes(Vec<u8>),
    Stream(StreamContent),
}

#[derive(Clone, Debug)]
struct MultipartPart {
    header_bytes: Vec<u8>,
    body: PartBody,
}

/// `multipart/form-data` リクエストボディを構築するコンテナ（.NET の `MultipartFormDataContent` に相当）
#[derive(Clone, Debug)]
pub struct MultipartFormDataContent {
    boundary: String,
    parts: Vec<MultipartPart>,
}

impl MultipartFormDataContent {
    /// OS CSPRNG による安全なランダムバウンダリ文字列を用いて新規生成します。
    pub fn create() -> IoResult<Self> {
        let mut rnd = [0u8; 16];
        if !dotrs_pal::fill_random_bytes(&mut rnd) {
            return Err(IoError::new(
                IoErrorKind::Other,
                "バウンダリ用の暗号論的乱数生成に失敗しました",
            ));
        }
        let hex = Convert::to_hex_string(&rnd);
        Ok(Self {
            boundary: format!("----dotrsBoundary{}", hex),
            parts: Vec::new(),
        })
    }

    /// 明示的なバウンダリ文字列を指定して生成します（RFC 2046 準拠文字・1..=70 バイト検証）。
    pub fn with_boundary(boundary: &str) -> HttpResult<Self> {
        validate_boundary(boundary)?;
        Ok(Self {
            boundary: String::from(boundary),
            parts: Vec::new(),
        })
    }

    pub fn boundary(&self) -> &str {
        &self.boundary
    }

    pub fn content_type_header(&self) -> String {
        if validate_header_name(&self.boundary).is_ok() {
            format!("multipart/form-data; boundary={}", self.boundary)
        } else {
            format!("multipart/form-data; boundary=\"{}\"", self.boundary)
        }
    }

    pub fn len(&self) -> usize {
        self.parts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }

    pub(super) fn has_stream_parts(&self) -> bool {
        self.parts
            .iter()
            .any(|p| matches!(p.body, PartBody::Stream(_)))
    }

    /// テキストフィールドパートを追加します。
    pub fn add_text(&mut self, name: &str, value: &str) -> HttpResult<&mut Self> {
        let header_bytes = build_part_header(
            &self.boundary,
            name,
            None,
            Some("text/plain; charset=utf-8"),
        )?;
        self.parts.push(MultipartPart {
            header_bytes,
            body: PartBody::Bytes(Vec::from(value.as_bytes())),
        });
        Ok(self)
    }

    /// バイト配列（またはファイルデータ）パートを追加します。
    pub fn add_bytes(
        &mut self,
        name: &str,
        file_name: Option<&str>,
        content_type: Option<&str>,
        data: impl Into<Vec<u8>>,
    ) -> HttpResult<&mut Self> {
        let effective_ct = content_type.or(Some("application/octet-stream"));
        let header_bytes = build_part_header(&self.boundary, name, file_name, effective_ct)?;
        self.parts.push(MultipartPart {
            header_bytes,
            body: PartBody::Bytes(data.into()),
        });
        Ok(self)
    }

    /// ストリーミングデータ (`StreamContent`) パートを追加します。
    pub fn add_stream(
        &mut self,
        name: &str,
        file_name: Option<&str>,
        content_type: Option<&str>,
        stream: StreamContent,
    ) -> HttpResult<&mut Self> {
        let fallback_ct = if file_name.is_some() {
            Some("application/octet-stream")
        } else {
            None
        };
        let effective_ct = content_type.or(stream.content_type()).or(fallback_ct);
        let header_bytes = build_part_header(&self.boundary, name, file_name, effective_ct)?;
        self.parts.push(MultipartPart {
            header_bytes,
            body: PartBody::Stream(stream),
        });
        Ok(self)
    }

    /// 全パートがインメモリデータの場合に一括 `HttpContent` へ変換します（`StreamContent` 含有時は `InvalidInput`）。
    pub fn to_http_content(&self) -> HttpResult<HttpContent> {
        let epilogue = format!("--{}--\r\n", self.boundary);
        let mut total_len = epilogue.len();
        for part in &self.parts {
            let PartBody::Bytes(bytes) = &part.body else {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::InvalidInput,
                    "StreamContent を含む MultipartFormDataContent は一括 HttpContent へ変換できません",
                )));
            };
            total_len = total_len
                .checked_add(part.header_bytes.len())
                .and_then(|v| v.checked_add(bytes.len()))
                .and_then(|v| v.checked_add(2))
                .ok_or_else(|| {
                    HttpError::Io(IoError::new(
                        IoErrorKind::InvalidInput,
                        "MultipartFormDataContent の総サイズが上限を超えました",
                    ))
                })?;
        }

        let mut body = Vec::with_capacity(total_len);
        for part in &self.parts {
            if let PartBody::Bytes(bytes) = &part.body {
                body.extend_from_slice(&part.header_bytes);
                body.extend_from_slice(bytes);
                body.extend_from_slice(b"\r\n");
            }
        }
        body.extend_from_slice(epilogue.as_bytes());
        Ok(HttpContent::from_raw_parts(
            body,
            Some(self.content_type_header()),
        ))
    }

    /// 全パートがインメモリデータの場合に一括 `HttpContent` へ変換します（`StreamContent` 含有時は `InvalidInput`）。
    pub fn into_http_content(self) -> HttpResult<HttpContent> {
        self.to_http_content()
    }

    /// バイナリ・ストリーム混在の全パートを順次連結して送出する `StreamContent` へ変換します。
    pub fn into_stream_content(self) -> StreamContent {
        let content_type = self.content_type_header();
        let epilogue = Arc::new(format!("--{}--\r\n", self.boundary).into_bytes());
        let total_len = compute_total_stream_length(&self.parts, epilogue.len() as u64);
        let all_replayable = self.parts.iter().all(|part| match &part.body {
            PartBody::Bytes(_) => true,
            PartBody::Stream(stream) => stream.is_replayable(),
        });
        let parts = Arc::new(self.parts);

        let stream = if all_replayable {
            StreamContent::from_factory(
                move || {
                    Ok(Box::new(MultipartStreamReader::new(
                        Arc::clone(&parts),
                        Arc::clone(&epilogue),
                    )))
                },
                total_len,
            )
        } else {
            let reader = MultipartStreamReader::new(parts, epilogue);
            match total_len {
                Some(len) => StreamContent::from_sized_reader(reader, len),
                None => StreamContent::from_reader(reader),
            }
        };

        stream.with_validated_content_type(content_type)
    }
}

fn compute_total_stream_length(parts: &[MultipartPart], epilogue_len: u64) -> Option<u64> {
    let mut total = epilogue_len;
    for part in parts {
        let body_len = match &part.body {
            PartBody::Bytes(bytes) => bytes.len() as u64,
            PartBody::Stream(stream) => stream.content_length()?,
        };
        total = total
            .checked_add(part.header_bytes.len() as u64)
            .and_then(|v| v.checked_add(body_len))
            .and_then(|v| v.checked_add(2))?;
    }
    Some(total)
}

fn validate_boundary(boundary: &str) -> HttpResult<()> {
    let bytes = boundary.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_BOUNDARY_LEN {
        return Err(HttpError::InvalidHeader(
            "multipart バウンダリは 1〜70 バイトである必要があります",
        ));
    }
    if bytes.last() == Some(&b' ') {
        return Err(HttpError::InvalidHeader(
            "multipart バウンダリの末尾に空白は使用できません",
        ));
    }
    let valid_bchars = bytes.iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'\'' | b'('
                    | b')'
                    | b'+'
                    | b'_'
                    | b','
                    | b'-'
                    | b'.'
                    | b'/'
                    | b':'
                    | b'='
                    | b'?'
                    | b' '
            )
    });
    if !valid_bchars {
        return Err(HttpError::InvalidHeader(
            "multipart バウンダリに RFC 2046 で許可されていない文字が含まれています",
        ));
    }
    Ok(())
}

fn validate_part_param(
    val: &str,
    empty_err: Option<&'static str>,
    ctrl_err: &'static str,
) -> HttpResult<()> {
    if let Some(msg) = empty_err
        && val.is_empty()
    {
        return Err(HttpError::InvalidHeader(msg));
    }
    let has_invalid = val
        .as_bytes()
        .iter()
        .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7F);
    if has_invalid {
        return Err(HttpError::InvalidHeader(ctrl_err));
    }
    Ok(())
}

fn push_escaped_quoted_param(out: &mut String, val: &str) {
    out.push('"');
    for ch in val.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
}

fn build_part_header(
    boundary: &str,
    name: &str,
    file_name: Option<&str>,
    content_type: Option<&str>,
) -> HttpResult<Vec<u8>> {
    validate_part_param(
        name,
        Some("multipart フィールド名が空です"),
        "multipart フィールド名に改行または制御文字が含まれています",
    )?;
    if let Some(fname) = file_name {
        validate_part_param(
            fname,
            None,
            "multipart ファイル名に改行または制御文字が含まれています",
        )?;
    }
    if let Some(ct) = content_type {
        validate_header_value(ct)?;
        if ct.trim().is_empty() {
            return Err(HttpError::InvalidHeader(
                "multipart パートの Content-Type が空です",
            ));
        }
    }

    let mut hdr = String::with_capacity(128);
    hdr.push_str("--");
    hdr.push_str(boundary);
    hdr.push_str("\r\nContent-Disposition: form-data; name=");
    push_escaped_quoted_param(&mut hdr, name);
    if let Some(fname) = file_name {
        hdr.push_str("; filename=");
        push_escaped_quoted_param(&mut hdr, fname);
    }
    hdr.push_str("\r\n");

    if let Some(ct) = content_type {
        hdr.push_str("Content-Type: ");
        hdr.push_str(ct);
        hdr.push_str("\r\n");
    }
    hdr.push_str("\r\n");
    Ok(hdr.into_bytes())
}

enum ReaderPhase {
    PartHeader {
        idx: usize,
        offset: usize,
    },
    PartBytes {
        idx: usize,
        offset: usize,
    },
    PartStream {
        idx: usize,
        reader: Box<dyn Read + Send>,
        expected: Option<u64>,
        read_so_far: u64,
    },
    PartTrailingCrlf {
        idx: usize,
        offset: usize,
    },
    Epilogue {
        offset: usize,
    },
    Done,
}

struct MultipartStreamReader {
    parts: Arc<Vec<MultipartPart>>,
    epilogue: Arc<Vec<u8>>,
    phase: ReaderPhase,
}

impl MultipartStreamReader {
    fn new(parts: Arc<Vec<MultipartPart>>, epilogue: Arc<Vec<u8>>) -> Self {
        let phase = if parts.is_empty() {
            ReaderPhase::Epilogue { offset: 0 }
        } else {
            ReaderPhase::PartHeader { idx: 0, offset: 0 }
        };
        Self {
            parts,
            epilogue,
            phase,
        }
    }

    fn advance_after_part(&mut self, idx: usize) {
        let next = idx + 1;
        if next < self.parts.len() {
            self.phase = ReaderPhase::PartHeader {
                idx: next,
                offset: 0,
            };
        } else {
            self.phase = ReaderPhase::Epilogue { offset: 0 };
        }
    }

    fn copy_slice_to_dst(src: &[u8], offset: &mut usize, dst: &mut [u8]) -> usize {
        let Some(rem) = src.get(*offset..) else {
            return 0;
        };
        let amt = dst.len().min(rem.len());
        if amt == 0 {
            return 0;
        }
        if let (Some(dst_slice), Some(src_slice)) = (dst.get_mut(..amt), rem.get(..amt)) {
            dst_slice.copy_from_slice(src_slice);
        }
        *offset = offset.saturating_add(amt);
        amt
    }
}

impl Read for MultipartStreamReader {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        loop {
            match &mut self.phase {
                ReaderPhase::PartHeader { idx, offset } => {
                    let cur_idx = *idx;
                    let Some(part) = self.parts.get(cur_idx) else {
                        self.phase = ReaderPhase::Epilogue { offset: 0 };
                        continue;
                    };
                    let n = Self::copy_slice_to_dst(&part.header_bytes, offset, buf);
                    if n > 0 {
                        return Ok(n);
                    }
                    match &part.body {
                        PartBody::Bytes(_) => {
                            self.phase = ReaderPhase::PartBytes {
                                idx: cur_idx,
                                offset: 0,
                            };
                        }
                        PartBody::Stream(stream) => {
                            let reader = stream.open_reader().map_err(IoError::from)?;
                            self.phase = ReaderPhase::PartStream {
                                idx: cur_idx,
                                reader,
                                expected: stream.content_length(),
                                read_so_far: 0,
                            };
                        }
                    }
                }
                ReaderPhase::PartBytes { idx, offset } => {
                    let cur_idx = *idx;
                    let Some(part) = self.parts.get(cur_idx) else {
                        self.phase = ReaderPhase::Epilogue { offset: 0 };
                        continue;
                    };
                    if let PartBody::Bytes(bytes) = &part.body {
                        let n = Self::copy_slice_to_dst(bytes, offset, buf);
                        if n > 0 {
                            return Ok(n);
                        }
                    }
                    self.phase = ReaderPhase::PartTrailingCrlf {
                        idx: cur_idx,
                        offset: 0,
                    };
                }
                ReaderPhase::PartStream {
                    idx,
                    reader,
                    expected,
                    read_so_far,
                } => {
                    let cur_idx = *idx;
                    let n = reader.read(buf)?;
                    if n == 0 {
                        if let Some(exp) = *expected
                            && *read_so_far != exp
                        {
                            return Err(IoError::new(
                                IoErrorKind::UnexpectedEof,
                                "multipart ストリームパートの読取サイズが Content-Length より不足しています",
                            ));
                        }
                        self.phase = ReaderPhase::PartTrailingCrlf {
                            idx: cur_idx,
                            offset: 0,
                        };
                        continue;
                    }
                    let next_total = read_so_far
                        .checked_add(n as u64)
                        .ok_or_else(|| {
                            IoError::new(
                                IoErrorKind::InvalidData,
                                "multipart ストリームパートの読取サイズが上限を超過しました",
                            )
                        })?;
                    if let Some(exp) = *expected
                        && next_total > exp
                    {
                        return Err(IoError::new(
                            IoErrorKind::InvalidData,
                            "multipart ストリームパートの読取サイズが Content-Length を超過しました",
                        ));
                    }
                    *read_so_far = next_total;
                    return Ok(n);
                }
                ReaderPhase::PartTrailingCrlf { idx, offset } => {
                    let cur_idx = *idx;
                    let n = Self::copy_slice_to_dst(b"\r\n", offset, buf);
                    if n > 0 {
                        return Ok(n);
                    }
                    self.advance_after_part(cur_idx);
                }
                ReaderPhase::Epilogue { offset } => {
                    let n = Self::copy_slice_to_dst(&self.epilogue, offset, buf);
                    if n > 0 {
                        return Ok(n);
                    }
                    self.phase = ReaderPhase::Done;
                    return Ok(0);
                }
                ReaderPhase::Done => return Ok(0),
            }
        }
    }
}
