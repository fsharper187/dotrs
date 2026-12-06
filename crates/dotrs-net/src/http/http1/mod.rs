mod chunked;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoError, IoErrorKind, Read, Write};

use chunked::{read_chunked_body_async, read_chunked_body_sync};

use super::{
    HttpContent, HttpError, HttpHeaders, HttpMethod, HttpRequestMessage, HttpResponseMessage,
    HttpResult, HttpStatusCode, HttpVersion,
};

const INLINE_BODY_LIMIT: usize = 16 * 1024;
pub(super) const PREALLOC_CAP_LIMIT: usize = 64 * 1024;

/// HTTP/1.1 プロトコル送受信の制限設定
#[derive(Clone, Copy, Debug)]
pub struct Http1Options {
    /// レスポンスヘッダー最大サイズ（既定: 64 KB — .NET の MaxResponseHeadersLength 相当）
    pub max_response_headers_bytes: usize,
    /// レスポンスボディ最大サイズ（既定: 64 MB）
    pub max_response_body_bytes: usize,
}

impl Default for Http1Options {
    fn default() -> Self {
        Self::new()
    }
}

impl Http1Options {
    pub const fn new() -> Self {
        Self {
            max_response_headers_bytes: 64 * 1024,
            max_response_body_bytes: 64 * 1024 * 1024,
        }
    }

    pub const fn with_max_headers_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_headers_bytes = max_bytes;
        self
    }

    pub const fn with_max_body_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_body_bytes = max_bytes;
        self
    }
}

fn serialize_request_head(request: &HttpRequestMessage, keep_alive: bool) -> Vec<u8> {
    let mut head = String::with_capacity(512);
    head.push_str(request.method().as_str());
    head.push(' ');
    head.push_str(request.uri().path_and_query());
    let _ = write!(head, " {}\r\n", request.version());

    let headers = request.headers();
    if !headers.contains("Host") {
        head.push_str("Host: ");
        head.push_str(request.uri().host_header());
        head.push_str("\r\n");
    }

    for (name, val) in headers.iter() {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(val);
        head.push_str("\r\n");
    }

    if let Some(content) = request.content() {
        if !headers.contains("Content-Type")
            && let Some(ct) = content.content_type()
        {
            head.push_str("Content-Type: ");
            head.push_str(ct);
            head.push_str("\r\n");
        }
        if !headers.contains("Content-Length") && !headers.is_chunked() {
            let _ = write!(head, "Content-Length: {}\r\n", content.content_length());
        }
    } else if matches!(request.method(), HttpMethod::Post | HttpMethod::Put)
        && !headers.contains("Content-Length")
        && !headers.is_chunked()
    {
        head.push_str("Content-Length: 0\r\n");
    }

    if !headers.contains("Connection") {
        if keep_alive {
            head.push_str("Connection: keep-alive\r\n");
        } else {
            head.push_str("Connection: close\r\n");
        }
    }

    head.push_str("\r\n");
    head.into_bytes()
}

/// HTTP/1.1 リクエストをストリームへ同期送信します。
pub fn write_request<W: Write>(
    stream: &mut W,
    request: &HttpRequestMessage,
    keep_alive: bool,
) -> HttpResult<()> {
    let mut wire = serialize_request_head(request, keep_alive);
    match request.content() {
        Some(content) if !content.is_empty() => {
            let body = content.as_bytes();
            if body.len() <= INLINE_BODY_LIMIT {
                wire.extend_from_slice(body);
                stream.write_all(&wire)?;
            } else {
                stream.write_all(&wire)?;
                stream.write_all(body)?;
            }
        }
        _ => {
            stream.write_all(&wire)?;
        }
    }
    stream.flush()?;
    Ok(())
}

/// HTTP/1.1 リクエストをストリームへ非同期送信します。
pub async fn write_request_async<W: AsyncWrite>(
    stream: &mut W,
    request: &HttpRequestMessage,
    keep_alive: bool,
) -> HttpResult<()> {
    let mut wire = serialize_request_head(request, keep_alive);
    match request.content() {
        Some(content) if !content.is_empty() => {
            let body = content.as_bytes();
            if body.len() <= INLINE_BODY_LIMIT {
                wire.extend_from_slice(body);
                stream.write_all_async(&wire).await?;
            } else {
                stream.write_all_async(&wire).await?;
                stream.write_all_async(body).await?;
            }
        }
        _ => {
            stream.write_all_async(&wire).await?;
        }
    }
    stream.flush_async().await?;
    Ok(())
}

/// HTTP/1.1 レスポンスをストリームから同期受信・解析し、`(レスポンス, Keep-Alive再利用可否)` を返します。
pub fn read_response<R: Read>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    request_method: HttpMethod,
    options: &Http1Options,
) -> HttpResult<(HttpResponseMessage, bool)> {
    let (version, status, reason, headers) = loop {
        let header_end = loop {
            if let Some(pos) = find_header_end(read_buf) {
                if pos > options.max_response_headers_bytes {
                    return Err(HttpError::HeadersTooLarge);
                }
                break pos;
            }
            if read_buf.len() > options.max_response_headers_bytes {
                return Err(HttpError::HeadersTooLarge);
            }
            let mut chunk = [0u8; 4096];
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                if read_buf.is_empty() {
                    return Err(HttpError::ConnectionClosed);
                }
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "HTTP レスポンスヘッダーの途中で接続が切断されました",
                )));
            }
            let Some(received) = chunk.get(..n) else {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::InvalidData,
                    "HTTP 受信サイズがバッファ長を超えました",
                )));
            };
            read_buf.extend_from_slice(received);
        };

        let Some(head_slice) = read_buf.get(..header_end) else {
            return Err(HttpError::InvalidProtocol(
                "HTTP レスポンスヘッダーの範囲が不正です",
            ));
        };
        let parsed = parse_response_head(head_slice)?;
        read_buf.drain(..header_end.min(read_buf.len()));

        // 100 Continue 等の 1xx 中間応答（101 を除く）は読み飛ばして本応答を待つ
        if parsed.1.is_informational() && parsed.1 != HttpStatusCode::SWITCHING_PROTOCOLS {
            continue;
        }
        break parsed;
    };

    let mut can_keep_alive = headers.keep_alive(version);
    let is_chunked = headers.is_chunked();
    let content_len = headers.content_length()?;

    // RFC 9112 §6.3: Transfer-Encoding と Content-Length が同時存在する場合は密輸防止のため再利用禁止
    if is_chunked && content_len.is_some() {
        can_keep_alive = false;
    }

    let body = if is_bodyless_response(request_method, status) {
        Vec::new()
    } else if is_chunked {
        read_chunked_body_sync(stream, read_buf, options)?
    } else if let Some(len_u64) = content_len {
        if len_u64 > options.max_response_body_bytes as u64 {
            return Err(HttpError::BodyTooLarge);
        }
        let len = usize::try_from(len_u64).map_err(|_| HttpError::BodyTooLarge)?;
        read_exact_body_sync(stream, read_buf, len)?
    } else {
        can_keep_alive = false;
        read_to_eof_body_sync(stream, read_buf, options)?
    };

    let content_type = headers.content_type().map(String::from);
    let content = HttpContent::from_raw_parts(body, content_type);
    let response = HttpResponseMessage::from_parts(version, status, reason, headers, content);
    Ok((response, can_keep_alive))
}

/// HTTP/1.1 レスポンスをストリームから非同期受信・解析し、`(レスポンス, Keep-Alive再利用可否)` を返します。
pub async fn read_response_async<R: AsyncRead>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    request_method: HttpMethod,
    options: &Http1Options,
) -> HttpResult<(HttpResponseMessage, bool)> {
    let (version, status, reason, headers) = loop {
        let header_end = loop {
            if let Some(pos) = find_header_end(read_buf) {
                if pos > options.max_response_headers_bytes {
                    return Err(HttpError::HeadersTooLarge);
                }
                break pos;
            }
            if read_buf.len() > options.max_response_headers_bytes {
                return Err(HttpError::HeadersTooLarge);
            }
            let mut chunk = [0u8; 4096];
            let n = stream.read_async(&mut chunk).await?;
            if n == 0 {
                if read_buf.is_empty() {
                    return Err(HttpError::ConnectionClosed);
                }
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "HTTP レスポンスヘッダーの途中で接続が切断されました",
                )));
            }
            let Some(received) = chunk.get(..n) else {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::InvalidData,
                    "HTTP 受信サイズがバッファ長を超えました",
                )));
            };
            read_buf.extend_from_slice(received);
        };

        let Some(head_slice) = read_buf.get(..header_end) else {
            return Err(HttpError::InvalidProtocol(
                "HTTP レスポンスヘッダーの範囲が不正です",
            ));
        };
        let parsed = parse_response_head(head_slice)?;
        read_buf.drain(..header_end.min(read_buf.len()));

        if parsed.1.is_informational() && parsed.1 != HttpStatusCode::SWITCHING_PROTOCOLS {
            continue;
        }
        break parsed;
    };

    let mut can_keep_alive = headers.keep_alive(version);
    let is_chunked = headers.is_chunked();
    let content_len = headers.content_length()?;

    if is_chunked && content_len.is_some() {
        can_keep_alive = false;
    }

    let body = if is_bodyless_response(request_method, status) {
        Vec::new()
    } else if is_chunked {
        read_chunked_body_async(stream, read_buf, options).await?
    } else if let Some(len_u64) = content_len {
        if len_u64 > options.max_response_body_bytes as u64 {
            return Err(HttpError::BodyTooLarge);
        }
        let len = usize::try_from(len_u64).map_err(|_| HttpError::BodyTooLarge)?;
        read_exact_body_async(stream, read_buf, len).await?
    } else {
        can_keep_alive = false;
        read_to_eof_body_async(stream, read_buf, options).await?
    };

    let content_type = headers.content_type().map(String::from);
    let content = HttpContent::from_raw_parts(body, content_type);
    let response = HttpResponseMessage::from_parts(version, status, reason, headers, content);
    Ok((response, can_keep_alive))
}

fn is_bodyless_response(method: HttpMethod, status: HttpStatusCode) -> bool {
    method == HttpMethod::Head
        || status.is_informational()
        || status == HttpStatusCode::NO_CONTENT
        || status == HttpStatusCode::NOT_MODIFIED
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos.saturating_add(4))
}

pub(super) fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

pub(super) fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == b' ' || first == b'\t' {
            bytes = bytes.get(1..).unwrap_or(&[]);
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = bytes.get(..bytes.len().saturating_sub(1)).unwrap_or(&[]);
        } else {
            break;
        }
    }
    bytes
}

fn parse_response_head(
    head_bytes: &[u8],
) -> HttpResult<(HttpVersion, HttpStatusCode, String, HttpHeaders)> {
    let content =
        head_bytes
            .get(..head_bytes.len().saturating_sub(4))
            .ok_or(HttpError::InvalidProtocol(
                "HTTP レスポンスヘッダーが不正です",
            ))?;
    let first_crlf = content
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(content.len());

    let status_line_bytes = content.get(..first_crlf).unwrap_or(content);
    let status_line = core::str::from_utf8(status_line_bytes)
        .map_err(|_| HttpError::InvalidProtocol("HTTP ステータス行が UTF-8 ではありません"))?;

    let (version, rest) = if let Some(r) = status_line.strip_prefix("HTTP/1.1 ") {
        (HttpVersion::HTTP_11, r)
    } else if let Some(r) = status_line.strip_prefix("HTTP/1.0 ") {
        (HttpVersion::HTTP_10, r)
    } else {
        return Err(HttpError::InvalidProtocol(
            "未対応または不正な HTTP バージョンです",
        ));
    };

    if rest.len() < 3 {
        return Err(HttpError::InvalidProtocol(
            "HTTP ステータスコードが欠落しています",
        ));
    }
    if let Some(&sep) = rest.as_bytes().get(3)
        && sep != b' '
    {
        return Err(HttpError::InvalidProtocol(
            "HTTP ステータスコードの桁数が不正です",
        ));
    }

    let code_str = rest.get(..3).ok_or(HttpError::InvalidProtocol(
        "HTTP ステータスコードが数値ではありません",
    ))?;
    let code_num = code_str
        .parse::<u16>()
        .map_err(|_| HttpError::InvalidProtocol("HTTP ステータスコードが数値ではありません"))?;
    let status = HttpStatusCode::from_u16(code_num)?;

    let raw_reason = rest.get(4..).unwrap_or("");
    let reason = if raw_reason.is_empty() {
        String::from(status.reason_phrase())
    } else {
        String::from(raw_reason)
    };

    let mut headers = HttpHeaders::new();
    if first_crlf < content.len() {
        let mut cursor = first_crlf.saturating_add(2);
        while let Some(rem) = content.get(cursor..) {
            let line_len = find_crlf(rem).unwrap_or(rem.len());
            let line = rem.get(..line_len).unwrap_or(rem);
            if !line.is_empty() {
                let Some(colon) = line.iter().position(|&b| b == b':') else {
                    return Err(HttpError::InvalidProtocol(
                        "HTTP ヘッダー行に ':' が含まれていません",
                    ));
                };
                let name_bytes = line.get(..colon).unwrap_or(&[]);
                let name = core::str::from_utf8(name_bytes)
                    .map_err(|_| HttpError::InvalidHeader("ヘッダー名が UTF-8 ではありません"))?;
                let raw_val = line.get(colon.saturating_add(1)..).unwrap_or(&[]);
                let val_bytes = trim_ows(raw_val);
                match core::str::from_utf8(val_bytes) {
                    Ok(val_str) => headers.try_add(name, val_str)?,
                    Err(_) => {
                        let lossy = String::from_utf8_lossy(val_bytes);
                        headers.try_add(name, &lossy)?;
                    }
                }
            }
            if cursor.saturating_add(line_len) >= content.len() {
                break;
            }
            cursor = cursor.saturating_add(line_len).saturating_add(2);
        }
    }

    Ok((version, status, reason, headers))
}

fn read_exact_body_sync<R: Read>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    len: usize,
) -> HttpResult<Vec<u8>> {
    let mut body = Vec::with_capacity(len.min(PREALLOC_CAP_LIMIT));
    let from_buf = read_buf.len().min(len);
    if from_buf > 0
        && let Some(prefix) = read_buf.get(..from_buf)
    {
        body.extend_from_slice(prefix);
        read_buf.drain(..from_buf);
    }

    let mut chunk = [0u8; 4096];
    while body.len() < len {
        let remaining = len.saturating_sub(body.len());
        let to_read = remaining.min(chunk.len());
        let Some(buf_slice) = chunk.get_mut(..to_read) else {
            break;
        };
        let n = stream.read(buf_slice)?;
        if n == 0 {
            return Err(HttpError::Io(IoError::new(
                IoErrorKind::UnexpectedEof,
                "Content-Length 分のボディ受信完了前に接続が切断されました",
            )));
        }
        let Some(received) = buf_slice.get(..n) else {
            return Err(HttpError::Io(IoError::new(
                IoErrorKind::InvalidData,
                "HTTP ボディ受信サイズがバッファ長を超えました",
            )));
        };
        body.extend_from_slice(received);
    }
    Ok(body)
}

async fn read_exact_body_async<R: AsyncRead>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    len: usize,
) -> HttpResult<Vec<u8>> {
    let mut body = Vec::with_capacity(len.min(PREALLOC_CAP_LIMIT));
    let from_buf = read_buf.len().min(len);
    if from_buf > 0
        && let Some(prefix) = read_buf.get(..from_buf)
    {
        body.extend_from_slice(prefix);
        read_buf.drain(..from_buf);
    }

    let mut chunk = [0u8; 4096];
    while body.len() < len {
        let remaining = len.saturating_sub(body.len());
        let to_read = remaining.min(chunk.len());
        let Some(buf_slice) = chunk.get_mut(..to_read) else {
            break;
        };
        let n = stream.read_async(buf_slice).await?;
        if n == 0 {
            return Err(HttpError::Io(IoError::new(
                IoErrorKind::UnexpectedEof,
                "Content-Length 分のボディ受信完了前に接続が切断されました",
            )));
        }
        let Some(received) = buf_slice.get(..n) else {
            return Err(HttpError::Io(IoError::new(
                IoErrorKind::InvalidData,
                "HTTP ボディ受信サイズがバッファ長を超えました",
            )));
        };
        body.extend_from_slice(received);
    }
    Ok(body)
}

fn read_to_eof_body_sync<R: Read>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    options: &Http1Options,
) -> HttpResult<Vec<u8>> {
    if read_buf.len() > options.max_response_body_bytes {
        return Err(HttpError::BodyTooLarge);
    }
    let mut body = core::mem::take(read_buf);
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if body.len().saturating_add(n) > options.max_response_body_bytes {
            return Err(HttpError::BodyTooLarge);
        }
        let Some(received) = chunk.get(..n) else {
            return Err(HttpError::Io(IoError::new(
                IoErrorKind::InvalidData,
                "HTTP ボディ受信サイズがバッファ長を超えました",
            )));
        };
        body.extend_from_slice(received);
    }
    Ok(body)
}

async fn read_to_eof_body_async<R: AsyncRead>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    options: &Http1Options,
) -> HttpResult<Vec<u8>> {
    if read_buf.len() > options.max_response_body_bytes {
        return Err(HttpError::BodyTooLarge);
    }
    let mut body = core::mem::take(read_buf);
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read_async(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if body.len().saturating_add(n) > options.max_response_body_bytes {
            return Err(HttpError::BodyTooLarge);
        }
        let Some(received) = chunk.get(..n) else {
            return Err(HttpError::Io(IoError::new(
                IoErrorKind::InvalidData,
                "HTTP ボディ受信サイズがバッファ長を超えました",
            )));
        };
        body.extend_from_slice(received);
    }
    Ok(body)
}
