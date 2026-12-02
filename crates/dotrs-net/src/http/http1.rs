use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoError, IoErrorKind, Read, Write};

use super::{
    HttpContent, HttpError, HttpHeaders, HttpMethod, HttpRequestMessage, HttpResponseMessage,
    HttpResult, HttpStatusCode, HttpVersion,
};

const INLINE_BODY_LIMIT: usize = 16 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const PREALLOC_CAP_LIMIT: usize = 64 * 1024;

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
        while find_header_end(read_buf).is_none() {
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
            read_buf.extend_from_slice(&chunk[..n]);
            if read_buf.len() > options.max_response_headers_bytes
                && find_header_end(read_buf).is_none()
            {
                return Err(HttpError::HeadersTooLarge);
            }
        }

        let header_end = find_header_end(read_buf).unwrap();
        let parsed = parse_response_head(&read_buf[..header_end])?;
        read_buf.drain(..header_end);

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
        read_exact_body_sync(stream, read_buf, len_u64 as usize)?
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
        while find_header_end(read_buf).is_none() {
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
            read_buf.extend_from_slice(&chunk[..n]);
            if read_buf.len() > options.max_response_headers_bytes
                && find_header_end(read_buf).is_none()
            {
                return Err(HttpError::HeadersTooLarge);
            }
        }

        let header_end = find_header_end(read_buf).unwrap();
        let parsed = parse_response_head(&read_buf[..header_end])?;
        read_buf.drain(..header_end);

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
        read_exact_body_async(stream, read_buf, len_u64 as usize).await?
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
        .map(|pos| pos + 4)
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == b' ' || first == b'\t' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fn parse_response_head(
    head_bytes: &[u8],
) -> HttpResult<(HttpVersion, HttpStatusCode, String, HttpHeaders)> {
    let content = &head_bytes[..head_bytes.len() - 4];
    let first_crlf = content
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(content.len());

    let status_line = core::str::from_utf8(&content[..first_crlf])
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
    if rest.len() > 3 && rest.as_bytes()[3] != b' ' {
        return Err(HttpError::InvalidProtocol(
            "HTTP ステータスコードの桁数が不正です",
        ));
    }

    let code_num = rest[..3]
        .parse::<u16>()
        .map_err(|_| HttpError::InvalidProtocol("HTTP ステータスコードが数値ではありません"))?;
    let status = HttpStatusCode::from_u16(code_num)?;

    let raw_reason = if rest.len() > 4 { &rest[4..] } else { "" };
    let reason = if raw_reason.is_empty() {
        String::from(status.reason_phrase())
    } else {
        String::from(raw_reason)
    };

    let mut headers = HttpHeaders::new();
    if first_crlf < content.len() {
        let mut cursor = first_crlf + 2;
        while cursor <= content.len() {
            let rem = &content[cursor..];
            let line_len = find_crlf(rem).unwrap_or(rem.len());
            let line = &rem[..line_len];
            if !line.is_empty() {
                let Some(colon) = line.iter().position(|&b| b == b':') else {
                    return Err(HttpError::InvalidProtocol(
                        "HTTP ヘッダー行に ':' が含まれていません",
                    ));
                };
                let name = core::str::from_utf8(&line[..colon])
                    .map_err(|_| HttpError::InvalidHeader("ヘッダー名が UTF-8 ではありません"))?;
                let val_bytes = trim_ows(&line[colon + 1..]);
                match core::str::from_utf8(val_bytes) {
                    Ok(val_str) => headers.try_add(name, val_str)?,
                    Err(_) => {
                        let lossy = String::from_utf8_lossy(val_bytes);
                        headers.try_add(name, &lossy)?;
                    }
                }
            }
            if cursor + line_len >= content.len() {
                break;
            }
            cursor += line_len + 2;
        }
    }

    Ok((version, status, reason, headers))
}

fn parse_chunk_size(line: &[u8]) -> HttpResult<usize> {
    let size_part = match line.iter().position(|&b| b == b';') {
        Some(idx) => &line[..idx],
        None => line,
    };
    let trimmed = trim_ows(size_part);
    if trimmed.is_empty() {
        return Err(HttpError::InvalidProtocol("チャンクサイズが空です"));
    }

    let mut size: usize = 0;
    for &b in trimmed {
        let digit = match b {
            b'0'..=b'9' => (b - b'0') as usize,
            b'a'..=b'f' => (b - b'a' + 10) as usize,
            b'A'..=b'F' => (b - b'A' + 10) as usize,
            _ => {
                return Err(HttpError::InvalidProtocol(
                    "チャンクサイズに 16 進数以外の文字があります",
                ));
            }
        };
        size = size
            .checked_mul(16)
            .and_then(|v| v.checked_add(digit))
            .ok_or(HttpError::BodyTooLarge)?;
    }
    Ok(size)
}

fn read_exact_body_sync<R: Read>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    len: usize,
) -> HttpResult<Vec<u8>> {
    let mut body = Vec::with_capacity(len.min(PREALLOC_CAP_LIMIT));
    let from_buf = read_buf.len().min(len);
    if from_buf > 0 {
        body.extend_from_slice(&read_buf[..from_buf]);
        read_buf.drain(..from_buf);
    }

    let mut chunk = [0u8; 4096];
    while body.len() < len {
        let remaining = len - body.len();
        let to_read = remaining.min(chunk.len());
        let n = stream.read(&mut chunk[..to_read])?;
        if n == 0 {
            return Err(HttpError::Io(IoError::new(
                IoErrorKind::UnexpectedEof,
                "Content-Length 分のボディ受信完了前に接続が切断されました",
            )));
        }
        body.extend_from_slice(&chunk[..n]);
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
    if from_buf > 0 {
        body.extend_from_slice(&read_buf[..from_buf]);
        read_buf.drain(..from_buf);
    }

    let mut chunk = [0u8; 4096];
    while body.len() < len {
        let remaining = len - body.len();
        let to_read = remaining.min(chunk.len());
        let n = stream.read_async(&mut chunk[..to_read]).await?;
        if n == 0 {
            return Err(HttpError::Io(IoError::new(
                IoErrorKind::UnexpectedEof,
                "Content-Length 分のボディ受信完了前に接続が切断されました",
            )));
        }
        body.extend_from_slice(&chunk[..n]);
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
        body.extend_from_slice(&chunk[..n]);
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
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(body)
}

fn read_chunked_body_sync<R: Read>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    options: &Http1Options,
) -> HttpResult<Vec<u8>> {
    let mut body = Vec::new();
    let mut temp = [0u8; 4096];

    loop {
        while find_crlf(read_buf).is_none() {
            if read_buf.len() > MAX_CHUNK_LINE_BYTES {
                return Err(HttpError::InvalidProtocol("チャンクサイズ行が長すぎます"));
            }
            let n = stream.read(&mut temp)?;
            if n == 0 {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "チャンクサイズ行の途中で接続が切断されました",
                )));
            }
            read_buf.extend_from_slice(&temp[..n]);
        }

        let line_end = find_crlf(read_buf).unwrap();
        let chunk_size = parse_chunk_size(&read_buf[..line_end])?;
        read_buf.drain(..line_end + 2);

        if chunk_size == 0 {
            // トレーラーヘッダー（存在する場合）を読み飛ばし、終端の空行 (\r\n) まで消費する
            loop {
                while find_crlf(read_buf).is_none() {
                    if read_buf.len() > options.max_response_headers_bytes {
                        return Err(HttpError::HeadersTooLarge);
                    }
                    let n = stream.read(&mut temp)?;
                    if n == 0 {
                        return Err(HttpError::Io(IoError::new(
                            IoErrorKind::UnexpectedEof,
                            "チャンク終端トレーラーの途中で接続が切断されました",
                        )));
                    }
                    read_buf.extend_from_slice(&temp[..n]);
                }
                let tr_end = find_crlf(read_buf).unwrap();
                read_buf.drain(..tr_end + 2);
                if tr_end == 0 {
                    break;
                }
            }
            break;
        }

        let next_total = body
            .len()
            .checked_add(chunk_size)
            .ok_or(HttpError::BodyTooLarge)?;
        if next_total > options.max_response_body_bytes {
            return Err(HttpError::BodyTooLarge);
        }

        let avail = read_buf.len().min(chunk_size);
        if avail > 0 {
            body.extend_from_slice(&read_buf[..avail]);
            read_buf.drain(..avail);
        }
        let mut remaining = chunk_size - avail;
        while remaining > 0 {
            if remaining >= temp.len() {
                let n = stream.read(&mut temp)?;
                if n == 0 {
                    return Err(HttpError::Io(IoError::new(
                        IoErrorKind::UnexpectedEof,
                        "チャンクデータの途中で接続が切断されました",
                    )));
                }
                body.extend_from_slice(&temp[..n]);
                remaining -= n;
            } else {
                let n = stream.read(&mut temp)?;
                if n == 0 {
                    return Err(HttpError::Io(IoError::new(
                        IoErrorKind::UnexpectedEof,
                        "チャンクデータの途中で接続が切断されました",
                    )));
                }
                read_buf.extend_from_slice(&temp[..n]);
                let take = read_buf.len().min(remaining);
                body.extend_from_slice(&read_buf[..take]);
                read_buf.drain(..take);
                remaining -= take;
            }
        }

        while read_buf.len() < 2 {
            let n = stream.read(&mut temp)?;
            if n == 0 {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "チャンク終端 CRLF の前に接続が切断されました",
                )));
            }
            read_buf.extend_from_slice(&temp[..n]);
        }
        if &read_buf[..2] != b"\r\n" {
            return Err(HttpError::InvalidProtocol("チャンク終端の CRLF が不正です"));
        }
        read_buf.drain(..2);
    }

    Ok(body)
}

async fn read_chunked_body_async<R: AsyncRead>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    options: &Http1Options,
) -> HttpResult<Vec<u8>> {
    let mut body = Vec::new();
    let mut temp = [0u8; 4096];

    loop {
        while find_crlf(read_buf).is_none() {
            if read_buf.len() > MAX_CHUNK_LINE_BYTES {
                return Err(HttpError::InvalidProtocol("チャンクサイズ行が長すぎます"));
            }
            let n = stream.read_async(&mut temp).await?;
            if n == 0 {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "チャンクサイズ行の途中で接続が切断されました",
                )));
            }
            read_buf.extend_from_slice(&temp[..n]);
        }

        let line_end = find_crlf(read_buf).unwrap();
        let chunk_size = parse_chunk_size(&read_buf[..line_end])?;
        read_buf.drain(..line_end + 2);

        if chunk_size == 0 {
            loop {
                while find_crlf(read_buf).is_none() {
                    if read_buf.len() > options.max_response_headers_bytes {
                        return Err(HttpError::HeadersTooLarge);
                    }
                    let n = stream.read_async(&mut temp).await?;
                    if n == 0 {
                        return Err(HttpError::Io(IoError::new(
                            IoErrorKind::UnexpectedEof,
                            "チャンク終端トレーラーの途中で接続が切断されました",
                        )));
                    }
                    read_buf.extend_from_slice(&temp[..n]);
                }
                let tr_end = find_crlf(read_buf).unwrap();
                read_buf.drain(..tr_end + 2);
                if tr_end == 0 {
                    break;
                }
            }
            break;
        }

        let next_total = body
            .len()
            .checked_add(chunk_size)
            .ok_or(HttpError::BodyTooLarge)?;
        if next_total > options.max_response_body_bytes {
            return Err(HttpError::BodyTooLarge);
        }

        let avail = read_buf.len().min(chunk_size);
        if avail > 0 {
            body.extend_from_slice(&read_buf[..avail]);
            read_buf.drain(..avail);
        }
        let mut remaining = chunk_size - avail;
        while remaining > 0 {
            if remaining >= temp.len() {
                let n = stream.read_async(&mut temp).await?;
                if n == 0 {
                    return Err(HttpError::Io(IoError::new(
                        IoErrorKind::UnexpectedEof,
                        "チャンクデータの途中で接続が切断されました",
                    )));
                }
                body.extend_from_slice(&temp[..n]);
                remaining -= n;
            } else {
                let n = stream.read_async(&mut temp).await?;
                if n == 0 {
                    return Err(HttpError::Io(IoError::new(
                        IoErrorKind::UnexpectedEof,
                        "チャンクデータの途中で接続が切断されました",
                    )));
                }
                read_buf.extend_from_slice(&temp[..n]);
                let take = read_buf.len().min(remaining);
                body.extend_from_slice(&read_buf[..take]);
                read_buf.drain(..take);
                remaining -= take;
            }
        }

        while read_buf.len() < 2 {
            let n = stream.read_async(&mut temp).await?;
            if n == 0 {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "チャンク終端 CRLF の前に接続が切断されました",
                )));
            }
            read_buf.extend_from_slice(&temp[..n]);
        }
        if &read_buf[..2] != b"\r\n" {
            return Err(HttpError::InvalidProtocol("チャンク終端の CRLF が不正です"));
        }
        read_buf.drain(..2);
    }

    Ok(body)
}
