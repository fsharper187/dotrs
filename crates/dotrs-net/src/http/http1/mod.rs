mod chunked;
mod stream;

pub(crate) use chunked::{ChunkStep, ChunkedDecoder};
pub use stream::{
    read_request_head, read_request_head_async, read_response_head, read_response_head_async,
    write_response_head, write_response_head_async,
};

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use dotrs_async::CancellationToken;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoError, IoErrorKind, Read, Write};

use chunked::{read_chunked_body_async, read_chunked_body_sync};
use stream::{write_stream_request_sync, write_stream_request_with_token_async};

use super::{
    BodyFraming, HttpError, HttpMethod, HttpRequestMessage, HttpResponseHead, HttpResponseMessage,
    HttpResult,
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

/// HTTP/1.1 リクエスト書込時のプロキシ・認証ヘッダ制御オプション
#[derive(Clone, Copy, Default)]
pub(crate) struct RequestWriteOptions<'a> {
    pub(crate) use_absolute_form: bool,
    pub(crate) proxy_authorization: Option<&'a str>,
    pub(crate) strip_proxy_authorization: bool,
}

fn serialize_request_head_with_options(
    request: &HttpRequestMessage,
    keep_alive: bool,
    opts: RequestWriteOptions<'_>,
) -> HttpResult<Vec<u8>> {
    let mut head = String::with_capacity(512);
    head.push_str(request.method().as_str());
    head.push(' ');
    if opts.use_absolute_form {
        head.push_str(request.uri().scheme());
        head.push_str("://");
        head.push_str(request.uri().host_header());
    }
    head.push_str(request.uri().path_and_query());
    let _ = write!(head, " {}\r\n", request.version());

    let headers = request.headers();
    if !headers.contains("Host") {
        head.push_str("Host: ");
        head.push_str(request.uri().host_header());
        head.push_str("\r\n");
    }

    for (name, val) in headers.iter() {
        if opts.strip_proxy_authorization && name.eq_ignore_ascii_case("Proxy-Authorization") {
            continue;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(val);
        head.push_str("\r\n");
    }

    if !opts.strip_proxy_authorization
        && !headers.contains("Proxy-Authorization")
        && let Some(proxy_auth) = opts.proxy_authorization
    {
        super::headers::validate_header_value(proxy_auth)?;
        head.push_str("Proxy-Authorization: ");
        head.push_str(proxy_auth);
        head.push_str("\r\n");
    }

    if let Some(body_stream) = request.stream_content() {
        if !headers.contains("Content-Type")
            && let Some(ct) = body_stream.content_type()
        {
            head.push_str("Content-Type: ");
            head.push_str(ct);
            head.push_str("\r\n");
        }
        match body_stream.content_length() {
            Some(len) => {
                if headers.is_chunked() {
                    return Err(HttpError::InvalidHeader(
                        "固定長 StreamContent では Transfer-Encoding: chunked を併用できません",
                    ));
                }
                if let Some(manual_len) = headers.content_length()? {
                    if manual_len != len {
                        return Err(HttpError::InvalidHeader(
                            "Content-Length ヘッダーが StreamContent の長さと一致しません",
                        ));
                    }
                } else {
                    let _ = write!(head, "Content-Length: {}\r\n", len);
                }
            }
            None => {
                if headers.contains("Content-Length") {
                    return Err(HttpError::InvalidHeader(
                        "長さ不明の StreamContent には Content-Length を指定できません",
                    ));
                }
                if !headers.is_chunked() {
                    head.push_str("Transfer-Encoding: chunked\r\n");
                }
            }
        }
    } else if let Some(content) = request.content() {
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
    Ok(head.into_bytes())
}

fn write_request_dyn(
    stream: &mut dyn Write,
    request: &HttpRequestMessage,
    keep_alive: bool,
    opts: RequestWriteOptions<'_>,
) -> HttpResult<()> {
    let mut wire = serialize_request_head_with_options(request, keep_alive, opts)?;
    if let Some(body_stream) = request.stream_content() {
        return write_stream_request_sync(stream, &wire, body_stream);
    }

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

/// HTTP/1.1 リクエストをオプション指定付きでストリームへ同期送信します。
pub(crate) fn write_request_with_options<W: Write>(
    stream: &mut W,
    request: &HttpRequestMessage,
    keep_alive: bool,
    opts: RequestWriteOptions<'_>,
) -> HttpResult<()> {
    write_request_dyn(stream, request, keep_alive, opts)
}

/// HTTP/1.1 リクエストをストリームへ同期送信します。
pub fn write_request<W: Write>(
    stream: &mut W,
    request: &HttpRequestMessage,
    keep_alive: bool,
) -> HttpResult<()> {
    write_request_dyn(stream, request, keep_alive, RequestWriteOptions::default())
}

/// HTTP/1.1 リクエストをストリームへ非同期送信します。
pub async fn write_request_async<W: AsyncWrite>(
    stream: &mut W,
    request: &HttpRequestMessage,
    keep_alive: bool,
) -> HttpResult<()> {
    write_request_with_token_async(stream, request, keep_alive, &CancellationToken::none()).await
}

pub(crate) async fn write_request_with_token_async<W: AsyncWrite>(
    stream: &mut W,
    request: &HttpRequestMessage,
    keep_alive: bool,
    token: &CancellationToken,
) -> HttpResult<()> {
    write_request_with_options_with_token_async(
        stream,
        request,
        keep_alive,
        RequestWriteOptions::default(),
        token,
    )
    .await
}

pub(crate) async fn write_request_with_options_with_token_async<W: AsyncWrite>(
    stream: &mut W,
    request: &HttpRequestMessage,
    keep_alive: bool,
    opts: RequestWriteOptions<'_>,
    token: &CancellationToken,
) -> HttpResult<()> {
    if token.is_cancellation_requested() {
        return Err(HttpError::canceled());
    }
    let mut wire = serialize_request_head_with_options(request, keep_alive, opts)?;
    if let Some(body_stream) = request.stream_content() {
        return write_stream_request_with_token_async(stream, &wire, body_stream, token).await;
    }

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

pub(crate) fn read_body_from_head_sync(
    stream: &mut dyn Read,
    read_buf: &mut Vec<u8>,
    head: HttpResponseHead,
    options: &Http1Options,
) -> HttpResult<(HttpResponseMessage, bool)> {
    let can_keep_alive = head.keep_alive;
    let body = match head.framing {
        BodyFraming::Empty => Vec::new(),
        BodyFraming::Chunked => read_chunked_body_sync(stream, read_buf, options)?,
        BodyFraming::ContentLength(len_u64) => {
            if len_u64 > options.max_response_body_bytes as u64 {
                return Err(HttpError::BodyTooLarge);
            }
            let len = usize::try_from(len_u64).map_err(|_| HttpError::BodyTooLarge)?;
            read_exact_body_sync(stream, read_buf, len)?
        }
        BodyFraming::UntilEof => read_to_eof_body_sync(stream, read_buf, options)?,
    };
    Ok((
        HttpResponseMessage::from_head_and_body(head, body),
        can_keep_alive,
    ))
}

pub(crate) async fn read_body_from_head_async<R: AsyncRead>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    head: HttpResponseHead,
    options: &Http1Options,
) -> HttpResult<(HttpResponseMessage, bool)> {
    let can_keep_alive = head.keep_alive;
    let body = match head.framing {
        BodyFraming::Empty => Vec::new(),
        BodyFraming::Chunked => read_chunked_body_async(stream, read_buf, options).await?,
        BodyFraming::ContentLength(len_u64) => {
            if len_u64 > options.max_response_body_bytes as u64 {
                return Err(HttpError::BodyTooLarge);
            }
            let len = usize::try_from(len_u64).map_err(|_| HttpError::BodyTooLarge)?;
            read_exact_body_async(stream, read_buf, len).await?
        }
        BodyFraming::UntilEof => read_to_eof_body_async(stream, read_buf, options).await?,
    };
    Ok((
        HttpResponseMessage::from_head_and_body(head, body),
        can_keep_alive,
    ))
}

/// HTTP/1.1 レスポンスをストリームから同期受信・解析し、`(レスポンス, Keep-Alive再利用可否)` を返します。
pub fn read_response<R: Read>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    request_method: HttpMethod,
    options: &Http1Options,
) -> HttpResult<(HttpResponseMessage, bool)> {
    let head = read_response_head(stream, read_buf, request_method, options)?;
    read_body_from_head_sync(stream, read_buf, head, options)
}

/// HTTP/1.1 レスポンスをストリームから非同期受信・解析し、`(レスポンス, Keep-Alive再利用可否)` を返します。
pub async fn read_response_async<R: AsyncRead>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    request_method: HttpMethod,
    options: &Http1Options,
) -> HttpResult<(HttpResponseMessage, bool)> {
    let head = read_response_head_async(stream, read_buf, request_method, options).await?;
    read_body_from_head_async(stream, read_buf, head, options).await
}

pub(super) fn find_header_end(buf: &[u8]) -> Option<usize> {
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

fn read_exact_body_sync(
    stream: &mut dyn Read,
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

fn read_to_eof_body_sync(
    stream: &mut dyn Read,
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
