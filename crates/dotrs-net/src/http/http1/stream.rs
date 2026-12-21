use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use dotrs_async::{CancellationToken, Either2, Task};
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoError, IoErrorKind, Read, Write};

use super::{Http1Options, find_crlf, find_header_end, trim_ows};
use crate::http::headers::validate_header_value;
use crate::http::{
    BodyFraming, HttpError, HttpHeaders, HttpMethod, HttpRequestHead, HttpResponseHead, HttpResult,
    HttpStatusCode, HttpVersion, StreamContent,
};

const STREAM_WRITE_BUF_SIZE: usize = 16 * 1024;

/// RFC 9112 に従って HTTP/1.x レスポンスヘッダからボディフレーミングと Keep-Alive 可否を決定します。
pub(crate) fn resolve_response_framing(
    request_method: HttpMethod,
    version: HttpVersion,
    status: HttpStatusCode,
    headers: &HttpHeaders,
) -> HttpResult<(BodyFraming, bool)> {
    let content_len = headers.content_length()?;
    let has_te = headers.contains("Transfer-Encoding");
    if has_te && (content_len.is_some() || headers.contains("Content-Length")) {
        return Err(HttpError::InvalidProtocol(
            "Transfer-Encoding と Content-Length は同時指定できません",
        ));
    }
    let is_chunked = headers.is_chunked();
    if has_te && !is_chunked {
        return Err(HttpError::InvalidProtocol(
            "未対応の Transfer-Encoding が指定されています",
        ));
    }

    let mut keep_alive = headers.keep_alive(version);
    if status == HttpStatusCode::SWITCHING_PROTOCOLS
        || (request_method == HttpMethod::Connect && status.is_success())
    {
        keep_alive = false;
        return Ok((BodyFraming::Empty, keep_alive));
    }

    if is_bodyless_response(request_method, status) {
        return Ok((BodyFraming::Empty, keep_alive));
    }

    if is_chunked {
        if version < HttpVersion::HTTP_11 {
            keep_alive = false;
        }
        return Ok((BodyFraming::Chunked, keep_alive));
    }

    if let Some(len) = content_len {
        return Ok((BodyFraming::ContentLength(len), keep_alive));
    }

    Ok((BodyFraming::UntilEof, false))
}

/// RFC 9112 に従って HTTP/1.x リクエストヘッダからボディフレーミングと Keep-Alive 可否を決定します。
pub(crate) fn resolve_request_framing(
    version: HttpVersion,
    headers: &HttpHeaders,
) -> HttpResult<(BodyFraming, bool)> {
    let content_len = headers.content_length()?;
    let has_te = headers.contains("Transfer-Encoding");
    if has_te && (content_len.is_some() || headers.contains("Content-Length")) {
        return Err(HttpError::InvalidProtocol(
            "Transfer-Encoding と Content-Length は同時指定できません",
        ));
    }
    let is_chunked = headers.is_chunked();
    if has_te && !is_chunked {
        return Err(HttpError::InvalidProtocol(
            "未対応の Transfer-Encoding が指定されています",
        ));
    }

    let mut keep_alive = headers.keep_alive(version);
    if is_chunked {
        if version < HttpVersion::HTTP_11 {
            keep_alive = false;
        }
        return Ok((BodyFraming::Chunked, keep_alive));
    }

    if let Some(len) = content_len {
        return Ok((BodyFraming::ContentLength(len), keep_alive));
    }

    Ok((BodyFraming::Empty, keep_alive))
}

pub(super) fn is_bodyless_response(method: HttpMethod, status: HttpStatusCode) -> bool {
    method == HttpMethod::Head
        || status.is_informational()
        || status == HttpStatusCode::NO_CONTENT
        || status == HttpStatusCode::NOT_MODIFIED
}

fn read_head_block_sync(
    stream: &mut dyn Read,
    read_buf: &mut Vec<u8>,
    max_bytes: usize,
    eof_msg: &'static str,
) -> HttpResult<usize> {
    loop {
        if let Some(pos) = find_header_end(read_buf) {
            if pos > max_bytes {
                return Err(HttpError::HeadersTooLarge);
            }
            return Ok(pos);
        }
        if read_buf.len() > max_bytes {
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
                eof_msg,
            )));
        }
        let Some(received) = chunk.get(..n) else {
            return Err(HttpError::Io(IoError::new(
                IoErrorKind::InvalidData,
                "HTTP 受信サイズがバッファ長を超えました",
            )));
        };
        read_buf.extend_from_slice(received);
    }
}

async fn read_head_block_async<R: AsyncRead>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    max_bytes: usize,
    eof_msg: &'static str,
) -> HttpResult<usize> {
    loop {
        if let Some(pos) = find_header_end(read_buf) {
            if pos > max_bytes {
                return Err(HttpError::HeadersTooLarge);
            }
            return Ok(pos);
        }
        if read_buf.len() > max_bytes {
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
                eof_msg,
            )));
        }
        let Some(received) = chunk.get(..n) else {
            return Err(HttpError::Io(IoError::new(
                IoErrorKind::InvalidData,
                "HTTP 受信サイズがバッファ長を超えました",
            )));
        };
        read_buf.extend_from_slice(received);
    }
}

fn read_response_head_dyn(
    stream: &mut dyn Read,
    read_buf: &mut Vec<u8>,
    request_method: HttpMethod,
    options: &Http1Options,
) -> HttpResult<HttpResponseHead> {
    loop {
        let header_end = read_head_block_sync(
            stream,
            read_buf,
            options.max_response_headers_bytes,
            "HTTP レスポンスヘッダーの途中で接続が切断されました",
        )?;
        let Some(head_slice) = read_buf.get(..header_end) else {
            return Err(HttpError::InvalidProtocol(
                "HTTP レスポンスヘッダーの範囲が不正です",
            ));
        };
        let (version, status_code, reason_phrase, headers) = parse_response_head_bytes(head_slice)?;
        read_buf.drain(..header_end.min(read_buf.len()));

        // 100 Continue 等の 1xx 中間応答（101 を除く）はスキップして本応答を待つ
        if status_code.is_informational() && status_code != HttpStatusCode::SWITCHING_PROTOCOLS {
            continue;
        }
        let (framing, keep_alive) =
            resolve_response_framing(request_method, version, status_code, &headers)?;
        return Ok(HttpResponseHead {
            version,
            status_code,
            reason_phrase,
            headers,
            framing,
            keep_alive,
        });
    }
}

/// HTTP/1.x レスポンスのヘッダ部のみを同期受信・解析します（101 以外の 1xx は自動スキップ）。
pub fn read_response_head<R: Read>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    request_method: HttpMethod,
    options: &Http1Options,
) -> HttpResult<HttpResponseHead> {
    read_response_head_dyn(stream, read_buf, request_method, options)
}

/// HTTP/1.x レスポンスのヘッダ部のみを非同期受信・解析します（101 以外の 1xx は自動スキップ）。
pub async fn read_response_head_async<R: AsyncRead>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    request_method: HttpMethod,
    options: &Http1Options,
) -> HttpResult<HttpResponseHead> {
    loop {
        let header_end = read_head_block_async(
            stream,
            read_buf,
            options.max_response_headers_bytes,
            "HTTP レスポンスヘッダーの途中で接続が切断されました",
        )
        .await?;
        let Some(head_slice) = read_buf.get(..header_end) else {
            return Err(HttpError::InvalidProtocol(
                "HTTP レスポンスヘッダーの範囲が不正です",
            ));
        };
        let (version, status_code, reason_phrase, headers) = parse_response_head_bytes(head_slice)?;
        read_buf.drain(..header_end.min(read_buf.len()));

        if status_code.is_informational() && status_code != HttpStatusCode::SWITCHING_PROTOCOLS {
            continue;
        }
        let (framing, keep_alive) =
            resolve_response_framing(request_method, version, status_code, &headers)?;
        return Ok(HttpResponseHead {
            version,
            status_code,
            reason_phrase,
            headers,
            framing,
            keep_alive,
        });
    }
}

fn read_request_head_dyn(
    stream: &mut dyn Read,
    read_buf: &mut Vec<u8>,
    options: &Http1Options,
) -> HttpResult<HttpRequestHead> {
    let header_end = read_head_block_sync(
        stream,
        read_buf,
        options.max_response_headers_bytes,
        "HTTP リクエストヘッダーの途中で接続が切断されました",
    )?;
    let Some(head_slice) = read_buf.get(..header_end) else {
        return Err(HttpError::InvalidProtocol(
            "HTTP リクエストヘッダーの範囲が不正です",
        ));
    };
    let head = parse_request_head_bytes(head_slice)?;
    read_buf.drain(..header_end.min(read_buf.len()));
    Ok(head)
}

/// HTTP/1.x リクエストのヘッダ部を同期受信・解析します。
pub fn read_request_head<R: Read>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    options: &Http1Options,
) -> HttpResult<HttpRequestHead> {
    read_request_head_dyn(stream, read_buf, options)
}

/// HTTP/1.x リクエストのヘッダ部を非同期受信・解析します。
pub async fn read_request_head_async<R: AsyncRead>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    options: &Http1Options,
) -> HttpResult<HttpRequestHead> {
    let header_end = read_head_block_async(
        stream,
        read_buf,
        options.max_response_headers_bytes,
        "HTTP リクエストヘッダーの途中で接続が切断されました",
    )
    .await?;
    let Some(head_slice) = read_buf.get(..header_end) else {
        return Err(HttpError::InvalidProtocol(
            "HTTP リクエストヘッダーの範囲が不正です",
        ));
    };
    let head = parse_request_head_bytes(head_slice)?;
    read_buf.drain(..header_end.min(read_buf.len()));
    Ok(head)
}

fn serialize_response_head(head: &HttpResponseHead) -> HttpResult<Vec<u8>> {
    validate_header_value(&head.reason_phrase)?;
    let mut wire = String::with_capacity(256);
    let reason = if head.reason_phrase.is_empty() {
        head.status_code.reason_phrase()
    } else {
        head.reason_phrase.as_str()
    };
    if reason.is_empty() {
        let _ = write!(wire, "{} {}\r\n", head.version, head.status_code.as_u16());
    } else {
        let _ = write!(
            wire,
            "{} {} {}\r\n",
            head.version,
            head.status_code.as_u16(),
            reason
        );
    }

    for (name, val) in head.headers.iter() {
        wire.push_str(name);
        wire.push_str(": ");
        wire.push_str(val);
        wire.push_str("\r\n");
    }

    match head.framing {
        BodyFraming::ContentLength(len)
            if !head.headers.contains("Content-Length")
                && !head.headers.contains("Transfer-Encoding") =>
        {
            let _ = write!(wire, "Content-Length: {}\r\n", len);
        }
        BodyFraming::Chunked
            if !head.headers.contains("Transfer-Encoding")
                && !head.headers.contains("Content-Length") =>
        {
            wire.push_str("Transfer-Encoding: chunked\r\n");
        }
        _ => {}
    }

    if !head.headers.contains("Connection") && !head.status_code.is_informational() {
        if head.keep_alive {
            if head.version < HttpVersion::HTTP_11 {
                wire.push_str("Connection: keep-alive\r\n");
            }
        } else {
            wire.push_str("Connection: close\r\n");
        }
    }

    wire.push_str("\r\n");
    Ok(wire.into_bytes())
}

fn write_response_head_dyn(stream: &mut dyn Write, head: &HttpResponseHead) -> HttpResult<()> {
    let wire = serialize_response_head(head)?;
    stream.write_all(&wire)?;
    stream.flush()?;
    Ok(())
}

/// HTTP/1.x レスポンスヘッダを同期送信します。
pub fn write_response_head<W: Write>(stream: &mut W, head: &HttpResponseHead) -> HttpResult<()> {
    write_response_head_dyn(stream, head)
}

/// HTTP/1.x レスポンスヘッダを非同期送信します。
pub async fn write_response_head_async<W: AsyncWrite>(
    stream: &mut W,
    head: &HttpResponseHead,
) -> HttpResult<()> {
    let wire = serialize_response_head(head)?;
    stream.write_all_async(&wire).await?;
    stream.flush_async().await?;
    Ok(())
}

fn parse_headers_block(content: &[u8], first_crlf: usize) -> HttpResult<HttpHeaders> {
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
    Ok(headers)
}

fn parse_http_version_token(ver: &str) -> HttpResult<HttpVersion> {
    match ver {
        "HTTP/1.1" => Ok(HttpVersion::HTTP_11),
        "HTTP/1.0" => Ok(HttpVersion::HTTP_10),
        _ => Err(HttpError::InvalidProtocol(
            "未対応または不正な HTTP バージョンです",
        )),
    }
}

pub(super) fn parse_response_head_bytes(
    head_bytes: &[u8],
) -> HttpResult<(HttpVersion, HttpStatusCode, String, HttpHeaders)> {
    let content =
        head_bytes
            .get(..head_bytes.len().saturating_sub(4))
            .ok_or(HttpError::InvalidProtocol(
                "HTTP レスポンスヘッダーが不正です",
            ))?;
    let first_crlf = find_crlf(content).unwrap_or(content.len());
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

    let headers = parse_headers_block(content, first_crlf)?;
    Ok((version, status, reason, headers))
}

fn parse_request_head_bytes(head_bytes: &[u8]) -> HttpResult<HttpRequestHead> {
    let content =
        head_bytes
            .get(..head_bytes.len().saturating_sub(4))
            .ok_or(HttpError::InvalidProtocol(
                "HTTP リクエストヘッダーが不正です",
            ))?;
    let first_crlf = find_crlf(content).unwrap_or(content.len());
    let req_line_bytes = content.get(..first_crlf).unwrap_or(content);
    let req_line = core::str::from_utf8(req_line_bytes)
        .map_err(|_| HttpError::InvalidProtocol("HTTP リクエスト行が UTF-8 ではありません"))?;

    let (method_str, after_method) = req_line.split_once(' ').ok_or(HttpError::InvalidProtocol(
        "HTTP リクエスト行の形式が不正です",
    ))?;
    let (target_str, version_str) =
        after_method
            .split_once(' ')
            .ok_or(HttpError::InvalidProtocol(
                "HTTP リクエスト行の形式が不正です",
            ))?;
    if target_str.is_empty() || target_str.contains(' ') {
        return Err(HttpError::InvalidProtocol(
            "HTTP リクエストターゲットが不正です",
        ));
    }
    let method = HttpMethod::parse(method_str)?;
    let version = parse_http_version_token(version_str)?;
    let headers = parse_headers_block(content, first_crlf)?;
    let (framing, keep_alive) = resolve_request_framing(version, &headers)?;

    Ok(HttpRequestHead {
        method,
        raw_target: String::from(target_str),
        version,
        headers,
        framing,
        keep_alive,
    })
}

fn format_chunk_header(len: usize, out: &mut String) {
    out.clear();
    let _ = write!(out, "{:X}\r\n", len);
}

pub(super) fn write_stream_request_sync(
    stream: &mut dyn Write,
    head_wire: &[u8],
    body_stream: &StreamContent,
) -> HttpResult<()> {
    let mut reader = body_stream.open_reader()?;
    stream.write_all(head_wire)?;

    let mut buf = vec![0u8; STREAM_WRITE_BUF_SIZE];
    match body_stream.content_length() {
        Some(expected_len) => {
            let mut sent: u64 = 0;
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    if sent != expected_len {
                        return Err(HttpError::Io(IoError::new(
                            IoErrorKind::UnexpectedEof,
                            "StreamContent の読取サイズが Content-Length より不足しています",
                        )));
                    }
                    break;
                }
                let next_sent = sent
                    .checked_add(n as u64)
                    .ok_or(HttpError::Io(IoError::new(
                        IoErrorKind::InvalidData,
                        "StreamContent の読取サイズが上限を超過しました",
                    )))?;
                if next_sent > expected_len {
                    return Err(HttpError::Io(IoError::new(
                        IoErrorKind::InvalidData,
                        "StreamContent の読取サイズが Content-Length を超過しました",
                    )));
                }
                let Some(slice) = buf.get(..n) else {
                    return Err(HttpError::Io(IoError::new(
                        IoErrorKind::InvalidData,
                        "StreamContent 読取サイズがバッファ長を超えました",
                    )));
                };
                stream.write_all(slice)?;
                sent = next_sent;
            }
        }
        None => {
            let mut hdr = String::with_capacity(20);
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    stream.write_all(b"0\r\n\r\n")?;
                    break;
                }
                let Some(slice) = buf.get(..n) else {
                    return Err(HttpError::Io(IoError::new(
                        IoErrorKind::InvalidData,
                        "StreamContent 読取サイズがバッファ長を超えました",
                    )));
                };
                format_chunk_header(n, &mut hdr);
                stream.write_all(hdr.as_bytes())?;
                stream.write_all(slice)?;
                stream.write_all(b"\r\n")?;
            }
        }
    }

    stream.flush()?;
    Ok(())
}

async fn read_next_stream_chunk_async(
    reader_opt: &mut Option<Box<dyn Read + Send>>,
    token: &CancellationToken,
) -> HttpResult<Vec<u8>> {
    if token.is_cancellation_requested() {
        return Err(HttpError::canceled());
    }
    let Some(mut reader) = reader_opt.take() else {
        return Err(HttpError::Io(IoError::new(
            IoErrorKind::InvalidInput,
            "StreamContent のリーダー状態が不正です",
        )));
    };

    let mut worker = Task::run(move || {
        let mut buf = vec![0u8; STREAM_WRITE_BUF_SIZE];
        let res = reader.read(&mut buf);
        match res {
            Ok(n) => {
                buf.truncate(n);
                (reader, Ok(buf))
            }
            Err(e) => (reader, Err(e)),
        }
    });

    let (returned_reader, read_res) = if token.can_be_canceled() {
        match Task::when_any(&mut worker, token.cancelled()).await {
            Either2::First(pair) => pair,
            Either2::Second(()) => return Err(HttpError::canceled()),
        }
    } else {
        worker.await
    };

    *reader_opt = Some(returned_reader);
    Ok(read_res?)
}

pub(super) async fn write_stream_request_with_token_async<W: AsyncWrite>(
    stream: &mut W,
    head_wire: &[u8],
    body_stream: &StreamContent,
    token: &CancellationToken,
) -> HttpResult<()> {
    if token.is_cancellation_requested() {
        return Err(HttpError::canceled());
    }
    let mut reader_opt = Some(body_stream.open_reader()?);
    stream.write_all_async(head_wire).await?;

    match body_stream.content_length() {
        Some(expected_len) => {
            let mut sent: u64 = 0;
            loop {
                let chunk = read_next_stream_chunk_async(&mut reader_opt, token).await?;
                if chunk.is_empty() {
                    if sent != expected_len {
                        return Err(HttpError::Io(IoError::new(
                            IoErrorKind::UnexpectedEof,
                            "StreamContent の読取サイズが Content-Length より不足しています",
                        )));
                    }
                    break;
                }
                let next_sent =
                    sent.checked_add(chunk.len() as u64)
                        .ok_or(HttpError::Io(IoError::new(
                            IoErrorKind::InvalidData,
                            "StreamContent の読取サイズが上限を超過しました",
                        )))?;
                if next_sent > expected_len {
                    return Err(HttpError::Io(IoError::new(
                        IoErrorKind::InvalidData,
                        "StreamContent の読取サイズが Content-Length を超過しました",
                    )));
                }
                stream.write_all_async(&chunk).await?;
                sent = next_sent;
            }
        }
        None => {
            let mut hdr = String::with_capacity(20);
            loop {
                let chunk = read_next_stream_chunk_async(&mut reader_opt, token).await?;
                if chunk.is_empty() {
                    stream.write_all_async(b"0\r\n\r\n").await?;
                    break;
                }
                format_chunk_header(chunk.len(), &mut hdr);
                stream.write_all_async(hdr.as_bytes()).await?;
                stream.write_all_async(&chunk).await?;
                stream.write_all_async(b"\r\n").await?;
            }
        }
    }

    stream.flush_async().await?;
    Ok(())
}
