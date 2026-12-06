use alloc::vec::Vec;
use dotrs_core::System::IO::{AsyncRead, IoError, IoErrorKind, Read};

use super::{Http1Options, find_crlf, trim_ows};
use crate::http::{HttpError, HttpResult};

const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;

fn parse_chunk_size(line: &[u8]) -> HttpResult<usize> {
    let size_part = match line.iter().position(|&b| b == b';') {
        Some(idx) => line.get(..idx).unwrap_or(line),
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

pub(super) fn read_chunked_body_sync<R: Read>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    options: &Http1Options,
) -> HttpResult<Vec<u8>> {
    let mut body = Vec::new();
    let mut temp = [0u8; 4096];

    loop {
        let line_end = loop {
            if let Some(pos) = find_crlf(read_buf) {
                if pos > MAX_CHUNK_LINE_BYTES {
                    return Err(HttpError::InvalidProtocol("チャンクサイズ行が長すぎます"));
                }
                break pos;
            }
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
            let Some(received) = temp.get(..n) else {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::InvalidData,
                    "チャンク受信サイズがバッファ長を超えました",
                )));
            };
            read_buf.extend_from_slice(received);
        };

        let chunk_size = {
            let Some(line) = read_buf.get(..line_end) else {
                return Err(HttpError::InvalidProtocol(
                    "チャンクサイズ行の範囲が不正です",
                ));
            };
            parse_chunk_size(line)?
        };
        let drain_end = line_end.saturating_add(2).min(read_buf.len());
        read_buf.drain(..drain_end);

        if chunk_size == 0 {
            // トレーラーヘッダー（存在する場合）を読み飛ばし、終端の空行 (\r\n) まで消費する
            loop {
                let tr_end = loop {
                    if let Some(pos) = find_crlf(read_buf) {
                        if pos > options.max_response_headers_bytes {
                            return Err(HttpError::HeadersTooLarge);
                        }
                        break pos;
                    }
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
                    let Some(received) = temp.get(..n) else {
                        return Err(HttpError::Io(IoError::new(
                            IoErrorKind::InvalidData,
                            "チャンク受信サイズがバッファ長を超えました",
                        )));
                    };
                    read_buf.extend_from_slice(received);
                };
                let tr_drain = tr_end.saturating_add(2).min(read_buf.len());
                read_buf.drain(..tr_drain);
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
        if avail > 0
            && let Some(prefix) = read_buf.get(..avail)
        {
            body.extend_from_slice(prefix);
            read_buf.drain(..avail);
        }
        let mut remaining = chunk_size.saturating_sub(avail);
        while remaining > 0 {
            let n = stream.read(&mut temp)?;
            if n == 0 {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "チャンクデータの途中で接続が切断されました",
                )));
            }
            let Some(received) = temp.get(..n) else {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::InvalidData,
                    "チャンク受信サイズがバッファ長を超えました",
                )));
            };
            if remaining >= received.len() {
                body.extend_from_slice(received);
                remaining = remaining.saturating_sub(received.len());
            } else {
                read_buf.extend_from_slice(received);
                let take = read_buf.len().min(remaining);
                if let Some(part) = read_buf.get(..take) {
                    body.extend_from_slice(part);
                    read_buf.drain(..take);
                }
                remaining = remaining.saturating_sub(take);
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
            let Some(received) = temp.get(..n) else {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::InvalidData,
                    "チャンク受信サイズがバッファ長を超えました",
                )));
            };
            read_buf.extend_from_slice(received);
        }
        if read_buf.get(..2) != Some(b"\r\n") {
            return Err(HttpError::InvalidProtocol("チャンク終端の CRLF が不正です"));
        }
        read_buf.drain(..2.min(read_buf.len()));
    }

    Ok(body)
}

pub(super) async fn read_chunked_body_async<R: AsyncRead>(
    stream: &mut R,
    read_buf: &mut Vec<u8>,
    options: &Http1Options,
) -> HttpResult<Vec<u8>> {
    let mut body = Vec::new();
    let mut temp = [0u8; 4096];

    loop {
        let line_end = loop {
            if let Some(pos) = find_crlf(read_buf) {
                if pos > MAX_CHUNK_LINE_BYTES {
                    return Err(HttpError::InvalidProtocol("チャンクサイズ行が長すぎます"));
                }
                break pos;
            }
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
            let Some(received) = temp.get(..n) else {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::InvalidData,
                    "チャンク受信サイズがバッファ長を超えました",
                )));
            };
            read_buf.extend_from_slice(received);
        };

        let chunk_size = {
            let Some(line) = read_buf.get(..line_end) else {
                return Err(HttpError::InvalidProtocol(
                    "チャンクサイズ行の範囲が不正です",
                ));
            };
            parse_chunk_size(line)?
        };
        let drain_end = line_end.saturating_add(2).min(read_buf.len());
        read_buf.drain(..drain_end);

        if chunk_size == 0 {
            loop {
                let tr_end = loop {
                    if let Some(pos) = find_crlf(read_buf) {
                        if pos > options.max_response_headers_bytes {
                            return Err(HttpError::HeadersTooLarge);
                        }
                        break pos;
                    }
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
                    let Some(received) = temp.get(..n) else {
                        return Err(HttpError::Io(IoError::new(
                            IoErrorKind::InvalidData,
                            "チャンク受信サイズがバッファ長を超えました",
                        )));
                    };
                    read_buf.extend_from_slice(received);
                };
                let tr_drain = tr_end.saturating_add(2).min(read_buf.len());
                read_buf.drain(..tr_drain);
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
        if avail > 0
            && let Some(prefix) = read_buf.get(..avail)
        {
            body.extend_from_slice(prefix);
            read_buf.drain(..avail);
        }
        let mut remaining = chunk_size.saturating_sub(avail);
        while remaining > 0 {
            let n = stream.read_async(&mut temp).await?;
            if n == 0 {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "チャンクデータの途中で接続が切断されました",
                )));
            }
            let Some(received) = temp.get(..n) else {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::InvalidData,
                    "チャンク受信サイズがバッファ長を超えました",
                )));
            };
            if remaining >= received.len() {
                body.extend_from_slice(received);
                remaining = remaining.saturating_sub(received.len());
            } else {
                read_buf.extend_from_slice(received);
                let take = read_buf.len().min(remaining);
                if let Some(part) = read_buf.get(..take) {
                    body.extend_from_slice(part);
                    read_buf.drain(..take);
                }
                remaining = remaining.saturating_sub(take);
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
            let Some(received) = temp.get(..n) else {
                return Err(HttpError::Io(IoError::new(
                    IoErrorKind::InvalidData,
                    "チャンク受信サイズがバッファ長を超えました",
                )));
            };
            read_buf.extend_from_slice(received);
        }
        if read_buf.get(..2) != Some(b"\r\n") {
            return Err(HttpError::InvalidProtocol("チャンク終端の CRLF が不正です"));
        }
        read_buf.drain(..2.min(read_buf.len()));
    }

    Ok(body)
}
