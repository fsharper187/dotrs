use alloc::vec::Vec;
use dotrs_core::System::IO::{AsyncRead, IoError, IoErrorKind, Read};

use super::{Http1Options, find_crlf, trim_ows};
use crate::http::{HttpError, HttpResult};

const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;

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

pub(super) fn read_chunked_body_sync<R: Read>(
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

pub(super) async fn read_chunked_body_async<R: AsyncRead>(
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
