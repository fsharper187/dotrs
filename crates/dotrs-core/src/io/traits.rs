use alloc::string::String;
use alloc::vec::Vec;

use super::error::{IoError, IoErrorKind, IoResult};

/// シーク基準位置（.NET の SeekOrigin に相当）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeekFrom {
    Start(u64),
    End(i64),
    Current(i64),
}

/// 同期読み取りトレイト
pub trait Read {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize>;

    fn read_exact(&mut self, mut buf: &mut [u8]) -> IoResult<()> {
        while !buf.is_empty() {
            let n = self.read(buf)?;
            if n == 0 {
                return Err(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "必要なバイト数を読み取る前に終端へ到達しました",
                ));
            }
            let Some(rest) = buf.get_mut(n..) else {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "読み取りサイズがバッファ長を超えました",
                ));
            };
            buf = rest;
        }
        Ok(())
    }

    fn read_to_end(&mut self, out: &mut Vec<u8>) -> IoResult<usize> {
        let mut total = 0usize;
        let mut chunk = [0u8; 4096];
        loop {
            let n = self.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            let Some(received) = chunk.get(..n) else {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "読み取りサイズがバッファ長を超えました",
                ));
            };
            out.extend_from_slice(received);
            total = total.saturating_add(n);
        }
        Ok(total)
    }

    fn read_to_string(&mut self, out: &mut String) -> IoResult<usize> {
        let mut bytes = Vec::new();
        let n = self.read_to_end(&mut bytes)?;
        let text = String::from_utf8(bytes).map_err(|_| {
            IoError::new(
                IoErrorKind::InvalidUtf8,
                "UTF-8 として不正なバイト列が含まれています",
            )
        })?;
        out.push_str(&text);
        Ok(n)
    }
}

/// 同期書き込みトレイト
pub trait Write {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize>;
    fn flush(&mut self) -> IoResult<()>;

    fn write_all(&mut self, mut buf: &[u8]) -> IoResult<()> {
        while !buf.is_empty() {
            let n = self.write(buf)?;
            if n == 0 {
                return Err(IoError::new(
                    IoErrorKind::WriteZero,
                    "0 バイトしか書き込めませんでした",
                ));
            }
            let Some(rest) = buf.get(n..) else {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "書き込みサイズがバッファ長を超えました",
                ));
            };
            buf = rest;
        }
        Ok(())
    }
}

/// 読み書き位置の移動トレイト（ファイルやインメモリ Cursor のみが実装）
pub trait Seek {
    fn seek(&mut self, pos: SeekFrom) -> IoResult<u64>;

    fn rewind(&mut self) -> IoResult<()> {
        self.seek(SeekFrom::Start(0)).map(|_| ())
    }

    fn stream_position(&mut self) -> IoResult<u64> {
        self.seek(SeekFrom::Current(0))
    }
}

/// 非同期読み取りトレイト（.NET の ReadAsync 系メソッドに相当）
pub trait AsyncRead {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize>;

    async fn read_exact_async(&mut self, mut buf: &mut [u8]) -> IoResult<()> {
        while !buf.is_empty() {
            let n = self.read_async(buf).await?;
            if n == 0 {
                return Err(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "必要なバイト数を読み取る前に終端へ到達しました",
                ));
            }
            let Some(rest) = buf.get_mut(n..) else {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "読み取りサイズがバッファ長を超えました",
                ));
            };
            buf = rest;
        }
        Ok(())
    }

    async fn read_to_end_async(&mut self, out: &mut Vec<u8>) -> IoResult<usize> {
        let mut total = 0usize;
        let mut chunk = [0u8; 4096];
        loop {
            let n = self.read_async(&mut chunk).await?;
            if n == 0 {
                break;
            }
            let Some(received) = chunk.get(..n) else {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "読み取りサイズがバッファ長を超えました",
                ));
            };
            out.extend_from_slice(received);
            total = total.saturating_add(n);
        }
        Ok(total)
    }

    async fn read_to_string_async(&mut self, out: &mut String) -> IoResult<usize> {
        let mut bytes = Vec::new();
        let n = self.read_to_end_async(&mut bytes).await?;
        let text = String::from_utf8(bytes).map_err(|_| {
            IoError::new(
                IoErrorKind::InvalidUtf8,
                "UTF-8 として不正なバイト列が含まれています",
            )
        })?;
        out.push_str(&text);
        Ok(n)
    }
}

/// 非同期書き込みトレイト（.NET の WriteAsync / FlushAsync に相当）
pub trait AsyncWrite {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize>;
    async fn flush_async(&mut self) -> IoResult<()>;

    async fn write_all_async(&mut self, mut buf: &[u8]) -> IoResult<()> {
        while !buf.is_empty() {
            let n = self.write_async(buf).await?;
            if n == 0 {
                return Err(IoError::new(
                    IoErrorKind::WriteZero,
                    "0 バイトしか書き込めませんでした",
                ));
            }
            let Some(rest) = buf.get(n..) else {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "書き込みサイズがバッファ長を超えました",
                ));
            };
            buf = rest;
        }
        Ok(())
    }
}

impl<R: Read + ?Sized> Read for &mut R {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        (**self).read(buf)
    }
}

impl<W: Write + ?Sized> Write for &mut W {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        (**self).write(buf)
    }

    fn flush(&mut self) -> IoResult<()> {
        (**self).flush()
    }
}

impl<S: Seek + ?Sized> Seek for &mut S {
    fn seek(&mut self, pos: SeekFrom) -> IoResult<u64> {
        (**self).seek(pos)
    }
}

impl<R: AsyncRead> AsyncRead for &mut R {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        (**self).read_async(buf).await
    }
}

impl<W: AsyncWrite> AsyncWrite for &mut W {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        (**self).write_async(buf).await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        (**self).flush_async().await
    }
}

/// バイトスライスをそのまま読み取りストリームとして扱う実装
impl Read for &[u8] {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        let amt = buf.len().min(self.len());
        if let (Some(dst), Some(first), Some(rest)) =
            (buf.get_mut(..amt), self.get(..amt), self.get(amt..))
        {
            dst.copy_from_slice(first);
            *self = rest;
            Ok(amt)
        } else {
            Ok(0)
        }
    }
}

impl AsyncRead for &[u8] {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.read(buf)
    }
}

/// Vec<u8> をそのまま書き込み用 MemoryStream として扱う実装
impl Write for Vec<u8> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> IoResult<()> {
        Ok(())
    }
}

impl AsyncWrite for Vec<u8> {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.write(buf)
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        self.flush()
    }
}
