use alloc::string::String;
use alloc::vec::Vec;

use super::buffered::Lines;
use super::cursor::Cursor;
use super::error::{IoError, IoErrorKind, IoResult};
use super::slice_cursor::SliceCursor;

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

    /// 最大 `limit` バイトまでしか読み取らないアダプタを返します。
    fn take(self, limit: u64) -> Take<Self>
    where
        Self: Sized,
    {
        Take { inner: self, limit }
    }
}

fn append_until_delim(available: &[u8], delim: u8, buf: &mut Vec<u8>) -> (bool, usize) {
    if available.is_empty() {
        return (true, 0);
    }
    if let Some(idx) = available.iter().position(|&b| b == delim) {
        let used = idx.saturating_add(1);
        if let Some(chunk) = available.get(..used) {
            buf.extend_from_slice(chunk);
        }
        (true, used)
    } else {
        buf.extend_from_slice(available);
        (false, available.len())
    }
}

fn finish_read_line(raw: Vec<u8>, buf: &mut String) -> IoResult<usize> {
    let n = raw.len();
    if n == 0 {
        return Ok(0);
    }
    if buf.is_empty() {
        let owned = String::from_utf8(raw).map_err(|_| {
            IoError::new(
                IoErrorKind::InvalidUtf8,
                "UTF-8 として不正なバイト列が含まれています",
            )
        })?;
        *buf = owned;
        return Ok(n);
    }
    let text = core::str::from_utf8(&raw).map_err(|_| {
        IoError::new(
            IoErrorKind::InvalidUtf8,
            "UTF-8 として不正なバイト列が含まれています",
        )
    })?;
    buf.push_str(text);
    Ok(n)
}

/// 内部バッファを直接参照して行単位・区切り文字単位の読み取りを行うトレイト
pub trait BufRead: Read {
    fn fill_buf(&mut self) -> IoResult<&[u8]>;
    fn consume(&mut self, amt: usize);

    fn read_until(&mut self, byte: u8, buf: &mut Vec<u8>) -> IoResult<usize> {
        let mut total = 0usize;
        loop {
            let (done, used) = match self.fill_buf() {
                Ok(available) => append_until_delim(available, byte, buf),
                Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            self.consume(used);
            total = total.saturating_add(used);
            if done || used == 0 {
                return Ok(total);
            }
        }
    }

    fn read_line(&mut self, buf: &mut String) -> IoResult<usize> {
        let mut raw = Vec::new();
        self.read_until(b'\n', &mut raw)?;
        finish_read_line(raw, buf)
    }

    fn lines(self) -> Lines<Self>
    where
        Self: Sized,
    {
        Lines::new(self)
    }
}

/// 読み取り上限バイト数を設定するアダプタ（`Read::take` で生成）
#[derive(Debug)]
pub struct Take<R> {
    inner: R,
    limit: u64,
}

impl<R> Take<R> {
    /// 残りの読み取り可能バイト数を返します。
    pub const fn limit(&self) -> u64 {
        self.limit
    }

    /// 残りの読み取り可能バイト数を設定します。
    pub fn set_limit(&mut self, limit: u64) {
        self.limit = limit;
    }

    /// 内部リーダーへの不変参照を返します。
    pub const fn get_ref(&self) -> &R {
        &self.inner
    }

    /// 内部リーダーへの可変参照を返します。
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// アダプタを消費して内部リーダーを取り出します。
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for Take<R> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if self.limit == 0 || buf.is_empty() {
            return Ok(0);
        }
        let max = usize::try_from(self.limit)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let Some(capped) = buf.get_mut(..max) else {
            return Ok(0);
        };
        let n = self.inner.read(capped)?;
        if n > max {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "読み取りサイズが上限を超えました",
            ));
        }
        self.limit = self.limit.saturating_sub(n as u64);
        Ok(n)
    }
}

impl<R: BufRead> BufRead for Take<R> {
    fn fill_buf(&mut self) -> IoResult<&[u8]> {
        if self.limit == 0 {
            return Ok(&[]);
        }
        let available = self.inner.fill_buf()?;
        let max = usize::try_from(self.limit)
            .unwrap_or(usize::MAX)
            .min(available.len());
        Ok(available.get(..max).unwrap_or(&[]))
    }

    fn consume(&mut self, amt: usize) {
        let actual_u64 = (amt as u64).min(self.limit);
        self.limit = self.limit.saturating_sub(actual_u64);
        let actual = usize::try_from(actual_u64).unwrap_or(amt);
        self.inner.consume(actual);
    }
}

impl<R: AsyncRead> AsyncRead for Take<R> {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if self.limit == 0 || buf.is_empty() {
            return Ok(0);
        }
        let max = usize::try_from(self.limit)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let Some(capped) = buf.get_mut(..max) else {
            return Ok(0);
        };
        let n = self.inner.read_async(capped).await?;
        if n > max {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "読み取りサイズが上限を超えました",
            ));
        }
        self.limit = self.limit.saturating_sub(n as u64);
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

impl<R: AsyncRead + ?Sized> AsyncRead for &mut R {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        (**self).read_async(buf).await
    }
}

impl<W: AsyncWrite + ?Sized> AsyncWrite for &mut W {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        (**self).write_async(buf).await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        (**self).flush_async().await
    }
}

impl<B: BufRead + ?Sized> BufRead for &mut B {
    fn fill_buf(&mut self) -> IoResult<&[u8]> {
        (**self).fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        (**self).consume(amt);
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

impl BufRead for &[u8] {
    fn fill_buf(&mut self) -> IoResult<&[u8]> {
        Ok(*self)
    }

    fn consume(&mut self, amt: usize) {
        let clamped = amt.min(self.len());
        *self = self.get(clamped..).unwrap_or(&[]);
    }
}

impl<T: AsRef<[u8]>> BufRead for Cursor<T> {
    fn fill_buf(&mut self) -> IoResult<&[u8]> {
        let slice = self.get_ref().as_ref();
        let pos = usize::try_from(self.position()).unwrap_or(slice.len());
        Ok(slice.get(pos..).unwrap_or(&[]))
    }

    fn consume(&mut self, amt: usize) {
        let len = self.get_ref().as_ref().len() as u64;
        let next = self.position().saturating_add(amt as u64).min(len);
        self.set_position(next);
    }
}

impl BufRead for SliceCursor<'_> {
    fn fill_buf(&mut self) -> IoResult<&[u8]> {
        Ok(self.remaining_slice())
    }

    fn consume(&mut self, amt: usize) {
        let next = self.position().saturating_add(amt).min(self.len());
        let _ = self.set_position(next);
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

const COPY_BUF_SIZE: usize = 8 * 1024;

fn copy_dyn(reader: &mut dyn Read, writer: &mut dyn Write) -> IoResult<u64> {
    let mut buf = [0u8; COPY_BUF_SIZE];
    let mut written = 0u64;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => return Ok(written),
            Ok(n) => n,
            Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let Some(mut rest) = buf.get(..n) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "読み取りサイズがバッファ長を超えました",
            ));
        };
        while !rest.is_empty() {
            match writer.write(rest) {
                Ok(0) => {
                    return Err(IoError::new(
                        IoErrorKind::WriteZero,
                        "ストリーム転送中に 0 バイトしか書き込めませんでした",
                    ));
                }
                Ok(w) => {
                    let Some(tail) = rest.get(w..) else {
                        return Err(IoError::new(
                            IoErrorKind::InvalidData,
                            "書き込みサイズがバッファ長を超えました",
                        ));
                    };
                    rest = tail;
                    written = written.saturating_add(w as u64);
                }
                Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

/// 同期ストリーム間（`Read` から `Write` へ）の全データをコピーし、転送バイト数を返します。
pub fn copy<R: Read + ?Sized, W: Write + ?Sized>(
    mut reader: &mut R,
    mut writer: &mut W,
) -> IoResult<u64> {
    copy_dyn(&mut reader, &mut writer)
}

/// 非同期ストリーム間（`AsyncRead` から `AsyncWrite` へ）の全データをコピーし、転送バイト数を返します。
pub async fn copy_async<R: AsyncRead + ?Sized, W: AsyncWrite + ?Sized>(
    reader: &mut R,
    writer: &mut W,
) -> IoResult<u64> {
    let mut buf = [0u8; COPY_BUF_SIZE];
    let mut written = 0u64;
    loop {
        let n = match reader.read_async(&mut buf).await {
            Ok(0) => return Ok(written),
            Ok(n) => n,
            Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let Some(mut rest) = buf.get(..n) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "読み取りサイズがバッファ長を超えました",
            ));
        };
        while !rest.is_empty() {
            match writer.write_async(rest).await {
                Ok(0) => {
                    return Err(IoError::new(
                        IoErrorKind::WriteZero,
                        "ストリーム転送中に 0 バイトしか書き込めませんでした",
                    ));
                }
                Ok(w) => {
                    let Some(tail) = rest.get(w..) else {
                        return Err(IoError::new(
                            IoErrorKind::InvalidData,
                            "書き込みサイズがバッファ長を超えました",
                        ));
                    };
                    rest = tail;
                    written = written.saturating_add(w as u64);
                }
                Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}
