use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::error::{IoError, IoErrorKind, IoResult};
use super::traits::{AsyncRead, AsyncWrite, BufRead, Read, Seek, SeekFrom, Write};

const DEFAULT_BUF_CAPACITY: usize = 8 * 1024;

fn trim_line_ending(line: &mut String) {
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
}

/// `BufRead::lines` が返す行単位イテレータ（末尾の `\n` および `\r\n` を除去）
#[derive(Debug)]
pub struct Lines<B> {
    buf: B,
}

impl<B> Lines<B> {
    pub(super) const fn new(buf: B) -> Self {
        Self { buf }
    }

    /// 内部リーダーへの不変参照を返します。
    pub const fn get_ref(&self) -> &B {
        &self.buf
    }

    /// 内部リーダーへの可変参照を返します。
    pub fn get_mut(&mut self) -> &mut B {
        &mut self.buf
    }

    /// イテレータを消費して内部リーダーを取り出します。
    pub fn into_inner(self) -> B {
        self.buf
    }
}

impl<B: BufRead> Iterator for Lines<B> {
    type Item = IoResult<String>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut line = String::new();
        match self.buf.read_line(&mut line) {
            Ok(0) => None,
            Ok(_) => {
                trim_line_ending(&mut line);
                Some(Ok(line))
            }
            Err(e) => Some(Err(e)),
        }
    }
}

/// 単相化抑止用の非ジェネリック読み取りバッファコア
#[derive(Debug)]
struct RawReadBuf {
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
    inner_pos: u64,
}

impl RawReadBuf {
    fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            buf: vec![0u8; cap],
            pos: 0,
            filled: 0,
            inner_pos: 0,
        }
    }

    fn capacity(&self) -> usize {
        self.buf.len()
    }

    fn buffer(&self) -> &[u8] {
        self.buf.get(self.pos..self.filled).unwrap_or(&[])
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.filled
    }

    fn unconsumed(&self) -> usize {
        self.filled.saturating_sub(self.pos)
    }

    fn discard(&mut self) {
        self.pos = 0;
        self.filled = 0;
    }

    fn reset_at(&mut self, stream_pos: u64) {
        self.pos = 0;
        self.filled = 0;
        self.inner_pos = stream_pos;
    }

    fn record_direct_read(&mut self, n: usize) {
        self.inner_pos = self.inner_pos.saturating_add(n as u64);
    }

    fn consume(&mut self, amt: usize) {
        self.pos = self.pos.saturating_add(amt).min(self.filled);
    }

    fn take_buffered(&mut self, dst: &mut [u8]) -> usize {
        let avail = self.buffer();
        let amt = avail.len().min(dst.len());
        if let (Some(out), Some(src)) = (dst.get_mut(..amt), avail.get(..amt)) {
            out.copy_from_slice(src);
            self.consume(amt);
            amt
        } else {
            0
        }
    }

    fn fill_from(&mut self, reader: &mut dyn Read) -> IoResult<&[u8]> {
        if self.is_empty() {
            self.discard();
            let cap = self.buf.len();
            let n = loop {
                match reader.read(&mut self.buf) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            };
            if n > cap {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "読み取りサイズが内部バッファ長を超えました",
                ));
            }
            self.filled = n;
            self.record_direct_read(n);
        }
        Ok(self.buffer())
    }

    fn read_from(&mut self, reader: &mut dyn Read, dst: &mut [u8]) -> IoResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.is_empty() && dst.len() >= self.capacity() {
            self.discard();
            let n = loop {
                match reader.read(dst) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            };
            if n > dst.len() {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "読み取りサイズがバッファ長を超えました",
                ));
            }
            self.record_direct_read(n);
            return Ok(n);
        }
        self.fill_from(reader)?;
        Ok(self.take_buffered(dst))
    }

    fn try_seek_relative(&mut self, delta: i64) -> Option<u64> {
        if self.filled == 0 {
            return None;
        }
        let next = (self.pos as i128).checked_add(delta as i128)?;
        if next < 0 || next > (self.filled as i128) {
            return None;
        }
        let next_usize = usize::try_from(next).ok()?;
        self.pos = next_usize;
        Some(self.inner_pos.saturating_sub(self.unconsumed() as u64))
    }
}

/// 任意の `Read` / `AsyncRead` に対して内部バッファリングを行うリーダー
#[derive(Debug)]
pub struct BufReader<R> {
    inner: R,
    raw: RawReadBuf,
}

impl<R> BufReader<R> {
    /// 既定バッファ容量（8 KiB）で `BufReader` を生成します。
    pub fn new(inner: R) -> Self {
        Self::with_capacity(DEFAULT_BUF_CAPACITY, inner)
    }

    /// 指定容量で `BufReader` を生成します（`0` 指定時は `1` へ安全にクランプ）。
    pub fn with_capacity(capacity: usize, inner: R) -> Self {
        Self {
            inner,
            raw: RawReadBuf::with_capacity(capacity),
        }
    }

    /// 内部リーダーへの不変参照を返します。
    pub const fn get_ref(&self) -> &R {
        &self.inner
    }

    /// 内部リーダーへの可変参照を返します。
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// 現在バッファ内に保持している未読バイトスライスを返します。
    pub fn buffer(&self) -> &[u8] {
        self.raw.buffer()
    }

    /// 内部バッファの容量（バイト単位）を返します。
    pub fn capacity(&self) -> usize {
        self.raw.capacity()
    }

    /// リーダーを消費して内部リーダーを取り出します（未読バッファは破棄されます）。
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for BufReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.raw.read_from(&mut self.inner, buf)
    }
}

impl<R: Read> BufRead for BufReader<R> {
    fn fill_buf(&mut self) -> IoResult<&[u8]> {
        self.raw.fill_from(&mut self.inner)
    }

    fn consume(&mut self, amt: usize) {
        self.raw.consume(amt);
    }
}

impl<R: Seek> Seek for BufReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> IoResult<u64> {
        let new_pos = match pos {
            SeekFrom::Current(delta) => {
                if let Some(cached_pos) = self.raw.try_seek_relative(delta) {
                    return Ok(cached_pos);
                }
                let unconsumed = self.raw.unconsumed() as i128;
                let effective = (delta as i128).saturating_sub(unconsumed);
                if let Ok(offset) = i64::try_from(effective) {
                    self.inner.seek(SeekFrom::Current(offset))?
                } else {
                    if let Ok(back) = i64::try_from(unconsumed)
                        && back > 0
                    {
                        self.inner.seek(SeekFrom::Current(-back))?;
                    }
                    self.inner.seek(SeekFrom::Current(delta))?
                }
            }
            SeekFrom::Start(_) | SeekFrom::End(_) => self.inner.seek(pos)?,
        };
        self.raw.reset_at(new_pos);
        Ok(new_pos)
    }
}

impl<R: AsyncRead> AsyncRead for BufReader<R> {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.raw.is_empty() {
            return Ok(self.raw.take_buffered(buf));
        }
        if buf.len() >= self.raw.capacity() {
            self.raw.discard();
            let n = loop {
                match self.inner.read_async(buf).await {
                    Ok(n) => break n,
                    Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            };
            if n > buf.len() {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "読み取りサイズがバッファ長を超えました",
                ));
            }
            self.raw.record_direct_read(n);
            return Ok(n);
        }

        self.raw.discard();
        let cap = self.raw.buf.len();
        let n = loop {
            match self.inner.read_async(&mut self.raw.buf).await {
                Ok(n) => break n,
                Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        };
        if n > cap {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "読み取りサイズが内部バッファ長を超えました",
            ));
        }
        self.raw.filled = n;
        self.raw.record_direct_read(n);
        Ok(self.raw.take_buffered(buf))
    }
}

/// 単相化抑止用の非ジェネリック書き込みバッファコア
#[derive(Debug)]
struct RawWriteBuf {
    buf: Vec<u8>,
    cap: usize,
}

impl RawWriteBuf {
    fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            buf: Vec::with_capacity(cap),
            cap,
        }
    }

    const fn capacity(&self) -> usize {
        self.cap
    }

    fn buffer(&self) -> &[u8] {
        &self.buf
    }

    fn should_flush_before(&self, incoming: usize) -> bool {
        !self.buf.is_empty() && self.buf.len().saturating_add(incoming) > self.cap
    }

    fn append(&mut self, src: &[u8]) {
        self.buf.extend_from_slice(src);
    }

    fn drain_prefix(&mut self, written: usize) {
        if written == 0 {
            return;
        }
        if written >= self.buf.len() {
            self.buf.clear();
            return;
        }
        if let Some(rest) = self.buf.get(written..) {
            let remaining = rest.to_vec();
            self.buf = remaining;
        } else {
            self.buf.clear();
        }
    }

    fn flush_to(&mut self, writer: &mut dyn Write) -> IoResult<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let mut written = 0usize;
        let result = loop {
            let Some(rest) = self.buf.get(written..) else {
                break Ok(());
            };
            if rest.is_empty() {
                break Ok(());
            }
            match writer.write(rest) {
                Ok(0) => {
                    break Err(IoError::new(
                        IoErrorKind::WriteZero,
                        "バッファフラッシュ中に 0 バイトしか書き込めませんでした",
                    ));
                }
                Ok(w) => {
                    if w > rest.len() {
                        break Err(IoError::new(
                            IoErrorKind::InvalidData,
                            "書き込みサイズがバッファ長を超えました",
                        ));
                    }
                    written = written.saturating_add(w);
                }
                Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
                Err(e) => break Err(e),
            }
        };
        self.drain_prefix(written);
        result
    }

    fn write_to(&mut self, writer: &mut dyn Write, src: &[u8]) -> IoResult<usize> {
        if self.should_flush_before(src.len()) {
            self.flush_to(writer)?;
        }
        if src.len() >= self.cap {
            writer.write(src)
        } else {
            self.append(src);
            Ok(src.len())
        }
    }
}

/// 任意の `Write` / `AsyncWrite` に対して内部バッファリングを行うライター（`Drop` 時に自動フラッシュ）
#[derive(Debug)]
pub struct BufWriter<W: Write> {
    inner: Option<W>,
    raw: RawWriteBuf,
}

impl<W: Write> BufWriter<W> {
    /// 既定バッファ容量（8 KiB）で `BufWriter` を生成します。
    pub fn new(inner: W) -> Self {
        Self::with_capacity(DEFAULT_BUF_CAPACITY, inner)
    }

    /// 指定容量で `BufWriter` を生成します（`0` 指定時は `1` へ安全にクランプ）。
    pub fn with_capacity(capacity: usize, inner: W) -> Self {
        Self {
            inner: Some(inner),
            raw: RawWriteBuf::with_capacity(capacity),
        }
    }

    /// 内部ライターへの不変参照を返します。
    pub fn get_ref(&self) -> &W {
        match self.inner.as_ref() {
            Some(w) => w,
            None => dotrs_pal::exit_process(101),
        }
    }

    /// 内部ライターへの可変参照を返します。
    pub fn get_mut(&mut self) -> &mut W {
        match self.inner.as_mut() {
            Some(w) => w,
            None => dotrs_pal::exit_process(101),
        }
    }

    /// 内部バッファに滞留している未書き出しバイト列を返します。
    pub fn buffer(&self) -> &[u8] {
        self.raw.buffer()
    }

    /// 内部バッファの容量（バイト単位）を返します。
    pub const fn capacity(&self) -> usize {
        self.raw.capacity()
    }

    /// 内部バッファの未書き出しデータを下位ライターへすべて書き出します。
    pub fn flush_buf(&mut self) -> IoResult<()> {
        let Some(inner) = self.inner.as_mut() else {
            dotrs_pal::exit_process(101);
        };
        self.raw.flush_to(inner)
    }

    /// 内部バッファをフラッシュしたうえで、内部ライターを取り出して返します。
    pub fn into_inner(mut self) -> Result<W, IoError> {
        let res = self.flush_buf();
        let Some(inner) = self.inner.take() else {
            dotrs_pal::exit_process(101);
        };
        res?;
        Ok(inner)
    }
}

impl<W: Write> Write for BufWriter<W> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        let Some(inner) = self.inner.as_mut() else {
            dotrs_pal::exit_process(101);
        };
        self.raw.write_to(inner, buf)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.flush_buf()?;
        self.get_mut().flush()
    }
}

impl<W: Write + Seek> Seek for BufWriter<W> {
    fn seek(&mut self, pos: SeekFrom) -> IoResult<u64> {
        self.flush_buf()?;
        self.get_mut().seek(pos)
    }
}

impl<W: Write + AsyncWrite> BufWriter<W> {
    async fn flush_buf_async(&mut self) -> IoResult<()> {
        if self.raw.buf.is_empty() {
            return Ok(());
        }
        let Some(inner) = self.inner.as_mut() else {
            dotrs_pal::exit_process(101);
        };
        let mut written = 0usize;
        let result = loop {
            let Some(rest) = self.raw.buf.get(written..) else {
                break Ok(());
            };
            if rest.is_empty() {
                break Ok(());
            }
            match inner.write_async(rest).await {
                Ok(0) => {
                    break Err(IoError::new(
                        IoErrorKind::WriteZero,
                        "非同期バッファフラッシュ中に 0 バイトしか書き込めませんでした",
                    ));
                }
                Ok(w) => {
                    if w > rest.len() {
                        break Err(IoError::new(
                            IoErrorKind::InvalidData,
                            "書き込みサイズがバッファ長を超えました",
                        ));
                    }
                    written = written.saturating_add(w);
                }
                Err(e) if e.kind() == IoErrorKind::Interrupted => continue,
                Err(e) => break Err(e),
            }
        };
        self.raw.drain_prefix(written);
        result
    }
}

impl<W: Write + AsyncWrite> AsyncWrite for BufWriter<W> {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        if self.raw.should_flush_before(buf.len()) {
            self.flush_buf_async().await?;
        }
        if buf.len() >= self.raw.capacity() {
            self.get_mut().write_async(buf).await
        } else {
            self.raw.append(buf);
            Ok(buf.len())
        }
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        self.flush_buf_async().await?;
        self.get_mut().flush_async().await
    }
}

impl<W: Write> Drop for BufWriter<W> {
    fn drop(&mut self) {
        if self.inner.is_some() {
            let _ = self.flush_buf();
        }
    }
}
