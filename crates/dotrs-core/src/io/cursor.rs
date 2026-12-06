use alloc::vec::Vec;

use super::error::{IoError, IoErrorKind, IoResult};
use super::traits::{AsyncRead, AsyncWrite, Read, Seek, SeekFrom, Write};

/// メモリ上のバイト列に対して Read / Write / Seek を提供する軽量カーソル
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cursor<T> {
    inner: T,
    pos: u64,
}

impl<T> Cursor<T> {
    pub const fn new(inner: T) -> Self {
        Self { inner, pos: 0 }
    }

    pub const fn position(&self) -> u64 {
        self.pos
    }

    pub fn set_position(&mut self, pos: u64) {
        self.pos = pos;
    }

    pub const fn get_ref(&self) -> &T {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: AsRef<[u8]>> Read for Cursor<T> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        let slice = self.inner.as_ref();
        let pos = match usize::try_from(self.pos) {
            Ok(p) if p < slice.len() => p,
            _ => return Ok(0),
        };
        let Some(available) = slice.get(pos..) else {
            return Ok(0);
        };
        let amt = buf.len().min(available.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..amt), available.get(..amt)) {
            dst.copy_from_slice(src);
            self.pos = self.pos.saturating_add(amt as u64);
            Ok(amt)
        } else {
            Ok(0)
        }
    }
}

impl<T: AsRef<[u8]>> AsyncRead for Cursor<T> {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.read(buf)
    }
}

impl<T: AsRef<[u8]>> Seek for Cursor<T> {
    fn seek(&mut self, pos: SeekFrom) -> IoResult<u64> {
        let new_pos: Option<u64> = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(delta) => {
                let len = self.inner.as_ref().len() as u64;
                if delta >= 0 {
                    len.checked_add(delta as u64)
                } else {
                    len.checked_sub(delta.unsigned_abs())
                }
            }
            SeekFrom::Current(delta) => {
                if delta >= 0 {
                    self.pos.checked_add(delta as u64)
                } else {
                    self.pos.checked_sub(delta.unsigned_abs())
                }
            }
        };

        match new_pos {
            Some(p) => {
                self.pos = p;
                Ok(p)
            }
            None => Err(IoError::new(
                IoErrorKind::InvalidInput,
                "負の位置へのシークはできません",
            )),
        }
    }
}

impl Write for Cursor<Vec<u8>> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        let pos = usize::try_from(self.pos)
            .map_err(|_| IoError::new(IoErrorKind::InvalidInput, "カーソル位置が範囲外です"))?;
        let end = pos.checked_add(buf.len()).ok_or_else(|| {
            IoError::new(
                IoErrorKind::InvalidInput,
                "バッファサイズの上限を超えました",
            )
        })?;
        if end > self.inner.len() {
            self.inner.resize(end, 0);
        }
        let Some(dst) = self.inner.get_mut(pos..end) else {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "バッファ書き込み範囲が不正です",
            ));
        };
        dst.copy_from_slice(buf);
        self.pos = end as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> IoResult<()> {
        Ok(())
    }
}

impl AsyncWrite for Cursor<Vec<u8>> {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.write(buf)
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        self.flush()
    }
}
