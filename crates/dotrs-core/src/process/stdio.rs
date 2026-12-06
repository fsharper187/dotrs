use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use dotrs_async::Task;
use dotrs_pal::Mutex;
use dotrs_pal::process::{RawPipeReader, RawPipeWriter};

use crate::io::{AsyncRead, AsyncWrite, IoError, IoErrorKind, IoResult, Read, Write};

// ============================================================================
// 子プロセス標準入出力パイプストリーム (Read / Write / AsyncRead / AsyncWrite)
// ============================================================================

/// 子プロセスの標準入力への書き込みパイプ（ドロップすると子へ EOF が通知されます）
pub struct ChildStdin {
    inner: Arc<Mutex<RawPipeWriter>>,
}

impl ChildStdin {
    pub(super) fn new(writer: RawPipeWriter) -> Self {
        Self {
            inner: Arc::new(Mutex::new(writer)),
        }
    }
}

impl fmt::Debug for ChildStdin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildStdin").finish_non_exhaustive()
    }
}

impl Write for ChildStdin {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.inner.lock().write(buf).map_err(IoError::from_os_error)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.inner.lock().flush().map_err(IoError::from_os_error)
    }
}

impl AsyncWrite for ChildStdin {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = Arc::clone(&self.inner);
        let owned = buf.to_vec();
        Task::run(move || inner.lock().write(&owned).map_err(IoError::from_os_error)).await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        Ok(())
    }
}

fn read_pipe_to_end_sync(inner: &Mutex<RawPipeReader>, out: &mut Vec<u8>) -> IoResult<usize> {
    let guard = inner.lock();
    let mut total = 0usize;
    let mut chunk = [0u8; 4096];
    loop {
        let n = guard.read(&mut chunk).map_err(IoError::from_os_error)?;
        if n == 0 {
            break;
        }
        let Some(received) = chunk.get(..n) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "パイプ読み取りサイズがバッファ長を超えました",
            ));
        };
        out.extend_from_slice(received);
        total = total.saturating_add(n);
    }
    Ok(total)
}

async fn read_pipe_async(inner: &Arc<Mutex<RawPipeReader>>, buf: &mut [u8]) -> IoResult<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    let shared = Arc::clone(inner);
    let max_len = buf.len();
    let chunk = Task::run(move || -> IoResult<Vec<u8>> {
        let mut temp = vec![0u8; max_len];
        let n = shared
            .lock()
            .read(&mut temp)
            .map_err(IoError::from_os_error)?;
        temp.truncate(n);
        Ok(temp)
    })
    .await?;
    let Some(dst) = buf.get_mut(..chunk.len()) else {
        return Err(IoError::new(
            IoErrorKind::InvalidData,
            "パイプ読み取りサイズがバッファ長を超えました",
        ));
    };
    dst.copy_from_slice(&chunk);
    Ok(chunk.len())
}

async fn read_pipe_to_end_async(
    inner: &Arc<Mutex<RawPipeReader>>,
    out: &mut Vec<u8>,
) -> IoResult<usize> {
    let shared = Arc::clone(inner);
    let collected = Task::run(move || -> IoResult<Vec<u8>> {
        let mut data = Vec::new();
        read_pipe_to_end_sync(&shared, &mut data)?;
        Ok(data)
    })
    .await?;
    let len = collected.len();
    out.extend_from_slice(&collected);
    Ok(len)
}

/// 子プロセスの標準出力からの読み取りパイプ
pub struct ChildStdout {
    inner: Arc<Mutex<RawPipeReader>>,
}

impl ChildStdout {
    pub(super) fn new(reader: RawPipeReader) -> Self {
        Self {
            inner: Arc::new(Mutex::new(reader)),
        }
    }
}

impl fmt::Debug for ChildStdout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildStdout").finish_non_exhaustive()
    }
}

impl Read for ChildStdout {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.inner.lock().read(buf).map_err(IoError::from_os_error)
    }

    fn read_to_end(&mut self, out: &mut Vec<u8>) -> IoResult<usize> {
        read_pipe_to_end_sync(&self.inner, out)
    }
}

impl AsyncRead for ChildStdout {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        read_pipe_async(&self.inner, buf).await
    }

    async fn read_to_end_async(&mut self, out: &mut Vec<u8>) -> IoResult<usize> {
        read_pipe_to_end_async(&self.inner, out).await
    }
}

/// 子プロセスの標準エラー出力からの読み取りパイプ
pub struct ChildStderr {
    inner: Arc<Mutex<RawPipeReader>>,
}

impl ChildStderr {
    pub(super) fn new(reader: RawPipeReader) -> Self {
        Self {
            inner: Arc::new(Mutex::new(reader)),
        }
    }
}

impl fmt::Debug for ChildStderr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildStderr").finish_non_exhaustive()
    }
}

impl Read for ChildStderr {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.inner.lock().read(buf).map_err(IoError::from_os_error)
    }

    fn read_to_end(&mut self, out: &mut Vec<u8>) -> IoResult<usize> {
        read_pipe_to_end_sync(&self.inner, out)
    }
}

impl AsyncRead for ChildStderr {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        read_pipe_async(&self.inner, buf).await
    }

    async fn read_to_end_async(&mut self, out: &mut Vec<u8>) -> IoResult<usize> {
        read_pipe_to_end_async(&self.inner, out).await
    }
}
