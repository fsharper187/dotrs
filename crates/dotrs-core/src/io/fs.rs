use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use dotrs_pal::Mutex;
use dotrs_pal::fs::{self, FileOpenMode, RawFile};

use super::error::{IoError, IoErrorKind, IoResult};
use super::path::AsPath;
use super::traits::{AsyncRead, AsyncWrite, Read, Seek, SeekFrom, Write};

/// 同期・非同期の両方に対応したファイル型（スコープを抜けると自動でクローズ）
pub struct File {
    inner: Arc<Mutex<RawFile>>,
}

impl File {
    fn open_with_mode(path: impl AsPath, mode: FileOpenMode) -> IoResult<Self> {
        let raw = RawFile::open(path.as_path().as_str(), mode).map_err(IoError::from_os_error)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(raw)),
        })
    }

    /// 既存ファイルを読み取り専用で開きます。
    pub fn open(path: impl AsPath) -> IoResult<Self> {
        Self::open_with_mode(path, FileOpenMode::Read)
    }

    /// ファイルを新規作成（既存の場合は中身を空にして上書き）して書き込み用に開きます。
    pub fn create(path: impl AsPath) -> IoResult<Self> {
        Self::open_with_mode(path, FileOpenMode::Create)
    }

    /// ファイルが存在しない場合のみ新規作成します（既存の場合は AlreadyExists エラー）。
    pub fn create_new(path: impl AsPath) -> IoResult<Self> {
        Self::open_with_mode(path, FileOpenMode::CreateNew)
    }

    /// 読み書き両用でファイルを開きます（存在しない場合は新規作成）。
    pub fn open_rw(path: impl AsPath) -> IoResult<Self> {
        Self::open_with_mode(path, FileOpenMode::OpenOrCreate)
    }

    /// 末尾追記モードでファイルを開きます（存在しない場合は新規作成）。
    pub fn append(path: impl AsPath) -> IoResult<Self> {
        Self::open_with_mode(path, FileOpenMode::Append)
    }

    pub fn len(&self) -> IoResult<u64> {
        self.inner.lock().len().map_err(IoError::from_os_error)
    }

    pub fn is_empty(&self) -> IoResult<bool> {
        Ok(self.len()? == 0)
    }

    pub fn sync_all(&self) -> IoResult<()> {
        self.inner.lock().flush().map_err(IoError::from_os_error)
    }

    // --- .NET ライクな一括操作メソッド（同期） ---

    pub fn exists(path: impl AsPath) -> bool {
        fs::is_file(path.as_path().as_str())
    }

    pub fn read_all_bytes(path: impl AsPath) -> IoResult<Vec<u8>> {
        let mut file = Self::open(path)?;
        let cap = usize::try_from(file.len().unwrap_or(0)).unwrap_or(0);
        let mut buf = Vec::with_capacity(cap);
        file.read_to_end(&mut buf)?;
        Ok(buf)
    }

    pub fn read_all_text(path: impl AsPath) -> IoResult<String> {
        let bytes = Self::read_all_bytes(path)?;
        String::from_utf8(bytes).map_err(|_| {
            IoError::new(
                IoErrorKind::InvalidUtf8,
                "ファイル内容が有効な UTF-8 ではありません",
            )
        })
    }

    pub fn write_all_bytes(path: impl AsPath, bytes: &[u8]) -> IoResult<()> {
        let mut file = Self::create(path)?;
        file.write_all(bytes)
    }

    pub fn write_all_text(path: impl AsPath, text: &str) -> IoResult<()> {
        Self::write_all_bytes(path, text.as_bytes())
    }

    pub fn append_all_text(path: impl AsPath, text: &str) -> IoResult<()> {
        let mut file = Self::append(path)?;
        file.write_all(text.as_bytes())
    }

    pub fn copy(from: impl AsPath, to: impl AsPath, overwrite: bool) -> IoResult<()> {
        fs::copy_file(from.as_path().as_str(), to.as_path().as_str(), overwrite)
            .map_err(IoError::from_os_error)
    }

    pub fn rename(from: impl AsPath, to: impl AsPath) -> IoResult<()> {
        fs::rename(from.as_path().as_str(), to.as_path().as_str()).map_err(IoError::from_os_error)
    }

    pub fn delete(path: impl AsPath) -> IoResult<()> {
        fs::delete_file(path.as_path().as_str()).map_err(IoError::from_os_error)
    }

    // --- Task::run を活用した非同期ファイル操作メソッド ---

    pub async fn open_async(path: impl AsPath) -> IoResult<Self> {
        let owned = path.as_path().to_path_buf();
        dotrs_async::Task::run(move || Self::open(&owned)).await
    }

    pub async fn create_async(path: impl AsPath) -> IoResult<Self> {
        let owned = path.as_path().to_path_buf();
        dotrs_async::Task::run(move || Self::create(&owned)).await
    }

    pub async fn read_all_bytes_async(path: impl AsPath) -> IoResult<Vec<u8>> {
        let owned = path.as_path().to_path_buf();
        dotrs_async::Task::run(move || Self::read_all_bytes(&owned)).await
    }

    pub async fn read_all_text_async(path: impl AsPath) -> IoResult<String> {
        let owned = path.as_path().to_path_buf();
        dotrs_async::Task::run(move || Self::read_all_text(&owned)).await
    }

    pub async fn write_all_bytes_async(path: impl AsPath, bytes: &[u8]) -> IoResult<()> {
        let owned_path = path.as_path().to_path_buf();
        let owned_bytes = bytes.to_vec();
        dotrs_async::Task::run(move || Self::write_all_bytes(&owned_path, &owned_bytes)).await
    }

    pub async fn write_all_text_async(path: impl AsPath, text: &str) -> IoResult<()> {
        Self::write_all_bytes_async(path, text.as_bytes()).await
    }

    pub async fn append_all_text_async(path: impl AsPath, text: &str) -> IoResult<()> {
        let owned_path = path.as_path().to_path_buf();
        let owned_text = String::from(text);
        dotrs_async::Task::run(move || Self::append_all_text(&owned_path, &owned_text)).await
    }
}

impl Read for File {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.inner.lock().read(buf).map_err(IoError::from_os_error)
    }
}

impl Write for File {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.inner.lock().write(buf).map_err(IoError::from_os_error)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.inner.lock().flush().map_err(IoError::from_os_error)
    }
}

impl Seek for File {
    fn seek(&mut self, pos: SeekFrom) -> IoResult<u64> {
        let (offset, method) = match pos {
            SeekFrom::Start(n) => {
                let off = i64::try_from(n).map_err(|_| {
                    IoError::new(IoErrorKind::InvalidInput, "シーク位置が範囲外です")
                })?;
                (off, 0u32)
            }
            SeekFrom::Current(delta) => (delta, 1u32),
            SeekFrom::End(delta) => (delta, 2u32),
        };
        self.inner
            .lock()
            .seek(offset, method)
            .map_err(IoError::from_os_error)
    }
}

impl AsyncRead for File {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = Arc::clone(&self.inner);
        let max_len = buf.len();
        let chunk = dotrs_async::Task::run(move || -> IoResult<Vec<u8>> {
            let mut temp = vec![0u8; max_len];
            let n = inner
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
                "ファイル読み取りサイズがバッファ長を超えました",
            ));
        };
        dst.copy_from_slice(&chunk);
        Ok(chunk.len())
    }
}

impl AsyncWrite for File {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = Arc::clone(&self.inner);
        let owned = buf.to_vec();
        dotrs_async::Task::run(move || inner.lock().write(&owned).map_err(IoError::from_os_error))
            .await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        let inner = Arc::clone(&self.inner);
        dotrs_async::Task::run(move || inner.lock().flush().map_err(IoError::from_os_error)).await
    }
}

/// ディレクトリ操作（.NET の System.IO.Directory に相当）
pub struct Directory;

impl Directory {
    pub fn exists(path: impl AsPath) -> bool {
        fs::is_dir(path.as_path().as_str())
    }

    pub fn create(path: impl AsPath) -> IoResult<()> {
        fs::create_dir(path.as_path().as_str()).map_err(IoError::from_os_error)
    }

    /// 親ディレクトリも含めて再帰的に作成します（既に存在する場合は正常終了）。
    pub fn create_all(path: impl AsPath) -> IoResult<()> {
        let p = path.as_path();
        if p.as_str().is_empty() || Self::exists(p) {
            return Ok(());
        }
        if let Some(parent) = p.parent()
            && !parent.as_str().is_empty()
            && !Self::exists(parent)
        {
            Self::create_all(parent)?;
        }
        match fs::create_dir(p.as_str()) {
            Ok(()) => Ok(()),
            Err(_) if Self::exists(p) => Ok(()),
            Err(code) => Err(IoError::from_os_error(code)),
        }
    }

    pub fn delete(path: impl AsPath) -> IoResult<()> {
        fs::remove_dir(path.as_path().as_str()).map_err(IoError::from_os_error)
    }
}
