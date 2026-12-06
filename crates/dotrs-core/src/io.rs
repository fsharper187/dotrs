#![allow(async_fn_in_trait)]

use alloc::string::String;
#[cfg(feature = "fs")]
use alloc::sync::Arc;
#[cfg(feature = "fs")]
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
#[cfg(feature = "fs")]
use dotrs_pal::Mutex;
use dotrs_pal::PalErrorKind;
#[cfg(feature = "fs")]
use dotrs_pal::fs::{self, FileOpenMode, RawFile};

/// 入出力エラーの分類
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoErrorKind {
    NotFound,
    PermissionDenied,
    AlreadyExists,
    DirectoryNotEmpty,
    BrokenPipe,
    ConnectionRefused,
    ConnectionReset,
    ConnectionAborted,
    NotConnected,
    AddrInUse,
    AddrNotAvailable,
    HostNotFound,
    TimedOut,
    OperationCanceled,
    WouldBlock,
    Interrupted,
    AuthenticationFailed,
    InvalidData,
    InvalidInput,
    InvalidUtf8,
    UnexpectedEof,
    WriteZero,
    Other,
}

/// System::IO 共通の入出力エラー型
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoError {
    kind: IoErrorKind,
    os_code: Option<u32>,
    message: Option<&'static str>,
}

pub type IoResult<T> = Result<T, IoError>;

impl IoError {
    pub const fn new(kind: IoErrorKind, message: &'static str) -> Self {
        Self {
            kind,
            os_code: None,
            message: Some(message),
        }
    }

    pub const fn from_os_error(code: u32) -> Self {
        let kind = match dotrs_pal::classify_os_error(code) {
            PalErrorKind::NotFound => IoErrorKind::NotFound,
            PalErrorKind::PermissionDenied => IoErrorKind::PermissionDenied,
            PalErrorKind::AlreadyExists => IoErrorKind::AlreadyExists,
            PalErrorKind::DirectoryNotEmpty => IoErrorKind::DirectoryNotEmpty,
            PalErrorKind::BrokenPipe => IoErrorKind::BrokenPipe,
            PalErrorKind::ConnectionRefused => IoErrorKind::ConnectionRefused,
            PalErrorKind::ConnectionReset => IoErrorKind::ConnectionReset,
            PalErrorKind::ConnectionAborted => IoErrorKind::ConnectionAborted,
            PalErrorKind::NotConnected => IoErrorKind::NotConnected,
            PalErrorKind::AddrInUse => IoErrorKind::AddrInUse,
            PalErrorKind::AddrNotAvailable => IoErrorKind::AddrNotAvailable,
            PalErrorKind::HostNotFound => IoErrorKind::HostNotFound,
            PalErrorKind::TimedOut => IoErrorKind::TimedOut,
            PalErrorKind::WouldBlock => IoErrorKind::WouldBlock,
            PalErrorKind::Interrupted => IoErrorKind::Interrupted,
            PalErrorKind::InvalidData => IoErrorKind::InvalidData,
            PalErrorKind::InvalidInput => IoErrorKind::InvalidInput,
            PalErrorKind::Other => IoErrorKind::Other,
        };
        Self {
            kind,
            os_code: Some(code),
            message: None,
        }
    }

    pub const fn kind(&self) -> IoErrorKind {
        self.kind
    }

    pub const fn raw_os_error(&self) -> Option<u32> {
        self.os_code
    }

    pub const fn message(&self) -> Option<&'static str> {
        self.message
    }
}

impl fmt::Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(msg) = self.message {
            write!(f, "{:?}: {}", self.kind, msg)
        } else if let Some(code) = self.os_code {
            write!(f, "{:?} (OS error {})", self.kind, code)
        } else {
            write!(f, "{:?}", self.kind)
        }
    }
}

impl core::error::Error for IoError {}

impl From<dotrs_async::OperationCanceledError> for IoError {
    fn from(_: dotrs_async::OperationCanceledError) -> Self {
        Self::new(IoErrorKind::OperationCanceled, "操作はキャンセルされました")
    }
}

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
            buf = &mut buf[n..];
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
            out.extend_from_slice(&chunk[..n]);
            total += n;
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
            buf = &buf[n..];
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
            buf = &mut buf[n..];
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
            out.extend_from_slice(&chunk[..n]);
            total += n;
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
            buf = &buf[n..];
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
        let (first, rest) = self.split_at(amt);
        buf[..amt].copy_from_slice(first);
        *self = rest;
        Ok(amt)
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
        let available = &slice[pos..];
        let amt = buf.len().min(available.len());
        buf[..amt].copy_from_slice(&available[..amt]);
        self.pos += amt as u64;
        Ok(amt)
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
        self.inner[pos..end].copy_from_slice(buf);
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

// ============================================================================
// Path / PathBuf / AsPath
// ============================================================================

pub use dotrs_pal::MAIN_SEPARATOR;

fn is_sep_byte(b: u8) -> bool {
    b == b'\\' || b == b'/'
}

fn root_prefix_len(s: &str) -> usize {
    let b = s.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && is_sep_byte(b[2]) {
        3
    } else if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        2
    } else if !b.is_empty() && is_sep_byte(b[0]) {
        1
    } else {
        0
    }
}

fn trim_trailing_seps(s: &str) -> &str {
    let min_len = root_prefix_len(s);
    let b = s.as_bytes();
    let mut end = b.len();
    while end > min_len && is_sep_byte(b[end - 1]) {
        end -= 1;
    }
    &s[..end]
}

/// 文字列や PathBuf を統一的にパス参照として受け取るためのトレイト
pub trait AsPath {
    fn as_path(&self) -> Path<'_>;
}

/// 不変パススライス（UTF-8 保証・ゼロアロケーション）
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Path<'a>(&'a str);

impl<'a> Path<'a> {
    pub const fn new(path: &'a str) -> Self {
        Self(path)
    }

    pub const fn as_str(self) -> &'a str {
        self.0
    }

    pub fn to_path_buf(self) -> PathBuf {
        PathBuf::from(self.0)
    }

    pub fn is_absolute(self) -> bool {
        let b = self.0.as_bytes();
        (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && is_sep_byte(b[2]))
            || (!b.is_empty() && is_sep_byte(b[0]))
    }

    pub fn is_relative(self) -> bool {
        !self.is_absolute()
    }

    pub fn file_name(self) -> Option<&'a str> {
        let min_len = root_prefix_len(self.0);
        let trimmed = trim_trailing_seps(self.0);
        if trimmed.len() <= min_len {
            return None;
        }
        let tail = &trimmed[min_len..];
        match tail.rfind(|c| c == '\\' || c == '/') {
            Some(pos) => Some(&tail[pos + 1..]),
            None => Some(tail),
        }
    }

    pub fn file_stem(self) -> Option<&'a str> {
        let name = self.file_name()?;
        match name.rfind('.') {
            Some(idx) if idx > 0 => Some(&name[..idx]),
            _ => Some(name),
        }
    }

    pub fn extension(self) -> Option<&'a str> {
        let name = self.file_name()?;
        match name.rfind('.') {
            Some(idx) if idx > 0 && idx + 1 < name.len() => Some(&name[idx + 1..]),
            _ => None,
        }
    }

    pub fn parent(self) -> Option<Path<'a>> {
        let min_len = root_prefix_len(self.0);
        let trimmed = trim_trailing_seps(self.0);
        if trimmed.len() <= min_len {
            return None;
        }
        let tail = &trimmed[min_len..];
        match tail.rfind(|c| c == '\\' || c == '/') {
            Some(pos) => Some(Path(&trimmed[..min_len + pos])),
            None if min_len > 0 => Some(Path(&trimmed[..min_len])),
            None => Some(Path("")),
        }
    }

    pub fn join(self, child: impl AsPath) -> PathBuf {
        let mut buf = self.to_path_buf();
        buf.push(child);
        buf
    }

    pub fn with_extension(self, ext: &str) -> PathBuf {
        let Some(name) = self.file_name() else {
            return self.to_path_buf();
        };
        let stem = self.file_stem().unwrap_or(name);
        let mut out = match self.parent() {
            Some(parent) if !parent.as_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::new(),
        };
        let clean_ext = ext.strip_prefix('.').unwrap_or(ext);
        if clean_ext.is_empty() {
            out.push(stem);
        } else {
            let mut new_name = String::with_capacity(stem.len() + 1 + clean_ext.len());
            new_name.push_str(stem);
            new_name.push('.');
            new_name.push_str(clean_ext);
            out.push(&new_name);
        }
        out
    }

    #[cfg(feature = "fs")]
    pub fn exists(self) -> bool {
        fs::exists(self.0)
    }

    #[cfg(feature = "fs")]
    pub fn is_file(self) -> bool {
        fs::is_file(self.0)
    }

    #[cfg(feature = "fs")]
    pub fn is_dir(self) -> bool {
        fs::is_dir(self.0)
    }
}

impl Path<'static> {
    /// .NET の Path.Combine に相当するパス結合ヘルパー
    pub fn combine(base: impl AsPath, child: impl AsPath) -> PathBuf {
        base.as_path().join(child)
    }

    /// OS の一時ディレクトリパスを取得します（.NET の Path.GetTempPath に相当）
    #[cfg(feature = "fs")]
    pub fn temp_dir() -> IoResult<PathBuf> {
        fs::temp_dir()
            .map(PathBuf::from)
            .map_err(IoError::from_os_error)
    }
}

impl fmt::Display for Path<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// 所有権を持つ可変パスバッファ
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PathBuf {
    inner: String,
}

impl PathBuf {
    pub const fn new() -> Self {
        Self {
            inner: String::new(),
        }
    }

    pub fn as_path(&self) -> Path<'_> {
        Path::new(&self.inner)
    }

    pub fn as_str(&self) -> &str {
        &self.inner
    }

    pub fn into_string(self) -> String {
        self.inner
    }

    pub fn push(&mut self, child: impl AsPath) {
        let child_path = child.as_path();
        let child_str = child_path.as_str();
        if child_str.is_empty() {
            return;
        }
        if child_path.is_absolute() || self.inner.is_empty() {
            self.inner.clear();
            self.inner.push_str(child_str);
            return;
        }
        if !self.inner.ends_with('\\') && !self.inner.ends_with('/') {
            self.inner.push(MAIN_SEPARATOR);
        }
        self.inner.push_str(child_str);
    }

    pub fn pop(&mut self) -> bool {
        match self.as_path().parent() {
            Some(parent) => {
                let len = parent.as_str().len();
                self.inner.truncate(len);
                true
            }
            None => false,
        }
    }

    pub fn set_extension(&mut self, ext: &str) -> bool {
        if self.file_name().is_none() {
            return false;
        }
        *self = self.as_path().with_extension(ext);
        true
    }

    pub fn join(&self, child: impl AsPath) -> PathBuf {
        self.as_path().join(child)
    }

    pub fn with_extension(&self, ext: &str) -> PathBuf {
        self.as_path().with_extension(ext)
    }

    pub fn file_name(&self) -> Option<&str> {
        self.as_path().file_name()
    }

    pub fn file_stem(&self) -> Option<&str> {
        self.as_path().file_stem()
    }

    pub fn extension(&self) -> Option<&str> {
        self.as_path().extension()
    }

    pub fn parent(&self) -> Option<Path<'_>> {
        self.as_path().parent()
    }

    #[cfg(feature = "fs")]
    pub fn exists(&self) -> bool {
        self.as_path().exists()
    }

    #[cfg(feature = "fs")]
    pub fn is_file(&self) -> bool {
        self.as_path().is_file()
    }

    #[cfg(feature = "fs")]
    pub fn is_dir(&self) -> bool {
        self.as_path().is_dir()
    }
}

impl From<&str> for PathBuf {
    fn from(s: &str) -> Self {
        Self {
            inner: String::from(s),
        }
    }
}

impl From<String> for PathBuf {
    fn from(inner: String) -> Self {
        Self { inner }
    }
}

impl fmt::Display for PathBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.inner)
    }
}

impl AsPath for str {
    fn as_path(&self) -> Path<'_> {
        Path::new(self)
    }
}

impl AsPath for &str {
    fn as_path(&self) -> Path<'_> {
        Path::new(self)
    }
}

impl AsPath for String {
    fn as_path(&self) -> Path<'_> {
        Path::new(self.as_str())
    }
}

impl AsPath for &String {
    fn as_path(&self) -> Path<'_> {
        Path::new(self.as_str())
    }
}

impl AsPath for Path<'_> {
    fn as_path(&self) -> Path<'_> {
        *self
    }
}

impl AsPath for &Path<'_> {
    fn as_path(&self) -> Path<'_> {
        **self
    }
}

impl AsPath for PathBuf {
    fn as_path(&self) -> Path<'_> {
        Path::new(&self.inner)
    }
}

impl AsPath for &PathBuf {
    fn as_path(&self) -> Path<'_> {
        Path::new(&self.inner)
    }
}

// ============================================================================
// File / Directory
// ============================================================================

/// 同期・非同期の両方に対応したファイル型（スコープを抜けると自動でクローズ）
#[cfg(feature = "fs")]
pub struct File {
    inner: Arc<Mutex<RawFile>>,
}

#[cfg(feature = "fs")]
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

#[cfg(feature = "fs")]
impl Read for File {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.inner.lock().read(buf).map_err(IoError::from_os_error)
    }
}

#[cfg(feature = "fs")]
impl Write for File {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.inner.lock().write(buf).map_err(IoError::from_os_error)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.inner.lock().flush().map_err(IoError::from_os_error)
    }
}

#[cfg(feature = "fs")]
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

#[cfg(feature = "fs")]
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
        buf[..chunk.len()].copy_from_slice(&chunk);
        Ok(chunk.len())
    }
}

#[cfg(feature = "fs")]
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
#[cfg(feature = "fs")]
pub struct Directory;

#[cfg(feature = "fs")]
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
