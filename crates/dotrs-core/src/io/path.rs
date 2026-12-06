use alloc::string::String;
use core::fmt;

use dotrs_pal::MAIN_SEPARATOR;
#[cfg(feature = "fs")]
use dotrs_pal::fs;

#[cfg(feature = "fs")]
use super::error::{IoError, IoResult};

fn is_sep_byte(b: u8) -> bool {
    b == b'\\' || b == b'/'
}

fn root_prefix_len(s: &str) -> usize {
    match s.as_bytes() {
        [drive, b':', sep, ..] if drive.is_ascii_alphabetic() && is_sep_byte(*sep) => 3,
        [drive, b':'] if drive.is_ascii_alphabetic() => 2,
        [first, ..] if is_sep_byte(*first) => 1,
        _ => 0,
    }
}

fn trim_trailing_seps(s: &str) -> &str {
    let min_len = root_prefix_len(s);
    let b = s.as_bytes();
    let mut end = b.len();
    while end > min_len
        && let Some(&prev) = b.get(end - 1)
        && is_sep_byte(prev)
    {
        end -= 1;
    }
    s.get(..end).unwrap_or(s)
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
        match self.0.as_bytes() {
            [drive, b':', sep, ..] if drive.is_ascii_alphabetic() && is_sep_byte(*sep) => true,
            [first, ..] if is_sep_byte(*first) => true,
            _ => false,
        }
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
        let tail = trimmed.get(min_len..)?;
        match tail.rfind(|c| c == '\\' || c == '/') {
            Some(pos) => tail.get(pos + 1..),
            None => Some(tail),
        }
    }

    pub fn file_stem(self) -> Option<&'a str> {
        let name = self.file_name()?;
        match name.rfind('.') {
            Some(idx) if idx > 0 => name.get(..idx),
            _ => Some(name),
        }
    }

    pub fn extension(self) -> Option<&'a str> {
        let name = self.file_name()?;
        match name.rfind('.') {
            Some(idx) if idx > 0 && idx + 1 < name.len() => name.get(idx + 1..),
            _ => None,
        }
    }

    pub fn parent(self) -> Option<Path<'a>> {
        let min_len = root_prefix_len(self.0);
        let trimmed = trim_trailing_seps(self.0);
        if trimmed.len() <= min_len {
            return None;
        }
        let tail = trimmed.get(min_len..)?;
        match tail.rfind(|c| c == '\\' || c == '/') {
            Some(pos) => trimmed.get(..min_len + pos).map(Path),
            None if min_len > 0 => trimmed.get(..min_len).map(Path),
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
