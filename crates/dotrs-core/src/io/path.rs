use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::iter::FusedIterator;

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

fn trim_all_trailing_seps(s: &str) -> &str {
    s.trim_end_matches(|c| c == '\\' || c == '/')
}

fn is_drive_prefix(prefix: &str) -> bool {
    matches!(prefix.as_bytes(), [drive, b':'] if drive.is_ascii_alphabetic())
}

fn parse_drive_prefix(s: &str) -> Option<(&str, &str)> {
    if matches!(s.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic()) {
        let prefix = s.get(..2)?;
        let rest = s.get(2..)?;
        Some((prefix, rest))
    } else {
        None
    }
}

fn parse_unc_prefix(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    if !matches!(bytes, [b'\\', b'\\', third, ..] if !is_sep_byte(*third)) {
        return None;
    }
    let after_lead = s.get(2..)?;
    let srv_end = after_lead.find(|c| c == '\\' || c == '/')?;
    if srv_end == 0 {
        return None;
    }
    let after_srv = after_lead.get(srv_end + 1..)?;
    if after_srv.is_empty()
        || after_srv
            .as_bytes()
            .first()
            .is_some_and(|&b| is_sep_byte(b))
    {
        return None;
    }
    let share_end = after_srv
        .find(|c| c == '\\' || c == '/')
        .unwrap_or(after_srv.len());
    let total = 2usize
        .saturating_add(srv_end)
        .saturating_add(1)
        .saturating_add(share_end);
    let prefix = s.get(..total)?;
    let rest = s.get(total..)?;
    Some((prefix, rest))
}

fn skip_body_seps_and_dots(mut s: &str) -> &str {
    loop {
        while let Some(&b) = s.as_bytes().first() {
            if is_sep_byte(b) {
                s = s.get(1..).unwrap_or("");
            } else {
                break;
            }
        }
        if s == "." {
            return "";
        }
        if matches!(s.as_bytes(), [b'.', sep, ..] if is_sep_byte(*sep)) {
            s = s.get(2..).unwrap_or("");
            continue;
        }
        return s;
    }
}

fn prefix_eq(a: &str, b: &str) -> bool {
    if is_drive_prefix(a) && is_drive_prefix(b) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn component_eq(a: PathComponent<'_>, b: PathComponent<'_>) -> bool {
    match (a, b) {
        (PathComponent::Prefix(pa), PathComponent::Prefix(pb)) => prefix_eq(pa, pb),
        _ => a == b,
    }
}

/// パスを構成する論理コンポーネント（`/` と `\` の双方を区切りとして正規化走査）
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathComponent<'a> {
    Prefix(&'a str),
    RootDir,
    CurDir,
    ParentDir,
    Normal(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ComponentsState {
    Start,
    AfterUncPrefix,
    AfterDrivePrefix,
    Body,
    Done,
}

/// `Path::components` が返すコンポーネント列イテレータ
#[derive(Clone, Debug)]
pub struct PathComponents<'a> {
    rest: &'a str,
    state: ComponentsState,
}

impl<'a> PathComponents<'a> {
    fn new(path: &'a str) -> Self {
        let state = if path.is_empty() {
            ComponentsState::Done
        } else {
            ComponentsState::Start
        };
        Self { rest: path, state }
    }

    /// まだ走査していない残余パスを `Path` として返します。
    pub fn as_path(&self) -> Path<'a> {
        Path::new(self.as_str())
    }

    /// まだ走査していない残余パス文字列を返します。
    pub fn as_str(&self) -> &'a str {
        match self.state {
            ComponentsState::Body => trim_all_trailing_seps(self.rest),
            ComponentsState::Done => "",
            _ => self.rest,
        }
    }

    fn take_root_or_cur(&mut self) -> Option<PathComponent<'a>> {
        if self
            .rest
            .as_bytes()
            .first()
            .is_some_and(|&b| is_sep_byte(b))
        {
            self.rest = skip_body_seps_and_dots(self.rest);
            self.state = ComponentsState::Body;
            return Some(PathComponent::RootDir);
        }
        if self.rest == "." || matches!(self.rest.as_bytes(), [b'.', sep, ..] if is_sep_byte(*sep))
        {
            self.rest = skip_body_seps_and_dots(self.rest.get(1..).unwrap_or(""));
            self.state = ComponentsState::Body;
            return Some(PathComponent::CurDir);
        }
        self.rest = skip_body_seps_and_dots(self.rest);
        self.state = ComponentsState::Body;
        None
    }
}

impl<'a> Iterator for PathComponents<'a> {
    type Item = PathComponent<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.state {
                ComponentsState::Done => return None,
                ComponentsState::Start => {
                    if self.rest.is_empty() {
                        self.state = ComponentsState::Done;
                        return None;
                    }
                    if let Some((prefix, tail)) = parse_unc_prefix(self.rest) {
                        self.rest = tail;
                        self.state = ComponentsState::AfterUncPrefix;
                        return Some(PathComponent::Prefix(prefix));
                    }
                    if let Some((prefix, tail)) = parse_drive_prefix(self.rest) {
                        self.rest = tail;
                        self.state = ComponentsState::AfterDrivePrefix;
                        return Some(PathComponent::Prefix(prefix));
                    }
                    if let Some(comp) = self.take_root_or_cur() {
                        return Some(comp);
                    }
                }
                ComponentsState::AfterUncPrefix => {
                    self.rest = skip_body_seps_and_dots(self.rest);
                    self.state = ComponentsState::Body;
                    return Some(PathComponent::RootDir);
                }
                ComponentsState::AfterDrivePrefix => {
                    if let Some(comp) = self.take_root_or_cur() {
                        return Some(comp);
                    }
                }
                ComponentsState::Body => {
                    if self.rest.is_empty() {
                        self.state = ComponentsState::Done;
                        return None;
                    }
                    let end = self
                        .rest
                        .find(|c| c == '\\' || c == '/')
                        .unwrap_or(self.rest.len());
                    let seg = self.rest.get(..end)?;
                    self.rest = skip_body_seps_and_dots(self.rest.get(end..).unwrap_or(""));
                    if seg == ".." {
                        return Some(PathComponent::ParentDir);
                    }
                    return Some(PathComponent::Normal(seg));
                }
            }
        }
    }
}

impl FusedIterator for PathComponents<'_> {}

struct NormalizedParts<'a> {
    prefix: Option<&'a str>,
    has_root: bool,
    leading_parents: usize,
    segments: Vec<&'a str>,
}

fn split_normalized_parts(path: Path<'_>) -> NormalizedParts<'_> {
    let mut prefix = None;
    let mut has_root = false;
    let mut leading_parents = 0usize;
    let mut segments: Vec<&str> = Vec::new();

    for comp in path.components() {
        match comp {
            PathComponent::Prefix(p) => prefix = Some(p),
            PathComponent::RootDir => has_root = true,
            PathComponent::CurDir => {}
            PathComponent::ParentDir => {
                if segments.pop().is_none() && !has_root {
                    leading_parents = leading_parents.saturating_add(1);
                }
            }
            PathComponent::Normal(seg) => segments.push(seg),
        }
    }

    NormalizedParts {
        prefix,
        has_root,
        leading_parents,
        segments,
    }
}

fn push_segment_with_sep(out: &mut String, seg: &str) {
    if !out.is_empty() {
        let last_byte = out.as_bytes().last().copied();
        let after_drive = is_drive_prefix(out.as_str());
        if !after_drive && !last_byte.is_some_and(is_sep_byte) {
            out.push(MAIN_SEPARATOR);
        }
    }
    out.push_str(seg);
}

fn normalize_path(path: Path<'_>) -> PathBuf {
    if path.as_str().is_empty() {
        return PathBuf::new();
    }
    let parts = split_normalized_parts(path);
    let mut out = String::with_capacity(path.as_str().len());
    if let Some(p) = parts.prefix {
        out.push_str(p);
    }
    if parts.has_root {
        out.push(MAIN_SEPARATOR);
    }
    for _ in 0..parts.leading_parents {
        push_segment_with_sep(&mut out, "..");
    }
    for seg in parts.segments {
        push_segment_with_sep(&mut out, seg);
    }
    if out.is_empty() {
        out.push('.');
    }
    PathBuf::from(out)
}

fn path_starts_with(path: Path<'_>, base: Path<'_>) -> bool {
    let mut lhs = path.components();
    for b in base.components() {
        let Some(a) = lhs.next() else {
            return false;
        };
        if !component_eq(a, b) {
            return false;
        }
    }
    true
}

fn path_ends_with(path: Path<'_>, child: Path<'_>) -> bool {
    let lhs: Vec<PathComponent<'_>> = path.components().collect();
    let rhs: Vec<PathComponent<'_>> = child.components().collect();
    if rhs.len() > lhs.len() {
        return false;
    }
    let offset = lhs.len().saturating_sub(rhs.len());
    let Some(tail) = lhs.get(offset..) else {
        return false;
    };
    tail.iter()
        .zip(rhs.iter())
        .all(|(&a, &b)| component_eq(a, b))
}

fn path_strip_prefix<'a>(path: Path<'a>, base: Path<'_>) -> Option<Path<'a>> {
    let mut lhs = path.components();
    for b in base.components() {
        let a = lhs.next()?;
        if !component_eq(a, b) {
            return None;
        }
    }
    Some(lhs.as_path())
}

fn path_relative_to(path: Path<'_>, base: Path<'_>) -> Option<PathBuf> {
    if path.as_str().is_empty() || base.as_str().is_empty() {
        return None;
    }
    let target = split_normalized_parts(path);
    let origin = split_normalized_parts(base);

    let same_prefix = match (target.prefix, origin.prefix) {
        (None, None) => true,
        (Some(a), Some(b)) => prefix_eq(a, b),
        _ => false,
    };
    if !same_prefix || target.has_root != origin.has_root {
        return None;
    }
    if origin.leading_parents > target.leading_parents {
        return None;
    }

    let (up_count, down_start) = if origin.leading_parents == target.leading_parents {
        let common = target
            .segments
            .iter()
            .zip(origin.segments.iter())
            .take_while(|&(a, b)| a == b)
            .count();
        (origin.segments.len().saturating_sub(common), common)
    } else {
        let extra_up = target
            .leading_parents
            .saturating_sub(origin.leading_parents);
        (origin.segments.len().saturating_add(extra_up), 0usize)
    };

    let mut out = String::new();
    for _ in 0..up_count {
        push_segment_with_sep(&mut out, "..");
    }
    if let Some(down) = target.segments.get(down_start..) {
        for seg in down {
            push_segment_with_sep(&mut out, seg);
        }
    }
    if out.is_empty() {
        out.push('.');
    }
    Some(PathBuf::from(out))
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

    /// `/` と `\` の双方を統一区切りとしてコンポーネント列を走査します。
    pub fn components(self) -> PathComponents<'a> {
        PathComponents::new(self.0)
    }

    /// OS へアクセスせず論理正規化（`.` 除去・`..` 畳み込み・区切り統一）を行います。
    pub fn normalize(self) -> PathBuf {
        normalize_path(self)
    }

    /// コンポーネント単位で `base` から始まっているかを安全に判定します。
    pub fn starts_with(self, base: impl AsPath) -> bool {
        path_starts_with(self, base.as_path())
    }

    /// コンポーネント単位で `child` で終わっているかを判定します。
    pub fn ends_with(self, child: impl AsPath) -> bool {
        path_ends_with(self, child.as_path())
    }

    /// コンポーネント単位で先頭の `base` を取り除いた残余パスを返します。
    pub fn strip_prefix(self, base: impl AsPath) -> Option<Path<'a>> {
        path_strip_prefix(self, base.as_path())
    }

    /// `base` から `self` へ到達するための相対パスを論理正規化のうえで算出します。
    pub fn relative_to(self, base: impl AsPath) -> Option<PathBuf> {
        path_relative_to(self, base.as_path())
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

    /// シンボリックリンクと `.` / `..` を解決した正規の絶対パスを返します。
    #[cfg(feature = "fs")]
    pub fn canonicalize(self) -> IoResult<PathBuf> {
        fs::canonicalize(self.0)
            .map(PathBuf::from)
            .map_err(IoError::from_os_error)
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

    pub fn is_absolute(&self) -> bool {
        self.as_path().is_absolute()
    }

    pub fn is_relative(&self) -> bool {
        self.as_path().is_relative()
    }

    /// `/` と `\` の双方を統一区切りとしてコンポーネント列を走査します。
    pub fn components(&self) -> PathComponents<'_> {
        self.as_path().components()
    }

    /// OS へアクセスせず論理正規化（`.` 除去・`..` 畳み込み・区切り統一）を行います。
    pub fn normalize(&self) -> PathBuf {
        self.as_path().normalize()
    }

    /// コンポーネント単位で `base` から始まっているかを安全に判定します。
    pub fn starts_with(&self, base: impl AsPath) -> bool {
        self.as_path().starts_with(base)
    }

    /// コンポーネント単位で `child` で終わっているかを判定します。
    pub fn ends_with(&self, child: impl AsPath) -> bool {
        self.as_path().ends_with(child)
    }

    /// コンポーネント単位で先頭の `base` を取り除いた残余パスを返します。
    pub fn strip_prefix(&self, base: impl AsPath) -> Option<Path<'_>> {
        self.as_path().strip_prefix(base)
    }

    /// `base` から `self` へ到達するための相対パスを論理正規化のうえで算出します。
    pub fn relative_to(&self, base: impl AsPath) -> Option<PathBuf> {
        self.as_path().relative_to(base)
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

    /// シンボリックリンクと `.` / `..` を解決した正規の絶対パスを返します。
    #[cfg(feature = "fs")]
    pub fn canonicalize(&self) -> IoResult<PathBuf> {
        self.as_path().canonicalize()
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

macro_rules! impl_as_path_str {
    ($($ty:ty),* $(,)?) => {
        $(
            impl AsPath for $ty {
                fn as_path(&self) -> Path<'_> {
                    Path::new(self)
                }
            }
        )*
    };
}

impl_as_path_str!(str, &str, String, &String);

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
