use alloc::string::{String, ToString};
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::str::FromStr;

/// バージョン文字列の構文解析エラー
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionParseError {
    Empty,
    InvalidComponentCount,
    InvalidNumber,
    InvalidPreRelease,
    InvalidBuildMetadata,
}

impl fmt::Display for VersionParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("バージョン文字列が空です"),
            Self::InvalidComponentCount => f.write_str("バージョン文字列の要素数が不正です"),
            Self::InvalidNumber => f.write_str("バージョン番号の数値形式が不正です"),
            Self::InvalidPreRelease => f.write_str("プレリリース識別子の形式が不正です"),
            Self::InvalidBuildMetadata => f.write_str("ビルドメタデータの形式が不正です"),
        }
    }
}

impl core::error::Error for VersionParseError {}

/// 2〜4 要素の数値バージョン（.NET の `System.Version` に相当）
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Version {
    major: u32,
    minor: u32,
    build: Option<u32>,
    revision: Option<u32>,
}

impl Version {
    /// メジャー番号とマイナー番号のみを持つ `Version` を生成します。
    pub const fn new(major: u32, minor: u32) -> Self {
        Self {
            major,
            minor,
            build: None,
            revision: None,
        }
    }

    /// ビルド番号を含む 3 要素の `Version` を生成します。
    pub const fn with_build(major: u32, minor: u32, build: u32) -> Self {
        Self {
            major,
            minor,
            build: Some(build),
            revision: None,
        }
    }

    /// リビジョン番号を含む 4 要素の `Version` を生成します。
    pub const fn with_revision(major: u32, minor: u32, build: u32, revision: u32) -> Self {
        Self {
            major,
            minor,
            build: Some(build),
            revision: Some(revision),
        }
    }

    /// メジャー番号を返します。
    pub const fn major(&self) -> u32 {
        self.major
    }

    /// マイナー番号を返します。
    pub const fn minor(&self) -> u32 {
        self.minor
    }

    /// ビルド番号を返します。
    pub const fn build(&self) -> Option<u32> {
        self.build
    }

    /// リビジョン番号を返します。
    pub const fn revision(&self) -> Option<u32> {
        self.revision
    }

    /// バージョン文字列（`major.minor[.build[.revision]]`）を構文解析します。
    pub fn parse(text: &str) -> Result<Self, VersionParseError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(VersionParseError::Empty);
        }

        let mut parts = trimmed.split('.');
        let p0 = parts
            .next()
            .ok_or(VersionParseError::InvalidComponentCount)?;
        let p1 = parts
            .next()
            .ok_or(VersionParseError::InvalidComponentCount)?;
        let p2 = parts.next();
        let p3 = parts.next();
        if parts.next().is_some() {
            return Err(VersionParseError::InvalidComponentCount);
        }

        let major = parse_ascii_u32(p0).ok_or(VersionParseError::InvalidNumber)?;
        let minor = parse_ascii_u32(p1).ok_or(VersionParseError::InvalidNumber)?;
        let build = match p2 {
            Some(s) => Some(parse_ascii_u32(s).ok_or(VersionParseError::InvalidNumber)?),
            None => None,
        };
        let revision = match p3 {
            Some(s) => Some(parse_ascii_u32(s).ok_or(VersionParseError::InvalidNumber)?),
            None => None,
        };

        Ok(Self {
            major,
            minor,
            build,
            revision,
        })
    }

    /// バージョン文字列をパースし、失敗時は `None` を返します。
    pub fn try_parse(text: &str) -> Option<Self> {
        Self::parse(text).ok()
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.build.cmp(&other.build))
            .then_with(|| self.revision.cmp(&other.revision))
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)?;
        if let Some(build) = self.build {
            write!(f, ".{build}")?;
        }
        if let Some(revision) = self.revision {
            write!(f, ".{revision}")?;
        }
        Ok(())
    }
}

impl FromStr for Version {
    type Err = VersionParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Semantic Versioning 2.0.0 準拠のバージョン型
#[derive(Clone, Debug)]
pub struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre_release: Option<String>,
    build_metadata: Option<String>,
}

impl SemVer {
    /// メジャー・マイナー・パッチ番号から `SemVer` を生成します。
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
            pre_release: None,
            build_metadata: None,
        }
    }

    /// プレリリース識別子を設定します（SemVer 2.0.0 規約違反時は `None`）。
    pub fn with_pre_release(mut self, pre_release: &str) -> Option<Self> {
        if !is_valid_pre_release(pre_release) {
            return None;
        }
        self.pre_release = Some(pre_release.to_string());
        Some(self)
    }

    /// ビルドメタデータを設定します（SemVer 2.0.0 規約違反時は `None`）。
    pub fn with_build_metadata(mut self, build_metadata: &str) -> Option<Self> {
        if !is_valid_build_metadata(build_metadata) {
            return None;
        }
        self.build_metadata = Some(build_metadata.to_string());
        Some(self)
    }

    /// メジャー番号を返します。
    pub const fn major(&self) -> u64 {
        self.major
    }

    /// マイナー番号を返します。
    pub const fn minor(&self) -> u64 {
        self.minor
    }

    /// パッチ番号を返します。
    pub const fn patch(&self) -> u64 {
        self.patch
    }

    /// プレリリース識別子を返します。
    pub fn pre_release(&self) -> Option<&str> {
        self.pre_release.as_deref()
    }

    /// ビルドメタデータを返します。
    pub fn build_metadata(&self) -> Option<&str> {
        self.build_metadata.as_deref()
    }

    /// プレリリース版であるかを返します。
    pub const fn is_prerelease(&self) -> bool {
        self.pre_release.is_some()
    }

    /// 要求バージョン `required` と後方互換性を満たすか判定します。
    ///
    /// - `major >= 1`: `self.major == required.major && self >= required`
    /// - `major == 0`: `self.major == 0 && self.minor == required.minor && self >= required`
    pub fn is_compatible_with(&self, required: &Self) -> bool {
        if required.major == 0 {
            self.major == 0 && self.minor == required.minor && self >= required
        } else {
            self.major == required.major && self >= required
        }
    }

    /// ビルドメタデータ (`+...`) まで含めた完全一致を判定します。
    pub fn exact_eq(&self, other: &Self) -> bool {
        self == other && self.build_metadata == other.build_metadata
    }

    /// SemVer 2.0.0 文字列を構文解析します。
    pub fn parse(text: &str) -> Result<Self, VersionParseError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(VersionParseError::Empty);
        }

        let (without_build, build_metadata) = match trimmed.split_once('+') {
            Some((head, meta)) => {
                if !is_valid_build_metadata(meta) {
                    return Err(VersionParseError::InvalidBuildMetadata);
                }
                (head, Some(meta.to_string()))
            }
            None => (trimmed, None),
        };

        let (core_part, pre_release) = match without_build.split_once('-') {
            Some((head, pre)) => {
                if !is_valid_pre_release(pre) {
                    return Err(VersionParseError::InvalidPreRelease);
                }
                (head, Some(pre.to_string()))
            }
            None => (without_build, None),
        };

        if core_part.is_empty() {
            return Err(VersionParseError::InvalidNumber);
        }

        let mut parts = core_part.split('.');
        let p0 = parts
            .next()
            .ok_or(VersionParseError::InvalidComponentCount)?;
        let p1 = parts
            .next()
            .ok_or(VersionParseError::InvalidComponentCount)?;
        let p2 = parts
            .next()
            .ok_or(VersionParseError::InvalidComponentCount)?;
        if parts.next().is_some() {
            return Err(VersionParseError::InvalidComponentCount);
        }

        let major = parse_semver_u64(p0).ok_or(VersionParseError::InvalidNumber)?;
        let minor = parse_semver_u64(p1).ok_or(VersionParseError::InvalidNumber)?;
        let patch = parse_semver_u64(p2).ok_or(VersionParseError::InvalidNumber)?;

        Ok(Self {
            major,
            minor,
            patch,
            pre_release,
            build_metadata,
        })
    }

    /// SemVer 2.0.0 文字列をパースし、失敗時は `None` を返します。
    pub fn try_parse(text: &str) -> Option<Self> {
        Self::parse(text).ok()
    }
}

impl PartialEq for SemVer {
    fn eq(&self, other: &Self) -> bool {
        self.major == other.major
            && self.minor == other.minor
            && self.patch == other.patch
            && self.pre_release == other.pre_release
    }
}

impl Eq for SemVer {}

impl Hash for SemVer {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.major.hash(state);
        self.minor.hash(state);
        self.patch.hash(state);
        self.pre_release.hash(state);
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| {
                compare_pre_release(self.pre_release.as_deref(), other.pre_release.as_deref())
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(pre) = &self.pre_release {
            write!(f, "-{pre}")?;
        }
        if let Some(build) = &self.build_metadata {
            write!(f, "+{build}")?;
        }
        Ok(())
    }
}

impl FromStr for SemVer {
    type Err = VersionParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn parse_ascii_u32(s: &str) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in s.as_bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(acc)
}

fn parse_semver_u64(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes.len() > 1 && bytes.first() == Some(&b'0') {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(acc)
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn is_numeric_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_pre_release(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    for ident in s.split('.') {
        if ident.is_empty() || !ident.bytes().all(is_ident_char) {
            return false;
        }
        let bytes = ident.as_bytes();
        if is_numeric_ident(ident) && bytes.len() > 1 && bytes.first() == Some(&b'0') {
            return false;
        }
    }
    true
}

fn is_valid_build_metadata(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    s.split('.')
        .all(|ident| !ident.is_empty() && ident.bytes().all(is_ident_char))
}

fn compare_pre_release(lhs: Option<&str>, rhs: Option<&str>) -> Ordering {
    match (lhs, rhs) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => {
            let mut a_parts = a.split('.');
            let mut b_parts = b.split('.');
            loop {
                match (a_parts.next(), b_parts.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(ai), Some(bi)) => {
                        let a_num = is_numeric_ident(ai);
                        let b_num = is_numeric_ident(bi);
                        let ord = match (a_num, b_num) {
                            (true, true) => ai.len().cmp(&bi.len()).then_with(|| ai.cmp(bi)),
                            (true, false) => Ordering::Less,
                            (false, true) => Ordering::Greater,
                            (false, false) => ai.cmp(bi),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
        }
    }
}
