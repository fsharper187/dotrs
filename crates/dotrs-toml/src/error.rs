use alloc::format;
use alloc::string::String;
use core::fmt;
use dotrs_core::System::IO::{IoError, IoErrorKind};

/// TOML 処理におけるエラー種別
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TomlErrorKind {
    SyntaxError,
    UnexpectedEof,
    UnexpectedBom,
    InvalidControlChar,
    InvalidEscape,
    InvalidNumber,
    NumberOverflow,
    InvalidDateTime,
    DuplicateKey,
    TableRedefinition,
    InlineTableFrozen,
    KeyConflict,
    InvalidPath,
    KeyNotFound,
    UnknownKey,
    TypeMismatch,
    ValueOutOfRange,
    QuotaExceeded,
    InvalidUtf8,
    Io,
}

impl TomlErrorKind {
    /// 種別に対応する日本語表示名を返します。
    pub const fn as_jp(self) -> &'static str {
        match self {
            Self::SyntaxError => "構文エラー",
            Self::UnexpectedEof => "予期しない入力終端",
            Self::UnexpectedBom => "不正な先頭 BOM",
            Self::InvalidControlChar => "禁止制御文字",
            Self::InvalidEscape => "不正なエスケープシーケンス",
            Self::InvalidNumber => "不正な数値リテラル",
            Self::NumberOverflow => "数値オーバーフロー",
            Self::InvalidDateTime => "不正な日時リテラル",
            Self::DuplicateKey => "キーの重複定義",
            Self::TableRedefinition => "テーブルの再定義",
            Self::InlineTableFrozen => "インラインテーブルは変更不可",
            Self::KeyConflict => "キー種別の衝突",
            Self::InvalidPath => "不正なドットパス",
            Self::KeyNotFound => "キーが見つかりません",
            Self::UnknownKey => "未知のキー",
            Self::TypeMismatch => "型の不一致",
            Self::ValueOutOfRange => "値が範囲外です",
            Self::QuotaExceeded => "上限クォータ超過",
            Self::InvalidUtf8 => "不正な UTF-8 バイト列",
            Self::Io => "入出力エラー",
        }
    }
}

/// 位置情報・キーパス・日本語メッセージを備えた TOML エラー
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TomlError {
    kind: TomlErrorKind,
    message: String,
    line: Option<usize>,
    column: Option<usize>,
    byte_offset: Option<usize>,
    key_path: Option<String>,
    io_kind: Option<IoErrorKind>,
}

/// `TomlError` をエラー型とする共通 `Result` エイリアス
pub type TomlResult<T> = Result<T, TomlError>;

impl TomlError {
    /// 種別とメッセージから新しいエラーを生成します。
    pub fn new(kind: TomlErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            line: None,
            column: None,
            byte_offset: None,
            key_path: None,
            io_kind: None,
        }
    }

    /// 1 始まりの行・列および 0 始まりバイト位置を付与します。
    pub fn with_position(mut self, line: usize, column: usize, byte_offset: usize) -> Self {
        self.line = Some(line);
        self.column = Some(column);
        self.byte_offset = Some(byte_offset);
        self
    }

    /// 対象キーパスを付与します。
    pub fn with_key_path(mut self, key_path: impl Into<String>) -> Self {
        self.key_path = Some(key_path.into());
        self
    }

    /// ネストした構造体デコード失敗時に親キーセグメントを先頭へ連結します。
    pub fn prepend_key_segment(mut self, segment: &str) -> Self {
        let formatted = crate::path::format_key_segment(segment);
        match self.key_path {
            Some(existing) if !existing.is_empty() => {
                self.key_path = Some(format!("{formatted}.{existing}"));
            }
            _ => {
                self.key_path = Some(formatted);
            }
        }
        self
    }

    /// 位置情報が未設定の場合にのみ設定します。
    pub fn with_position_if_absent(
        mut self,
        line: usize,
        column: usize,
        byte_offset: usize,
    ) -> Self {
        if self.line.is_none() {
            self.line = Some(line);
            self.column = Some(column);
            self.byte_offset = Some(byte_offset);
        }
        self
    }

    /// 元の `IoErrorKind` を付与します。
    pub fn with_io_kind(mut self, io_kind: IoErrorKind) -> Self {
        self.io_kind = Some(io_kind);
        self
    }

    /// エラー種別を返します。
    pub const fn kind(&self) -> TomlErrorKind {
        self.kind
    }

    /// 日本語の詳細メッセージを返します。
    pub fn message(&self) -> &str {
        &self.message
    }

    /// 1 始まりの発生行番号を返します。
    pub const fn line(&self) -> Option<usize> {
        self.line
    }

    /// 1 始まりの発生列番号を返します。
    pub const fn column(&self) -> Option<usize> {
        self.column
    }

    /// 0 始まりのバイトオフセットを返します。
    pub const fn byte_offset(&self) -> Option<usize> {
        self.byte_offset
    }

    /// 関連するドットキーパスを返します。
    pub fn key_path(&self) -> Option<&str> {
        self.key_path.as_deref()
    }

    /// I/O 起因の場合の元 `IoErrorKind` を返します。
    pub const fn io_error_kind(&self) -> Option<IoErrorKind> {
        self.io_kind
    }
}

impl fmt::Display for TomlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TOML {}:", self.kind.as_jp())?;
        if let (Some(line), Some(col)) = (self.line, self.column) {
            write!(f, " ({line}行目 {col}列目)")?;
        }
        if let Some(path) = &self.key_path {
            write!(f, " [パス: {path}]")?;
        }
        write!(f, " {}", self.message)
    }
}

impl core::error::Error for TomlError {}

impl From<IoError> for TomlError {
    fn from(err: IoError) -> Self {
        let io_kind = err.kind();
        let kind = match io_kind {
            IoErrorKind::InvalidUtf8 => TomlErrorKind::InvalidUtf8,
            IoErrorKind::UnexpectedEof => TomlErrorKind::UnexpectedEof,
            _ => TomlErrorKind::Io,
        };
        let msg = match err.message() {
            Some(m) => String::from(m),
            None => format!("{io_kind:?}"),
        };
        Self::new(kind, msg).with_io_kind(io_kind)
    }
}

impl From<TomlError> for IoError {
    fn from(err: TomlError) -> Self {
        let kind = match err.io_kind {
            Some(k) => k,
            None => match err.kind {
                TomlErrorKind::InvalidUtf8 => IoErrorKind::InvalidUtf8,
                TomlErrorKind::UnexpectedEof => IoErrorKind::UnexpectedEof,
                TomlErrorKind::KeyNotFound => IoErrorKind::NotFound,
                TomlErrorKind::InvalidPath | TomlErrorKind::ValueOutOfRange => {
                    IoErrorKind::InvalidInput
                }
                _ => IoErrorKind::InvalidData,
            },
        };
        let static_msg = match err.kind {
            TomlErrorKind::SyntaxError => "TOML 構文エラーが発生しました",
            TomlErrorKind::UnexpectedEof => "TOML 入力が予期せず終了しました",
            TomlErrorKind::UnexpectedBom => "TOML 入力先頭に不正な BOM が含まれています",
            TomlErrorKind::InvalidControlChar => "TOML 入力に禁止制御文字が含まれています",
            TomlErrorKind::InvalidEscape => "TOML 文字列のエスケープが不正です",
            TomlErrorKind::InvalidNumber => "TOML 数値リテラルが不正です",
            TomlErrorKind::NumberOverflow => "TOML 整数値が i64 の範囲を超えました",
            TomlErrorKind::InvalidDateTime => "TOML 日時リテラルが不正です",
            TomlErrorKind::DuplicateKey => "TOML キーが重複定義されています",
            TomlErrorKind::TableRedefinition => "TOML テーブルが不正に再定義されています",
            TomlErrorKind::InlineTableFrozen => "インラインテーブルは変更できません",
            TomlErrorKind::KeyConflict => "TOML キーの種別が衝突しています",
            TomlErrorKind::InvalidPath => "TOML ドットパスの構文が不正です",
            TomlErrorKind::KeyNotFound => "指定された TOML キーが見つかりません",
            TomlErrorKind::UnknownKey => "未知の TOML キーが含まれています",
            TomlErrorKind::TypeMismatch => "TOML 値の型が一致しません",
            TomlErrorKind::ValueOutOfRange => "TOML 値が許可範囲外です",
            TomlErrorKind::QuotaExceeded => "TOML 入力または構造がクォータ上限を超過しました",
            TomlErrorKind::InvalidUtf8 => "TOML 入力が有効な UTF-8 ではありません",
            TomlErrorKind::Io => "TOML 入出力エラーが発生しました",
        };
        IoError::new(kind, static_msg)
    }
}
