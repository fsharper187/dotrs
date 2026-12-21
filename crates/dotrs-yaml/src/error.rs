use alloc::format;
use alloc::string::String;
use core::fmt;
use dotrs_core::System::IO::{IoError, IoErrorKind};

/// YAML 処理におけるエラー種別
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum YamlErrorKind {
    SyntaxError,
    UnexpectedEof,
    UnexpectedBom,
    InvalidControlChar,
    InvalidTabIndentation,
    InvalidIndentation,
    InvalidEscape,
    InvalidDirective,
    InvalidTag,
    UnknownTag,
    InvalidNumber,
    NumberOutOfRange,
    InvalidDateTime,
    MultipleDocuments,
    DuplicateKey,
    InvalidMergeValue,
    UndefinedAlias,
    CyclicAlias,
    InvalidPath,
    KeyNotFound,
    UnknownKey,
    TypeMismatch,
    ValueOutOfRange,
    QuotaExceeded,
    InvalidUtf8,
    Io,
}

impl YamlErrorKind {
    /// 種別に対応する日本語表示名を返します。
    pub const fn as_jp(self) -> &'static str {
        match self {
            Self::SyntaxError => "構文エラー",
            Self::UnexpectedEof => "予期しない入力終端",
            Self::UnexpectedBom => "不正な先頭 BOM",
            Self::InvalidControlChar => "禁止制御文字または非文字",
            Self::InvalidTabIndentation => "字下げ領域のタブ文字",
            Self::InvalidIndentation => "不正なインデント",
            Self::InvalidEscape => "不正なエスケープシーケンス",
            Self::InvalidDirective => "不正なディレクティブ",
            Self::InvalidTag => "不正なタグ表記",
            Self::UnknownTag => "未知のカスタムタグ",
            Self::InvalidNumber => "不正な数値リテラル",
            Self::NumberOutOfRange => "数値が表現範囲を超過しています",
            Self::InvalidDateTime => "不正な日時リテラル",
            Self::MultipleDocuments => "複数ドキュメントが含まれています",
            Self::DuplicateKey => "キーの重複定義",
            Self::InvalidMergeValue => "不正なマージキー値",
            Self::UndefinedAlias => "未定義のエイリアス",
            Self::CyclicAlias => "循環エイリアス参照",
            Self::InvalidPath => "不正な探索パス",
            Self::KeyNotFound => "キーまたは要素が見つかりません",
            Self::UnknownKey => "未知のキー",
            Self::TypeMismatch => "型の不一致",
            Self::ValueOutOfRange => "値が許可範囲外です",
            Self::QuotaExceeded => "上限クォータ超過",
            Self::InvalidUtf8 => "不正な UTF-8 バイト列",
            Self::Io => "入出力エラー",
        }
    }
}

/// 位置情報・キーパス・日本語メッセージを備えた YAML エラー
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YamlError {
    kind: YamlErrorKind,
    message: String,
    line: Option<usize>,
    column: Option<usize>,
    byte_offset: Option<usize>,
    key_path: Option<String>,
    io_kind: Option<IoErrorKind>,
}

/// `YamlError` をエラー型とする共通 `Result` エイリアス
pub type YamlResult<T> = Result<T, YamlError>;

impl YamlError {
    /// 種別とメッセージから新しいエラーを生成します。
    pub fn new(kind: YamlErrorKind, message: impl Into<String>) -> Self {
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

    /// 1 始まりの行・列および 0 始まりバイトオフセットを付与します。
    pub fn with_position(mut self, line: usize, column: usize, byte_offset: usize) -> Self {
        self.line = Some(line);
        self.column = Some(column);
        self.byte_offset = Some(byte_offset);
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

    /// 関連するキーパスを付与します。
    pub fn with_key_path(mut self, key_path: impl Into<String>) -> Self {
        self.key_path = Some(key_path.into());
        self
    }

    /// 構造体・配列デコード失敗時に親キーセグメントまたは添字を先頭へ連結します。
    pub fn prepend_key_segment(mut self, segment: &str) -> Self {
        let formatted = crate::path::format_path_segment(segment);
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

    /// 元の `IoErrorKind` を付与します。
    pub fn with_io_kind(mut self, io_kind: IoErrorKind) -> Self {
        self.io_kind = Some(io_kind);
        self
    }

    /// エラー種別を返します。
    pub const fn kind(&self) -> YamlErrorKind {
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

    /// 関連する探索キーパスを返します。
    pub fn key_path(&self) -> Option<&str> {
        self.key_path.as_deref()
    }

    /// I/O 起因の場合の元 `IoErrorKind` を返します。
    pub const fn io_error_kind(&self) -> Option<IoErrorKind> {
        self.io_kind
    }
}

impl fmt::Display for YamlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "YAML {}:", self.kind.as_jp())?;
        if let (Some(line), Some(col)) = (self.line, self.column) {
            write!(f, " ({line}行目 {col}列目)")?;
        }
        if let Some(path) = &self.key_path {
            write!(f, " [パス: {path}]")?;
        }
        write!(f, " {}", self.message)
    }
}

impl core::error::Error for YamlError {}

impl From<IoError> for YamlError {
    fn from(err: IoError) -> Self {
        let io_kind = err.kind();
        let kind = match io_kind {
            IoErrorKind::InvalidUtf8 => YamlErrorKind::InvalidUtf8,
            IoErrorKind::UnexpectedEof => YamlErrorKind::UnexpectedEof,
            _ => YamlErrorKind::Io,
        };
        let msg = match err.message() {
            Some(m) => String::from(m),
            None => format!("{io_kind:?}"),
        };
        Self::new(kind, msg).with_io_kind(io_kind)
    }
}

impl From<YamlError> for IoError {
    fn from(err: YamlError) -> Self {
        let kind = match err.io_kind {
            Some(k) => k,
            None => match err.kind {
                YamlErrorKind::InvalidUtf8 => IoErrorKind::InvalidUtf8,
                YamlErrorKind::UnexpectedEof => IoErrorKind::UnexpectedEof,
                YamlErrorKind::KeyNotFound => IoErrorKind::NotFound,
                YamlErrorKind::InvalidPath | YamlErrorKind::ValueOutOfRange => {
                    IoErrorKind::InvalidInput
                }
                _ => IoErrorKind::InvalidData,
            },
        };
        let static_msg = match err.kind {
            YamlErrorKind::SyntaxError => "YAML 構文エラーが発生しました",
            YamlErrorKind::UnexpectedEof => "YAML 入力が予期せず終了しました",
            YamlErrorKind::UnexpectedBom => "YAML 入力先頭に不正な BOM が含まれています",
            YamlErrorKind::InvalidControlChar => {
                "YAML 入力に禁止制御文字または非文字が含まれています"
            }
            YamlErrorKind::InvalidTabIndentation => "YAML の字下げ領域にタブ文字が含まれています",
            YamlErrorKind::InvalidIndentation => "YAML のインデントが不正です",
            YamlErrorKind::InvalidEscape => "YAML 文字列のエスケープが不正です",
            YamlErrorKind::InvalidDirective => "YAML ディレクティブが不正です",
            YamlErrorKind::InvalidTag => "YAML タグ表記が不正です",
            YamlErrorKind::UnknownTag => "未知の YAML カスタムタグが検出されました",
            YamlErrorKind::InvalidNumber => "YAML 数値リテラルが不正です",
            YamlErrorKind::NumberOutOfRange => "YAML 数値が表現範囲を超過しました",
            YamlErrorKind::InvalidDateTime => "YAML 日時リテラルが不正です",
            YamlErrorKind::MultipleDocuments => {
                "単一文書 API に複数 YAML ドキュメントが渡されました"
            }
            YamlErrorKind::DuplicateKey => "YAML マッピング内でキーが重複定義されています",
            YamlErrorKind::InvalidMergeValue => "YAML マージキー << の値が不正です",
            YamlErrorKind::UndefinedAlias => "未定義の YAML エイリアスが参照されました",
            YamlErrorKind::CyclicAlias => "YAML エイリアスに循環参照が検出されました",
            YamlErrorKind::InvalidPath => "YAML 探索パスの構文が不正です",
            YamlErrorKind::KeyNotFound => "指定された YAML キーまたは要素が見つかりません",
            YamlErrorKind::UnknownKey => "未知の YAML キーが含まれています",
            YamlErrorKind::TypeMismatch => "YAML 値の型が一致しません",
            YamlErrorKind::ValueOutOfRange => "YAML 値が許可範囲外です",
            YamlErrorKind::QuotaExceeded => "YAML 入力または展開数がクォータ上限を超過しました",
            YamlErrorKind::InvalidUtf8 => "YAML 入力が有効な UTF-8 ではありません",
            YamlErrorKind::Io => "YAML 入出力エラーが発生しました",
        };
        IoError::new(kind, static_msg)
    }
}
