use alloc::format;
use alloc::string::String;
use core::fmt;
use dotrs_core::System::IO::{IoError, IoErrorKind};

/// XML 処理におけるエラー分類
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum XmlErrorKind {
    SyntaxError,
    UnexpectedEof,
    UnexpectedBom,
    InvalidCharacter,
    InvalidName,
    InvalidNamespace,
    UndefinedPrefix,
    DuplicateAttribute,
    MismatchedEndTag,
    UnclosedElement,
    InvalidComment,
    InvalidProcessingInstruction,
    InvalidCData,
    InvalidXmlDeclaration,
    DtdProhibited,
    ExternalEntityProhibited,
    UndefinedEntity,
    CyclicEntity,
    MultipleRootElements,
    MissingRootElement,
    UnexpectedContentOutsideRoot,
    EncodingMismatch,
    UnsupportedEncoding,
    InvalidEncoding,
    InvalidValue,
    ValueOutOfRange,
    TypeMismatch,
    InvalidPath,
    PathNotFound,
    InvalidOperation,
    QuotaExceeded,
    Io,
}

impl XmlErrorKind {
    /// エラー種別に対応する日本語表示名を返します。
    pub const fn as_jp(self) -> &'static str {
        match self {
            Self::SyntaxError => "構文エラー",
            Self::UnexpectedEof => "予期しない入力終端",
            Self::UnexpectedBom => "不正な先頭 BOM",
            Self::InvalidCharacter => "XML 非許容文字",
            Self::InvalidName => "不正な XML 名前",
            Self::InvalidNamespace => "不正な名前空間宣言",
            Self::UndefinedPrefix => "未定義の名前空間接頭辞",
            Self::DuplicateAttribute => "属性名の重複",
            Self::MismatchedEndTag => "開始・終了タグの不一致",
            Self::UnclosedElement => "未閉じの要素",
            Self::InvalidComment => "不正なコメント表記",
            Self::InvalidProcessingInstruction => "不正な処理命令",
            Self::InvalidCData => "不正な CDATA 区間または終端列",
            Self::InvalidXmlDeclaration => "不正な XML 宣言",
            Self::DtdProhibited => "DTD が禁止されています",
            Self::ExternalEntityProhibited => "外部実体またはパラメータ実体が禁止されています",
            Self::UndefinedEntity => "未定義の実体参照",
            Self::CyclicEntity => "循環実体参照",
            Self::MultipleRootElements => "複数のルート要素が存在します",
            Self::MissingRootElement => "ルート要素が存在しません",
            Self::UnexpectedContentOutsideRoot => "ルート要素外に不正なコンテンツがあります",
            Self::EncodingMismatch => "BOM と XML 宣言の文字コードが矛盾しています",
            Self::UnsupportedEncoding => "未対応の文字エンコーディング",
            Self::InvalidEncoding => "不正な文字コードバイト列",
            Self::InvalidValue => "不正な値",
            Self::ValueOutOfRange => "値が表現範囲を超過しています",
            Self::TypeMismatch => "型の不一致",
            Self::InvalidPath => "不正な XPath / パス表記",
            Self::PathNotFound => "指定された要素または属性が見つかりません",
            Self::InvalidOperation => "現在の状態では許可されない操作です",
            Self::QuotaExceeded => "上限クォータ超過",
            Self::Io => "入出力エラー",
        }
    }
}

/// 位置情報・要素パス・日本語メッセージを備えた XML エラー
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmlError {
    kind: XmlErrorKind,
    message: String,
    line: Option<usize>,
    column: Option<usize>,
    byte_offset: Option<usize>,
    path: Option<String>,
    io_kind: Option<IoErrorKind>,
}

/// `XmlError` をエラー型とする共通 `Result` エイリアス
pub type XmlResult<T> = Result<T, XmlError>;

impl XmlError {
    /// 種別と詳細メッセージから新しいエラーを生成します。
    pub fn new(kind: XmlErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            line: None,
            column: None,
            byte_offset: None,
            path: None,
            io_kind: None,
        }
    }

    /// 1 始まりの行番号・列番号と 0 始まりのバイトオフセットを設定します。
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

    /// 関連する要素パスを設定します。
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// 要素パスが未設定の場合にのみ設定します。
    pub fn with_path_if_absent(mut self, path: impl Into<String>) -> Self {
        if self.path.is_none() && !path_is_empty(&self.path) {
            self.path = Some(path.into());
        } else if self.path.is_none() {
            self.path = Some(path.into());
        }
        self
    }

    /// 要素パスが未設定の場合にのみ設定します（空文字列は無視）。
    pub fn with_non_empty_path_if_absent(mut self, path: &str) -> Self {
        if self.path.is_none() && !path.is_empty() {
            self.path = Some(String::from(path));
        }
        self
    }

    /// 親要素または属性セグメントをパスの先頭に連結します。
    pub fn prepend_path_segment(mut self, segment: &str) -> Self {
        let seg = segment.trim_start_matches('/');
        if seg.is_empty() {
            return self;
        }
        match self.path {
            Some(existing) if !existing.is_empty() => {
                let tail = existing.trim_start_matches('/');
                self.path = Some(format!("/{seg}/{tail}"));
            }
            _ => {
                self.path = Some(format!("/{seg}"));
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
    pub const fn kind(&self) -> XmlErrorKind {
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

    /// 関連する要素パスを返します。
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// I/O 起因の場合の元 `IoErrorKind` を返します。
    pub const fn io_error_kind(&self) -> Option<IoErrorKind> {
        self.io_kind
    }
}

fn path_is_empty(path: &Option<String>) -> bool {
    match path {
        Some(s) => s.is_empty(),
        None => true,
    }
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XML {}:", self.kind.as_jp())?;
        if let (Some(line), Some(col)) = (self.line, self.column) {
            write!(f, " ({line}行目 {col}列目)")?;
        }
        if let Some(off) = self.byte_offset {
            write!(f, " [offset={off}]")?;
        }
        if let Some(path) = &self.path
            && !path.is_empty()
        {
            write!(f, " [パス: {path}]")?;
        }
        write!(f, " {}", self.message)
    }
}

impl core::error::Error for XmlError {}

impl From<IoError> for XmlError {
    fn from(err: IoError) -> Self {
        let io_kind = err.kind();
        let kind = match io_kind {
            IoErrorKind::InvalidUtf8 => XmlErrorKind::InvalidEncoding,
            IoErrorKind::UnexpectedEof => XmlErrorKind::UnexpectedEof,
            _ => XmlErrorKind::Io,
        };
        let msg = match err.message() {
            Some(m) => String::from(m),
            None => format!("{io_kind:?}"),
        };
        Self::new(kind, msg).with_io_kind(io_kind)
    }
}

impl From<XmlError> for IoError {
    fn from(err: XmlError) -> Self {
        let kind = match err.io_kind {
            Some(k) => k,
            None => match err.kind {
                XmlErrorKind::InvalidEncoding => IoErrorKind::InvalidUtf8,
                XmlErrorKind::UnexpectedEof => IoErrorKind::UnexpectedEof,
                XmlErrorKind::PathNotFound => IoErrorKind::NotFound,
                XmlErrorKind::InvalidPath | XmlErrorKind::ValueOutOfRange => {
                    IoErrorKind::InvalidInput
                }
                _ => IoErrorKind::InvalidData,
            },
        };
        IoError::new(kind, err.kind.as_jp())
    }
}
