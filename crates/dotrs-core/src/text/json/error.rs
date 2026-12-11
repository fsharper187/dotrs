use core::fmt;

use crate::io::IoError;

pub(super) const DEFAULT_MAX_DEPTH: usize = 64;

/// JSON の解析・変換結果型
pub type JsonResult<T> = Result<T, JsonError>;

/// JSON エラーの分類
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonErrorKind {
    UnexpectedEof,
    UnexpectedToken(char),
    UnexpectedControlChar,
    TrailingCharacters,
    TrailingComma,
    ExpectedColon,
    ExpectedPropertyName,
    ExpectedCommaOrEnd,
    InvalidEscape,
    InvalidUnicodeEscape,
    InvalidNumber,
    NonFiniteNumber,
    MaxDepthExceeded,
    InvalidUtf8,
    TypeMismatch { expected: &'static str },
    MissingField(&'static str),
    InvalidValue(&'static str),
    InvalidPointer,
    Io(IoError),
}

/// JSON の構文解析・シリアライズ・型変換エラー（.NET の `System.Text.Json.JsonException` に相当）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError {
    kind: JsonErrorKind,
    offset: usize,
    line: usize,
    column: usize,
}

impl JsonError {
    pub const fn new(kind: JsonErrorKind, offset: usize, line: usize, column: usize) -> Self {
        Self {
            kind,
            offset,
            line,
            column,
        }
    }

    pub const fn semantic(kind: JsonErrorKind) -> Self {
        Self {
            kind,
            offset: 0,
            line: 0,
            column: 0,
        }
    }

    pub const fn type_mismatch(expected: &'static str) -> Self {
        Self::semantic(JsonErrorKind::TypeMismatch { expected })
    }

    pub const fn missing_field(field: &'static str) -> Self {
        Self::semantic(JsonErrorKind::MissingField(field))
    }

    pub const fn invalid_value(message: &'static str) -> Self {
        Self::semantic(JsonErrorKind::InvalidValue(message))
    }

    pub const fn kind(&self) -> &JsonErrorKind {
        &self.kind
    }

    pub const fn offset(&self) -> usize {
        self.offset
    }

    pub const fn line(&self) -> usize {
        self.line
    }

    pub const fn column(&self) -> usize {
        self.column
    }

    pub(super) const fn with_line_number(mut self, line: usize) -> Self {
        if line > 0 {
            self.line = line;
            if self.column == 0 {
                self.column = 1;
            }
        }
        self
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            JsonErrorKind::UnexpectedEof => f.write_str("JSON の途中で入力が終了しました"),
            JsonErrorKind::UnexpectedToken(ch) => write!(f, "予期しないトークン '{ch}' です"),
            JsonErrorKind::UnexpectedControlChar => {
                f.write_str("文字列内に未エスケープの制御文字が含まれています")
            }
            JsonErrorKind::TrailingCharacters => {
                f.write_str("JSON ルート要素の後ろに余分な文字があります")
            }
            JsonErrorKind::TrailingComma => f.write_str("末尾のカンマは許可されていません"),
            JsonErrorKind::ExpectedColon => f.write_str("オブジェクトのキーの後に ':' が必要です"),
            JsonErrorKind::ExpectedPropertyName => {
                f.write_str("オブジェクトのプロパティ名（文字列）が必要です")
            }
            JsonErrorKind::ExpectedCommaOrEnd => f.write_str("',' または閉じ括弧が必要です"),
            JsonErrorKind::InvalidEscape => f.write_str("不正なエスケープシーケンスです"),
            JsonErrorKind::InvalidUnicodeEscape => {
                f.write_str("不正な Unicode エスケープまたはサロゲートペアです")
            }
            JsonErrorKind::InvalidNumber => f.write_str("数値リテラルの形式が不正です"),
            JsonErrorKind::NonFiniteNumber => {
                f.write_str("NaN または Infinity は JSON 数値として表現できません")
            }
            JsonErrorKind::MaxDepthExceeded => {
                f.write_str("JSON のネスト深さが許容上限を超えました")
            }
            JsonErrorKind::InvalidUtf8 => f.write_str("入力バイト列が有効な UTF-8 ではありません"),
            JsonErrorKind::TypeMismatch { expected } => {
                write!(f, "JSON の型が一致しません (期待される型: {expected})")
            }
            JsonErrorKind::MissingField(field) => {
                write!(f, "必須プロパティ '{field}' が存在しません")
            }
            JsonErrorKind::InvalidValue(msg) => write!(f, "JSON 値の変換エラー: {msg}"),
            JsonErrorKind::InvalidPointer => f.write_str("JSON Pointer の構文が不正です"),
            JsonErrorKind::Io(err) => write!(f, "JSON I/O エラー: {err}"),
        }?;

        if self.line > 0 {
            write!(f, " (line {}, column {})", self.line, self.column)?;
        }
        Ok(())
    }
}

impl core::error::Error for JsonError {}

impl From<IoError> for JsonError {
    fn from(err: IoError) -> Self {
        Self::semantic(JsonErrorKind::Io(err))
    }
}

/// JSON の読み書き設定（.NET の `JsonSerializerOptions` に相当）
#[derive(Clone, Copy, Debug)]
pub struct JsonOptions {
    pub write_indented: bool,
    pub allow_trailing_commas: bool,
    pub allow_comments: bool,
    pub max_depth: usize,
    pub property_name_case_insensitive: bool,
    pub ignore_null_fields: bool,
}

impl Default for JsonOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl JsonOptions {
    pub const fn new() -> Self {
        Self {
            write_indented: false,
            allow_trailing_commas: false,
            allow_comments: false,
            max_depth: DEFAULT_MAX_DEPTH,
            property_name_case_insensitive: false,
            ignore_null_fields: false,
        }
    }

    pub const fn pretty() -> Self {
        Self::new().with_write_indented(true)
    }

    pub const fn with_write_indented(mut self, indented: bool) -> Self {
        self.write_indented = indented;
        self
    }

    pub const fn with_allow_trailing_commas(mut self, allow: bool) -> Self {
        self.allow_trailing_commas = allow;
        self
    }

    pub const fn with_allow_comments(mut self, allow: bool) -> Self {
        self.allow_comments = allow;
        self
    }

    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    pub const fn with_property_name_case_insensitive(mut self, allow: bool) -> Self {
        self.property_name_case_insensitive = allow;
        self
    }

    pub const fn with_ignore_null_fields(mut self, ignore: bool) -> Self {
        self.ignore_null_fields = ignore;
        self
    }
}
