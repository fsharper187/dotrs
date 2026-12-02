use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};
use core::ops::Index;

use crate::collections::{Dictionary, HashSet};
use crate::guid::Guid;
use crate::io::{IoError, Read, Write};
use crate::time::UtcDateTime;

const DEFAULT_MAX_DEPTH: usize = 64;
static NULL_VALUE: JsonValue = JsonValue::Null;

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
}

/// JSON 値の種別（.NET の `JsonValueKind` に相当）
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JsonValueKind {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
}

#[derive(Clone, Copy, Debug)]
enum NumberRepr {
    PosInt(u64),
    NegInt(i64),
    Float(f64),
}

/// 64ビット整数精度と浮動小数点を損失なく保持する JSON 数値型
#[derive(Clone, Copy, Debug)]
pub struct JsonNumber(NumberRepr);

impl JsonNumber {
    pub const fn from_u64(value: u64) -> Self {
        Self(NumberRepr::PosInt(value))
    }

    pub const fn from_i64(value: i64) -> Self {
        if value >= 0 {
            Self(NumberRepr::PosInt(value as u64))
        } else {
            Self(NumberRepr::NegInt(value))
        }
    }

    /// 有限の浮動小数点数から `JsonNumber` を生成します（`NaN` / `Infinity` は `None`）。
    pub const fn from_f64(value: f64) -> Option<Self> {
        if value.is_finite() {
            Some(Self(NumberRepr::Float(value)))
        } else {
            None
        }
    }

    pub const fn is_u64(&self) -> bool {
        matches!(self.0, NumberRepr::PosInt(_))
    }

    pub const fn is_i64(&self) -> bool {
        match self.0 {
            NumberRepr::PosInt(u) => u <= i64::MAX as u64,
            NumberRepr::NegInt(_) => true,
            NumberRepr::Float(_) => false,
        }
    }

    pub const fn is_f64(&self) -> bool {
        matches!(self.0, NumberRepr::Float(_))
    }

    pub const fn as_u64(&self) -> Option<u64> {
        match self.0 {
            NumberRepr::PosInt(u) => Some(u),
            NumberRepr::NegInt(_) | NumberRepr::Float(_) => None,
        }
    }

    pub const fn as_i64(&self) -> Option<i64> {
        match self.0 {
            NumberRepr::PosInt(u) => {
                if u <= i64::MAX as u64 {
                    Some(u as i64)
                } else {
                    None
                }
            }
            NumberRepr::NegInt(i) => Some(i),
            NumberRepr::Float(_) => None,
        }
    }

    pub const fn as_f64(&self) -> f64 {
        match self.0 {
            NumberRepr::PosInt(u) => u as f64,
            NumberRepr::NegInt(i) => i as f64,
            NumberRepr::Float(f) => f,
        }
    }

    fn write_to_string(&self, out: &mut String) {
        match self.0 {
            NumberRepr::PosInt(u) => {
                let _ = write!(out, "{u}");
            }
            NumberRepr::NegInt(i) => {
                let _ = write!(out, "{i}");
            }
            NumberRepr::Float(v) => {
                let start = out.len();
                let _ = write!(out, "{v}");
                let written = &out[start..];
                if !written.contains('.') && !written.contains('e') && !written.contains('E') {
                    out.push_str(".0");
                }
            }
        }
    }
}

impl PartialEq for JsonNumber {
    fn eq(&self, other: &Self) -> bool {
        match (self.0, other.0) {
            (NumberRepr::PosInt(a), NumberRepr::PosInt(b)) => a == b,
            (NumberRepr::NegInt(a), NumberRepr::NegInt(b)) => a == b,
            (NumberRepr::Float(a), NumberRepr::Float(b)) => a == b,
            _ => false,
        }
    }
}

impl fmt::Display for JsonNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = String::new();
        self.write_to_string(&mut s);
        f.write_str(&s)
    }
}

/// 挿入順序を保持する JSON オブジェクト（.NET の `System.Text.Json.Nodes.JsonObject` に相当）
#[derive(Clone, Debug, Default)]
pub struct JsonObject {
    entries: Vec<(String, JsonValue)>,
}

impl JsonObject {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn count(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// プロパティを追加または上書きします（既存キーがある場合は位置を維持して値を更新します）。
    pub fn insert(
        &mut self,
        key: impl Into<String>,
        value: impl Into<JsonValue>,
    ) -> Option<JsonValue> {
        let key_str = key.into();
        let json_val = value.into();
        if let Some((_, existing)) = self.entries.iter_mut().find(|(k, _)| *k == key_str) {
            Some(core::mem::replace(existing, json_val))
        } else {
            self.entries.push((key_str, json_val));
            None
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// ASCII 大文字小文字を区別せずにプロパティを検索します。
    pub fn get_ignore_case(&self, key: &str) -> Option<&JsonValue> {
        self.entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut JsonValue> {
        self.entries
            .iter_mut()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    pub fn remove(&mut self, key: &str) -> Option<JsonValue> {
        let pos = self.entries.iter().position(|(k, _)| k == key)?;
        Some(self.entries.remove(pos).1)
    }

    pub fn iter(&self) -> core::slice::Iter<'_, (String, JsonValue)> {
        self.entries.iter()
    }

    pub fn iter_mut(&mut self) -> core::slice::IterMut<'_, (String, JsonValue)> {
        self.entries.iter_mut()
    }
}

impl PartialEq for JsonObject {
    fn eq(&self, other: &Self) -> bool {
        if self.entries.len() != other.entries.len() {
            return false;
        }
        self.entries
            .iter()
            .all(|(k, v)| other.get(k).is_some_and(|ov| v == ov))
    }
}

impl Index<&str> for JsonObject {
    type Output = JsonValue;

    fn index(&self, key: &str) -> &Self::Output {
        self.get(key).unwrap_or(&NULL_VALUE)
    }
}

impl<'a> IntoIterator for &'a JsonObject {
    type Item = &'a (String, JsonValue);
    type IntoIter = core::slice::Iter<'a, (String, JsonValue)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

impl IntoIterator for JsonObject {
    type Item = (String, JsonValue);
    type IntoIter = alloc::vec::IntoIter<(String, JsonValue)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

/// 動的な JSON ドキュメント値（.NET の `JsonElement` / `JsonNode` を値型判別共用体へ統合）
#[derive(Clone, Debug, Default, PartialEq)]
pub enum JsonValue {
    #[default]
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(String),
    Array(Vec<JsonValue>),
    Object(JsonObject),
}

impl JsonValue {
    /// RFC 8259 準拠で JSON 文字列を解析します。
    pub fn parse(json: &str) -> JsonResult<Self> {
        Self::parse_with_options(json, &JsonOptions::new())
    }

    /// オプションを指定して JSON 文字列を解析します。
    pub fn parse_with_options(json: &str, options: &JsonOptions) -> JsonResult<Self> {
        Parser::new(json, options).parse_root()
    }

    /// UTF-8 バイト列から JSON を解析します。
    pub fn parse_bytes(utf8_json: &[u8]) -> JsonResult<Self> {
        let text = core::str::from_utf8(utf8_json)
            .map_err(|_| JsonError::semantic(JsonErrorKind::InvalidUtf8))?;
        Self::parse(text)
    }

    pub const fn kind(&self) -> JsonValueKind {
        match self {
            Self::Null => JsonValueKind::Null,
            Self::Bool(_) => JsonValueKind::Bool,
            Self::Number(_) => JsonValueKind::Number,
            Self::String(_) => JsonValueKind::String,
            Self::Array(_) => JsonValueKind::Array,
            Self::Object(_) => JsonValueKind::Object,
        }
    }

    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub const fn is_bool(&self) -> bool {
        matches!(self, Self::Bool(_))
    }

    pub const fn is_number(&self) -> bool {
        matches!(self, Self::Number(_))
    }

    pub const fn is_string(&self) -> bool {
        matches!(self, Self::String(_))
    }

    pub const fn is_array(&self) -> bool {
        matches!(self, Self::Array(_))
    }

    pub const fn is_object(&self) -> bool {
        matches!(self, Self::Object(_))
    }

    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub const fn as_number(&self) -> Option<&JsonNumber> {
        match self {
            Self::Number(n) => Some(n),
            _ => None,
        }
    }

    pub const fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(n) => n.as_i64(),
            _ => None,
        }
    }

    pub const fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) => n.as_u64(),
            _ => None,
        }
    }

    pub const fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(n.as_f64()),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    pub fn as_array_mut(&mut self) -> Option<&mut Vec<JsonValue>> {
        match self {
            Self::Array(arr) => Some(arr),
            _ => None,
        }
    }

    pub const fn as_object(&self) -> Option<&JsonObject> {
        match self {
            Self::Object(obj) => Some(obj),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut JsonObject> {
        match self {
            Self::Object(obj) => Some(obj),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }

    pub fn get_index(&self, index: usize) -> Option<&JsonValue> {
        self.as_array()?.get(index)
    }

    /// 最小サイズ（改行・空白なし）の JSON 文字列へ変換します。
    pub fn to_json_string(&self) -> String {
        let mut writer = JsonWriter::new(false);
        let _ = self.serialize_json(&mut writer);
        writer.into_string()
    }

    /// 2スペースインデント付きの整形済み JSON 文字列へ変換します。
    pub fn to_string_pretty(&self) -> String {
        let mut writer = JsonWriter::new(true);
        let _ = self.serialize_json(&mut writer);
        writer.into_string()
    }
}

impl Index<&str> for JsonValue {
    type Output = JsonValue;

    /// オブジェクトのプロパティを参照します（存在しない場合やオブジェクト以外は `&JsonValue::Null` を返します）。
    fn index(&self, key: &str) -> &Self::Output {
        self.get(key).unwrap_or(&NULL_VALUE)
    }
}

impl Index<usize> for JsonValue {
    type Output = JsonValue;

    /// 配列の要素を参照します（範囲外や配列以外は `&JsonValue::Null` を返します）。
    fn index(&self, index: usize) -> &Self::Output {
        self.get_index(index).unwrap_or(&NULL_VALUE)
    }
}

impl fmt::Display for JsonValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_json_string())
    }
}

impl From<bool> for JsonValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

macro_rules! impl_from_signed {
    ($($ty:ty),* $(,)?) => {
        $(
            impl From<$ty> for JsonValue {
                fn from(value: $ty) -> Self {
                    Self::Number(JsonNumber::from_i64(value as i64))
                }
            }
        )*
    };
}

macro_rules! impl_from_unsigned {
    ($($ty:ty),* $(,)?) => {
        $(
            impl From<$ty> for JsonValue {
                fn from(value: $ty) -> Self {
                    Self::Number(JsonNumber::from_u64(value as u64))
                }
            }
        )*
    };
}

impl_from_signed!(i8, i16, i32, i64, isize);
impl_from_unsigned!(u8, u16, u32, u64, usize);

impl From<f32> for JsonValue {
    fn from(value: f32) -> Self {
        match JsonNumber::from_f64(value as f64) {
            Some(n) => Self::Number(n),
            None => Self::Null,
        }
    }
}

impl From<f64> for JsonValue {
    fn from(value: f64) -> Self {
        match JsonNumber::from_f64(value) {
            Some(n) => Self::Number(n),
            None => Self::Null,
        }
    }
}

impl From<JsonNumber> for JsonValue {
    fn from(value: JsonNumber) -> Self {
        Self::Number(value)
    }
}

impl From<String> for JsonValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<&str> for JsonValue {
    fn from(value: &str) -> Self {
        Self::String(String::from(value))
    }
}

impl From<JsonObject> for JsonValue {
    fn from(value: JsonObject) -> Self {
        Self::Object(value)
    }
}

impl From<Guid> for JsonValue {
    fn from(value: Guid) -> Self {
        let mut s = String::with_capacity(36);
        let _ = write!(s, "{value}");
        Self::String(s)
    }
}

impl From<UtcDateTime> for JsonValue {
    fn from(value: UtcDateTime) -> Self {
        Self::String(value.to_iso8601())
    }
}

impl<T: Into<JsonValue>> From<Vec<T>> for JsonValue {
    fn from(value: Vec<T>) -> Self {
        Self::Array(value.into_iter().map(Into::into).collect())
    }
}

impl<T: Into<JsonValue>> From<Option<T>> for JsonValue {
    fn from(value: Option<T>) -> Self {
        match value {
            Some(v) => v.into(),
            None => Self::Null,
        }
    }
}

// ============================================================================
// JsonWriter（.NET の Utf8JsonWriter に相当する直接書き出しライター）
// ============================================================================

#[derive(Clone, Copy)]
struct WriterScope {
    has_elements: bool,
}

/// 中間 DOM を経由せず UTF-8 JSON テキストを直接構築するライター
pub struct JsonWriter {
    buf: String,
    pretty: bool,
    stack: Vec<WriterScope>,
}

impl JsonWriter {
    pub fn new(pretty: bool) -> Self {
        Self {
            buf: String::with_capacity(128),
            pretty,
            stack: Vec::new(),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.buf
    }

    pub fn into_string(self) -> String {
        self.buf
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf.into_bytes()
    }

    pub fn write_null(&mut self) {
        self.buf.push_str("null");
    }

    pub fn write_bool(&mut self, value: bool) {
        self.buf.push_str(if value { "true" } else { "false" });
    }

    pub fn write_u64(&mut self, value: u64) {
        let _ = write!(self.buf, "{value}");
    }

    pub fn write_i64(&mut self, value: i64) {
        let _ = write!(self.buf, "{value}");
    }

    pub fn write_f64(&mut self, value: f64) -> JsonResult<()> {
        let num = JsonNumber::from_f64(value)
            .ok_or_else(|| JsonError::semantic(JsonErrorKind::NonFiniteNumber))?;
        num.write_to_string(&mut self.buf);
        Ok(())
    }

    pub fn write_number(&mut self, value: &JsonNumber) {
        value.write_to_string(&mut self.buf);
    }

    pub fn write_str(&mut self, value: &str) {
        self.buf.push('"');
        let bytes = value.as_bytes();
        let mut chunk_start = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            let escaped = match b {
                b'"' => "\\\"",
                b'\\' => "\\\\",
                0x08 => "\\b",
                0x0C => "\\f",
                b'\n' => "\\n",
                b'\r' => "\\r",
                b'\t' => "\\t",
                0x00..=0x1F => {
                    if chunk_start < i {
                        self.buf.push_str(&value[chunk_start..i]);
                    }
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    self.buf.push_str("\\u00");
                    self.buf.push(HEX[(b >> 4) as usize] as char);
                    self.buf.push(HEX[(b & 0x0F) as usize] as char);
                    chunk_start = i + 1;
                    continue;
                }
                _ => continue,
            };
            if chunk_start < i {
                self.buf.push_str(&value[chunk_start..i]);
            }
            self.buf.push_str(escaped);
            chunk_start = i + 1;
        }
        if chunk_start < bytes.len() {
            self.buf.push_str(&value[chunk_start..]);
        }
        self.buf.push('"');
    }

    pub fn begin_array(&mut self) {
        self.buf.push('[');
        self.stack.push(WriterScope {
            has_elements: false,
        });
    }

    pub fn write_array_element<T: JsonSerialize + ?Sized>(&mut self, value: &T) -> JsonResult<()> {
        if let Some(scope) = self.stack.last_mut() {
            if scope.has_elements {
                self.buf.push(',');
            } else {
                scope.has_elements = true;
            }
        }
        if self.pretty {
            self.buf.push('\n');
            self.write_indent(self.stack.len());
        }
        value.serialize_json(self)
    }

    pub fn end_array(&mut self) {
        let had_elements = self.stack.pop().is_some_and(|s| s.has_elements);
        if self.pretty && had_elements {
            self.buf.push('\n');
            self.write_indent(self.stack.len());
        }
        self.buf.push(']');
    }

    pub fn begin_object(&mut self) {
        self.buf.push('{');
        self.stack.push(WriterScope {
            has_elements: false,
        });
    }

    pub fn write_object_field<T: JsonSerialize + ?Sized>(
        &mut self,
        key: &str,
        value: &T,
    ) -> JsonResult<()> {
        if let Some(scope) = self.stack.last_mut() {
            if scope.has_elements {
                self.buf.push(',');
            } else {
                scope.has_elements = true;
            }
        }
        if self.pretty {
            self.buf.push('\n');
            self.write_indent(self.stack.len());
        }
        self.write_str(key);
        if self.pretty {
            self.buf.push_str(": ");
        } else {
            self.buf.push(':');
        }
        value.serialize_json(self)
    }

    pub fn end_object(&mut self) {
        let had_elements = self.stack.pop().is_some_and(|s| s.has_elements);
        if self.pretty && had_elements {
            self.buf.push('\n');
            self.write_indent(self.stack.len());
        }
        self.buf.push('}');
    }

    fn write_indent(&mut self, depth: usize) {
        for _ in 0..depth {
            self.buf.push_str("  ");
        }
    }
}

// ============================================================================
// JsonSerialize / JsonDeserialize / JsonSerializer
// ============================================================================

/// 型を JSON として書き出すトレイト
pub trait JsonSerialize {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()>;

    fn to_json_value(&self) -> JsonResult<JsonValue> {
        let s = JsonSerializer::serialize(self)?;
        JsonValue::parse(&s)
    }
}

/// JSON から型を復元するトレイト
pub trait JsonDeserialize: Sized {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self>;

    /// オブジェクトのプロパティが省略されていた場合の既定値（`Option<T>` では `Some(None)`）
    fn missing_field_value() -> Option<Self> {
        None
    }
}

/// オブジェクトから指定フィールドを抽出・変換するヘルパー（`impl_json_struct!` マクロ内部でも使用）
pub fn extract_object_field<T: JsonDeserialize>(
    obj: &JsonObject,
    field: &'static str,
) -> JsonResult<T> {
    match obj.get(field) {
        Some(val) => T::from_json_value(val),
        None => T::missing_field_value().ok_or_else(|| JsonError::missing_field(field)),
    }
}

/// JSON のシリアライズ・デシリアライズ統括エントリ（.NET の `System.Text.Json.JsonSerializer` に相当）
pub struct JsonSerializer;

impl JsonSerializer {
    pub fn serialize<T: JsonSerialize + ?Sized>(value: &T) -> JsonResult<String> {
        Self::serialize_with_options(value, &JsonOptions::new())
    }

    pub fn serialize_pretty<T: JsonSerialize + ?Sized>(value: &T) -> JsonResult<String> {
        Self::serialize_with_options(value, &JsonOptions::pretty())
    }

    pub fn serialize_with_options<T: JsonSerialize + ?Sized>(
        value: &T,
        options: &JsonOptions,
    ) -> JsonResult<String> {
        let mut writer = JsonWriter::new(options.write_indented);
        value.serialize_json(&mut writer)?;
        Ok(writer.into_string())
    }

    pub fn serialize_to_vec<T: JsonSerialize + ?Sized>(value: &T) -> JsonResult<Vec<u8>> {
        let mut writer = JsonWriter::new(false);
        value.serialize_json(&mut writer)?;
        Ok(writer.into_bytes())
    }

    pub fn serialize_to_writer<T: JsonSerialize + ?Sized, W: Write>(
        out: &mut W,
        value: &T,
    ) -> JsonResult<()> {
        let bytes = Self::serialize_to_vec(value)?;
        out.write_all(&bytes)?;
        out.flush()?;
        Ok(())
    }

    pub fn deserialize<T: JsonDeserialize>(json: &str) -> JsonResult<T> {
        Self::deserialize_with_options(json, &JsonOptions::new())
    }

    pub fn deserialize_with_options<T: JsonDeserialize>(
        json: &str,
        options: &JsonOptions,
    ) -> JsonResult<T> {
        let value = JsonValue::parse_with_options(json, options)?;
        T::from_json_value(&value)
    }

    pub fn deserialize_bytes<T: JsonDeserialize>(utf8_json: &[u8]) -> JsonResult<T> {
        let value = JsonValue::parse_bytes(utf8_json)?;
        T::from_json_value(&value)
    }

    pub fn deserialize_from_reader<T: JsonDeserialize, R: Read>(reader: &mut R) -> JsonResult<T> {
        let mut text = String::new();
        reader.read_to_string(&mut text)?;
        Self::deserialize(&text)
    }
}

// --- 標準型への JsonSerialize / JsonDeserialize 実装 ---

impl<T: JsonSerialize + ?Sized> JsonSerialize for &T {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        (**self).serialize_json(writer)
    }
}

impl<T: JsonSerialize + ?Sized> JsonSerialize for Box<T> {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        (**self).serialize_json(writer)
    }
}

impl<T: JsonDeserialize> JsonDeserialize for Box<T> {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        Ok(Box::new(T::from_json_value(value)?))
    }
}

impl<T: JsonSerialize + ?Sized> JsonSerialize for Arc<T> {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        (**self).serialize_json(writer)
    }
}

impl<T: JsonDeserialize> JsonDeserialize for Arc<T> {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        Ok(Arc::new(T::from_json_value(value)?))
    }
}

impl JsonSerialize for JsonValue {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        match self {
            Self::Null => writer.write_null(),
            Self::Bool(b) => writer.write_bool(*b),
            Self::Number(n) => writer.write_number(n),
            Self::String(s) => writer.write_str(s),
            Self::Array(items) => {
                writer.begin_array();
                for item in items {
                    writer.write_array_element(item)?;
                }
                writer.end_array();
            }
            Self::Object(obj) => obj.serialize_json(writer)?,
        }
        Ok(())
    }

    fn to_json_value(&self) -> JsonResult<JsonValue> {
        Ok(self.clone())
    }
}

impl JsonDeserialize for JsonValue {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        Ok(value.clone())
    }
}

impl JsonSerialize for JsonObject {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.begin_object();
        for (k, v) in &self.entries {
            writer.write_object_field(k, v)?;
        }
        writer.end_object();
        Ok(())
    }
}

impl JsonDeserialize for JsonObject {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        value
            .as_object()
            .cloned()
            .ok_or_else(|| JsonError::type_mismatch("object"))
    }
}

impl JsonSerialize for JsonNumber {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.write_number(self);
        Ok(())
    }
}

impl JsonDeserialize for JsonNumber {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        value
            .as_number()
            .copied()
            .ok_or_else(|| JsonError::type_mismatch("number"))
    }
}

impl JsonSerialize for bool {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.write_bool(*self);
        Ok(())
    }
}

impl JsonDeserialize for bool {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        value
            .as_bool()
            .ok_or_else(|| JsonError::type_mismatch("bool"))
    }
}

macro_rules! impl_json_signed {
    ($($ty:ty),* $(,)?) => {
        $(
            impl JsonSerialize for $ty {
                fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
                    writer.write_i64(*self as i64);
                    Ok(())
                }
            }

            impl JsonDeserialize for $ty {
                fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
                    let n = value
                        .as_i64()
                        .ok_or_else(|| JsonError::type_mismatch(stringify!($ty)))?;
                    <$ty>::try_from(n)
                        .map_err(|_| JsonError::invalid_value("符号付き整数の表現範囲外です"))
                }
            }
        )*
    };
}

macro_rules! impl_json_unsigned {
    ($($ty:ty),* $(,)?) => {
        $(
            impl JsonSerialize for $ty {
                fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
                    writer.write_u64(*self as u64);
                    Ok(())
                }
            }

            impl JsonDeserialize for $ty {
                fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
                    let n = value
                        .as_u64()
                        .ok_or_else(|| JsonError::type_mismatch(stringify!($ty)))?;
                    <$ty>::try_from(n)
                        .map_err(|_| JsonError::invalid_value("符号なし整数の表現範囲外です"))
                }
            }
        )*
    };
}

impl_json_signed!(i8, i16, i32, i64, isize);
impl_json_unsigned!(u8, u16, u32, u64, usize);

impl JsonSerialize for f32 {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.write_f64(*self as f64)
    }
}

impl JsonDeserialize for f32 {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let n = value
            .as_f64()
            .ok_or_else(|| JsonError::type_mismatch("f32"))?;
        let cast = n as f32;
        if cast.is_finite() {
            Ok(cast)
        } else {
            Err(JsonError::invalid_value("f32 の表現範囲を超えています"))
        }
    }
}

impl JsonSerialize for f64 {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.write_f64(*self)
    }
}

impl JsonDeserialize for f64 {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        value
            .as_f64()
            .ok_or_else(|| JsonError::type_mismatch("f64"))
    }
}

impl JsonSerialize for str {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.write_str(self);
        Ok(())
    }
}

impl JsonSerialize for String {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.write_str(self);
        Ok(())
    }
}

impl JsonDeserialize for String {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        value
            .as_str()
            .map(String::from)
            .ok_or_else(|| JsonError::type_mismatch("string"))
    }
}

impl JsonSerialize for char {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        let mut buf = [0u8; 4];
        writer.write_str(self.encode_utf8(&mut buf));
        Ok(())
    }
}

impl JsonDeserialize for char {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let s = value
            .as_str()
            .ok_or_else(|| JsonError::type_mismatch("char"))?;
        let mut chars = s.chars();
        let ch = chars
            .next()
            .ok_or_else(|| JsonError::invalid_value("空文字列は char に変換できません"))?;
        if chars.next().is_some() {
            return Err(JsonError::invalid_value(
                "2文字以上の文字列は char に変換できません",
            ));
        }
        Ok(ch)
    }
}

impl JsonSerialize for Guid {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        let mut s = String::with_capacity(36);
        let _ = write!(s, "{self}");
        writer.write_str(&s);
        Ok(())
    }
}

impl JsonDeserialize for Guid {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let s = value
            .as_str()
            .ok_or_else(|| JsonError::type_mismatch("Guid string"))?;
        Guid::try_parse(s).ok_or_else(|| JsonError::invalid_value("Guid の形式が不正です"))
    }
}

impl JsonSerialize for UtcDateTime {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.write_str(&self.to_iso8601());
        Ok(())
    }
}

impl JsonDeserialize for UtcDateTime {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let s = value
            .as_str()
            .ok_or_else(|| JsonError::type_mismatch("ISO 8601 UTC string"))?;
        UtcDateTime::parse_iso8601(s)
            .ok_or_else(|| JsonError::invalid_value("UtcDateTime (ISO 8601) の形式が不正です"))
    }
}

impl<T: JsonSerialize> JsonSerialize for Option<T> {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        match self {
            Some(v) => v.serialize_json(writer),
            None => {
                writer.write_null();
                Ok(())
            }
        }
    }
}

impl<T: JsonDeserialize> JsonDeserialize for Option<T> {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        if value.is_null() {
            Ok(None)
        } else {
            T::from_json_value(value).map(Some)
        }
    }

    fn missing_field_value() -> Option<Self> {
        Some(None)
    }
}

impl<T: JsonSerialize> JsonSerialize for [T] {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.begin_array();
        for item in self {
            writer.write_array_element(item)?;
        }
        writer.end_array();
        Ok(())
    }
}

impl<T: JsonSerialize, const N: usize> JsonSerialize for [T; N] {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        self.as_slice().serialize_json(writer)
    }
}

impl<T: JsonSerialize> JsonSerialize for Vec<T> {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        self.as_slice().serialize_json(writer)
    }
}

impl<T: JsonDeserialize> JsonDeserialize for Vec<T> {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let arr = value
            .as_array()
            .ok_or_else(|| JsonError::type_mismatch("array"))?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(T::from_json_value(item)?);
        }
        Ok(out)
    }
}

impl<T: JsonSerialize> JsonSerialize for VecDeque<T> {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.begin_array();
        for item in self {
            writer.write_array_element(item)?;
        }
        writer.end_array();
        Ok(())
    }
}

impl<T: JsonDeserialize> JsonDeserialize for VecDeque<T> {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let arr = value
            .as_array()
            .ok_or_else(|| JsonError::type_mismatch("array"))?;
        let mut out = VecDeque::with_capacity(arr.len());
        for item in arr {
            out.push_back(T::from_json_value(item)?);
        }
        Ok(out)
    }
}

impl<T: JsonSerialize> JsonSerialize for HashSet<T> {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.begin_array();
        for item in self.iter() {
            writer.write_array_element(item)?;
        }
        writer.end_array();
        Ok(())
    }
}

impl<T: JsonDeserialize + Eq + core::hash::Hash> JsonDeserialize for HashSet<T> {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let arr = value
            .as_array()
            .ok_or_else(|| JsonError::type_mismatch("array"))?;
        let mut out = HashSet::with_capacity(arr.len());
        for item in arr {
            out.insert(T::from_json_value(item)?);
        }
        Ok(out)
    }
}

impl<T: JsonSerialize> JsonSerialize for BTreeSet<T> {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.begin_array();
        for item in self {
            writer.write_array_element(item)?;
        }
        writer.end_array();
        Ok(())
    }
}

impl<T: JsonDeserialize + Ord> JsonDeserialize for BTreeSet<T> {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let arr = value
            .as_array()
            .ok_or_else(|| JsonError::type_mismatch("array"))?;
        let mut out = BTreeSet::new();
        for item in arr {
            out.insert(T::from_json_value(item)?);
        }
        Ok(out)
    }
}

impl<V: JsonSerialize> JsonSerialize for Dictionary<String, V> {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.begin_object();
        for (k, v) in self.iter() {
            writer.write_object_field(k, v)?;
        }
        writer.end_object();
        Ok(())
    }
}

impl<V: JsonDeserialize> JsonDeserialize for Dictionary<String, V> {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| JsonError::type_mismatch("object"))?;
        let mut dict = Dictionary::with_capacity(obj.len());
        for (k, v) in obj.iter() {
            dict.insert(k.clone(), V::from_json_value(v)?);
        }
        Ok(dict)
    }
}

impl<V: JsonSerialize> JsonSerialize for BTreeMap<String, V> {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.begin_object();
        for (k, v) in self {
            writer.write_object_field(k, v)?;
        }
        writer.end_object();
        Ok(())
    }
}

impl<V: JsonDeserialize> JsonDeserialize for BTreeMap<String, V> {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| JsonError::type_mismatch("object"))?;
        let mut map = BTreeMap::new();
        for (k, v) in obj.iter() {
            map.insert(k.clone(), V::from_json_value(v)?);
        }
        Ok(map)
    }
}

// ============================================================================
// RFC 8259 JSON パーサー実装
// ============================================================================

struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    options: &'a JsonOptions,
}

impl<'a> Parser<'a> {
    const fn new(input: &'a str, options: &'a JsonOptions) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
            options,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn error_at(&self, offset: usize, kind: JsonErrorKind) -> JsonError {
        let (line, column) = compute_line_col(self.bytes, offset);
        JsonError::new(kind, offset, line, column)
    }

    fn error(&self, kind: JsonErrorKind) -> JsonError {
        self.error_at(self.pos, kind)
    }

    fn unexpected_char(&self) -> JsonError {
        let ch = self.input[self.pos..].chars().next().unwrap_or('\0');
        self.error(JsonErrorKind::UnexpectedToken(ch))
    }

    fn parse_root(&mut self) -> JsonResult<JsonValue> {
        self.skip_trivia()?;
        let root = self.parse_value(0)?;
        self.skip_trivia()?;
        if self.pos < self.bytes.len() {
            return Err(self.error(JsonErrorKind::TrailingCharacters));
        }
        Ok(root)
    }

    fn skip_trivia(&mut self) -> JsonResult<()> {
        loop {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                    self.pos += 1;
                } else {
                    break;
                }
            }

            if self.options.allow_comments
                && self.pos + 1 < self.bytes.len()
                && self.bytes[self.pos] == b'/'
            {
                let next = self.bytes[self.pos + 1];
                if next == b'/' {
                    self.pos += 2;
                    while let Some(b) = self.peek() {
                        self.pos += 1;
                        if b == b'\n' {
                            break;
                        }
                    }
                    continue;
                } else if next == b'*' {
                    let comment_start = self.pos;
                    self.pos += 2;
                    let mut closed = false;
                    while self.pos + 1 < self.bytes.len() {
                        if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                            self.pos += 2;
                            closed = true;
                            break;
                        }
                        self.pos += 1;
                    }
                    if !closed {
                        return Err(self.error_at(comment_start, JsonErrorKind::UnexpectedEof));
                    }
                    continue;
                }
            }

            return Ok(());
        }
    }

    fn parse_value(&mut self, depth: usize) -> JsonResult<JsonValue> {
        let Some(b) = self.peek() else {
            return Err(self.error(JsonErrorKind::UnexpectedEof));
        };
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(self.unexpected_char()),
        }
    }

    fn parse_literal(&mut self, literal: &[u8], value: JsonValue) -> JsonResult<JsonValue> {
        let rem = &self.bytes[self.pos..];
        if rem.len() < literal.len() {
            if literal.starts_with(rem) {
                return Err(self.error_at(self.bytes.len(), JsonErrorKind::UnexpectedEof));
            }
            return Err(self.unexpected_char());
        }
        if &rem[..literal.len()] == literal {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(self.unexpected_char())
        }
    }

    fn parse_string(&mut self) -> JsonResult<String> {
        self.pos += 1; // 先頭の '"' をスキップ
        let mut out = String::new();
        let mut chunk_start = self.pos;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                if out.is_empty() {
                    let slice = &self.input[chunk_start..self.pos];
                    self.pos += 1;
                    return Ok(String::from(slice));
                }
                if chunk_start < self.pos {
                    out.push_str(&self.input[chunk_start..self.pos]);
                }
                self.pos += 1;
                return Ok(out);
            } else if b == b'\\' {
                if chunk_start < self.pos {
                    out.push_str(&self.input[chunk_start..self.pos]);
                }
                let esc_start = self.pos;
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(self.error(JsonErrorKind::UnexpectedEof));
                };
                match esc {
                    b'"' => {
                        out.push('"');
                        self.pos += 1;
                    }
                    b'\\' => {
                        out.push('\\');
                        self.pos += 1;
                    }
                    b'/' => {
                        out.push('/');
                        self.pos += 1;
                    }
                    b'b' => {
                        out.push('\u{0008}');
                        self.pos += 1;
                    }
                    b'f' => {
                        out.push('\u{000C}');
                        self.pos += 1;
                    }
                    b'n' => {
                        out.push('\n');
                        self.pos += 1;
                    }
                    b'r' => {
                        out.push('\r');
                        self.pos += 1;
                    }
                    b't' => {
                        out.push('\t');
                        self.pos += 1;
                    }
                    b'u' => {
                        self.pos += 1;
                        let code = self.parse_hex4(esc_start)?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 6 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err(
                                    self.error_at(esc_start, JsonErrorKind::InvalidUnicodeEscape)
                                );
                            }
                            self.pos += 2;
                            let low = self.parse_hex4(esc_start)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(
                                    self.error_at(esc_start, JsonErrorKind::InvalidUnicodeEscape)
                                );
                            }
                            let scalar =
                                0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(scalar).ok_or_else(|| {
                                self.error_at(esc_start, JsonErrorKind::InvalidUnicodeEscape)
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(
                                self.error_at(esc_start, JsonErrorKind::InvalidUnicodeEscape)
                            );
                        } else {
                            let ch = char::from_u32(code as u32).ok_or_else(|| {
                                self.error_at(esc_start, JsonErrorKind::InvalidUnicodeEscape)
                            })?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.error_at(esc_start, JsonErrorKind::InvalidEscape)),
                }
                chunk_start = self.pos;
            } else if b < 0x20 {
                return Err(self.error(JsonErrorKind::UnexpectedControlChar));
            } else {
                self.pos += 1;
            }
        }

        Err(self.error(JsonErrorKind::UnexpectedEof))
    }

    fn parse_hex4(&mut self, esc_start: usize) -> JsonResult<u16> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.error_at(self.bytes.len(), JsonErrorKind::UnexpectedEof));
        }
        let mut val = 0u16;
        for i in 0..4 {
            let b = self.bytes[self.pos + i];
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(self.error_at(esc_start, JsonErrorKind::InvalidUnicodeEscape)),
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> JsonResult<JsonValue> {
        let start = self.pos;
        let mut is_float = false;

        let is_neg = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };

        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.error_at(start, JsonErrorKind::InvalidNumber));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            Some(_) => return Err(self.error_at(start, JsonErrorKind::InvalidNumber)),
            None => return Err(self.error(JsonErrorKind::UnexpectedEof)),
        }

        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error_at(start, JsonErrorKind::InvalidNumber));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error_at(start, JsonErrorKind::InvalidNumber));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let raw = &self.input[start..self.pos];
        if !is_float {
            if raw == "-0" {
                return Ok(JsonValue::Number(JsonNumber::from_u64(0)));
            }
            if is_neg {
                if let Ok(i) = raw.parse::<i64>() {
                    return Ok(JsonValue::Number(JsonNumber::from_i64(i)));
                }
            } else if let Ok(u) = raw.parse::<u64>() {
                return Ok(JsonValue::Number(JsonNumber::from_u64(u)));
            }
        }

        let f = raw
            .parse::<f64>()
            .map_err(|_| self.error_at(start, JsonErrorKind::InvalidNumber))?;
        let num = JsonNumber::from_f64(f)
            .ok_or_else(|| self.error_at(start, JsonErrorKind::NonFiniteNumber))?;
        Ok(JsonValue::Number(num))
    }

    fn parse_array(&mut self, depth: usize) -> JsonResult<JsonValue> {
        if depth >= self.options.max_depth {
            return Err(self.error(JsonErrorKind::MaxDepthExceeded));
        }
        self.pos += 1; // '['
        self.skip_trivia()?;
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(Vec::new()));
        }

        let mut items = Vec::new();
        loop {
            let val = self.parse_value(depth + 1)?;
            items.push(val);
            self.skip_trivia()?;

            match self.peek() {
                Some(b',') => {
                    let comma_pos = self.pos;
                    self.pos += 1;
                    self.skip_trivia()?;
                    if self.peek() == Some(b']') {
                        if self.options.allow_trailing_commas {
                            self.pos += 1;
                            return Ok(JsonValue::Array(items));
                        }
                        return Err(self.error_at(comma_pos, JsonErrorKind::TrailingComma));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                Some(_) => return Err(self.error(JsonErrorKind::ExpectedCommaOrEnd)),
                None => return Err(self.error(JsonErrorKind::UnexpectedEof)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> JsonResult<JsonValue> {
        if depth >= self.options.max_depth {
            return Err(self.error(JsonErrorKind::MaxDepthExceeded));
        }
        self.pos += 1; // '{'
        self.skip_trivia()?;
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(JsonObject::new()));
        }

        let mut obj = JsonObject::new();
        loop {
            match self.peek() {
                Some(b'"') => {}
                Some(_) => return Err(self.error(JsonErrorKind::ExpectedPropertyName)),
                None => return Err(self.error(JsonErrorKind::UnexpectedEof)),
            }
            let key = self.parse_string()?;
            self.skip_trivia()?;

            match self.peek() {
                Some(b':') => self.pos += 1,
                Some(_) => return Err(self.error(JsonErrorKind::ExpectedColon)),
                None => return Err(self.error(JsonErrorKind::UnexpectedEof)),
            }
            self.skip_trivia()?;

            let val = self.parse_value(depth + 1)?;
            obj.insert(key, val);
            self.skip_trivia()?;

            match self.peek() {
                Some(b',') => {
                    let comma_pos = self.pos;
                    self.pos += 1;
                    self.skip_trivia()?;
                    if self.peek() == Some(b'}') {
                        if self.options.allow_trailing_commas {
                            self.pos += 1;
                            return Ok(JsonValue::Object(obj));
                        }
                        return Err(self.error_at(comma_pos, JsonErrorKind::TrailingComma));
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(obj));
                }
                Some(_) => return Err(self.error(JsonErrorKind::ExpectedCommaOrEnd)),
                None => return Err(self.error(JsonErrorKind::UnexpectedEof)),
            }
        }
    }
}

fn compute_line_col(bytes: &[u8], offset: usize) -> (usize, usize) {
    let limit = offset.min(bytes.len());
    let mut line = 1usize;
    let mut col = 1usize;
    for &b in &bytes[..limit] {
        if b == b'\n' {
            line += 1;
            col = 1;
        } else if (b & 0xC0) != 0x80 {
            col += 1;
        }
    }
    (line, col)
}

// ============================================================================
// 宣言的マクロ（proc-macro 不要・高速ビルド維持）
// ============================================================================

/// JSON リテラル記法から `JsonValue` を構築するマクロ
#[macro_export]
macro_rules! json {
    (null) => {
        $crate::System::Text::Json::JsonValue::Null
    };
    ([]) => {
        $crate::System::Text::Json::JsonValue::Array($crate::__json_private::Vec::new())
    };
    ([ $($tt:tt)+ ]) => {{
        let mut vec = $crate::__json_private::Vec::new();
        $crate::json!(@array vec; $($tt)+);
        $crate::System::Text::Json::JsonValue::Array(vec)
    }};
    ({}) => {
        $crate::System::Text::Json::JsonValue::Object(
            $crate::System::Text::Json::JsonObject::new(),
        )
    };
    ({ $($tt:tt)+ }) => {{
        let mut obj = $crate::System::Text::Json::JsonObject::new();
        $crate::json!(@object obj; $($tt)+);
        $crate::System::Text::Json::JsonValue::Object(obj)
    }};
    ($other:expr) => {
        $crate::System::Text::Json::JsonValue::from($other)
    };

    (@array $vec:ident;) => {};
    (@array $vec:ident; null, $($rest:tt)*) => {
        $vec.push($crate::System::Text::Json::JsonValue::Null);
        $crate::json!(@array $vec; $($rest)*);
    };
    (@array $vec:ident; null) => {
        $vec.push($crate::System::Text::Json::JsonValue::Null);
    };
    (@array $vec:ident; [ $($inner:tt)* ], $($rest:tt)*) => {
        $vec.push($crate::json!([ $($inner)* ]));
        $crate::json!(@array $vec; $($rest)*);
    };
    (@array $vec:ident; [ $($inner:tt)* ]) => {
        $vec.push($crate::json!([ $($inner)* ]));
    };
    (@array $vec:ident; { $($inner:tt)* }, $($rest:tt)*) => {
        $vec.push($crate::json!({ $($inner)* }));
        $crate::json!(@array $vec; $($rest)*);
    };
    (@array $vec:ident; { $($inner:tt)* }) => {
        $vec.push($crate::json!({ $($inner)* }));
    };
    (@array $vec:ident; $elem:expr, $($rest:tt)*) => {
        $vec.push($crate::System::Text::Json::JsonValue::from($elem));
        $crate::json!(@array $vec; $($rest)*);
    };
    (@array $vec:ident; $elem:expr) => {
        $vec.push($crate::System::Text::Json::JsonValue::from($elem));
    };

    (@object $obj:ident;) => {};
    (@object $obj:ident; $key:tt : null, $($rest:tt)*) => {
        $obj.insert($key, $crate::System::Text::Json::JsonValue::Null);
        $crate::json!(@object $obj; $($rest)*);
    };
    (@object $obj:ident; $key:tt : null) => {
        $obj.insert($key, $crate::System::Text::Json::JsonValue::Null);
    };
    (@object $obj:ident; $key:tt : [ $($inner:tt)* ], $($rest:tt)*) => {
        $obj.insert($key, $crate::json!([ $($inner)* ]));
        $crate::json!(@object $obj; $($rest)*);
    };
    (@object $obj:ident; $key:tt : [ $($inner:tt)* ]) => {
        $obj.insert($key, $crate::json!([ $($inner)* ]));
    };
    (@object $obj:ident; $key:tt : { $($inner:tt)* }, $($rest:tt)*) => {
        $obj.insert($key, $crate::json!({ $($inner)* }));
        $crate::json!(@object $obj; $($rest)*);
    };
    (@object $obj:ident; $key:tt : { $($inner:tt)* }) => {
        $obj.insert($key, $crate::json!({ $($inner)* }));
    };
    (@object $obj:ident; $key:tt : $val:expr, $($rest:tt)*) => {
        $obj.insert($key, $crate::System::Text::Json::JsonValue::from($val));
        $crate::json!(@object $obj; $($rest)*);
    };
    (@object $obj:ident; $key:tt : $val:expr) => {
        $obj.insert($key, $crate::System::Text::Json::JsonValue::from($val));
    };
}

/// ユーザー定義構造体に `JsonSerialize` と `JsonDeserialize` を一括実装する軽量マクロ
///
/// `field => "wireName": Type` の形式で JSON 側のキー名マッピング（`[JsonPropertyName]` 相当）も指定できます。
#[macro_export]
macro_rules! impl_json_struct {
    ($ty:ty { $( $field:ident $(=> $wire_name:literal)? : $fty:ty ),* $(,)? }) => {
        impl $crate::System::Text::Json::JsonSerialize for $ty {
            fn serialize_json(
                &self,
                writer: &mut $crate::System::Text::Json::JsonWriter,
            ) -> $crate::System::Text::Json::JsonResult<()> {
                writer.begin_object();
                $(
                    writer.write_object_field(
                        $crate::impl_json_struct!(@key $field $(, $wire_name)?),
                        &self.$field,
                    )?;
                )*
                writer.end_object();
                ::core::result::Result::Ok(())
            }
        }

        impl $crate::System::Text::Json::JsonDeserialize for $ty {
            fn from_json_value(
                value: &$crate::System::Text::Json::JsonValue,
            ) -> $crate::System::Text::Json::JsonResult<Self> {
                let obj = value.as_object().ok_or_else(|| {
                    $crate::System::Text::Json::JsonError::type_mismatch("object")
                })?;
                let _ = obj;
                $(
                    let $field: $fty = $crate::System::Text::Json::extract_object_field(
                        obj,
                        $crate::impl_json_struct!(@key $field $(, $wire_name)?),
                    )?;
                )*
                ::core::result::Result::Ok(Self {
                    $( $field, )*
                })
            }
        }
    };
    (@key $field:ident) => {
        ::core::stringify!($field)
    };
    (@key $field:ident, $wire_name:literal) => {
        $wire_name
    };
}
