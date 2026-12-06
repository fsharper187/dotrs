use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};
use core::ops::Index;

use crate::guid::Guid;
use crate::time::UtcDateTime;

use super::error::{JsonError, JsonErrorKind, JsonOptions, JsonResult};
use super::parser::Parser;
use super::ser_de::JsonSerialize;
use super::writer::JsonWriter;

static NULL_VALUE: JsonValue = JsonValue::Null;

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

    pub(super) fn write_to_string(&self, out: &mut String) {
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
                if let Some(written) = out.get(start..)
                    && !written.contains('.')
                    && !written.contains('e')
                    && !written.contains('E')
                {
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
    pub(super) entries: Vec<(String, JsonValue)>,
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
