use alloc::string::String;
use alloc::vec::Vec;
use dotrs_core::System::{DateOnly, JstDateTime, OffsetDateTime, TimeOnly, UtcDateTime};

use crate::datetime::TomlDateTime;
use crate::table::TomlTable;

/// TOML 値の種類識別子
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TomlValueKind {
    String,
    Integer,
    Float,
    Boolean,
    DateTime,
    Array,
    Table,
}

impl TomlValueKind {
    /// 種別の日本語名を返します。
    pub const fn as_jp(self) -> &'static str {
        match self {
            Self::String => "文字列",
            Self::Integer => "整数",
            Self::Float => "浮動小数点",
            Self::Boolean => "真偽値",
            Self::DateTime => "日時",
            Self::Array => "配列",
            Self::Table => "テーブル",
        }
    }
}

/// 第 1 層 TOML 値モデル（7 種）
#[derive(Clone, Debug, PartialEq)]
pub enum TomlValue {
    String(String),
    Integer(i64),
    Float(f64),
    Boolean(bool),
    DateTime(TomlDateTime),
    Array(Vec<TomlValue>),
    Table(TomlTable),
}

impl TomlValue {
    /// 値の種類を返します。
    pub const fn kind(&self) -> TomlValueKind {
        match self {
            Self::String(_) => TomlValueKind::String,
            Self::Integer(_) => TomlValueKind::Integer,
            Self::Float(_) => TomlValueKind::Float,
            Self::Boolean(_) => TomlValueKind::Boolean,
            Self::DateTime(_) => TomlValueKind::DateTime,
            Self::Array(_) => TomlValueKind::Array,
            Self::Table(_) => TomlValueKind::Table,
        }
    }

    /// 構造的等価比較を行います。
    ///
    /// - `Float` 同士では `NaN` と `NaN` を `true` として扱います（`+0.0` と `-0.0` も `true`）。
    /// - `Integer(1)` と `Float(1.0)` は別型のため `false` を返します。
    /// - `Table` はキー順序に依存しないキー集合＋各値の `structural_eq` で比較します。
    pub fn structural_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::String(a), Self::String(b)) => a == b,
            (Self::Integer(a), Self::Integer(b)) => a == b,
            (Self::Float(a), Self::Float(b)) => {
                if a.is_nan() && b.is_nan() {
                    true
                } else {
                    a == b
                }
            }
            (Self::Boolean(a), Self::Boolean(b)) => a == b,
            (Self::DateTime(a), Self::DateTime(b)) => a == b,
            (Self::Array(a), Self::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.structural_eq(y))
            }
            (Self::Table(a), Self::Table(b)) => a.structural_eq(b),
            _ => false,
        }
    }

    /// 文字列参照として取得します。
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// 整数値として取得します。
    pub const fn as_integer(&self) -> Option<i64> {
        match self {
            Self::Integer(v) => Some(*v),
            _ => None,
        }
    }

    /// 浮動小数点値として取得します。
    pub const fn as_float(&self) -> Option<f64> {
        match self {
            Self::Float(v) => Some(*v),
            _ => None,
        }
    }

    /// 真偽値として取得します。
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Boolean(v) => Some(*v),
            _ => None,
        }
    }

    /// 日時参照として取得します。
    pub const fn as_datetime(&self) -> Option<&TomlDateTime> {
        match self {
            Self::DateTime(dt) => Some(dt),
            _ => None,
        }
    }

    /// 配列参照として取得します。
    pub fn as_array(&self) -> Option<&[TomlValue]> {
        match self {
            Self::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    /// 配列の可変参照として取得します。
    pub fn as_array_mut(&mut self) -> Option<&mut Vec<TomlValue>> {
        match self {
            Self::Array(arr) => Some(arr),
            _ => None,
        }
    }

    /// テーブル参照として取得します。
    pub const fn as_table(&self) -> Option<&TomlTable> {
        match self {
            Self::Table(t) => Some(t),
            _ => None,
        }
    }

    /// テーブルの可変参照として取得します。
    pub fn as_table_mut(&mut self) -> Option<&mut TomlTable> {
        match self {
            Self::Table(t) => Some(t),
            _ => None,
        }
    }

    /// `String` 値かを判定します。
    pub const fn is_str(&self) -> bool {
        matches!(self, Self::String(_))
    }

    /// `Integer` 値かを判定します。
    pub const fn is_integer(&self) -> bool {
        matches!(self, Self::Integer(_))
    }

    /// `Float` 値かを判定します。
    pub const fn is_float(&self) -> bool {
        matches!(self, Self::Float(_))
    }

    /// `Boolean` 値かを判定します。
    pub const fn is_bool(&self) -> bool {
        matches!(self, Self::Boolean(_))
    }

    /// `DateTime` 値かを判定します。
    pub const fn is_datetime(&self) -> bool {
        matches!(self, Self::DateTime(_))
    }

    /// `Array` 値かを判定します。
    pub const fn is_array(&self) -> bool {
        matches!(self, Self::Array(_))
    }

    /// `Table` 値かを判定します。
    pub const fn is_table(&self) -> bool {
        matches!(self, Self::Table(_))
    }

    /// テーブル値の場合に子キーを参照します。
    pub fn get(&self, key: &str) -> Option<&TomlValue> {
        self.as_table().and_then(|t| t.get(key))
    }

    /// テーブル値の場合にドットパスで参照します。
    pub fn get_path(&self, dotted_path: &str) -> Option<&TomlValue> {
        self.as_table().and_then(|t| t.get_path(dotted_path))
    }
}

impl From<bool> for TomlValue {
    fn from(v: bool) -> Self {
        Self::Boolean(v)
    }
}

impl From<i8> for TomlValue {
    fn from(v: i8) -> Self {
        Self::Integer(v as i64)
    }
}

impl From<i16> for TomlValue {
    fn from(v: i16) -> Self {
        Self::Integer(v as i64)
    }
}

impl From<i32> for TomlValue {
    fn from(v: i32) -> Self {
        Self::Integer(v as i64)
    }
}

impl From<i64> for TomlValue {
    fn from(v: i64) -> Self {
        Self::Integer(v)
    }
}

impl From<u8> for TomlValue {
    fn from(v: u8) -> Self {
        Self::Integer(v as i64)
    }
}

impl From<u16> for TomlValue {
    fn from(v: u16) -> Self {
        Self::Integer(v as i64)
    }
}

impl From<u32> for TomlValue {
    fn from(v: u32) -> Self {
        Self::Integer(v as i64)
    }
}

impl From<f32> for TomlValue {
    fn from(v: f32) -> Self {
        Self::Float(v as f64)
    }
}

impl From<f64> for TomlValue {
    fn from(v: f64) -> Self {
        Self::Float(v)
    }
}

impl From<&str> for TomlValue {
    fn from(v: &str) -> Self {
        Self::String(String::from(v))
    }
}

impl From<String> for TomlValue {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

impl From<TomlDateTime> for TomlValue {
    fn from(v: TomlDateTime) -> Self {
        Self::DateTime(v)
    }
}

impl From<OffsetDateTime> for TomlValue {
    fn from(v: OffsetDateTime) -> Self {
        Self::DateTime(TomlDateTime::from(v))
    }
}

impl From<UtcDateTime> for TomlValue {
    fn from(v: UtcDateTime) -> Self {
        Self::DateTime(TomlDateTime::from(v))
    }
}

impl From<JstDateTime> for TomlValue {
    fn from(v: JstDateTime) -> Self {
        Self::DateTime(TomlDateTime::from(v))
    }
}

impl From<DateOnly> for TomlValue {
    fn from(v: DateOnly) -> Self {
        Self::DateTime(TomlDateTime::from(v))
    }
}

impl From<TimeOnly> for TomlValue {
    fn from(v: TimeOnly) -> Self {
        Self::DateTime(TomlDateTime::from(v))
    }
}

impl From<TomlTable> for TomlValue {
    fn from(v: TomlTable) -> Self {
        Self::Table(v)
    }
}

impl From<Vec<TomlValue>> for TomlValue {
    fn from(v: Vec<TomlValue>) -> Self {
        Self::Array(v)
    }
}
