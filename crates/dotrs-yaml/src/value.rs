use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_core::System::{DateOnly, JstDateTime, OffsetDateTime, TimeOnly, UtcDateTime};

use crate::datetime::YamlDateTime;
use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::mapping::YamlMapping;

/// タグ付きカスタム YAML 値
#[derive(Clone, Debug)]
pub struct YamlTagged {
    pub tag: String,
    pub value: YamlValue,
}

impl YamlTagged {
    /// 新しいタグ付き値を生成します。
    pub fn new(tag: impl Into<String>, value: YamlValue) -> Self {
        Self {
            tag: tag.into(),
            value,
        }
    }
}

/// YAML 値の種類識別子
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum YamlValueKind {
    Null,
    Boolean,
    Integer,
    UnsignedInteger,
    Float,
    String,
    DateTime,
    Sequence,
    Mapping,
    Tagged,
}

impl YamlValueKind {
    /// 種別の日本語表示名を返します。
    pub const fn as_jp(self) -> &'static str {
        match self {
            Self::Null => "Null",
            Self::Boolean => "真偽値",
            Self::Integer => "整数 (i64)",
            Self::UnsignedInteger => "符号なし整数 (u64)",
            Self::Float => "浮動小数点",
            Self::String => "文字列",
            Self::DateTime => "日時",
            Self::Sequence => "シーケンス",
            Self::Mapping => "マッピング",
            Self::Tagged => "タグ付き値",
        }
    }
}

/// 第 1 層 YAML 値モデル（10 バリアント）
#[derive(Clone, Debug)]
pub enum YamlValue {
    Null,
    Boolean(bool),
    Integer(i64),
    UnsignedInteger(u64),
    Float(f64),
    String(String),
    DateTime(YamlDateTime),
    Sequence(Vec<YamlValue>),
    Mapping(YamlMapping),
    Tagged(Box<YamlTagged>),
}

impl YamlValue {
    /// 値の種類を返します。
    pub const fn kind(&self) -> YamlValueKind {
        match self {
            Self::Null => YamlValueKind::Null,
            Self::Boolean(_) => YamlValueKind::Boolean,
            Self::Integer(_) => YamlValueKind::Integer,
            Self::UnsignedInteger(_) => YamlValueKind::UnsignedInteger,
            Self::Float(_) => YamlValueKind::Float,
            Self::String(_) => YamlValueKind::String,
            Self::DateTime(_) => YamlValueKind::DateTime,
            Self::Sequence(_) => YamlValueKind::Sequence,
            Self::Mapping(_) => YamlValueKind::Mapping,
            Self::Tagged(_) => YamlValueKind::Tagged,
        }
    }

    /// 非再帰ワークスタックによる構造的等価比較を行います。
    ///
    /// - `Float` 同士では `NaN` と `NaN` を一致と判定します（`+0.0` と `-0.0` も一致）。
    /// - `Integer(i)` と `UnsignedInteger(u)` は非負の同値であれば一致と判定します。
    /// - `Mapping` はキー順序に依存しない集合一致で比較します。
    pub fn structural_eq(&self, other: &Self) -> bool {
        let mut stack: Vec<(&YamlValue, &YamlValue)> = vec![(self, other)];
        while let Some((lhs, rhs)) = stack.pop() {
            match (lhs, rhs) {
                (Self::Null, Self::Null) => {}
                (Self::Boolean(a), Self::Boolean(b)) if a == b => {}
                (Self::Integer(a), Self::Integer(b)) if a == b => {}
                (Self::UnsignedInteger(a), Self::UnsignedInteger(b)) if a == b => {}
                (Self::Integer(a), Self::UnsignedInteger(b)) if *a >= 0 && (*a as u64) == *b => {}
                (Self::UnsignedInteger(a), Self::Integer(b)) if *b >= 0 && *a == (*b as u64) => {}
                (Self::Float(a), Self::Float(b)) if (a.is_nan() && b.is_nan()) || a == b => {}
                (Self::String(a), Self::String(b)) if a == b => {}
                (Self::DateTime(a), Self::DateTime(b)) if a == b => {}
                (Self::Sequence(a), Self::Sequence(b)) => {
                    if a.len() != b.len() {
                        return false;
                    }
                    for pair in a.iter().zip(b.iter()) {
                        stack.push(pair);
                    }
                }
                (Self::Mapping(a), Self::Mapping(b)) => {
                    if a.len() != b.len() {
                        return false;
                    }
                    for (ak, av) in a.entries() {
                        match b.get_by_key(ak) {
                            Some(bv) => stack.push((av, bv)),
                            None => return false,
                        }
                    }
                }
                (Self::Tagged(a), Self::Tagged(b)) => {
                    if a.tag != b.tag {
                        return false;
                    }
                    stack.push((&a.value, &b.value));
                }
                _ => return false,
            }
        }
        true
    }

    /// `Null` 値かを判定します。
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// `Boolean` 値かを判定します。
    pub const fn is_bool(&self) -> bool {
        matches!(self, Self::Boolean(_))
    }

    /// `Integer` 値かを判定します。
    pub const fn is_integer(&self) -> bool {
        matches!(self, Self::Integer(_))
    }

    /// `UnsignedInteger` 値かを判定します。
    pub const fn is_u64(&self) -> bool {
        matches!(self, Self::UnsignedInteger(_))
    }

    /// `Float` 値かを判定します。
    pub const fn is_float(&self) -> bool {
        matches!(self, Self::Float(_))
    }

    /// `String` 値かを判定します。
    pub const fn is_str(&self) -> bool {
        matches!(self, Self::String(_))
    }

    /// `DateTime` 値かを判定します。
    pub const fn is_datetime(&self) -> bool {
        matches!(self, Self::DateTime(_))
    }

    /// `Sequence` 値かを判定します。
    pub const fn is_sequence(&self) -> bool {
        matches!(self, Self::Sequence(_))
    }

    /// `Mapping` 値かを判定します。
    pub const fn is_mapping(&self) -> bool {
        matches!(self, Self::Mapping(_))
    }

    /// `Tagged` 値かを判定します。
    pub const fn is_tagged(&self) -> bool {
        matches!(self, Self::Tagged(_))
    }

    /// 文字列参照として取得します。
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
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

    /// `i64` として取得します（`UnsignedInteger` が `i64::MAX` 以下なら透過変換）。
    pub const fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Integer(v) => Some(*v),
            Self::UnsignedInteger(v) if *v <= (i64::MAX as u64) => Some(*v as i64),
            _ => None,
        }
    }

    /// `u64` として取得します（`Integer` が非負なら透過変換）。
    pub const fn as_u64(&self) -> Option<u64> {
        match self {
            Self::UnsignedInteger(v) => Some(*v),
            Self::Integer(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }

    /// 浮動小数点値として取得します。
    pub const fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float(v) => Some(*v),
            _ => None,
        }
    }

    /// 日時参照として取得します。
    pub const fn as_datetime(&self) -> Option<&YamlDateTime> {
        match self {
            Self::DateTime(dt) => Some(dt),
            _ => None,
        }
    }

    /// `DateTime` または日時形式 `String` から `YamlDateTime` を取得します。
    pub fn parse_datetime(&self) -> YamlResult<YamlDateTime> {
        match self {
            Self::DateTime(dt) => Ok(*dt),
            Self::String(s) => YamlDateTime::parse(s),
            other => Err(YamlError::new(
                YamlErrorKind::TypeMismatch,
                alloc::format!(
                    "日時または日時文字列が期待されましたが {} が指定されました",
                    other.kind().as_jp()
                ),
            )),
        }
    }

    /// シーケンススライス参照として取得します。
    pub fn as_sequence(&self) -> Option<&[YamlValue]> {
        match self {
            Self::Sequence(seq) => Some(seq.as_slice()),
            _ => None,
        }
    }

    /// シーケンス可変参照として取得します。
    pub fn as_sequence_mut(&mut self) -> Option<&mut Vec<YamlValue>> {
        match self {
            Self::Sequence(seq) => Some(seq),
            _ => None,
        }
    }

    /// マッピング参照として取得します。
    pub const fn as_mapping(&self) -> Option<&YamlMapping> {
        match self {
            Self::Mapping(map) => Some(map),
            _ => None,
        }
    }

    /// マッピング可変参照として取得します。
    pub fn as_mapping_mut(&mut self) -> Option<&mut YamlMapping> {
        match self {
            Self::Mapping(map) => Some(map),
            _ => None,
        }
    }

    /// タグ付き値参照として取得します。
    pub fn as_tagged(&self) -> Option<&YamlTagged> {
        match self {
            Self::Tagged(t) => Some(t.as_ref()),
            _ => None,
        }
    }

    /// タグ付き値可変参照として取得します。
    pub fn as_tagged_mut(&mut self) -> Option<&mut YamlTagged> {
        match self {
            Self::Tagged(t) => Some(t.as_mut()),
            _ => None,
        }
    }

    /// マッピング値の場合に文字列キーで子要素を参照します。
    pub fn get(&self, key: &str) -> Option<&YamlValue> {
        self.as_mapping().and_then(|m| m.get(key))
    }

    /// シーケンス値の場合に添字で要素を境界安全に参照します。
    pub fn get_index(&self, index: usize) -> Option<&YamlValue> {
        self.as_sequence().and_then(|s| s.get(index))
    }
}

impl PartialEq for YamlValue {
    fn eq(&self, other: &Self) -> bool {
        let mut stack: Vec<(&YamlValue, &YamlValue)> = vec![(self, other)];
        while let Some((lhs, rhs)) = stack.pop() {
            match (lhs, rhs) {
                (Self::Null, Self::Null) => {}
                (Self::Boolean(a), Self::Boolean(b)) if a == b => {}
                (Self::Integer(a), Self::Integer(b)) if a == b => {}
                (Self::UnsignedInteger(a), Self::UnsignedInteger(b)) if a == b => {}
                (Self::Float(a), Self::Float(b)) if a == b => {}
                (Self::String(a), Self::String(b)) if a == b => {}
                (Self::DateTime(a), Self::DateTime(b)) if a == b => {}
                (Self::Sequence(a), Self::Sequence(b)) => {
                    if a.len() != b.len() {
                        return false;
                    }
                    for pair in a.iter().zip(b.iter()) {
                        stack.push(pair);
                    }
                }
                (Self::Mapping(a), Self::Mapping(b)) => {
                    if a.len() != b.len() {
                        return false;
                    }
                    for (ak, av) in a.entries() {
                        match b.entries().iter().find(|(bk, _)| bk == ak) {
                            Some((_, bv)) => stack.push((av, bv)),
                            None => return false,
                        }
                    }
                }
                (Self::Tagged(a), Self::Tagged(b)) => {
                    if a.tag != b.tag {
                        return false;
                    }
                    stack.push((&a.value, &b.value));
                }
                _ => return false,
            }
        }
        true
    }
}

impl From<bool> for YamlValue {
    fn from(v: bool) -> Self {
        Self::Boolean(v)
    }
}

impl From<i8> for YamlValue {
    fn from(v: i8) -> Self {
        Self::Integer(v as i64)
    }
}

impl From<i16> for YamlValue {
    fn from(v: i16) -> Self {
        Self::Integer(v as i64)
    }
}

impl From<i32> for YamlValue {
    fn from(v: i32) -> Self {
        Self::Integer(v as i64)
    }
}

impl From<i64> for YamlValue {
    fn from(v: i64) -> Self {
        Self::Integer(v)
    }
}

impl From<u8> for YamlValue {
    fn from(v: u8) -> Self {
        Self::Integer(v as i64)
    }
}

impl From<u16> for YamlValue {
    fn from(v: u16) -> Self {
        Self::Integer(v as i64)
    }
}

impl From<u32> for YamlValue {
    fn from(v: u32) -> Self {
        Self::Integer(v as i64)
    }
}

impl From<u64> for YamlValue {
    fn from(v: u64) -> Self {
        if v <= (i64::MAX as u64) {
            Self::Integer(v as i64)
        } else {
            Self::UnsignedInteger(v)
        }
    }
}

impl From<f32> for YamlValue {
    fn from(v: f32) -> Self {
        Self::Float(v as f64)
    }
}

impl From<f64> for YamlValue {
    fn from(v: f64) -> Self {
        Self::Float(v)
    }
}

impl From<&str> for YamlValue {
    fn from(v: &str) -> Self {
        Self::String(String::from(v))
    }
}

impl From<String> for YamlValue {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

impl From<YamlDateTime> for YamlValue {
    fn from(v: YamlDateTime) -> Self {
        Self::DateTime(v)
    }
}

impl From<OffsetDateTime> for YamlValue {
    fn from(v: OffsetDateTime) -> Self {
        Self::DateTime(YamlDateTime::from(v))
    }
}

impl From<UtcDateTime> for YamlValue {
    fn from(v: UtcDateTime) -> Self {
        Self::DateTime(YamlDateTime::from(v))
    }
}

impl From<JstDateTime> for YamlValue {
    fn from(v: JstDateTime) -> Self {
        Self::DateTime(YamlDateTime::from(v))
    }
}

impl From<DateOnly> for YamlValue {
    fn from(v: DateOnly) -> Self {
        Self::DateTime(YamlDateTime::from(v))
    }
}

impl From<TimeOnly> for YamlValue {
    fn from(v: TimeOnly) -> Self {
        Self::DateTime(YamlDateTime::from(v))
    }
}

impl From<Vec<YamlValue>> for YamlValue {
    fn from(v: Vec<YamlValue>) -> Self {
        Self::Sequence(v)
    }
}

impl From<YamlMapping> for YamlValue {
    fn from(v: YamlMapping) -> Self {
        Self::Mapping(v)
    }
}

impl From<YamlTagged> for YamlValue {
    fn from(v: YamlTagged) -> Self {
        Self::Tagged(Box::new(v))
    }
}
