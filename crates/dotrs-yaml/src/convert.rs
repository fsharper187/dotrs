use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_core::System::Collections::{Dictionary, OrderedDictionary};
use dotrs_core::System::{DateOnly, JstDateTime, OffsetDateTime, TimeOnly, UtcDateTime};

use crate::datetime::YamlDateTime;
use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::mapping::YamlMapping;
use crate::options::{YamlEmitOptions, YamlParseOptions};
use crate::parser_block;
use crate::path;
use crate::serializer;
use crate::value::YamlValue;

/// `YamlValue` から任意の Rust 型へデコードするためのトレイト
pub trait FromYaml: Sized {
    /// `YamlValue` から値を復元します。
    fn from_yaml(value: &YamlValue) -> YamlResult<Self>;
}

/// 任意の Rust 型を `YamlValue` へ変換するためのトレイト
pub trait ToYaml {
    /// 値を `YamlValue` へ変換します。
    fn to_yaml(&self) -> YamlValue;
}

/// YAML 文字列を直接指定型 `T: FromYaml` へデコードします。
pub fn from_str<T: FromYaml>(input: &str) -> YamlResult<T> {
    from_str_with_options(input, &YamlParseOptions::default())
}

/// オプション付きで YAML 文字列を指定型 `T: FromYaml` へデコードします。
pub fn from_str_with_options<T: FromYaml>(
    input: &str,
    options: &YamlParseOptions,
) -> YamlResult<T> {
    let val = parser_block::parse_with_options(input, options)?;
    T::from_yaml(&val)
}

/// 指定型 `T: ToYaml` を YAML 文字列へシリアライズします。
pub fn to_yaml_string<T: ToYaml>(value: &T) -> YamlResult<String> {
    to_yaml_string_with_options(value, &YamlEmitOptions::default())
}

/// オプション付きで指定型 `T: ToYaml` を YAML 文字列へシリアライズします。
pub fn to_yaml_string_with_options<T: ToYaml>(
    value: &T,
    options: &YamlEmitOptions,
) -> YamlResult<String> {
    let yv = value.to_yaml();
    serializer::to_string_with_options(&yv, options)
}

/// 構造体デコード用のマッピング補助デコーダ（未知キー検出・フルキーパス付きエラー生成）
pub struct YamlMappingDecoder<'a> {
    map: &'a YamlMapping,
    visited: BTreeSet<&'a str>,
    path_prefix: Vec<String>,
}

impl<'a> YamlMappingDecoder<'a> {
    /// `YamlValue` がマッピングであることを検証してデコーダを生成します。
    pub fn from_value(value: &'a YamlValue) -> YamlResult<Self> {
        let Some(map) = value.as_mapping() else {
            return Err(type_mismatch("マッピング", value));
        };
        Ok(Self::new(map))
    }

    /// 既存 `YamlMapping` からデコーダを生成します。
    pub fn new(map: &'a YamlMapping) -> Self {
        Self {
            map,
            visited: BTreeSet::new(),
            path_prefix: Vec::new(),
        }
    }

    fn attach_prefix(&self, mut err: YamlError) -> YamlError {
        for seg in self.path_prefix.iter().rev() {
            err = err.prepend_key_segment(seg);
        }
        err
    }

    fn mark_visited(&mut self, key: &str) {
        if let Some((YamlValue::String(stored), _)) = self
            .map
            .entries()
            .iter()
            .find(|(k, _)| matches!(k, YamlValue::String(s) if s == key))
        {
            self.visited.insert(stored.as_str());
        }
    }

    /// 必須フィールドを取得・変換します（欠落時は `KeyNotFound`、失敗時はフルパス付与）。
    pub fn require<T: FromYaml>(&mut self, key: &str) -> YamlResult<T> {
        self.mark_visited(key);
        let Some(val) = self.map.get(key) else {
            return Err(self.attach_prefix(
                YamlError::new(YamlErrorKind::KeyNotFound, "必須フィールドが存在しません")
                    .with_key_path(path::format_path_segment(key)),
            ));
        };
        T::from_yaml(val).map_err(|e| self.attach_prefix(e.prepend_key_segment(key)))
    }

    /// 任意フィールドを取得・変換します（不在または `Null` は `Ok(None)`）。
    pub fn optional<T: FromYaml>(&mut self, key: &str) -> YamlResult<Option<T>> {
        self.mark_visited(key);
        let Some(val) = self.map.get(key) else {
            return Ok(None);
        };
        if val.is_null() {
            return Ok(None);
        }
        T::from_yaml(val)
            .map(Some)
            .map_err(|e| self.attach_prefix(e.prepend_key_segment(key)))
    }

    /// 任意フィールドを取得し、不在または `Null` の場合は既定値を返します。
    pub fn optional_or<T: FromYaml>(&mut self, key: &str, default: T) -> YamlResult<T> {
        Ok(self.optional(key)?.unwrap_or(default))
    }

    /// 子マッピング専用デコーダを取得します（親キーパスを自動継承）。
    pub fn submapping(&mut self, key: &str) -> YamlResult<YamlMappingDecoder<'a>> {
        self.mark_visited(key);
        let Some(val) = self.map.get(key) else {
            return Err(self.attach_prefix(
                YamlError::new(
                    YamlErrorKind::KeyNotFound,
                    "必須サブマッピングが存在しません",
                )
                .with_key_path(path::format_path_segment(key)),
            ));
        };
        let mut child = YamlMappingDecoder::from_value(val)
            .map_err(|e| self.attach_prefix(e.prepend_key_segment(key)))?;
        child.path_prefix = self.path_prefix.clone();
        child.path_prefix.push(String::from(key));
        Ok(child)
    }

    /// 未読の未知キーが残っていないか厳格検査します。
    pub fn finish_strict(self) -> YamlResult<()> {
        for (k, _) in self.map.entries() {
            match k {
                YamlValue::String(s) if !self.visited.contains(s.as_str()) => {
                    return Err(self.attach_prefix(
                        YamlError::new(
                            YamlErrorKind::UnknownKey,
                            "構造体に定義されていない未知のキーが含まれています",
                        )
                        .with_key_path(path::format_path_segment(s)),
                    ));
                }
                YamlValue::String(_) => {}
                other => {
                    return Err(self.attach_prefix(YamlError::new(
                        YamlErrorKind::UnknownKey,
                        format!(
                            "構造体マッピングに非文字列の未知キー ({}) が含まれています",
                            other.kind().as_jp()
                        ),
                    )));
                }
            }
        }
        Ok(())
    }
}

fn type_mismatch(expected: &str, actual: &YamlValue) -> YamlError {
    YamlError::new(
        YamlErrorKind::TypeMismatch,
        format!(
            "{expected}が期待されましたが {} が指定されました",
            actual.kind().as_jp()
        ),
    )
}

impl FromYaml for YamlValue {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        Ok(value.clone())
    }
}

impl ToYaml for YamlValue {
    fn to_yaml(&self) -> YamlValue {
        self.clone()
    }
}

impl FromYaml for YamlMapping {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        value
            .as_mapping()
            .cloned()
            .ok_or_else(|| type_mismatch("マッピング", value))
    }
}

impl ToYaml for YamlMapping {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::Mapping(self.clone())
    }
}

impl FromYaml for bool {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        value
            .as_bool()
            .ok_or_else(|| type_mismatch("真偽値", value))
    }
}

impl ToYaml for bool {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::Boolean(*self)
    }
}

impl FromYaml for String {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        value
            .as_str()
            .map(String::from)
            .ok_or_else(|| type_mismatch("文字列", value))
    }
}

impl ToYaml for String {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::String(self.clone())
    }
}

impl ToYaml for &str {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::String(String::from(*self))
    }
}

impl FromYaml for i64 {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        value
            .as_i64()
            .ok_or_else(|| type_mismatch("整数 (i64)", value))
    }
}

impl ToYaml for i64 {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::Integer(*self)
    }
}

impl FromYaml for u64 {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        value
            .as_u64()
            .ok_or_else(|| type_mismatch("符号なし整数 (u64)", value))
    }
}

impl ToYaml for u64 {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::from(*self)
    }
}

macro_rules! impl_signed_int {
    ($ty:ty, $name:literal) => {
        impl FromYaml for $ty {
            fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
                let n = i64::from_yaml(value)?;
                <$ty>::try_from(n).map_err(|_| {
                    YamlError::new(
                        YamlErrorKind::ValueOutOfRange,
                        concat!("整数値が ", $name, " の範囲外です"),
                    )
                })
            }
        }
        impl ToYaml for $ty {
            fn to_yaml(&self) -> YamlValue {
                YamlValue::Integer(*self as i64)
            }
        }
    };
}

impl_signed_int!(i8, "i8");
impl_signed_int!(i16, "i16");
impl_signed_int!(i32, "i32");
impl_signed_int!(isize, "isize");

macro_rules! impl_unsigned_int {
    ($ty:ty, $name:literal) => {
        impl FromYaml for $ty {
            fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
                let n = u64::from_yaml(value)?;
                <$ty>::try_from(n).map_err(|_| {
                    YamlError::new(
                        YamlErrorKind::ValueOutOfRange,
                        concat!("整数値が ", $name, " の範囲外です"),
                    )
                })
            }
        }
        impl ToYaml for $ty {
            fn to_yaml(&self) -> YamlValue {
                YamlValue::from(*self as u64)
            }
        }
    };
}

impl_unsigned_int!(u8, "u8");
impl_unsigned_int!(u16, "u16");
impl_unsigned_int!(u32, "u32");
impl_unsigned_int!(usize, "usize");

impl FromYaml for f64 {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        value
            .as_f64()
            .ok_or_else(|| type_mismatch("浮動小数点", value))
    }
}

impl ToYaml for f64 {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::Float(*self)
    }
}

impl FromYaml for f32 {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        Ok(f64::from_yaml(value)? as f32)
    }
}

impl ToYaml for f32 {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::Float(*self as f64)
    }
}

impl FromYaml for YamlDateTime {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        value.parse_datetime()
    }
}

impl ToYaml for YamlDateTime {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::DateTime(*self)
    }
}

impl FromYaml for OffsetDateTime {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        value.parse_datetime()?.to_offset_date_time()
    }
}

impl ToYaml for OffsetDateTime {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::DateTime(YamlDateTime::from(*self))
    }
}

impl FromYaml for UtcDateTime {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        value.parse_datetime()?.to_utc_date_time()
    }
}

impl ToYaml for UtcDateTime {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::DateTime(YamlDateTime::from(*self))
    }
}

impl FromYaml for JstDateTime {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        value.parse_datetime()?.to_jst_date_time()
    }
}

impl ToYaml for JstDateTime {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::DateTime(YamlDateTime::from(*self))
    }
}

impl FromYaml for DateOnly {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        value.parse_datetime()?.to_date_only()
    }
}

impl ToYaml for DateOnly {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::DateTime(YamlDateTime::from(*self))
    }
}

impl FromYaml for TimeOnly {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        value.parse_datetime()?.to_time_only()
    }
}

impl ToYaml for TimeOnly {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::DateTime(YamlDateTime::from(*self))
    }
}

impl<T: FromYaml> FromYaml for Option<T> {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        if value.is_null() {
            Ok(None)
        } else {
            T::from_yaml(value).map(Some)
        }
    }
}

impl<T: ToYaml> ToYaml for Option<T> {
    fn to_yaml(&self) -> YamlValue {
        match self {
            Some(v) => v.to_yaml(),
            None => YamlValue::Null,
        }
    }
}

impl<T: FromYaml> FromYaml for Vec<T> {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        let Some(seq) = value.as_sequence() else {
            return Err(type_mismatch("シーケンス", value));
        };
        let mut out = Vec::with_capacity(seq.len());
        for (idx, item) in seq.iter().enumerate() {
            let decoded =
                T::from_yaml(item).map_err(|e| e.prepend_key_segment(&format!("{idx}")))?;
            out.push(decoded);
        }
        Ok(out)
    }
}

impl<T: ToYaml> ToYaml for Vec<T> {
    fn to_yaml(&self) -> YamlValue {
        YamlValue::Sequence(self.iter().map(T::to_yaml).collect())
    }
}

fn decode_string_map_entries<'a, T: FromYaml>(
    value: &'a YamlValue,
) -> YamlResult<Vec<(String, T)>> {
    let Some(map) = value.as_mapping() else {
        return Err(type_mismatch("マッピング", value));
    };
    let mut out = Vec::with_capacity(map.len());
    for (k, v) in map.entries() {
        let Some(ks) = k.as_str() else {
            return Err(YamlError::new(
                YamlErrorKind::TypeMismatch,
                format!(
                    "文字列キーマッピングに非文字列キー ({}) が含まれています",
                    k.kind().as_jp()
                ),
            ));
        };
        let val = T::from_yaml(v).map_err(|e| e.prepend_key_segment(ks))?;
        out.push((String::from(ks), val));
    }
    Ok(out)
}

impl<T: FromYaml> FromYaml for OrderedDictionary<String, T> {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        let entries = decode_string_map_entries(value)?;
        let mut out = OrderedDictionary::with_capacity(entries.len());
        for (k, v) in entries {
            out.insert(k, v);
        }
        Ok(out)
    }
}

impl<T: ToYaml> ToYaml for OrderedDictionary<String, T> {
    fn to_yaml(&self) -> YamlValue {
        let mut map = YamlMapping::with_capacity(self.len());
        for (k, v) in self.iter() {
            let _ = map.insert(k.clone(), v.to_yaml());
        }
        YamlValue::Mapping(map)
    }
}

impl<T: FromYaml> FromYaml for Dictionary<String, T> {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        let entries = decode_string_map_entries(value)?;
        let mut out = Dictionary::with_capacity(entries.len());
        for (k, v) in entries {
            out.insert(k, v);
        }
        Ok(out)
    }
}

impl<T: ToYaml> ToYaml for Dictionary<String, T> {
    fn to_yaml(&self) -> YamlValue {
        let mut map = YamlMapping::with_capacity(self.len());
        for (k, v) in self.iter() {
            let _ = map.insert(k.clone(), v.to_yaml());
        }
        YamlValue::Mapping(map)
    }
}

impl<T: FromYaml> FromYaml for BTreeMap<String, T> {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        let entries = decode_string_map_entries(value)?;
        let mut out = BTreeMap::new();
        for (k, v) in entries {
            out.insert(k, v);
        }
        Ok(out)
    }
}

impl<T: ToYaml> ToYaml for BTreeMap<String, T> {
    fn to_yaml(&self) -> YamlValue {
        let mut map = YamlMapping::with_capacity(self.len());
        for (k, v) in self {
            let _ = map.insert(k.clone(), v.to_yaml());
        }
        YamlValue::Mapping(map)
    }
}
