use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_core::System::Collections::OrderedDictionary;
use dotrs_core::System::{DateOnly, JstDateTime, OffsetDateTime, TimeOnly, UtcDateTime};

use crate::datetime::TomlDateTime;
use crate::error::{TomlError, TomlErrorKind, TomlResult};
use crate::options::ParseOptions;
use crate::parser;
use crate::path;
use crate::table::TomlTable;
use crate::value::TomlValue;

/// `TomlValue` から任意の Rust 型へデコードするためのトレイト
pub trait FromToml: Sized {
    /// `TomlValue` から値を復元します。
    fn from_toml(value: &TomlValue) -> TomlResult<Self>;
}

/// 任意の Rust 型を `TomlValue` へ変換するためのトレイト
pub trait ToToml {
    /// 値を `TomlValue` へ変換します。
    fn to_toml(&self) -> TomlValue;
}

/// TOML 文字列を直接指定型 `T: FromToml` へデコードします。
pub fn from_str<T: FromToml>(input: &str) -> TomlResult<T> {
    from_str_with(input, &ParseOptions::default())
}

/// オプション付きで TOML 文字列を指定型 `T: FromToml` へデコードします。
pub fn from_str_with<T: FromToml>(input: &str, options: &ParseOptions) -> TomlResult<T> {
    let table = parser::parse_with(input, options)?;
    T::from_toml(&TomlValue::Table(table))
}

/// 指定型 `T: ToToml` を TOML 文字列へシリアライズします（ルートはテーブル必須）。
pub fn to_toml_string<T: ToToml>(value: &T) -> TomlResult<String> {
    let tv = value.to_toml();
    match tv {
        TomlValue::Table(ref table) => crate::serializer::to_string(table),
        other => Err(TomlError::new(
            TomlErrorKind::TypeMismatch,
            format!(
                "TOML ドキュメントのルートはテーブルでなければなりません（実際: {}）",
                other.kind().as_jp()
            ),
        )),
    }
}

/// 構造体デコード用のテーブル補助デコーダ（未知キー検出・ドットパスエラー付与対応）
pub struct TomlTableDecoder<'a> {
    table: &'a TomlTable,
    visited: BTreeSet<&'a str>,
}

impl<'a> TomlTableDecoder<'a> {
    /// `TomlValue` がテーブルであることを確認してデコーダを生成します。
    pub fn from_value(value: &'a TomlValue) -> TomlResult<Self> {
        let Some(table) = value.as_table() else {
            return Err(TomlError::new(
                TomlErrorKind::TypeMismatch,
                format!(
                    "テーブルが期待されましたが {} が指定されました",
                    value.kind().as_jp()
                ),
            ));
        };
        Ok(Self::new(table))
    }

    /// 既存 `TomlTable` からデコーダを生成します。
    pub fn new(table: &'a TomlTable) -> Self {
        Self {
            table,
            visited: BTreeSet::new(),
        }
    }

    fn mark_visited(&mut self, key: &str) {
        if let Some((stored_key, _)) = self.table.iter().find(|(k, _)| k.as_str() == key) {
            self.visited.insert(stored_key.as_str());
        }
    }

    /// 必須フィールドを取得・変換します（欠落時は `KeyNotFound`、型不正時はドットパス付きエラー）。
    pub fn require<T: FromToml>(&mut self, key: &str) -> TomlResult<T> {
        self.mark_visited(key);
        let Some(val) = self.table.get(key) else {
            return Err(
                TomlError::new(TomlErrorKind::KeyNotFound, "必須フィールドが存在しません")
                    .with_key_path(path::format_key_segment(key)),
            );
        };
        T::from_toml(val).map_err(|e| e.prepend_key_segment(key))
    }

    /// 任意フィールドを取得・変換します（存在しない場合は `Ok(None)`）。
    pub fn optional<T: FromToml>(&mut self, key: &str) -> TomlResult<Option<T>> {
        self.mark_visited(key);
        let Some(val) = self.table.get(key) else {
            return Ok(None);
        };
        T::from_toml(val)
            .map(Some)
            .map_err(|e| e.prepend_key_segment(key))
    }

    /// 任意フィールドを取得し、未存在時は既定値を返します。
    pub fn optional_or<T: FromToml>(&mut self, key: &str, default: T) -> TomlResult<T> {
        Ok(self.optional(key)?.unwrap_or(default))
    }

    /// 子テーブル専用デコーダを返します（不在時は `KeyNotFound`）。
    pub fn subtable(&mut self, key: &str) -> TomlResult<TomlTableDecoder<'a>> {
        self.mark_visited(key);
        let Some(val) = self.table.get(key) else {
            return Err(TomlError::new(
                TomlErrorKind::KeyNotFound,
                "必須サブテーブルが存在しません",
            )
            .with_key_path(path::format_key_segment(key)));
        };
        TomlTableDecoder::from_value(val).map_err(|e| e.prepend_key_segment(key))
    }

    /// 未読の未知キーが残っていないか厳格検証します。
    pub fn finish_strict(self) -> TomlResult<()> {
        for (k, _) in self.table.iter() {
            if !self.visited.contains(k.as_str()) {
                return Err(TomlError::new(
                    TomlErrorKind::UnknownKey,
                    "構造体に定義されていない未知のキーが含まれています",
                )
                .with_key_path(path::format_key_segment(k)));
            }
        }
        Ok(())
    }
}

fn type_mismatch(expected: &str, actual: &TomlValue) -> TomlError {
    TomlError::new(
        TomlErrorKind::TypeMismatch,
        format!(
            "{expected}が期待されましたが {} が指定されました",
            actual.kind().as_jp()
        ),
    )
}

impl FromToml for TomlValue {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        Ok(value.clone())
    }
}

impl ToToml for TomlValue {
    fn to_toml(&self) -> TomlValue {
        self.clone()
    }
}

impl FromToml for TomlTable {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        value
            .as_table()
            .cloned()
            .ok_or_else(|| type_mismatch("テーブル", value))
    }
}

impl ToToml for TomlTable {
    fn to_toml(&self) -> TomlValue {
        TomlValue::Table(self.clone())
    }
}

impl FromToml for bool {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        value
            .as_bool()
            .ok_or_else(|| type_mismatch("真偽値", value))
    }
}

impl ToToml for bool {
    fn to_toml(&self) -> TomlValue {
        TomlValue::Boolean(*self)
    }
}

impl FromToml for String {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        value
            .as_str()
            .map(String::from)
            .ok_or_else(|| type_mismatch("文字列", value))
    }
}

impl ToToml for String {
    fn to_toml(&self) -> TomlValue {
        TomlValue::String(self.clone())
    }
}

impl ToToml for &str {
    fn to_toml(&self) -> TomlValue {
        TomlValue::String(String::from(*self))
    }
}

impl FromToml for i64 {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        value
            .as_integer()
            .ok_or_else(|| type_mismatch("整数", value))
    }
}

impl ToToml for i64 {
    fn to_toml(&self) -> TomlValue {
        TomlValue::Integer(*self)
    }
}

macro_rules! impl_signed_int {
    ($ty:ty, $name:literal) => {
        impl FromToml for $ty {
            fn from_toml(value: &TomlValue) -> TomlResult<Self> {
                let n = i64::from_toml(value)?;
                <$ty>::try_from(n).map_err(|_| {
                    TomlError::new(
                        TomlErrorKind::ValueOutOfRange,
                        concat!("整数値が ", $name, " の範囲を超過しています"),
                    )
                })
            }
        }
        impl ToToml for $ty {
            fn to_toml(&self) -> TomlValue {
                TomlValue::Integer(*self as i64)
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
        impl FromToml for $ty {
            fn from_toml(value: &TomlValue) -> TomlResult<Self> {
                let n = i64::from_toml(value)?;
                <$ty>::try_from(n).map_err(|_| {
                    TomlError::new(
                        TomlErrorKind::ValueOutOfRange,
                        concat!("整数値が ", $name, " の範囲外です"),
                    )
                })
            }
        }
        impl ToToml for $ty {
            fn to_toml(&self) -> TomlValue {
                TomlValue::Integer(*self as i64)
            }
        }
    };
}

impl_unsigned_int!(u8, "u8");
impl_unsigned_int!(u16, "u16");
impl_unsigned_int!(u32, "u32");

impl FromToml for u64 {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        let n = i64::from_toml(value)?;
        u64::try_from(n).map_err(|_| {
            TomlError::new(
                TomlErrorKind::ValueOutOfRange,
                "負の整数は u64 へ変換できません",
            )
        })
    }
}

impl FromToml for usize {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        let n = i64::from_toml(value)?;
        usize::try_from(n).map_err(|_| {
            TomlError::new(
                TomlErrorKind::ValueOutOfRange,
                "整数値が usize の範囲外です",
            )
        })
    }
}

impl FromToml for f64 {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        value
            .as_float()
            .ok_or_else(|| type_mismatch("浮動小数点", value))
    }
}

impl ToToml for f64 {
    fn to_toml(&self) -> TomlValue {
        TomlValue::Float(*self)
    }
}

impl FromToml for f32 {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        Ok(f64::from_toml(value)? as f32)
    }
}

impl ToToml for f32 {
    fn to_toml(&self) -> TomlValue {
        TomlValue::Float(*self as f64)
    }
}

impl FromToml for TomlDateTime {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        value
            .as_datetime()
            .copied()
            .ok_or_else(|| type_mismatch("日時", value))
    }
}

impl ToToml for TomlDateTime {
    fn to_toml(&self) -> TomlValue {
        TomlValue::DateTime(*self)
    }
}

impl FromToml for OffsetDateTime {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        TomlDateTime::from_toml(value)?.to_offset_date_time()
    }
}

impl ToToml for OffsetDateTime {
    fn to_toml(&self) -> TomlValue {
        TomlValue::DateTime(TomlDateTime::from(*self))
    }
}

impl FromToml for UtcDateTime {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        TomlDateTime::from_toml(value)?.to_utc_date_time()
    }
}

impl ToToml for UtcDateTime {
    fn to_toml(&self) -> TomlValue {
        TomlValue::DateTime(TomlDateTime::from(*self))
    }
}

impl FromToml for JstDateTime {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        TomlDateTime::from_toml(value)?.to_jst_date_time()
    }
}

impl ToToml for JstDateTime {
    fn to_toml(&self) -> TomlValue {
        TomlValue::DateTime(TomlDateTime::from(*self))
    }
}

impl FromToml for DateOnly {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        TomlDateTime::from_toml(value)?.to_date_only()
    }
}

impl ToToml for DateOnly {
    fn to_toml(&self) -> TomlValue {
        TomlValue::DateTime(TomlDateTime::from(*self))
    }
}

impl FromToml for TimeOnly {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        TomlDateTime::from_toml(value)?.to_time_only()
    }
}

impl ToToml for TimeOnly {
    fn to_toml(&self) -> TomlValue {
        TomlValue::DateTime(TomlDateTime::from(*self))
    }
}

impl<T: FromToml> FromToml for Vec<T> {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        let Some(arr) = value.as_array() else {
            return Err(type_mismatch("配列", value));
        };
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(T::from_toml(item)?);
        }
        Ok(out)
    }
}

impl<T: ToToml> ToToml for Vec<T> {
    fn to_toml(&self) -> TomlValue {
        TomlValue::Array(self.iter().map(T::to_toml).collect())
    }
}

impl<T: FromToml> FromToml for Option<T> {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        T::from_toml(value).map(Some)
    }
}

impl<T: FromToml> FromToml for OrderedDictionary<String, T> {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        let Some(table) = value.as_table() else {
            return Err(type_mismatch("テーブル", value));
        };
        let mut out = OrderedDictionary::with_capacity(table.len());
        for (k, v) in table.iter() {
            let item = T::from_toml(v).map_err(|e| e.prepend_key_segment(k))?;
            out.insert(k.clone(), item);
        }
        Ok(out)
    }
}

impl<T: ToToml> ToToml for OrderedDictionary<String, T> {
    fn to_toml(&self) -> TomlValue {
        let mut table = TomlTable::with_capacity(self.len());
        for (k, v) in self.iter() {
            table.insert(k.clone(), v.to_toml());
        }
        TomlValue::Table(table)
    }
}
