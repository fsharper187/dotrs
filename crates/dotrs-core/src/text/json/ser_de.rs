use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::collections::{Dictionary, HashSet};
use crate::guid::Guid;
use crate::io::{Read, Write};
use crate::time::UtcDateTime;

use super::error::{JsonError, JsonOptions, JsonResult};
use super::value::{JsonNumber, JsonObject, JsonValue};
use super::writer::JsonWriter;

/// 型を JSON として書き出すトレイト
pub trait JsonSerialize {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()>;

    /// `ignore_null_fields` 設定時にオブジェクトのフィールドを省略すべき `null` 値かを返します。
    fn is_json_null(&self) -> bool {
        false
    }

    fn to_json_value(&self) -> JsonResult<JsonValue> {
        let s = JsonSerializer::serialize(self)?;
        JsonValue::parse(&s)
    }
}

/// JSON から型を復元するトレイト
pub trait JsonDeserialize: Sized {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self>;

    /// オプションを指定して JSON から型を復元します。
    fn from_json_value_with_options(value: &JsonValue, _options: &JsonOptions) -> JsonResult<Self> {
        Self::from_json_value(value)
    }

    /// オブジェクトのプロパティが省略されていた場合の既定値（`Option<T>` では `Some(None)`）
    fn missing_field_value() -> Option<Self> {
        None
    }
}

fn lookup_object_field<'a>(
    obj: &'a JsonObject,
    field: &str,
    options: &JsonOptions,
) -> Option<&'a JsonValue> {
    if options.property_name_case_insensitive {
        obj.get(field).or_else(|| obj.get_ignore_case(field))
    } else {
        obj.get(field)
    }
}

/// オプションを考慮してオブジェクトから指定フィールドを抽出・変換するヘルパー
pub fn extract_object_field_with_options<T: JsonDeserialize>(
    obj: &JsonObject,
    field: &'static str,
    options: &JsonOptions,
) -> JsonResult<T> {
    match lookup_object_field(obj, field, options) {
        Some(val) => T::from_json_value_with_options(val, options),
        None => T::missing_field_value().ok_or_else(|| JsonError::missing_field(field)),
    }
}

/// オブジェクトから指定フィールドを抽出・変換するヘルパー（`impl_json_struct!` マクロ内部でも使用）
pub fn extract_object_field<T: JsonDeserialize>(
    obj: &JsonObject,
    field: &'static str,
) -> JsonResult<T> {
    extract_object_field_with_options(obj, field, &JsonOptions::new())
}

/// オプションを考慮し、キー不在時は `default_fn` を用いるオブジェクトフィールド抽出ヘルパー
pub fn extract_object_field_or_else<T: JsonDeserialize, F: FnOnce() -> T>(
    obj: &JsonObject,
    field: &'static str,
    options: &JsonOptions,
    default_fn: F,
) -> JsonResult<T> {
    match lookup_object_field(obj, field, options) {
        Some(val) => T::from_json_value_with_options(val, options),
        None => Ok(default_fn()),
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
        let mut writer = JsonWriter::with_options(options);
        value.serialize_json(&mut writer)?;
        Ok(writer.into_string())
    }

    pub fn serialize_to_vec<T: JsonSerialize + ?Sized>(value: &T) -> JsonResult<Vec<u8>> {
        Self::serialize_to_vec_with_options(value, &JsonOptions::new())
    }

    pub(super) fn serialize_to_vec_with_options<T: JsonSerialize + ?Sized>(
        value: &T,
        options: &JsonOptions,
    ) -> JsonResult<Vec<u8>> {
        let mut writer = JsonWriter::with_options(options);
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
        T::from_json_value_with_options(&value, options)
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

    fn is_json_null(&self) -> bool {
        (**self).is_json_null()
    }
}

impl<T: JsonSerialize + ?Sized> JsonSerialize for Box<T> {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        (**self).serialize_json(writer)
    }

    fn is_json_null(&self) -> bool {
        (**self).is_json_null()
    }
}

impl<T: JsonDeserialize> JsonDeserialize for Box<T> {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        Self::from_json_value_with_options(value, &JsonOptions::new())
    }

    fn from_json_value_with_options(value: &JsonValue, options: &JsonOptions) -> JsonResult<Self> {
        Ok(Box::new(T::from_json_value_with_options(value, options)?))
    }
}

impl<T: JsonSerialize + ?Sized> JsonSerialize for Arc<T> {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        (**self).serialize_json(writer)
    }

    fn is_json_null(&self) -> bool {
        (**self).is_json_null()
    }
}

impl<T: JsonDeserialize> JsonDeserialize for Arc<T> {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        Self::from_json_value_with_options(value, &JsonOptions::new())
    }

    fn from_json_value_with_options(value: &JsonValue, options: &JsonOptions) -> JsonResult<Self> {
        Ok(Arc::new(T::from_json_value_with_options(value, options)?))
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

    fn is_json_null(&self) -> bool {
        self.is_null()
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

    fn is_json_null(&self) -> bool {
        match self {
            Some(v) => v.is_json_null(),
            None => true,
        }
    }
}

impl<T: JsonDeserialize> JsonDeserialize for Option<T> {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        Self::from_json_value_with_options(value, &JsonOptions::new())
    }

    fn from_json_value_with_options(value: &JsonValue, options: &JsonOptions) -> JsonResult<Self> {
        if value.is_null() {
            Ok(None)
        } else {
            T::from_json_value_with_options(value, options).map(Some)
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
        Self::from_json_value_with_options(value, &JsonOptions::new())
    }

    fn from_json_value_with_options(value: &JsonValue, options: &JsonOptions) -> JsonResult<Self> {
        let arr = value
            .as_array()
            .ok_or_else(|| JsonError::type_mismatch("array"))?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(T::from_json_value_with_options(item, options)?);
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
        Self::from_json_value_with_options(value, &JsonOptions::new())
    }

    fn from_json_value_with_options(value: &JsonValue, options: &JsonOptions) -> JsonResult<Self> {
        let arr = value
            .as_array()
            .ok_or_else(|| JsonError::type_mismatch("array"))?;
        let mut out = VecDeque::with_capacity(arr.len());
        for item in arr {
            out.push_back(T::from_json_value_with_options(item, options)?);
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
        Self::from_json_value_with_options(value, &JsonOptions::new())
    }

    fn from_json_value_with_options(value: &JsonValue, options: &JsonOptions) -> JsonResult<Self> {
        let arr = value
            .as_array()
            .ok_or_else(|| JsonError::type_mismatch("array"))?;
        let mut out = HashSet::with_capacity(arr.len());
        for item in arr {
            out.insert(T::from_json_value_with_options(item, options)?);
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
        Self::from_json_value_with_options(value, &JsonOptions::new())
    }

    fn from_json_value_with_options(value: &JsonValue, options: &JsonOptions) -> JsonResult<Self> {
        let arr = value
            .as_array()
            .ok_or_else(|| JsonError::type_mismatch("array"))?;
        let mut out = BTreeSet::new();
        for item in arr {
            out.insert(T::from_json_value_with_options(item, options)?);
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
        Self::from_json_value_with_options(value, &JsonOptions::new())
    }

    fn from_json_value_with_options(value: &JsonValue, options: &JsonOptions) -> JsonResult<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| JsonError::type_mismatch("object"))?;
        let mut dict = Dictionary::with_capacity(obj.len());
        for (k, v) in obj.iter() {
            dict.insert(k.clone(), V::from_json_value_with_options(v, options)?);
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
        Self::from_json_value_with_options(value, &JsonOptions::new())
    }

    fn from_json_value_with_options(value: &JsonValue, options: &JsonOptions) -> JsonResult<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| JsonError::type_mismatch("object"))?;
        let mut map = BTreeMap::new();
        for (k, v) in obj.iter() {
            map.insert(k.clone(), V::from_json_value_with_options(v, options)?);
        }
        Ok(map)
    }
}
