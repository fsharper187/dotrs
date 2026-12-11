use alloc::string::{String, ToString};
use core::fmt::Write as _;

use crate::collections::OrderedDictionary;
use crate::io::{Path, PathBuf};
use crate::time::{DateOnly, JstDateTime, OffsetDateTime, TimeOnly, TimeSpan};
use crate::version::{SemVer, Version};

use super::error::{JsonError, JsonOptions, JsonResult};
use super::ser_de::{JsonDeserialize, JsonSerialize};
use super::value::{JsonObject, JsonValue};
use super::writer::JsonWriter;

fn write_display_str<T: core::fmt::Display>(value: &T, writer: &mut JsonWriter) {
    let mut buf = String::new();
    let _ = write!(buf, "{value}");
    writer.write_str(&buf);
}

fn display_to_json_value<T: core::fmt::Display>(value: &T) -> JsonValue {
    let mut buf = String::new();
    let _ = write!(buf, "{value}");
    JsonValue::String(buf)
}

impl JsonSerialize for Version {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        write_display_str(self, writer);
        Ok(())
    }
}

impl JsonDeserialize for Version {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let s = value
            .as_str()
            .ok_or_else(|| JsonError::type_mismatch("Version string"))?;
        Self::try_parse(s).ok_or_else(|| JsonError::invalid_value("Version の形式が不正です"))
    }
}

impl From<Version> for JsonValue {
    fn from(value: Version) -> Self {
        display_to_json_value(&value)
    }
}

impl JsonSerialize for SemVer {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        write_display_str(self, writer);
        Ok(())
    }
}

impl JsonDeserialize for SemVer {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let s = value
            .as_str()
            .ok_or_else(|| JsonError::type_mismatch("SemVer string"))?;
        Self::try_parse(s).ok_or_else(|| JsonError::invalid_value("SemVer の形式が不正です"))
    }
}

impl From<SemVer> for JsonValue {
    fn from(value: SemVer) -> Self {
        display_to_json_value(&value)
    }
}

impl JsonSerialize for TimeSpan {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        write_display_str(self, writer);
        Ok(())
    }
}

impl JsonDeserialize for TimeSpan {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let s = value
            .as_str()
            .ok_or_else(|| JsonError::type_mismatch("TimeSpan string"))?;
        Self::try_parse(s).ok_or_else(|| JsonError::invalid_value("TimeSpan の形式が不正です"))
    }
}

impl From<TimeSpan> for JsonValue {
    fn from(value: TimeSpan) -> Self {
        display_to_json_value(&value)
    }
}

impl JsonSerialize for DateOnly {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.write_str(&self.to_iso8601());
        Ok(())
    }
}

impl JsonDeserialize for DateOnly {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let s = value
            .as_str()
            .ok_or_else(|| JsonError::type_mismatch("ISO 8601 DateOnly string"))?;
        Self::try_parse(s).ok_or_else(|| JsonError::invalid_value("DateOnly の形式が不正です"))
    }
}

impl From<DateOnly> for JsonValue {
    fn from(value: DateOnly) -> Self {
        Self::String(value.to_iso8601())
    }
}

impl JsonSerialize for TimeOnly {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.write_str(&self.to_iso8601());
        Ok(())
    }
}

impl JsonDeserialize for TimeOnly {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let s = value
            .as_str()
            .ok_or_else(|| JsonError::type_mismatch("ISO 8601 TimeOnly string"))?;
        Self::try_parse(s).ok_or_else(|| JsonError::invalid_value("TimeOnly の形式が不正です"))
    }
}

impl From<TimeOnly> for JsonValue {
    fn from(value: TimeOnly) -> Self {
        Self::String(value.to_iso8601())
    }
}

impl JsonSerialize for JstDateTime {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.write_str(&self.to_iso8601());
        Ok(())
    }
}

impl JsonDeserialize for JstDateTime {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let s = value
            .as_str()
            .ok_or_else(|| JsonError::type_mismatch("ISO 8601 JST string"))?;
        Self::parse_iso8601(s)
            .or_else(|| Self::parse_local_jst(s))
            .ok_or_else(|| JsonError::invalid_value("JstDateTime の形式が不正です"))
    }
}

impl From<JstDateTime> for JsonValue {
    fn from(value: JstDateTime) -> Self {
        Self::String(value.to_iso8601())
    }
}

impl JsonSerialize for OffsetDateTime {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.write_str(&self.to_iso8601());
        Ok(())
    }
}

impl JsonDeserialize for OffsetDateTime {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let s = value
            .as_str()
            .ok_or_else(|| JsonError::type_mismatch("ISO 8601 OffsetDateTime string"))?;
        Self::parse_iso8601(s)
            .ok_or_else(|| JsonError::invalid_value("OffsetDateTime の形式が不正です"))
    }
}

impl From<OffsetDateTime> for JsonValue {
    fn from(value: OffsetDateTime) -> Self {
        Self::String(value.to_iso8601())
    }
}

impl JsonSerialize for Path<'_> {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.write_str(self.as_str());
        Ok(())
    }
}

impl From<Path<'_>> for JsonValue {
    fn from(value: Path<'_>) -> Self {
        Self::String(value.as_str().to_string())
    }
}

impl JsonSerialize for PathBuf {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.write_str(self.as_str());
        Ok(())
    }
}

impl JsonDeserialize for PathBuf {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        let s = value
            .as_str()
            .ok_or_else(|| JsonError::type_mismatch("path string"))?;
        Ok(Self::from(s))
    }
}

impl From<PathBuf> for JsonValue {
    fn from(value: PathBuf) -> Self {
        Self::String(value.into_string())
    }
}

impl<V: JsonSerialize> JsonSerialize for OrderedDictionary<String, V> {
    fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
        writer.begin_object();
        for (k, v) in self.iter() {
            writer.write_object_field(k, v)?;
        }
        writer.end_object();
        Ok(())
    }
}

impl<V: JsonDeserialize> JsonDeserialize for OrderedDictionary<String, V> {
    fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
        Self::from_json_value_with_options(value, &JsonOptions::new())
    }

    fn from_json_value_with_options(value: &JsonValue, options: &JsonOptions) -> JsonResult<Self> {
        let obj = value
            .as_object()
            .ok_or_else(|| JsonError::type_mismatch("object"))?;
        let mut dict = OrderedDictionary::with_capacity(obj.len());
        for (k, v) in obj.iter() {
            dict.insert(k.clone(), V::from_json_value_with_options(v, options)?);
        }
        Ok(dict)
    }
}

impl<V: Into<JsonValue>> From<OrderedDictionary<String, V>> for JsonValue {
    fn from(value: OrderedDictionary<String, V>) -> Self {
        let mut obj = JsonObject::with_capacity(value.len());
        for (k, v) in value {
            obj.insert(k, v.into());
        }
        Self::Object(obj)
    }
}

macro_rules! impl_json_tuple {
    ($len:expr; $( ($var:ident : $ty:ident) ),+ $(,)?) => {
        impl<$( $ty: JsonSerialize ),+> JsonSerialize for ( $( $ty, )+ ) {
            fn serialize_json(&self, writer: &mut JsonWriter) -> JsonResult<()> {
                let ( $( $var, )+ ) = self;
                writer.begin_array();
                $(
                    writer.write_array_element($var)?;
                )+
                writer.end_array();
                Ok(())
            }
        }

        impl<$( $ty: JsonDeserialize ),+> JsonDeserialize for ( $( $ty, )+ ) {
            fn from_json_value(value: &JsonValue) -> JsonResult<Self> {
                Self::from_json_value_with_options(value, &JsonOptions::new())
            }

            fn from_json_value_with_options(
                value: &JsonValue,
                options: &JsonOptions,
            ) -> JsonResult<Self> {
                let arr = value
                    .as_array()
                    .ok_or_else(|| JsonError::type_mismatch("array"))?;
                if arr.len() != $len {
                    return Err(JsonError::invalid_value(
                        "タプルの要素数と JSON 配列長が一致しません",
                    ));
                }
                let mut iter = arr.iter();
                Ok((
                    $(
                        $ty::from_json_value_with_options(
                            iter.next().ok_or_else(|| {
                                JsonError::invalid_value(
                                    "タプルの要素数と JSON 配列長が一致しません",
                                )
                            })?,
                            options,
                        )?,
                    )+
                ))
            }
        }

        impl<$( $ty: Into<JsonValue> ),+> From<( $( $ty, )+ )> for JsonValue {
            fn from(value: ( $( $ty, )+ )) -> Self {
                let ( $( $var, )+ ) = value;
                Self::Array(alloc::vec![ $( $var.into(), )+ ])
            }
        }
    };
}

impl_json_tuple!(2; (v0: A), (v1: B));
impl_json_tuple!(3; (v0: A), (v1: B), (v2: C));
impl_json_tuple!(4; (v0: A), (v1: B), (v2: C), (v3: D));
