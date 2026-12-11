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
/// `field => "wireName": Type` の形式で JSON 側のキー名マッピング（`[JsonPropertyName]` 相当）や、
/// `field: Type = default_expr` の形式でキー省略時既定値を指定できます。
#[macro_export]
macro_rules! impl_json_struct {
    ($ty:ty { $( $field:ident $(=> $wire_name:literal)? : $fty:ty $(= $default:expr)? ),* $(,)? }) => {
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
                Self::from_json_value_with_options(
                    value,
                    &$crate::System::Text::Json::JsonOptions::new(),
                )
            }

            fn from_json_value_with_options(
                value: &$crate::System::Text::Json::JsonValue,
                options: &$crate::System::Text::Json::JsonOptions,
            ) -> $crate::System::Text::Json::JsonResult<Self> {
                let obj = value.as_object().ok_or_else(|| {
                    $crate::System::Text::Json::JsonError::type_mismatch("object")
                })?;
                let _ = (obj, options);
                $(
                    let $field: $fty = $crate::impl_json_struct!(
                        @extract obj,
                        options,
                        $crate::impl_json_struct!(@key $field $(, $wire_name)?),
                        $($default)?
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
    (@extract $obj:ident, $options:ident, $key:expr,) => {
        $crate::System::Text::Json::extract_object_field_with_options($obj, $key, $options)
    };
    (@extract $obj:ident, $options:ident, $key:expr, $default:expr) => {
        $crate::System::Text::Json::extract_object_field_or_else($obj, $key, $options, || $default)
    };
}

/// ユニット列挙型に `JsonSerialize` / `JsonDeserialize` / `From<Enum> for JsonValue` を実装する軽量マクロ
///
/// `Variant => "wire"` 形式で文字列表現を指定でき、`=> "wire"` を省略するとバリアント名をそのまま使用します。
#[macro_export]
macro_rules! impl_json_enum {
    ($ty:ty { $( $variant:ident $(=> $wire_name:literal)? ),+ $(,)? }) => {
        impl $crate::System::Text::Json::JsonSerialize for $ty {
            fn serialize_json(
                &self,
                writer: &mut $crate::System::Text::Json::JsonWriter,
            ) -> $crate::System::Text::Json::JsonResult<()> {
                let wire: &str = match self {
                    $(
                        Self::$variant => $crate::impl_json_enum!(@wire $variant $(, $wire_name)?),
                    )+
                };
                writer.write_str(wire);
                ::core::result::Result::Ok(())
            }
        }

        impl $crate::System::Text::Json::JsonDeserialize for $ty {
            fn from_json_value(
                value: &$crate::System::Text::Json::JsonValue,
            ) -> $crate::System::Text::Json::JsonResult<Self> {
                Self::from_json_value_with_options(
                    value,
                    &$crate::System::Text::Json::JsonOptions::new(),
                )
            }

            fn from_json_value_with_options(
                value: &$crate::System::Text::Json::JsonValue,
                options: &$crate::System::Text::Json::JsonOptions,
            ) -> $crate::System::Text::Json::JsonResult<Self> {
                let s = value.as_str().ok_or_else(|| {
                    $crate::System::Text::Json::JsonError::type_mismatch("enum string")
                })?;
                $(
                    if s == $crate::impl_json_enum!(@wire $variant $(, $wire_name)?) {
                        return ::core::result::Result::Ok(Self::$variant);
                    }
                )+
                if options.property_name_case_insensitive {
                    $(
                        if s.eq_ignore_ascii_case(
                            $crate::impl_json_enum!(@wire $variant $(, $wire_name)?),
                        ) {
                            return ::core::result::Result::Ok(Self::$variant);
                        }
                    )+
                }
                ::core::result::Result::Err(
                    $crate::System::Text::Json::JsonError::invalid_value(
                        "未知の列挙型バリアント文字列です",
                    ),
                )
            }
        }

        impl ::core::convert::From<$ty> for $crate::System::Text::Json::JsonValue {
            fn from(value: $ty) -> Self {
                type __DotrsJsonEnum = $ty;
                let wire: &str = match value {
                    $(
                        __DotrsJsonEnum::$variant => {
                            $crate::impl_json_enum!(@wire $variant $(, $wire_name)?)
                        }
                    )+
                };
                Self::from(wire)
            }
        }
    };
    (@wire $variant:ident) => {
        ::core::stringify!($variant)
    };
    (@wire $variant:ident, $wire_name:literal) => {
        $wire_name
    };
}
