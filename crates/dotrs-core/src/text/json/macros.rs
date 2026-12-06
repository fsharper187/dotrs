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
