use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_core::System::Collections::{Dictionary, OrderedDictionary};
use dotrs_core::System::{DateOnly, JstDateTime, OffsetDateTime, TimeOnly, TimeSpan, UtcDateTime};

use crate::convert::XmlConvert;
use crate::error::{XmlError, XmlErrorKind, XmlResult};
use crate::xdoc::XDocument;
use crate::xelem::XElement;
use crate::xname::XName;

/// XML 要素から任意の Rust 型へ復元するためのトレイト
pub trait FromXml: Sized {
    fn from_xml_element(element: &XElement) -> XmlResult<Self>;
}

/// 任意の Rust 型を XML 要素へ変換するためのトレイト
pub trait ToXml {
    fn to_xml_element(&self, name: XName) -> XElement;
}

/// XML 文字列のルート要素を直接指定型 `T: FromXml` へ変換します。
pub fn from_xml_str<T: FromXml>(xml: &str) -> XmlResult<T> {
    let doc = XDocument::parse(xml)?;
    let Some(root) = doc.root() else {
        return Err(XmlError::new(
            XmlErrorKind::MissingRootElement,
            "XML 文書にルート要素が存在しません",
        ));
    };
    T::from_xml_element(root).map_err(|e| {
        let root_path = format!("/{}", root.name().local_name());
        e.with_non_empty_path_if_absent(&root_path)
    })
}

/// 指定型 `T: ToXml` をルート要素名付き XML 文字列へシリアライズします。
pub fn to_xml_string<T: ToXml>(root_name: &str, value: &T) -> XmlResult<String> {
    let root = value.to_xml_element(XName::local(root_name));
    XDocument::with_root(root).to_xml_string()
}

/// 要素パス付きエラーを自動生成する構造体デコーダ補助
pub struct XmlElementDecoder<'a> {
    element: &'a XElement,
    path_prefix: String,
    visited_children: BTreeSet<&'a str>,
    visited_attrs: BTreeSet<&'a str>,
}

impl<'a> XmlElementDecoder<'a> {
    /// 要素からデコーダを生成します。
    pub fn from_element(element: &'a XElement) -> Self {
        Self {
            element,
            path_prefix: format!("/{}", element.name().local_name()),
            visited_children: BTreeSet::new(),
            visited_attrs: BTreeSet::new(),
        }
    }

    /// 明示ルートパスを指定してデコーダを生成します。
    pub fn with_path(element: &'a XElement, path: impl Into<String>) -> Self {
        Self {
            element,
            path_prefix: path.into(),
            visited_children: BTreeSet::new(),
            visited_attrs: BTreeSet::new(),
        }
    }

    fn full_child_path(&self, name: &str) -> String {
        format!("{}/{name}", self.path_prefix.trim_end_matches('/'))
    }

    fn full_attr_path(&self, name: &str) -> String {
        format!("{}/@{name}", self.path_prefix.trim_end_matches('/'))
    }

    /// 必須子要素を取得して `T: FromXml` へ変換します。
    pub fn require_child<T: FromXml>(&mut self, local_name: &str) -> XmlResult<T> {
        let Some(child) = self.element.element_by_local(local_name) else {
            return Err(XmlError::new(
                XmlErrorKind::PathNotFound,
                format!("必須子要素 '<{local_name}>' が見つかりません"),
            )
            .with_path(self.full_child_path(local_name)));
        };
        self.visited_children.insert(child.name().local_name());
        T::from_xml_element(child).map_err(|e| {
            let child_path = self.full_child_path(local_name);
            e.with_path(child_path)
        })
    }

    /// 任意子要素を取得して `Option<T>` へ変換します。
    pub fn optional_child<T: FromXml>(&mut self, local_name: &str) -> XmlResult<Option<T>> {
        let Some(child) = self.element.element_by_local(local_name) else {
            return Ok(None);
        };
        self.visited_children.insert(child.name().local_name());
        T::from_xml_element(child)
            .map(Some)
            .map_err(|e| e.with_path(self.full_child_path(local_name)))
    }

    /// 指定ローカル名の全子要素を `Vec<T>` へ変換します。
    pub fn children_named<T: FromXml>(&mut self, local_name: &str) -> XmlResult<Vec<T>> {
        let mut out = Vec::new();
        for (idx, child) in self
            .element
            .elements()
            .filter(|e| e.name().local_name() == local_name)
            .enumerate()
        {
            self.visited_children.insert(child.name().local_name());
            let decoded = T::from_xml_element(child).map_err(|e| {
                e.with_path(format!(
                    "{}[{}]",
                    self.full_child_path(local_name),
                    idx.saturating_add(1)
                ))
            })?;
            out.push(decoded);
        }
        Ok(out)
    }

    /// 必須属性の値を取得し、パーサ関数で変換します。
    pub fn require_attr<T>(
        &mut self,
        local_name: &str,
        parse_fn: fn(&str) -> XmlResult<T>,
    ) -> XmlResult<T> {
        let Some(attr) = self.element.attribute_by_local(local_name) else {
            return Err(XmlError::new(
                XmlErrorKind::PathNotFound,
                format!("必須属性 '@{local_name}' が見つかりません"),
            )
            .with_path(self.full_attr_path(local_name)));
        };
        self.visited_attrs.insert(attr.name().local_name());
        parse_fn(attr.value()).map_err(|e| e.with_path(self.full_attr_path(local_name)))
    }

    /// 任意属性の値を取得し、存在すればパーサ関数で変換します。
    pub fn optional_attr<T>(
        &mut self,
        local_name: &str,
        parse_fn: fn(&str) -> XmlResult<T>,
    ) -> XmlResult<Option<T>> {
        let Some(attr) = self.element.attribute_by_local(local_name) else {
            return Ok(None);
        };
        self.visited_attrs.insert(attr.name().local_name());
        parse_fn(attr.value())
            .map(Some)
            .map_err(|e| e.with_path(self.full_attr_path(local_name)))
    }

    /// 子要素向けデコーダをパス継承付きで返します。
    pub fn subelement(&mut self, local_name: &str) -> XmlResult<XmlElementDecoder<'a>> {
        let Some(child) = self.element.element_by_local(local_name) else {
            return Err(XmlError::new(
                XmlErrorKind::PathNotFound,
                format!("必須子要素 '<{local_name}>' が見つかりません"),
            )
            .with_path(self.full_child_path(local_name)));
        };
        self.visited_children.insert(child.name().local_name());
        Ok(XmlElementDecoder::with_path(
            child,
            self.full_child_path(local_name),
        ))
    }

    /// 未読の未知子要素が残っていないか厳格検証します。
    pub fn finish_strict(self) -> XmlResult<()> {
        for child in self.element.elements() {
            let loc = child.name().local_name();
            if !self.visited_children.contains(loc) {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidValue,
                    format!("未知の子要素 '<{loc}>' が含まれています"),
                )
                .with_path(self.full_child_path(loc)));
            }
        }
        Ok(())
    }
}

impl FromXml for XElement {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        Ok(element.clone())
    }
}

impl ToXml for XElement {
    fn to_xml_element(&self, name: XName) -> XElement {
        let mut cloned = self.clone();
        cloned.set_name(name);
        cloned
    }
}

impl FromXml for String {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        Ok(element.value())
    }
}

impl ToXml for String {
    fn to_xml_element(&self, name: XName) -> XElement {
        XElement::with_value(name, self.clone())
    }
}

impl ToXml for &str {
    fn to_xml_element(&self, name: XName) -> XElement {
        XElement::with_value(name, *self)
    }
}

impl FromXml for bool {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        XmlConvert::to_boolean(&element.value())
    }
}

impl ToXml for bool {
    fn to_xml_element(&self, name: XName) -> XElement {
        XElement::with_value(name, XmlConvert::format_boolean(*self))
    }
}

macro_rules! impl_signed_xml {
    ($ty:ty, $label:literal) => {
        impl FromXml for $ty {
            fn from_xml_element(element: &XElement) -> XmlResult<Self> {
                let n = XmlConvert::to_i64(&element.value())?;
                <$ty>::try_from(n).map_err(|_| {
                    XmlError::new(
                        XmlErrorKind::ValueOutOfRange,
                        concat!("整数値が ", $label, " の表現範囲外です"),
                    )
                })
            }
        }
        impl ToXml for $ty {
            fn to_xml_element(&self, name: XName) -> XElement {
                XElement::with_value(name, XmlConvert::format_i64(*self as i64))
            }
        }
    };
}

impl_signed_xml!(i8, "i8");
impl_signed_xml!(i16, "i16");
impl_signed_xml!(i32, "i32");
impl_signed_xml!(i64, "i64");
impl_signed_xml!(isize, "isize");

macro_rules! impl_unsigned_xml {
    ($ty:ty, $label:literal) => {
        impl FromXml for $ty {
            fn from_xml_element(element: &XElement) -> XmlResult<Self> {
                let n = XmlConvert::to_u64(&element.value())?;
                <$ty>::try_from(n).map_err(|_| {
                    XmlError::new(
                        XmlErrorKind::ValueOutOfRange,
                        concat!("符号なし整数値が ", $label, " の表現範囲外です"),
                    )
                })
            }
        }
        impl ToXml for $ty {
            fn to_xml_element(&self, name: XName) -> XElement {
                XElement::with_value(name, XmlConvert::format_u64(*self as u64))
            }
        }
    };
}

impl_unsigned_xml!(u8, "u8");
impl_unsigned_xml!(u16, "u16");
impl_unsigned_xml!(u32, "u32");
impl_unsigned_xml!(u64, "u64");
impl_unsigned_xml!(usize, "usize");

impl FromXml for f32 {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        XmlConvert::to_f32(&element.value())
    }
}

impl ToXml for f32 {
    fn to_xml_element(&self, name: XName) -> XElement {
        XElement::with_value(name, XmlConvert::format_f32(*self))
    }
}

impl FromXml for f64 {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        XmlConvert::to_f64(&element.value())
    }
}

impl ToXml for f64 {
    fn to_xml_element(&self, name: XName) -> XElement {
        XElement::with_value(name, XmlConvert::format_f64(*self))
    }
}

impl FromXml for UtcDateTime {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        XmlConvert::to_utc_date_time(&element.value())
    }
}

impl ToXml for UtcDateTime {
    fn to_xml_element(&self, name: XName) -> XElement {
        XElement::with_value(name, XmlConvert::format_utc_date_time(*self))
    }
}

impl FromXml for OffsetDateTime {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        XmlConvert::to_offset_date_time(&element.value())
    }
}

impl ToXml for OffsetDateTime {
    fn to_xml_element(&self, name: XName) -> XElement {
        XElement::with_value(name, XmlConvert::format_offset_date_time(*self))
    }
}

impl FromXml for JstDateTime {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        XmlConvert::to_jst_date_time(&element.value())
    }
}

impl ToXml for JstDateTime {
    fn to_xml_element(&self, name: XName) -> XElement {
        XElement::with_value(name, XmlConvert::format_jst_date_time(*self))
    }
}

impl FromXml for DateOnly {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        XmlConvert::to_date_only(&element.value())
    }
}

impl ToXml for DateOnly {
    fn to_xml_element(&self, name: XName) -> XElement {
        XElement::with_value(name, XmlConvert::format_date_only(*self))
    }
}

impl FromXml for TimeOnly {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        XmlConvert::to_time_only(&element.value())
    }
}

impl ToXml for TimeOnly {
    fn to_xml_element(&self, name: XName) -> XElement {
        XElement::with_value(name, XmlConvert::format_time_only(*self))
    }
}

impl FromXml for TimeSpan {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        XmlConvert::to_time_span(&element.value())
    }
}

impl ToXml for TimeSpan {
    fn to_xml_element(&self, name: XName) -> XElement {
        XElement::with_value(name, XmlConvert::format_time_span(*self))
    }
}

impl<T: FromXml> FromXml for Option<T> {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        if element.nodes().is_empty() {
            Ok(None)
        } else {
            T::from_xml_element(element).map(Some)
        }
    }
}

impl<T: ToXml> ToXml for Option<T> {
    fn to_xml_element(&self, name: XName) -> XElement {
        match self {
            Some(v) => v.to_xml_element(name),
            None => XElement::new(name),
        }
    }
}

impl<T: FromXml> FromXml for Vec<T> {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        let mut out = Vec::new();
        for (idx, child) in element.elements().enumerate() {
            let item = T::from_xml_element(child).map_err(|e| {
                e.with_path(format!(
                    "/{}/{}[{}]",
                    element.name().local_name(),
                    child.name().local_name(),
                    idx.saturating_add(1)
                ))
            })?;
            out.push(item);
        }
        Ok(out)
    }
}

impl<T: ToXml> ToXml for Vec<T> {
    fn to_xml_element(&self, name: XName) -> XElement {
        let mut parent = XElement::new(name);
        for item in self {
            parent.add_element(item.to_xml_element(XName::local("item")));
        }
        parent
    }
}

impl<T: FromXml> FromXml for Dictionary<String, T> {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        let mut out = Dictionary::new();
        for child in element.elements() {
            let key = String::from(child.name().local_name());
            let val = T::from_xml_element(child)
                .map_err(|e| e.with_path(format!("/{}/{key}", element.name().local_name())))?;
            out.insert(key, val);
        }
        Ok(out)
    }
}

impl<T: ToXml> ToXml for Dictionary<String, T> {
    fn to_xml_element(&self, name: XName) -> XElement {
        let mut parent = XElement::new(name);
        for (k, v) in self.iter() {
            parent.add_element(v.to_xml_element(XName::local(k.as_str())));
        }
        parent
    }
}

impl<T: FromXml> FromXml for OrderedDictionary<String, T> {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        let mut out = OrderedDictionary::new();
        for child in element.elements() {
            let key = String::from(child.name().local_name());
            let val = T::from_xml_element(child)
                .map_err(|e| e.with_path(format!("/{}/{key}", element.name().local_name())))?;
            out.insert(key, val);
        }
        Ok(out)
    }
}

impl<T: ToXml> ToXml for OrderedDictionary<String, T> {
    fn to_xml_element(&self, name: XName) -> XElement {
        let mut parent = XElement::new(name);
        for (k, v) in self.iter() {
            parent.add_element(v.to_xml_element(XName::local(k.as_str())));
        }
        parent
    }
}

impl<T: FromXml> FromXml for BTreeMap<String, T> {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        let mut out = BTreeMap::new();
        for child in element.elements() {
            let key = String::from(child.name().local_name());
            let val = T::from_xml_element(child)
                .map_err(|e| e.with_path(format!("/{}/{key}", element.name().local_name())))?;
            out.insert(key, val);
        }
        Ok(out)
    }
}

impl<T: ToXml> ToXml for BTreeMap<String, T> {
    fn to_xml_element(&self, name: XName) -> XElement {
        let mut parent = XElement::new(name);
        for (k, v) in self {
            parent.add_element(v.to_xml_element(XName::local(k.as_str())));
        }
        parent
    }
}
