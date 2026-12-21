use alloc::format;
use alloc::string::String;
use core::fmt;

use crate::char_rules::validate_nc_name;
use crate::error::{XmlError, XmlErrorKind, XmlResult};
use crate::namespace::{XML_NS_URI, XMLNS_URI};

/// XML 名前空間 URI を表す値型（`.NET` `XNamespace` 整合）
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct XNamespace {
    uri: String,
}

impl XNamespace {
    /// 空名前空間（名前空間なし）を返します。
    pub const fn none() -> Self {
        Self { uri: String::new() }
    }

    /// 予約 `xml` 名前空間（`http://www.w3.org/XML/1998/namespace`）を返します。
    pub fn xml() -> Self {
        Self {
            uri: String::from(XML_NS_URI),
        }
    }

    /// 予約 `xmlns` 名前空間（`http://www.w3.org/2000/xmlns/`）を返します。
    pub fn xmlns() -> Self {
        Self {
            uri: String::from(XMLNS_URI),
        }
    }

    /// 任意の URI 文字列から `XNamespace` を構築します。
    pub fn new(uri: impl Into<String>) -> Self {
        Self { uri: uri.into() }
    }

    /// 名前空間 URI 文字列を返します。
    pub fn as_str(&self) -> &str {
        &self.uri
    }

    /// 空名前空間であるかを返します。
    pub fn is_empty(&self) -> bool {
        self.uri.is_empty()
    }

    /// この名前空間とローカル名を組み合わせた `XName` を返します。
    pub fn get_name(&self, local_name: impl Into<String>) -> XName {
        XName {
            namespace: self.clone(),
            local_name: local_name.into(),
        }
    }
}

impl fmt::Display for XNamespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.uri)
    }
}

impl From<&str> for XNamespace {
    fn from(uri: &str) -> Self {
        Self::new(uri)
    }
}

impl From<String> for XNamespace {
    fn from(uri: String) -> Self {
        Self { uri }
    }
}

/// 名前空間 URI とローカル名の組を表す XML 展開名（`.NET` `XName` 整合・Clark 記法対応）
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct XName {
    namespace: XNamespace,
    local_name: String,
}

impl XName {
    /// 名前空間とローカル名から `XName` を構築します。
    pub fn new(namespace: XNamespace, local_name: impl Into<String>) -> Self {
        Self {
            namespace,
            local_name: local_name.into(),
        }
    }

    /// 名前空間なしのローカル名から `XName` を構築します。
    pub fn local(local_name: impl Into<String>) -> Self {
        Self {
            namespace: XNamespace::none(),
            local_name: local_name.into(),
        }
    }

    /// ローカル名を `NCName` 検証したうえで `XName` を生成します。
    pub fn create(namespace_uri: &str, local_name: &str) -> XmlResult<Self> {
        validate_nc_name(local_name, 65_536)?;
        Ok(Self {
            namespace: XNamespace::new(namespace_uri),
            local_name: String::from(local_name),
        })
    }

    /// Clark 記法（`"{http://example.com}item"`）またはローカル名（`"item"`）を解析して `XName` を生成します。
    pub fn parse(expanded_name: &str) -> XmlResult<Self> {
        if expanded_name.is_empty() {
            return Err(XmlError::new(
                XmlErrorKind::InvalidName,
                "XName 文字列が空です",
            ));
        }
        if let Some(after_open) = expanded_name.strip_prefix('{') {
            let Some(close_idx) = after_open.find('}') else {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidName,
                    format!("Clark 記法 '{expanded_name}' の閉じ '}}' が見つかりません"),
                ));
            };
            let uri = after_open.get(..close_idx).unwrap_or("");
            if uri.is_empty() {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidName,
                    format!("Clark 記法 '{expanded_name}' の名前空間 URI が空です"),
                ));
            }
            let local = after_open.get(close_idx.saturating_add(1)..).unwrap_or("");
            if local.is_empty() {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidName,
                    format!("Clark 記法 '{expanded_name}' のローカル名が空です"),
                ));
            }
            validate_nc_name(local, 65_536)?;
            Ok(Self {
                namespace: XNamespace::new(uri),
                local_name: String::from(local),
            })
        } else {
            validate_nc_name(expanded_name, 65_536)?;
            Ok(Self {
                namespace: XNamespace::none(),
                local_name: String::from(expanded_name),
            })
        }
    }

    /// ローカル名を返します。
    pub fn local_name(&self) -> &str {
        &self.local_name
    }

    /// 名前空間への参照を返します。
    pub fn namespace(&self) -> &XNamespace {
        &self.namespace
    }

    /// 名前空間 URI 文字列を返します（なしの場合は `""`）。
    pub fn namespace_name(&self) -> &str {
        self.namespace.as_str()
    }
}

impl fmt::Display for XName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.namespace.is_empty() {
            f.write_str(&self.local_name)
        } else {
            write!(f, "{{{}}}{}", self.namespace.as_str(), self.local_name)
        }
    }
}

impl From<&str> for XName {
    fn from(s: &str) -> Self {
        if let Some(after_open) = s.strip_prefix('{')
            && let Some(close_idx) = after_open.find('}')
        {
            let uri = after_open.get(..close_idx).unwrap_or("");
            let local = after_open.get(close_idx.saturating_add(1)..).unwrap_or("");
            return Self::new(XNamespace::new(uri), local);
        }
        Self::local(s)
    }
}
