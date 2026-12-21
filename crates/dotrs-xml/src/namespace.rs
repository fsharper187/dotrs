use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::{XmlError, XmlErrorKind, XmlResult};

/// 予約済み `xml` 接頭辞の名前空間 URI
pub const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";
/// 予約済み `xmlns` 接頭辞の名前空間 URI
pub const XMLNS_URI: &str = "http://www.w3.org/2000/xmlns/";

#[derive(Clone, Debug)]
struct NsBinding {
    prefix: Option<String>,
    uri: String,
}

/// 要素スコープごとの名前空間束縛を非再帰管理するスタック
#[derive(Clone, Debug)]
pub(crate) struct NamespaceStack {
    bindings: Vec<NsBinding>,
    frames: Vec<usize>,
}

impl NamespaceStack {
    pub(crate) fn new() -> Self {
        Self {
            bindings: Vec::new(),
            frames: Vec::new(),
        }
    }

    /// 要素開始時に新しい名前空間スコープフレームを開きます。
    pub(crate) fn push_scope(&mut self) {
        self.frames.push(self.bindings.len());
    }

    /// 要素終了時に現在のスコープフレームで追加された束縛を破棄します。
    pub(crate) fn pop_scope(&mut self) {
        if let Some(mark) = self.frames.pop() {
            self.bindings.truncate(mark);
        }
    }

    /// Namespaces in XML 1.0 の予約規則を検証して束縛を現在のスコープへ登録します。
    pub(crate) fn bind(&mut self, prefix: Option<&str>, uri: &str) -> XmlResult<()> {
        match prefix {
            None => {
                if uri == XML_NS_URI {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidNamespace,
                        "デフォルト名前空間に xml 名前空間 URI は束縛できません",
                    ));
                }
                if uri == XMLNS_URI {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidNamespace,
                        "デフォルト名前空間に xmlns 名前空間 URI は束縛できません",
                    ));
                }
                self.bindings.push(NsBinding {
                    prefix: None,
                    uri: String::from(uri),
                });
                Ok(())
            }
            Some("xmlns") => Err(XmlError::new(
                XmlErrorKind::InvalidNamespace,
                "接頭辞 'xmlns' は再宣言・束縛できません",
            )),
            Some("xml") => {
                if uri != XML_NS_URI {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidNamespace,
                        format!(
                            "接頭辞 'xml' は '{XML_NS_URI}' 以外の URI ('{uri}') に束縛できません"
                        ),
                    ));
                }
                Ok(())
            }
            Some(p) => {
                if uri.is_empty() {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidNamespace,
                        format!("Namespaces in XML 1.0 では接頭辞 '{p}' を空 URI で解除できません"),
                    ));
                }
                if uri == XML_NS_URI {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidNamespace,
                        format!("接頭辞 '{p}' に予約 URI '{XML_NS_URI}' は束縛できません"),
                    ));
                }
                if uri == XMLNS_URI {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidNamespace,
                        format!("接頭辞 '{p}' に予約 URI '{XMLNS_URI}' は束縛できません"),
                    ));
                }
                self.bindings.push(NsBinding {
                    prefix: Some(String::from(p)),
                    uri: String::from(uri),
                });
                Ok(())
            }
        }
    }

    /// 要素名用の名前空間 URI を解決します（接頭辞なしの場合はデフォルト名前空間を適用）。
    pub(crate) fn resolve_element(&self, prefix: Option<&str>) -> XmlResult<&str> {
        match prefix {
            None => Ok(self.default_namespace()),
            Some("xml") => Ok(XML_NS_URI),
            Some("xmlns") => Err(XmlError::new(
                XmlErrorKind::InvalidNamespace,
                "要素名の接頭辞に 'xmlns' は使用できません",
            )),
            Some(p) => self.lookup_prefix(p).ok_or_else(|| {
                XmlError::new(
                    XmlErrorKind::UndefinedPrefix,
                    format!("要素名の名前空間接頭辞 '{p}' が未定義です"),
                )
            }),
        }
    }

    /// 属性名用の名前空間 URI を解決します（接頭辞なしの通常属性は常に空 URI）。
    pub(crate) fn resolve_attribute(&self, prefix: Option<&str>, local: &str) -> XmlResult<&str> {
        match prefix {
            None => {
                if local == "xmlns" {
                    Ok(XMLNS_URI)
                } else {
                    // デフォルト名前空間は接頭辞なし属性には絶対に適用しない
                    Ok("")
                }
            }
            Some("xmlns") => Ok(XMLNS_URI),
            Some("xml") => Ok(XML_NS_URI),
            Some(p) => self.lookup_prefix(p).ok_or_else(|| {
                XmlError::new(
                    XmlErrorKind::UndefinedPrefix,
                    format!("属性名の名前空間接頭辞 '{p}' が未定義です"),
                )
            }),
        }
    }

    /// 現在のデフォルト名前空間 URI を返します（未設定時は空文字列）。
    pub(crate) fn default_namespace(&self) -> &str {
        for binding in self.bindings.iter().rev() {
            if binding.prefix.is_none() {
                return binding.uri.as_str();
            }
        }
        ""
    }

    /// 接頭辞に対応する現在の名前空間 URI を検索します。
    pub(crate) fn lookup_prefix(&self, prefix: &str) -> Option<&str> {
        if prefix == "xml" {
            return Some(XML_NS_URI);
        }
        if prefix == "xmlns" {
            return Some(XMLNS_URI);
        }
        for binding in self.bindings.iter().rev() {
            if binding.prefix.as_deref() == Some(prefix) {
                return Some(binding.uri.as_str());
            }
        }
        None
    }

    /// 現在有効な `(prefix, uri)` が既に完全一致で束縛されているかを返します。
    pub(crate) fn is_bound_to(&self, prefix: Option<&str>, uri: &str) -> bool {
        match prefix {
            None => self.default_namespace() == uri,
            Some("xml") => uri == XML_NS_URI,
            Some("xmlns") => uri == XMLNS_URI,
            Some(p) => self.lookup_prefix(p) == Some(uri),
        }
    }
}
