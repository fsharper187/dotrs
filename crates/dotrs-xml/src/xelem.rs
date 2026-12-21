use alloc::string::String;
use alloc::vec::Vec;

use crate::namespace::{XML_NS_URI, XMLNS_URI};
use crate::xname::{XName, XNamespace};

/// XML 要素の属性ノード（`.NET` `XAttribute` 整合）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XAttribute {
    name: XName,
    prefix: Option<String>,
    value: String,
}

impl XAttribute {
    /// 新しい属性ノードを生成します。
    pub fn new(name: XName, value: impl Into<String>) -> Self {
        Self {
            name,
            prefix: None,
            value: value.into(),
        }
    }

    /// 元の接頭辞を保持したまま属性ノードを生成します。
    pub fn with_prefix(name: XName, prefix: Option<String>, value: impl Into<String>) -> Self {
        Self {
            name,
            prefix: prefix.filter(|p| !p.is_empty()),
            value: value.into(),
        }
    }

    pub fn name(&self) -> &XName {
        &self.name
    }

    pub fn prefix(&self) -> Option<&str> {
        self.prefix.as_deref()
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn set_value(&mut self, value: impl Into<String>) {
        self.value = value.into();
    }

    /// `xmlns` または `xmlns:prefix` の名前空間宣言属性かを判定します。
    pub fn is_namespace_declaration(&self) -> bool {
        self.name.namespace_name() == XMLNS_URI
            || (self.prefix.is_none()
                && self.name.namespace().is_empty()
                && self.name.local_name() == "xmlns")
            || self.prefix.as_deref() == Some("xmlns")
    }
}

/// DTD 宣言ノード情報（`.NET` `XDocumentType` 整合）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XDocumentType {
    pub name: String,
    pub public_id: Option<String>,
    pub system_id: Option<String>,
    pub internal_subset: Option<String>,
}

/// XML ツリーを構成するノード（`.NET` `XNode` 整合）
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum XNode {
    Element(XElement),
    Text(String),
    CData(String),
    Comment(String),
    ProcessingInstruction { target: String, data: String },
    DocumentType(XDocumentType),
}

/// XML 要素ノード（`.NET` `XElement` 整合・全走査は非再帰）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XElement {
    name: XName,
    prefix: Option<String>,
    attributes: Vec<XAttribute>,
    nodes: Vec<XNode>,
}

impl XElement {
    /// 空の要素ノードを生成します。
    pub fn new(name: XName) -> Self {
        Self {
            name,
            prefix: None,
            attributes: Vec::new(),
            nodes: Vec::new(),
        }
    }

    /// 単一テキスト値を持つ要素ノードを生成します。
    pub fn with_value(name: XName, value: impl Into<String>) -> Self {
        let mut elem = Self::new(name);
        elem.set_value(value);
        elem
    }

    /// 接頭辞・属性・子ノードを指定して要素ノードを構築します。
    pub fn from_parts(
        name: XName,
        prefix: Option<String>,
        attributes: Vec<XAttribute>,
        nodes: Vec<XNode>,
    ) -> Self {
        Self {
            name,
            prefix: prefix.filter(|p| !p.is_empty()),
            attributes,
            nodes,
        }
    }

    pub fn name(&self) -> &XName {
        &self.name
    }

    pub fn set_name(&mut self, name: XName) {
        self.name = name;
    }

    pub fn prefix(&self) -> Option<&str> {
        self.prefix.as_deref()
    }

    pub fn set_prefix(&mut self, prefix: Option<String>) {
        self.prefix = prefix.filter(|p| !p.is_empty());
    }

    /// 子孫の `Text` および `CData` のみを出現順に連結して返します（`Comment` / `ProcessingInstruction` は除外）。
    ///
    /// `.NET` の `XElement.Value` と同一の意味論を非再帰走査で実装します。
    pub fn value(&self) -> String {
        let mut out = String::new();
        let mut stack: Vec<&[XNode]> = Vec::new();
        stack.push(&self.nodes);
        while let Some(slice) = stack.pop() {
            let mut idx = 0usize;
            while let Some(node) = slice.get(idx) {
                idx = idx.saturating_add(1);
                match node {
                    XNode::Text(t) | XNode::CData(t) => out.push_str(t),
                    XNode::Element(child) => {
                        if let Some(rest) = slice.get(idx..)
                            && !rest.is_empty()
                        {
                            stack.push(rest);
                        }
                        stack.push(&child.nodes);
                        break;
                    }
                    XNode::Comment(_)
                    | XNode::ProcessingInstruction { .. }
                    | XNode::DocumentType(_) => {}
                }
            }
        }
        out
    }

    /// 既存子ノードを置換してテキスト内容を設定します（空文字列なら子ノード空）。
    pub fn set_value(&mut self, value: impl Into<String>) {
        self.nodes.clear();
        let s = value.into();
        if !s.is_empty() {
            self.nodes.push(XNode::Text(s));
        }
    }

    pub fn attributes(&self) -> &[XAttribute] {
        &self.attributes
    }

    pub fn attributes_mut(&mut self) -> &mut Vec<XAttribute> {
        &mut self.attributes
    }

    pub fn attribute(&self, name: &XName) -> Option<&XAttribute> {
        self.attributes.iter().find(|a| a.name() == name)
    }

    pub fn attribute_value(&self, name: &XName) -> Option<&str> {
        self.attribute(name).map(XAttribute::value)
    }

    pub fn attribute_by_local(&self, local_name: &str) -> Option<&XAttribute> {
        self.attributes
            .iter()
            .find(|a| !a.is_namespace_declaration() && a.name().local_name() == local_name)
    }

    /// 属性を追加・更新または削除（`None` 指定時）します（`.NET` `SetAttributeValue` 整合）。
    pub fn set_attribute_value(&mut self, name: XName, value: Option<&str>) {
        if let Some(pos) = self.attributes.iter().position(|a| a.name() == &name) {
            match value {
                Some(v) => {
                    if let Some(attr) = self.attributes.get_mut(pos) {
                        attr.set_value(v);
                    }
                }
                None => {
                    let _ = self.attributes.remove(pos);
                }
            }
        } else if let Some(v) = value {
            self.attributes.push(XAttribute::new(name, v));
        }
    }

    /// 属性ノードを末尾へ追加します（同名が存在する場合は置換）。
    pub fn add_attribute(&mut self, attr: XAttribute) {
        if let Some(pos) = self.attributes.iter().position(|a| a.name() == attr.name()) {
            if let Some(slot) = self.attributes.get_mut(pos) {
                *slot = attr;
            }
        } else {
            self.attributes.push(attr);
        }
    }

    pub fn nodes(&self) -> &[XNode] {
        &self.nodes
    }

    pub fn nodes_mut(&mut self) -> &mut Vec<XNode> {
        &mut self.nodes
    }

    pub fn add_node(&mut self, node: XNode) {
        self.nodes.push(node);
    }

    pub fn add_element(&mut self, element: XElement) {
        self.nodes.push(XNode::Element(element));
    }

    pub fn add_text(&mut self, text: impl Into<String>) {
        let s = text.into();
        if !s.is_empty() {
            self.nodes.push(XNode::Text(s));
        }
    }

    pub fn remove_nodes(&mut self) {
        self.nodes.clear();
    }

    /// 直下の指定名を持つ最初の子要素を返します。
    pub fn element(&self, name: &XName) -> Option<&XElement> {
        self.elements().find(|e| e.name() == name)
    }

    /// 直下の指定名を持つ最初の子要素への可変参照を返します。
    pub fn element_mut(&mut self, name: &XName) -> Option<&mut XElement> {
        for node in &mut self.nodes {
            if let XNode::Element(e) = node
                && e.name() == name
            {
                return Some(e);
            }
        }
        None
    }

    /// 直下の指定ローカル名を持つ最初の子要素を返します。
    pub fn element_by_local(&self, local_name: &str) -> Option<&XElement> {
        self.elements()
            .find(|e| e.name().local_name() == local_name)
    }

    /// 直下の全子要素を出現順に返すイテレータです。
    pub fn elements(&self) -> impl Iterator<Item = &XElement> {
        self.nodes.iter().filter_map(|n| match n {
            XNode::Element(e) => Some(e),
            _ => None,
        })
    }

    /// 直下の指定名を持つ全子要素を出現順に返すイテレータです。
    pub fn elements_named<'a>(&'a self, name: &'a XName) -> impl Iterator<Item = &'a XElement> {
        self.elements().filter(move |e| e.name() == name)
    }

    /// 全子孫要素を文書順（非再帰・深さ優先）で収集して返します。
    pub fn descendants(&self) -> Vec<&XElement> {
        let mut out = Vec::new();
        let mut stack: Vec<&[XNode]> = Vec::new();
        stack.push(&self.nodes);
        while let Some(slice) = stack.pop() {
            let mut idx = 0usize;
            while let Some(node) = slice.get(idx) {
                idx = idx.saturating_add(1);
                if let XNode::Element(child) = node {
                    out.push(child);
                    if let Some(rest) = slice.get(idx..)
                        && !rest.is_empty()
                    {
                        stack.push(rest);
                    }
                    stack.push(&child.nodes);
                    break;
                }
            }
        }
        out
    }

    /// 指定展開名を持つ全子孫要素を文書順（非再帰）で収集して返します。
    pub fn descendants_named(&self, name: &XName) -> Vec<&XElement> {
        self.descendants()
            .into_iter()
            .filter(|e| e.name() == name)
            .collect()
    }

    /// この要素自身で宣言されている（または要素自身が属する）デフォルト名前空間を返します。
    pub fn get_default_namespace(&self) -> XNamespace {
        for attr in &self.attributes {
            if attr.is_namespace_declaration()
                && attr.prefix().is_none()
                && attr.name().local_name() == "xmlns"
            {
                return XNamespace::new(attr.value());
            }
        }
        if self.prefix.is_none() {
            return self.name.namespace().clone();
        }
        XNamespace::none()
    }

    /// この要素上の `xmlns:prefix` 宣言（または予約 `xml`/`xmlns`・要素自身の接頭辞）から名前空間を解決します。
    pub fn get_namespace_of_prefix(&self, prefix: &str) -> Option<XNamespace> {
        if prefix == "xml" {
            return Some(XNamespace::xml());
        }
        if prefix == "xmlns" {
            return Some(XNamespace::xmlns());
        }
        for attr in &self.attributes {
            if attr.is_namespace_declaration()
                && attr.prefix() == Some("xmlns")
                && attr.name().local_name() == prefix
            {
                return Some(XNamespace::new(attr.value()));
            }
        }
        if self.prefix.as_deref() == Some(prefix) && !self.name.namespace().is_empty() {
            return Some(self.name.namespace().clone());
        }
        None
    }

    /// この要素上で指定名前空間に対応する接頭辞を返します。
    pub fn get_prefix_of_namespace(&self, ns: &XNamespace) -> Option<&str> {
        if ns.as_str() == XML_NS_URI {
            return Some("xml");
        }
        if ns.as_str() == XMLNS_URI {
            return Some("xmlns");
        }
        for attr in &self.attributes {
            if attr.is_namespace_declaration()
                && attr.prefix() == Some("xmlns")
                && attr.value() == ns.as_str()
            {
                return Some(attr.name().local_name());
            }
        }
        if self.name.namespace() == ns
            && let Some(p) = self.prefix.as_deref()
        {
            return Some(p);
        }
        None
    }

    /// `XElement` 単体をインデント整形（`SaveOptions::None`）で文字列化します。
    pub fn to_xml_string(&self) -> crate::error::XmlResult<String> {
        crate::xdoc_format::format_element(self, crate::options::SaveOptions::None)
    }

    /// `XElement` 単体を指定 `SaveOptions` で文字列化します。
    pub fn to_xml_string_with_options(
        &self,
        options: crate::options::SaveOptions,
    ) -> crate::error::XmlResult<String> {
        crate::xdoc_format::format_element(self, options)
    }

    /// XPath サブセットで一致する要素群を返します。
    pub fn xpath_elements(&self, expr: &str) -> crate::error::XmlResult<Vec<&XElement>> {
        crate::path::select_elements_from_elem(self, expr, None)
    }

    /// 名前空間マップ付き XPath サブセットで一致する要素群を返します。
    pub fn xpath_elements_with_ns(
        &self,
        expr: &str,
        ns_map: &crate::path::XmlNamespaceMap,
    ) -> crate::error::XmlResult<Vec<&XElement>> {
        crate::path::select_elements_from_elem(self, expr, Some(ns_map))
    }
}
