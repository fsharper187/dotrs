use alloc::string::String;
use alloc::vec::Vec;
use dotrs_core::System::IO::Read;

use crate::encoding_io::encode_xml_string;
use crate::error::{XmlError, XmlErrorKind, XmlResult};
use crate::options::{SaveOptions, XmlEncoding, XmlReaderSettings};
use crate::path::XmlNamespaceMap;
use crate::reader::XmlReader;
use crate::xdoc_builder::build_document_from_reader;
use crate::xdoc_format::format_document;
use crate::xdoc_lossless::{LosslessDocument, render_lossless_document};
use crate::xdoc_lossless_parse::parse_lossless_from_decoded;
use crate::xelem::{XDocumentType, XElement, XNode};

/// XML 宣言ノード（`.NET` `XDeclaration` 整合）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XDeclaration {
    pub version: String,
    pub encoding: Option<String>,
    pub standalone: Option<String>,
}

impl XDeclaration {
    /// 新しい XML 宣言を生成します。
    pub fn new(
        version: impl Into<String>,
        encoding: Option<String>,
        standalone: Option<String>,
    ) -> Self {
        Self {
            version: version.into(),
            encoding,
            standalone,
        }
    }
}

/// 第 2 層統合 XML 文書モデル（整形ツリー＋無損失 1 バイト一致保持の双方をサポート）
#[derive(Clone, Debug)]
pub struct XDocument {
    declaration: Option<XDeclaration>,
    nodes: Vec<XNode>,
    pub(crate) lossless: Option<LosslessDocument>,
}

impl Default for XDocument {
    fn default() -> Self {
        Self::new()
    }
}

impl XDocument {
    /// 空の `XDocument` を生成します。
    pub const fn new() -> Self {
        Self {
            declaration: None,
            nodes: Vec::new(),
            lossless: None,
        }
    }

    /// ルート要素を持つ `XDocument` を生成します。
    pub fn with_root(root: XElement) -> Self {
        let mut doc = Self::new();
        doc.nodes.push(XNode::Element(root));
        doc
    }

    /// 宣言とルートノード列から内部構築します。
    pub(crate) fn from_parts(declaration: Option<XDeclaration>, nodes: Vec<XNode>) -> Self {
        Self {
            declaration,
            nodes,
            lossless: None,
        }
    }

    /// 既定設定で文字列を解析して `XDocument` を生成します。
    pub fn parse(xml: &str) -> XmlResult<Self> {
        Self::parse_with_settings(xml, &XmlReaderSettings::default())
    }

    /// 指定設定で文字列を解析して `XDocument` を生成します。
    pub fn parse_with_settings(xml: &str, settings: &XmlReaderSettings) -> XmlResult<Self> {
        let mut reader = XmlReader::create_from_str_with_settings(xml, settings.clone())?;
        build_document_from_reader(&mut reader, settings.quota.max_nodes)
    }

    /// 既定設定でバイト列（自動文字コード判別付き）から `XDocument` を読み込みます。
    pub fn load_bytes(bytes: &[u8]) -> XmlResult<Self> {
        Self::load_bytes_with_settings(bytes, &XmlReaderSettings::default())
    }

    /// 指定設定でバイト列（自動文字コード判別付き）から `XDocument` を読み込みます。
    pub fn load_bytes_with_settings(bytes: &[u8], settings: &XmlReaderSettings) -> XmlResult<Self> {
        let mut reader = XmlReader::create_from_bytes_with_settings(bytes, settings.clone())?;
        build_document_from_reader(&mut reader, settings.quota.max_nodes)
    }

    /// `Read` ストリームから `XDocument` を読み込みます。
    pub fn load_reader<R: Read>(reader: &mut R) -> XmlResult<Self> {
        Self::load_reader_with_settings(reader, &XmlReaderSettings::default())
    }

    /// 指定設定で `Read` ストリームから `XDocument` を読み込みます。
    pub fn load_reader_with_settings<R: Read>(
        reader: &mut R,
        settings: &XmlReaderSettings,
    ) -> XmlResult<Self> {
        let mut xr = XmlReader::create_from_reader_with_settings(reader, settings.clone())?;
        build_document_from_reader(&mut xr, settings.quota.max_nodes)
    }

    /// 既定設定で文字列を無損失解析し、未編集時の 1 バイト一致往復と非破壊部分編集を可能にします。
    pub fn parse_lossless(xml: &str) -> XmlResult<Self> {
        Self::parse_lossless_with_settings(xml, &XmlReaderSettings::default())
    }

    /// 指定設定で文字列を無損失解析します。
    pub fn parse_lossless_with_settings(
        xml: &str,
        settings: &XmlReaderSettings,
    ) -> XmlResult<Self> {
        let mut doc = Self::parse_with_settings(xml, settings)?;
        let (raw_bom, body) = if let Some(stripped) = xml.strip_prefix('\u{FEFF}') {
            (b"\xEF\xBB\xBF".to_vec(), stripped)
        } else {
            (Vec::new(), xml)
        };
        let enc = if raw_bom.is_empty() {
            XmlEncoding::Utf8
        } else {
            XmlEncoding::Utf8Bom
        };
        doc.lossless = Some(parse_lossless_from_decoded(
            body,
            raw_bom,
            enc,
            settings.clone(),
        )?);
        Ok(doc)
    }

    /// 既定設定でバイト列（BOM・エンコーディング保持）を無損失解析します。
    pub fn load_bytes_lossless(bytes: &[u8]) -> XmlResult<Self> {
        Self::load_bytes_lossless_with_settings(bytes, &XmlReaderSettings::default())
    }

    /// 指定設定でバイト列を無損失解析します。
    pub fn load_bytes_lossless_with_settings(
        bytes: &[u8],
        settings: &XmlReaderSettings,
    ) -> XmlResult<Self> {
        let decoded = crate::encoding_io::decode_xml_bytes(
            bytes,
            settings.bom_policy,
            settings.quota.max_characters_in_document,
        )?;
        let mut doc = Self::parse_with_settings(&decoded.text, settings)?;
        doc.lossless = Some(parse_lossless_from_decoded(
            &decoded.text,
            decoded.raw_bom,
            decoded.detected_encoding,
            settings.clone(),
        )?);
        Ok(doc)
    }

    pub fn declaration(&self) -> Option<&XDeclaration> {
        self.declaration.as_ref()
    }

    pub fn set_declaration(&mut self, declaration: Option<XDeclaration>) {
        self.declaration = declaration;
    }

    pub fn document_type(&self) -> Option<&XDocumentType> {
        self.nodes.iter().find_map(|n| match n {
            XNode::DocumentType(dt) => Some(dt),
            _ => None,
        })
    }

    pub fn root(&self) -> Option<&XElement> {
        self.nodes.iter().find_map(|n| match n {
            XNode::Element(e) => Some(e),
            _ => None,
        })
    }

    pub fn root_mut(&mut self) -> Option<&mut XElement> {
        for node in &mut self.nodes {
            if let XNode::Element(e) = node {
                return Some(e);
            }
        }
        None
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

    /// 論理ツリーを無損失モード再同期で差し替えます。
    pub(crate) fn replace_tree_from_lossless(&mut self) -> XmlResult<()> {
        let Some(ref ll) = self.lossless else {
            return Ok(());
        };
        let xml_text = render_lossless_document(ll, false);
        let parsed = Self::parse_with_settings(&xml_text, &ll.settings)?;
        self.declaration = parsed.declaration;
        self.nodes = parsed.nodes;
        Ok(())
    }

    /// 既定整形オプション（`SaveOptions::None`）で XML 文字列を出力します。
    pub fn to_xml_string(&self) -> XmlResult<String> {
        self.to_xml_string_with_options(SaveOptions::None)
    }

    /// 指定 `SaveOptions` で XML 文字列を出力します。
    pub fn to_xml_string_with_options(&self, options: SaveOptions) -> XmlResult<String> {
        format_document(self, options)
    }

    /// 指定エンコーディングと `SaveOptions` でバイト列へ変換出力します。
    pub fn to_xml_bytes(&self, encoding: XmlEncoding, options: SaveOptions) -> XmlResult<Vec<u8>> {
        let s = self.to_xml_string_with_options(options)?;
        let write_bom = matches!(encoding, XmlEncoding::Utf8Bom);
        encode_xml_string(&s, encoding, write_bom)
    }

    /// 無損失保持モデルから 1 バイト完全一致の XML 文字列を返します。
    pub fn to_lossless_string(&self) -> XmlResult<String> {
        let Some(ref ll) = self.lossless else {
            return Err(XmlError::new(
                XmlErrorKind::InvalidOperation,
                "無損失モード (parse_lossless / load_bytes_lossless) で読み込まれていません",
            ));
        };
        Ok(render_lossless_document(ll, true))
    }

    /// 無損失保持モデルから元の BOM・エンコーディングを保ったバイト列を返します。
    pub fn to_lossless_bytes(&self) -> XmlResult<Vec<u8>> {
        let Some(ref ll) = self.lossless else {
            return Err(XmlError::new(
                XmlErrorKind::InvalidOperation,
                "無損失モード (parse_lossless / load_bytes_lossless) で読み込まれていません",
            ));
        };
        let body = render_lossless_document(ll, false);
        let mut out = ll.raw_bom.clone();
        let raw_enc = match ll.encoding {
            XmlEncoding::Utf8Bom => XmlEncoding::Utf8,
            XmlEncoding::Utf16LeBom => XmlEncoding::Utf16Le,
            XmlEncoding::Utf16BeBom => XmlEncoding::Utf16Be,
            other => other,
        };
        let encoded_body = crate::encoding_io::encode_raw_text(&body, raw_enc, false)?;
        out.extend_from_slice(&encoded_body);
        Ok(out)
    }

    /// XPath サブセットで一致する要素群を返します。
    pub fn xpath_elements(&self, expr: &str) -> XmlResult<Vec<&XElement>> {
        crate::path::select_elements_from_doc(self, expr, None)
    }

    /// 名前空間マップ付き XPath サブセットで一致する要素群を返します。
    pub fn xpath_elements_with_ns(
        &self,
        expr: &str,
        ns_map: &XmlNamespaceMap,
    ) -> XmlResult<Vec<&XElement>> {
        crate::path::select_elements_from_doc(self, expr, Some(ns_map))
    }

    /// XPath サブセットで最初に一致する要素を返します。
    pub fn xpath_first_element(&self, expr: &str) -> XmlResult<Option<&XElement>> {
        Ok(self.xpath_elements(expr)?.into_iter().next())
    }

    /// XPath サブセットで最初に一致する要素または属性の文字列値を返します。
    pub fn xpath_value(&self, expr: &str) -> XmlResult<Option<String>> {
        Ok(crate::path::select_values_from_doc(self, expr, None)?
            .into_iter()
            .next())
    }

    /// XPath サブセットで一致する全要素または属性の文字列値を返します。
    pub fn xpath_values(&self, expr: &str) -> XmlResult<Vec<String>> {
        crate::path::select_values_from_doc(self, expr, None)
    }
}
