use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::char_rules::{split_and_validate_qname, validate_name, validate_nc_name};
use crate::encoding_io::encode_xml_string;
use crate::error::{XmlError, XmlErrorKind, XmlResult};
use crate::namespace::{NamespaceStack, XML_NS_URI, XMLNS_URI};
use crate::options::{ConformanceLevel, XmlWriterSettings};
use crate::writer_esc::{
    escape_xml_attr_into, escape_xml_text_into, validate_cdata_text, validate_comment_text,
    validate_doctype, validate_pi,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriterState {
    Start,
    Prolog,
    ElementOpen,
    Content,
    Closed,
}

#[derive(Clone, Debug)]
struct WriterElement {
    name: String,
    has_child_element: bool,
    has_mixed_content: bool,
}

/// 非再帰状態機械ベースの XML ストリーミングライター（`.NET` `XmlWriter` 整合）
pub struct XmlWriter {
    settings: XmlWriterSettings,
    buf: String,
    state: WriterState,
    stack: Vec<WriterElement>,
    ns_stack: NamespaceStack,
    pending_ns_decls: Vec<(Option<String>, String)>,
    saw_root: bool,
    wrote_decl: bool,
}

impl XmlWriter {
    /// 既定設定（UTF-8 BOM なし・非インデント）の文字列ライターを生成します。
    pub fn new_string() -> Self {
        Self::with_settings(XmlWriterSettings::new())
    }

    /// 指定設定の文字列ライターを生成します。
    pub fn with_settings(settings: XmlWriterSettings) -> Self {
        Self {
            settings,
            buf: String::new(),
            state: WriterState::Start,
            stack: Vec::new(),
            ns_stack: NamespaceStack::new(),
            pending_ns_decls: Vec::new(),
            saw_root: false,
            wrote_decl: false,
        }
    }

    /// 設定を検証して文字列ライターを生成します。
    pub fn create_for_string(settings: XmlWriterSettings) -> XmlResult<Self> {
        if settings.check_characters {
            for ch in settings.indent_chars.chars() {
                if !matches!(ch, ' ' | '\t') {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidValue,
                        "indent_chars には空白またはタブのみ指定できます",
                    ));
                }
            }
            for ch in settings.new_line_chars.chars() {
                if !matches!(ch, '\r' | '\n') {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidValue,
                        "new_line_chars には改行文字 ('\\n' / '\\r\\n') のみ指定できます",
                    ));
                }
            }
        }
        Ok(Self::with_settings(settings))
    }

    /// XML 宣言（`<?xml version="1.0" encoding="..."?>`）を書き出します。
    pub fn write_start_document(&mut self) -> XmlResult<()> {
        self.write_start_document_inner(None)
    }

    /// `standalone` 指定付き XML 宣言を書き出します。
    pub fn write_start_document_standalone(&mut self, standalone: bool) -> XmlResult<()> {
        self.write_start_document_inner(Some(standalone))
    }

    fn write_start_document_inner(&mut self, standalone: Option<bool>) -> XmlResult<()> {
        if self.state != WriterState::Start || self.wrote_decl {
            return Err(XmlError::new(
                XmlErrorKind::InvalidOperation,
                "XML 宣言は文書先頭で 1 回のみ書き出せます",
            ));
        }
        if self.settings.omit_xml_declaration {
            self.state = WriterState::Prolog;
            return Ok(());
        }
        let enc_name = self.settings.encoding.header_name();
        self.buf.push_str("<?xml version=\"1.0\" encoding=\"");
        self.buf.push_str(enc_name);
        self.buf.push('"');
        if let Some(sa) = standalone {
            self.buf.push_str(" standalone=\"");
            self.buf.push_str(if sa { "yes" } else { "no" });
            self.buf.push('"');
        }
        self.buf.push_str("?>");
        self.wrote_decl = true;
        self.state = WriterState::Prolog;
        Ok(())
    }

    /// 未閉じの要素をすべて自動クローズして文書出力を完了します。
    pub fn write_end_document(&mut self) -> XmlResult<()> {
        if self.state == WriterState::Closed {
            return Ok(());
        }
        while !self.stack.is_empty() {
            self.write_end_element()?;
        }
        self.state = WriterState::Closed;
        Ok(())
    }

    /// 名前空間非指定（または QName 指定）の開始要素を書き出します。
    pub fn write_start_element(&mut self, name: &str) -> XmlResult<()> {
        validate_name(name, 65_536)?;
        self.begin_element_common(name, None, None)
    }

    /// 名前空間指定付きの開始要素を書き出します。
    pub fn write_start_element_ns(
        &mut self,
        prefix: Option<&str>,
        local_name: &str,
        ns_uri: &str,
    ) -> XmlResult<()> {
        validate_nc_name(local_name, 65_536)?;
        if let Some(p) = prefix
            && !p.is_empty()
        {
            validate_nc_name(p, 65_536)?;
        }
        let clean_prefix = prefix.filter(|p| !p.is_empty());
        let qname = match clean_prefix {
            Some(p) => format!("{p}:{local_name}"),
            None => String::from(local_name),
        };
        let ns_opt = if ns_uri.is_empty() && clean_prefix.is_none() {
            if !self.ns_stack.default_namespace().is_empty() {
                Some((None, String::new()))
            } else {
                None
            }
        } else if !ns_uri.is_empty() {
            if clean_prefix == Some("xml") && ns_uri == XML_NS_URI {
                None
            } else {
                Some((clean_prefix.map(String::from), String::from(ns_uri)))
            }
        } else {
            None
        };
        self.begin_element_common(&qname, ns_opt, clean_prefix)
    }

    fn begin_element_common(
        &mut self,
        qname: &str,
        auto_ns_decl: Option<(Option<String>, String)>,
        _prefix: Option<&str>,
    ) -> XmlResult<()> {
        if self.state == WriterState::Closed {
            return Err(XmlError::new(
                XmlErrorKind::InvalidOperation,
                "閉じられた XmlWriter には書き込めません",
            ));
        }
        if self.settings.conformance_level == ConformanceLevel::Document
            && self.stack.is_empty()
            && self.saw_root
        {
            return Err(XmlError::new(
                XmlErrorKind::MultipleRootElements,
                "Document モードでは複数のルート要素を書き出せません",
            ));
        }
        self.close_open_tag_if_needed()?;
        if self.stack.is_empty() {
            self.saw_root = true;
            if self.settings.indent && self.wrote_decl {
                self.buf.push_str(&self.settings.new_line_chars);
            }
        } else if self.settings.indent {
            let parent_mixed = self.stack.last().is_some_and(|e| e.has_mixed_content);
            if let Some(parent) = self.stack.last_mut() {
                parent.has_child_element = true;
            }
            if !parent_mixed {
                self.write_indent(self.stack.len());
            }
        } else if let Some(parent) = self.stack.last_mut() {
            parent.has_child_element = true;
        }

        self.ns_stack.push_scope();
        self.pending_ns_decls.clear();
        if let Some((pfx, uri)) = auto_ns_decl
            && !self.ns_stack.is_bound_to(pfx.as_deref(), &uri)
        {
            self.ns_stack.bind(pfx.as_deref(), &uri)?;
            self.pending_ns_decls.push((pfx, uri));
        }
        self.buf.push('<');
        self.buf.push_str(qname);
        self.stack.push(WriterElement {
            name: String::from(qname),
            has_child_element: false,
            has_mixed_content: false,
        });
        self.state = WriterState::ElementOpen;
        Ok(())
    }

    /// 属性（QName 指定）を現在の開始タグに書き出します。
    pub fn write_attribute_string(&mut self, name: &str, value: &str) -> XmlResult<()> {
        if self.state != WriterState::ElementOpen {
            return Err(XmlError::new(
                XmlErrorKind::InvalidOperation,
                "属性は開始要素の直後にのみ書き出せます",
            ));
        }
        split_and_validate_qname(name, 65_536)?;
        if name == "xmlns" {
            self.ns_stack.bind(None, value)?;
            self.pending_ns_decls.retain(|(p, _)| p.is_some());
        } else if let Some(pfx) = name.strip_prefix("xmlns:") {
            self.ns_stack.bind(Some(pfx), value)?;
            self.pending_ns_decls
                .retain(|(p, _)| p.as_deref() != Some(pfx));
        }
        self.write_attr_separator();
        self.buf.push_str(name);
        self.buf.push_str("=\"");
        escape_xml_attr_into(value, '"', self.settings.check_characters, &mut self.buf)?;
        self.buf.push('"');
        Ok(())
    }

    /// 名前空間指定付き属性を現在の開始タグに書き出します。
    pub fn write_attribute_string_ns(
        &mut self,
        prefix: Option<&str>,
        local_name: &str,
        ns_uri: &str,
        value: &str,
    ) -> XmlResult<()> {
        if self.state != WriterState::ElementOpen {
            return Err(XmlError::new(
                XmlErrorKind::InvalidOperation,
                "属性は開始要素の直後にのみ書き出せます",
            ));
        }
        validate_nc_name(local_name, 65_536)?;
        let clean_prefix = prefix.filter(|p| !p.is_empty());
        if let Some(p) = clean_prefix {
            validate_nc_name(p, 65_536)?;
        }
        if ns_uri == XMLNS_URI {
            if clean_prefix.is_none() && local_name == "xmlns" {
                return self.write_attribute_string("xmlns", value);
            }
            return self.write_attribute_string(&format!("xmlns:{local_name}"), value);
        }
        let qname = if !ns_uri.is_empty() && ns_uri != XML_NS_URI {
            let pfx = clean_prefix.ok_or_else(|| {
                XmlError::new(
                    XmlErrorKind::InvalidNamespace,
                    "名前空間付き属性には空でない接頭辞が必要です",
                )
            })?;
            if !self.ns_stack.is_bound_to(Some(pfx), ns_uri) {
                self.ns_stack.bind(Some(pfx), ns_uri)?;
                self.pending_ns_decls
                    .push((Some(String::from(pfx)), String::from(ns_uri)));
            }
            format!("{pfx}:{local_name}")
        } else {
            match clean_prefix {
                Some(p) => format!("{p}:{local_name}"),
                None => String::from(local_name),
            }
        };
        self.write_attr_separator();
        self.buf.push_str(&qname);
        self.buf.push_str("=\"");
        escape_xml_attr_into(value, '"', self.settings.check_characters, &mut self.buf)?;
        self.buf.push('"');
        Ok(())
    }

    fn flush_pending_ns_decls(&mut self) -> XmlResult<()> {
        if self.pending_ns_decls.is_empty() {
            return Ok(());
        }
        let decls = core::mem::take(&mut self.pending_ns_decls);
        for (pfx, uri) in decls {
            self.write_attr_separator();
            match pfx {
                None => self.buf.push_str("xmlns=\""),
                Some(p) => {
                    self.buf.push_str("xmlns:");
                    self.buf.push_str(&p);
                    self.buf.push_str("=\"");
                }
            }
            escape_xml_attr_into(&uri, '"', self.settings.check_characters, &mut self.buf)?;
            self.buf.push('"');
        }
        Ok(())
    }

    fn close_open_tag_if_needed(&mut self) -> XmlResult<()> {
        if self.state == WriterState::ElementOpen {
            self.flush_pending_ns_decls()?;
            self.buf.push('>');
            self.state = WriterState::Content;
        }
        Ok(())
    }

    fn write_attr_separator(&mut self) {
        if self.settings.indent && self.settings.new_line_on_attributes {
            self.write_indent(self.stack.len());
        } else {
            self.buf.push(' ');
        }
    }

    fn write_indent(&mut self, level: usize) {
        self.buf.push_str(&self.settings.new_line_chars);
        for _ in 0..level {
            self.buf.push_str(&self.settings.indent_chars);
        }
    }

    /// 現在の要素を閉じます（中身が空なら `/>` に短縮出力）。
    pub fn write_end_element(&mut self) -> XmlResult<()> {
        self.close_element_inner(false)
    }

    /// 現在の要素を明示的な終了タグ `</tag>` で閉じます。
    pub fn write_full_end_element(&mut self) -> XmlResult<()> {
        self.close_element_inner(true)
    }

    fn close_element_inner(&mut self, force_full: bool) -> XmlResult<()> {
        let Some(elem) = self.stack.pop() else {
            return Err(XmlError::new(
                XmlErrorKind::InvalidOperation,
                "閉じるべき開始要素が存在しません",
            ));
        };
        if self.state == WriterState::ElementOpen && !force_full {
            self.flush_pending_ns_decls()?;
            self.buf.push_str(" />");
        } else {
            if self.state == WriterState::ElementOpen {
                self.flush_pending_ns_decls()?;
                self.buf.push('>');
            }
            if self.settings.indent && elem.has_child_element && !elem.has_mixed_content {
                self.write_indent(self.stack.len());
            }
            self.buf.push_str("</");
            self.buf.push_str(&elem.name);
            self.buf.push('>');
        }
        self.ns_stack.pop_scope();
        self.state = if self.stack.is_empty() {
            WriterState::Prolog
        } else {
            WriterState::Content
        };
        Ok(())
    }

    /// 単純テキスト要素 `<name>value</name>` を書き出します。
    pub fn write_element_string(&mut self, name: &str, value: &str) -> XmlResult<()> {
        self.write_start_element(name)?;
        if !value.is_empty() {
            self.write_string(value)?;
        }
        self.write_end_element()
    }

    /// エスケープ済みテキストを書き出します。
    pub fn write_string(&mut self, text: &str) -> XmlResult<()> {
        if self.state == WriterState::Closed {
            return Err(XmlError::new(
                XmlErrorKind::InvalidOperation,
                "閉じられた XmlWriter には書き込めません",
            ));
        }
        if self.stack.is_empty()
            && self.settings.conformance_level == ConformanceLevel::Document
            && !crate::char_rules::is_all_xml_whitespace(text)
        {
            return Err(XmlError::new(
                XmlErrorKind::UnexpectedContentOutsideRoot,
                "Document モードではルート要素外にテキストを書き込めません",
            ));
        }
        self.close_open_tag_if_needed()?;
        if let Some(top) = self.stack.last_mut() {
            top.has_mixed_content = true;
        }
        escape_xml_text_into(text, self.settings.check_characters, &mut self.buf)?;
        if !self.stack.is_empty() {
            self.state = WriterState::Content;
        }
        Ok(())
    }

    /// CDATA 区間 `<![CDATA[...]]>` を書き出します。
    pub fn write_cdata(&mut self, text: &str) -> XmlResult<()> {
        if self.stack.is_empty() && self.settings.conformance_level == ConformanceLevel::Document {
            return Err(XmlError::new(
                XmlErrorKind::UnexpectedContentOutsideRoot,
                "Document モードではルート要素外に CDATA を書き込めません",
            ));
        }
        validate_cdata_text(text, self.settings.check_characters)?;
        self.close_open_tag_if_needed()?;
        if let Some(top) = self.stack.last_mut() {
            top.has_mixed_content = true;
        }
        self.buf.push_str("<![CDATA[");
        self.buf.push_str(text);
        self.buf.push_str("]]>");
        Ok(())
    }

    /// XML コメント `<!--...-->` を書き出します。
    pub fn write_comment(&mut self, text: &str) -> XmlResult<()> {
        if self.state == WriterState::Closed {
            return Err(XmlError::new(
                XmlErrorKind::InvalidOperation,
                "閉じられた XmlWriter には書き込めません",
            ));
        }
        validate_comment_text(text, self.settings.check_characters)?;
        self.close_open_tag_if_needed()?;
        if self.settings.indent && !self.buf.is_empty() {
            let mixed = self.stack.last().is_some_and(|e| e.has_mixed_content);
            if !mixed {
                self.write_indent(self.stack.len());
            }
        }
        self.buf.push_str("<!--");
        self.buf.push_str(text);
        self.buf.push_str("-->");
        if self.stack.is_empty() && self.state == WriterState::Start {
            self.state = WriterState::Prolog;
        }
        Ok(())
    }

    /// 処理命令 `<?target data?>` を書き出します。
    pub fn write_processing_instruction(&mut self, target: &str, data: &str) -> XmlResult<()> {
        if self.state == WriterState::Closed {
            return Err(XmlError::new(
                XmlErrorKind::InvalidOperation,
                "閉じられた XmlWriter には書き込めません",
            ));
        }
        validate_pi(target, data, self.settings.check_characters)?;
        self.close_open_tag_if_needed()?;
        if self.settings.indent && !self.buf.is_empty() {
            let mixed = self.stack.last().is_some_and(|e| e.has_mixed_content);
            if !mixed {
                self.write_indent(self.stack.len());
            }
        }
        self.buf.push_str("<?");
        self.buf.push_str(target);
        if !data.is_empty() {
            self.buf.push(' ');
            self.buf.push_str(data);
        }
        self.buf.push_str("?>");
        if self.stack.is_empty() && self.state == WriterState::Start {
            self.state = WriterState::Prolog;
        }
        Ok(())
    }

    /// DOCTYPE 宣言を書き出します。
    pub fn write_doctype(
        &mut self,
        name: &str,
        pub_id: Option<&str>,
        sys_id: Option<&str>,
        subset: Option<&str>,
    ) -> XmlResult<()> {
        if !self.stack.is_empty() || self.saw_root {
            return Err(XmlError::new(
                XmlErrorKind::InvalidOperation,
                "DOCTYPE 宣言はルート要素の前にのみ書き出せます",
            ));
        }
        validate_doctype(name, pub_id, sys_id, subset)?;
        if self.settings.indent && !self.buf.is_empty() {
            self.buf.push_str(&self.settings.new_line_chars);
        }
        self.buf.push_str("<!DOCTYPE ");
        self.buf.push_str(name);
        if let Some(p) = pub_id {
            self.buf.push_str(" PUBLIC \"");
            self.buf.push_str(p);
            self.buf.push('"');
            if let Some(s) = sys_id {
                self.buf.push_str(" \"");
                self.buf.push_str(s);
                self.buf.push('"');
            }
        } else if let Some(s) = sys_id {
            self.buf.push_str(" SYSTEM \"");
            self.buf.push_str(s);
            self.buf.push('"');
        }
        if let Some(sub) = subset {
            self.buf.push_str(" [");
            self.buf.push_str(sub);
            self.buf.push(']');
        }
        self.buf.push('>');
        self.state = WriterState::Prolog;
        Ok(())
    }

    /// 生 XML マークアップを無エスケープで直接書き出します。
    pub fn write_raw(&mut self, raw: &str) -> XmlResult<()> {
        if self.state == WriterState::Closed {
            return Err(XmlError::new(
                XmlErrorKind::InvalidOperation,
                "閉じられた XmlWriter には書き込めません",
            ));
        }
        self.close_open_tag_if_needed()?;
        self.buf.push_str(raw);
        if self.state == WriterState::Start {
            self.state = WriterState::Prolog;
        }
        Ok(())
    }

    /// 出力バッファを確定します（メモリバッファ版では未閉じ要素の開始タグ閉じのみ実施）。
    pub fn flush(&mut self) -> XmlResult<()> {
        self.close_open_tag_if_needed()
    }

    /// 蓄積した XML 文字列を返します（必要に応じて `write_end_document` を自動実行）。
    pub fn into_string(mut self) -> XmlResult<String> {
        if self.state != WriterState::Closed {
            self.write_end_document()?;
        }
        Ok(self.buf)
    }

    /// 設定された `XmlEncoding` と BOM 指定に従ってバイト列へ変換して返します。
    pub fn into_bytes(mut self) -> XmlResult<Vec<u8>> {
        if self.state != WriterState::Closed {
            self.write_end_document()?;
        }
        encode_xml_string(
            &self.buf,
            self.settings.encoding,
            self.settings.write_utf8_bom,
        )
    }
}
