use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_core::System::IO::Read;

use crate::char_rules::{is_all_xml_whitespace, is_xml_whitespace};
use crate::encoding_io::decode_xml_bytes;
use crate::entity::{EntityQuotaTracker, EntityTable};
use crate::error::{XmlError, XmlErrorKind, XmlResult};
use crate::namespace::NamespaceStack;
use crate::options::{
    BomPolicy, ConformanceLevel, XmlEncoding, XmlNodeType, XmlReaderSettings, XmlSpace,
};
use crate::reader_lex::{
    InputFrame, ParsedXmlDecl, parse_cdata, parse_comment, parse_pi, parse_xml_declaration,
};
use crate::reader_ops::read_bounded_bytes;

/// `XmlReader` が現在の要素上で公開する属性情報
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmlAttribute {
    pub name: String,
    pub local_name: String,
    pub prefix: String,
    pub namespace_uri: String,
    pub value: String,
}

#[derive(Clone, Debug)]
pub(crate) struct OpenElement {
    pub(crate) name: String,
    pub(crate) local_name: String,
    pub(crate) prefix: String,
    pub(crate) namespace_uri: String,
    pub(crate) xml_space: XmlSpace,
    pub(crate) xml_lang: String,
}

/// 非再帰 Pull 型 XML ストリーミングリーダー（`.NET` `XmlReader` 整合）
pub struct XmlReader {
    pub(crate) settings: XmlReaderSettings,
    pub(crate) frames: Vec<InputFrame>,
    pub(crate) elements: Vec<OpenElement>,
    pub(crate) ns_stack: NamespaceStack,
    pub(crate) entities: EntityTable,
    pub(crate) entity_tracker: EntityQuotaTracker,
    pub(crate) detected_encoding: XmlEncoding,
    pub(crate) raw_bom: Vec<u8>,
    pub(crate) xml_decl: Option<ParsedXmlDecl>,
    pub(crate) saw_any_content: bool,
    pub(crate) saw_doctype: bool,
    pub(crate) saw_root: bool,
    pub(crate) root_closed: bool,
    pub(crate) pending_scope_pop: bool,
    pub(crate) finished: bool,
    pub(crate) node_type: XmlNodeType,
    pub(crate) name: String,
    pub(crate) local_name: String,
    pub(crate) prefix: String,
    pub(crate) namespace_uri: String,
    pub(crate) value: String,
    pub(crate) depth: usize,
    pub(crate) is_empty_element: bool,
    pub(crate) attributes: Vec<XmlAttribute>,
    pub(crate) current_xml_space: XmlSpace,
    pub(crate) current_xml_lang: String,
    pub(crate) line_number: usize,
    pub(crate) line_position: usize,
    pub(crate) doctype_public_id: Option<String>,
    pub(crate) doctype_system_id: Option<String>,
    pub(crate) doctype_internal_subset: Option<String>,
}

impl XmlReader {
    /// 既定設定で文字列から `XmlReader` を生成します。
    pub fn create_from_str(xml: &str) -> XmlResult<Self> {
        Self::create_from_str_with_settings(xml, XmlReaderSettings::default())
    }

    /// 指定設定で文字列から `XmlReader` を生成します。
    pub fn create_from_str_with_settings(
        xml: &str,
        settings: XmlReaderSettings,
    ) -> XmlResult<Self> {
        let mut raw_bom = Vec::new();
        let body = if let Some(stripped) = xml.strip_prefix('\u{FEFF}') {
            if settings.bom_policy == BomPolicy::Reject {
                return Err(XmlError::new(
                    XmlErrorKind::UnexpectedBom,
                    "入力文字列の先頭に UTF-8 BOM が含まれています",
                )
                .with_position(1, 1, 0));
            }
            raw_bom.extend_from_slice(b"\xEF\xBB\xBF");
            stripped
        } else {
            xml
        };
        if settings.quota.max_characters_in_document > 0
            && body.len() > settings.quota.max_characters_in_document
        {
            return Err(XmlError::new(
                XmlErrorKind::QuotaExceeded,
                format!(
                    "入力文字数 ({}) が max_characters_in_document ({}) を超過しました",
                    body.len(),
                    settings.quota.max_characters_in_document
                ),
            ));
        }
        Ok(Self::from_decoded(
            String::from(body),
            if raw_bom.is_empty() {
                XmlEncoding::Utf8
            } else {
                XmlEncoding::Utf8Bom
            },
            raw_bom,
            settings,
        ))
    }

    /// 既定設定でバイト列から文字コード自動判別付き `XmlReader` を生成します。
    pub fn create_from_bytes(bytes: &[u8]) -> XmlResult<Self> {
        Self::create_from_bytes_with_settings(bytes, XmlReaderSettings::default())
    }

    /// 指定設定でバイト列から文字コード自動判別付き `XmlReader` を生成します。
    pub fn create_from_bytes_with_settings(
        bytes: &[u8],
        settings: XmlReaderSettings,
    ) -> XmlResult<Self> {
        let decoded = decode_xml_bytes(
            bytes,
            settings.bom_policy,
            settings.quota.max_characters_in_document,
        )?;
        Ok(Self::from_decoded(
            decoded.text,
            decoded.detected_encoding,
            decoded.raw_bom,
            settings,
        ))
    }

    /// 既定設定で `Read` ストリームから `XmlReader` を生成します。
    pub fn create_from_reader<R: Read>(reader: &mut R) -> XmlResult<Self> {
        Self::create_from_reader_with_settings(reader, XmlReaderSettings::default())
    }

    /// 指定設定で `Read` ストリームから `XmlReader` を生成します。
    pub fn create_from_reader_with_settings<R: Read>(
        reader: &mut R,
        settings: XmlReaderSettings,
    ) -> XmlResult<Self> {
        let bytes = read_bounded_bytes(reader, settings.quota.max_characters_in_document)?;
        Self::create_from_bytes_with_settings(&bytes, settings)
    }

    fn from_decoded(
        text: String,
        detected_encoding: XmlEncoding,
        raw_bom: Vec<u8>,
        settings: XmlReaderSettings,
    ) -> Self {
        let mut frames = Vec::new();
        frames.push(InputFrame::root(text));
        Self {
            settings,
            frames,
            elements: Vec::new(),
            ns_stack: NamespaceStack::new(),
            entities: EntityTable::new(),
            entity_tracker: EntityQuotaTracker::new(),
            detected_encoding,
            raw_bom,
            xml_decl: None,
            saw_any_content: false,
            saw_doctype: false,
            saw_root: false,
            root_closed: false,
            pending_scope_pop: false,
            finished: false,
            node_type: XmlNodeType::None,
            name: String::new(),
            local_name: String::new(),
            prefix: String::new(),
            namespace_uri: String::new(),
            value: String::new(),
            depth: 0,
            is_empty_element: false,
            attributes: Vec::new(),
            current_xml_space: XmlSpace::None,
            current_xml_lang: String::new(),
            line_number: 1,
            line_position: 1,
            doctype_public_id: None,
            doctype_system_id: None,
            doctype_internal_subset: None,
        }
    }

    /// 次のノードへ進みます。終端に到達した場合は `Ok(false)` を返します。
    pub fn read(&mut self) -> XmlResult<bool> {
        if self.finished {
            return Ok(false);
        }
        if self.pending_scope_pop {
            self.pending_scope_pop = false;
            self.pop_current_element_scope();
        }
        loop {
            if !self.pop_finished_frames()? {
                if !self.elements.is_empty() {
                    let unclosed = self.elements.last().map(|e| e.name.as_str()).unwrap_or("");
                    return Err(XmlError::new(
                        XmlErrorKind::UnclosedElement,
                        format!("要素 '<{unclosed}>' が閉じられていません"),
                    )
                    .with_position(self.line_number, self.line_position, 0)
                    .with_non_empty_path_if_absent(&self.current_path()));
                }
                if self.settings.conformance_level == ConformanceLevel::Document && !self.saw_root {
                    return Err(XmlError::new(
                        XmlErrorKind::MissingRootElement,
                        "XML 文書にルート要素が存在しません",
                    )
                    .with_position(self.line_number, self.line_position, 0));
                }
                self.reset_node(XmlNodeType::None);
                self.finished = true;
                return Ok(false);
            }

            let emitted = self.step_next_token()?;
            if !emitted {
                continue;
            }
            if self.settings.ignore_whitespace && self.node_type == XmlNodeType::Whitespace {
                continue;
            }
            if self.settings.ignore_comments && self.node_type == XmlNodeType::Comment {
                continue;
            }
            if self.settings.ignore_processing_instructions
                && self.node_type == XmlNodeType::ProcessingInstruction
            {
                continue;
            }
            return Ok(true);
        }
    }

    pub(crate) fn pop_finished_frames(&mut self) -> XmlResult<bool> {
        while let Some(top) = self.frames.last() {
            if !top.is_eof() {
                return Ok(true);
            }
            if top.entity_name.is_some() && self.elements.len() != top.base_element_depth {
                let ent_name = top.entity_name.as_deref().unwrap_or("");
                return Err(XmlError::new(
                    XmlErrorKind::MismatchedEndTag,
                    format!("実体参照 '&{ent_name};' の展開内で要素の開始と終了が対応していません"),
                )
                .with_position(top.line, top.column, top.pos)
                .with_non_empty_path_if_absent(&self.current_path()));
            }
            let _ = self.frames.pop();
        }
        Ok(false)
    }

    fn step_next_token(&mut self) -> XmlResult<bool> {
        let Some(frame) = self.frames.last() else {
            return Ok(false);
        };
        let cur_line = frame.line;
        let cur_col = frame.column;
        let rem = frame.remaining();
        if rem.starts_with('<') {
            if rem.starts_with("<?xml")
                && rem
                    .get(5..)
                    .and_then(|s| s.chars().next())
                    .is_some_and(is_xml_whitespace)
            {
                if self.frames.len() == 1 && !self.saw_any_content && frame.pos == 0 {
                    let decl = self.take_top_parse_decl()?;
                    self.saw_any_content = true;
                    self.set_decl_node(&decl, cur_line, cur_col);
                    self.xml_decl = Some(decl);
                    return Ok(true);
                }
                return Err(XmlError::new(
                    XmlErrorKind::InvalidXmlDeclaration,
                    "XML 宣言 '<?xml ...?>' は文書先頭のみに配置できます",
                )
                .with_position(cur_line, cur_col, frame.pos));
            }
            if rem.starts_with("<!--") {
                let comment = self.take_top_parse_comment()?;
                self.saw_any_content = true;
                self.reset_node(XmlNodeType::Comment);
                self.value = comment;
                self.depth = self.elements.len();
                self.line_number = cur_line;
                self.line_position = cur_col;
                return Ok(true);
            }
            if rem.starts_with("<?") {
                let (target, data) = self.take_top_parse_pi()?;
                self.saw_any_content = true;
                self.reset_node(XmlNodeType::ProcessingInstruction);
                self.name = target.clone();
                self.local_name = target;
                self.value = data;
                self.depth = self.elements.len();
                self.line_number = cur_line;
                self.line_position = cur_col;
                return Ok(true);
            }
            if rem.starts_with("<![CDATA[") {
                if self.elements.is_empty()
                    && self.settings.conformance_level == ConformanceLevel::Document
                {
                    return Err(XmlError::new(
                        XmlErrorKind::UnexpectedContentOutsideRoot,
                        "文書ルート要素の外側に CDATA 区間は配置できません",
                    )
                    .with_position(cur_line, cur_col, frame.pos));
                }
                let data = self.take_top_parse_cdata()?;
                self.saw_any_content = true;
                self.reset_node(XmlNodeType::CDATA);
                self.value = data;
                self.depth = self.elements.len();
                self.line_number = cur_line;
                self.line_position = cur_col;
                return Ok(true);
            }
            if rem.starts_with("<!DOCTYPE") {
                return self.handle_doctype(cur_line, cur_col);
            }
            if rem.starts_with("</") {
                return self.handle_end_tag(cur_line, cur_col);
            }
            if rem.starts_with("<!") {
                return Err(XmlError::new(
                    XmlErrorKind::SyntaxError,
                    "未対応または不正なマークアップ宣言 '<!' です",
                )
                .with_position(cur_line, cur_col, frame.pos));
            }
            return self.handle_start_tag(cur_line, cur_col);
        }

        self.handle_text_or_reference(cur_line, cur_col)
    }

    pub(crate) fn emit_text_node(
        &mut self,
        text: String,
        cur_line: usize,
        cur_col: usize,
    ) -> XmlResult<bool> {
        let all_ws = is_all_xml_whitespace(&text);
        if self.elements.is_empty()
            && self.settings.conformance_level == ConformanceLevel::Document
            && !all_ws
        {
            return Err(XmlError::new(
                XmlErrorKind::UnexpectedContentOutsideRoot,
                "文書ルート要素の外側に空白以外のテキストは配置できません",
            )
            .with_position(cur_line, cur_col, 0));
        }
        self.saw_any_content = true;
        let nt = if all_ws {
            if self.current_xml_space == XmlSpace::Preserve {
                XmlNodeType::SignificantWhitespace
            } else {
                XmlNodeType::Whitespace
            }
        } else {
            XmlNodeType::Text
        };
        self.reset_node(nt);
        self.value = text;
        self.depth = self.elements.len();
        self.line_number = cur_line;
        self.line_position = cur_col;
        Ok(true)
    }

    pub(crate) fn pop_current_element_scope(&mut self) {
        let _ = self.elements.pop();
        self.ns_stack.pop_scope();
        if self.elements.is_empty() && self.settings.conformance_level == ConformanceLevel::Document
        {
            self.root_closed = true;
        }
        self.current_xml_space = self
            .elements
            .last()
            .map(|e| e.xml_space)
            .unwrap_or(XmlSpace::None);
        self.current_xml_lang = self
            .elements
            .last()
            .map(|e| e.xml_lang.clone())
            .unwrap_or_default();
    }

    fn set_decl_node(&mut self, decl: &ParsedXmlDecl, line: usize, col: usize) {
        self.reset_node(XmlNodeType::XmlDeclaration);
        self.name = String::from("xml");
        self.local_name = String::from("xml");
        self.value = decl.raw_value.clone();
        self.depth = 0;
        self.line_number = line;
        self.line_position = col;
        self.attributes.push(XmlAttribute {
            name: String::from("version"),
            local_name: String::from("version"),
            prefix: String::new(),
            namespace_uri: String::new(),
            value: decl.version.clone(),
        });
        if let Some(enc) = &decl.encoding {
            self.attributes.push(XmlAttribute {
                name: String::from("encoding"),
                local_name: String::from("encoding"),
                prefix: String::new(),
                namespace_uri: String::new(),
                value: enc.clone(),
            });
        }
        if let Some(sa) = &decl.standalone {
            self.attributes.push(XmlAttribute {
                name: String::from("standalone"),
                local_name: String::from("standalone"),
                prefix: String::new(),
                namespace_uri: String::new(),
                value: sa.clone(),
            });
        }
    }

    pub(crate) fn reset_node(&mut self, nt: XmlNodeType) {
        self.node_type = nt;
        self.name.clear();
        self.local_name.clear();
        self.prefix.clear();
        self.namespace_uri.clear();
        self.value.clear();
        self.is_empty_element = false;
        self.attributes.clear();
        self.doctype_public_id = None;
        self.doctype_system_id = None;
        self.doctype_internal_subset = None;
    }

    fn take_top_parse_decl(&mut self) -> XmlResult<ParsedXmlDecl> {
        let Some(frame) = self.frames.last_mut() else {
            return Err(XmlError::new(
                XmlErrorKind::UnexpectedEof,
                "入力フレームが存在しません",
            ));
        };
        parse_xml_declaration(frame)
    }

    fn take_top_parse_comment(&mut self) -> XmlResult<String> {
        let check = self.settings.check_characters;
        let Some(frame) = self.frames.last_mut() else {
            return Err(XmlError::new(
                XmlErrorKind::UnexpectedEof,
                "入力フレームが存在しません",
            ));
        };
        parse_comment(frame, check)
    }

    fn take_top_parse_pi(&mut self) -> XmlResult<(String, String)> {
        let ns = self.settings.process_namespaces;
        let check = self.settings.check_characters;
        let quota = self.settings.quota;
        let Some(frame) = self.frames.last_mut() else {
            return Err(XmlError::new(
                XmlErrorKind::UnexpectedEof,
                "入力フレームが存在しません",
            ));
        };
        parse_pi(frame, ns, check, &quota)
    }

    fn take_top_parse_cdata(&mut self) -> XmlResult<String> {
        let check = self.settings.check_characters;
        let Some(frame) = self.frames.last_mut() else {
            return Err(XmlError::new(
                XmlErrorKind::UnexpectedEof,
                "入力フレームが存在しません",
            ));
        };
        parse_cdata(frame, check)
    }

    pub const fn node_type(&self) -> XmlNodeType {
        self.node_type
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn local_name(&self) -> &str {
        &self.local_name
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn namespace_uri(&self) -> &str {
        &self.namespace_uri
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub const fn depth(&self) -> usize {
        self.depth
    }

    pub const fn is_empty_element(&self) -> bool {
        self.is_empty_element
    }

    pub fn attribute_count(&self) -> usize {
        self.attributes.len()
    }

    pub fn attributes(&self) -> &[XmlAttribute] {
        &self.attributes
    }

    pub fn get_attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|a| a.name == name)
            .map(|a| a.value.as_str())
    }

    pub fn get_attribute_ns(&self, local_name: &str, namespace_uri: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|a| a.local_name == local_name && a.namespace_uri == namespace_uri)
            .map(|a| a.value.as_str())
    }

    pub const fn xml_space(&self) -> XmlSpace {
        self.current_xml_space
    }

    pub fn xml_lang(&self) -> &str {
        &self.current_xml_lang
    }

    pub const fn line_number(&self) -> usize {
        self.line_number
    }

    pub const fn line_position(&self) -> usize {
        self.line_position
    }

    pub const fn detected_encoding(&self) -> XmlEncoding {
        self.detected_encoding
    }

    pub fn raw_bom(&self) -> &[u8] {
        &self.raw_bom
    }

    pub fn doctype_public_id(&self) -> Option<&str> {
        self.doctype_public_id.as_deref()
    }

    pub fn doctype_system_id(&self) -> Option<&str> {
        self.doctype_system_id.as_deref()
    }

    pub fn doctype_internal_subset(&self) -> Option<&str> {
        self.doctype_internal_subset.as_deref()
    }

    /// 現在の要素スタックから `/a/b/c` 形式の要素パスを返します。
    pub fn current_path(&self) -> String {
        if self.elements.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        for elem in &self.elements {
            out.push('/');
            out.push_str(&elem.name);
        }
        out
    }

    /// 空白・コメント・PI・XML 宣言・DOCTYPE を読み飛ばして次のコンテンツノードへ移動します。
    pub fn move_to_content(&mut self) -> XmlResult<XmlNodeType> {
        loop {
            match self.node_type {
                XmlNodeType::Element
                | XmlNodeType::Text
                | XmlNodeType::CDATA
                | XmlNodeType::EndElement => return Ok(self.node_type),
                _ => {
                    if !self.read()? {
                        return Ok(XmlNodeType::None);
                    }
                }
            }
        }
    }

    /// 現在の要素（`Element` 上で呼び出し）の単純テキスト内容を連結して返します。
    pub fn read_element_content_as_string(&mut self) -> XmlResult<String> {
        if self.node_type != XmlNodeType::Element {
            return Err(XmlError::new(
                XmlErrorKind::InvalidOperation,
                "read_element_content_as_string は Element ノード上で呼び出す必要があります",
            ));
        }
        if self.is_empty_element {
            let _ = self.read()?;
            return Ok(String::new());
        }
        let mut out = String::new();
        while self.read()? {
            match self.node_type {
                XmlNodeType::Text
                | XmlNodeType::CDATA
                | XmlNodeType::Whitespace
                | XmlNodeType::SignificantWhitespace => {
                    out.push_str(&self.value);
                }
                XmlNodeType::Comment | XmlNodeType::ProcessingInstruction => {}
                XmlNodeType::EndElement => {
                    let _ = self.read()?;
                    return Ok(out);
                }
                XmlNodeType::Element => {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidOperation,
                        "子要素を含む要素に対して read_element_content_as_string は呼び出せません",
                    )
                    .with_non_empty_path_if_absent(&self.current_path()));
                }
                _ => {}
            }
        }
        Err(XmlError::new(
            XmlErrorKind::UnexpectedEof,
            "要素終了タグ到達前に入力が終了しました",
        ))
    }

    /// 現在の要素と子孫を丸ごと読み飛ばして次の兄弟または終了位置へ移動します。
    pub fn skip(&mut self) -> XmlResult<()> {
        if self.node_type != XmlNodeType::Element || self.is_empty_element {
            let _ = self.read()?;
            return Ok(());
        }
        let target_depth = self.depth;
        while self.read()? {
            if self.node_type == XmlNodeType::EndElement && self.depth == target_depth {
                let _ = self.read()?;
                return Ok(());
            }
        }
        Ok(())
    }
}
