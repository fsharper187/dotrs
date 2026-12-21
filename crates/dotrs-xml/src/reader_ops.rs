use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_core::System::IO::Read;

use crate::char_rules::{is_xml_whitespace, split_and_validate_qname, validate_name};
use crate::dtd::process_doctype;
use crate::entity::{parse_char_ref, resolve_predefined_entity};
use crate::error::{XmlError, XmlErrorKind, XmlResult};
use crate::options::{ConformanceLevel, XmlNodeType, XmlSpace};
use crate::reader::{OpenElement, XmlAttribute, XmlReader};
use crate::reader_lex::{InputFrame, parse_end_tag, parse_start_tag, scan_text_chunk};

const STREAM_CHUNK_SIZE: usize = 4096;

impl XmlReader {
    pub(crate) fn handle_doctype(&mut self, cur_line: usize, cur_col: usize) -> XmlResult<bool> {
        if !self.elements.is_empty() || self.saw_root || self.saw_doctype {
            return Err(XmlError::new(
                XmlErrorKind::SyntaxError,
                "<!DOCTYPE 宣言はルート要素の前に 1 回のみ配置できます",
            )
            .with_position(cur_line, cur_col, 0));
        }
        let check_chars = self.settings.check_characters;
        let policy = self.settings.dtd_policy;
        let quota = self.settings.quota;
        let (parsed, consumed_total) = {
            let Some(frame) = self.frames.last() else {
                return Ok(false);
            };
            let rem = frame.remaining();
            let Some(after_kw) = rem.strip_prefix("<!DOCTYPE") else {
                return Err(
                    XmlError::new(XmlErrorKind::SyntaxError, "<!DOCTYPE 宣言が不正です")
                        .with_position(cur_line, cur_col, frame.pos),
                );
            };
            if !after_kw.chars().next().is_some_and(is_xml_whitespace) {
                return Err(XmlError::new(
                    XmlErrorKind::SyntaxError,
                    "<!DOCTYPE の直後に空白が必要です",
                )
                .with_position(cur_line, cur_col, frame.pos));
            }
            let (dt, consumed) =
                process_doctype(after_kw, policy, &mut self.entities, check_chars, &quota)
                    .map_err(|e| e.with_position_if_absent(cur_line, cur_col, frame.pos))?;
            (dt, 9usize.saturating_add(consumed))
        };
        if let Some(frame) = self.frames.last_mut() {
            frame.advance_str(consumed_total);
        }
        self.saw_any_content = true;
        self.saw_doctype = true;
        if let Some(dt) = parsed {
            self.reset_node(XmlNodeType::DocumentType);
            self.name = dt.name.clone();
            self.local_name = dt.name;
            self.value = dt.internal_subset.clone().unwrap_or_default();
            self.doctype_public_id = dt.public_id;
            self.doctype_system_id = dt.system_id;
            self.doctype_internal_subset = dt.internal_subset;
            self.depth = 0;
            self.line_number = cur_line;
            self.line_position = cur_col;
            return Ok(true);
        }
        Ok(false)
    }

    pub(crate) fn handle_start_tag(&mut self, cur_line: usize, cur_col: usize) -> XmlResult<bool> {
        if self.settings.conformance_level == ConformanceLevel::Document
            && self.elements.is_empty()
            && self.root_closed
        {
            return Err(XmlError::new(
                XmlErrorKind::MultipleRootElements,
                "XML 文書に複数のルート要素は配置できません",
            )
            .with_position(cur_line, cur_col, 0));
        }
        let next_depth = self.elements.len().saturating_add(1);
        if self.settings.quota.max_depth > 0 && next_depth > self.settings.quota.max_depth {
            return Err(XmlError::new(
                XmlErrorKind::QuotaExceeded,
                format!(
                    "要素のネスト深さ ({next_depth}) が max_depth ({}) を超過しました",
                    self.settings.quota.max_depth
                ),
            )
            .with_position(cur_line, cur_col, 0)
            .with_non_empty_path_if_absent(&self.current_path()));
        }
        let check_chars = self.settings.check_characters;
        let process_ns = self.settings.process_namespaces;
        let quota = self.settings.quota;
        let path_now = self.current_path();
        let parsed = {
            let Some(frame) = self.frames.last_mut() else {
                return Ok(false);
            };
            parse_start_tag(
                frame,
                process_ns,
                check_chars,
                &self.entities,
                &mut self.entity_tracker,
                &quota,
            )
            .map_err(|e| e.with_non_empty_path_if_absent(&path_now))?
        };

        let elem_depth = self.elements.len();
        if elem_depth == 0 {
            self.saw_root = true;
        }
        self.saw_any_content = true;

        self.ns_stack.push_scope();
        let mut next_xml_space = self
            .elements
            .last()
            .map(|e| e.xml_space)
            .unwrap_or(XmlSpace::None);
        let mut next_xml_lang = self
            .elements
            .last()
            .map(|e| e.xml_lang.clone())
            .unwrap_or_default();

        if process_ns {
            for attr in &parsed.attrs {
                if attr.name == "xmlns" {
                    if let Err(err) = self.ns_stack.bind(None, &attr.value) {
                        self.ns_stack.pop_scope();
                        return Err(err
                            .with_position_if_absent(cur_line, cur_col, 0)
                            .with_non_empty_path_if_absent(&path_now));
                    }
                } else if let Some(pfx) = attr.name.strip_prefix("xmlns:")
                    && let Err(err) = self.ns_stack.bind(Some(pfx), &attr.value)
                {
                    self.ns_stack.pop_scope();
                    return Err(err
                        .with_position_if_absent(cur_line, cur_col, 0)
                        .with_non_empty_path_if_absent(&path_now));
                }
            }
        }

        let (elem_prefix, elem_local, elem_ns) = if process_ns {
            let (pfx, loc) = split_and_validate_qname(&parsed.name, quota.max_name_length)?;
            let uri = match self.ns_stack.resolve_element(pfx) {
                Ok(u) => String::from(u),
                Err(err) => {
                    self.ns_stack.pop_scope();
                    return Err(err
                        .with_position_if_absent(cur_line, cur_col, 0)
                        .with_non_empty_path_if_absent(&path_now));
                }
            };
            (String::from(pfx.unwrap_or("")), String::from(loc), uri)
        } else {
            (String::new(), parsed.name.clone(), String::new())
        };

        let mut resolved_attrs: Vec<XmlAttribute> = Vec::with_capacity(parsed.attrs.len());
        for raw_attr in parsed.attrs {
            let (apfx, aloc, ans) = if process_ns {
                let (p, l) = split_and_validate_qname(&raw_attr.name, quota.max_name_length)?;
                let uri = match self.ns_stack.resolve_attribute(p, l) {
                    Ok(u) => String::from(u),
                    Err(err) => {
                        self.ns_stack.pop_scope();
                        return Err(err
                            .with_position_if_absent(cur_line, cur_col, 0)
                            .with_non_empty_path_if_absent(&path_now));
                    }
                };
                (String::from(p.unwrap_or("")), String::from(l), uri)
            } else {
                (String::new(), raw_attr.name.clone(), String::new())
            };
            // 展開属性名 (namespace_uri, local_name) の重複を厳格拒否
            if resolved_attrs
                .iter()
                .any(|a| a.namespace_uri == ans && a.local_name == aloc)
            {
                self.ns_stack.pop_scope();
                return Err(XmlError::new(
                    XmlErrorKind::DuplicateAttribute,
                    format!(
                        "要素 '<{}>' に重複属性 '{}' (名前空間='{ans}', ローカル名='{aloc}') が存在します",
                        parsed.name, raw_attr.name
                    ),
                )
                .with_position(cur_line, cur_col, 0)
                .with_non_empty_path_if_absent(&path_now));
            }
            if raw_attr.name == "xml:space" {
                if raw_attr.value == "preserve" {
                    next_xml_space = XmlSpace::Preserve;
                } else if raw_attr.value == "default" {
                    next_xml_space = XmlSpace::Default;
                }
            } else if raw_attr.name == "xml:lang" {
                next_xml_lang = raw_attr.value.clone();
            }
            resolved_attrs.push(XmlAttribute {
                name: raw_attr.name,
                local_name: aloc,
                prefix: apfx,
                namespace_uri: ans,
                value: raw_attr.value,
            });
        }

        self.elements.push(OpenElement {
            name: parsed.name.clone(),
            local_name: elem_local.clone(),
            prefix: elem_prefix.clone(),
            namespace_uri: elem_ns.clone(),
            xml_space: next_xml_space,
            xml_lang: next_xml_lang.clone(),
        });

        self.reset_node(XmlNodeType::Element);
        self.name = parsed.name;
        self.local_name = elem_local;
        self.prefix = elem_prefix;
        self.namespace_uri = elem_ns;
        self.depth = elem_depth;
        self.is_empty_element = parsed.is_empty;
        self.attributes = resolved_attrs;
        self.current_xml_space = next_xml_space;
        self.current_xml_lang = next_xml_lang;
        self.line_number = cur_line;
        self.line_position = cur_col;
        if parsed.is_empty {
            self.pending_scope_pop = true;
        }
        Ok(true)
    }

    pub(crate) fn handle_end_tag(&mut self, cur_line: usize, cur_col: usize) -> XmlResult<bool> {
        let process_ns = self.settings.process_namespaces;
        let quota = self.settings.quota;
        let path_now = self.current_path();
        let end_name = {
            let Some(frame) = self.frames.last_mut() else {
                return Ok(false);
            };
            parse_end_tag(frame, process_ns, &quota)
                .map_err(|e| e.with_non_empty_path_if_absent(&path_now))?
        };
        if self
            .frames
            .last()
            .is_some_and(|f| f.entity_name.is_some() && self.elements.len() <= f.base_element_depth)
        {
            return Err(XmlError::new(
                XmlErrorKind::MismatchedEndTag,
                format!(
                    "実体参照の展開内で開始タグと対応しない終了タグ '</{end_name}>' が検出されました"
                ),
            )
            .with_position(cur_line, cur_col, 0)
            .with_non_empty_path_if_absent(&path_now));
        }
        let Some(open) = self.elements.last().cloned() else {
            return Err(XmlError::new(
                XmlErrorKind::MismatchedEndTag,
                format!("対応する開始タグのない終了タグ '</{end_name}>' が検出されました"),
            )
            .with_position(cur_line, cur_col, 0));
        };
        if open.name != end_name {
            return Err(XmlError::new(
                XmlErrorKind::MismatchedEndTag,
                format!(
                    "開始タグ '<{}>' に対して終了タグ '</{end_name}>' が一致しません",
                    open.name
                ),
            )
            .with_position(cur_line, cur_col, 0)
            .with_non_empty_path_if_absent(&path_now));
        }
        // EndElement 滞在中も当該要素の xml:space / xml:lang / 名前空間スコープを保持し、次の read() 先頭でポップする
        self.reset_node(XmlNodeType::EndElement);
        self.name = open.name;
        self.local_name = open.local_name;
        self.prefix = open.prefix;
        self.namespace_uri = open.namespace_uri;
        self.depth = self.elements.len().saturating_sub(1);
        self.current_xml_space = open.xml_space;
        self.current_xml_lang = open.xml_lang;
        self.line_number = cur_line;
        self.line_position = cur_col;
        self.pending_scope_pop = true;
        Ok(true)
    }

    pub(crate) fn handle_text_or_reference(
        &mut self,
        start_line: usize,
        start_col: usize,
    ) -> XmlResult<bool> {
        let mut buf = String::new();
        loop {
            if !self.pop_finished_frames()? {
                break;
            }
            let (top_line, top_col, is_empty, is_markup, is_ref) = {
                let Some(top) = self.frames.last() else {
                    break;
                };
                let rem = top.remaining();
                (
                    top.line,
                    top.column,
                    rem.is_empty(),
                    rem.starts_with('<'),
                    rem.starts_with('&'),
                )
            };
            if is_empty {
                continue;
            }
            if is_markup {
                break;
            }
            if is_ref {
                let ref_body = {
                    let Some(frame) = self.frames.last_mut() else {
                        break;
                    };
                    let after_amp = frame.remaining().get(1..).unwrap_or("");
                    let Some(semi) = after_amp.find(';') else {
                        return Err(XmlError::new(
                            XmlErrorKind::SyntaxError,
                            "実体参照または文字参照に終端 ';' がありません",
                        )
                        .with_position(top_line, top_col, 0));
                    };
                    let body = String::from(after_amp.get(..semi).unwrap_or(""));
                    frame.advance_str(semi.saturating_add(2));
                    body
                };
                if ref_body.starts_with('#') {
                    let ch = parse_char_ref(&ref_body, self.settings.check_characters)
                        .map_err(|e| e.with_position_if_absent(top_line, top_col, 0))?;
                    buf.push(ch);
                } else if let Some(std_val) = resolve_predefined_entity(&ref_body) {
                    buf.push_str(std_val);
                } else {
                    validate_name(&ref_body, self.settings.quota.max_name_length)
                        .map_err(|e| e.with_position_if_absent(top_line, top_col, 0))?;
                    let Some(replacement) = self.entities.get(&ref_body).map(String::from) else {
                        return Err(XmlError::new(
                            XmlErrorKind::UndefinedEntity,
                            format!("未定義の実体参照 '&{ref_body};' が使用されました"),
                        )
                        .with_position(top_line, top_col, 0));
                    };
                    if self
                        .frames
                        .iter()
                        .any(|f| f.entity_name.as_deref() == Some(ref_body.as_str()))
                    {
                        return Err(XmlError::new(
                            XmlErrorKind::CyclicEntity,
                            format!("実体参照 '&{ref_body};' に循環参照が検出されました"),
                        )
                        .with_position(top_line, top_col, 0));
                    }
                    let ent_depth = self
                        .frames
                        .iter()
                        .filter(|f| f.entity_name.is_some())
                        .count()
                        .saturating_add(1);
                    self.entity_tracker
                        .record_expansion(
                            replacement.chars().count(),
                            ent_depth,
                            &self.settings.quota,
                        )
                        .map_err(|e| e.with_position_if_absent(top_line, top_col, 0))?;
                    let base_depth = self.elements.len();
                    self.frames.push(InputFrame::entity(
                        ref_body,
                        replacement,
                        top_line,
                        top_col,
                        base_depth,
                    ));
                }
                continue;
            }
            let chunk = self
                .frames
                .last_mut()
                .map(|f| scan_text_chunk(f, self.settings.check_characters))
                .transpose()?
                .unwrap_or_default();
            if chunk.is_empty() {
                break;
            }
            buf.push_str(&chunk);
        }
        if buf.is_empty() {
            return Ok(false);
        }
        self.emit_text_node(buf, start_line, start_col)
    }
}

pub(crate) fn read_bounded_bytes(reader: &mut dyn Read, max_bytes: usize) -> XmlResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; STREAM_CHUNK_SIZE];
    loop {
        let n = reader.read(&mut chunk).map_err(XmlError::from)?;
        if n == 0 {
            break;
        }
        let Some(slice) = chunk.get(..n) else {
            return Err(XmlError::new(
                XmlErrorKind::Io,
                "リーダーが要求サイズを超えるバイト数を返しました",
            ));
        };
        let next_len = out.len().checked_add(n).ok_or_else(|| {
            XmlError::new(
                XmlErrorKind::QuotaExceeded,
                "ストリーム読込長がオーバーフローしました",
            )
        })?;
        // UTF-16 の場合は文字数の最大 2 倍＋BOM 相当まで許容するため厳密検査はデコード後に行う
        let byte_limit = max_bytes.saturating_mul(4).saturating_add(4);
        if max_bytes > 0 && next_len > byte_limit {
            return Err(XmlError::new(
                XmlErrorKind::QuotaExceeded,
                format!("入力ストリームサイズが上限 ({byte_limit} バイト) を超過しました"),
            ));
        }
        out.extend_from_slice(slice);
    }
    Ok(out)
}
