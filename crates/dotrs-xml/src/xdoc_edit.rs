use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::char_rules::{is_all_xml_whitespace, validate_name};
use crate::error::{XmlError, XmlErrorKind, XmlResult};
use crate::writer_esc::{escape_xml_attr_into, escape_xml_text_into, validate_comment_text};
use crate::xdoc::XDocument;
use crate::xdoc_lossless::{LosslessAttr, LosslessElement, LosslessNode};

struct SimpleStep {
    name: String,
    index: usize, // 1 始まり位置（0 は最初の一致）
    attr_filter: Option<(String, String)>,
}

fn parse_simple_edit_path(path: &str) -> XmlResult<(Vec<SimpleStep>, Option<String>)> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(XmlError::new(
            XmlErrorKind::InvalidPath,
            "編集パスが空文字列です",
        ));
    }
    let body = trimmed.strip_prefix('/').unwrap_or(trimmed);
    let mut steps = Vec::new();
    let mut trailing_attr: Option<String> = None;

    for raw_seg in body.split('/') {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        if let Some(attr) = raw_seg.strip_prefix('@') {
            if attr.is_empty() {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidPath,
                    "属性名が空の編集パスです",
                ));
            }
            trailing_attr = Some(String::from(attr));
            break;
        }
        let step = parse_simple_step(raw_seg)?;
        steps.push(step);
    }
    if steps.is_empty() {
        return Err(XmlError::new(
            XmlErrorKind::InvalidPath,
            format!("編集パス '{path}' に要素セグメントが含まれていません"),
        ));
    }
    Ok((steps, trailing_attr))
}

fn parse_simple_step(seg: &str) -> XmlResult<SimpleStep> {
    let Some(lb) = seg.find('[') else {
        return Ok(SimpleStep {
            name: String::from(seg),
            index: 0,
            attr_filter: None,
        });
    };
    let name = seg.get(..lb).unwrap_or("");
    let after = seg.get(lb.saturating_add(1)..).unwrap_or("");
    let Some(pred) = after.strip_suffix(']') else {
        return Err(XmlError::new(
            XmlErrorKind::InvalidPath,
            format!("述語の閉じ ']' が見つかりません: '{seg}'"),
        ));
    };
    let pred_t = pred.trim();
    if let Some(attr_expr) = pred_t.strip_prefix('@') {
        let Some((k, v_raw)) = attr_expr.split_once('=') else {
            return Err(XmlError::new(
                XmlErrorKind::InvalidPath,
                format!("編集パス述語が不正です: '{seg}'"),
            ));
        };
        let v = strip_quotes(v_raw.trim())?;
        Ok(SimpleStep {
            name: String::from(name),
            index: 0,
            attr_filter: Some((String::from(k.trim()), String::from(v))),
        })
    } else if let Ok(idx) = pred_t.parse::<usize>()
        && idx >= 1
    {
        Ok(SimpleStep {
            name: String::from(name),
            index: idx,
            attr_filter: None,
        })
    } else {
        Err(XmlError::new(
            XmlErrorKind::InvalidPath,
            format!("未対応または不正な編集パス述語です: '{seg}'"),
        ))
    }
}

fn strip_quotes(s: &str) -> XmlResult<&str> {
    if let Some(inner) = s.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) {
        return Ok(inner);
    }
    if let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        return Ok(inner);
    }
    Err(XmlError::new(
        XmlErrorKind::InvalidPath,
        format!("述語のリテラル値は引用符で囲む必要があります: '{s}'"),
    ))
}

fn step_matches(elem: &LosslessElement, step: &SimpleStep) -> bool {
    if step.name != "*" && elem.raw_name != step.name {
        return false;
    }
    if let Some((ref ak, ref av)) = step.attr_filter {
        return elem
            .attrs
            .iter()
            .any(|a| a.raw_name == *ak && a.raw_value == *av);
    }
    true
}

fn find_child_index(nodes: &[LosslessNode], step: &SimpleStep) -> Option<usize> {
    let mut matched_count = 0usize;
    for (idx, node) in nodes.iter().enumerate() {
        if let LosslessNode::Element(elem) = node
            && step_matches(elem, step)
        {
            matched_count = matched_count.saturating_add(1);
            if step.index == 0 || matched_count == step.index {
                return Some(idx);
            }
        }
    }
    None
}

fn locate_element_mut<'a>(
    root_nodes: &'a mut [LosslessNode],
    steps: &[SimpleStep],
) -> Option<&'a mut LosslessElement> {
    let mut cur_nodes = root_nodes;
    let last_idx = steps.len().checked_sub(1)?;
    for (si, step) in steps.iter().enumerate() {
        let pos = find_child_index(cur_nodes, step)?;
        let node = cur_nodes.get_mut(pos)?;
        let LosslessNode::Element(elem) = node else {
            return None;
        };
        if si == last_idx {
            return Some(elem);
        }
        cur_nodes = elem.children.as_mut_slice();
    }
    None
}

fn locate_parent_and_index_mut<'a>(
    root_nodes: &'a mut Vec<LosslessNode>,
    steps: &[SimpleStep],
) -> Option<(&'a mut Vec<LosslessNode>, usize)> {
    let last_step = steps.last()?;
    if steps.len() == 1 {
        let idx = find_child_index(root_nodes, last_step)?;
        return Some((root_nodes, idx));
    }
    let parent_steps = steps.get(..steps.len().saturating_sub(1))?;
    let parent_elem = locate_element_mut(root_nodes.as_mut_slice(), parent_steps)?;
    let idx = find_child_index(&parent_elem.children, last_step)?;
    Some((&mut parent_elem.children, idx))
}

fn locate_element_ref<'a>(
    root_nodes: &'a [LosslessNode],
    steps: &[SimpleStep],
) -> Option<&'a LosslessElement> {
    let mut cur_nodes = root_nodes;
    let last_idx = steps.len().checked_sub(1)?;
    for (si, step) in steps.iter().enumerate() {
        let pos = find_child_index(cur_nodes, step)?;
        let LosslessNode::Element(elem) = cur_nodes.get(pos)? else {
            return None;
        };
        if si == last_idx {
            return Some(elem);
        }
        cur_nodes = elem.children.as_slice();
    }
    None
}

fn locate_parent_and_index_ref<'a>(
    root_nodes: &'a [LosslessNode],
    steps: &[SimpleStep],
) -> Option<(&'a [LosslessNode], usize)> {
    let last_step = steps.last()?;
    if steps.len() == 1 {
        let idx = find_child_index(root_nodes, last_step)?;
        return Some((root_nodes, idx));
    }
    let parent_steps = steps.get(..steps.len().saturating_sub(1))?;
    let parent_elem = locate_element_ref(root_nodes, parent_steps)?;
    let idx = find_child_index(&parent_elem.children, last_step)?;
    Some((parent_elem.children.as_slice(), idx))
}

impl XDocument {
    /// 無損失保持モデル上の指定パス要素のテキストを非破壊更新します。
    pub fn set_path_text(&mut self, path: &str, text: &str) -> XmlResult<()> {
        let (steps, trailing_attr) = parse_simple_edit_path(path)?;
        if trailing_attr.is_some() {
            return Err(XmlError::new(
                XmlErrorKind::InvalidPath,
                "set_path_text に属性パスは指定できません（set_path_attribute を使用）",
            ));
        }
        let mut escaped = String::new();
        escape_xml_text_into(text, true, &mut escaped)?;
        {
            let ll = self.require_lossless_mut()?;
            let Some(elem) = locate_element_mut(ll.nodes.as_mut_slice(), &steps) else {
                return Err(XmlError::new(
                    XmlErrorKind::PathNotFound,
                    format!("指定パス '{path}' の要素が見つかりません"),
                )
                .with_path(path));
            };
            elem.children.clear();
            if elem.self_closing {
                elem.self_closing = false;
                elem.trailing_ws.clear();
                elem.end_tag_raw = format!("</{}>", elem.raw_name);
            }
            if !escaped.is_empty() {
                elem.children.push(LosslessNode::Raw(escaped));
            }
        }
        self.replace_tree_from_lossless()
    }

    /// 無損失保持モデル上の指定パス要素の属性を非破壊で追加・更新（`Some`）または削除（`None`）します。
    pub fn set_path_attribute(
        &mut self,
        path: &str,
        attr_name: &str,
        value: Option<&str>,
    ) -> XmlResult<()> {
        validate_name(attr_name, 65_536)?;
        let (steps, _) = parse_simple_edit_path(path)?;
        {
            let ll = self.require_lossless_mut()?;
            let Some(elem) = locate_element_mut(ll.nodes.as_mut_slice(), &steps) else {
                return Err(XmlError::new(
                    XmlErrorKind::PathNotFound,
                    format!("指定パス '{path}' の要素が見つかりません"),
                )
                .with_path(path));
            };
            if let Some(pos) = elem.attrs.iter().position(|a| a.raw_name == attr_name) {
                match value {
                    Some(v) => {
                        if let Some(attr) = elem.attrs.get_mut(pos) {
                            let mut escaped = String::new();
                            escape_xml_attr_into(v, attr.quote, true, &mut escaped)?;
                            attr.raw_value = escaped;
                        }
                    }
                    None => {
                        let _ = elem.attrs.remove(pos);
                    }
                }
            } else if let Some(v) = value {
                let preferred_quote = elem.attrs.last().map(|a| a.quote).unwrap_or('"');
                let mut escaped = String::new();
                escape_xml_attr_into(v, preferred_quote, true, &mut escaped)?;
                elem.attrs.push(LosslessAttr {
                    leading_ws: String::from(" "),
                    raw_name: String::from(attr_name),
                    ws_before_eq: String::new(),
                    ws_after_eq: String::new(),
                    quote: preferred_quote,
                    raw_value: escaped,
                });
            }
        }
        self.replace_tree_from_lossless()
    }

    /// 無損失保持モデル上の指定パス要素（または末尾 `/@attr` 属性）を非破壊削除します。
    pub fn remove_path(&mut self, path: &str) -> XmlResult<bool> {
        let (steps, trailing_attr) = parse_simple_edit_path(path)?;
        if let Some(attr_name) = trailing_attr {
            let removed = {
                let ll = self.require_lossless_mut()?;
                let Some(elem) = locate_element_mut(ll.nodes.as_mut_slice(), &steps) else {
                    return Ok(false);
                };
                if let Some(pos) = elem.attrs.iter().position(|a| a.raw_name == attr_name) {
                    let _ = elem.attrs.remove(pos);
                    true
                } else {
                    false
                }
            };
            if removed {
                self.replace_tree_from_lossless()?;
            }
            return Ok(removed);
        }

        let removed = {
            let ll = self.require_lossless_mut()?;
            let Some((parent_vec, idx)) = locate_parent_and_index_mut(&mut ll.nodes, &steps) else {
                return Ok(false);
            };
            // 直前の独占行インデントと直後の改行 1 個を綺麗に除去して周囲を壊さない
            let prev_is_indent_only = idx > 0
                && matches!(
                    parent_vec.get(idx.saturating_sub(1)),
                    Some(LosslessNode::Raw(s)) if is_trailing_line_indent(s)
                );
            let _ = parent_vec.remove(idx);
            if prev_is_indent_only {
                let indent_idx = idx.saturating_sub(1);
                if let Some(LosslessNode::Raw(prev_raw)) = parent_vec.get_mut(indent_idx) {
                    trim_last_indent_segment(prev_raw);
                }
                if let Some(LosslessNode::Raw(next_raw)) = parent_vec.get_mut(idx) {
                    strip_one_leading_newline(next_raw);
                }
            }
            true
        };
        if removed {
            self.replace_tree_from_lossless()?;
        }
        Ok(removed)
    }

    /// 親要素の末尾へ周囲のインデント・改行コード・クォート種別を引き継いで子要素を非破壊追加します。
    pub fn append_child_at_path(
        &mut self,
        parent_path: &str,
        child_name: &str,
        attributes: &[(&str, &str)],
        text: Option<&str>,
    ) -> XmlResult<()> {
        validate_name(child_name, 65_536)?;
        let (steps, _) = parse_simple_edit_path(parent_path)?;
        {
            let ll = self.require_lossless_mut()?;
            let nl = ll.default_newline.clone();
            let Some(parent) = locate_element_mut(ll.nodes.as_mut_slice(), &steps) else {
                return Err(XmlError::new(
                    XmlErrorKind::PathNotFound,
                    format!("親要素 '{parent_path}' が見つかりません"),
                )
                .with_path(parent_path));
            };
            let (child_indent, parent_close_indent, preferred_quote) =
                infer_child_style(parent, &nl);

            let mut ll_attrs = Vec::with_capacity(attributes.len());
            for &(aname, aval) in attributes {
                validate_name(aname, 65_536)?;
                let mut esc_val = String::new();
                escape_xml_attr_into(aval, preferred_quote, true, &mut esc_val)?;
                ll_attrs.push(LosslessAttr {
                    leading_ws: String::from(" "),
                    raw_name: String::from(aname),
                    ws_before_eq: String::new(),
                    ws_after_eq: String::new(),
                    quote: preferred_quote,
                    raw_value: esc_val,
                });
            }

            let mut child_nodes = Vec::new();
            let self_closing = match text {
                Some(t) if !t.is_empty() => {
                    let mut esc_t = String::new();
                    escape_xml_text_into(t, true, &mut esc_t)?;
                    child_nodes.push(LosslessNode::Raw(esc_t));
                    false
                }
                _ => true,
            };
            let end_tag_raw = if self_closing {
                String::new()
            } else {
                format!("</{child_name}>")
            };
            let new_elem = LosslessElement {
                raw_name: String::from(child_name),
                attrs: ll_attrs,
                trailing_ws: String::new(),
                self_closing,
                children: child_nodes,
                end_tag_raw,
            };

            if parent.self_closing {
                parent.self_closing = false;
                parent.trailing_ws.clear();
                parent.end_tag_raw = format!("</{}>", parent.raw_name);
            }
            if !child_indent.is_empty() || parent.children.is_empty() {
                if let Some(LosslessNode::Raw(last_raw)) = parent.children.last_mut()
                    && is_all_xml_whitespace(last_raw)
                {
                    let existing_tail = last_raw.clone();
                    if let Some(pos) = existing_tail.rfind('\n') {
                        last_raw.truncate(pos.saturating_add(1));
                        last_raw.push_str(&child_indent);
                    } else {
                        last_raw.clear();
                        last_raw.push_str(&nl);
                        last_raw.push_str(&child_indent);
                    }
                } else {
                    parent
                        .children
                        .push(LosslessNode::Raw(format!("{nl}{child_indent}")));
                }
                parent.children.push(LosslessNode::Element(new_elem));
                parent
                    .children
                    .push(LosslessNode::Raw(format!("{nl}{parent_close_indent}")));
            } else {
                parent.children.push(LosslessNode::Element(new_elem));
            }
        }
        self.replace_tree_from_lossless()
    }

    /// 指定パス要素の直前にあるコメント本文（`<!-- ... -->` 内）を取得します。
    pub fn leading_comment_at_path(&self, path: &str) -> XmlResult<Option<String>> {
        let Some(ref ll) = self.lossless else {
            return Err(XmlError::new(
                XmlErrorKind::InvalidOperation,
                "無損失モードで読み込まれていません",
            ));
        };
        let (steps, _) = parse_simple_edit_path(path)?;
        let Some((siblings, idx)) = locate_parent_and_index_ref(&ll.nodes, &steps) else {
            return Err(XmlError::new(
                XmlErrorKind::PathNotFound,
                format!("指定パス '{path}' の要素が見つかりません"),
            )
            .with_path(path));
        };
        let mut cursor = idx;
        while cursor > 0 {
            cursor = cursor.saturating_sub(1);
            match siblings.get(cursor) {
                Some(LosslessNode::Raw(s)) if is_all_xml_whitespace(s) => continue,
                Some(LosslessNode::Comment(raw)) => {
                    let inner = raw
                        .strip_prefix("<!--")
                        .and_then(|r| r.strip_suffix("-->"))
                        .unwrap_or("");
                    return Ok(Some(String::from(inner)));
                }
                _ => break,
            }
        }
        Ok(None)
    }

    /// 指定パス要素の直前コメントを非破壊で挿入・更新（`Some`）または削除（`None`）します。
    pub fn set_leading_comment_at_path(
        &mut self,
        path: &str,
        comment: Option<&str>,
    ) -> XmlResult<()> {
        if let Some(c) = comment {
            validate_comment_text(c, true)?;
        }
        let (steps, _) = parse_simple_edit_path(path)?;
        {
            let ll = self.require_lossless_mut()?;
            let nl = ll.default_newline.clone();
            let Some((siblings, idx)) = locate_parent_and_index_mut(&mut ll.nodes, &steps) else {
                return Err(XmlError::new(
                    XmlErrorKind::PathNotFound,
                    format!("指定パス '{path}' の要素が見つかりません"),
                )
                .with_path(path));
            };
            let mut found_comment: Option<usize> = None;
            let mut cursor = idx;
            while cursor > 0 {
                cursor = cursor.saturating_sub(1);
                match siblings.get(cursor) {
                    Some(LosslessNode::Raw(s)) if is_all_xml_whitespace(s) => continue,
                    Some(LosslessNode::Comment(_)) => {
                        found_comment = Some(cursor);
                        break;
                    }
                    _ => break,
                }
            }
            match (found_comment, comment) {
                (Some(cidx), Some(text)) => {
                    if let Some(LosslessNode::Comment(slot)) = siblings.get_mut(cidx) {
                        *slot = format!("<!--{text}-->");
                    }
                }
                (Some(cidx), None) => {
                    let _ = siblings.remove(cidx);
                    if let Some(LosslessNode::Raw(next_raw)) = siblings.get_mut(cidx) {
                        strip_one_leading_newline(next_raw);
                    }
                }
                (None, Some(text)) => {
                    let indent = if idx > 0
                        && let Some(LosslessNode::Raw(prev_raw)) =
                            siblings.get(idx.saturating_sub(1))
                    {
                        last_line_indent(prev_raw)
                    } else {
                        String::new()
                    };
                    siblings.insert(idx, LosslessNode::Raw(format!("{nl}{indent}")));
                    siblings.insert(idx, LosslessNode::Comment(format!("<!--{text}-->")));
                }
                (None, None) => {}
            }
        }
        self.replace_tree_from_lossless()
    }

    /// 指定パス要素内の末尾へコメントを非破壊追加します。
    pub fn append_comment_at_path(&mut self, parent_path: &str, comment: &str) -> XmlResult<()> {
        validate_comment_text(comment, true)?;
        let (steps, _) = parse_simple_edit_path(parent_path)?;
        {
            let ll = self.require_lossless_mut()?;
            let nl = ll.default_newline.clone();
            let Some(parent) = locate_element_mut(ll.nodes.as_mut_slice(), &steps) else {
                return Err(XmlError::new(
                    XmlErrorKind::PathNotFound,
                    format!("親要素 '{parent_path}' が見つかりません"),
                )
                .with_path(parent_path));
            };
            let (child_indent, parent_close_indent, _) = infer_child_style(parent, &nl);
            if parent.self_closing {
                parent.self_closing = false;
                parent.trailing_ws.clear();
                parent.end_tag_raw = format!("</{}>", parent.raw_name);
            }
            if let Some(LosslessNode::Raw(last_raw)) = parent.children.last_mut()
                && is_all_xml_whitespace(last_raw)
            {
                if let Some(pos) = last_raw.rfind('\n') {
                    last_raw.truncate(pos.saturating_add(1));
                    last_raw.push_str(&child_indent);
                }
            } else {
                parent
                    .children
                    .push(LosslessNode::Raw(format!("{nl}{child_indent}")));
            }
            parent
                .children
                .push(LosslessNode::Comment(format!("<!--{comment}-->")));
            parent
                .children
                .push(LosslessNode::Raw(format!("{nl}{parent_close_indent}")));
        }
        self.replace_tree_from_lossless()
    }

    fn require_lossless_mut(&mut self) -> XmlResult<&mut crate::xdoc_lossless::LosslessDocument> {
        self.lossless.as_mut().ok_or_else(|| {
            XmlError::new(
                XmlErrorKind::InvalidOperation,
                "無損失モード (parse_lossless / load_bytes_lossless) で読み込まれていません",
            )
        })
    }
}

fn infer_child_style(parent: &LosslessElement, _nl: &str) -> (String, String, char) {
    let mut child_indent = String::new();
    let mut parent_close_indent = String::new();
    let mut preferred_quote = '"';
    for child in &parent.children {
        if let LosslessNode::Raw(s) = child
            && is_all_xml_whitespace(s)
            && s.contains('\n')
        {
            let ind = last_line_indent(s);
            if child_indent.is_empty() {
                child_indent = ind.clone();
            }
            parent_close_indent = ind;
        }
        if let LosslessNode::Element(ce) = child
            && let Some(a) = ce.attrs.first()
        {
            preferred_quote = a.quote;
        }
    }
    if child_indent.is_empty() {
        child_indent = format!("{parent_close_indent}  ");
    }
    (child_indent, parent_close_indent, preferred_quote)
}

fn last_line_indent(s: &str) -> String {
    match s.rfind('\n') {
        Some(pos) => String::from(s.get(pos.saturating_add(1)..).unwrap_or("")),
        None => String::from(s),
    }
}

fn is_trailing_line_indent(s: &str) -> bool {
    let tail = match s.rfind('\n') {
        Some(pos) => s.get(pos.saturating_add(1)..).unwrap_or(""),
        None => s,
    };
    !tail.is_empty() && tail.chars().all(|c| c == ' ' || c == '\t')
}

fn trim_last_indent_segment(s: &mut String) {
    if let Some(pos) = s.rfind('\n') {
        let tail = s.get(pos.saturating_add(1)..).unwrap_or("");
        if tail.chars().all(|c| c == ' ' || c == '\t') {
            s.truncate(pos.saturating_add(1));
        }
    } else if s.chars().all(|c| c == ' ' || c == '\t') {
        s.clear();
    }
}

fn strip_one_leading_newline(s: &mut String) {
    if let Some(rest) = s.strip_prefix("\r\n") {
        *s = String::from(rest);
    } else if let Some(rest) = s.strip_prefix('\n') {
        *s = String::from(rest);
    }
}
