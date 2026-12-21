use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::XmlResult;
use crate::namespace::{NamespaceStack, XML_NS_URI, XMLNS_URI};
use crate::options::{ConformanceLevel, SaveOptions, XmlWriterSettings};
use crate::writer::XmlWriter;
use crate::xdoc::XDocument;
use crate::xelem::{XElement, XNode};

enum FormatTask<'a> {
    EnterElement(&'a XElement),
    LeaveElement,
    EmitNode(&'a XNode),
}

/// `XDocument` を指定 `SaveOptions` で非再帰シリアライズします。
pub(crate) fn format_document(doc: &XDocument, options: SaveOptions) -> XmlResult<String> {
    let indent = !matches!(options, SaveOptions::DisableFormatting);
    let mut settings = XmlWriterSettings::new()
        .with_indent(indent)
        .with_omit_xml_declaration(doc.declaration().is_none())
        .with_conformance_level(ConformanceLevel::Document);
    if let Some(decl) = doc.declaration()
        && let Some(enc_label) = &decl.encoding
        && let Some(enc) = crate::options::XmlEncoding::from_label(enc_label)
    {
        settings = settings.with_encoding(enc);
    }
    let mut writer = XmlWriter::with_settings(settings);
    if let Some(decl) = doc.declaration() {
        let sa = decl.standalone.as_deref().map(|s| s == "yes");
        match sa {
            Some(flag) => writer.write_start_document_standalone(flag)?,
            None => writer.write_start_document()?,
        }
    }

    let mut ns_stack = NamespaceStack::new();
    let mut auto_counter: usize = 0;
    for node in doc.nodes() {
        emit_node_iterative(node, &mut writer, &mut ns_stack, &mut auto_counter)?;
    }
    writer.into_string()
}

/// 単一 `XElement` を指定 `SaveOptions` で非再帰シリアライズします。
pub(crate) fn format_element(elem: &XElement, options: SaveOptions) -> XmlResult<String> {
    let indent = !matches!(options, SaveOptions::DisableFormatting);
    let settings = XmlWriterSettings::new()
        .with_indent(indent)
        .with_omit_xml_declaration(true)
        .with_conformance_level(ConformanceLevel::Fragment);
    let mut writer = XmlWriter::with_settings(settings);
    let mut ns_stack = NamespaceStack::new();
    let mut auto_counter: usize = 0;
    emit_element_iterative(elem, &mut writer, &mut ns_stack, &mut auto_counter)?;
    writer.into_string()
}

fn emit_node_iterative(
    root_node: &XNode,
    writer: &mut XmlWriter,
    ns_stack: &mut NamespaceStack,
    auto_counter: &mut usize,
) -> XmlResult<()> {
    let mut stack: Vec<FormatTask<'_>> = Vec::new();
    stack.push(FormatTask::EmitNode(root_node));
    drive_format_stack(&mut stack, writer, ns_stack, auto_counter)
}

fn emit_element_iterative(
    root_elem: &XElement,
    writer: &mut XmlWriter,
    ns_stack: &mut NamespaceStack,
    auto_counter: &mut usize,
) -> XmlResult<()> {
    let mut stack: Vec<FormatTask<'_>> = Vec::new();
    stack.push(FormatTask::EnterElement(root_elem));
    drive_format_stack(&mut stack, writer, ns_stack, auto_counter)
}

fn drive_format_stack<'a>(
    stack: &mut Vec<FormatTask<'a>>,
    writer: &mut XmlWriter,
    ns_stack: &mut NamespaceStack,
    auto_counter: &mut usize,
) -> XmlResult<()> {
    while let Some(task) = stack.pop() {
        match task {
            FormatTask::LeaveElement => {
                writer.write_end_element()?;
                ns_stack.pop_scope();
            }
            FormatTask::EmitNode(node) => match node {
                XNode::Element(elem) => stack.push(FormatTask::EnterElement(elem)),
                XNode::Text(t) => writer.write_string(t)?,
                XNode::CData(c) => writer.write_cdata(c)?,
                XNode::Comment(cm) => writer.write_comment(cm)?,
                XNode::ProcessingInstruction { target, data } => {
                    writer.write_processing_instruction(target, data)?
                }
                XNode::DocumentType(dt) => writer.write_doctype(
                    &dt.name,
                    dt.public_id.as_deref(),
                    dt.system_id.as_deref(),
                    dt.internal_subset.as_deref(),
                )?,
            },
            FormatTask::EnterElement(elem) => {
                emit_start_tag_with_ns_dedup(elem, writer, ns_stack, auto_counter)?;
                stack.push(FormatTask::LeaveElement);
                for child in elem.nodes().iter().rev() {
                    stack.push(FormatTask::EmitNode(child));
                }
            }
        }
    }
    Ok(())
}

fn emit_start_tag_with_ns_dedup(
    elem: &XElement,
    writer: &mut XmlWriter,
    ns_stack: &mut NamespaceStack,
    auto_counter: &mut usize,
) -> XmlResult<()> {
    ns_stack.push_scope();
    let mut decls_to_write: Vec<(Option<String>, String)> = Vec::new();
    let mut local_bound: Vec<(Option<String>, String)> = Vec::new();

    // 1. 要素自身が持つ明示 xmlns 宣言のうち、親スコープと重複しないものだけを採用
    for attr in elem.attributes() {
        if !attr.is_namespace_declaration() {
            continue;
        }
        let decl_pfx = if attr.prefix().is_none() && attr.name().local_name() == "xmlns" {
            None
        } else {
            Some(String::from(attr.name().local_name()))
        };
        let uri = attr.value();
        let already = is_bound_here_or_parent(ns_stack, &local_bound, decl_pfx.as_deref(), uri);
        if !already {
            ns_stack.bind(decl_pfx.as_deref(), uri)?;
            local_bound.push((decl_pfx.clone(), String::from(uri)));
            decls_to_write.push((decl_pfx, String::from(uri)));
        }
    }

    // 2. 要素名の名前空間が未束縛なら宣言を補完
    let elem_ns = elem.name().namespace_name();
    let elem_pfx: Option<String> = if elem_ns.is_empty() {
        if !current_default_ns(ns_stack, &local_bound).is_empty() {
            ns_stack.bind(None, "")?;
            local_bound.push((None, String::new()));
            decls_to_write.push((None, String::new()));
        }
        None
    } else if elem_ns == XML_NS_URI {
        Some(String::from("xml"))
    } else if let Some(pref) = elem.prefix()
        && !pref.is_empty()
    {
        if !is_bound_here_or_parent(ns_stack, &local_bound, Some(pref), elem_ns) {
            ns_stack.bind(Some(pref), elem_ns)?;
            local_bound.push((Some(String::from(pref)), String::from(elem_ns)));
            decls_to_write.push((Some(String::from(pref)), String::from(elem_ns)));
        }
        Some(String::from(pref))
    } else if current_default_ns(ns_stack, &local_bound) == elem_ns {
        None
    } else if let Some(existing_pfx) = find_prefix_for_ns(ns_stack, &local_bound, elem_ns) {
        Some(existing_pfx)
    } else {
        ns_stack.bind(None, elem_ns)?;
        local_bound.push((None, String::from(elem_ns)));
        decls_to_write.push((None, String::from(elem_ns)));
        None
    };

    let elem_qname = match elem_pfx {
        Some(ref p) => format!("{p}:{}", elem.name().local_name()),
        None => String::from(elem.name().local_name()),
    };
    writer.write_start_element(&elem_qname)?;

    // 3. 非重複 xmlns 宣言を先に出力
    for (pfx, uri) in decls_to_write {
        match pfx {
            None => writer.write_attribute_string("xmlns", &uri)?,
            Some(p) => writer.write_attribute_string(&format!("xmlns:{p}"), &uri)?,
        }
    }

    // 4. 通常属性（必要な接頭辞宣言を補完）
    for attr in elem.attributes() {
        if attr.is_namespace_declaration() {
            continue;
        }
        let ans = attr.name().namespace_name();
        if ans.is_empty() {
            writer.write_attribute_string(attr.name().local_name(), attr.value())?;
        } else if ans == XML_NS_URI {
            writer.write_attribute_string(
                &format!("xml:{}", attr.name().local_name()),
                attr.value(),
            )?;
        } else if ans == XMLNS_URI {
            continue;
        } else {
            let apfx = if let Some(pref) = attr.prefix()
                && !pref.is_empty()
            {
                if !is_bound_here_or_parent(ns_stack, &local_bound, Some(pref), ans) {
                    ns_stack.bind(Some(pref), ans)?;
                    local_bound.push((Some(String::from(pref)), String::from(ans)));
                    writer.write_attribute_string(&format!("xmlns:{pref}"), ans)?;
                }
                String::from(pref)
            } else if let Some(found) = find_prefix_for_ns(ns_stack, &local_bound, ans) {
                found
            } else {
                *auto_counter = auto_counter.saturating_add(1);
                let gen_pfx = format!("p{auto_counter}");
                ns_stack.bind(Some(&gen_pfx), ans)?;
                local_bound.push((Some(gen_pfx.clone()), String::from(ans)));
                writer.write_attribute_string(&format!("xmlns:{gen_pfx}"), ans)?;
                gen_pfx
            };
            writer.write_attribute_string(
                &format!("{apfx}:{}", attr.name().local_name()),
                attr.value(),
            )?;
        }
    }

    Ok(())
}

fn is_bound_here_or_parent(
    ns_stack: &NamespaceStack,
    local_bound: &[(Option<String>, String)],
    prefix: Option<&str>,
    uri: &str,
) -> bool {
    for (p, u) in local_bound.iter().rev() {
        if p.as_deref() == prefix {
            return u == uri;
        }
    }
    ns_stack.is_bound_to(prefix, uri)
}

fn current_default_ns<'a>(
    ns_stack: &'a NamespaceStack,
    local_bound: &'a [(Option<String>, String)],
) -> &'a str {
    for (p, u) in local_bound.iter().rev() {
        if p.is_none() {
            return u.as_str();
        }
    }
    ns_stack.default_namespace()
}

fn find_prefix_for_ns(
    ns_stack: &NamespaceStack,
    local_bound: &[(Option<String>, String)],
    uri: &str,
) -> Option<String> {
    for (p, u) in local_bound {
        if let Some(pref) = p
            && u == uri
        {
            return Some(pref.clone());
        }
    }
    let _ = ns_stack;
    None
}
