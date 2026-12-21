use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::{XmlError, XmlErrorKind, XmlResult};
use crate::options::XmlNodeType;
use crate::reader::XmlReader;
use crate::xdoc::{XDeclaration, XDocument};
use crate::xelem::{XAttribute, XDocumentType, XElement, XNode};
use crate::xname::{XName, XNamespace};

struct ElemFrame {
    name: XName,
    prefix: Option<String>,
    attributes: Vec<XAttribute>,
    nodes: Vec<XNode>,
}

/// `XmlReader` を非再帰で駆動し、`XmlQuota::max_nodes` を監視しながら `XDocument` を構築します。
pub(crate) fn build_document_from_reader(
    reader: &mut XmlReader,
    max_nodes: usize,
) -> XmlResult<XDocument> {
    let mut declaration: Option<XDeclaration> = None;
    let mut root_nodes: Vec<XNode> = Vec::new();
    let mut stack: Vec<ElemFrame> = Vec::new();
    let mut node_count: usize = 0;

    let count_node = |count: &mut usize, path: &str| -> XmlResult<()> {
        *count = count.saturating_add(1);
        if max_nodes > 0 && *count > max_nodes {
            return Err(XmlError::new(
                XmlErrorKind::QuotaExceeded,
                format!("ノード総数 ({count}) が max_nodes ({max_nodes}) を超過しました"),
            )
            .with_non_empty_path_if_absent(path));
        }
        Ok(())
    };

    while reader.read()? {
        let nt = reader.node_type();
        let path_now = reader.current_path();
        match nt {
            XmlNodeType::XmlDeclaration => {
                let ver = String::from(reader.get_attribute("version").unwrap_or("1.0"));
                let enc = reader.get_attribute("encoding").map(String::from);
                let sa = reader.get_attribute("standalone").map(String::from);
                declaration = Some(XDeclaration::new(ver, enc, sa));
            }
            XmlNodeType::DocumentType => {
                count_node(&mut node_count, &path_now)?;
                let dt = XDocumentType {
                    name: String::from(reader.name()),
                    public_id: reader.doctype_public_id().map(String::from),
                    system_id: reader.doctype_system_id().map(String::from),
                    internal_subset: reader.doctype_internal_subset().map(String::from),
                };
                push_node(&mut stack, &mut root_nodes, XNode::DocumentType(dt));
            }
            XmlNodeType::Element => {
                count_node(&mut node_count, &path_now)?;
                let elem_name =
                    XName::new(XNamespace::new(reader.namespace_uri()), reader.local_name());
                let pfx = if reader.prefix().is_empty() {
                    None
                } else {
                    Some(String::from(reader.prefix()))
                };
                let mut attrs = Vec::with_capacity(reader.attribute_count());
                for a in reader.attributes() {
                    let aname = XName::new(XNamespace::new(&a.namespace_uri), &a.local_name);
                    let apfx = if a.prefix.is_empty() {
                        None
                    } else {
                        Some(a.prefix.clone())
                    };
                    attrs.push(XAttribute::with_prefix(aname, apfx, &a.value));
                }
                let frame = ElemFrame {
                    name: elem_name,
                    prefix: pfx,
                    attributes: attrs,
                    nodes: Vec::new(),
                };
                if reader.is_empty_element() {
                    let elem = XElement::from_parts(
                        frame.name,
                        frame.prefix,
                        frame.attributes,
                        frame.nodes,
                    );
                    push_node(&mut stack, &mut root_nodes, XNode::Element(elem));
                } else {
                    stack.push(frame);
                }
            }
            XmlNodeType::EndElement => {
                if let Some(frame) = stack.pop() {
                    let elem = XElement::from_parts(
                        frame.name,
                        frame.prefix,
                        frame.attributes,
                        frame.nodes,
                    );
                    push_node(&mut stack, &mut root_nodes, XNode::Element(elem));
                }
            }
            XmlNodeType::Text => {
                count_node(&mut node_count, &path_now)?;
                push_node(
                    &mut stack,
                    &mut root_nodes,
                    XNode::Text(String::from(reader.value())),
                );
            }
            XmlNodeType::SignificantWhitespace => {
                // xml:space="preserve" 下の空白はデータとして保持
                if !stack.is_empty() {
                    count_node(&mut node_count, &path_now)?;
                    push_node(
                        &mut stack,
                        &mut root_nodes,
                        XNode::Text(String::from(reader.value())),
                    );
                }
            }
            XmlNodeType::CDATA => {
                count_node(&mut node_count, &path_now)?;
                push_node(
                    &mut stack,
                    &mut root_nodes,
                    XNode::CData(String::from(reader.value())),
                );
            }
            XmlNodeType::Comment => {
                count_node(&mut node_count, &path_now)?;
                push_node(
                    &mut stack,
                    &mut root_nodes,
                    XNode::Comment(String::from(reader.value())),
                );
            }
            XmlNodeType::ProcessingInstruction => {
                count_node(&mut node_count, &path_now)?;
                push_node(
                    &mut stack,
                    &mut root_nodes,
                    XNode::ProcessingInstruction {
                        target: String::from(reader.name()),
                        data: String::from(reader.value()),
                    },
                );
            }
            XmlNodeType::Whitespace | XmlNodeType::None | XmlNodeType::Attribute => {}
        }
    }

    while let Some(frame) = stack.pop() {
        let elem = XElement::from_parts(frame.name, frame.prefix, frame.attributes, frame.nodes);
        push_node(&mut stack, &mut root_nodes, XNode::Element(elem));
    }

    Ok(XDocument::from_parts(declaration, root_nodes))
}

fn push_node(stack: &mut [ElemFrame], root_nodes: &mut Vec<XNode>, node: XNode) {
    if let Some(top) = stack.last_mut() {
        top.nodes.push(node);
    } else {
        root_nodes.push(node);
    }
}
