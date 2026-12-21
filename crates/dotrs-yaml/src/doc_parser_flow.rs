use alloc::string::String;
use alloc::vec::Vec;

use crate::doc_model::{
    DocFlowMap, DocFlowMapEntry, DocFlowSeq, DocFlowSeqItem, DocNode, DocNodeKind, DocScalarStyle,
};
use crate::error::{YamlErrorKind, YamlResult};
use crate::scalar_block::parse_block_scalar;
use crate::scalar_lex::{
    ScalarStyle, is_plain_mapping_colon, parse_anchor_name, parse_double_quoted, parse_node_props,
    parse_plain_scalar, parse_single_quoted,
};
use crate::scanner::ScanCursor;

pub(crate) fn parse_doc_key_node(
    cur: &mut ScanCursor<'_>,
    max_scalar: usize,
) -> YamlResult<(DocNode, Option<String>)> {
    let props_start = cur.pos;
    if matches!(cur.peek(), Some('&' | '!')) {
        let _ = parse_node_props(cur, false)?;
        cur.skip_inline_ws();
    }
    let props_raw = String::from(cur.slice(props_start, cur.pos));
    if matches!(cur.peek(), Some('{' | '[')) {
        let node = parse_flow_doc_node(cur, max_scalar)?;
        return Ok((node.with_props(props_raw), None));
    }
    if cur.peek() == Some('*') {
        let start = cur.pos;
        cur.advance_char();
        let target = parse_anchor_name(cur)?;
        let raw = String::from(cur.slice(start, cur.pos));
        return Ok((
            DocNode {
                props_raw,
                kind: DocNodeKind::Alias { raw, target },
            },
            None,
        ));
    }
    let lex = match cur.peek() {
        Some('\'') => parse_single_quoted(cur, false, 0, max_scalar)?,
        Some('"') => parse_double_quoted(cur, false, 0, max_scalar)?,
        _ => parse_plain_scalar(cur, false, false, 0, max_scalar)?,
    };
    let raw = String::from(cur.slice(lex.start, lex.end));
    let style = to_doc_style(lex.style);
    Ok((
        DocNode::scalar(raw, style).with_props(props_raw),
        Some(lex.value),
    ))
}

pub(crate) fn parse_inline_doc_node(
    cur: &mut ScanCursor<'_>,
    parent_indent: isize,
    min_indent: usize,
    max_scalar: usize,
) -> YamlResult<DocNode> {
    let props_start = cur.pos;
    if matches!(cur.peek(), Some('&' | '!')) {
        let _ = parse_node_props(cur, false)?;
        cur.skip_inline_ws();
    }
    let props_raw = String::from(cur.slice(props_start, cur.pos));
    if cur.peek() == Some('*') {
        let start = cur.pos;
        cur.advance_char();
        let target = parse_anchor_name(cur)?;
        let raw = String::from(cur.slice(start, cur.pos));
        return Ok(DocNode {
            props_raw,
            kind: DocNodeKind::Alias { raw, target },
        });
    }
    if matches!(cur.peek(), Some('{' | '[')) {
        let node = parse_flow_doc_node(cur, max_scalar)?;
        return Ok(node.with_props(props_raw));
    }
    if matches!(cur.peek(), Some('|' | '>')) {
        let lex = parse_block_scalar(cur, parent_indent, max_scalar)?;
        let raw = String::from(cur.slice(lex.start, lex.end));
        return Ok(DocNode::scalar(raw, to_doc_style(lex.style)).with_props(props_raw));
    }
    let lex = match cur.peek() {
        Some('\'') => parse_single_quoted(cur, false, min_indent, max_scalar)?,
        Some('"') => parse_double_quoted(cur, false, min_indent, max_scalar)?,
        _ => parse_plain_scalar(cur, false, true, min_indent, max_scalar)?,
    };
    let raw = String::from(cur.slice(lex.start, lex.end));
    Ok(DocNode::scalar(raw, to_doc_style(lex.style)).with_props(props_raw))
}

pub(crate) fn parse_flow_doc_node(
    cur: &mut ScanCursor<'_>,
    max_scalar: usize,
) -> YamlResult<DocNode> {
    match cur.peek() {
        Some('{') => {
            cur.advance_char();
            let mut entries: Vec<DocFlowMapEntry> = Vec::new();
            loop {
                let sep_start = cur.pos;
                cur.skip_flow_trivia();
                if cur.peek() == Some('}') {
                    let trailing_sep = String::from(cur.slice(sep_start, cur.pos));
                    cur.advance_char();
                    return Ok(DocNode {
                        props_raw: String::new(),
                        kind: DocNodeKind::FlowMap(DocFlowMap {
                            entries,
                            trailing_sep,
                        }),
                    });
                }
                if cur.peek() == Some(',') {
                    cur.advance_char();
                    cur.skip_flow_trivia();
                    if cur.peek() == Some('}') {
                        let trailing_sep = String::from(cur.slice(sep_start, cur.pos));
                        cur.advance_char();
                        return Ok(DocNode {
                            props_raw: String::new(),
                            kind: DocNodeKind::FlowMap(DocFlowMap {
                                entries,
                                trailing_sep,
                            }),
                        });
                    }
                }
                let leading_sep = String::from(cur.slice(sep_start, cur.pos));
                let (key_node, key_text) = parse_flow_atom_doc(cur, max_scalar)?;
                let k2c_start = cur.pos;
                cur.skip_flow_trivia();
                let key_to_colon_raw = String::from(cur.slice(k2c_start, cur.pos));
                if cur.peek() != Some(':') {
                    return Err(cur.err(
                        YamlErrorKind::SyntaxError,
                        "Flow マッピングに ':' が必要です",
                    ));
                }
                cur.advance_char();
                let c2v_start = cur.pos;
                cur.skip_flow_trivia();
                let colon_to_val_raw = String::from(cur.slice(c2v_start, cur.pos));
                let value = if matches!(cur.peek(), Some(',' | '}')) {
                    DocNode::empty()
                } else {
                    parse_flow_atom_doc(cur, max_scalar)?.0
                };
                entries.push(DocFlowMapEntry {
                    leading_sep,
                    key_node,
                    key_text,
                    key_to_colon_raw,
                    colon_to_val_raw,
                    value,
                });
            }
        }
        Some('[') => {
            cur.advance_char();
            let mut items: Vec<DocFlowSeqItem> = Vec::new();
            loop {
                let sep_start = cur.pos;
                cur.skip_flow_trivia();
                if cur.peek() == Some(']') {
                    let trailing_sep = String::from(cur.slice(sep_start, cur.pos));
                    cur.advance_char();
                    return Ok(DocNode {
                        props_raw: String::new(),
                        kind: DocNodeKind::FlowSeq(DocFlowSeq {
                            items,
                            trailing_sep,
                        }),
                    });
                }
                if cur.peek() == Some(',') {
                    cur.advance_char();
                    cur.skip_flow_trivia();
                    if cur.peek() == Some(']') {
                        let trailing_sep = String::from(cur.slice(sep_start, cur.pos));
                        cur.advance_char();
                        return Ok(DocNode {
                            props_raw: String::new(),
                            kind: DocNodeKind::FlowSeq(DocFlowSeq {
                                items,
                                trailing_sep,
                            }),
                        });
                    }
                }
                let leading_sep = String::from(cur.slice(sep_start, cur.pos));
                let item_start = cur.clone();
                let (first, _) = parse_flow_atom_doc(cur, max_scalar)?;
                let after = cur.clone();
                cur.skip_flow_trivia();
                let value = if is_plain_mapping_colon(cur, true) || cur.peek() == Some(':') {
                    cur.skip_flow_trivia();
                    if cur.peek() == Some(':') {
                        cur.advance_char();
                        cur.skip_flow_trivia();
                        if !matches!(cur.peek(), Some(',' | ']')) {
                            let _ = parse_flow_atom_doc(cur, max_scalar)?;
                        }
                    }
                    let raw = String::from(cur.slice(item_start.pos, cur.pos));
                    DocNode {
                        props_raw: String::new(),
                        kind: DocNodeKind::Raw { raw },
                    }
                } else {
                    cur.restore(after);
                    first
                };
                items.push(DocFlowSeqItem { leading_sep, value });
            }
        }
        _ => Err(cur.err(YamlErrorKind::SyntaxError, "Flow 開始括弧が必要です")),
    }
}

fn parse_flow_atom_doc(
    cur: &mut ScanCursor<'_>,
    max_scalar: usize,
) -> YamlResult<(DocNode, Option<String>)> {
    let props_start = cur.pos;
    if matches!(cur.peek(), Some('&' | '!')) {
        let _ = parse_node_props(cur, true)?;
        cur.skip_flow_trivia();
    }
    let props_raw = String::from(cur.slice(props_start, cur.pos));
    if matches!(cur.peek(), Some('{' | '[')) {
        let node = parse_flow_doc_node(cur, max_scalar)?;
        return Ok((node.with_props(props_raw), None));
    }
    if cur.peek() == Some('*') {
        let start = cur.pos;
        cur.advance_char();
        let target = parse_anchor_name(cur)?;
        let raw = String::from(cur.slice(start, cur.pos));
        return Ok((
            DocNode {
                props_raw,
                kind: DocNodeKind::Alias { raw, target },
            },
            None,
        ));
    }
    let lex = match cur.peek() {
        Some('\'') => parse_single_quoted(cur, true, 0, max_scalar)?,
        Some('"') => parse_double_quoted(cur, true, 0, max_scalar)?,
        _ => parse_plain_scalar(cur, true, true, 0, max_scalar)?,
    };
    let raw = String::from(cur.slice(lex.start, lex.end));
    Ok((
        DocNode::scalar(raw, to_doc_style(lex.style)).with_props(props_raw),
        Some(lex.value),
    ))
}

fn to_doc_style(style: ScalarStyle) -> DocScalarStyle {
    match style {
        ScalarStyle::Plain => DocScalarStyle::Plain,
        ScalarStyle::SingleQuoted => DocScalarStyle::SingleQuoted,
        ScalarStyle::DoubleQuoted => DocScalarStyle::DoubleQuoted,
        ScalarStyle::LiteralBlock => DocScalarStyle::LiteralBlock,
        ScalarStyle::FoldedBlock => DocScalarStyle::FoldedBlock,
    }
}
