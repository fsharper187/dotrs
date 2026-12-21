use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::doc_decor::{DocNewline, LineSuffix};
use crate::doc_model::{
    DocBlockEntry, DocBlockMap, DocBlockSeq, DocBlockSeqItem, DocNode, DocNodeKind, DocScalarStyle,
    DocValueShape, YamlDocument, YamlDocumentStream,
};
use crate::error::YamlResult;
use crate::options::{LineEnding, YamlEmitOptions};
use crate::serializer;
use crate::value::YamlValue;

impl YamlDocument {
    /// 未編集領域を元バイト列と 1 バイト完全一致させて YAML 文字列へ再出力します。
    pub fn to_yaml_string(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.prologue_raw);
        emit_doc_node(&self.root, &mut out);
        out.push_str(&self.epilogue_raw);
        out
    }
}

impl YamlDocumentStream {
    /// 未編集領域を元バイト列と 1 バイト完全一致させてマルチ文書 YAML 文字列へ再出力します。
    pub fn to_yaml_string(&self) -> String {
        let mut out = String::new();
        for doc in &self.documents {
            out.push_str(&doc.to_yaml_string());
        }
        out.push_str(&self.trailing_raw);
        out
    }
}

pub(crate) fn emit_doc_node(node: &DocNode, out: &mut String) {
    out.push_str(&node.props_raw);
    match &node.kind {
        DocNodeKind::Empty => {}
        DocNodeKind::Scalar { raw, .. } => out.push_str(raw),
        DocNodeKind::Alias { raw, .. } => out.push_str(raw),
        DocNodeKind::Raw { raw } => out.push_str(raw),
        DocNodeKind::BlockMap(map) => {
            for entry in &map.entries {
                emit_block_entry(entry, out);
            }
        }
        DocNodeKind::BlockSeq(seq) => {
            for item in &seq.items {
                emit_block_seq_item(item, out);
            }
        }
        DocNodeKind::FlowMap(map) => {
            out.push('{');
            for entry in &map.entries {
                out.push_str(&entry.leading_sep);
                emit_doc_node(&entry.key_node, out);
                out.push_str(&entry.key_to_colon_raw);
                out.push(':');
                out.push_str(&entry.colon_to_val_raw);
                emit_doc_node(&entry.value, out);
            }
            out.push_str(&map.trailing_sep);
            out.push('}');
        }
        DocNodeKind::FlowSeq(seq) => {
            out.push('[');
            for item in &seq.items {
                out.push_str(&item.leading_sep);
                emit_doc_node(&item.value, out);
            }
            out.push_str(&seq.trailing_sep);
            out.push(']');
        }
    }
}

fn emit_block_entry(entry: &DocBlockEntry, out: &mut String) {
    out.push_str(&entry.leading_trivia);
    out.push_str(&entry.indent_raw);
    emit_doc_node(&entry.key_node, out);
    out.push_str(&entry.key_to_colon_raw);
    out.push(':');
    emit_value_shape(&entry.value_shape, out);
}

fn emit_block_seq_item(item: &DocBlockSeqItem, out: &mut String) {
    out.push_str(&item.leading_trivia);
    out.push_str(&item.indent_raw);
    out.push('-');
    emit_value_shape(&item.value_shape, out);
}

fn emit_value_shape(shape: &DocValueShape, out: &mut String) {
    match shape {
        DocValueShape::Inline {
            sep_raw,
            value,
            line_suffix,
            newline,
        } => {
            out.push_str(sep_raw);
            emit_doc_node(value, out);
            line_suffix.write_to(out);
            out.push_str(newline.as_str());
        }
        DocValueShape::NextLine {
            header_props_raw,
            header_suffix,
            header_newline,
            value,
        } => {
            out.push_str(header_props_raw);
            header_suffix.write_to(out);
            out.push_str(header_newline.as_str());
            emit_doc_node(value, out);
        }
    }
}

pub(crate) fn make_spaces(count: usize) -> String {
    let mut s = String::with_capacity(count);
    for _ in 0..count {
        s.push(' ');
    }
    s
}

/// 編集・新規挿入用の `DocNode` を、指定インデントと改行コードで整形生成します。
pub(crate) fn build_doc_value_node(
    value: &YamlValue,
    indent: usize,
    line_ending: LineEnding,
    in_flow: bool,
) -> YamlResult<DocNode> {
    let opts = YamlEmitOptions::new().with_line_ending(line_ending);
    if in_flow {
        let formatted = serializer::format_inline_value(value, &opts)?;
        return Ok(DocNode::scalar(formatted, DocScalarStyle::Plain));
    }
    match value {
        YamlValue::Mapping(map) if !map.is_empty() => {
            let nl = DocNewline::from_line_ending(line_ending);
            let mut entries = Vec::with_capacity(map.len());
            for (k, v) in map.entries() {
                let key_raw = serializer::format_inline_value(k, &opts)?;
                let key_text = k.as_str().map(String::from);
                let shape = build_entry_shape(v, indent, line_ending, nl)?;
                entries.push(DocBlockEntry {
                    leading_trivia: String::new(),
                    indent_raw: make_spaces(indent),
                    key_node: DocNode::scalar(key_raw, DocScalarStyle::Plain),
                    key_text,
                    key_to_colon_raw: String::new(),
                    value_shape: shape,
                });
            }
            Ok(DocNode {
                props_raw: String::new(),
                kind: DocNodeKind::BlockMap(DocBlockMap { indent, entries }),
            })
        }
        YamlValue::Sequence(seq) if !seq.is_empty() => {
            let nl = DocNewline::from_line_ending(line_ending);
            let mut items = Vec::with_capacity(seq.len());
            for item in seq {
                let shape = build_seq_item_shape(item, indent, line_ending, nl)?;
                items.push(DocBlockSeqItem {
                    leading_trivia: String::new(),
                    indent_raw: make_spaces(indent),
                    value_shape: shape,
                });
            }
            Ok(DocNode {
                props_raw: String::new(),
                kind: DocNodeKind::BlockSeq(DocBlockSeq { indent, items }),
            })
        }
        _ => {
            let formatted = serializer::format_inline_value(value, &opts)?;
            Ok(DocNode::scalar(formatted, DocScalarStyle::Plain))
        }
    }
}

pub(crate) fn build_entry_shape(
    value: &YamlValue,
    parent_indent: usize,
    line_ending: LineEnding,
    nl: DocNewline,
) -> YamlResult<DocValueShape> {
    let child_indent = parent_indent.saturating_add(2);
    match value {
        YamlValue::Mapping(m) if !m.is_empty() => {
            let child = build_doc_value_node(value, child_indent, line_ending, false)?;
            Ok(DocValueShape::NextLine {
                header_props_raw: String::new(),
                header_suffix: LineSuffix::default(),
                header_newline: nl,
                value: child,
            })
        }
        YamlValue::Sequence(s) if !s.is_empty() => {
            let child = build_doc_value_node(value, child_indent, line_ending, false)?;
            Ok(DocValueShape::NextLine {
                header_props_raw: String::new(),
                header_suffix: LineSuffix::default(),
                header_newline: nl,
                value: child,
            })
        }
        _ => {
            let child = build_doc_value_node(value, child_indent, line_ending, false)?;
            Ok(DocValueShape::Inline {
                sep_raw: String::from(" "),
                value: child,
                line_suffix: LineSuffix::default(),
                newline: nl,
            })
        }
    }
}

fn build_seq_item_shape(
    value: &YamlValue,
    seq_indent: usize,
    line_ending: LineEnding,
    nl: DocNewline,
) -> YamlResult<DocValueShape> {
    let child_indent = seq_indent.saturating_add(2);
    match value {
        YamlValue::Mapping(m) if !m.is_empty() => {
            let child = build_doc_value_node(value, child_indent, line_ending, false)?;
            Ok(DocValueShape::NextLine {
                header_props_raw: String::new(),
                header_suffix: LineSuffix::default(),
                header_newline: nl,
                value: child,
            })
        }
        YamlValue::Sequence(s) if !s.is_empty() => {
            let child = build_doc_value_node(value, child_indent, line_ending, false)?;
            Ok(DocValueShape::NextLine {
                header_props_raw: String::new(),
                header_suffix: LineSuffix::default(),
                header_newline: nl,
                value: child,
            })
        }
        _ => {
            let child = build_doc_value_node(value, child_indent, line_ending, false)?;
            Ok(DocValueShape::Inline {
                sep_raw: String::from(" "),
                value: child,
                line_suffix: LineSuffix::default(),
                newline: nl,
            })
        }
    }
}

/// フォーマット済み文字列キーを `DocBlockEntry` 用に構築します。
pub(crate) fn format_new_map_key(key: &str) -> String {
    let opts = YamlEmitOptions::new();
    serializer::format_inline_value(&YamlValue::String(String::from(key)), &opts)
        .unwrap_or_else(|_| format!("\"{key}\""))
}
