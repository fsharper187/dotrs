use alloc::string::String;
use alloc::vec::Vec;

use crate::doc_decor::{
    DocNewline, LineSuffix, detect_default_newline, split_line_suffix_and_newline,
};
use crate::doc_model::{
    DocBlockEntry, DocBlockMap, DocBlockSeq, DocBlockSeqItem, DocNode, DocNodeKind, DocScalarStyle,
    DocValueShape, YamlDocument, YamlDocumentStream,
};
use crate::doc_parser_flow::{parse_doc_key_node, parse_inline_doc_node};
use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::options::YamlParseOptions;
use crate::parser_block::{looks_like_block_mapping_key, parse_all_with_options};
use crate::scalar_block::parse_block_scalar;
use crate::scalar_lex::{ScalarStyle, parse_node_props};
use crate::scanner::{ScanCursor, prepare_input};

impl YamlDocument {
    /// 単一 YAML ドキュメントを 1 バイト無損失保持で解析します。
    pub fn parse(input: &str) -> YamlResult<Self> {
        Self::parse_with_options(input, &YamlParseOptions::default())
    }

    /// オプション付きで単一 YAML ドキュメントを無損失解析します（2 文書以上は `MultipleDocuments`）。
    pub fn parse_with_options(input: &str, options: &YamlParseOptions) -> YamlResult<Self> {
        let stream = YamlDocumentStream::parse_with_options(input, options)?;
        match stream.documents.len() {
            0 => Ok(Self {
                had_bom: stream.had_bom,
                default_newline: stream.default_newline,
                prologue_raw: stream.trailing_raw,
                root: DocNode::empty(),
                epilogue_raw: String::new(),
            }),
            1 => {
                let mut doc = stream.documents.into_iter().next().unwrap_or_default();
                doc.had_bom = stream.had_bom;
                doc.default_newline = stream.default_newline;
                doc.epilogue_raw.push_str(&stream.trailing_raw);
                Ok(doc)
            }
            n => Err(YamlError::new(
                YamlErrorKind::MultipleDocuments,
                alloc::format!(
                    "単一文書 YamlDocument::parse に {n} 個のドキュメントが含まれています"
                ),
            )),
        }
    }
}

impl YamlDocumentStream {
    /// マルチドキュメント YAML ストリームを 1 バイト無損失保持で解析します。
    pub fn parse(input: &str) -> YamlResult<Self> {
        Self::parse_with_options(input, &YamlParseOptions::default())
    }

    /// オプション付きでマルチドキュメント YAML ストリームを無損失解析します。
    pub fn parse_with_options(input: &str, options: &YamlParseOptions) -> YamlResult<Self> {
        // 第 1 層と同一基準で構文・重複キー・循環/未定義エイリアス・クォータを厳格検証
        let _validated = parse_all_with_options(input, options)?;
        let (body, had_bom) = prepare_input(input, options)?;
        let default_newline = detect_default_newline(body);

        let mut cur = ScanCursor::new(body);
        let mut documents: Vec<YamlDocument> = Vec::new();
        let max_scalar = options.quota.max_scalar_bytes;

        loop {
            let seg_start = cur.pos;
            // ディレクティブ / `...` 境界は prologue に含めるが、暗黙開始前のコメントは先頭エントリへ残す
            let mut last_boundary_end = cur.pos;
            loop {
                let saved = cur.clone();
                if cur.skip_blank_and_comment_lines(false)?.is_none() {
                    let trailing_raw = String::from(cur.slice(seg_start, cur.pos));
                    return Ok(Self {
                        had_bom,
                        default_newline,
                        documents,
                        trailing_raw,
                    });
                }
                if cur.col == 1 && cur.peek() == Some('%') {
                    cur.skip_to_eol();
                    let _ = cur.consume_newline();
                    last_boundary_end = cur.pos;
                    continue;
                }
                if cur.is_doc_marker("...") {
                    cur.skip_to_eol();
                    let _ = cur.consume_newline();
                    last_boundary_end = cur.pos;
                    continue;
                }
                let content_line_start = rewind_to_line_start(cur.input, cur.pos);
                cur = cursor_at(cur.input, content_line_start);
                let _ = saved;
                break;
            }

            let mut probe = cur.clone();
            let after_doc_start = if probe.is_doc_marker("---") {
                probe.pos = probe.pos.saturating_add(3);
                probe.col = probe.col.saturating_add(3);
                probe.skip_ws_and_line_comment();
                if matches!(probe.peek(), None | Some('\n' | '\r')) {
                    let _ = probe.consume_newline();
                }
                cur = probe;
                true
            } else {
                cur = cursor_at(cur.input, last_boundary_end);
                false
            };

            let prologue_raw = String::from(cur.slice(seg_start, cur.pos));
            let root = if after_doc_start
                && cur.col > 1
                && !matches!(cur.peek(), None | Some('\n' | '\r'))
            {
                parse_inline_doc_node(&mut cur, -1, 0, max_scalar)?
            } else {
                parse_block_doc_root(&mut cur, max_scalar)?
            };

            let epi_start = cur.pos;
            let tail_probe = cur.clone();
            if cur.skip_blank_and_comment_lines(false)?.is_some() && cur.is_doc_marker("...") {
                cur.skip_to_eol();
                let _ = cur.consume_newline();
            } else {
                cur = tail_probe.clone();
                if cur.skip_blank_and_comment_lines(false)?.is_some() {
                    cur = tail_probe;
                }
            }
            let epilogue_raw = String::from(cur.slice(epi_start, cur.pos));

            documents.push(YamlDocument {
                had_bom,
                default_newline,
                prologue_raw,
                root,
                epilogue_raw,
            });
        }
    }
}

fn cursor_at<'a>(input: &'a str, target_pos: usize) -> ScanCursor<'a> {
    let mut c = ScanCursor::new(input);
    while c.pos < target_pos {
        if c.advance_char().is_none() {
            break;
        }
    }
    c
}

fn rewind_to_line_start(input: &str, pos: usize) -> usize {
    let prefix = input.get(..pos).unwrap_or("");
    match prefix.rfind('\n') {
        Some(idx) => idx.saturating_add(1),
        None => 0,
    }
}

fn consume_trivia_before_line(cur: &mut ScanCursor<'_>) -> Option<(String, String, usize)> {
    let trivia_start = cur.pos;
    loop {
        if cur.is_eof() {
            return None;
        }
        let line_start = cur.pos;
        let line_cur = cur.clone();
        let mut indent: usize = 0;
        while let Some(ch) = cur.peek() {
            if ch == ' ' {
                cur.advance_char();
                indent = indent.saturating_add(1);
            } else {
                break;
            }
        }
        match cur.peek() {
            None => {
                *cur = line_cur;
                return None;
            }
            Some('\n' | '\r') => {
                cur.consume_newline();
                continue;
            }
            Some('#') => {
                cur.skip_to_eol();
                let _ = cur.consume_newline();
                continue;
            }
            Some(_) => {
                let trivia = String::from(cur.slice(trivia_start, line_start));
                let indent_raw = String::from(cur.slice(line_start, cur.pos));
                return Some((trivia, indent_raw, indent));
            }
        }
    }
}

fn peek_next_content_indent(cur: &ScanCursor<'_>) -> Option<(usize, bool, bool)> {
    let mut probe = cur.clone();
    let (_, _, indent) = consume_trivia_before_line(&mut probe)?;
    let is_marker = probe.is_doc_marker("---") || probe.is_doc_marker("...");
    let is_dash = probe.is_block_indicator('-');
    Some((indent, is_marker, is_dash))
}

fn parse_block_doc_root(cur: &mut ScanCursor<'_>, max_scalar: usize) -> YamlResult<DocNode> {
    let saved = cur.clone();
    let Some((leading_trivia, indent_raw, indent)) = consume_trivia_before_line(cur) else {
        *cur = saved;
        return Ok(DocNode::empty());
    };
    if cur.is_doc_marker("---") || cur.is_doc_marker("...") {
        *cur = saved;
        return Ok(DocNode::empty());
    }
    if cur.is_block_indicator('-') {
        return parse_block_seq_cst(cur, indent, leading_trivia, indent_raw, max_scalar);
    }
    if cur.is_block_indicator('?') || looks_like_block_mapping_key(cur, max_scalar) {
        return parse_block_map_cst(cur, indent, leading_trivia, indent_raw, max_scalar);
    }
    let saved_pos = saved.pos;
    *cur = saved;
    if leading_trivia.is_empty() && indent_raw.is_empty() {
        parse_inline_doc_node(cur, -1, 0, max_scalar)
    } else {
        let _ = consume_trivia_before_line(cur);
        *cur = cursor_at(
            cur.input,
            saved_pos
                .saturating_add(leading_trivia.len())
                .saturating_add(indent_raw.len()),
        );
        let mut node = parse_inline_doc_node(cur, -1, indent, max_scalar)?;
        if !leading_trivia.is_empty() || !indent_raw.is_empty() {
            let mut prefix = leading_trivia;
            prefix.push_str(&indent_raw);
            prefix.push_str(&node.props_raw);
            node.props_raw = prefix;
        }
        Ok(node)
    }
}

fn parse_block_map_cst(
    cur: &mut ScanCursor<'_>,
    map_indent: usize,
    first_trivia: String,
    first_indent_raw: String,
    max_scalar: usize,
) -> YamlResult<DocNode> {
    let mut entries: Vec<DocBlockEntry> = Vec::new();
    let mut pending_first = Some((first_trivia, first_indent_raw));

    loop {
        let (leading_trivia, indent_raw, indent) = if let Some(first) = pending_first.take() {
            (first.0, first.1, map_indent)
        } else {
            let saved = cur.clone();
            let Some((trivia, ind_raw, ind)) = consume_trivia_before_line(cur) else {
                *cur = saved;
                break;
            };
            if cur.is_doc_marker("---") || cur.is_doc_marker("...") || ind != map_indent {
                *cur = saved;
                break;
            }
            (trivia, ind_raw, ind)
        };
        let _ = indent;

        if cur.is_block_indicator('?') {
            let raw_start = cur.pos;
            cur.skip_to_eol();
            let _ = cur.consume_newline();
            while let Some((next_ind, is_marker, _)) = peek_next_content_indent(cur) {
                if is_marker || next_ind < map_indent {
                    break;
                }
                if next_ind == map_indent && !cur.starts_with(":") {
                    let mut p = cur.clone();
                    let _ = consume_trivia_before_line(&mut p);
                    if !p.is_block_indicator(':') {
                        break;
                    }
                    cur.pos = p.pos;
                    cur.line = p.line;
                    cur.col = p.col;
                    cur.skip_to_eol();
                    let _ = cur.consume_newline();
                    continue;
                }
                if next_ind == map_indent {
                    break;
                }
                let _ = consume_trivia_before_line(cur);
                cur.skip_to_eol();
                let _ = cur.consume_newline();
            }
            let raw_body = String::from(cur.slice(raw_start, cur.pos));
            entries.push(DocBlockEntry {
                leading_trivia,
                indent_raw,
                key_node: DocNode {
                    props_raw: String::new(),
                    kind: DocNodeKind::Raw { raw: raw_body },
                },
                key_text: None,
                key_to_colon_raw: String::new(),
                value_shape: DocValueShape::Inline {
                    sep_raw: String::new(),
                    value: DocNode::empty(),
                    line_suffix: LineSuffix::default(),
                    newline: DocNewline::None,
                },
            });
            break;
        }

        let (key_node, key_text) = parse_doc_key_node(cur, max_scalar)?;
        let ws_start = cur.pos;
        cur.skip_inline_ws();
        let key_to_colon_raw = String::from(cur.slice(ws_start, cur.pos));
        if cur.peek() != Some(':') {
            return Err(cur.err(
                YamlErrorKind::SyntaxError,
                "CST マッピングキー後に ':' がありません",
            ));
        }
        cur.advance_char();

        let value_shape = parse_doc_value_shape(cur, map_indent, true, max_scalar)?;
        entries.push(DocBlockEntry {
            leading_trivia,
            indent_raw,
            key_node,
            key_text,
            key_to_colon_raw,
            value_shape,
        });
    }

    Ok(DocNode {
        props_raw: String::new(),
        kind: DocNodeKind::BlockMap(DocBlockMap {
            indent: map_indent,
            entries,
        }),
    })
}

fn parse_block_seq_cst(
    cur: &mut ScanCursor<'_>,
    seq_indent: usize,
    first_trivia: String,
    first_indent_raw: String,
    max_scalar: usize,
) -> YamlResult<DocNode> {
    let mut items: Vec<DocBlockSeqItem> = Vec::new();
    let mut pending_first = Some((first_trivia, first_indent_raw));

    loop {
        let (leading_trivia, indent_raw) = if let Some(first) = pending_first.take() {
            first
        } else {
            let saved = cur.clone();
            let Some((trivia, ind_raw, ind)) = consume_trivia_before_line(cur) else {
                *cur = saved;
                break;
            };
            if cur.is_doc_marker("---") || cur.is_doc_marker("...") || ind != seq_indent {
                *cur = saved;
                break;
            }
            if !cur.is_block_indicator('-') {
                *cur = saved;
                break;
            }
            (trivia, ind_raw)
        };

        cur.advance_char();
        let value_shape = parse_doc_value_shape(cur, seq_indent, false, max_scalar)?;
        items.push(DocBlockSeqItem {
            leading_trivia,
            indent_raw,
            value_shape,
        });
    }

    Ok(DocNode {
        props_raw: String::new(),
        kind: DocNodeKind::BlockSeq(DocBlockSeq {
            indent: seq_indent,
            items,
        }),
    })
}

fn parse_doc_value_shape(
    cur: &mut ScanCursor<'_>,
    parent_indent: usize,
    allow_indentless_seq: bool,
    max_scalar: usize,
) -> YamlResult<DocValueShape> {
    let after_ind = cur.clone();
    cur.skip_inline_ws();
    let sep_raw = String::from(cur.slice(after_ind.pos, cur.pos));

    if matches!(cur.peek(), None | Some('\n' | '\r'))
        || (cur.peek() == Some('#') && cur.is_comment_boundary())
    {
        let tail_start = after_ind.pos;
        cur.skip_to_eol();
        let _ = cur.consume_newline();
        let (header_suffix, header_newline) =
            split_line_suffix_and_newline(cur.slice(tail_start, cur.pos));

        if let Some((next_ind, is_marker, is_dash)) = peek_next_content_indent(cur)
            && !is_marker
            && (next_ind > parent_indent
                || (allow_indentless_seq && next_ind == parent_indent && is_dash))
        {
            let child = parse_nested_block_value(cur, next_ind, parent_indent, max_scalar)?;
            return Ok(DocValueShape::NextLine {
                header_props_raw: String::new(),
                header_suffix,
                header_newline,
                value: child,
            });
        }
        return Ok(DocValueShape::Inline {
            sep_raw: String::new(),
            value: DocNode::empty(),
            line_suffix: header_suffix,
            newline: header_newline,
        });
    }

    if matches!(cur.peek(), Some('&' | '!')) {
        let props_start = cur.pos;
        let _ = parse_node_props(cur, false)?;
        let after_props = cur.clone();
        cur.skip_inline_ws();
        if matches!(cur.peek(), None | Some('\n' | '\r'))
            || (cur.peek() == Some('#') && cur.is_comment_boundary())
        {
            let header_props_raw = String::from(cur.slice(after_ind.pos, after_props.pos));
            let tail_start = after_props.pos;
            cur.skip_to_eol();
            let _ = cur.consume_newline();
            let (header_suffix, header_newline) =
                split_line_suffix_and_newline(cur.slice(tail_start, cur.pos));
            if let Some((next_ind, is_marker, is_dash)) = peek_next_content_indent(cur)
                && !is_marker
                && (next_ind > parent_indent
                    || (allow_indentless_seq && next_ind == parent_indent && is_dash))
            {
                let child = parse_nested_block_value(cur, next_ind, parent_indent, max_scalar)?;
                return Ok(DocValueShape::NextLine {
                    header_props_raw,
                    header_suffix,
                    header_newline,
                    value: child,
                });
            }
            return Ok(DocValueShape::Inline {
                sep_raw: header_props_raw,
                value: DocNode::empty(),
                line_suffix: header_suffix,
                newline: header_newline,
            });
        }
        cur.restore(cursor_at(cur.input, props_start));
    }

    let item_col = cur.col.saturating_sub(1);
    if !allow_indentless_seq && looks_like_block_mapping_key(cur, max_scalar) {
        let child = parse_block_map_cst(cur, item_col, String::new(), String::new(), max_scalar)?;
        return Ok(DocValueShape::NextLine {
            header_props_raw: sep_raw,
            header_suffix: LineSuffix::default(),
            header_newline: DocNewline::None,
            value: child,
        });
    }

    let mut node_cur = cur.clone();
    if matches!(node_cur.peek(), Some('&' | '!')) {
        let _ = parse_node_props(&mut node_cur, false)?;
        node_cur.skip_inline_ws();
    }
    if matches!(node_cur.peek(), Some('|' | '>')) {
        let props_raw = String::from(cur.slice(cur.pos, node_cur.pos));
        let start = node_cur.pos;
        let lex = parse_block_scalar(&mut node_cur, parent_indent as isize, max_scalar)?;
        let raw = String::from(node_cur.slice(start, lex.end));
        let style = match lex.style {
            ScalarStyle::LiteralBlock => DocScalarStyle::LiteralBlock,
            _ => DocScalarStyle::FoldedBlock,
        };
        cur.restore(cursor_at(cur.input, lex.end));
        return Ok(DocValueShape::Inline {
            sep_raw,
            value: DocNode::scalar(raw, style).with_props(props_raw),
            line_suffix: LineSuffix::default(),
            newline: DocNewline::None,
        });
    }

    let value = parse_inline_doc_node(cur, parent_indent as isize, item_col, max_scalar)?;
    let tail_start = cur.pos;
    cur.skip_to_eol();
    let _ = cur.consume_newline();
    let (line_suffix, newline) = split_line_suffix_and_newline(cur.slice(tail_start, cur.pos));
    Ok(DocValueShape::Inline {
        sep_raw,
        value,
        line_suffix,
        newline,
    })
}

fn parse_nested_block_value(
    cur: &mut ScanCursor<'_>,
    expected_indent: usize,
    parent_indent: usize,
    max_scalar: usize,
) -> YamlResult<DocNode> {
    let saved = cur.clone();
    let Some((trivia, indent_raw, indent)) = consume_trivia_before_line(cur) else {
        *cur = saved;
        return Ok(DocNode::empty());
    };
    if indent != expected_indent {
        *cur = saved;
        return Ok(DocNode::empty());
    }
    if cur.is_block_indicator('-') {
        return parse_block_seq_cst(cur, indent, trivia, indent_raw, max_scalar);
    }
    if cur.is_block_indicator('?') || looks_like_block_mapping_key(cur, max_scalar) {
        return parse_block_map_cst(cur, indent, trivia, indent_raw, max_scalar);
    }
    let node = parse_inline_doc_node(cur, parent_indent as isize, indent, max_scalar)?;
    let mut prefix = trivia;
    prefix.push_str(&indent_raw);
    prefix.push_str(&node.props_raw);
    Ok(DocNode {
        props_raw: prefix,
        kind: node.kind,
    })
}
