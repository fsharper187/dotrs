use alloc::format;
use alloc::vec::Vec;

use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::options::YamlParseOptions;
use crate::parser_block_machine::{
    BlockFrame, empty_scalar_node, parse_block_or_plain_value, run_block_machine,
};
use crate::parser_flow::parse_flow_collection;
use crate::resolver::Resolver;
use crate::scalar_block::parse_block_scalar;
use crate::scalar_eval::eval_scalar;
use crate::scalar_lex::{
    NodeProps, is_plain_mapping_colon, parse_anchor_name, parse_double_quoted, parse_node_props,
    parse_plain_scalar, parse_single_quoted,
};
use crate::scanner::{DirectiveState, ScanCursor, parse_directive_line, prepare_input};
use crate::value::YamlValue;

/// 単一 YAML ドキュメントを解析します（空入力は `Null`、2 文書以上は `MultipleDocuments`）。
pub fn parse(input: &str) -> YamlResult<YamlValue> {
    parse_with_options(input, &YamlParseOptions::default())
}

/// オプション付きで単一 YAML ドキュメントを解析します。
pub fn parse_with_options(input: &str, options: &YamlParseOptions) -> YamlResult<YamlValue> {
    let docs = parse_all_with_options(input, options)?;
    match docs.len() {
        0 => Ok(YamlValue::Null),
        1 => Ok(docs.into_iter().next().unwrap_or(YamlValue::Null)),
        _ => Err(YamlError::new(
            YamlErrorKind::MultipleDocuments,
            format!(
                "単一文書 parse に {} 個のドキュメントが含まれています（parse_all を使用してください）",
                docs.len()
            ),
        )),
    }
}

/// マルチドキュメント YAML ストリームを解析します。
pub fn parse_all(input: &str) -> YamlResult<Vec<YamlValue>> {
    parse_all_with_options(input, &YamlParseOptions::default())
}

/// オプション付きでマルチドキュメント YAML ストリームを解析します。
pub fn parse_all_with_options(
    input: &str,
    options: &YamlParseOptions,
) -> YamlResult<Vec<YamlValue>> {
    let (body, _had_bom) = prepare_input(input, options)?;
    let mut cur = ScanCursor::new(body);
    let mut directives = DirectiveState::new();
    let mut resolver = Resolver::new(options.quota);
    let mut docs: Vec<YamlValue> = Vec::new();
    let mut in_explicit_doc_end = true;

    loop {
        if cur.skip_blank_and_comment_lines(true)?.is_none() {
            break;
        }
        if cur.is_doc_marker("...") {
            cur.skip_to_eol();
            let _ = cur.consume_newline();
            directives.reset();
            resolver.reset_document_scope();
            in_explicit_doc_end = true;
            continue;
        }
        if cur.col == 1 && cur.peek() == Some('%') {
            if !in_explicit_doc_end && !docs.is_empty() {
                return Err(cur.err(
                    YamlErrorKind::InvalidDirective,
                    "ディレクティブはドキュメント境界 '---' の前にのみ記述できます",
                ));
            }
            parse_directive_line(&mut cur, &mut directives)?;
            continue;
        }
        if docs.len() >= options.quota.max_documents {
            return Err(cur.err(
                YamlErrorKind::QuotaExceeded,
                format!(
                    "ドキュメント数が max_documents ({}) を超過しました",
                    options.quota.max_documents
                ),
            ));
        }

        let after_start = if cur.is_doc_marker("---") {
            cur.pos = cur.pos.saturating_add(3);
            cur.col = cur.col.saturating_add(3);
            cur.skip_ws_and_line_comment();
            true
        } else {
            false
        };
        in_explicit_doc_end = false;
        resolver.reset_document_scope();
        docs.push(parse_single_document(
            &mut cur,
            after_start,
            &directives,
            &mut resolver,
            options,
        )?);
    }

    Ok(docs)
}

fn parse_single_document(
    cur: &mut ScanCursor<'_>,
    after_doc_start: bool,
    directives: &DirectiveState,
    resolver: &mut Resolver,
    options: &YamlParseOptions,
) -> YamlResult<YamlValue> {
    let mut root_props = NodeProps::default();
    if after_doc_start {
        if !matches!(cur.peek(), None | Some('\n' | '\r')) {
            if matches!(cur.peek(), Some('&' | '!')) {
                root_props = parse_node_props(cur, false)?;
                cur.skip_ws_and_line_comment();
            }
            if !matches!(cur.peek(), None | Some('\n' | '\r')) {
                let val = parse_block_or_plain_value(
                    cur, root_props, false, -1, 0, 0, directives, resolver, options,
                )?;
                consume_doc_tail(cur)?;
                return Ok(val);
            }
        }
        let _ = cur.consume_newline();
    }

    let Some(first_indent) = cur.skip_blank_and_comment_lines(true)? else {
        return empty_scalar_node(&root_props, false, directives, resolver, options);
    };
    if cur.is_doc_marker("---") || cur.is_doc_marker("...") {
        return empty_scalar_node(&root_props, false, directives, resolver, options);
    }

    let mut stack: Vec<BlockFrame> = Vec::new();
    let root_start = cur.clone();

    if cur.is_block_indicator('-') {
        resolver.charge_node()?;
        resolver.begin_anchor(root_props.anchor.as_deref());
        stack.push(BlockFrame::Seq {
            indent: first_indent,
            props: root_props,
            items: Vec::new(),
        });
    } else if cur.is_block_indicator('?') {
        resolver.charge_node()?;
        resolver.begin_anchor(root_props.anchor.as_deref());
        stack.push(BlockFrame::Map {
            indent: first_indent,
            props: root_props,
            entries: Vec::new(),
        });
    } else if let Some(val) =
        try_parse_non_mapping_root(cur, &root_props, directives, resolver, options)?
    {
        consume_doc_tail(cur)?;
        return Ok(val);
    } else {
        cur.restore(root_start);
        if looks_like_block_mapping_key(cur, options.quota.max_scalar_bytes) {
            resolver.charge_node()?;
            resolver.begin_anchor(root_props.anchor.as_deref());
            stack.push(BlockFrame::Map {
                indent: first_indent,
                props: root_props,
                entries: Vec::new(),
            });
        } else {
            let props = if !root_props.has_any && matches!(cur.peek(), Some('&' | '!')) {
                let p = parse_node_props(cur, false)?;
                cur.skip_ws_and_line_comment();
                p
            } else {
                root_props
            };
            let val = parse_block_or_plain_value(
                cur,
                props,
                false,
                -1,
                first_indent,
                0,
                directives,
                resolver,
                options,
            )?;
            consume_doc_tail(cur)?;
            return Ok(val);
        }
    }

    run_block_machine(cur, &mut stack, directives, resolver, options)
}

fn consume_doc_tail(cur: &mut ScanCursor<'_>) -> YamlResult<()> {
    cur.skip_ws_and_line_comment();
    if cur.is_eof() {
        return Ok(());
    }
    if cur.consume_newline() {
        let saved = cur.clone();
        if cur.skip_blank_and_comment_lines(true)?.is_some() {
            if cur.is_doc_marker("---") || cur.is_doc_marker("...") {
                cur.restore(saved);
                return Ok(());
            }
            return Err(cur.err(
                YamlErrorKind::SyntaxError,
                "単一スカラーまたは Flow ドキュメントの後ろに予期しない内容があります",
            ));
        }
        return Ok(());
    }
    Err(cur.err(
        YamlErrorKind::SyntaxError,
        "値の後ろに予期しない文字があります",
    ))
}

fn try_parse_non_mapping_root(
    cur: &mut ScanCursor<'_>,
    root_props: &NodeProps,
    directives: &DirectiveState,
    resolver: &mut Resolver,
    options: &YamlParseOptions,
) -> YamlResult<Option<YamlValue>> {
    let saved = cur.clone();
    let props = if !root_props.has_any && matches!(cur.peek(), Some('&' | '!')) {
        let p = parse_node_props(cur, false)?;
        cur.skip_inline_ws();
        p
    } else {
        root_props.clone()
    };

    if matches!(cur.peek(), Some('{' | '[')) {
        let val = parse_flow_collection(cur, props, 0, directives, resolver, options)?;
        let after = cur.clone();
        cur.skip_inline_ws();
        if cur.peek() == Some(':') {
            cur.restore(saved);
            return Ok(None);
        }
        cur.restore(after);
        return Ok(Some(val));
    }
    if matches!(cur.peek(), Some('|' | '>')) {
        let lex = parse_block_scalar(cur, -1, options.quota.max_scalar_bytes)?;
        resolver.charge_node()?;
        let val = eval_scalar(
            &lex.value,
            lex.style,
            props.tag.as_deref(),
            directives,
            options,
        )?;
        resolver.finish_anchor(props.anchor.as_deref(), &val, false);
        return Ok(Some(val));
    }
    if cur.peek() == Some('*') {
        let alias_pos = cur.clone();
        cur.advance_char();
        let name = parse_anchor_name(cur)?;
        let after = cur.clone();
        cur.skip_inline_ws();
        if is_plain_mapping_colon(cur, false) {
            cur.restore(saved);
            return Ok(None);
        }
        cur.restore(after);
        let val = resolver
            .resolve_alias(&name, 0)
            .map_err(|e| e.with_position_if_absent(alias_pos.line, alias_pos.col, alias_pos.pos))?;
        return Ok(Some(val));
    }
    cur.restore(saved);
    Ok(None)
}

/// 現在位置が単一行 Block Mapping キー（`key:`）の先頭に見えるかを先読み判定します。
pub(crate) fn looks_like_block_mapping_key(cur: &ScanCursor<'_>, max_scalar_bytes: usize) -> bool {
    let mut probe = cur.clone();
    if matches!(probe.peek(), Some('&' | '!')) {
        if parse_node_props(&mut probe, false).is_err() {
            return false;
        }
        probe.skip_inline_ws();
    }
    let key_line = probe.line;
    let is_quoted = matches!(probe.peek(), Some('\'' | '"'));
    let is_flow = matches!(probe.peek(), Some('{' | '['));
    if is_quoted {
        let res = if probe.peek() == Some('\'') {
            parse_single_quoted(&mut probe, false, 0, max_scalar_bytes)
        } else {
            parse_double_quoted(&mut probe, false, 0, max_scalar_bytes)
        };
        if res.is_err() || probe.line != key_line {
            return false;
        }
    } else if is_flow {
        let mut depth: usize = 0;
        while let Some(ch) = probe.peek() {
            if matches!(ch, '\n' | '\r') {
                return false;
            }
            if matches!(ch, '{' | '[') {
                depth = depth.saturating_add(1);
            } else if matches!(ch, '}' | ']') {
                depth = depth.saturating_sub(1);
                probe.advance_char();
                if depth == 0 {
                    break;
                }
                continue;
            }
            probe.advance_char();
        }
        if depth != 0 {
            return false;
        }
    } else if probe.peek() == Some('*') {
        probe.advance_char();
        if parse_anchor_name(&mut probe).is_err() {
            return false;
        }
    } else if matches!(probe.peek(), Some('|' | '>'))
        || probe.is_block_indicator('-')
        || probe.is_block_indicator('?')
        || parse_plain_scalar(&mut probe, false, false, 0, max_scalar_bytes).is_err()
    {
        return false;
    }

    probe.skip_inline_ws();
    if is_quoted || is_flow {
        probe.peek() == Some(':')
    } else {
        is_plain_mapping_colon(&probe, false)
    }
}
