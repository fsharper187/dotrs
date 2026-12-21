use alloc::format;
use alloc::vec::Vec;

use crate::error::{YamlErrorKind, YamlResult};
use crate::options::YamlParseOptions;
use crate::parser_block::looks_like_block_mapping_key;
use crate::parser_flow::parse_flow_collection;
use crate::resolver::{RawMapEntry, Resolver, build_mapping};
use crate::scalar_block::parse_block_scalar;
use crate::scalar_eval::{apply_collection_tag, eval_scalar};
use crate::scalar_lex::{
    NodeProps, ScalarStyle, is_plain_mapping_colon, parse_anchor_name, parse_double_quoted,
    parse_node_props, parse_plain_scalar, parse_single_quoted,
};
use crate::scanner::{DirectiveState, ScanCursor};
use crate::value::YamlValue;

pub(crate) enum BlockFrame {
    Seq {
        indent: usize,
        props: NodeProps,
        items: Vec<YamlValue>,
    },
    Map {
        indent: usize,
        props: NodeProps,
        entries: Vec<RawMapEntry>,
    },
    PendingSeqItem {
        seq_indent: usize,
        props: NodeProps,
        anchor_opened: bool,
    },
    PendingMapValue {
        map_indent: usize,
        key: YamlValue,
        is_plain_merge_key: bool,
        props: NodeProps,
        anchor_opened: bool,
    },
}

pub(crate) fn empty_scalar_node(
    props: &NodeProps,
    anchor_opened: bool,
    directives: &DirectiveState,
    resolver: &mut Resolver,
    options: &YamlParseOptions,
) -> YamlResult<YamlValue> {
    resolver.charge_node()?;
    let val = eval_scalar(
        "",
        ScalarStyle::Plain,
        props.tag.as_deref(),
        directives,
        options,
    )?;
    resolver.finish_anchor(props.anchor.as_deref(), &val, anchor_opened);
    Ok(val)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_block_or_plain_value(
    cur: &mut ScanCursor<'_>,
    props: NodeProps,
    anchor_opened: bool,
    parent_indent: isize,
    min_indent: usize,
    depth: usize,
    directives: &DirectiveState,
    resolver: &mut Resolver,
    options: &YamlParseOptions,
) -> YamlResult<YamlValue> {
    if cur.peek() == Some('*') {
        if props.has_any {
            return Err(cur.err(
                YamlErrorKind::SyntaxError,
                "エイリアス '*name' にはアンカーやタグを付与できません",
            ));
        }
        cur.advance_char();
        let name = parse_anchor_name(cur)?;
        return resolver
            .resolve_alias(&name, depth)
            .map_err(|e| e.with_position_if_absent(cur.line, cur.col, cur.pos));
    }
    if matches!(cur.peek(), Some('{' | '[')) {
        if anchor_opened {
            let no_anc = NodeProps {
                anchor: None,
                tag: props.tag.clone(),
                raw_start: props.raw_start,
                raw_end: props.raw_end,
                has_any: props.tag.is_some(),
            };
            let val = parse_flow_collection(cur, no_anc, depth, directives, resolver, options)?;
            resolver.finish_anchor(props.anchor.as_deref(), &val, true);
            return Ok(val);
        }
        return parse_flow_collection(cur, props, depth, directives, resolver, options);
    }
    let start_pos = cur.clone();
    let lex = match cur.peek() {
        Some('|' | '>') => parse_block_scalar(cur, parent_indent, options.quota.max_scalar_bytes)?,
        Some('\'') => parse_single_quoted(cur, false, min_indent, options.quota.max_scalar_bytes)?,
        Some('"') => parse_double_quoted(cur, false, min_indent, options.quota.max_scalar_bytes)?,
        _ => parse_plain_scalar(cur, false, true, min_indent, options.quota.max_scalar_bytes)?,
    };
    resolver.charge_node()?;
    let val = eval_scalar(
        &lex.value,
        lex.style,
        props.tag.as_deref(),
        directives,
        options,
    )
    .map_err(|e| e.with_position_if_absent(start_pos.line, start_pos.col, start_pos.pos))?;
    resolver.finish_anchor(props.anchor.as_deref(), &val, anchor_opened);
    Ok(val)
}

fn parse_key_node(
    cur: &mut ScanCursor<'_>,
    depth: usize,
    directives: &DirectiveState,
    resolver: &mut Resolver,
    options: &YamlParseOptions,
) -> YamlResult<(YamlValue, bool, bool)> {
    let props = parse_node_props(cur, false)?;
    cur.skip_inline_ws();
    if cur.peek() == Some('*') {
        if props.has_any {
            return Err(cur.err(
                YamlErrorKind::SyntaxError,
                "エイリアス '*name' にはアンカーやタグを付与できません",
            ));
        }
        cur.advance_char();
        let name = parse_anchor_name(cur)?;
        let val = resolver
            .resolve_alias(&name, depth)
            .map_err(|e| e.with_position_if_absent(cur.line, cur.col, cur.pos))?;
        return Ok((val, false, false));
    }
    if matches!(cur.peek(), Some('{' | '[')) {
        let val = parse_flow_collection(cur, props, depth, directives, resolver, options)?;
        return Ok((val, false, true));
    }
    let start_pos = cur.clone();
    let lex = match cur.peek() {
        Some('\'') => parse_single_quoted(cur, false, 0, options.quota.max_scalar_bytes)?,
        Some('"') => parse_double_quoted(cur, false, 0, options.quota.max_scalar_bytes)?,
        _ => parse_plain_scalar(cur, false, false, 0, options.quota.max_scalar_bytes)?,
    };
    let is_merge = lex.style == ScalarStyle::Plain && props.tag.is_none() && lex.value == "<<";
    let was_quoted = matches!(
        lex.style,
        ScalarStyle::SingleQuoted | ScalarStyle::DoubleQuoted
    );
    resolver.charge_node()?;
    let val = eval_scalar(
        &lex.value,
        lex.style,
        props.tag.as_deref(),
        directives,
        options,
    )
    .map_err(|e| e.with_position_if_absent(start_pos.line, start_pos.col, start_pos.pos))?;
    resolver.finish_anchor(props.anchor.as_deref(), &val, false);
    Ok((val, is_merge, was_quoted))
}

fn close_top_frame(
    stack: &mut Vec<BlockFrame>,
    directives: &DirectiveState,
    resolver: &mut Resolver,
    options: &YamlParseOptions,
    cur: &ScanCursor<'_>,
) -> YamlResult<Option<YamlValue>> {
    let Some(frame) = stack.pop() else {
        return Ok(None);
    };
    let finished = match frame {
        BlockFrame::Seq { props, items, .. } => {
            let val = apply_collection_tag(
                YamlValue::Sequence(items),
                props.tag.as_deref(),
                directives,
                options,
            )
            .map_err(|e| e.with_position_if_absent(cur.line, cur.col, cur.pos))?;
            resolver.finish_anchor(props.anchor.as_deref(), &val, true);
            val
        }
        BlockFrame::Map { props, entries, .. } => {
            let map = build_mapping(entries, options, resolver)
                .map_err(|e| e.with_position_if_absent(cur.line, cur.col, cur.pos))?;
            let val = apply_collection_tag(
                YamlValue::Mapping(map),
                props.tag.as_deref(),
                directives,
                options,
            )
            .map_err(|e| e.with_position_if_absent(cur.line, cur.col, cur.pos))?;
            resolver.finish_anchor(props.anchor.as_deref(), &val, true);
            val
        }
        BlockFrame::PendingSeqItem {
            props,
            anchor_opened,
            ..
        } => empty_scalar_node(&props, anchor_opened, directives, resolver, options)?,
        BlockFrame::PendingMapValue {
            key,
            is_plain_merge_key,
            props,
            anchor_opened,
            ..
        } => {
            let val = empty_scalar_node(&props, anchor_opened, directives, resolver, options)?;
            if let Some(BlockFrame::Map { entries, .. }) = stack.last_mut() {
                entries.push(RawMapEntry {
                    key,
                    is_plain_merge_key,
                    value: val,
                });
            }
            return Ok(None);
        }
    };

    if stack.is_empty() {
        return Ok(Some(finished));
    }
    attach_value_to_parent(stack, finished);
    Ok(None)
}

fn attach_value_to_parent(stack: &mut Vec<BlockFrame>, val: YamlValue) {
    match stack.last_mut() {
        Some(BlockFrame::Seq { items, .. }) => items.push(val),
        Some(BlockFrame::PendingSeqItem { .. }) => {
            let _ = stack.pop();
            if let Some(BlockFrame::Seq { items, .. }) = stack.last_mut() {
                items.push(val);
            }
        }
        Some(BlockFrame::PendingMapValue { .. }) => {
            if let Some(BlockFrame::PendingMapValue {
                key,
                is_plain_merge_key,
                ..
            }) = stack.pop()
                && let Some(BlockFrame::Map { entries, .. }) = stack.last_mut()
            {
                entries.push(RawMapEntry {
                    key,
                    is_plain_merge_key,
                    value: val,
                });
            }
        }
        _ => {}
    }
}

fn pop_pending_props(stack: &mut [BlockFrame]) -> (NodeProps, bool) {
    match stack.last_mut() {
        Some(BlockFrame::PendingMapValue {
            props,
            anchor_opened,
            ..
        })
        | Some(BlockFrame::PendingSeqItem {
            props,
            anchor_opened,
            ..
        }) => {
            let p = core::mem::take(props);
            let o = core::mem::replace(anchor_opened, false);
            (p, o)
        }
        _ => (NodeProps::default(), false),
    }
}

pub(crate) fn run_block_machine(
    cur: &mut ScanCursor<'_>,
    stack: &mut Vec<BlockFrame>,
    directives: &DirectiveState,
    resolver: &mut Resolver,
    options: &YamlParseOptions,
) -> YamlResult<YamlValue> {
    loop {
        let Some(line_indent) = cur.skip_blank_and_comment_lines(true)? else {
            while !stack.is_empty() {
                if let Some(root) = close_top_frame(stack, directives, resolver, options, cur)? {
                    return Ok(root);
                }
            }
            return Ok(YamlValue::Null);
        };
        if cur.is_doc_marker("---") || cur.is_doc_marker("...") {
            while !stack.is_empty() {
                if let Some(root) = close_top_frame(stack, directives, resolver, options, cur)? {
                    return Ok(root);
                }
            }
            return Ok(YamlValue::Null);
        }

        // 直前が次行値待ちフレームの場合
        let pending_info = match stack.last() {
            Some(BlockFrame::PendingMapValue { map_indent, .. }) => Some((true, *map_indent)),
            Some(BlockFrame::PendingSeqItem { seq_indent, .. }) => Some((false, *seq_indent)),
            _ => None,
        };
        if let Some((is_map_val, parent_ind)) = pending_info {
            let is_indentless_seq =
                is_map_val && line_indent == parent_ind && cur.is_block_indicator('-');
            if line_indent > parent_ind || is_indentless_seq {
                let (props, anchor_opened) = pop_pending_props(stack);
                let depth = stack.len();
                resolver.check_depth(depth)?;
                if cur.is_block_indicator('-') {
                    resolver.charge_node()?;
                    if !anchor_opened {
                        resolver.begin_anchor(props.anchor.as_deref());
                    }
                    stack.push(BlockFrame::Seq {
                        indent: line_indent,
                        props,
                        items: Vec::new(),
                    });
                    continue;
                }
                if cur.is_block_indicator('?')
                    || looks_like_block_mapping_key(cur, options.quota.max_scalar_bytes)
                {
                    resolver.charge_node()?;
                    if !anchor_opened {
                        resolver.begin_anchor(props.anchor.as_deref());
                    }
                    stack.push(BlockFrame::Map {
                        indent: line_indent,
                        props,
                        entries: Vec::new(),
                    });
                    continue;
                }
                let val = parse_block_or_plain_value(
                    cur,
                    props,
                    anchor_opened,
                    parent_ind as isize,
                    parent_ind.saturating_add(1),
                    depth,
                    directives,
                    resolver,
                    options,
                )?;
                attach_value_to_parent(stack, val);
                continue;
            }
            if let Some(root) = close_top_frame(stack, directives, resolver, options, cur)? {
                return Ok(root);
            }
            continue;
        }

        let top_indent = match stack.last() {
            Some(BlockFrame::Seq { indent, .. }) => *indent,
            Some(BlockFrame::Map { indent, .. }) => *indent,
            _ => 0,
        };
        if line_indent < top_indent {
            if let Some(root) = close_top_frame(stack, directives, resolver, options, cur)? {
                return Ok(root);
            }
            continue;
        }
        if line_indent > top_indent {
            return Err(cur.err(
                YamlErrorKind::InvalidIndentation,
                format!("予期しないインデント ({line_indent} スペース、期待 {top_indent}) です"),
            ));
        }

        match stack.last() {
            Some(BlockFrame::Seq { indent, .. }) => {
                let seq_indent = *indent;
                if !cur.is_block_indicator('-') {
                    // Indentless Sequence（親 PendingMapValue と同列）ならシーケンス終了
                    let is_indentless = matches!(
                        stack.get(stack.len().saturating_sub(2)),
                        Some(BlockFrame::PendingMapValue { map_indent, .. }) if *map_indent == seq_indent
                    );
                    if is_indentless {
                        if let Some(root) =
                            close_top_frame(stack, directives, resolver, options, cur)?
                        {
                            return Ok(root);
                        }
                        continue;
                    }
                    return Err(cur.err(
                        YamlErrorKind::SyntaxError,
                        "Block シーケンスの同一インデント行は '-' で始まる必要があります",
                    ));
                }
                cur.advance_char();
                cur.skip_ws_and_line_comment();
                let depth = stack.len();
                resolver.check_depth(depth)?;
                if matches!(cur.peek(), None | Some('\n' | '\r')) {
                    let _ = cur.consume_newline();
                    stack.push(BlockFrame::PendingSeqItem {
                        seq_indent,
                        props: NodeProps::default(),
                        anchor_opened: false,
                    });
                    continue;
                }
                let item_col = cur.col.saturating_sub(1);
                if cur.is_block_indicator('-') {
                    resolver.charge_node()?;
                    stack.push(BlockFrame::Seq {
                        indent: item_col,
                        props: NodeProps::default(),
                        items: Vec::new(),
                    });
                    continue;
                }
                if looks_like_block_mapping_key(cur, options.quota.max_scalar_bytes) {
                    resolver.charge_node()?;
                    stack.push(BlockFrame::Map {
                        indent: item_col,
                        props: NodeProps::default(),
                        entries: Vec::new(),
                    });
                    parse_single_map_entry_inline(
                        cur, item_col, stack, directives, resolver, options,
                    )?;
                    continue;
                }
                let props = parse_node_props(cur, false)?;
                cur.skip_ws_and_line_comment();
                if matches!(cur.peek(), None | Some('\n' | '\r')) {
                    let _ = cur.consume_newline();
                    let opened = props.anchor.is_some();
                    resolver.begin_anchor(props.anchor.as_deref());
                    stack.push(BlockFrame::PendingSeqItem {
                        seq_indent,
                        props,
                        anchor_opened: opened,
                    });
                    continue;
                }
                let val = parse_block_or_plain_value(
                    cur,
                    props,
                    false,
                    seq_indent as isize,
                    seq_indent.saturating_add(1),
                    depth,
                    directives,
                    resolver,
                    options,
                )?;
                attach_value_to_parent(stack, val);
            }
            Some(BlockFrame::Map { indent, .. }) => {
                let map_indent = *indent;
                if cur.is_block_indicator('?') {
                    cur.advance_char();
                    cur.skip_inline_ws();
                    let depth = stack.len();
                    resolver.check_depth(depth)?;
                    let (key_val, is_merge, _) =
                        parse_key_node(cur, depth, directives, resolver, options)?;
                    cur.skip_ws_and_line_comment();
                    let _ = cur.consume_newline();
                    let saved = cur.clone();
                    if let Some(next_ind) = cur.skip_blank_and_comment_lines(true)?
                        && next_ind == map_indent
                        && cur.is_block_indicator(':')
                    {
                        cur.advance_char();
                        finish_map_entry_value(
                            cur, map_indent, key_val, is_merge, stack, directives, resolver,
                            options,
                        )?;
                    } else {
                        cur.restore(saved);
                        resolver.charge_node()?;
                        if let Some(BlockFrame::Map { entries, .. }) = stack.last_mut() {
                            entries.push(RawMapEntry {
                                key: key_val,
                                is_plain_merge_key: is_merge,
                                value: YamlValue::Null,
                            });
                        }
                    }
                } else {
                    parse_single_map_entry_inline(
                        cur, map_indent, stack, directives, resolver, options,
                    )?;
                }
            }
            _ => return Ok(YamlValue::Null),
        }
    }
}

fn parse_single_map_entry_inline(
    cur: &mut ScanCursor<'_>,
    map_indent: usize,
    stack: &mut Vec<BlockFrame>,
    directives: &DirectiveState,
    resolver: &mut Resolver,
    options: &YamlParseOptions,
) -> YamlResult<()> {
    let depth = stack.len();
    resolver.check_depth(depth)?;
    let (key_val, is_merge, was_quoted_or_flow) =
        parse_key_node(cur, depth, directives, resolver, options)?;
    cur.skip_inline_ws();
    let colon_ok = if was_quoted_or_flow {
        cur.peek() == Some(':')
    } else {
        is_plain_mapping_colon(cur, false)
    };
    if !colon_ok {
        return Err(cur.err(
            YamlErrorKind::SyntaxError,
            "マッピングキーの直後に ':' が必要です",
        ));
    }
    cur.advance_char();
    finish_map_entry_value(
        cur, map_indent, key_val, is_merge, stack, directives, resolver, options,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_map_entry_value(
    cur: &mut ScanCursor<'_>,
    map_indent: usize,
    key_val: YamlValue,
    is_merge: bool,
    stack: &mut Vec<BlockFrame>,
    directives: &DirectiveState,
    resolver: &mut Resolver,
    options: &YamlParseOptions,
) -> YamlResult<()> {
    let depth = stack.len();
    cur.skip_ws_and_line_comment();
    if matches!(cur.peek(), None | Some('\n' | '\r')) {
        let _ = cur.consume_newline();
        stack.push(BlockFrame::PendingMapValue {
            map_indent,
            key: key_val,
            is_plain_merge_key: is_merge,
            props: NodeProps::default(),
            anchor_opened: false,
        });
        return Ok(());
    }
    let props = parse_node_props(cur, false)?;
    cur.skip_ws_and_line_comment();
    if matches!(cur.peek(), None | Some('\n' | '\r')) {
        let _ = cur.consume_newline();
        let opened = props.anchor.is_some();
        resolver.begin_anchor(props.anchor.as_deref());
        stack.push(BlockFrame::PendingMapValue {
            map_indent,
            key: key_val,
            is_plain_merge_key: is_merge,
            props,
            anchor_opened: opened,
        });
        return Ok(());
    }
    let val = parse_block_or_plain_value(
        cur,
        props,
        false,
        map_indent as isize,
        map_indent.saturating_add(1),
        depth,
        directives,
        resolver,
        options,
    )?;
    if let Some(BlockFrame::Map { entries, .. }) = stack.last_mut() {
        entries.push(RawMapEntry {
            key: key_val,
            is_plain_merge_key: is_merge,
            value: val,
        });
    }
    Ok(())
}
