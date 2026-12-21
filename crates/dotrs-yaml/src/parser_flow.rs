use alloc::vec::Vec;

use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::options::YamlParseOptions;
use crate::resolver::{RawMapEntry, Resolver, build_mapping};
use crate::scalar_eval::{apply_collection_tag, eval_scalar};
use crate::scalar_lex::{
    NodeProps, ScalarStyle, is_plain_mapping_colon, parse_anchor_name, parse_double_quoted,
    parse_node_props, parse_plain_scalar, parse_single_quoted,
};
use crate::scanner::{DirectiveState, ScanCursor};
use crate::value::YamlValue;

/// Flow 要素 1 個の解析結果
#[derive(Clone, Debug)]
struct FlowNodeResult {
    value: YamlValue,
    is_plain_merge_key: bool,
    was_quoted_or_flow: bool,
}

enum FlowFrame {
    Seq {
        props: NodeProps,
        items: Vec<YamlValue>,
        expect_value_or_end: bool,
    },
    SeqPairValue {
        key: YamlValue,
        is_plain_merge_key: bool,
        pair_props: NodeProps,
    },
    Map {
        props: NodeProps,
        entries: Vec<RawMapEntry>,
        expect_key_or_end: bool,
    },
    MapKey {
        explicit: bool,
    },
    MapValue {
        key: YamlValue,
        is_plain_merge_key: bool,
    },
}

/// Flow コレクション（`{...}` / `[...]`）を明示ヒープスタックで非再帰解析します。
pub(crate) fn parse_flow_collection(
    cur: &mut ScanCursor<'_>,
    initial_props: NodeProps,
    base_depth: usize,
    directives: &DirectiveState,
    resolver: &mut Resolver,
    options: &YamlParseOptions,
) -> YamlResult<YamlValue> {
    let mut stack: Vec<FlowFrame> = Vec::new();
    let start_frame = open_flow_container(cur, initial_props, base_depth, resolver)?;
    stack.push(start_frame);

    loop {
        cur.skip_flow_trivia();
        if cur.is_eof() {
            return Err(cur.err(
                YamlErrorKind::UnexpectedEof,
                "Flow コレクションが閉じられる前に入力が終了しました",
            ));
        }

        if matches!(stack.last(), Some(FlowFrame::Seq { .. })) {
            if cur.peek() == Some(']') {
                cur.advance_char();
                let Some(FlowFrame::Seq { props, items, .. }) = stack.pop() else {
                    return Err(cur.err(YamlErrorKind::SyntaxError, "内部状態エラー"));
                };
                let val = apply_collection_tag(
                    YamlValue::Sequence(items),
                    props.tag.as_deref(),
                    directives,
                    options,
                )?;
                resolver.finish_anchor(props.anchor.as_deref(), &val, true);
                if stack.is_empty() {
                    return Ok(val);
                }
                attach_flow_result(
                    cur,
                    &mut stack,
                    FlowNodeResult {
                        value: val,
                        is_plain_merge_key: false,
                        was_quoted_or_flow: true,
                    },
                    directives,
                    resolver,
                    options,
                )?;
                continue;
            }
            let expect_item = match stack.last() {
                Some(FlowFrame::Seq {
                    expect_value_or_end,
                    ..
                }) => *expect_value_or_end,
                _ => false,
            };
            if !expect_item {
                if cur.peek() == Some(',') {
                    cur.advance_char();
                    if let Some(FlowFrame::Seq {
                        expect_value_or_end,
                        ..
                    }) = stack.last_mut()
                    {
                        *expect_value_or_end = true;
                    }
                    continue;
                }
                return Err(cur.err(
                    YamlErrorKind::SyntaxError,
                    "Flow シーケンスの要素間に ',' または ']' が必要です",
                ));
            }
            // 明示 `?` 単一ペアマッピング `[? key : val]`
            if cur.is_block_indicator('?') {
                cur.advance_char();
                cur.skip_flow_trivia();
                let next_depth = base_depth.saturating_add(stack.len());
                resolver.check_depth(next_depth)?;
                let mut pair_props = parse_node_props(cur, true)?;
                cur.skip_flow_trivia();
                if matches!(cur.peek(), Some('{' | '[')) {
                    return Err(cur.err(
                        YamlErrorKind::SyntaxError,
                        "Flow シーケンス内の明示コレクションキーは未サポートです",
                    ));
                }
                let node = parse_flow_atom(
                    cur,
                    &mut pair_props,
                    next_depth,
                    directives,
                    resolver,
                    options,
                )?;
                cur.skip_flow_trivia();
                if cur.peek() == Some(':') {
                    cur.advance_char();
                }
                if let Some(FlowFrame::Seq {
                    expect_value_or_end,
                    ..
                }) = stack.last_mut()
                {
                    *expect_value_or_end = false;
                }
                stack.push(FlowFrame::SeqPairValue {
                    key: node.value,
                    is_plain_merge_key: node.is_plain_merge_key,
                    pair_props: NodeProps::default(),
                });
                continue;
            }
            let next_depth = base_depth.saturating_add(stack.len());
            resolver.check_depth(next_depth)?;
            let mut props = parse_node_props(cur, true)?;
            cur.skip_flow_trivia();
            if matches!(cur.peek(), Some('{' | '[')) {
                let frame = open_flow_container(cur, props, next_depth, resolver)?;
                if let Some(FlowFrame::Seq {
                    expect_value_or_end,
                    ..
                }) = stack.last_mut()
                {
                    *expect_value_or_end = false;
                }
                stack.push(frame);
                continue;
            }
            let atom = if !props.has_any && matches!(cur.peek(), Some(',' | ']')) {
                resolver.charge_node()?;
                let val = eval_scalar("", ScalarStyle::Plain, None, directives, options)?;
                FlowNodeResult {
                    value: val,
                    is_plain_merge_key: false,
                    was_quoted_or_flow: false,
                }
            } else {
                parse_flow_atom(cur, &mut props, next_depth, directives, resolver, options)?
            };
            let after_atom = cur.clone();
            cur.skip_flow_trivia();
            let is_pair_colon = if atom.was_quoted_or_flow {
                cur.peek() == Some(':')
            } else {
                is_plain_mapping_colon(cur, true)
            };
            if is_pair_colon {
                cur.advance_char();
                if let Some(FlowFrame::Seq {
                    expect_value_or_end,
                    ..
                }) = stack.last_mut()
                {
                    *expect_value_or_end = false;
                }
                stack.push(FlowFrame::SeqPairValue {
                    key: atom.value,
                    is_plain_merge_key: atom.is_plain_merge_key,
                    pair_props: NodeProps::default(),
                });
                continue;
            }
            cur.restore(after_atom);
            if let Some(FlowFrame::Seq {
                items,
                expect_value_or_end,
                ..
            }) = stack.last_mut()
            {
                items.push(atom.value);
                *expect_value_or_end = false;
            }
            continue;
        }

        if matches!(stack.last(), Some(FlowFrame::Map { .. })) {
            if cur.peek() == Some('}') {
                cur.advance_char();
                let Some(FlowFrame::Map { props, entries, .. }) = stack.pop() else {
                    return Err(cur.err(YamlErrorKind::SyntaxError, "内部状態エラー"));
                };
                let map = build_mapping(entries, options, resolver)
                    .map_err(|e| e.with_position_if_absent(cur.line, cur.col, cur.pos))?;
                let val = apply_collection_tag(
                    YamlValue::Mapping(map),
                    props.tag.as_deref(),
                    directives,
                    options,
                )?;
                resolver.finish_anchor(props.anchor.as_deref(), &val, true);
                if stack.is_empty() {
                    return Ok(val);
                }
                attach_flow_result(
                    cur,
                    &mut stack,
                    FlowNodeResult {
                        value: val,
                        is_plain_merge_key: false,
                        was_quoted_or_flow: true,
                    },
                    directives,
                    resolver,
                    options,
                )?;
                continue;
            }
            let expect_key = match stack.last() {
                Some(FlowFrame::Map {
                    expect_key_or_end, ..
                }) => *expect_key_or_end,
                _ => false,
            };
            if !expect_key {
                if cur.peek() == Some(',') {
                    cur.advance_char();
                    if let Some(FlowFrame::Map {
                        expect_key_or_end, ..
                    }) = stack.last_mut()
                    {
                        *expect_key_or_end = true;
                    }
                    continue;
                }
                return Err(cur.err(
                    YamlErrorKind::SyntaxError,
                    "Flow マッピングのエントリ間に ',' または '}' が必要です",
                ));
            }
            let explicit = if cur.is_block_indicator('?') {
                cur.advance_char();
                cur.skip_flow_trivia();
                true
            } else {
                false
            };
            let next_depth = base_depth.saturating_add(stack.len());
            resolver.check_depth(next_depth)?;
            let mut key_props = parse_node_props(cur, true)?;
            cur.skip_flow_trivia();
            if matches!(cur.peek(), Some('{' | '[')) {
                let frame = open_flow_container(cur, key_props, next_depth, resolver)?;
                stack.push(FlowFrame::MapKey { explicit });
                stack.push(frame);
                continue;
            }
            let key_atom = if !key_props.has_any && cur.peek() == Some(':') {
                resolver.charge_node()?;
                let val = eval_scalar("", ScalarStyle::Plain, None, directives, options)?;
                FlowNodeResult {
                    value: val,
                    is_plain_merge_key: false,
                    was_quoted_or_flow: false,
                }
            } else {
                parse_flow_atom(
                    cur,
                    &mut key_props,
                    next_depth,
                    directives,
                    resolver,
                    options,
                )?
            };
            cur.skip_flow_trivia();
            if explicit && matches!(cur.peek(), Some(',' | '}')) {
                resolver.charge_node()?;
                let null_val = eval_scalar("", ScalarStyle::Plain, None, directives, options)?;
                if let Some(FlowFrame::Map {
                    entries,
                    expect_key_or_end,
                    ..
                }) = stack.last_mut()
                {
                    entries.push(RawMapEntry {
                        key: key_atom.value,
                        is_plain_merge_key: key_atom.is_plain_merge_key,
                        value: null_val,
                    });
                    *expect_key_or_end = false;
                }
                continue;
            }
            let colon_ok = if key_atom.was_quoted_or_flow {
                cur.peek() == Some(':')
            } else {
                is_plain_mapping_colon(cur, true)
            };
            if !colon_ok {
                return Err(cur.err(
                    YamlErrorKind::SyntaxError,
                    "Flow マッピングのキーの後ろに ':' が必要です",
                ));
            }
            cur.advance_char();
            stack.push(FlowFrame::MapValue {
                key: key_atom.value,
                is_plain_merge_key: key_atom.is_plain_merge_key,
            });
            continue;
        }

        if matches!(
            stack.last(),
            Some(FlowFrame::MapValue { .. } | FlowFrame::SeqPairValue { .. })
        ) {
            let next_depth = base_depth.saturating_add(stack.len());
            resolver.check_depth(next_depth)?;
            if matches!(cur.peek(), Some(',' | '}' | ']')) {
                resolver.charge_node()?;
                let val = eval_scalar("", ScalarStyle::Plain, None, directives, options)?;
                attach_flow_result(
                    cur,
                    &mut stack,
                    FlowNodeResult {
                        value: val,
                        is_plain_merge_key: false,
                        was_quoted_or_flow: false,
                    },
                    directives,
                    resolver,
                    options,
                )?;
                continue;
            }
            let mut val_props = parse_node_props(cur, true)?;
            cur.skip_flow_trivia();
            if matches!(cur.peek(), Some('{' | '[')) {
                let frame = open_flow_container(cur, val_props, next_depth, resolver)?;
                stack.push(frame);
                continue;
            }
            let atom = if matches!(cur.peek(), Some(',' | '}' | ']')) {
                resolver.charge_node()?;
                let val = eval_scalar(
                    "",
                    ScalarStyle::Plain,
                    val_props.tag.as_deref(),
                    directives,
                    options,
                )?;
                resolver.finish_anchor(val_props.anchor.as_deref(), &val, false);
                FlowNodeResult {
                    value: val,
                    is_plain_merge_key: false,
                    was_quoted_or_flow: false,
                }
            } else {
                parse_flow_atom(
                    cur,
                    &mut val_props,
                    next_depth,
                    directives,
                    resolver,
                    options,
                )?
            };
            attach_flow_result(cur, &mut stack, atom, directives, resolver, options)?;
            continue;
        }

        return Err(cur.err(
            YamlErrorKind::SyntaxError,
            "Flow パーサが予期しない状態に到達しました",
        ));
    }
}

fn open_flow_container(
    cur: &mut ScanCursor<'_>,
    props: NodeProps,
    depth: usize,
    resolver: &mut Resolver,
) -> YamlResult<FlowFrame> {
    resolver.check_depth(depth)?;
    resolver.charge_node()?;
    match cur.advance_char() {
        Some('[') => {
            resolver.begin_anchor(props.anchor.as_deref());
            Ok(FlowFrame::Seq {
                props,
                items: Vec::new(),
                expect_value_or_end: true,
            })
        }
        Some('{') => {
            resolver.begin_anchor(props.anchor.as_deref());
            Ok(FlowFrame::Map {
                props,
                entries: Vec::new(),
                expect_key_or_end: true,
            })
        }
        _ => Err(cur.err(
            YamlErrorKind::SyntaxError,
            "Flow コレクションは '[' または '{' で始まる必要があります",
        )),
    }
}

fn attach_flow_result(
    cur: &mut ScanCursor<'_>,
    stack: &mut Vec<FlowFrame>,
    res: FlowNodeResult,
    directives: &DirectiveState,
    resolver: &mut Resolver,
    options: &YamlParseOptions,
) -> YamlResult<()> {
    let Some(frame) = stack.pop() else {
        return Ok(());
    };
    match frame {
        FlowFrame::MapKey { explicit } => {
            cur.skip_flow_trivia();
            if explicit && matches!(cur.peek(), Some(',' | '}')) {
                resolver.charge_node()?;
                let null_val = eval_scalar("", ScalarStyle::Plain, None, directives, options)?;
                if let Some(FlowFrame::Map {
                    entries,
                    expect_key_or_end,
                    ..
                }) = stack.last_mut()
                {
                    entries.push(RawMapEntry {
                        key: res.value,
                        is_plain_merge_key: false,
                        value: null_val,
                    });
                    *expect_key_or_end = false;
                }
                return Ok(());
            }
            if cur.peek() != Some(':') {
                return Err(YamlError::new(
                    YamlErrorKind::SyntaxError,
                    "Flow コレクションキーの後ろに ':' が必要です",
                )
                .with_position(cur.line, cur.col, cur.pos));
            }
            cur.advance_char();
            stack.push(FlowFrame::MapValue {
                key: res.value,
                is_plain_merge_key: false,
            });
            Ok(())
        }
        FlowFrame::MapValue {
            key,
            is_plain_merge_key,
        } => {
            if let Some(FlowFrame::Map {
                entries,
                expect_key_or_end,
                ..
            }) = stack.last_mut()
            {
                entries.push(RawMapEntry {
                    key,
                    is_plain_merge_key,
                    value: res.value,
                });
                *expect_key_or_end = false;
            }
            Ok(())
        }
        FlowFrame::SeqPairValue {
            key,
            is_plain_merge_key,
            pair_props,
        } => {
            resolver.charge_node()?;
            let mut single = Vec::new();
            single.push(RawMapEntry {
                key,
                is_plain_merge_key,
                value: res.value,
            });
            let map = build_mapping(single, options, resolver)?;
            let wrapped = apply_collection_tag(
                YamlValue::Mapping(map),
                pair_props.tag.as_deref(),
                directives,
                options,
            )?;
            if let Some(FlowFrame::Seq {
                items,
                expect_value_or_end,
                ..
            }) = stack.last_mut()
            {
                items.push(wrapped);
                *expect_value_or_end = false;
            }
            Ok(())
        }
        FlowFrame::Seq {
            props,
            mut items,
            expect_value_or_end,
        } => {
            items.push(res.value);
            stack.push(FlowFrame::Seq {
                props,
                items,
                expect_value_or_end,
            });
            Ok(())
        }
        other => {
            stack.push(other);
            Ok(())
        }
    }
}

fn parse_flow_atom(
    cur: &mut ScanCursor<'_>,
    props: &mut NodeProps,
    depth: usize,
    directives: &DirectiveState,
    resolver: &mut Resolver,
    options: &YamlParseOptions,
) -> YamlResult<FlowNodeResult> {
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
        return Ok(FlowNodeResult {
            value: val,
            is_plain_merge_key: false,
            was_quoted_or_flow: false,
        });
    }

    let start_pos = cur.clone();
    let lexed = match cur.peek() {
        Some('\'') => parse_single_quoted(cur, true, 0, options.quota.max_scalar_bytes)?,
        Some('"') => parse_double_quoted(cur, true, 0, options.quota.max_scalar_bytes)?,
        _ => parse_plain_scalar(cur, true, true, 0, options.quota.max_scalar_bytes)?,
    };
    let is_plain_merge_key =
        lexed.style == ScalarStyle::Plain && props.tag.is_none() && lexed.value == "<<";
    let was_quoted = matches!(
        lexed.style,
        ScalarStyle::SingleQuoted | ScalarStyle::DoubleQuoted
    );
    resolver.charge_node()?;
    let val = eval_scalar(
        &lexed.value,
        lexed.style,
        props.tag.as_deref(),
        directives,
        options,
    )
    .map_err(|e| e.with_position_if_absent(start_pos.line, start_pos.col, start_pos.pos))?;
    resolver.finish_anchor(props.anchor.as_deref(), &val, false);
    Ok(FlowNodeResult {
        value: val,
        is_plain_merge_key,
        was_quoted_or_flow: was_quoted,
    })
}
