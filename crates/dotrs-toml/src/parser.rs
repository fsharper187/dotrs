use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{TomlError, TomlErrorKind, TomlResult};
use crate::lexer::{Lexer, SourcePos};
use crate::options::{ParseOptions, TomlVersion};
use crate::path;
use crate::scope::{ScopeEntry, ScopeNode, ScopeTracker, TableState};
use crate::table::TomlTable;
use crate::value::TomlValue;

/// 値位置（配列 / インラインテーブル含む）の非再帰フレーム
enum ValueFrame {
    Array {
        items: Vec<TomlValue>,
    },
    InlineTable {
        table: TomlTable,
        scope: ScopeNode,
        pending_key: Vec<String>,
    },
}

/// TOML 文字列を既定オプション（v1.0.0 厳格準拠）でパースします。
pub fn parse(input: &str) -> TomlResult<TomlTable> {
    parse_with(input, &ParseOptions::default())
}

/// TOML 文字列を指定オプションでパースし、第 1 層 `TomlTable` を返します。
pub fn parse_with(input: &str, options: &ParseOptions) -> TomlResult<TomlTable> {
    let (mut lexer, _) = Lexer::create(input, *options)?;
    let mut tracker = ScopeTracker::new(options.quota);
    let mut root = TomlTable::new();
    let mut active_header: Vec<String> = Vec::new();
    let mut active_is_array = false;

    loop {
        lexer.skip_ws_comments_newlines()?;
        if lexer.is_eof() {
            break;
        }
        let line_pos = lexer.pos();
        if lexer.peek_byte() == Some(b'[') {
            let (segs, is_array) = parse_header_line(&mut lexer)?;
            tracker.open_header(&segs, is_array, line_pos)?;
            insert_header_into_table(&mut root, &segs, is_array, line_pos)?;
            active_header = segs;
            active_is_array = is_array;
            expect_line_end(&mut lexer)?;
        } else {
            let key_segs =
                parse_key_path_inline(&mut lexer, options.quota.max_depth, active_header.len())?;
            lexer.skip_ws();
            if lexer.peek_byte() != Some(b'=') {
                return Err(lexer.err_here(TomlErrorKind::SyntaxError, "キーの後に '=' が必要です"));
            }
            lexer.bump_byte();
            lexer.skip_ws();
            let val_pos = lexer.pos();
            let value = parse_value_nonrecursive(
                &mut lexer,
                options,
                active_header.len().saturating_add(key_segs.len()),
            )?;
            let is_inline_table = value.is_table();
            let is_static_array = value.is_array();
            tracker.insert_key_in_active_section(
                &key_segs,
                is_inline_table,
                is_static_array,
                line_pos,
            )?;
            insert_value_into_active(
                &mut root,
                &active_header,
                active_is_array,
                &key_segs,
                value,
                val_pos,
            )?;
            expect_line_end(&mut lexer)?;
        }
    }

    Ok(root)
}

pub(crate) fn parse_header_line(lexer: &mut Lexer<'_>) -> TomlResult<(Vec<String>, bool)> {
    let start_pos = lexer.pos();
    lexer.bump_byte(); // '['
    let is_array = if lexer.peek_byte() == Some(b'[') {
        lexer.bump_byte();
        true
    } else {
        false
    };
    lexer.skip_ws();
    let max_depth = lexer.options().quota.max_depth;
    let segs = parse_key_path_inline(lexer, max_depth, 0)?;
    lexer.skip_ws();
    if is_array {
        if !lexer.starts_with("]]") {
            return Err(lexer.err_here(
                TomlErrorKind::SyntaxError,
                "テーブル配列見出しの閉じ ']]' が必要です",
            ));
        }
        lexer.bump_byte();
        lexer.bump_byte();
    } else if lexer.peek_byte() == Some(b']') {
        lexer.bump_byte();
    } else {
        return Err(lexer.err_at(
            start_pos,
            TomlErrorKind::SyntaxError,
            "テーブル見出しの閉じ ']' が必要です",
        ));
    }
    Ok((segs, is_array))
}

pub(crate) fn parse_key_path_inline(
    lexer: &mut Lexer<'_>,
    max_depth: usize,
    base_depth: usize,
) -> TomlResult<Vec<String>> {
    let mut segs: Vec<String> = Vec::new();
    loop {
        let key = lexer.lex_key_segment()?;
        segs.push(key.value);
        if base_depth.saturating_add(segs.len()) > max_depth {
            return Err(TomlError::new(
                TomlErrorKind::QuotaExceeded,
                "キー階層深度が max_depth 上限を超過しました",
            )
            .with_position(key.pos.line, key.pos.column, key.pos.offset));
        }
        lexer.skip_ws();
        if lexer.peek_byte() == Some(b'.') {
            lexer.bump_byte();
            lexer.skip_ws();
            continue;
        }
        break;
    }
    Ok(segs)
}

pub(crate) fn expect_line_end(lexer: &mut Lexer<'_>) -> TomlResult<()> {
    lexer.skip_ws();
    let _ = lexer.skip_comment()?;
    if lexer.is_eof() {
        return Ok(());
    }
    if lexer.consume_newline()? {
        return Ok(());
    }
    Err(lexer.err_here(
        TomlErrorKind::SyntaxError,
        "行末に予期しないトークンがあります（改行またはコメントが必要です）",
    ))
}

/// 配列・インラインテーブルを含む任意の値を明示スタックで非再帰パースします。
pub(crate) fn parse_value_nonrecursive(
    lexer: &mut Lexer<'_>,
    options: &ParseOptions,
    base_depth: usize,
) -> TomlResult<TomlValue> {
    let mut stack: Vec<ValueFrame> = Vec::new();

    loop {
        let val_pos = lexer.pos();
        let next_depth = base_depth.saturating_add(stack.len());
        let produced: TomlValue = match lexer.peek_byte() {
            Some(b'[') => {
                if next_depth.saturating_add(1) > options.quota.max_depth {
                    return Err(lexer.err_here(
                        TomlErrorKind::QuotaExceeded,
                        "配列のネスト深度が max_depth 上限を超過しました",
                    ));
                }
                lexer.bump_byte();
                lexer.skip_ws_comments_newlines()?;
                if lexer.peek_byte() == Some(b']') {
                    lexer.bump_byte();
                    TomlValue::Array(Vec::new())
                } else {
                    stack.push(ValueFrame::Array { items: Vec::new() });
                    continue;
                }
            }
            Some(b'{') => {
                if next_depth.saturating_add(1) > options.quota.max_depth {
                    return Err(lexer.err_here(
                        TomlErrorKind::QuotaExceeded,
                        "インラインテーブルのネスト深度が max_depth 上限を超過しました",
                    ));
                }
                lexer.bump_byte();
                skip_inline_table_sep(lexer, options.version)?;
                if lexer.peek_byte() == Some(b'}') {
                    lexer.bump_byte();
                    TomlValue::Table(TomlTable::new())
                } else {
                    let key_segs = parse_key_path_inline(
                        lexer,
                        options.quota.max_depth,
                        next_depth.saturating_add(1),
                    )?;
                    lexer.skip_ws();
                    if lexer.peek_byte() != Some(b'=') {
                        return Err(lexer.err_here(
                            TomlErrorKind::SyntaxError,
                            "インラインテーブルのキー後に '=' が必要です",
                        ));
                    }
                    lexer.bump_byte();
                    lexer.skip_ws();
                    stack.push(ValueFrame::InlineTable {
                        table: TomlTable::new(),
                        scope: ScopeNode::new(TableState::DefinedByHeader(0)),
                        pending_key: key_segs,
                    });
                    continue;
                }
            }
            _ => lexer.lex_scalar()?.value,
        };

        let mut value = produced;
        loop {
            let Some(frame) = stack.pop() else {
                return Ok(value);
            };
            match frame {
                ValueFrame::Array { mut items } => {
                    if items.len().saturating_add(1) > options.quota.max_array_len {
                        return Err(TomlError::new(
                            TomlErrorKind::QuotaExceeded,
                            "配列要素数が max_array_len 上限を超過しました",
                        )
                        .with_position(
                            val_pos.line,
                            val_pos.column,
                            val_pos.offset,
                        ));
                    }
                    items.push(value);
                    lexer.skip_ws_comments_newlines()?;
                    match lexer.peek_byte() {
                        Some(b',') => {
                            lexer.bump_byte();
                            lexer.skip_ws_comments_newlines()?;
                            if lexer.peek_byte() == Some(b']') {
                                lexer.bump_byte();
                                value = TomlValue::Array(items);
                            } else {
                                stack.push(ValueFrame::Array { items });
                                break;
                            }
                        }
                        Some(b']') => {
                            lexer.bump_byte();
                            value = TomlValue::Array(items);
                        }
                        Some(_) => {
                            return Err(lexer.err_here(
                                TomlErrorKind::SyntaxError,
                                "配列要素の後に ',' または ']' が必要です",
                            ));
                        }
                        None => {
                            return Err(lexer.err_here(
                                TomlErrorKind::UnexpectedEof,
                                "配列が閉じられていません",
                            ));
                        }
                    }
                }
                ValueFrame::InlineTable {
                    mut table,
                    mut scope,
                    pending_key,
                } => {
                    insert_into_inline_table(&mut table, &mut scope, &pending_key, value, val_pos)?;
                    skip_inline_table_sep(lexer, options.version)?;
                    match lexer.peek_byte() {
                        Some(b',') => {
                            lexer.bump_byte();
                            skip_inline_table_sep(lexer, options.version)?;
                            if lexer.peek_byte() == Some(b'}') {
                                if options.version == TomlVersion::V1_0 {
                                    return Err(lexer.err_here(
                                        TomlErrorKind::SyntaxError,
                                        "TOML v1.0.0 ではインラインテーブルの末尾カンマは許可されません",
                                    ));
                                }
                                lexer.bump_byte();
                                value = TomlValue::Table(table);
                            } else {
                                let next_key = parse_key_path_inline(
                                    lexer,
                                    options.quota.max_depth,
                                    base_depth.saturating_add(stack.len()).saturating_add(1),
                                )?;
                                lexer.skip_ws();
                                if lexer.peek_byte() != Some(b'=') {
                                    return Err(lexer.err_here(
                                        TomlErrorKind::SyntaxError,
                                        "インラインテーブルのキー後に '=' が必要です",
                                    ));
                                }
                                lexer.bump_byte();
                                lexer.skip_ws();
                                stack.push(ValueFrame::InlineTable {
                                    table,
                                    scope,
                                    pending_key: next_key,
                                });
                                break;
                            }
                        }
                        Some(b'}') => {
                            lexer.bump_byte();
                            value = TomlValue::Table(table);
                        }
                        Some(_) => {
                            return Err(lexer.err_here(
                                TomlErrorKind::SyntaxError,
                                "インラインテーブル要素の後に ',' または '}' が必要です",
                            ));
                        }
                        None => {
                            return Err(lexer.err_here(
                                TomlErrorKind::UnexpectedEof,
                                "インラインテーブルが閉じられていません",
                            ));
                        }
                    }
                }
            }
        }
    }
}

pub(crate) fn skip_inline_table_sep(lexer: &mut Lexer<'_>, version: TomlVersion) -> TomlResult<()> {
    match version {
        TomlVersion::V1_0 => {
            lexer.skip_ws();
            if matches!(lexer.peek_byte(), Some(b'\n' | b'\r' | b'#')) {
                return Err(lexer.err_here(
                    TomlErrorKind::SyntaxError,
                    "TOML v1.0.0 ではインラインテーブル内に改行やコメントを含められません",
                ));
            }
            Ok(())
        }
        TomlVersion::V1_1 => lexer.skip_ws_comments_newlines(),
    }
}

fn insert_into_inline_table(
    table: &mut TomlTable,
    scope: &mut ScopeNode,
    segments: &[String],
    value: TomlValue,
    pos: SourcePos,
) -> TomlResult<()> {
    let last_idx = segments.len().checked_sub(1).ok_or_else(|| {
        TomlError::new(TomlErrorKind::SyntaxError, "空のキーです")
            .with_position(pos.line, pos.column, pos.offset)
    })?;
    let mut s_node = scope;
    let mut t_node = table;

    for (idx, seg) in segments.iter().enumerate() {
        if idx < last_idx {
            if !s_node.children.contains_key(seg) {
                s_node.children.insert(
                    seg.clone(),
                    ScopeEntry::Table(ScopeNode::new(TableState::DefinedByDottedKey(0))),
                );
                t_node.insert(seg.clone(), TomlValue::Table(TomlTable::new()));
            }
            let Some(se) = s_node.children.get_mut(seg) else {
                return Err(TomlError::new(
                    TomlErrorKind::KeyConflict,
                    "インラインテーブル中間状態の取得に失敗しました",
                ));
            };
            s_node = match se {
                ScopeEntry::Table(sub) if sub.state == TableState::DefinedByDottedKey(0) => sub,
                ScopeEntry::Table(_) => {
                    return Err(TomlError::new(
                        TomlErrorKind::InlineTableFrozen,
                        "インラインテーブル値へドットキーを追記できません",
                    )
                    .with_position(pos.line, pos.column, pos.offset));
                }
                _ => {
                    return Err(TomlError::new(
                        TomlErrorKind::KeyConflict,
                        "インラインテーブル中間キーが衝突しています",
                    )
                    .with_position(pos.line, pos.column, pos.offset));
                }
            };
            let Some(TomlValue::Table(sub_tbl)) = t_node.get_mut(seg) else {
                return Err(TomlError::new(
                    TomlErrorKind::KeyConflict,
                    "インラインテーブル中間テーブルが取得できません",
                ));
            };
            t_node = sub_tbl;
        } else {
            if s_node.children.contains_key(seg) {
                return Err(TomlError::new(
                    TomlErrorKind::DuplicateKey,
                    "インラインテーブル内でキーが重複しています",
                )
                .with_position(pos.line, pos.column, pos.offset));
            }
            let entry = if value.is_table() {
                ScopeEntry::Table(ScopeNode::new(TableState::InlineFrozen))
            } else if value.is_array() {
                ScopeEntry::StaticArray
            } else {
                ScopeEntry::Scalar
            };
            s_node.children.insert(seg.clone(), entry);
            t_node.insert(seg.clone(), value);
            return Ok(());
        }
    }
    Ok(())
}

fn insert_header_into_table(
    root: &mut TomlTable,
    segments: &[String],
    is_array: bool,
    pos: SourcePos,
) -> TomlResult<()> {
    let last_idx = segments.len().checked_sub(1).ok_or_else(|| {
        TomlError::new(TomlErrorKind::SyntaxError, "空の見出しです")
            .with_position(pos.line, pos.column, pos.offset)
    })?;
    let mut cur = root;
    for (idx, seg) in segments.iter().enumerate() {
        if idx < last_idx {
            if !cur.contains_key(seg) {
                cur.insert(seg.clone(), TomlValue::Table(TomlTable::new()));
            }
            let Some(next) = cur.get_mut(seg) else {
                return Err(TomlError::new(
                    TomlErrorKind::KeyConflict,
                    "中間テーブルが取得できませんでした",
                ));
            };
            cur = match next {
                TomlValue::Table(t) => t,
                TomlValue::Array(arr) => match arr.last_mut() {
                    Some(TomlValue::Table(t)) => t,
                    _ => {
                        return Err(TomlError::new(
                            TomlErrorKind::KeyConflict,
                            "テーブル配列末尾の要素がテーブルではありません",
                        ));
                    }
                },
                _ => {
                    return Err(TomlError::new(
                        TomlErrorKind::KeyConflict,
                        "中間キーがテーブルではありません",
                    ));
                }
            };
        } else if is_array {
            if !cur.contains_key(seg) {
                cur.insert(
                    seg.clone(),
                    TomlValue::Array(vec![TomlValue::Table(TomlTable::new())]),
                );
            } else if let Some(TomlValue::Array(arr)) = cur.get_mut(seg) {
                arr.push(TomlValue::Table(TomlTable::new()));
            }
        } else if !cur.contains_key(seg) {
            cur.insert(seg.clone(), TomlValue::Table(TomlTable::new()));
        }
    }
    Ok(())
}

fn insert_value_into_active(
    root: &mut TomlTable,
    active_header: &[String],
    active_is_array: bool,
    key_segs: &[String],
    value: TomlValue,
    pos: SourcePos,
) -> TomlResult<()> {
    let mut cur = root;
    let header_len = active_header.len();
    for (idx, seg) in active_header.iter().enumerate() {
        let is_last_header = idx.saturating_add(1) == header_len;
        let Some(next) = cur.get_mut(seg) else {
            return Err(TomlError::new(
                TomlErrorKind::TableRedefinition,
                "対象テーブルが見つかりません",
            )
            .with_position(pos.line, pos.column, pos.offset));
        };
        cur = match next {
            TomlValue::Table(t) if !(is_last_header && active_is_array) => t,
            TomlValue::Array(arr) => match arr.last_mut() {
                Some(TomlValue::Table(t)) => t,
                _ => {
                    return Err(TomlError::new(
                        TomlErrorKind::KeyConflict,
                        "テーブル配列末尾が不正です",
                    ));
                }
            },
            _ => {
                return Err(TomlError::new(
                    TomlErrorKind::KeyConflict,
                    "見出しパスがテーブルではありません",
                ));
            }
        };
    }
    path::set_in_table(cur, key_segs, value)
}
