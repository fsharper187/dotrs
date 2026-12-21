use alloc::string::String;
use alloc::vec::Vec;

use crate::doc_model::{
    DocEntry, DocInlineField, DocInlineTableRepr, DocNewline, DocSection, DocSectionKind, DocValue,
    LineSuffix, TomlDocument,
};
use crate::error::{TomlError, TomlErrorKind, TomlResult};
use crate::lexer::{Lexer, SourcePos};
use crate::options::{LineEnding, ParseOptions, TomlVersion};
use crate::parser::{parse_header_line, parse_key_path_inline, skip_inline_table_sep};
use crate::scope::{ScopeEntry, ScopeNode, ScopeTracker, TableState};
use crate::table::TomlTable;
use crate::value::TomlValue;

impl TomlDocument {
    /// 既定オプション（TOML v1.0.0 厳格準拠）で無損失パースします。
    pub fn parse(input: &str) -> TomlResult<Self> {
        Self::parse_with(input, &ParseOptions::default())
    }

    /// 指定オプションで無損失パースします。
    ///
    /// 第 1 層と同一の字句解析・4 状態テーブルスコープ検査・`TomlQuota` 検査を実施しつつ、
    /// コメント・空行・改行種別・元リテラル表記をギャップなく保持します。
    pub fn parse_with(input: &str, options: &ParseOptions) -> TomlResult<Self> {
        let (mut lexer, had_bom) = Lexer::create(input, *options)?;
        let default_newline = if lexer.src().contains("\r\n") {
            LineEnding::Crlf
        } else {
            LineEnding::Lf
        };
        let mut tracker = ScopeTracker::new(options.quota);
        let mut sections: Vec<DocSection> = alloc::vec![DocSection::root()];
        let mut active_depth: usize = 0;
        let trailing_decor: String;

        loop {
            let decor_start = lexer.pos().offset;
            lexer.skip_ws_comments_newlines()?;
            let decor_end = lexer.pos().offset;
            let decor = String::from(slice_range(lexer.src(), decor_start, decor_end));

            if lexer.is_eof() {
                trailing_decor = decor;
                break;
            }

            let line_pos = lexer.pos();
            if lexer.peek_byte() == Some(b'[') {
                let hdr_start = lexer.pos().offset;
                let (segs, is_array) = parse_header_line(&mut lexer)?;
                let hdr_end = lexer.pos().offset;
                tracker.open_header(&segs, is_array, line_pos)?;
                let (line_suffix, newline) = consume_line_suffix_and_newline(&mut lexer)?;
                let kind = if is_array {
                    DocSectionKind::ArrayOfTables
                } else {
                    DocSectionKind::Table
                };
                active_depth = segs.len();
                sections.push(DocSection {
                    kind,
                    leading_decor: decor,
                    header_segments: segs,
                    header_raw: String::from(slice_range(lexer.src(), hdr_start, hdr_end)),
                    line_suffix,
                    newline,
                    entries: Vec::new(),
                });
            } else {
                let key_start = lexer.pos().offset;
                let key_segs =
                    parse_key_path_inline(&mut lexer, options.quota.max_depth, active_depth)?;
                let after_key_ws = lexer.pos().offset;
                let key_and_ws = slice_range(lexer.src(), key_start, after_key_ws);
                let key_raw_len = trim_trailing_inline_ws_len(key_and_ws);
                let key_end = key_start.saturating_add(key_raw_len);
                let key_raw = String::from(slice_range(lexer.src(), key_start, key_end));

                lexer.skip_ws();
                if lexer.peek_byte() != Some(b'=') {
                    return Err(
                        lexer.err_here(TomlErrorKind::SyntaxError, "キーの後に '=' が必要です")
                    );
                }
                lexer.bump_byte();
                lexer.skip_ws();
                let val_start = lexer.pos().offset;
                let eq_raw = String::from(slice_range(lexer.src(), key_end, val_start));

                let doc_value = parse_doc_value_nonrecursive(
                    &mut lexer,
                    options,
                    active_depth.saturating_add(key_segs.len()),
                )?;
                let is_inline_table = doc_value.value.is_table();
                let is_static_array = doc_value.value.is_array();
                tracker.insert_key_in_active_section(
                    &key_segs,
                    is_inline_table,
                    is_static_array,
                    line_pos,
                )?;
                let (line_suffix, newline) = consume_line_suffix_and_newline(&mut lexer)?;
                if let Some(sec) = sections.last_mut() {
                    sec.entries.push(DocEntry {
                        leading_decor: decor,
                        key_segments: key_segs,
                        key_raw,
                        eq_raw,
                        value: doc_value,
                        line_suffix,
                        newline,
                    });
                }
            }
        }

        Ok(Self {
            had_bom,
            default_newline,
            max_depth: options.quota.max_depth,
            sections,
            trailing_decor,
        })
    }
}

fn slice_range(src: &str, start: usize, end: usize) -> &str {
    src.get(start..end).unwrap_or("")
}

fn trim_trailing_inline_ws_len(s: &str) -> usize {
    s.trim_end_matches([' ', '\t']).len()
}

fn consume_line_suffix_and_newline(lexer: &mut Lexer<'_>) -> TomlResult<(LineSuffix, DocNewline)> {
    let ws_start = lexer.pos().offset;
    lexer.skip_ws();
    let ws_end = lexer.pos().offset;
    let ws = String::from(slice_range(lexer.src(), ws_start, ws_end));

    let c_start = lexer.pos().offset;
    let has_comment = lexer.skip_comment()?;
    let c_end = lexer.pos().offset;
    let comment = if has_comment {
        Some(String::from(slice_range(lexer.src(), c_start, c_end)))
    } else {
        None
    };

    let nl = if lexer.is_eof() {
        DocNewline::None
    } else if lexer.peek_byte() == Some(b'\n') {
        let _ = lexer.consume_newline()?;
        DocNewline::Lf
    } else if lexer.peek_byte() == Some(b'\r') {
        let _ = lexer.consume_newline()?;
        DocNewline::Crlf
    } else {
        return Err(lexer.err_here(
            TomlErrorKind::SyntaxError,
            "行末に予期しないトークンがあります（改行またはコメントが必要です）",
        ));
    };

    Ok((LineSuffix { ws, comment }, nl))
}

enum DocValueFrame {
    Array {
        arr_start: usize,
        items: Vec<TomlValue>,
    },
    InlineTable {
        fields: Vec<DocInlineField>,
        table: TomlTable,
        scope: ScopeNode,
        pending_sep: String,
        pending_key_segs: Vec<String>,
        pending_key_raw: String,
        pending_eq_raw: String,
    },
}

fn parse_doc_value_nonrecursive(
    lexer: &mut Lexer<'_>,
    options: &ParseOptions,
    base_depth: usize,
) -> TomlResult<DocValue> {
    let mut stack: Vec<DocValueFrame> = Vec::new();

    loop {
        let val_pos = lexer.pos();
        let next_depth = base_depth.saturating_add(stack.len());
        let produced: DocValue = match lexer.peek_byte() {
            Some(b'[') => {
                if next_depth.saturating_add(1) > options.quota.max_depth {
                    return Err(lexer.err_here(
                        TomlErrorKind::QuotaExceeded,
                        "配列のネスト深度が max_depth 上限を超過しました",
                    ));
                }
                let arr_start = lexer.pos().offset;
                lexer.bump_byte();
                lexer.skip_ws_comments_newlines()?;
                if lexer.peek_byte() == Some(b']') {
                    lexer.bump_byte();
                    let raw = String::from(slice_range(lexer.src(), arr_start, lexer.pos().offset));
                    DocValue {
                        value: TomlValue::Array(Vec::new()),
                        raw: Some(raw),
                        inline_table: None,
                    }
                } else {
                    stack.push(DocValueFrame::Array {
                        arr_start,
                        items: Vec::new(),
                    });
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
                lexer.bump_byte(); // '{'
                let sep_start = lexer.pos().offset;
                skip_inline_table_sep(lexer, options.version)?;
                let sep_end = lexer.pos().offset;
                let sep = String::from(slice_range(lexer.src(), sep_start, sep_end));
                if lexer.peek_byte() == Some(b'}') {
                    lexer.bump_byte();
                    DocValue {
                        value: TomlValue::Table(TomlTable::new()),
                        raw: None,
                        inline_table: Some(DocInlineTableRepr {
                            fields: Vec::new(),
                            trailing_sep: sep,
                        }),
                    }
                } else {
                    let (key_segs, key_raw, eq_raw) = parse_doc_inline_key_eq(
                        lexer,
                        options.quota.max_depth,
                        next_depth.saturating_add(1),
                    )?;
                    stack.push(DocValueFrame::InlineTable {
                        fields: Vec::new(),
                        table: TomlTable::new(),
                        scope: ScopeNode::new(TableState::DefinedByHeader(0)),
                        pending_sep: sep,
                        pending_key_segs: key_segs,
                        pending_key_raw: key_raw,
                        pending_eq_raw: eq_raw,
                    });
                    continue;
                }
            }
            _ => {
                let scalar = lexer.lex_scalar()?;
                let raw = String::from(lexer.slice(scalar.span));
                DocValue {
                    value: scalar.value,
                    raw: Some(raw),
                    inline_table: None,
                }
            }
        };

        let mut doc_val = produced;
        loop {
            let Some(frame) = stack.pop() else {
                return Ok(doc_val);
            };
            match frame {
                DocValueFrame::Array {
                    arr_start,
                    mut items,
                } => {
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
                    items.push(doc_val.value);
                    lexer.skip_ws_comments_newlines()?;
                    match lexer.peek_byte() {
                        Some(b',') => {
                            lexer.bump_byte();
                            lexer.skip_ws_comments_newlines()?;
                            if lexer.peek_byte() == Some(b']') {
                                lexer.bump_byte();
                                let raw = String::from(slice_range(
                                    lexer.src(),
                                    arr_start,
                                    lexer.pos().offset,
                                ));
                                doc_val = DocValue {
                                    value: TomlValue::Array(items),
                                    raw: Some(raw),
                                    inline_table: None,
                                };
                            } else {
                                stack.push(DocValueFrame::Array { arr_start, items });
                                break;
                            }
                        }
                        Some(b']') => {
                            lexer.bump_byte();
                            let raw = String::from(slice_range(
                                lexer.src(),
                                arr_start,
                                lexer.pos().offset,
                            ));
                            doc_val = DocValue {
                                value: TomlValue::Array(items),
                                raw: Some(raw),
                                inline_table: None,
                            };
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
                DocValueFrame::InlineTable {
                    mut fields,
                    mut table,
                    mut scope,
                    pending_sep,
                    pending_key_segs,
                    pending_key_raw,
                    pending_eq_raw,
                } => {
                    insert_inline_scope_and_table(
                        &mut table,
                        &mut scope,
                        &pending_key_segs,
                        doc_val.value.clone(),
                        val_pos,
                    )?;
                    fields.push(DocInlineField {
                        leading_sep: pending_sep,
                        key_segments: pending_key_segs,
                        key_raw: pending_key_raw,
                        eq_raw: pending_eq_raw,
                        value: doc_val,
                    });

                    let sep_start = lexer.pos().offset;
                    skip_inline_table_sep(lexer, options.version)?;
                    match lexer.peek_byte() {
                        Some(b',') => {
                            lexer.bump_byte();
                            skip_inline_table_sep(lexer, options.version)?;
                            let sep = String::from(slice_range(
                                lexer.src(),
                                sep_start,
                                lexer.pos().offset,
                            ));
                            if lexer.peek_byte() == Some(b'}') {
                                if options.version == TomlVersion::V1_0 {
                                    return Err(lexer.err_here(
                                        TomlErrorKind::SyntaxError,
                                        "TOML v1.0.0 ではインラインテーブルの末尾カンマは許可されません",
                                    ));
                                }
                                lexer.bump_byte();
                                doc_val = DocValue {
                                    value: TomlValue::Table(table),
                                    raw: None,
                                    inline_table: Some(DocInlineTableRepr {
                                        fields,
                                        trailing_sep: sep,
                                    }),
                                };
                            } else {
                                let (next_segs, next_key_raw, next_eq_raw) =
                                    parse_doc_inline_key_eq(
                                        lexer,
                                        options.quota.max_depth,
                                        base_depth.saturating_add(stack.len()).saturating_add(1),
                                    )?;
                                stack.push(DocValueFrame::InlineTable {
                                    fields,
                                    table,
                                    scope,
                                    pending_sep: sep,
                                    pending_key_segs: next_segs,
                                    pending_key_raw: next_key_raw,
                                    pending_eq_raw: next_eq_raw,
                                });
                                break;
                            }
                        }
                        Some(b'}') => {
                            let sep = String::from(slice_range(
                                lexer.src(),
                                sep_start,
                                lexer.pos().offset,
                            ));
                            lexer.bump_byte();
                            doc_val = DocValue {
                                value: TomlValue::Table(table),
                                raw: None,
                                inline_table: Some(DocInlineTableRepr {
                                    fields,
                                    trailing_sep: sep,
                                }),
                            };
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

fn parse_doc_inline_key_eq(
    lexer: &mut Lexer<'_>,
    max_depth: usize,
    base_depth: usize,
) -> TomlResult<(Vec<String>, String, String)> {
    let key_start = lexer.pos().offset;
    let key_segs = parse_key_path_inline(lexer, max_depth, base_depth)?;
    let after_ws = lexer.pos().offset;
    let key_raw_len = trim_trailing_inline_ws_len(slice_range(lexer.src(), key_start, after_ws));
    let key_end = key_start.saturating_add(key_raw_len);
    let key_raw = String::from(slice_range(lexer.src(), key_start, key_end));

    lexer.skip_ws();
    if lexer.peek_byte() != Some(b'=') {
        return Err(lexer.err_here(
            TomlErrorKind::SyntaxError,
            "インラインテーブルのキー後に '=' が必要です",
        ));
    }
    lexer.bump_byte();
    lexer.skip_ws();
    let val_start = lexer.pos().offset;
    let eq_raw = String::from(slice_range(lexer.src(), key_end, val_start));
    Ok((key_segs, key_raw, eq_raw))
}

fn insert_inline_scope_and_table(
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
