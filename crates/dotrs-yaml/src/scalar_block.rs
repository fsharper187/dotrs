use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::char_rules::is_yaml_ws;
use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::scalar_lex::{LexedScalar, ScalarStyle};
use crate::scanner::ScanCursor;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Chomp {
    Clip,
    Strip,
    Keep,
}

/// ブロックスカラー（`|` Literal / `>` Folded）を解析します。
///
/// `parent_indent` はルート直下なら `-1`、親ノードのインデントが `n` なら `n as isize` を渡します。
pub(crate) fn parse_block_scalar(
    cur: &mut ScanCursor<'_>,
    parent_indent: isize,
    max_scalar_bytes: usize,
) -> YamlResult<LexedScalar> {
    let start = cur.pos;
    let is_literal = match cur.advance_char() {
        Some('|') => true,
        Some('>') => false,
        _ => {
            return Err(cur.err(
                YamlErrorKind::SyntaxError,
                "ブロックスカラーは '|' または '>' で始まる必要があります",
            ));
        }
    };

    // ヘッダ解析（明示インデント 1..=9 と chomping '-' / '+' を順不同で各最大 1 回）
    let mut explicit_indent: Option<usize> = None;
    let mut chomp: Option<Chomp> = None;
    while let Some(ch) = cur.peek() {
        match ch {
            '1'..='9' => {
                if explicit_indent.is_some() {
                    return Err(cur.err(
                        YamlErrorKind::SyntaxError,
                        "ブロックスカラーのインデント指定が重複しています",
                    ));
                }
                explicit_indent = Some((ch as u8).saturating_sub(b'0') as usize);
                cur.advance_char();
            }
            '-' => {
                if chomp.is_some() {
                    return Err(cur.err(
                        YamlErrorKind::SyntaxError,
                        "ブロックスカラーの chomping 指定が重複しています",
                    ));
                }
                chomp = Some(Chomp::Strip);
                cur.advance_char();
            }
            '+' => {
                if chomp.is_some() {
                    return Err(cur.err(
                        YamlErrorKind::SyntaxError,
                        "ブロックスカラーの chomping 指定が重複しています",
                    ));
                }
                chomp = Some(Chomp::Keep);
                cur.advance_char();
            }
            '0' => {
                return Err(cur.err(
                    YamlErrorKind::InvalidIndentation,
                    "ブロックスカラーの明示インデントは 1..=9 の範囲で指定してください",
                ));
            }
            _ => break,
        }
    }
    let chomp = chomp.unwrap_or(Chomp::Clip);

    // ヘッダ行末尾は空白・（直前に空白がある）コメント・改行・EOF のみ許可
    let mut saw_ws = false;
    while let Some(ch) = cur.peek() {
        if is_yaml_ws(ch) {
            saw_ws = true;
            cur.advance_char();
        } else if ch == '#' {
            if !saw_ws {
                return Err(cur.err(
                    YamlErrorKind::SyntaxError,
                    "ブロックスカラーヘッダ内の '#' コメント前には空白が必要です",
                ));
            }
            cur.skip_to_eol();
            break;
        } else if matches!(ch, '\n' | '\r') {
            break;
        } else {
            return Err(cur.err(
                YamlErrorKind::SyntaxError,
                format!("ブロックスカラーヘッダに予期しない文字 '{ch}' があります"),
            ));
        }
    }

    let base_indent: usize = if parent_indent < 0 {
        0
    } else {
        parent_indent as usize
    };
    let mut content_indent: Option<usize> = explicit_indent.map(|m| {
        if parent_indent < 0 {
            m
        } else {
            base_indent.saturating_add(m)
        }
    });

    if !cur.consume_newline() {
        // 改行なしで EOF の場合は空のブロックスカラー
        return Ok(LexedScalar {
            value: String::new(),
            style: if is_literal {
                ScalarStyle::LiteralBlock
            } else {
                ScalarStyle::FoldedBlock
            },
            start,
            end: cur.pos,
        });
    }

    // 生行データを収集（空行と本文行を分離記録）
    let mut lines: Vec<String> = Vec::new();
    let mut max_leading_blank_spaces: usize = 0;
    let mut trailing_empty_count: usize = 0;
    let mut last_good_end = cur.clone();

    while !cur.is_eof() {
        let line_start = cur.clone();
        // 先頭スペース・タブ数を計測
        let mut spaces: usize = 0;
        let mut first_tab: Option<(usize, usize, usize)> = None;
        while let Some(ch) = cur.peek() {
            if ch == ' ' {
                spaces = spaces.saturating_add(1);
                cur.advance_char();
            } else if ch == '\t' {
                if first_tab.is_none() {
                    first_tab = Some((cur.line, cur.col, cur.pos));
                }
                break;
            } else {
                break;
            }
        }

        let is_empty_line = matches!(cur.peek(), None | Some('\n' | '\r'));
        if is_empty_line {
            let has_nl = cur.consume_newline();
            match content_indent {
                None => {
                    if spaces > max_leading_blank_spaces {
                        max_leading_blank_spaces = spaces;
                    }
                    trailing_empty_count = trailing_empty_count.saturating_add(1);
                }
                Some(ci) => {
                    if spaces > ci {
                        // インデント超過分のスペースは空行内の空白内容として保持
                        let extra = spaces.saturating_sub(ci);
                        let mut blank_content = String::new();
                        for _ in 0..extra {
                            blank_content.push(' ');
                        }
                        lines.push(blank_content);
                        trailing_empty_count = 0;
                    } else {
                        trailing_empty_count = trailing_empty_count.saturating_add(1);
                    }
                }
            }
            if has_nl || cur.is_eof() {
                last_good_end = cur.clone();
            }
            continue;
        }

        // 非空行：インデント確定と終了判定
        if let Some(ci) = content_indent {
            if spaces < ci {
                // ドキュメントマーカーや親レベル要素が出現 → ブロックスカラー終了
                cur.restore(line_start);
                break;
            }
        } else {
            // 自動インデント検出
            if (spaces as isize) <= parent_indent {
                if let Some((tl, tc, tp)) = first_tab
                    && spaces as isize == parent_indent
                {
                    return Err(YamlError::new(
                        YamlErrorKind::InvalidTabIndentation,
                        "ブロックスカラーの字下げ領域にタブ文字 '\\t' は使用できません",
                    )
                    .with_position(tl, tc, tp));
                }
                cur.restore(line_start);
                break;
            }
            if max_leading_blank_spaces > spaces {
                return Err(line_start.err(
                    YamlErrorKind::InvalidIndentation,
                    "ブロックスカラーの先行空行インデントが最初の本文行を超えています",
                ));
            }
            content_indent = Some(spaces);
            // 先行空行を本文先頭へ反映
            for _ in 0..trailing_empty_count {
                lines.push(String::new());
            }
            trailing_empty_count = 0;
        }

        let ci = content_indent.unwrap_or(0);
        // タブがインデント確定位置より前にある場合はエラー
        if let Some((tl, tc, tp)) = first_tab
            && spaces < ci
        {
            return Err(YamlError::new(
                YamlErrorKind::InvalidTabIndentation,
                "ブロックスカラーの字下げ領域にタブ文字 '\\t' は使用できません",
            )
            .with_position(tl, tc, tp));
        }

        // pending の空行を反映
        for _ in 0..trailing_empty_count {
            lines.push(String::new());
        }
        trailing_empty_count = 0;

        // `ci` 以降の残りをそのまま本文行として取り込み（タブ文字も合法）
        let mut content = String::new();
        for _ in 0..spaces.saturating_sub(ci) {
            content.push(' ');
        }
        while let Some(ch) = cur.peek() {
            if matches!(ch, '\n' | '\r') {
                break;
            }
            cur.advance_char();
            content.push(ch);
            if content.len() > max_scalar_bytes {
                return Err(cur.err(
                    YamlErrorKind::QuotaExceeded,
                    format!(
                        "ブロックスカラー長が max_scalar_bytes ({max_scalar_bytes} バイト) を超過しました"
                    ),
                ));
            }
        }
        let _ = cur.consume_newline();
        last_good_end = cur.clone();
        lines.push(content);
    }

    // `lines` と `trailing_empty_count` から最終文字列を構築
    let had_non_empty_content = !lines.is_empty();
    let mut out = if is_literal {
        join_literal(&lines)
    } else {
        join_folded(&lines)
    };

    match chomp {
        Chomp::Strip => {}
        Chomp::Clip => {
            if had_non_empty_content {
                out.push('\n');
            }
        }
        Chomp::Keep => {
            if had_non_empty_content {
                out.push('\n');
            }
            for _ in 0..trailing_empty_count {
                out.push('\n');
            }
        }
    }

    if out.len() > max_scalar_bytes {
        return Err(cur.err(
            YamlErrorKind::QuotaExceeded,
            format!(
                "ブロックスカラー長が max_scalar_bytes ({max_scalar_bytes} バイト) を超過しました"
            ),
        ));
    }

    Ok(LexedScalar {
        value: out,
        style: if is_literal {
            ScalarStyle::LiteralBlock
        } else {
            ScalarStyle::FoldedBlock
        },
        start,
        end: last_good_end.pos,
    })
}

fn join_literal(lines: &[String]) -> String {
    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(line);
    }
    out
}

/// YAML 1.2.2 Folded (`>`) 折返し規則：
/// - 通常行同士の単一改行は `' '` に折返す
/// - 空行が `k` 個挟まる場合は `k` 個の `'\n'` を保持する
/// - 詳細インデント行（先頭が `' '` または `'\t'`）の前後改行は `'\n'` を保持する
fn join_folded(lines: &[String]) -> String {
    let mut out = String::new();
    let mut idx: usize = 0;
    let mut prev_was_normal = false;
    let mut prev_was_more_indented = false;

    while let Some(line) = lines.get(idx) {
        if line.is_empty() {
            let mut empty_run: usize = 0;
            while let Some(cur_line) = lines.get(idx) {
                if cur_line.is_empty() {
                    empty_run = empty_run.saturating_add(1);
                    idx = idx.saturating_add(1);
                } else {
                    break;
                }
            }
            if prev_was_more_indented {
                out.push('\n');
            }
            for _ in 0..empty_run {
                out.push('\n');
            }
            prev_was_normal = false;
            prev_was_more_indented = false;
            continue;
        }

        let is_more_indented = matches!(line.chars().next(), Some(' ' | '\t'));
        if prev_was_normal {
            if is_more_indented {
                out.push('\n');
            } else {
                out.push(' ');
            }
        } else if prev_was_more_indented {
            out.push('\n');
        }
        out.push_str(line);
        prev_was_normal = !is_more_indented;
        prev_was_more_indented = is_more_indented;
        idx = idx.saturating_add(1);
    }
    out
}
