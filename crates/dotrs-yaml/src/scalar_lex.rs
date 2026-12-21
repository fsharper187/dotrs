use alloc::format;
use alloc::string::String;

use crate::char_rules::{
    decode_double_escape, is_anchor_char, is_flow_indicator, is_tag_char, is_yaml_ws,
};
use crate::error::{YamlErrorKind, YamlResult};
use crate::scanner::ScanCursor;

/// 解析されたノードプロパティ（`&anchor` / `!tag`）
#[derive(Clone, Debug, Default)]
pub(crate) struct NodeProps {
    pub(crate) anchor: Option<String>,
    pub(crate) tag: Option<String>,
    pub(crate) raw_start: usize,
    pub(crate) raw_end: usize,
    pub(crate) has_any: bool,
}

/// スカラー字句解析のスタイル
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScalarStyle {
    Plain,
    SingleQuoted,
    DoubleQuoted,
    LiteralBlock,
    FoldedBlock,
}

/// 字句解析済みスカラー（デコード済み文字列＋入力上の生スパン）
#[derive(Clone, Debug)]
pub(crate) struct LexedScalar {
    pub(crate) value: String,
    pub(crate) style: ScalarStyle,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

fn check_scalar_len(cur: &ScanCursor<'_>, len: usize, max_scalar_bytes: usize) -> YamlResult<()> {
    if len > max_scalar_bytes {
        return Err(cur.err(
            YamlErrorKind::QuotaExceeded,
            format!("スカラー長が max_scalar_bytes ({max_scalar_bytes} バイト) を超過しました"),
        ));
    }
    Ok(())
}

/// アンカー名（`&` の直後）またはエイリアス名（`*` の直後）を読み取ります。
pub(crate) fn parse_anchor_name(cur: &mut ScanCursor<'_>) -> YamlResult<String> {
    let start = cur.pos;
    while let Some(ch) = cur.peek() {
        if is_anchor_char(ch) {
            cur.pos = cur.pos.saturating_add(ch.len_utf8());
            cur.col = cur.col.saturating_add(1);
        } else {
            break;
        }
    }
    let name = cur.slice(start, cur.pos);
    if name.is_empty() {
        return Err(cur.err(
            YamlErrorKind::SyntaxError,
            "アンカーまたはエイリアス名が空です",
        ));
    }
    Ok(String::from(name))
}

/// タグ表記（`!`, `!!str`, `!local`, `!handle!suffix`, `!<verbatim>`）を読み取ります。
pub(crate) fn parse_tag_token(cur: &mut ScanCursor<'_>) -> YamlResult<String> {
    let start = cur.pos;
    if cur.advance_char() != Some('!') {
        return Err(cur.err(
            YamlErrorKind::InvalidTag,
            "タグは '!' で始まる必要があります",
        ));
    }
    if cur.peek() == Some('<') {
        cur.advance_char();
        let inner_start = cur.pos;
        while let Some(ch) = cur.peek() {
            if ch == '>' {
                if cur.pos == inner_start {
                    return Err(cur.err(
                        YamlErrorKind::InvalidTag,
                        "verbatim タグ '!<>' は空にできません",
                    ));
                }
                cur.advance_char();
                return Ok(String::from(cur.slice(start, cur.pos)));
            }
            if matches!(ch, ' ' | '\t' | '\r' | '\n') {
                return Err(cur.err(
                    YamlErrorKind::InvalidTag,
                    "verbatim タグ内に空白または改行を含めることはできません",
                ));
            }
            cur.advance_char();
        }
        return Err(cur.err(
            YamlErrorKind::InvalidTag,
            "verbatim タグの閉じ '>' が見つかりません",
        ));
    }
    while let Some(ch) = cur.peek() {
        if is_tag_char(ch) {
            cur.advance_char();
        } else {
            break;
        }
    }
    Ok(String::from(cur.slice(start, cur.pos)))
}

/// 任意順序で並ぶノードプロパティ（`&anchor`, `!tag` 各最大 1 個）を読み取ります。
pub(crate) fn parse_node_props(cur: &mut ScanCursor<'_>, in_flow: bool) -> YamlResult<NodeProps> {
    let mut props = NodeProps {
        anchor: None,
        tag: None,
        raw_start: cur.pos,
        raw_end: cur.pos,
        has_any: false,
    };
    loop {
        match cur.peek() {
            Some('&') => {
                if props.anchor.is_some() {
                    return Err(cur.err(
                        YamlErrorKind::SyntaxError,
                        "1 つのノードに複数のアンカー '&' は指定できません",
                    ));
                }
                cur.advance_char();
                props.anchor = Some(parse_anchor_name(cur)?);
                props.has_any = true;
                props.raw_end = cur.pos;
            }
            Some('!') => {
                if props.tag.is_some() {
                    return Err(cur.err(
                        YamlErrorKind::InvalidTag,
                        "1 つのノードに複数のタグ '!' は指定できません",
                    ));
                }
                props.tag = Some(parse_tag_token(cur)?);
                props.has_any = true;
                props.raw_end = cur.pos;
            }
            _ => break,
        }
        let saved = cur.clone();
        if in_flow {
            cur.skip_flow_trivia();
        } else {
            cur.skip_inline_ws();
        }
        if !matches!(cur.peek(), Some('&' | '!')) {
            if !in_flow {
                cur.restore(saved);
            }
            break;
        }
    }
    Ok(props)
}

/// シングルクォート `'...'` スカラーを読み取ります（`''` エスケープ・複数行折返し対応）。
pub(crate) fn parse_single_quoted(
    cur: &mut ScanCursor<'_>,
    in_flow: bool,
    min_indent: usize,
    max_scalar_bytes: usize,
) -> YamlResult<LexedScalar> {
    let start = cur.pos;
    if cur.advance_char() != Some('\'') {
        return Err(cur.err(
            YamlErrorKind::SyntaxError,
            "シングルクォート文字列は ''' で始まる必要があります",
        ));
    }
    let mut out = String::new();
    while let Some(ch) = cur.peek() {
        match ch {
            '\'' => {
                cur.advance_char();
                if cur.peek() == Some('\'') {
                    cur.advance_char();
                    out.push('\'');
                    check_scalar_len(cur, out.len(), max_scalar_bytes)?;
                } else {
                    return Ok(LexedScalar {
                        value: out,
                        style: ScalarStyle::SingleQuoted,
                        start,
                        end: cur.pos,
                    });
                }
            }
            '\n' | '\r' => {
                trim_trailing_inline_ws(&mut out);
                let mut empty_lines: usize = 0;
                cur.consume_newline();
                loop {
                    let line_indent = consume_quoted_line_indent(cur, in_flow)?;
                    if matches!(cur.peek(), Some('\n' | '\r')) {
                        empty_lines = empty_lines.saturating_add(1);
                        cur.consume_newline();
                        continue;
                    }
                    if cur.is_eof() {
                        return Err(cur.err(
                            YamlErrorKind::UnexpectedEof,
                            "シングルクォート文字列が閉じられる前に入力が終了しました",
                        ));
                    }
                    if cur.is_doc_marker("---") || cur.is_doc_marker("...") {
                        return Err(cur.err(
                            YamlErrorKind::SyntaxError,
                            "シングルクォート文字列内にドキュメント境界マーカーが現れました",
                        ));
                    }
                    if !in_flow && line_indent < min_indent {
                        return Err(cur.err(
                            YamlErrorKind::InvalidIndentation,
                            "複数行シングルクォート文字列の継続行インデントが不足しています",
                        ));
                    }
                    break;
                }
                if empty_lines == 0 {
                    out.push(' ');
                } else {
                    for _ in 0..empty_lines {
                        out.push('\n');
                    }
                }
                check_scalar_len(cur, out.len(), max_scalar_bytes)?;
            }
            _ => {
                cur.advance_char();
                out.push(ch);
                check_scalar_len(cur, out.len(), max_scalar_bytes)?;
            }
        }
    }
    Err(cur.err(
        YamlErrorKind::UnexpectedEof,
        "シングルクォート文字列の閉じ引用符が見つかりません",
    ))
}

/// ダブルクォート `"..."` スカラーを読み取ります（YAML 1.2.2 全エスケープ・行末 `\` 継続対応）。
pub(crate) fn parse_double_quoted(
    cur: &mut ScanCursor<'_>,
    in_flow: bool,
    min_indent: usize,
    max_scalar_bytes: usize,
) -> YamlResult<LexedScalar> {
    let start = cur.pos;
    if cur.advance_char() != Some('"') {
        return Err(cur.err(
            YamlErrorKind::SyntaxError,
            "ダブルクォート文字列は '\"' で始まる必要があります",
        ));
    }
    let mut out = String::new();
    // 末尾がエスケープで生じた空白文字（改行折返し時のトリムから保護する）
    let mut protected_len: usize = 0;

    while let Some(ch) = cur.peek() {
        match ch {
            '"' => {
                cur.advance_char();
                return Ok(LexedScalar {
                    value: out,
                    style: ScalarStyle::DoubleQuoted,
                    start,
                    end: cur.pos,
                });
            }
            '\\' => {
                cur.advance_char();
                let esc_pos = cur.clone();
                let Some(esc) = cur.peek() else {
                    return Err(cur.err(
                        YamlErrorKind::UnexpectedEof,
                        "エスケープシーケンスが途中で終了しました",
                    ));
                };
                if matches!(esc, '\n' | '\r') {
                    // 行末 '\' 改行継続：改行と次行先頭空白を除去して連結
                    cur.consume_newline();
                    let line_indent = consume_quoted_line_indent(cur, in_flow)?;
                    if !in_flow
                        && line_indent < min_indent
                        && !matches!(cur.peek(), Some('\n' | '\r' | '"'))
                    {
                        return Err(cur.err(
                            YamlErrorKind::InvalidIndentation,
                            "複数行ダブルクォート文字列の継続行インデントが不足しています",
                        ));
                    }
                    protected_len = out.len();
                    continue;
                }
                let mut rest_iter = cur.remaining().char_indices();
                let _ = rest_iter.next();
                let (decoded, _) = decode_double_escape(esc, &mut rest_iter).map_err(|e| {
                    e.with_position_if_absent(esc_pos.line, esc_pos.col, esc_pos.pos)
                })?;
                let consumed_bytes = match rest_iter.next() {
                    Some((next_off, _)) => next_off,
                    None => cur.remaining().len(),
                };
                for _ in 0..cur
                    .slice(cur.pos, cur.pos.saturating_add(consumed_bytes))
                    .chars()
                    .count()
                {
                    cur.advance_char();
                }
                out.push(decoded);
                protected_len = out.len();
                check_scalar_len(cur, out.len(), max_scalar_bytes)?;
            }
            '\n' | '\r' => {
                trim_trailing_inline_ws_after(&mut out, protected_len);
                let mut empty_lines: usize = 0;
                cur.consume_newline();
                loop {
                    let line_indent = consume_quoted_line_indent(cur, in_flow)?;
                    if matches!(cur.peek(), Some('\n' | '\r')) {
                        empty_lines = empty_lines.saturating_add(1);
                        cur.consume_newline();
                        continue;
                    }
                    if cur.is_eof() {
                        return Err(cur.err(
                            YamlErrorKind::UnexpectedEof,
                            "ダブルクォート文字列が閉じられる前に入力が終了しました",
                        ));
                    }
                    if cur.is_doc_marker("---") || cur.is_doc_marker("...") {
                        return Err(cur.err(
                            YamlErrorKind::SyntaxError,
                            "ダブルクォート文字列内にドキュメント境界マーカーが現れました",
                        ));
                    }
                    if !in_flow && line_indent < min_indent {
                        return Err(cur.err(
                            YamlErrorKind::InvalidIndentation,
                            "複数行ダブルクォート文字列の継続行インデントが不足しています",
                        ));
                    }
                    break;
                }
                if empty_lines == 0 {
                    out.push(' ');
                } else {
                    for _ in 0..empty_lines {
                        out.push('\n');
                    }
                }
                protected_len = out.len();
                check_scalar_len(cur, out.len(), max_scalar_bytes)?;
            }
            _ => {
                cur.advance_char();
                out.push(ch);
                check_scalar_len(cur, out.len(), max_scalar_bytes)?;
            }
        }
    }
    Err(cur.err(
        YamlErrorKind::UnexpectedEof,
        "ダブルクォート文字列の閉じ引用符が見つかりません",
    ))
}

fn consume_quoted_line_indent(cur: &mut ScanCursor<'_>, in_flow: bool) -> YamlResult<usize> {
    let mut indent: usize = 0;
    while let Some(ch) = cur.peek() {
        if ch == ' ' {
            cur.pos = cur.pos.saturating_add(1);
            cur.col = cur.col.saturating_add(1);
            indent = indent.saturating_add(1);
        } else if ch == '\t' {
            cur.pos = cur.pos.saturating_add(1);
            cur.col = cur.col.saturating_add(1);
            if in_flow {
                indent = indent.saturating_add(1);
            } else {
                // クォート継続行の空白は許容（スペース数のみ継続インデントに含む）
            }
        } else {
            break;
        }
    }
    Ok(indent)
}

fn trim_trailing_inline_ws(s: &mut String) {
    while let Some(ch) = s.chars().next_back() {
        if is_yaml_ws(ch) {
            let _ = s.pop();
        } else {
            break;
        }
    }
}

fn trim_trailing_inline_ws_after(s: &mut String, min_len: usize) {
    while s.len() > min_len {
        if let Some(ch) = s.chars().next_back() {
            if is_yaml_ws(ch) && s.len().saturating_sub(ch.len_utf8()) >= min_len {
                let _ = s.pop();
                continue;
            }
        }
        break;
    }
}

/// 現在位置が Plain スカラー内の終端コロン（キー・値区切り）かを判定します。
pub(crate) fn is_plain_mapping_colon(cur: &ScanCursor<'_>, in_flow: bool) -> bool {
    if cur.peek() != Some(':') {
        return false;
    }
    match cur.peek_at(1) {
        None => true,
        Some(c) if matches!(c, ' ' | '\t' | '\n' | '\r') => true,
        Some(c) if in_flow && is_flow_indicator(c) => true,
        _ => false,
    }
}

/// Plain スカラーを読み取ります（Block/Flow 文脈別停止条件・複数行折返し・URL 保護対応）。
pub(crate) fn parse_plain_scalar(
    cur: &mut ScanCursor<'_>,
    in_flow: bool,
    allow_multiline: bool,
    min_indent: usize,
    max_scalar_bytes: usize,
) -> YamlResult<LexedScalar> {
    let start = cur.pos;
    let mut out = String::new();
    let mut last_content_end = cur.pos;

    loop {
        let mut line_has_content = false;
        while let Some(ch) = cur.peek() {
            if matches!(ch, '\n' | '\r') {
                break;
            }
            if in_flow && is_flow_indicator(ch) {
                break;
            }
            if ch == ':' && is_plain_mapping_colon(cur, in_flow) {
                break;
            }
            if ch == '#' && cur.is_comment_boundary() {
                break;
            }
            cur.advance_char();
            out.push(ch);
            if !is_yaml_ws(ch) {
                last_content_end = cur.pos;
                line_has_content = true;
            }
            check_scalar_len(cur, out.len(), max_scalar_bytes)?;
        }

        trim_trailing_inline_ws(&mut out);
        if !allow_multiline || (!line_has_content && out.is_empty()) {
            break;
        }

        // 複数行継続判定（空行・コメント行の先読み）
        let before_nl = cur.clone();
        if !cur.consume_newline() {
            break;
        }
        let mut empty_lines: usize = 0;
        let can_continue = loop {
            let line_start = cur.clone();
            let mut indent: usize = 0;
            let mut saw_tab = false;
            while let Some(ch) = cur.peek() {
                if ch == ' ' {
                    cur.pos = cur.pos.saturating_add(1);
                    cur.col = cur.col.saturating_add(1);
                    indent = indent.saturating_add(1);
                } else if ch == '\t' {
                    saw_tab = true;
                    cur.pos = cur.pos.saturating_add(1);
                    cur.col = cur.col.saturating_add(1);
                    indent = indent.saturating_add(1);
                } else {
                    break;
                }
            }
            match cur.peek() {
                None => break false,
                Some('\n' | '\r') => {
                    empty_lines = empty_lines.saturating_add(1);
                    cur.consume_newline();
                    continue;
                }
                Some('#') => {
                    cur.restore(line_start);
                    break false;
                }
                Some(_) => {
                    if cur.is_doc_marker("---") || cur.is_doc_marker("...") {
                        cur.restore(line_start);
                        break false;
                    }
                    if !in_flow && indent < min_indent {
                        cur.restore(line_start);
                        break false;
                    }
                    if !in_flow && saw_tab {
                        // 継続行字下げタブは不正
                        cur.restore(line_start);
                        return Err(cur.err(
                            YamlErrorKind::InvalidTabIndentation,
                            "複数行スカラーの字下げ領域にタブ文字 '\\t' は使用できません",
                        ));
                    }
                    if in_flow && matches!(cur.peek(), Some(',' | ']' | '}')) {
                        cur.restore(line_start);
                        break false;
                    }
                    break true;
                }
            }
        };

        if !can_continue {
            cur.restore(before_nl);
            // 最後の非空白文字の直後へ正確に巻き戻す
            let trimmed_bytes = cur.pos.saturating_sub(last_content_end);
            if trimmed_bytes > 0 {
                let mut rewind = ScanCursor::new(cur.input);
                while rewind.pos < last_content_end {
                    if rewind.advance_char().is_none() {
                        break;
                    }
                }
                cur.restore(rewind);
            }
            break;
        }

        if empty_lines == 0 {
            out.push(' ');
        } else {
            for _ in 0..empty_lines {
                out.push('\n');
            }
        }
        check_scalar_len(cur, out.len(), max_scalar_bytes)?;
    }

    // 末尾空白を除外した最終非空白位置で end を確定
    if cur.pos > last_content_end && !out.is_empty() {
        let mut rewind = ScanCursor::new(cur.input);
        while rewind.pos < last_content_end {
            if rewind.advance_char().is_none() {
                break;
            }
        }
        cur.restore(rewind);
    }

    Ok(LexedScalar {
        value: out,
        style: ScalarStyle::Plain,
        start,
        end: cur.pos,
    })
}
