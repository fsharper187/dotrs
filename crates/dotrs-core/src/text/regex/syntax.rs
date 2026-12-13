use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::char_class::{ascii_shorthand_class, parse_char_class};
use super::escape::{ParsedEscape, err, next_char_at, parse_pattern_escape};
use super::{RegexError, RegexErrorKind, RegexOptions};

/// 括弧・グループの最大ネスト深さ
pub(super) const MAX_AST_DEPTH: usize = 128;

/// アンカー種別
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AnchorKind {
    StartLine,
    EndLine,
    StartText,
    EndText,
    WordBoundary,
    NonWordBoundary,
}

/// 正規表現 AST ノード
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Expr {
    Empty,
    Literal {
        ch: char,
        ignore_case: bool,
    },
    AnyChar {
        allow_newline: bool,
    },
    CharClass {
        ranges: Vec<(char, char)>,
        negated: bool,
        ignore_case: bool,
    },
    Anchor(AnchorKind),
    Concat(Vec<Expr>),
    Alternation(Vec<Expr>),
    Repeat {
        inner: Box<Expr>,
        min: usize,
        max: Option<usize>,
        greedy: bool,
    },
    Capture {
        index: usize,
        name: Option<String>,
        inner: Box<Expr>,
    },
}

/// 構文解析結果
pub(super) struct ParsedPattern {
    pub ast: Expr,
    pub group_names: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LastItem {
    None,
    NonQuantifiable,
    Quantifiable,
    Quantified,
}

/// パターン文字列を解析し、正規化済み AST とグループ名一覧を返します。
pub(super) fn parse(pattern: &str, options: RegexOptions) -> Result<ParsedPattern, RegexError> {
    let mut parser = Parser {
        pattern,
        pos: 0,
        group_names: vec![String::from("0")],
        depth: 0,
    };

    let raw_ast = parser.parse_alternation(options)?;
    if let Some(ch) = parser.peek() {
        let (kind, msg) = if ch == ')' {
            (
                RegexErrorKind::UnmatchedClosingParenthesis,
                "対応する開き括弧 '(' がない閉じ括弧 ')' があります",
            )
        } else {
            (
                RegexErrorKind::UnclosedParenthesis,
                "予期しない文字で構文解析が中断されました",
            )
        };
        return Err(err(kind, parser.pos, msg));
    }

    Ok(ParsedPattern {
        ast: normalize_expr(raw_ast),
        group_names: parser.group_names,
    })
}

struct Parser<'a> {
    pattern: &'a str,
    pos: usize,
    group_names: Vec<String>,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<char> {
        next_char_at(self.pattern, self.pos)
    }

    fn advance(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos = self.pos.saturating_add(ch.len_utf8());
        Some(ch)
    }

    fn skip_trivia(&mut self, flags: RegexOptions) {
        if !flags.contains(RegexOptions::IGNORE_PATTERN_WHITESPACE) {
            return;
        }
        while let Some(ch) = self.peek() {
            if ch.is_whitespace() {
                let _ = self.advance();
            } else if ch == '#' {
                let _ = self.advance();
                while let Some(c) = self.advance() {
                    if c == '\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn parse_alternation(&mut self, mut flags: RegexOptions) -> Result<Expr, RegexError> {
        let mut branches = Vec::new();
        branches.push(self.parse_concat(&mut flags)?);

        while self.peek() == Some('|') {
            let _ = self.advance();
            branches.push(self.parse_concat(&mut flags)?);
        }

        if branches.len() == 1 {
            Ok(branches.pop().unwrap_or(Expr::Empty))
        } else {
            Ok(Expr::Alternation(branches))
        }
    }

    fn parse_concat(&mut self, flags: &mut RegexOptions) -> Result<Expr, RegexError> {
        let mut items: Vec<Expr> = Vec::new();
        let mut last = LastItem::None;

        loop {
            self.skip_trivia(*flags);
            let Some(ch) = self.peek() else {
                break;
            };
            if ch == '|' || ch == ')' {
                break;
            }

            match ch {
                '*' | '+' | '?' | '{' => {
                    let q_pos = self.pos;
                    let (min, max) = self.parse_quantifier_bounds()?;
                    match last {
                        LastItem::Quantified => {
                            return Err(err(
                                RegexErrorKind::InvalidQuantifier,
                                q_pos,
                                "量指定子を連続して指定することはできません",
                            ));
                        }
                        LastItem::None | LastItem::NonQuantifiable => {
                            return Err(err(
                                RegexErrorKind::QuantifierTargetMissing,
                                q_pos,
                                "量指定子の対象となる式が存在しません",
                            ));
                        }
                        LastItem::Quantifiable => {}
                    }

                    self.skip_trivia(*flags);
                    let greedy = if self.peek() == Some('?') {
                        let _ = self.advance();
                        false
                    } else {
                        true
                    };

                    if let Some(target) = items.pop() {
                        items.push(Expr::Repeat {
                            inner: Box::new(target),
                            min,
                            max,
                            greedy,
                        });
                    }
                    last = LastItem::Quantified;
                }
                '(' => {
                    let (expr, quantifiable) = self.parse_group(flags)?;
                    if !matches!(expr, Expr::Empty) || quantifiable {
                        items.push(expr);
                    }
                    last = if quantifiable {
                        LastItem::Quantifiable
                    } else {
                        LastItem::NonQuantifiable
                    };
                }
                '[' => {
                    let (expr, next_pos) = parse_char_class(self.pattern, self.pos, *flags)?;
                    self.pos = next_pos;
                    items.push(expr);
                    last = LastItem::Quantifiable;
                }
                '\\' => {
                    let (parsed, next_pos) = parse_pattern_escape(self.pattern, self.pos, false)?;
                    self.pos = next_pos;
                    match parsed {
                        ParsedEscape::Char(c) => {
                            items.push(Expr::Literal {
                                ch: c,
                                ignore_case: flags.contains(RegexOptions::IGNORE_CASE)
                                    && c.is_ascii_alphabetic(),
                            });
                            last = LastItem::Quantifiable;
                        }
                        ParsedEscape::Shorthand(s) => {
                            items.push(ascii_shorthand_class(s));
                            last = LastItem::Quantifiable;
                        }
                        ParsedEscape::Anchor(kind) => {
                            items.push(Expr::Anchor(kind));
                            last = LastItem::NonQuantifiable;
                        }
                    }
                }
                '.' => {
                    let _ = self.advance();
                    items.push(Expr::AnyChar {
                        allow_newline: flags.contains(RegexOptions::SINGLELINE),
                    });
                    last = LastItem::Quantifiable;
                }
                '^' => {
                    let _ = self.advance();
                    let kind = if flags.contains(RegexOptions::MULTILINE) {
                        AnchorKind::StartLine
                    } else {
                        AnchorKind::StartText
                    };
                    items.push(Expr::Anchor(kind));
                    last = LastItem::NonQuantifiable;
                }
                '$' => {
                    let _ = self.advance();
                    let kind = if flags.contains(RegexOptions::MULTILINE) {
                        AnchorKind::EndLine
                    } else {
                        AnchorKind::EndText
                    };
                    items.push(Expr::Anchor(kind));
                    last = LastItem::NonQuantifiable;
                }
                _ => {
                    let _ = self.advance();
                    items.push(Expr::Literal {
                        ch,
                        ignore_case: flags.contains(RegexOptions::IGNORE_CASE)
                            && ch.is_ascii_alphabetic(),
                    });
                    last = LastItem::Quantifiable;
                }
            }
        }

        match items.len() {
            0 => Ok(Expr::Empty),
            1 => Ok(items.pop().unwrap_or(Expr::Empty)),
            _ => Ok(Expr::Concat(items)),
        }
    }

    fn parse_quantifier_bounds(&mut self) -> Result<(usize, Option<usize>), RegexError> {
        let q_pos = self.pos;
        let Some(first) = self.advance() else {
            return Err(err(
                RegexErrorKind::InvalidQuantifier,
                q_pos,
                "量指定子の解析に失敗しました",
            ));
        };
        match first {
            '*' => Ok((0, None)),
            '+' => Ok((1, None)),
            '?' => Ok((0, Some(1))),
            '{' => {
                let (min, after_min) = self.parse_uint_in_brace(q_pos)?;
                match after_min {
                    '}' => Ok((min, Some(min))),
                    ',' => {
                        if self.peek() == Some('}') {
                            let _ = self.advance();
                            return Ok((min, None));
                        }
                        let (max, after_max) = self.parse_uint_in_brace(q_pos)?;
                        if after_max != '}' {
                            return Err(err(
                                RegexErrorKind::InvalidQuantifier,
                                q_pos,
                                "繰り返し量指定子 {n,m} の構文が不正です",
                            ));
                        }
                        if min > max {
                            return Err(err(
                                RegexErrorKind::InvalidQuantifier,
                                q_pos,
                                "繰り返し量指定子 {min,max} で min が max を超えています",
                            ));
                        }
                        Ok((min, Some(max)))
                    }
                    _ => Err(err(
                        RegexErrorKind::InvalidQuantifier,
                        q_pos,
                        "繰り返し量指定子 {n,m} の構文が不正です",
                    )),
                }
            }
            _ => Err(err(
                RegexErrorKind::InvalidQuantifier,
                q_pos,
                "未対応の量指定子です",
            )),
        }
    }

    fn parse_uint_in_brace(&mut self, q_pos: usize) -> Result<(usize, char), RegexError> {
        let mut val = 0u32;
        let mut has_digits = false;

        while let Some(ch) = self.peek() {
            if let Some(d) = ch.to_digit(10) {
                has_digits = true;
                val = val
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(d))
                    .ok_or_else(|| {
                        err(
                            RegexErrorKind::PatternTooLarge,
                            q_pos,
                            "量指定子の繰り返し回数が大きすぎます",
                        )
                    })?;
                let _ = self.advance();
            } else {
                break;
            }
        }

        if !has_digits {
            return Err(err(
                RegexErrorKind::InvalidQuantifier,
                q_pos,
                "繰り返し量指定子 {n,m} に数値が指定されていません",
            ));
        }
        let Some(delim) = self.advance() else {
            return Err(err(
                RegexErrorKind::InvalidQuantifier,
                q_pos,
                "繰り返し量指定子 {n,m} が閉じられていません",
            ));
        };
        Ok((val as usize, delim))
    }

    fn parse_group(
        &mut self,
        current_flags: &mut RegexOptions,
    ) -> Result<(Expr, bool), RegexError> {
        let start_pos = self.pos;
        if self.depth >= MAX_AST_DEPTH {
            return Err(err(
                RegexErrorKind::NestingTooDeep,
                start_pos,
                "括弧のネスト深さが上限 (128) を超えています",
            ));
        }
        let _ = self.advance();

        if self.peek() != Some('?') {
            let cap_index = if current_flags.contains(RegexOptions::EXPLICIT_CAPTURE) {
                None
            } else {
                let idx = self.group_names.len();
                self.group_names.push(format!("{idx}"));
                Some(idx)
            };
            let inner = self.parse_group_body(*current_flags, start_pos)?;
            let expr = match cap_index {
                Some(index) => Expr::Capture {
                    index,
                    name: None,
                    inner: Box::new(inner),
                },
                None => inner,
            };
            return Ok((expr, true));
        }

        let _ = self.advance();
        let Some(kind_ch) = self.peek() else {
            return Err(err(
                RegexErrorKind::UnclosedParenthesis,
                start_pos,
                "グループ '(?' が閉じられていません",
            ));
        };

        match kind_ch {
            ':' => {
                let _ = self.advance();
                Ok((self.parse_group_body(*current_flags, start_pos)?, true))
            }
            '<' => {
                let _ = self.advance();
                if matches!(self.peek(), Some('=' | '!')) {
                    return Err(err(
                        RegexErrorKind::UnsupportedFeature,
                        start_pos,
                        "後読みアサーション (?<=...) / (?<!...) は非対応です",
                    ));
                }
                let name = self.parse_group_name(start_pos)?;
                let cap_index = self.group_names.len();
                self.group_names.push(name.clone());
                let inner = self.parse_group_body(*current_flags, start_pos)?;
                Ok((
                    Expr::Capture {
                        index: cap_index,
                        name: Some(name),
                        inner: Box::new(inner),
                    },
                    true,
                ))
            }
            '=' | '!' => Err(err(
                RegexErrorKind::UnsupportedFeature,
                start_pos,
                "先読みアサーション (?=...) / (?!...) は非対応です",
            )),
            '>' => Err(err(
                RegexErrorKind::UnsupportedFeature,
                start_pos,
                "アトミックグループ (?>...) は非対応です",
            )),
            'i' | 'm' | 's' | 'x' | 'n' | '-' => self.parse_inline_flags(current_flags, start_pos),
            _ => Err(err(
                RegexErrorKind::UnsupportedFeature,
                start_pos,
                "未対応の拡張グループ構文です",
            )),
        }
    }

    fn parse_group_body(
        &mut self,
        inner_flags: RegexOptions,
        open_pos: usize,
    ) -> Result<Expr, RegexError> {
        self.depth += 1;
        let res = self.parse_alternation(inner_flags);
        self.depth -= 1;
        let inner = res?;
        if self.peek() != Some(')') {
            return Err(err(
                RegexErrorKind::UnclosedParenthesis,
                open_pos,
                "開き括弧 '(' に対応する閉じ括弧 ')' がありません",
            ));
        }
        let _ = self.advance();
        Ok(inner)
    }

    fn parse_group_name(&mut self, open_pos: usize) -> Result<String, RegexError> {
        let mut name = String::new();
        let mut closed = false;
        while let Some(ch) = self.advance() {
            if ch == '>' {
                closed = true;
                break;
            }
            name.push(ch);
        }
        if !closed {
            return Err(err(
                RegexErrorKind::InvalidGroupName,
                open_pos,
                "名前付きグループ (?<name>...) の '>' が閉じられていません",
            ));
        }
        if name.is_empty() {
            return Err(err(
                RegexErrorKind::EmptyGroupName,
                open_pos,
                "名前付きグループのグループ名が空です",
            ));
        }
        let mut chars = name.chars();
        let valid_head = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
        let valid_tail = chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid_head || !valid_tail {
            return Err(err(
                RegexErrorKind::InvalidGroupName,
                open_pos,
                "グループ名には英字・数字・'_' のみ使用でき、数字から始めることはできません",
            ));
        }
        if self
            .group_names
            .iter()
            .skip(1)
            .any(|existing| existing == &name)
        {
            return Err(err(
                RegexErrorKind::DuplicateGroupName,
                open_pos,
                "同じ名前のキャプチャグループが重複しています",
            ));
        }
        Ok(name)
    }

    fn parse_inline_flags(
        &mut self,
        current_flags: &mut RegexOptions,
        open_pos: usize,
    ) -> Result<(Expr, bool), RegexError> {
        let mut add = RegexOptions::NONE;
        let mut rem = RegexOptions::NONE;
        let mut seen_minus = false;
        let mut has_any = false;

        loop {
            let Some(ch) = self.advance() else {
                return Err(err(
                    RegexErrorKind::UnclosedParenthesis,
                    open_pos,
                    "インラインフラググループが閉じられていません",
                ));
            };
            match ch {
                ':' => {
                    if !has_any {
                        return Err(err(
                            RegexErrorKind::UnsupportedFeature,
                            open_pos,
                            "インラインフラグの指定が空です",
                        ));
                    }
                    let scoped = current_flags.union(add).without(rem);
                    return Ok((self.parse_group_body(scoped, open_pos)?, true));
                }
                ')' => {
                    if !has_any {
                        return Err(err(
                            RegexErrorKind::UnsupportedFeature,
                            open_pos,
                            "インラインフラグの指定が空です",
                        ));
                    }
                    *current_flags = current_flags.union(add).without(rem);
                    return Ok((Expr::Empty, false));
                }
                '-' => {
                    if seen_minus {
                        return Err(err(
                            RegexErrorKind::UnsupportedFeature,
                            open_pos,
                            "インラインフラグ内の '-' が重複しています",
                        ));
                    }
                    seen_minus = true;
                }
                'i' | 'm' | 's' | 'x' | 'n' => {
                    let flag = match ch {
                        'i' => RegexOptions::IGNORE_CASE,
                        'm' => RegexOptions::MULTILINE,
                        's' => RegexOptions::SINGLELINE,
                        'x' => RegexOptions::IGNORE_PATTERN_WHITESPACE,
                        _ => RegexOptions::EXPLICIT_CAPTURE,
                    };
                    if seen_minus {
                        rem = rem.union(flag);
                    } else {
                        add = add.union(flag);
                    }
                    has_any = true;
                }
                _ => {
                    return Err(err(
                        RegexErrorKind::UnsupportedFeature,
                        open_pos,
                        "未対応のインラインフラグが指定されました",
                    ));
                }
            }
        }
    }
}

fn normalize_expr(expr: Expr) -> Expr {
    match expr {
        Expr::Empty => Expr::Empty,
        Expr::Literal { ch, ignore_case } => Expr::Literal {
            ch,
            ignore_case: ignore_case && ch.is_ascii_alphabetic(),
        },
        Expr::AnyChar { allow_newline } => Expr::AnyChar { allow_newline },
        Expr::CharClass {
            mut ranges,
            negated,
            ignore_case,
        } => {
            ranges.sort_unstable_by_key(|&(start, _)| start);
            let mut merged: Vec<(char, char)> = Vec::with_capacity(ranges.len());
            for (start, end) in ranges {
                if let Some((_, prev_end)) = merged.last_mut()
                    && (start as u32) <= (*prev_end as u32).saturating_add(1)
                {
                    if end > *prev_end {
                        *prev_end = end;
                    }
                    continue;
                }
                merged.push((start, end));
            }
            let has_ascii_alpha = merged
                .iter()
                .any(|&(s, e)| (s <= 'Z' && e >= 'A') || (s <= 'z' && e >= 'a'));
            Expr::CharClass {
                ranges: merged,
                negated,
                ignore_case: ignore_case && has_ascii_alpha,
            }
        }
        Expr::Anchor(kind) => match kind {
            AnchorKind::StartLine
            | AnchorKind::EndLine
            | AnchorKind::StartText
            | AnchorKind::EndText
            | AnchorKind::WordBoundary
            | AnchorKind::NonWordBoundary => Expr::Anchor(kind),
        },
        Expr::Concat(items) => {
            let mut flat = Vec::with_capacity(items.len());
            for item in items {
                match normalize_expr(item) {
                    Expr::Empty => {}
                    Expr::Concat(nested) => flat.extend(nested),
                    other => flat.push(other),
                }
            }
            match flat.len() {
                0 => Expr::Empty,
                1 => flat.pop().unwrap_or(Expr::Empty),
                _ => Expr::Concat(flat),
            }
        }
        Expr::Alternation(branches) => {
            let mut norm: Vec<Expr> = branches.into_iter().map(normalize_expr).collect();
            if norm.len() == 1 {
                norm.pop().unwrap_or(Expr::Empty)
            } else {
                Expr::Alternation(norm)
            }
        }
        Expr::Repeat {
            inner,
            min,
            max,
            greedy,
        } => Expr::Repeat {
            inner: Box::new(normalize_expr(*inner)),
            min,
            max,
            greedy,
        },
        Expr::Capture { index, name, inner } => Expr::Capture {
            index,
            name,
            inner: Box::new(normalize_expr(*inner)),
        },
    }
}
