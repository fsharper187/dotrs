use alloc::vec;
use alloc::vec::Vec;

use super::escape::{ParsedEscape, err, next_char_at, parse_pattern_escape};
use super::syntax::Expr;
use super::{RegexError, RegexErrorKind, RegexOptions};

enum ClassAtom {
    Char(char),
    Shorthand(char),
}

/// クラス外の省略形文字クラス (`\d`, `\w`, `\s` 等) を `Expr::CharClass` として構築します。
pub(super) fn ascii_shorthand_class(kind: char) -> Expr {
    let (ranges, negated) = match kind {
        'd' => (vec![('0', '9')], false),
        'D' => (vec![('0', '9')], true),
        'w' => (vec![('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')], false),
        'W' => (vec![('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')], true),
        's' => (vec![('\t', '\r'), (' ', ' ')], false),
        _ => (vec![('\t', '\r'), (' ', ' ')], true),
    };
    Expr::CharClass {
        ranges,
        negated,
        ignore_case: false,
    }
}

/// `[...]` 文字クラスを解析し、更新後のバイト位置と `Expr::CharClass` を返します。
pub(super) fn parse_char_class(
    pattern: &str,
    open_pos: usize,
    flags: RegexOptions,
) -> Result<(Expr, usize), RegexError> {
    let mut pos = open_pos.saturating_add(1);
    let negated = if next_char_at(pattern, pos) == Some('^') {
        pos = pos.saturating_add(1);
        true
    } else {
        false
    };

    let mut ranges: Vec<(char, char)> = Vec::new();
    let mut first_item = true;

    loop {
        let Some(ch) = next_char_at(pattern, pos) else {
            return Err(err(
                RegexErrorKind::UnclosedCharClass,
                open_pos,
                "文字クラス '[...]' が閉じられていません",
            ));
        };
        if ch == ']' && !first_item {
            pos = pos.saturating_add(1);
            break;
        }
        first_item = false;

        let atom_pos = pos;
        let (first_atom, next_pos) = parse_class_atom(pattern, pos)?;
        pos = next_pos;

        if next_char_at(pattern, pos) == Some('-') {
            let after_dash = pos.saturating_add(1);
            match next_char_at(pattern, after_dash) {
                None => {
                    return Err(err(
                        RegexErrorKind::UnclosedCharClass,
                        open_pos,
                        "文字クラス '[...]' が閉じられていません",
                    ));
                }
                Some(']') => {
                    push_class_atom(&mut ranges, first_atom);
                    pos = after_dash;
                    ranges.push(('-', '-'));
                    continue;
                }
                Some(_) => {
                    pos = after_dash;
                    let (end_atom, end_next_pos) = parse_class_atom(pattern, pos)?;
                    pos = end_next_pos;
                    match (first_atom, end_atom) {
                        (ClassAtom::Char(start), ClassAtom::Char(end)) => {
                            if start > end {
                                return Err(err(
                                    RegexErrorKind::InvalidCharRange,
                                    atom_pos,
                                    "文字クラス範囲 [start-end] で開始文字が終了文字より大きくなっています",
                                ));
                            }
                            ranges.push((start, end));
                        }
                        _ => {
                            return Err(err(
                                RegexErrorKind::InvalidCharRange,
                                atom_pos,
                                "省略形クラスを文字クラス範囲の端点に使用することはできません",
                            ));
                        }
                    }
                    continue;
                }
            }
        }

        push_class_atom(&mut ranges, first_atom);
    }

    Ok((
        Expr::CharClass {
            ranges,
            negated,
            ignore_case: flags.contains(RegexOptions::IGNORE_CASE),
        },
        pos,
    ))
}

fn parse_class_atom(pattern: &str, pos: usize) -> Result<(ClassAtom, usize), RegexError> {
    let Some(ch) = next_char_at(pattern, pos) else {
        return Err(err(
            RegexErrorKind::UnclosedCharClass,
            pos,
            "文字クラス '[...]' が閉じられていません",
        ));
    };
    if ch != '\\' {
        return Ok((ClassAtom::Char(ch), pos.saturating_add(ch.len_utf8())));
    }
    let (parsed, next_pos) = parse_pattern_escape(pattern, pos, true)?;
    match parsed {
        ParsedEscape::Char(c) => Ok((ClassAtom::Char(c), next_pos)),
        ParsedEscape::Shorthand(s) => Ok((ClassAtom::Shorthand(s), next_pos)),
        ParsedEscape::Anchor(_) => Err(err(
            RegexErrorKind::InvalidEscape,
            pos,
            "文字クラス内でアンカーエスケープは使用できません",
        )),
    }
}

fn push_class_atom(out: &mut Vec<(char, char)>, atom: ClassAtom) {
    const D_NEG: [(char, char); 3] = [('\0', '/'), (':', '\u{D7FF}'), ('\u{E000}', '\u{10FFFF}')];
    const W_POS: [(char, char); 4] = [('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')];
    const W_NEG: [(char, char); 6] = [
        ('\0', '/'),
        (':', '@'),
        ('[', '^'),
        ('`', '`'),
        ('{', '\u{D7FF}'),
        ('\u{E000}', '\u{10FFFF}'),
    ];
    const S_NEG: [(char, char); 4] = [
        ('\0', '\x08'),
        ('\x0e', '\x1f'),
        ('!', '\u{D7FF}'),
        ('\u{E000}', '\u{10FFFF}'),
    ];
    match atom {
        ClassAtom::Char(ch) => out.push((ch, ch)),
        ClassAtom::Shorthand('d') => out.push(('0', '9')),
        ClassAtom::Shorthand('D') => out.extend_from_slice(&D_NEG),
        ClassAtom::Shorthand('w') => out.extend_from_slice(&W_POS),
        ClassAtom::Shorthand('W') => out.extend_from_slice(&W_NEG),
        ClassAtom::Shorthand('s') => out.extend_from_slice(&[('\t', '\r'), (' ', ' ')]),
        ClassAtom::Shorthand(_) => out.extend_from_slice(&S_NEG),
    }
}
