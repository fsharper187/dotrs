use alloc::boxed::Box;
use alloc::vec::Vec;

use super::syntax::{AnchorKind, Expr};
use crate::buffers::ByteSet;

/// 固定プレフィックス抽出の最大バイト長
const MAX_LITERAL_LEN: usize = 32;
/// 先頭バイト集合プリフィルタを採用する候補バイト数上限
const MAX_START_BYTES: usize = 64;

/// 高速候補シーク用の先頭プリフィルタ
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Prefilter {
    /// `\A` または非 MULTILINE の先頭 `^` によりオフセット 0 以外ではマッチ不能
    AnchoredStart,
    /// マッチ先頭に必ず現れる固定 UTF-8 バイト列（2 バイト以上・大小区別あり）
    Literal(Box<[u8]>),
    /// 先頭文字の UTF-8 第 1 バイト候補集合（`ByteSet` でスキップ可能）
    StartBytes(ByteSet),
    /// 任意文字開始・先読み最適化不可
    None,
}

impl Prefilter {
    /// `haystack[from..]` から次のマッチ候補開始バイト位置（UTF-8 文字開始境界）を返します。
    pub(super) fn find_candidate(&self, haystack: &[u8], from: usize) -> Option<usize> {
        if from > haystack.len() {
            return None;
        }

        match self {
            Self::AnchoredStart => {
                if from == 0 {
                    Some(0)
                } else {
                    None
                }
            }
            Self::Literal(needle) => find_literal_candidate(needle, haystack, from),
            Self::StartBytes(set) => find_byteset_candidate(set, haystack, from),
            Self::None => Some(align_to_utf8_boundary(haystack, from)),
        }
    }
}

/// AST の必須先頭要素を解析し、最適な `Prefilter` を抽出します。
pub(super) fn extract(ast: &Expr) -> Prefilter {
    if is_anchored_start(ast) {
        return Prefilter::AnchoredStart;
    }

    let mut literal = Vec::new();
    let _ = extract_leading_literal(ast, &mut literal);
    if literal.len() >= 2 {
        return Prefilter::Literal(literal.into_boxed_slice());
    }

    if let StartSet::Required(set) = extract_start_set(ast)
        && !set.is_empty()
        && count_bytes(&set) <= MAX_START_BYTES
    {
        return Prefilter::StartBytes(set);
    }

    Prefilter::None
}

fn is_anchored_start(expr: &Expr) -> bool {
    match expr {
        Expr::Anchor(AnchorKind::StartText) => true,
        Expr::Capture { inner, .. } => is_anchored_start(inner),
        Expr::Repeat { inner, min, .. } if *min >= 1 => is_anchored_start(inner),
        Expr::Alternation(branches) => !branches.is_empty() && branches.iter().all(is_anchored_start),
        Expr::Concat(items) => {
            for item in items {
                if is_anchored_start(item) {
                    return true;
                }
                if !is_zero_width_prefix(item) {
                    return false;
                }
            }
            false
        }
        _ => false,
    }
}

fn is_zero_width_prefix(expr: &Expr) -> bool {
    match expr {
        Expr::Empty | Expr::Anchor(_) => true,
        Expr::Capture { inner, .. } => is_zero_width_prefix(inner),
        Expr::Concat(items) => items.iter().all(is_zero_width_prefix),
        Expr::Repeat {
            inner,
            min,
            max,
            ..
        } => (*min == 0 && *max == Some(0)) || is_zero_width_prefix(inner),
        _ => false,
    }
}

fn extract_leading_literal(expr: &Expr, out: &mut Vec<u8>) -> bool {
    match expr {
        Expr::Empty | Expr::Anchor(_) => true,
        Expr::Capture { inner, .. } => extract_leading_literal(inner, out),
        Expr::Literal {
            ch,
            ignore_case: false,
        } => {
            let mut tmp = [0u8; 4];
            let encoded = ch.encode_utf8(&mut tmp).as_bytes();
            if out.len().saturating_add(encoded.len()) > MAX_LITERAL_LEN {
                return false;
            }
            out.extend_from_slice(encoded);
            true
        }
        Expr::Concat(items) => {
            for item in items {
                if !extract_leading_literal(item, out) {
                    return false;
                }
            }
            true
        }
        Expr::Repeat {
            inner, min, max, ..
        } => {
            if *min == 0 {
                return false;
            }
            for _ in 0..*min {
                let before = out.len();
                if !extract_leading_literal(inner, out) {
                    return false;
                }
                if out.len() == before {
                    break;
                }
            }
            *max == Some(*min)
        }
        _ => false,
    }
}

enum StartSet {
    Nullable(ByteSet),
    Required(ByteSet),
    Unknown,
}

fn extract_start_set(expr: &Expr) -> StartSet {
    match expr {
        Expr::Empty | Expr::Anchor(_) => StartSet::Nullable(ByteSet::EMPTY),
        Expr::Capture { inner, .. } => extract_start_set(inner),
        Expr::Literal { ch, ignore_case } => {
            let mut set = ByteSet::EMPTY;
            if *ignore_case && ch.is_ascii_alphabetic() {
                let lower = (*ch as u8).to_ascii_lowercase();
                let upper = (*ch as u8).to_ascii_uppercase();
                set = set.insert(lower).insert(upper);
            } else {
                let mut tmp = [0u8; 4];
                if let Some(&first) = ch.encode_utf8(&mut tmp).as_bytes().first() {
                    set = set.insert(first);
                }
            }
            StartSet::Required(set)
        }
        Expr::CharClass {
            ranges,
            negated,
            ignore_case,
        } => {
            if *negated || ranges.is_empty() {
                return StartSet::Unknown;
            }
            let mut set = ByteSet::EMPTY;
            for &(start, end) in ranges {
                add_utf8_lead_bytes(&mut set, start, end);
                if count_bytes(&set) > MAX_START_BYTES {
                    return StartSet::Unknown;
                }
            }
            if *ignore_case {
                add_ascii_case_closure(&mut set);
                if count_bytes(&set) > MAX_START_BYTES {
                    return StartSet::Unknown;
                }
            }
            StartSet::Required(set)
        }
        Expr::Repeat {
            inner, min, max, ..
        } => {
            if *min == 0 && *max == Some(0) {
                return StartSet::Nullable(ByteSet::EMPTY);
            }
            if *min == 0 {
                match extract_start_set(inner) {
                    StartSet::Nullable(s) | StartSet::Required(s) => StartSet::Nullable(s),
                    StartSet::Unknown => StartSet::Unknown,
                }
            } else {
                extract_start_set(inner)
            }
        }
        Expr::Concat(items) => {
            let mut acc = ByteSet::EMPTY;
            for item in items {
                match extract_start_set(item) {
                    StartSet::Nullable(s) => {
                        acc = acc.union(s);
                        if count_bytes(&acc) > MAX_START_BYTES {
                            return StartSet::Unknown;
                        }
                    }
                    StartSet::Required(s) => {
                        let total = acc.union(s);
                        if count_bytes(&total) > MAX_START_BYTES {
                            return StartSet::Unknown;
                        }
                        return StartSet::Required(total);
                    }
                    StartSet::Unknown => return StartSet::Unknown,
                }
            }
            StartSet::Nullable(acc)
        }
        Expr::Alternation(branches) => {
            if branches.is_empty() {
                return StartSet::Nullable(ByteSet::EMPTY);
            }
            let mut total = ByteSet::EMPTY;
            let mut any_nullable = false;
            for branch in branches {
                match extract_start_set(branch) {
                    StartSet::Nullable(s) => {
                        any_nullable = true;
                        total = total.union(s);
                    }
                    StartSet::Required(s) => {
                        total = total.union(s);
                    }
                    StartSet::Unknown => return StartSet::Unknown,
                }
                if count_bytes(&total) > MAX_START_BYTES {
                    return StartSet::Unknown;
                }
            }
            if any_nullable {
                StartSet::Nullable(total)
            } else {
                StartSet::Required(total)
            }
        }
        Expr::AnyChar { .. } => StartSet::Unknown,
    }
}

fn add_utf8_lead_bytes(set: &mut ByteSet, start: char, end: char) {
    let s = start as u32;
    let e = end as u32;
    if s > e {
        return;
    }

    const BUCKETS: [(u32, u32, u32, u8); 4] = [
        (0x0000, 0x007F, 0, 0x00),
        (0x0080, 0x07FF, 6, 0xC0),
        (0x0800, 0xFFFF, 12, 0xE0),
        (0x1_0000, 0x10_FFFF, 18, 0xF0),
    ];

    for (b_min, b_max, shift, prefix) in BUCKETS {
        let lo = s.max(b_min);
        let hi = e.min(b_max);
        if lo <= hi {
            let lead_lo = prefix | ((lo >> shift) as u8);
            let lead_hi = prefix | ((hi >> shift) as u8);
            *set = set.union(ByteSet::from_range(lead_lo, lead_hi));
        }
    }
}

fn add_ascii_case_closure(set: &mut ByteSet) {
    for b in b'A'..=b'Z' {
        if set.contains(b) {
            *set = set.insert(b.to_ascii_lowercase());
        }
    }
    for b in b'a'..=b'z' {
        if set.contains(b) {
            *set = set.insert(b.to_ascii_uppercase());
        }
    }
}

fn count_bytes(set: &ByteSet) -> usize {
    let mut count = 0usize;
    for b in 0u8..=u8::MAX {
        if set.contains(b) {
            count += 1;
        }
    }
    count
}

fn is_utf8_boundary(haystack: &[u8], idx: usize) -> bool {
    if idx == haystack.len() {
        return true;
    }
    match haystack.get(idx) {
        Some(&b) => (b & 0xC0) != 0x80,
        None => false,
    }
}

fn align_to_utf8_boundary(haystack: &[u8], from: usize) -> usize {
    let mut cur = from;
    while let Some(&b) = haystack.get(cur) {
        if (b & 0xC0) != 0x80 {
            break;
        }
        cur = cur.saturating_add(1);
    }
    cur
}

fn find_literal_candidate(needle: &[u8], haystack: &[u8], from: usize) -> Option<usize> {
    let Some((&first_byte, rest)) = needle.split_first() else {
        return Some(align_to_utf8_boundary(haystack, from));
    };
    let max_start = haystack.len().checked_sub(needle.len())?;
    let mut cur = from;

    while cur <= max_start {
        let search_slice = haystack.get(cur..=max_start)?;
        let rel = search_slice.iter().position(|&b| b == first_byte)?;
        let cand = cur.saturating_add(rel);
        let tail_start = cand.saturating_add(1);
        let tail_end = cand.saturating_add(needle.len());
        if haystack.get(tail_start..tail_end) == Some(rest) && is_utf8_boundary(haystack, cand) {
            return Some(cand);
        }
        cur = cand.saturating_add(1);
    }

    None
}

fn find_byteset_candidate(set: &ByteSet, haystack: &[u8], from: usize) -> Option<usize> {
    let mut cur = from;
    while cur < haystack.len() {
        let slice = haystack.get(cur..)?;
        let rel = set.index_of_any(slice)?;
        let cand = cur.saturating_add(rel);
        if is_utf8_boundary(haystack, cand) {
            return Some(cand);
        }
        cur = cand.saturating_add(1);
    }
    None
}
