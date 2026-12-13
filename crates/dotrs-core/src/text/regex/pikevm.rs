use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::iter::FusedIterator;

use dotrs_pal::Mutex;

use super::compiler::{Inst, NfaProgram};
use super::prefilter::Prefilter;
use super::syntax::AnchorKind;
use super::{Group, Regex, RegexMatch, ValueMatch};

/// スレッドごとのスクラッチ領域をキャッシュするプール上限
pub(super) const MAX_POOL_SIZE: usize = 8;

/// 非再帰 ε 閉包展開用スタックフレーム
#[derive(Clone, Copy)]
enum EpsFrame {
    Explore(u32),
    RestoreSlot { slot: usize, old_val: Option<usize> },
}

/// PikeVM 実行用の再利用可能な一時バッファ群
#[derive(Default)]
pub(super) struct PikeVmScratch {
    curr_pcs: Vec<u32>,
    next_pcs: Vec<u32>,
    curr_slots: Vec<Option<usize>>,
    next_slots: Vec<Option<usize>>,
    work_slots: Vec<Option<usize>>,
    best_slots: Vec<Option<usize>>,
    eps_stack: Vec<EpsFrame>,
    visited_gen: Vec<u32>,
    gen_counter: u32,
}

impl PikeVmScratch {
    fn next_gen(&mut self, inst_len: usize) -> u32 {
        if self.visited_gen.len() < inst_len {
            self.visited_gen.resize(inst_len, 0);
        }
        if self.gen_counter == u32::MAX {
            self.visited_gen.fill(0);
            self.gen_counter = 1;
        } else {
            self.gen_counter += 1;
        }
        self.gen_counter
    }
}

/// 借用した `PikeVmScratch` を `Drop` 時に `Mutex` プールへ自動返却する RAII ガード
pub(super) struct ScratchGuard<'r> {
    pool: &'r Mutex<Vec<PikeVmScratch>>,
    scratch: PikeVmScratch,
}

impl<'r> ScratchGuard<'r> {
    pub(super) fn acquire(pool: &'r Mutex<Vec<PikeVmScratch>>) -> Self {
        let scratch = {
            let mut guard = pool.lock();
            match guard.pop() {
                Some(s) => s,
                None => PikeVmScratch::default(),
            }
        };
        Self { pool, scratch }
    }
}

impl Drop for ScratchGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.pool.lock();
        if guard.len() < MAX_POOL_SIZE {
            guard.push(core::mem::take(&mut self.scratch));
        }
    }
}

/// 指定位置に任意の一致が存在するかを高速判定します。
pub(super) fn is_match_at(
    program: &NfaProgram,
    prefilter: &Prefilter,
    pool: &Mutex<Vec<PikeVmScratch>>,
    input: &str,
    search_start: usize,
) -> bool {
    let mut guard = ScratchGuard::acquire(pool);
    search_slots(
        program,
        prefilter,
        &mut guard.scratch,
        input,
        search_start,
        false,
        true,
    )
}

/// 最初の一致とその全キャプチャグループを取得します。
pub(super) fn find_first_match<'t>(regex: &Regex, input: &'t str) -> Option<RegexMatch<'t>> {
    let mut guard = ScratchGuard::acquire(&regex.pool);
    if !search_slots(
        &regex.program,
        &regex.prefilter,
        &mut guard.scratch,
        input,
        0,
        true,
        false,
    ) {
        return None;
    }
    build_regex_match(regex, input, &guard.scratch.best_slots)
}

/// `Regex::enumerate_matches` が返す軽量一致イテレータ
pub struct ValueMatches<'r, 't> {
    regex: &'r Regex,
    input: &'t str,
    guard: ScratchGuard<'r>,
    search_pos: usize,
    done: bool,
}

impl<'r, 't> ValueMatches<'r, 't> {
    pub(super) fn new(regex: &'r Regex, input: &'t str) -> Self {
        Self {
            regex,
            input,
            guard: ScratchGuard::acquire(&regex.pool),
            search_pos: 0,
            done: false,
        }
    }
}

impl<'t> Iterator for ValueMatches<'_, 't> {
    type Item = ValueMatch<'t>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if !search_slots(
            &self.regex.program,
            &self.regex.prefilter,
            &mut self.guard.scratch,
            self.input,
            self.search_pos,
            false,
            false,
        ) {
            self.done = true;
            return None;
        }

        let start = self.guard.scratch.best_slots.first().copied().flatten();
        let end = self.guard.scratch.best_slots.get(1).copied().flatten();
        let (Some(start), Some(end)) = (start, end) else {
            self.done = true;
            return None;
        };
        let Some(text) = self.input.get(start..end) else {
            self.done = true;
            return None;
        };

        advance_search_pos(self.input, start, end, &mut self.search_pos, &mut self.done);

        Some(ValueMatch {
            index: start,
            length: end.saturating_sub(start),
            text,
        })
    }
}

impl FusedIterator for ValueMatches<'_, '_> {}

impl fmt::Debug for ValueMatches<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValueMatches")
            .field("search_pos", &self.search_pos)
            .field("done", &self.done)
            .finish()
    }
}

/// `Regex::matches` が返す全キャプチャ付き一致イテレータ
pub struct RegexMatches<'r, 't> {
    regex: &'r Regex,
    input: &'t str,
    guard: ScratchGuard<'r>,
    search_pos: usize,
    done: bool,
}

impl<'r, 't> RegexMatches<'r, 't> {
    pub(super) fn new(regex: &'r Regex, input: &'t str) -> Self {
        Self {
            regex,
            input,
            guard: ScratchGuard::acquire(&regex.pool),
            search_pos: 0,
            done: false,
        }
    }
}

impl<'t> Iterator for RegexMatches<'_, 't> {
    type Item = RegexMatch<'t>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        if !search_slots(
            &self.regex.program,
            &self.regex.prefilter,
            &mut self.guard.scratch,
            self.input,
            self.search_pos,
            true,
            false,
        ) {
            self.done = true;
            return None;
        }

        let matched = build_regex_match(self.regex, self.input, &self.guard.scratch.best_slots);
        let Some(ref m) = matched else {
            self.done = true;
            return None;
        };

        advance_search_pos(
            self.input,
            m.index(),
            m.end(),
            &mut self.search_pos,
            &mut self.done,
        );

        matched
    }
}

impl FusedIterator for RegexMatches<'_, '_> {}

impl fmt::Debug for RegexMatches<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegexMatches")
            .field("search_pos", &self.search_pos)
            .field("done", &self.done)
            .finish()
    }
}

fn advance_search_pos(
    input: &str,
    start: usize,
    end: usize,
    search_pos: &mut usize,
    done: &mut bool,
) {
    if start == end {
        if let Some(ch) = input.get(end..).and_then(|s| s.chars().next()) {
            *search_pos = end.saturating_add(ch.len_utf8());
        } else {
            *done = true;
        }
    } else {
        *search_pos = end;
    }
}

fn build_regex_match<'t>(
    regex: &Regex,
    input: &'t str,
    slots: &[Option<usize>],
) -> Option<RegexMatch<'t>> {
    let capture_count = regex.program.capture_count;
    let mut groups = Vec::with_capacity(capture_count);

    for idx in 0..capture_count {
        let name = match regex.group_name_arcs.get(idx) {
            Some(arc) => Arc::clone(arc),
            None => Arc::from(""),
        };
        let start_opt = slots.get(idx.saturating_mul(2)).copied().flatten();
        let end_opt = slots
            .get(idx.saturating_mul(2).saturating_add(1))
            .copied()
            .flatten();

        let group = match (start_opt, end_opt) {
            (Some(s), Some(e)) => match input.get(s..e) {
                Some(slice) => Group {
                    success: true,
                    index: s,
                    length: e.saturating_sub(s),
                    value: slice,
                    name,
                },
                None => Group {
                    success: false,
                    index: 0,
                    length: 0,
                    value: "",
                    name,
                },
            },
            _ => Group {
                success: false,
                index: 0,
                length: 0,
                value: "",
                name,
            },
        };
        groups.push(group);
    }

    if !groups.first().is_some_and(Group::success) {
        return None;
    }

    Some(RegexMatch {
        groups,
        group_names: Arc::clone(&regex.group_names),
    })
}

fn search_slots(
    program: &NfaProgram,
    prefilter: &Prefilter,
    scratch: &mut PikeVmScratch,
    input: &str,
    search_start: usize,
    capture_all: bool,
    earliest_only: bool,
) -> bool {
    if search_start > input.len() {
        return false;
    }

    let bytes = input.as_bytes();
    let Some(mut pos) = prefilter.find_candidate(bytes, search_start) else {
        return false;
    };

    let num_slots = if earliest_only {
        0
    } else if capture_all {
        program.capture_count.saturating_mul(2)
    } else {
        2
    };

    scratch.curr_pcs.clear();
    scratch.next_pcs.clear();
    scratch.curr_slots.clear();
    scratch.next_slots.clear();
    scratch.work_slots.clear();
    scratch.work_slots.resize(num_slots, None);
    scratch.best_slots.clear();
    scratch.best_slots.resize(num_slots, None);

    let inst_len = program.insts.len();
    let mut gen_at_pos = scratch.next_gen(inst_len);
    let mut best_matched = false;
    let is_anchored = matches!(prefilter, Prefilter::AnchoredStart);

    loop {
        if !best_matched {
            if scratch.curr_pcs.is_empty() {
                let Some(cand) = prefilter.find_candidate(bytes, pos) else {
                    return false;
                };
                if cand > pos {
                    pos = cand;
                    gen_at_pos = scratch.next_gen(inst_len);
                }
            }

            if !(is_anchored && pos > 0) {
                if num_slots > 0 {
                    scratch.work_slots.fill(None);
                }
                let matched_here = epsilon_closure(
                    program,
                    bytes,
                    pos,
                    program.start,
                    gen_at_pos,
                    num_slots,
                    &mut scratch.eps_stack,
                    &mut scratch.visited_gen,
                    &mut scratch.work_slots,
                    &mut scratch.best_slots,
                    &mut scratch.curr_pcs,
                    &mut scratch.curr_slots,
                );
                if matched_here {
                    if earliest_only {
                        return true;
                    }
                    best_matched = true;
                }
            }
        }

        if scratch.curr_pcs.is_empty() {
            if best_matched {
                return true;
            }
            let Some(ch) = input.get(pos..).and_then(|s| s.chars().next()) else {
                return false;
            };
            pos = pos.saturating_add(ch.len_utf8());
            gen_at_pos = scratch.next_gen(inst_len);
            continue;
        }

        let Some(ch) = input.get(pos..).and_then(|s| s.chars().next()) else {
            return best_matched;
        };
        let next_pos = pos.saturating_add(ch.len_utf8());
        let next_gen = scratch.next_gen(inst_len);

        scratch.next_pcs.clear();
        scratch.next_slots.clear();

        let active_len = scratch.curr_pcs.len();
        for idx in 0..active_len {
            let Some(&pc) = scratch.curr_pcs.get(idx) else {
                break;
            };
            let Some(inst) = program.insts.get(pc as usize) else {
                continue;
            };
            if !inst_matches_char(program, inst, ch) {
                continue;
            }

            if num_slots > 0 {
                let slot_start = idx.saturating_mul(num_slots);
                let slot_end = slot_start.saturating_add(num_slots);
                if let Some(src_slice) = scratch.curr_slots.get(slot_start..slot_end) {
                    for (dst, &val) in scratch.work_slots.iter_mut().zip(src_slice.iter()) {
                        *dst = val;
                    }
                }
            }

            let matched_next = epsilon_closure(
                program,
                bytes,
                next_pos,
                pc.saturating_add(1),
                next_gen,
                num_slots,
                &mut scratch.eps_stack,
                &mut scratch.visited_gen,
                &mut scratch.work_slots,
                &mut scratch.best_slots,
                &mut scratch.next_pcs,
                &mut scratch.next_slots,
            );
            if matched_next {
                if earliest_only {
                    return true;
                }
                best_matched = true;
                break;
            }
        }

        core::mem::swap(&mut scratch.curr_pcs, &mut scratch.next_pcs);
        core::mem::swap(&mut scratch.curr_slots, &mut scratch.next_slots);
        pos = next_pos;
        gen_at_pos = next_gen;
    }
}

#[allow(clippy::too_many_arguments)]
fn epsilon_closure(
    program: &NfaProgram,
    bytes: &[u8],
    pos: usize,
    start_pc: u32,
    visit_gen: u32,
    num_slots: usize,
    eps_stack: &mut Vec<EpsFrame>,
    visited_gen: &mut [u32],
    work_slots: &mut [Option<usize>],
    best_slots: &mut [Option<usize>],
    target_pcs: &mut Vec<u32>,
    target_slots: &mut Vec<Option<usize>>,
) -> bool {
    eps_stack.clear();
    eps_stack.push(EpsFrame::Explore(start_pc));

    while let Some(frame) = eps_stack.pop() {
        match frame {
            EpsFrame::RestoreSlot { slot, old_val } => {
                if let Some(cell) = work_slots.get_mut(slot) {
                    *cell = old_val;
                }
            }
            EpsFrame::Explore(pc) => {
                let pc_idx = pc as usize;
                let Some(visit) = visited_gen.get_mut(pc_idx) else {
                    continue;
                };
                if *visit == visit_gen {
                    continue;
                }
                *visit = visit_gen;

                let Some(inst) = program.insts.get(pc_idx) else {
                    continue;
                };

                match inst {
                    Inst::Jump(target) => {
                        eps_stack.push(EpsFrame::Explore(*target));
                    }
                    Inst::Split { primary, secondary } => {
                        eps_stack.push(EpsFrame::Explore(*secondary));
                        eps_stack.push(EpsFrame::Explore(*primary));
                    }
                    Inst::Save(slot) => {
                        let slot_idx = *slot as usize;
                        let next_pc = pc.saturating_add(1);
                        if slot_idx < num_slots
                            && let Some(cell) = work_slots.get_mut(slot_idx)
                        {
                            let old_val = *cell;
                            *cell = Some(pos);
                            eps_stack.push(EpsFrame::RestoreSlot {
                                slot: slot_idx,
                                old_val,
                            });
                        }
                        eps_stack.push(EpsFrame::Explore(next_pc));
                    }
                    Inst::Anchor(kind) => {
                        if eval_anchor(*kind, bytes, pos) {
                            eps_stack.push(EpsFrame::Explore(pc.saturating_add(1)));
                        }
                    }
                    Inst::Match => {
                        for (dst, &val) in best_slots.iter_mut().zip(work_slots.iter()) {
                            *dst = val;
                        }
                        eps_stack.clear();
                        return true;
                    }
                    Inst::Char(_)
                    | Inst::AsciiIgnoreCase(_)
                    | Inst::ByteSet(_)
                    | Inst::UnicodeClass(_)
                    | Inst::AnyChar { .. } => {
                        target_pcs.push(pc);
                        if num_slots > 0 {
                            target_slots.extend_from_slice(work_slots);
                        }
                    }
                }
            }
        }
    }

    false
}

fn inst_matches_char(program: &NfaProgram, inst: &Inst, ch: char) -> bool {
    match inst {
        Inst::Char(expected) => ch == *expected,
        Inst::AsciiIgnoreCase(lower) => ch.is_ascii() && (ch as u8).to_ascii_lowercase() == *lower,
        Inst::ByteSet(set) => ch.is_ascii() && set.contains(ch as u8),
        Inst::UnicodeClass(idx) => program
            .char_classes
            .get(*idx as usize)
            .is_some_and(|cls| cls.matches(ch)),
        Inst::AnyChar { allow_newline } => *allow_newline || ch != '\n',
        _ => false,
    }
}

fn eval_anchor(kind: AnchorKind, bytes: &[u8], pos: usize) -> bool {
    match kind {
        AnchorKind::StartText => pos == 0,
        AnchorKind::EndText => pos == bytes.len(),
        AnchorKind::StartLine => {
            pos == 0 || pos.checked_sub(1).and_then(|i| bytes.get(i)) == Some(&b'\n')
        }
        AnchorKind::EndLine => {
            if pos == bytes.len() {
                return true;
            }
            if bytes.get(pos..pos.saturating_add(2)) == Some(b"\r\n") {
                return true;
            }
            bytes.get(pos) == Some(&b'\n')
                && pos.checked_sub(1).and_then(|i| bytes.get(i)) != Some(&b'\r')
        }
        AnchorKind::WordBoundary => is_word_boundary(bytes, pos),
        AnchorKind::NonWordBoundary => !is_word_boundary(bytes, pos),
    }
}

const fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_word_boundary(bytes: &[u8], pos: usize) -> bool {
    let prev = pos
        .checked_sub(1)
        .and_then(|i| bytes.get(i))
        .is_some_and(|&b| is_ascii_word_byte(b));
    let curr = bytes.get(pos).is_some_and(|&b| is_ascii_word_byte(b));
    prev ^ curr
}
