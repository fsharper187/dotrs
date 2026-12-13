use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cmp::Ordering;

use super::escape::err;
use super::syntax::{AnchorKind, Expr};
use super::{RegexError, RegexErrorKind};
use crate::buffers::ByteSet;

/// 単一量指定子の繰り返し上限
pub(super) const MAX_REPEAT_COUNT: usize = 1_000;
/// NFA 命令数の上限
pub(super) const MAX_NFA_STATES: usize = 16_384;
/// コンパイル時の再帰・展開ステップ上限（空式多重ネストの DoS 防御）
const MAX_COMPILE_STEPS: usize = 65_536;

/// UTF-8 スカラー値範囲ベースの文字クラス
#[derive(Debug)]
pub(super) struct UnicodeClass {
    pub ranges: Box<[(char, char)]>,
    pub negated: bool,
    pub ignore_case_ascii: bool,
}

impl UnicodeClass {
    /// 指定した Unicode 文字がこの文字クラスに一致するかを判定します。
    pub(super) fn matches(&self, ch: char) -> bool {
        let matched = if self.ignore_case_ascii && ch.is_ascii_alphabetic() {
            self.contains_raw(ch.to_ascii_lowercase()) || self.contains_raw(ch.to_ascii_uppercase())
        } else {
            self.contains_raw(ch)
        };
        if self.negated { !matched } else { matched }
    }

    fn contains_raw(&self, ch: char) -> bool {
        self.ranges
            .binary_search_by(|&(start, end)| {
                if ch < start {
                    Ordering::Greater
                } else if ch > end {
                    Ordering::Less
                } else {
                    Ordering::Equal
                }
            })
            .is_ok()
    }
}

/// Thompson NFA バイトコード命令
#[derive(Clone, Debug)]
pub(super) enum Inst {
    Char(char),
    AsciiIgnoreCase(u8),
    ByteSet(ByteSet),
    UnicodeClass(u32),
    AnyChar { allow_newline: bool },
    Anchor(AnchorKind),
    Save(u32),
    Split { primary: u32, secondary: u32 },
    Jump(u32),
    Match,
}

/// フラット配列 Thompson NFA プログラム
#[derive(Debug)]
pub(super) struct NfaProgram {
    pub insts: Box<[Inst]>,
    pub char_classes: Box<[UnicodeClass]>,
    pub capture_count: usize,
    pub start: u32,
}

impl NfaProgram {
    /// コンパイル済み NFA プログラムの不変条件（遷移先境界・スロット範囲・終端命令）を検証します。
    pub(super) fn is_valid(&self) -> bool {
        let len = self.insts.len();
        if self.capture_count == 0 || (self.start as usize) >= len {
            return false;
        }
        let max_slots = self.capture_count.saturating_mul(2);
        let mut has_match = false;

        for inst in self.insts.iter() {
            let ok = match inst {
                Inst::Char(ch) => (*ch as u32) <= (char::MAX as u32),
                Inst::AsciiIgnoreCase(b) => b.is_ascii_lowercase(),
                Inst::ByteSet(set) => !set.is_empty(),
                Inst::UnicodeClass(idx) => (*idx as usize) < self.char_classes.len(),
                Inst::AnyChar { allow_newline } => {
                    (*allow_newline && '\n'.len_utf8() == 1)
                        || (!*allow_newline && '\r'.len_utf8() == 1)
                }
                Inst::Anchor(kind) => matches!(
                    kind,
                    AnchorKind::StartLine
                        | AnchorKind::EndLine
                        | AnchorKind::StartText
                        | AnchorKind::EndText
                        | AnchorKind::WordBoundary
                        | AnchorKind::NonWordBoundary
                ),
                Inst::Save(slot) => (*slot as usize) < max_slots,
                Inst::Split { primary, secondary } => {
                    (*primary as usize) < len && (*secondary as usize) < len
                }
                Inst::Jump(target) => (*target as usize) < len,
                Inst::Match => {
                    has_match = true;
                    true
                }
            };
            if !ok {
                return false;
            }
        }

        has_match
    }
}

/// AST をフラット配列 Thompson NFA プログラムへコンパイルします。
pub(super) fn compile(ast: &Expr, capture_count: usize) -> Result<NfaProgram, RegexError> {
    if capture_count == 0 {
        return Err(err(
            RegexErrorKind::PatternTooLarge,
            0,
            "キャプチャグループ数が不正です",
        ));
    }

    let mut compiler = Compiler {
        insts: Vec::new(),
        char_classes: Vec::new(),
        steps: 0,
    };

    let start = compiler.emit(Inst::Save(0))?;
    compiler.compile_expr(ast)?;
    let _ = compiler.emit(Inst::Save(1))?;
    let _ = compiler.emit(Inst::Match)?;

    let program = NfaProgram {
        insts: compiler.insts.into_boxed_slice(),
        char_classes: compiler.char_classes.into_boxed_slice(),
        capture_count,
        start,
    };

    if !program.is_valid() {
        return Err(err(
            RegexErrorKind::PatternTooLarge,
            0,
            "生成された NFA プログラムが整合性検査に違反しました",
        ));
    }

    Ok(program)
}

struct Compiler {
    insts: Vec<Inst>,
    char_classes: Vec<UnicodeClass>,
    steps: usize,
}

impl Compiler {
    fn current_pc(&self) -> Result<u32, RegexError> {
        u32::try_from(self.insts.len()).map_err(|_| {
            err(
                RegexErrorKind::PatternTooLarge,
                0,
                "正規表現の NFA 状態数が表現上限を超えています",
            )
        })
    }

    fn emit(&mut self, inst: Inst) -> Result<u32, RegexError> {
        if self.insts.len() >= MAX_NFA_STATES {
            return Err(err(
                RegexErrorKind::PatternTooLarge,
                0,
                "正規表現の NFA 状態数が上限 (16384) を超えています",
            ));
        }
        let pc = self.current_pc()?;
        self.insts.push(inst);
        Ok(pc)
    }

    fn step_guard(&mut self) -> Result<(), RegexError> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > MAX_COMPILE_STEPS {
            return Err(err(
                RegexErrorKind::PatternTooLarge,
                0,
                "正規表現の展開ステップ数が上限を超えています",
            ));
        }
        Ok(())
    }

    fn patch_jump(&mut self, inst_pc: u32, target: u32) -> Result<(), RegexError> {
        let Some(Inst::Jump(slot)) = self.insts.get_mut(inst_pc as usize) else {
            return Err(err(
                RegexErrorKind::PatternTooLarge,
                0,
                "NFA ジャンプ命令のバックパッチ対象が不正です",
            ));
        };
        *slot = target;
        Ok(())
    }

    fn patch_split(
        &mut self,
        inst_pc: u32,
        primary: u32,
        secondary: u32,
    ) -> Result<(), RegexError> {
        let Some(Inst::Split {
            primary: p,
            secondary: s,
        }) = self.insts.get_mut(inst_pc as usize)
        else {
            return Err(err(
                RegexErrorKind::PatternTooLarge,
                0,
                "NFA 分岐命令のバックパッチ対象が不正です",
            ));
        };
        *p = primary;
        *s = secondary;
        Ok(())
    }

    fn patch_quantifier_split(
        &mut self,
        split_pc: u32,
        body_pc: u32,
        after_pc: u32,
        greedy: bool,
    ) -> Result<(), RegexError> {
        if greedy {
            self.patch_split(split_pc, body_pc, after_pc)
        } else {
            self.patch_split(split_pc, after_pc, body_pc)
        }
    }

    fn compile_expr(&mut self, expr: &Expr) -> Result<(), RegexError> {
        self.step_guard()?;

        match expr {
            Expr::Empty => Ok(()),
            Expr::Literal { ch, ignore_case } => {
                if *ignore_case && ch.is_ascii_alphabetic() {
                    let _ = self.emit(Inst::AsciiIgnoreCase((*ch as u8).to_ascii_lowercase()))?;
                } else {
                    let _ = self.emit(Inst::Char(*ch))?;
                }
                Ok(())
            }
            Expr::AnyChar { allow_newline } => {
                let _ = self.emit(Inst::AnyChar {
                    allow_newline: *allow_newline,
                })?;
                Ok(())
            }
            Expr::Anchor(kind) => {
                let _ = self.emit(Inst::Anchor(*kind))?;
                Ok(())
            }
            Expr::CharClass {
                ranges,
                negated,
                ignore_case,
            } => self.compile_char_class(ranges, *negated, *ignore_case),
            Expr::Concat(items) => {
                for item in items {
                    self.compile_expr(item)?;
                }
                Ok(())
            }
            Expr::Alternation(branches) => self.compile_alternation(branches),
            Expr::Capture { index, inner, .. } => {
                let start_slot = index
                    .checked_mul(2)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| {
                        err(
                            RegexErrorKind::PatternTooLarge,
                            0,
                            "キャプチャグループ番号が上限を超えています",
                        )
                    })?;
                let end_slot = start_slot.checked_add(1).ok_or_else(|| {
                    err(
                        RegexErrorKind::PatternTooLarge,
                        0,
                        "キャプチャスロット番号が上限を超えています",
                    )
                })?;
                let _ = self.emit(Inst::Save(start_slot))?;
                self.compile_expr(inner)?;
                let _ = self.emit(Inst::Save(end_slot))?;
                Ok(())
            }
            Expr::Repeat {
                inner,
                min,
                max,
                greedy,
            } => self.compile_repeat(inner, *min, *max, *greedy),
        }
    }

    fn compile_char_class(
        &mut self,
        ranges: &[(char, char)],
        negated: bool,
        ignore_case: bool,
    ) -> Result<(), RegexError> {
        // 肯定・大小区別なし・全範囲が ASCII 内の場合のみ 1 命令 ByteSet へ最適化する。
        // 否定クラスは日本語等の非 ASCII UTF-8 文字（2〜4B）にも char 単位で一致する必要があるため、
        // ByteSet に潰さず UnicodeClass として char 単位で否定判定する。
        if !negated
            && !ignore_case
            && !ranges.is_empty()
            && ranges.iter().all(|&(_, end)| end <= '\x7F')
        {
            let mut set = ByteSet::EMPTY;
            for &(start, end) in ranges {
                set = set.union(ByteSet::from_range(start as u8, end as u8));
            }
            let _ = self.emit(Inst::ByteSet(set))?;
            return Ok(());
        }

        let class_idx = u32::try_from(self.char_classes.len()).map_err(|_| {
            err(
                RegexErrorKind::PatternTooLarge,
                0,
                "文字クラスの定義数が上限を超えています",
            )
        })?;
        self.char_classes.push(UnicodeClass {
            ranges: ranges.to_vec().into_boxed_slice(),
            negated,
            ignore_case_ascii: ignore_case,
        });
        let _ = self.emit(Inst::UnicodeClass(class_idx))?;
        Ok(())
    }

    fn compile_alternation(&mut self, branches: &[Expr]) -> Result<(), RegexError> {
        let Some((last_branch, leading_branches)) = branches.split_last() else {
            return Ok(());
        };
        if leading_branches.is_empty() {
            return self.compile_expr(last_branch);
        }

        let mut end_jumps = Vec::with_capacity(leading_branches.len());
        for branch in leading_branches {
            let split_pc = self.emit(Inst::Split {
                primary: 0,
                secondary: 0,
            })?;
            let branch_start = self.current_pc()?;
            self.compile_expr(branch)?;
            let jump_pc = self.emit(Inst::Jump(0))?;
            end_jumps.push(jump_pc);
            let next_pc = self.current_pc()?;
            self.patch_split(split_pc, branch_start, next_pc)?;
        }

        self.compile_expr(last_branch)?;
        let after_pc = self.current_pc()?;
        for jump_pc in end_jumps {
            self.patch_jump(jump_pc, after_pc)?;
        }
        Ok(())
    }

    fn compile_repeat(
        &mut self,
        inner: &Expr,
        min: usize,
        max: Option<usize>,
        greedy: bool,
    ) -> Result<(), RegexError> {
        if min > MAX_REPEAT_COUNT || max.is_some_and(|m| m > MAX_REPEAT_COUNT) {
            return Err(err(
                RegexErrorKind::PatternTooLarge,
                0,
                "量指定子の繰り返し回数が上限 (1000) を超えています",
            ));
        }

        if matches!(inner, Expr::Empty) || (min == 0 && max == Some(0)) {
            return Ok(());
        }

        match (min, max) {
            (0, None) => self.compile_zero_or_more(inner, greedy),
            (1, None) => self.compile_one_or_more(inner, greedy),
            (min_n, None) => {
                for _ in 0..min_n {
                    self.compile_expr(inner)?;
                }
                self.compile_zero_or_more(inner, greedy)
            }
            (min_n, Some(max_n)) => {
                for _ in 0..min_n {
                    self.compile_expr(inner)?;
                }
                let opt_count = max_n.saturating_sub(min_n);
                if opt_count == 0 {
                    return Ok(());
                }

                let mut splits = Vec::with_capacity(opt_count);
                for _ in 0..opt_count {
                    let split_pc = self.emit(Inst::Split {
                        primary: 0,
                        secondary: 0,
                    })?;
                    let body_pc = self.current_pc()?;
                    self.compile_expr(inner)?;
                    splits.push((split_pc, body_pc));
                }
                let after_pc = self.current_pc()?;
                for (split_pc, body_pc) in splits {
                    self.patch_quantifier_split(split_pc, body_pc, after_pc, greedy)?;
                }
                Ok(())
            }
        }
    }

    fn compile_zero_or_more(&mut self, inner: &Expr, greedy: bool) -> Result<(), RegexError> {
        let split_pc = self.emit(Inst::Split {
            primary: 0,
            secondary: 0,
        })?;
        let body_pc = self.current_pc()?;
        self.compile_expr(inner)?;
        let _ = self.emit(Inst::Jump(split_pc))?;
        let after_pc = self.current_pc()?;
        self.patch_quantifier_split(split_pc, body_pc, after_pc, greedy)
    }

    fn compile_one_or_more(&mut self, inner: &Expr, greedy: bool) -> Result<(), RegexError> {
        let body_pc = self.current_pc()?;
        self.compile_expr(inner)?;
        let split_pc = self.emit(Inst::Split {
            primary: 0,
            secondary: 0,
        })?;
        let after_pc = self.current_pc()?;
        self.patch_quantifier_split(split_pc, body_pc, after_pc, greedy)
    }
}
