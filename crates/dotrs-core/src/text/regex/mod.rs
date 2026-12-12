//! 線形時間 Thompson NFA / PikeVM ベースの正規表現モジュール

pub use pikevm::{RegexMatches, ValueMatches};

mod char_class;
mod compiler;
mod escape;
mod pikevm;
mod prefilter;
mod replace;
mod syntax;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

/// 正規表現の動作オプションを表すビットフラグ
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RegexOptions(u32);

impl RegexOptions {
    /// オプション指定なし（既定）
    pub const NONE: Self = Self(0);
    /// ASCII 大文字・小文字を区別せずに照合します (`(?i)`)
    pub const IGNORE_CASE: Self = Self(1 << 0);
    /// `^` と `$` を各行の先頭・末尾に一致させます (`(?m)`)
    pub const MULTILINE: Self = Self(1 << 1);
    /// `.` を改行文字 `\n` にも一致させます (`(?s)`)
    pub const SINGLELINE: Self = Self(1 << 2);
    /// パターン内のエスケープされていない空白と `#` 行末コメントを無視します (`(?x)`)
    pub const IGNORE_PATTERN_WHITESPACE: Self = Self(1 << 3);
    /// 明示的な名前付きグループ `(?<name>...)` のみをキャプチャ対象とします (`(?n)`)
    pub const EXPLICIT_CAPTURE: Self = Self(1 << 4);

    /// 指定したフラグがすべて含まれているかを返します。
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// 2 つのオプションの和集合を返します。
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// `self` から `other` のフラグを取り除いたオプションを返します。
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// いずれのオプションも設定されていない場合に `true` を返します。
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl BitOr for RegexOptions {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for RegexOptions {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for RegexOptions {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for RegexOptions {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// 正規表現の構文解析・コンパイルエラー分類
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegexErrorKind {
    EmptyGroupName,
    InvalidGroupName,
    DuplicateGroupName,
    UnclosedParenthesis,
    UnmatchedClosingParenthesis,
    UnclosedCharClass,
    InvalidCharRange,
    InvalidEscape,
    InvalidHexEscape,
    InvalidQuantifier,
    QuantifierTargetMissing,
    NestingTooDeep,
    PatternTooLarge,
    UnsupportedFeature,
}

/// 正規表現の構文解析・エスケープ解除エラー
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexError {
    kind: RegexErrorKind,
    offset: usize,
    message: &'static str,
}

impl RegexError {
    /// エラー分類・発生バイト位置・日本語メッセージから `RegexError` を生成します。
    pub const fn new(kind: RegexErrorKind, offset: usize, message: &'static str) -> Self {
        Self {
            kind,
            offset,
            message,
        }
    }

    /// エラー分類を返します。
    pub const fn kind(&self) -> RegexErrorKind {
        self.kind
    }

    /// エラーが発生した入力文字列内の UTF-8 バイト位置を返します。
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// 日本語エラーメッセージを返します。
    pub const fn message(&self) -> &'static str {
        self.message
    }
}

impl fmt::Display for RegexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "正規表現エラー (位置 {}): {}", self.offset, self.message)
    }
}

impl core::error::Error for RegexError {}

/// キャプチャを伴わない軽量マッチ結果（開始位置・バイト長・部分文字列スライス）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValueMatch<'t> {
    pub index: usize,
    pub length: usize,
    pub text: &'t str,
}

impl<'t> ValueMatch<'t> {
    /// 一致した部分文字列スライスを返します。
    pub const fn as_str(&self) -> &'t str {
        self.text
    }

    /// 一致開始バイト位置を返します。
    pub const fn start(&self) -> usize {
        self.index
    }

    /// 一致終了バイト位置を返します。
    pub const fn end(&self) -> usize {
        self.index.saturating_add(self.length)
    }

    /// 一致したバイト長を返します。
    pub const fn len(&self) -> usize {
        self.length
    }

    /// 一致文字列が空であるかを返します。
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }
}

/// キャプチャグループ 1 件の一致結果
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group<'t> {
    success: bool,
    index: usize,
    length: usize,
    value: &'t str,
    name: Arc<str>,
}

impl<'t> Group<'t> {
    /// このグループが入力に一致したかを返します。
    pub const fn success(&self) -> bool {
        self.success
    }

    /// 一致開始バイト位置を返します。
    pub const fn index(&self) -> usize {
        self.index
    }

    /// 一致バイト長を返します。
    pub const fn length(&self) -> usize {
        self.length
    }

    /// 一致終了バイト位置を返します。
    pub const fn end(&self) -> usize {
        self.index.saturating_add(self.length)
    }

    /// 一致文字列が空であるかを返します。
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// 一致した部分文字列を返します（未一致時は空文字列）。
    pub const fn value(&self) -> &'t str {
        self.value
    }

    /// グループ名（無名グループの場合は `"0"`, `"1"`, ...）を返します。
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// 1 回の正規表現マッチ結果（全体および全キャプチャグループ）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegexMatch<'t> {
    groups: Vec<Group<'t>>,
    group_names: Arc<[String]>,
}

impl<'t> RegexMatch<'t> {
    /// マッチ全体が成功したかを返します。
    pub fn success(&self) -> bool {
        self.groups.first().is_some_and(Group::success)
    }

    /// マッチ全体の開始バイト位置を返します。
    pub fn index(&self) -> usize {
        self.groups.first().map_or(0, Group::index)
    }

    /// マッチ全体のバイト長を返します。
    pub fn length(&self) -> usize {
        self.groups.first().map_or(0, Group::length)
    }

    /// マッチ全体の終了バイト位置を返します。
    pub fn end(&self) -> usize {
        self.index().saturating_add(self.length())
    }

    /// マッチ全体が空文字列であるかを返します。
    pub fn is_empty(&self) -> bool {
        self.length() == 0
    }

    /// マッチ全体の部分文字列を返します。
    pub fn value(&self) -> &'t str {
        self.groups.first().map_or("", Group::value)
    }

    /// グループ 0 を含む全グループ一覧を返します。
    pub fn groups(&self) -> &[Group<'t>] {
        &self.groups
    }

    /// グループ番号（0 が全体、1 以降がキャプチャ）からグループ情報を取得します。
    pub fn group(&self, index: usize) -> Option<&Group<'t>> {
        self.groups.get(index)
    }

    /// グループ名からグループ情報を取得します。
    pub fn named_group(&self, name: &str) -> Option<&Group<'t>> {
        let idx = self.group_names.iter().position(|n| n.as_str() == name)?;
        self.groups.get(idx)
    }
}

/// Pure Safe Rust・線形時間実行保証のコンパイル済み正規表現
pub struct Regex {
    pattern: Arc<str>,
    options: RegexOptions,
    group_names: Arc<[String]>,
    group_name_arcs: Arc<[Arc<str>]>,
    program: Arc<compiler::NfaProgram>,
    prefilter: prefilter::Prefilter,
    pool: dotrs_pal::Mutex<Vec<pikevm::PikeVmScratch>>,
}

impl Clone for Regex {
    fn clone(&self) -> Self {
        Self {
            pattern: Arc::clone(&self.pattern),
            options: self.options,
            group_names: Arc::clone(&self.group_names),
            group_name_arcs: Arc::clone(&self.group_name_arcs),
            program: Arc::clone(&self.program),
            prefilter: self.prefilter.clone(),
            pool: dotrs_pal::Mutex::new(Vec::new()),
        }
    }
}

impl fmt::Debug for Regex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Regex")
            .field("pattern", &self.pattern)
            .field("options", &self.options)
            .field("group_names", &self.group_names)
            .finish()
    }
}

impl Regex {
    /// 既定オプションで正規表現パターンを解析・生成します。
    pub fn create(pattern: &str) -> Result<Self, RegexError> {
        Self::create_with_options(pattern, RegexOptions::NONE)
    }

    /// 指定オプションで正規表現パターンを解析・生成します。
    pub fn create_with_options(pattern: &str, options: RegexOptions) -> Result<Self, RegexError> {
        let syntax::ParsedPattern { ast, group_names } = syntax::parse(pattern, options)?;
        let program = Arc::new(compiler::compile(&ast, group_names.len())?);
        let prefilter = prefilter::extract(&ast);
        let group_name_arcs: Arc<[Arc<str>]> = group_names
            .iter()
            .map(|name| Arc::from(name.as_str()))
            .collect::<Vec<_>>()
            .into();
        Ok(Self {
            pattern: Arc::from(pattern),
            options,
            group_names: Arc::from(group_names),
            group_name_arcs,
            program,
            prefilter,
            pool: dotrs_pal::Mutex::new(Vec::new()),
        })
    }

    /// 生成元の正規表現パターン文字列を返します。
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// 生成時に指定されたオプションを返します。
    pub const fn options(&self) -> RegexOptions {
        self.options
    }

    /// グループ 0 (`"0"`) を先頭とする全キャプチャグループ名一覧を返します。
    pub fn group_names(&self) -> &[String] {
        &self.group_names
    }

    /// グループ名に対応するグループ番号を返します。
    pub fn group_index(&self, name: &str) -> Option<usize> {
        self.group_names.iter().position(|n| n.as_str() == name)
    }

    /// 入力文字列内にパターンに一致する箇所が存在するかを返します。
    pub fn is_match(&self, input: &str) -> bool {
        pikevm::is_match_at(&self.program, &self.prefilter, &self.pool, input, 0)
    }

    /// 入力文字列内の重複しない一致件数を返します。
    pub fn count(&self, input: &str) -> usize {
        self.enumerate_matches(input).count()
    }

    /// キャプチャを伴わない軽量一致イテレータを返します。
    pub fn enumerate_matches<'r, 't>(&'r self, input: &'t str) -> ValueMatches<'r, 't> {
        ValueMatches::new(self, input)
    }

    /// 入力文字列内の最初の一致と全キャプチャグループを返します。
    pub fn match_first<'t>(&self, input: &'t str) -> Option<RegexMatch<'t>> {
        pikevm::find_first_match(self, input)
    }

    /// 入力文字列内の重複しない全一致（全キャプチャグループ付き）イテレータを返します。
    pub fn matches<'r, 't>(&'r self, input: &'t str) -> RegexMatches<'r, 't> {
        RegexMatches::new(self, input)
    }

    /// 入力文字列内のすべての一致を置換テンプレート文字列で置換します。
    pub fn replace(&self, input: &str, replacement: &str) -> String {
        replace::replace_impl(self, input, replacement, None)
    }

    /// 入力文字列内の一致を最大 `max_replacements` 件まで置換テンプレート文字列で置換します。
    pub fn replace_count(&self, input: &str, replacement: &str, max_replacements: usize) -> String {
        replace::replace_impl(self, input, replacement, Some(max_replacements))
    }

    /// 入力文字列内のすべての一致をクロージャの戻り値で置換します。
    pub fn replace_with<F>(&self, input: &str, mut replacer: F) -> String
    where
        F: FnMut(&RegexMatch<'_>) -> String,
    {
        replace::replace_with_dyn(self, input, &mut replacer)
    }

    /// パターンに一致する区切り文字で入力文字列を分割します。
    pub fn split<'t>(&self, input: &'t str) -> Vec<&'t str> {
        replace::split_impl(self, input, 0)
    }

    /// パターンに一致する区切り文字で入力文字列を最大 `max_parts` 個の部分文字列へ分割します（`0` は無制限）。
    pub fn split_count<'t>(&self, input: &'t str, max_parts: usize) -> Vec<&'t str> {
        replace::split_impl(self, input, max_parts)
    }

    /// 正規表現のメタ文字および空白類をバックスラッシュでエスケープします（.NET `Regex.Escape` 準拠）。
    pub fn escape(text: &str) -> String {
        escape::escape_str(text)
    }

    /// エスケープされた正規表現文字リテラルを元の文字列へ復元します（.NET `Regex.Unescape` 準拠）。
    pub fn unescape(text: &str) -> Result<String, RegexError> {
        escape::unescape_str(text)
    }
}
