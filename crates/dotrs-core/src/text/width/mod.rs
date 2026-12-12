//! 東アジア文字表示幅（UAX #11）および半角⇔全角・ひらがな⇔カタカナ変換

mod convert;
mod tables;

use core::cmp::Ordering;

pub use convert::{
    WidthTargets, fullwidth_katakana_to_halfwidth, halfwidth_katakana_to_fullwidth,
    hiragana_to_katakana, katakana_to_hiragana, to_fullwidth, to_fullwidth_with, to_halfwidth,
    to_halfwidth_with,
};

/// Unicode East Asian Width の Ambiguous（曖昧幅）文字の扱い
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AmbiguousWidth {
    /// 曖昧幅文字（`○`, `☆`, `Ω`, ギリシャ・キリル文字等）を 1 カラムとして扱います（既定）
    #[default]
    Narrow,
    /// 曖昧幅文字を 2 カラムとして扱います（日本語レガシー端末・CJK コンソール・固定長帳票向け）
    Wide,
}

#[inline]
fn in_ranges(cp: u32, ranges: &[(u32, u32)]) -> bool {
    ranges
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                Ordering::Greater
            } else if cp > hi {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

/// 1 文字の表示幅（カラム数）を既定設定（`AmbiguousWidth::Narrow`）で返します。
pub fn char_width(ch: char) -> usize {
    char_width_with(ch, AmbiguousWidth::Narrow)
}

/// 1 文字の表示幅（カラム数）を CJK 環境向け設定（`AmbiguousWidth::Wide`）で返します。
pub fn char_width_cjk(ch: char) -> usize {
    char_width_with(ch, AmbiguousWidth::Wide)
}

/// 1 文字の表示幅（カラム数）を `AmbiguousWidth` の指定に従って返します。
pub fn char_width_with(ch: char, ambiguous: AmbiguousWidth) -> usize {
    let cp = ch as u32;

    // 高速パス: ASCII 印字文字 (0x20..=0x7E) は 1 カラム、C0 / DEL / C1 制御文字は 0 カラム
    if (0x20..=0x7E).contains(&cp) {
        return 1;
    }
    if cp <= 0x9F {
        return 0;
    }

    // 高速パス: 半角カタカナ・半角記号 (U+FF61..=U+FF9F) は 1 カラム
    if (0xFF61..=0xFF9F).contains(&cp) {
        return 1;
    }

    if in_ranges(cp, tables::ZERO_WIDTH_RANGES) {
        return 0;
    }
    if in_ranges(cp, tables::WIDE_RANGES) {
        return 2;
    }
    if in_ranges(cp, tables::AMBIGUOUS_RANGES) {
        return match ambiguous {
            AmbiguousWidth::Narrow => 1,
            AmbiguousWidth::Wide => 2,
        };
    }

    1
}

/// 文字列の表示幅（カラム数）を既定設定（`AmbiguousWidth::Narrow`）で計算します。
pub fn display_width(text: &str) -> usize {
    display_width_with(text, AmbiguousWidth::Narrow)
}

/// 文字列の表示幅（カラム数）を CJK 環境向け設定（`AmbiguousWidth::Wide`）で計算します。
pub fn display_width_cjk(text: &str) -> usize {
    display_width_with(text, AmbiguousWidth::Wide)
}

/// 文字列の表示幅（カラム数）を `AmbiguousWidth` の指定に従って計算します。
pub fn display_width_with(text: &str, ambiguous: AmbiguousWidth) -> usize {
    let mut total = 0usize;
    for ch in text.chars() {
        total = total.saturating_add(char_width_with(ch, ambiguous));
    }
    total
}

/// 表示幅が `max_columns` 以下となる最大の UTF-8 スライスを返します。
///
/// 全角文字の途中分断を防ぎ、既に出力された文字の直後に続くゼロ幅結合文字・
/// 異体字セレクタは切り離さずに含めます。
pub fn truncate_by_width(
    text: &str,
    max_columns: usize,
    ambiguous: AmbiguousWidth,
) -> &str {
    if max_columns == 0 || text.is_empty() {
        return "";
    }

    let mut acc = 0usize;
    for (idx, ch) in text.char_indices() {
        let w = char_width_with(ch, ambiguous);
        let next = acc.saturating_add(w);
        if next > max_columns {
            return text.get(..idx).unwrap_or("");
        }
        acc = next;
    }
    text
}
