use alloc::string::String;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign, Sub, SubAssign};

/// 半角⇔全角変換の対象文字種を指定するビットフラグ
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WidthTargets(u32);

impl WidthTargets {
    /// 変換対象なし
    pub const NONE: Self = Self(0);
    /// 英大文字 (`A..=Z` ⇔ `Ａ..=Ｚ`)
    pub const UPPER_ALPHA: Self = Self(1 << 0);
    /// 英小文字 (`a..=z` ⇔ `ａ..=ｚ`)
    pub const LOWER_ALPHA: Self = Self(1 << 1);
    /// 英字全般 (`UPPER_ALPHA | LOWER_ALPHA`)
    pub const ALPHA: Self = Self(Self::UPPER_ALPHA.0 | Self::LOWER_ALPHA.0);
    /// 数字 (`0..=9` ⇔ `０..=９`)
    pub const DIGITS: Self = Self(1 << 2);
    /// 英数字 (`ALPHA | DIGITS`)
    pub const ALPHANUMERIC: Self = Self(Self::ALPHA.0 | Self::DIGITS.0);
    /// ASCII 記号 32 種 (`!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~` ⇔ `！..～`)
    pub const ASCII_SYMBOLS: Self = Self(1 << 3);
    /// 通貨・互換記号 7 種 (`$¢£¬¦¥₩` ⇔ `＄￠￡￢￤￥￦`、マクロン/オーバーラインは対象外)
    pub const CURRENCY_SYMBOLS: Self = Self(1 << 4);
    /// 記号全般 (`ASCII_SYMBOLS | CURRENCY_SYMBOLS`)
    pub const SYMBOLS: Self = Self(Self::ASCII_SYMBOLS.0 | Self::CURRENCY_SYMBOLS.0);
    /// 空白 (`' '` `U+0020` ⇔ `'　'` `U+3000`)
    pub const SPACE: Self = Self(1 << 5);
    /// ASCII 全印字範囲 (`ALPHANUMERIC | ASCII_SYMBOLS | SPACE`、`0x20..=0x7E` 全 95 文字)
    pub const ASCII: Self = Self(Self::ALPHANUMERIC.0 | Self::ASCII_SYMBOLS.0 | Self::SPACE.0);
    /// カタカナ（半角カナ・句読点・長音・中黒・濁点/半濁点 ⇔ 全角カタカナ）
    pub const KATAKANA: Self = Self(1 << 6);
    /// 全対象 (`ASCII | SYMBOLS | KATAKANA`)
    pub const ALL: Self = Self(Self::ASCII.0 | Self::SYMBOLS.0 | Self::KATAKANA.0);

    /// 指定したビットフラグがすべて含まれているかを返します。
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// 2 つの対象集合の和集合を返します。
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// 2 つの対象集合の積集合を返します。
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// `self` から `other` のフラグを取り除いた集合を返します。
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// 対象が 1 つも指定されていない場合に `true` を返します。
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// 内部ビット値を返します。
    pub const fn bits(self) -> u32 {
        self.0
    }
}

impl BitOr for WidthTargets {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl BitOrAssign for WidthTargets {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for WidthTargets {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self {
        self.intersection(rhs)
    }
}

impl BitAndAssign for WidthTargets {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl BitXor for WidthTargets {
    type Output = Self;

    fn bitxor(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }
}

impl BitXorAssign for WidthTargets {
    fn bitxor_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl Sub for WidthTargets {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        self.without(rhs)
    }
}

impl SubAssign for WidthTargets {
    fn sub_assign(&mut self, rhs: Self) {
        self.0 &= !rhs.0;
    }
}

/// 半角カタカナ `U+FF61..=U+FF9F` (63 文字) から全角基底文字への対応表
const HALF_KANA_TO_FULL: [char; 63] = [
    '。', '「', '」', '、', '・', 'ヲ', 'ァ', 'ィ', 'ゥ', 'ェ', 'ォ', 'ャ', 'ュ', 'ョ', 'ッ', 'ー',
    'ア', 'イ', 'ウ', 'エ', 'オ', 'カ', 'キ', 'ク', 'ケ', 'コ', 'サ', 'シ', 'ス', 'セ', 'ソ', 'タ',
    'チ', 'ツ', 'テ', 'ト', 'ナ', 'ニ', 'ヌ', 'ネ', 'ノ', 'ハ', 'ヒ', 'フ', 'ヘ', 'ホ', 'マ', 'ミ',
    'ム', 'メ', 'モ', 'ヤ', 'ユ', 'ヨ', 'ラ', 'リ', 'ル', 'レ', 'ロ', 'ワ', 'ン', '゛', '゜',
];

fn combine_dakuten(base: char) -> Option<char> {
    match base {
        'カ' => Some('ガ'),
        'キ' => Some('ギ'),
        'ク' => Some('グ'),
        'ケ' => Some('ゲ'),
        'コ' => Some('ゴ'),
        'サ' => Some('ザ'),
        'シ' => Some('ジ'),
        'ス' => Some('ズ'),
        'セ' => Some('ゼ'),
        'ソ' => Some('ゾ'),
        'タ' => Some('ダ'),
        'チ' => Some('ヂ'),
        'ツ' => Some('ヅ'),
        'テ' => Some('デ'),
        'ト' => Some('ド'),
        'ハ' => Some('バ'),
        'ヒ' => Some('ビ'),
        'フ' => Some('ブ'),
        'ヘ' => Some('ベ'),
        'ホ' => Some('ボ'),
        'ウ' => Some('ヴ'),
        'ワ' => Some('ヷ'),
        'ヰ' => Some('ヸ'),
        'ヱ' => Some('ヹ'),
        'ヲ' => Some('ヺ'),
        'ヽ' => Some('ヾ'),
        _ => None,
    }
}

fn combine_handakuten(base: char) -> Option<char> {
    match base {
        'ハ' => Some('パ'),
        'ヒ' => Some('ピ'),
        'フ' => Some('プ'),
        'ヘ' => Some('ペ'),
        'ホ' => Some('ポ'),
        _ => None,
    }
}

fn full_kana_to_half(ch: char) -> Option<(char, Option<char>)> {
    let pair = match ch {
        '。' => ('｡', None),
        '「' => ('｢', None),
        '」' => ('｣', None),
        '、' => ('､', None),
        '・' => ('･', None),
        'ー' => ('ｰ', None),
        '゛' => ('ﾞ', None),
        '゜' => ('ﾟ', None),
        'ァ' => ('ｧ', None),
        'ア' => ('ｱ', None),
        'ィ' => ('ｨ', None),
        'イ' => ('ｲ', None),
        'ゥ' => ('ｩ', None),
        'ウ' => ('ｳ', None),
        'ェ' => ('ｪ', None),
        'エ' => ('ｴ', None),
        'ォ' => ('ｫ', None),
        'オ' => ('ｵ', None),
        'カ' => ('ｶ', None),
        'ガ' => ('ｶ', Some('ﾞ')),
        'キ' => ('ｷ', None),
        'ギ' => ('ｷ', Some('ﾞ')),
        'ク' => ('ｸ', None),
        'グ' => ('ｸ', Some('ﾞ')),
        'ケ' => ('ｹ', None),
        'ゲ' => ('ｹ', Some('ﾞ')),
        'コ' => ('ｺ', None),
        'ゴ' => ('ｺ', Some('ﾞ')),
        'サ' => ('ｻ', None),
        'ザ' => ('ｻ', Some('ﾞ')),
        'シ' => ('ｼ', None),
        'ジ' => ('ｼ', Some('ﾞ')),
        'ス' => ('ｽ', None),
        'ズ' => ('ｽ', Some('ﾞ')),
        'セ' => ('ｾ', None),
        'ゼ' => ('ｾ', Some('ﾞ')),
        'ソ' => ('ｿ', None),
        'ゾ' => ('ｿ', Some('ﾞ')),
        'タ' => ('ﾀ', None),
        'ダ' => ('ﾀ', Some('ﾞ')),
        'チ' => ('ﾁ', None),
        'ヂ' => ('ﾁ', Some('ﾞ')),
        'ッ' => ('ｯ', None),
        'ツ' => ('ﾂ', None),
        'ヅ' => ('ﾂ', Some('ﾞ')),
        'テ' => ('ﾃ', None),
        'デ' => ('ﾃ', Some('ﾞ')),
        'ト' => ('ﾄ', None),
        'ド' => ('ﾄ', Some('ﾞ')),
        'ナ' => ('ﾅ', None),
        'ニ' => ('ﾆ', None),
        'ヌ' => ('ﾇ', None),
        'ネ' => ('ﾈ', None),
        'ノ' => ('ﾉ', None),
        'ハ' => ('ﾊ', None),
        'バ' => ('ﾊ', Some('ﾞ')),
        'パ' => ('ﾊ', Some('ﾟ')),
        'ヒ' => ('ﾋ', None),
        'ビ' => ('ﾋ', Some('ﾞ')),
        'ピ' => ('ﾋ', Some('ﾟ')),
        'フ' => ('ﾌ', None),
        'ブ' => ('ﾌ', Some('ﾞ')),
        'プ' => ('ﾌ', Some('ﾟ')),
        'ヘ' => ('ﾍ', None),
        'ベ' => ('ﾍ', Some('ﾞ')),
        'ペ' => ('ﾍ', Some('ﾟ')),
        'ホ' => ('ﾎ', None),
        'ボ' => ('ﾎ', Some('ﾞ')),
        'ポ' => ('ﾎ', Some('ﾟ')),
        'マ' => ('ﾏ', None),
        'ミ' => ('ﾐ', None),
        'ム' => ('ﾑ', None),
        'メ' => ('ﾒ', None),
        'モ' => ('ﾓ', None),
        'ャ' => ('ｬ', None),
        'ヤ' => ('ﾔ', None),
        'ュ' => ('ｭ', None),
        'ユ' => ('ﾕ', None),
        'ョ' => ('ｮ', None),
        'ヨ' => ('ﾖ', None),
        'ラ' => ('ﾗ', None),
        'リ' => ('ﾘ', None),
        'ル' => ('ﾙ', None),
        'レ' => ('ﾚ', None),
        'ロ' => ('ﾛ', None),
        'ワ' => ('ﾜ', None),
        'ヲ' => ('ｦ', None),
        'ン' => ('ﾝ', None),
        'ヴ' => ('ｳ', Some('ﾞ')),
        'ヷ' => ('ﾜ', Some('ﾞ')),
        'ヺ' => ('ｦ', Some('ﾞ')),
        _ => return None,
    };
    Some(pair)
}

#[inline]
fn is_ascii_symbol_except_dollar(cp: u32) -> bool {
    matches!(
        cp,
        0x21..=0x23 | 0x25..=0x2F | 0x3A..=0x40 | 0x5B..=0x60 | 0x7B..=0x7E
    )
}

#[inline]
fn is_fullwidth_ascii_symbol_except_dollar(cp: u32) -> bool {
    matches!(
        cp,
        0xFF01..=0xFF03 | 0xFF05..=0xFF0F | 0xFF1A..=0xFF20 | 0xFF3B..=0xFF40 | 0xFF5B..=0xFF5E
    )
}

/// 全対象（`WidthTargets::ALL`）を全角へ変換します。
pub fn to_fullwidth(text: &str) -> String {
    to_fullwidth_with(text, WidthTargets::ALL)
}

/// 指定した `WidthTargets` に該当する文字種のみを全角へ変換します。
pub fn to_fullwidth_with(text: &str, targets: WidthTargets) -> String {
    if text.is_empty() || targets.is_empty() {
        return String::from(text);
    }

    let do_space = targets.contains(WidthTargets::SPACE);
    let do_digits = targets.contains(WidthTargets::DIGITS);
    let do_upper = targets.contains(WidthTargets::UPPER_ALPHA);
    let do_lower = targets.contains(WidthTargets::LOWER_ALPHA);
    let do_ascii_sym = targets.contains(WidthTargets::ASCII_SYMBOLS);
    let do_currency = targets.contains(WidthTargets::CURRENCY_SYMBOLS);
    let do_dollar = do_ascii_sym || do_currency;
    let do_katakana = targets.contains(WidthTargets::KATAKANA);

    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        let cp = ch as u32;
        if cp == 0x20 && do_space {
            out.push('　');
        } else if (0x30..=0x39).contains(&cp) && do_digits {
            if let Some(full) = char::from_u32(cp + 0xFEE0) {
                out.push(full);
            }
        } else if (0x41..=0x5A).contains(&cp) && do_upper {
            if let Some(full) = char::from_u32(cp + 0xFEE0) {
                out.push(full);
            }
        } else if (0x61..=0x7A).contains(&cp) && do_lower {
            if let Some(full) = char::from_u32(cp + 0xFEE0) {
                out.push(full);
            }
        } else if cp == 0x24 && do_dollar {
            out.push('＄');
        } else if is_ascii_symbol_except_dollar(cp) && do_ascii_sym {
            if let Some(full) = char::from_u32(cp + 0xFEE0) {
                out.push(full);
            }
        } else if do_currency
            && let Some(full) = match ch {
                '\u{00A2}' => Some('\u{FFE0}'), // ¢ -> ￠
                '\u{00A3}' => Some('\u{FFE1}'), // £ -> ￡
                '\u{00AC}' => Some('\u{FFE2}'), // ¬ -> ￢
                '\u{00A6}' => Some('\u{FFE4}'), // ¦ -> ￤
                '\u{00A5}' => Some('\u{FFE5}'), // ¥ -> ￥
                '\u{20A9}' => Some('\u{FFE6}'), // ₩ -> ￦
                _ => None,
            }
        {
            out.push(full);
        } else if do_katakana && (0xFF61..=0xFF9F).contains(&cp) {
            let idx = (cp - 0xFF61) as usize;
            let base = HALF_KANA_TO_FULL.get(idx).copied().unwrap_or(ch);
            match chars.peek().copied() {
                Some('\u{FF9E}' | '\u{3099}') => {
                    if let Some(voiced) = combine_dakuten(base) {
                        chars.next();
                        out.push(voiced);
                    } else {
                        out.push(base);
                    }
                }
                Some('\u{FF9F}' | '\u{309A}') => {
                    if let Some(semi) = combine_handakuten(base) {
                        chars.next();
                        out.push(semi);
                    } else {
                        out.push(base);
                    }
                }
                _ => out.push(base),
            }
        } else if do_katakana {
            match chars.peek().copied() {
                Some('\u{3099}') => {
                    if let Some(voiced) = combine_dakuten(ch) {
                        chars.next();
                        out.push(voiced);
                    } else {
                        out.push(ch);
                    }
                }
                Some('\u{309A}') => {
                    if let Some(semi) = combine_handakuten(ch) {
                        chars.next();
                        out.push(semi);
                    } else {
                        out.push(ch);
                    }
                }
                _ => out.push(ch),
            }
        } else {
            out.push(ch);
        }
    }

    out
}

/// 全対象（`WidthTargets::ALL`）を半角へ変換します。
pub fn to_halfwidth(text: &str) -> String {
    to_halfwidth_with(text, WidthTargets::ALL)
}

/// 指定した `WidthTargets` に該当する文字種のみを半角へ変換します。
pub fn to_halfwidth_with(text: &str, targets: WidthTargets) -> String {
    if text.is_empty() || targets.is_empty() {
        return String::from(text);
    }

    let do_space = targets.contains(WidthTargets::SPACE);
    let do_digits = targets.contains(WidthTargets::DIGITS);
    let do_upper = targets.contains(WidthTargets::UPPER_ALPHA);
    let do_lower = targets.contains(WidthTargets::LOWER_ALPHA);
    let do_ascii_sym = targets.contains(WidthTargets::ASCII_SYMBOLS);
    let do_currency = targets.contains(WidthTargets::CURRENCY_SYMBOLS);
    let do_dollar = do_ascii_sym || do_currency;
    let do_katakana = targets.contains(WidthTargets::KATAKANA);

    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        let cp = ch as u32;
        if cp == 0x3000 && do_space {
            out.push(' ');
        } else if (0xFF10..=0xFF19).contains(&cp) && do_digits {
            if let Some(half) = char::from_u32(cp - 0xFEE0) {
                out.push(half);
            }
        } else if (0xFF21..=0xFF3A).contains(&cp) && do_upper {
            if let Some(half) = char::from_u32(cp - 0xFEE0) {
                out.push(half);
            }
        } else if (0xFF41..=0xFF5A).contains(&cp) && do_lower {
            if let Some(half) = char::from_u32(cp - 0xFEE0) {
                out.push(half);
            }
        } else if cp == 0xFF04 && do_dollar {
            out.push('$');
        } else if is_fullwidth_ascii_symbol_except_dollar(cp) && do_ascii_sym {
            if let Some(half) = char::from_u32(cp - 0xFEE0) {
                out.push(half);
            }
        } else if do_currency
            && let Some(half) = match ch {
                '\u{FFE0}' => Some('\u{00A2}'), // ￠ -> ¢
                '\u{FFE1}' => Some('\u{00A3}'), // ￡ -> £
                '\u{FFE2}' => Some('\u{00AC}'), // ￢ -> ¬
                '\u{FFE4}' => Some('\u{00A6}'), // ￤ -> ¦
                '\u{FFE5}' => Some('\u{00A5}'), // ￥ -> ¥
                '\u{FFE6}' => Some('\u{20A9}'), // ￦ -> ₩
                _ => None,
            }
        {
            out.push(half);
        } else if do_katakana {
            let normalized = match chars.peek().copied() {
                Some('\u{3099}') => {
                    if let Some(voiced) = combine_dakuten(ch) {
                        chars.next();
                        voiced
                    } else {
                        ch
                    }
                }
                Some('\u{309A}') => {
                    if let Some(semi) = combine_handakuten(ch) {
                        chars.next();
                        semi
                    } else {
                        ch
                    }
                }
                _ => ch,
            };
            if let Some((base, mark)) = full_kana_to_half(normalized) {
                out.push(base);
                if let Some(m) = mark {
                    out.push(m);
                }
            } else {
                out.push(normalized);
            }
        } else {
            out.push(ch);
        }
    }

    out
}

/// 半角カタカナ（`U+FF61..=U+FF9F`）を全角カタカナ・全角記号へ変換します（`to_fullwidth_with(text, WidthTargets::KATAKANA)`）。
///
/// `ｶﾞ`・`ﾊﾟ`・`ｳﾞ`・`ﾜﾞ`・`ｦﾞ` 等の濁点・半濁点は 1 文字へ合成し、非カタカナ文字はそのまま保持します。
pub fn halfwidth_katakana_to_fullwidth(text: &str) -> String {
    to_fullwidth_with(text, WidthTargets::KATAKANA)
}

/// 全角カタカナ・対応する全角記号を半角カタカナへ変換します（`to_halfwidth_with(text, WidthTargets::KATAKANA)`）。
///
/// `ガ`・`パ`・`ヴ`・`ヷ`・`ヺ` 等は基底半角カナ＋濁点/半濁点の 2 文字へ分解し、非対象文字はそのまま保持します。
pub fn fullwidth_katakana_to_halfwidth(text: &str) -> String {
    to_halfwidth_with(text, WidthTargets::KATAKANA)
}

/// ひらがな（`ぁ..=ゖ`, `ゔ`, `ゝ`, `ゞ`）を対応する全角カタカナ（`ァ..=ヶ`, `ヴ`, `ヽ`, `ヾ`）へ変換します。
///
/// 長音記号 `ー`・中黒 `・`・濁点/半濁点・ASCII・漢字・半角カナはそのまま保持します。
pub fn hiragana_to_katakana(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }

    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let cp = ch as u32;
        if matches!(cp, 0x3041..=0x3096 | 0x309D..=0x309E) {
            if let Some(kata) = char::from_u32(cp + 0x0060) {
                out.push(kata);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// 全角カタカナ（`ァ..=ヶ`, `ヴ`, `ヽ`, `ヾ`）を対応するひらがな（`ぁ..=ゖ`, `ゔ`, `ゝ`, `ゞ`）へ変換します。
///
/// 長音記号 `ー`・中黒 `・`・`ヷ..ヺ`・濁点/半濁点・ASCII・漢字・半角カナはそのまま保持します。
pub fn katakana_to_hiragana(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }

    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let cp = ch as u32;
        if matches!(cp, 0x30A1..=0x30F6 | 0x30FD..=0x30FE) {
            if let Some(hira) = char::from_u32(cp - 0x0060) {
                out.push(hira);
            }
        } else {
            out.push(ch);
        }
    }
    out
}
