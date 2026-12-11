/// 256 bit（32 バイト）の高速バイト集合検索テーブル（.NET `SearchValues<byte>` 相当）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ByteSet {
    bits: [u64; 4],
}

impl ByteSet {
    /// 空のバイト集合
    pub const EMPTY: Self = Self { bits: [0; 4] };

    /// ASCII 空白文字（スペース・タブ・CR・LF）の集合
    pub const ASCII_WHITESPACE: Self = Self::from_bytes(b" \t\r\n");

    /// ASCII 数字（`0`〜`9`）の集合
    pub const ASCII_DIGITS: Self = Self::from_range(b'0', b'9');

    /// ASCII 16 進数字（`0`〜`9`, `a`〜`f`, `A`〜`F`）の集合
    pub const ASCII_HEX_DIGITS: Self = Self::from_bytes(b"0123456789abcdefABCDEF");

    /// ASCII 英数字（`0`〜`9`, `A`〜`Z`, `a`〜`z`）の集合
    pub const ASCII_ALPHANUMERIC: Self = Self::from_range(b'0', b'9')
        .union(Self::from_range(b'A', b'Z'))
        .union(Self::from_range(b'a', b'z'));

    /// 空の `ByteSet` を生成します。
    #[inline]
    pub const fn empty() -> Self {
        Self::EMPTY
    }

    /// 集合が空かどうかを返します。
    #[inline]
    pub const fn is_empty(&self) -> bool {
        let [w0, w1, w2, w3] = self.bits;
        (w0 | w1 | w2 | w3) == 0
    }

    /// バイトスライスに含まれるすべてのバイトを登録した集合を生成します。
    pub const fn from_bytes(mut bytes: &[u8]) -> Self {
        let mut set = Self::EMPTY;
        while let [b, rest @ ..] = bytes {
            set = set.insert(*b);
            bytes = rest;
        }
        set
    }

    /// ASCII 文字列に含まれるすべてのバイトを登録した集合を生成します。
    #[inline]
    pub const fn from_ascii_str(s: &str) -> Self {
        Self::from_bytes(s.as_bytes())
    }

    /// 閉区間 `[start_inclusive, end_inclusive]` のバイトを登録した集合を生成します。
    ///
    /// `start_inclusive > end_inclusive` の場合は空集合を返します。
    pub const fn from_range(start_inclusive: u8, end_inclusive: u8) -> Self {
        if start_inclusive > end_inclusive {
            return Self::EMPTY;
        }
        let mut set = Self::EMPTY;
        let mut b = start_inclusive;
        loop {
            set = set.insert(b);
            if b == end_inclusive {
                break;
            }
            b = b.wrapping_add(1);
        }
        set
    }

    /// 指定した 1 バイトを追加した新しい集合を返します。
    #[inline]
    pub const fn insert(self, byte: u8) -> Self {
        let [mut w0, mut w1, mut w2, mut w3] = self.bits;
        let mask = 1u64.wrapping_shl((byte & 63) as u32);
        match byte >> 6 {
            0 => w0 |= mask,
            1 => w1 |= mask,
            2 => w2 |= mask,
            _ => w3 |= mask,
        }
        Self {
            bits: [w0, w1, w2, w3],
        }
    }

    /// 指定した 1 バイトを除外した新しい集合を返します。
    #[inline]
    pub const fn remove(self, byte: u8) -> Self {
        let [mut w0, mut w1, mut w2, mut w3] = self.bits;
        let mask = !1u64.wrapping_shl((byte & 63) as u32);
        match byte >> 6 {
            0 => w0 &= mask,
            1 => w1 &= mask,
            2 => w2 &= mask,
            _ => w3 &= mask,
        }
        Self {
            bits: [w0, w1, w2, w3],
        }
    }

    /// 2 つの集合の和集合を返します。
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        let [a0, a1, a2, a3] = self.bits;
        let [b0, b1, b2, b3] = other.bits;
        Self {
            bits: [a0 | b0, a1 | b1, a2 | b2, a3 | b3],
        }
    }

    /// 2 つの集合の積集合を返します。
    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        let [a0, a1, a2, a3] = self.bits;
        let [b0, b1, b2, b3] = other.bits;
        Self {
            bits: [a0 & b0, a1 & b1, a2 & b2, a3 & b3],
        }
    }

    /// 256 種類の全バイトに対する補集合を返します。
    #[inline]
    pub const fn complement(self) -> Self {
        let [w0, w1, w2, w3] = self.bits;
        Self {
            bits: [!w0, !w1, !w2, !w3],
        }
    }

    /// 指定した 1 バイトが集合に含まれるかを判定します。
    #[inline]
    pub const fn contains(&self, byte: u8) -> bool {
        let [w0, w1, w2, w3] = self.bits;
        let word = match byte >> 6 {
            0 => w0,
            1 => w1,
            2 => w2,
            _ => w3,
        };
        ((word >> (byte & 63)) & 1) != 0
    }

    /// スライス先頭から走査し、最初に集合へ含まれるバイト位置を返します。
    #[inline]
    pub fn index_of_any(&self, haystack: &[u8]) -> Option<usize> {
        haystack.iter().position(|&b| self.contains(b))
    }

    /// スライス先頭から走査し、最初に集合へ含まれないバイト位置を返します。
    #[inline]
    pub fn index_of_any_except(&self, haystack: &[u8]) -> Option<usize> {
        haystack.iter().position(|&b| !self.contains(b))
    }

    /// スライス末尾から走査し、最後に集合へ含まれるバイト位置を返します。
    #[inline]
    pub fn last_index_of_any(&self, haystack: &[u8]) -> Option<usize> {
        haystack.iter().rposition(|&b| self.contains(b))
    }

    /// スライス内に集合へ含まれるバイトが 1 つ以上存在するかを判定します。
    #[inline]
    pub fn contains_any(&self, haystack: &[u8]) -> bool {
        self.index_of_any(haystack).is_some()
    }

    /// UTF-8 文字列を先頭から走査し、最初に集合へ含まれるバイト位置（ASCII 範囲なら常に UTF-8 境界）を返します。
    #[inline]
    pub fn index_of_any_str(&self, haystack: &str) -> Option<usize> {
        self.index_of_any(haystack.as_bytes())
    }

    /// UTF-8 文字列内に集合へ含まれるバイトが 1 つ以上存在するかを判定します。
    #[inline]
    pub fn contains_any_str(&self, haystack: &str) -> bool {
        self.contains_any(haystack.as_bytes())
    }
}
