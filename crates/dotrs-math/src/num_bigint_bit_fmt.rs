use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{BitAnd, BitOr, BitXor, Not, Shl, Shr};
use core::str::FromStr;

use crate::error::{MathError, MathErrorKind};
use crate::num_bigint_arith::{add_small_limbs, mul_small_limbs};
use crate::num_bigint_core::BigInteger;
use crate::num_bigint_div::div_rem_u32;

/// `BigInteger` を `(sign_fill_word, twos_comp_limbs)` へ展開する（無限長 2 の補数表現）。
fn to_twos_comp(x: &BigInteger) -> (u32, Vec<u32>) {
    if !x.negative {
        return x.with_limbs(|limbs| (0u32, limbs.to_vec()));
    }
    let mut out = x.with_limbs(|limbs| {
        let mut v = Vec::with_capacity(limbs.len());
        let mut carry = 1u64;
        for &w in limbs {
            let s = (!w as u64) + carry;
            v.push(s as u32);
            carry = s >> 32;
        }
        v
    });
    while out.last() == Some(&u32::MAX) && out.len() > 1 {
        out.pop();
    }
    (u32::MAX, out)
}

/// 無限長 2 の補数表現 `(sign_fill_word, words)` から `BigInteger` を再構築する。
fn from_twos_comp(fill: u32, words: Vec<u32>) -> BigInteger {
    if fill == 0 {
        return BigInteger::from_limbs(false, words);
    }
    // 負数: 符号拡張後に 2 の補数反転 (!w) + 1
    let mut mag = Vec::with_capacity(words.len() + 1);
    let mut carry = 1u64;
    for &w in &words {
        let s = (!w as u64) + carry;
        mag.push(s as u32);
        carry = s >> 32;
    }
    if carry != 0 {
        mag.push(carry as u32);
    }
    BigInteger::from_limbs(true, mag)
}

fn bitwise_op(lhs: &BigInteger, rhs: &BigInteger, op: impl Fn(u32, u32) -> u32) -> BigInteger {
    let (lf, lw) = to_twos_comp(lhs);
    let (rf, rw) = to_twos_comp(rhs);
    let len = lw.len().max(rw.len());
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let a = lw.get(i).copied().unwrap_or(lf);
        let b = rw.get(i).copied().unwrap_or(rf);
        out.push(op(a, b));
    }
    let fill = op(lf, rf);
    from_twos_comp(fill, out)
}

fn shl_limbs(src: &[u32], bits: usize) -> Vec<u32> {
    if src.is_empty() {
        return Vec::new();
    }
    let word_shift = bits / 32;
    let bit_shift = (bits % 32) as u32;
    let mut out = vec![0u32; word_shift];
    if bit_shift == 0 {
        out.extend_from_slice(src);
        return out;
    }
    let mut carry = 0u32;
    for &w in src {
        out.push((w << bit_shift) | carry);
        carry = w >> (32 - bit_shift);
    }
    if carry != 0 {
        out.push(carry);
    }
    out
}

fn shr_limbs(src: &[u32], bits: usize) -> Vec<u32> {
    let word_shift = bits / 32;
    let bit_shift = (bits % 32) as u32;
    if word_shift >= src.len() {
        return Vec::new();
    }
    let tail = src.get(word_shift..).unwrap_or(&[]);
    if bit_shift == 0 {
        return tail.to_vec();
    }
    let mut out = Vec::with_capacity(tail.len());
    for i in 0..tail.len() {
        let cur = tail.get(i).copied().unwrap_or(0);
        let next = tail.get(i + 1).copied().unwrap_or(0);
        out.push((cur >> bit_shift) | (next << (32 - bit_shift)));
    }
    while let Some(&0) = out.last() {
        out.pop();
    }
    out
}

impl BitAnd for BigInteger {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        bitwise_op(&self, &rhs, |a, b| a & b)
    }
}
impl BitAnd<&BigInteger> for &BigInteger {
    type Output = BigInteger;
    fn bitand(self, rhs: &BigInteger) -> BigInteger {
        bitwise_op(self, rhs, |a, b| a & b)
    }
}
impl BitOr for BigInteger {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        bitwise_op(&self, &rhs, |a, b| a | b)
    }
}
impl BitOr<&BigInteger> for &BigInteger {
    type Output = BigInteger;
    fn bitor(self, rhs: &BigInteger) -> BigInteger {
        bitwise_op(self, rhs, |a, b| a | b)
    }
}
impl BitXor for BigInteger {
    type Output = Self;
    fn bitxor(self, rhs: Self) -> Self {
        bitwise_op(&self, &rhs, |a, b| a ^ b)
    }
}
impl BitXor<&BigInteger> for &BigInteger {
    type Output = BigInteger;
    fn bitxor(self, rhs: &BigInteger) -> BigInteger {
        bitwise_op(self, rhs, |a, b| a ^ b)
    }
}
impl Not for BigInteger {
    type Output = Self;
    fn not(self) -> Self {
        (&self).not()
    }
}
impl Not for &BigInteger {
    type Output = BigInteger;
    /// `.NET` 互換の 2 の補数ビット反転: `!x == -(x + 1)`。
    fn not(self) -> BigInteger {
        -(self.add_ref(&BigInteger::ONE))
    }
}

impl Shl<usize> for BigInteger {
    type Output = Self;
    fn shl(self, rhs: usize) -> Self {
        (&self).shl(rhs)
    }
}
impl Shl<usize> for &BigInteger {
    type Output = BigInteger;
    fn shl(self, rhs: usize) -> BigInteger {
        if self.is_zero() || rhs == 0 {
            return self.clone();
        }
        let limbs = self.with_limbs(|a| shl_limbs(a, rhs));
        BigInteger::from_limbs(self.negative, limbs)
    }
}
impl Shl<u32> for BigInteger {
    type Output = Self;
    fn shl(self, rhs: u32) -> Self {
        self.shl(rhs as usize)
    }
}
impl Shl<u32> for &BigInteger {
    type Output = BigInteger;
    fn shl(self, rhs: u32) -> BigInteger {
        self.shl(rhs as usize)
    }
}

impl Shr<usize> for BigInteger {
    type Output = Self;
    fn shr(self, rhs: usize) -> Self {
        (&self).shr(rhs)
    }
}
impl Shr<usize> for &BigInteger {
    type Output = BigInteger;
    /// 算術右シフト（負数は `-1` へ収束、`.NET` `BigInteger` 完全互換）。
    fn shr(self, rhs: usize) -> BigInteger {
        if self.is_zero() || rhs == 0 {
            return self.clone();
        }
        if !self.negative {
            let limbs = self.with_limbs(|a| shr_limbs(a, rhs));
            return BigInteger::from_limbs(false, limbs);
        }
        // 負数 -m に対して: -(((m - 1) >> rhs) + 1)
        let m_minus_1 = self.abs_minus_one_limbs();
        let mut shifted = shr_limbs(m_minus_1.as_slice(), rhs);
        add_small_limbs(&mut shifted, 1);
        BigInteger::from_limbs(true, shifted)
    }
}
impl Shr<u32> for BigInteger {
    type Output = Self;
    fn shr(self, rhs: u32) -> Self {
        self.shr(rhs as usize)
    }
}
impl Shr<u32> for &BigInteger {
    type Output = BigInteger;
    fn shr(self, rhs: u32) -> BigInteger {
        self.shr(rhs as usize)
    }
}

impl BigInteger {
    /// 10 進文字列をパースします（失敗時は `None`）。
    pub fn try_parse(text: &str) -> Option<Self> {
        Self::parse(text).ok()
    }

    /// 10 進文字列（前後空白トリム・`+`/`-` 符号対応）をパースします。
    pub fn parse(text: &str) -> Result<Self, MathError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(MathError::new(
                MathErrorKind::FormatError,
                "BigInteger の数値文字列が空です",
            ));
        }
        let (negative, digits) = if let Some(rest) = trimmed.strip_prefix('-') {
            (true, rest)
        } else if let Some(rest) = trimmed.strip_prefix('+') {
            (false, rest)
        } else {
            (false, trimmed)
        };
        if digits.is_empty() {
            return Err(MathError::new(
                MathErrorKind::FormatError,
                "BigInteger の桁文字列が空です",
            ));
        }

        // 9 桁ごとのチャンクで基数 10^9 変換
        let mut limbs: Vec<u32> = Vec::new();
        let bytes = digits.as_bytes();
        let mut idx = 0usize;
        while idx < bytes.len() {
            let chunk_end = (idx + 9).min(bytes.len());
            let chunk = bytes.get(idx..chunk_end).unwrap_or(&[]);
            let mut val = 0u32;
            let mut mul = 1u32;
            for &b in chunk {
                if !b.is_ascii_digit() {
                    return Err(MathError::new(
                        MathErrorKind::FormatError,
                        "BigInteger の 10 進文字列に不正な文字が含まれています",
                    ));
                }
                val = val * 10 + ((b - b'0') as u32);
                mul *= 10;
            }
            if !limbs.is_empty() {
                limbs = mul_small_limbs(limbs.as_slice(), mul);
            }
            add_small_limbs(&mut limbs, val);
            idx = chunk_end;
        }
        Ok(Self::from_limbs(negative, limbs))
    }

    /// `.NET 11` 互換の 16 進文字列パース（`is_unsigned == false` 時は先頭ニブル `>= 8` を負数として扱う）。
    pub fn parse_hex(text: &str, is_unsigned: bool) -> Result<Self, MathError> {
        let trimmed = text.trim();
        let hex = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        if hex.is_empty() {
            return Err(MathError::new(
                MathErrorKind::FormatError,
                "BigInteger の 16 進文字列が空です",
            ));
        }
        let mut nibbles = Vec::with_capacity(hex.len());
        for b in hex.bytes() {
            let n = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => {
                    return Err(MathError::new(
                        MathErrorKind::FormatError,
                        "BigInteger の 16 進文字列に不正な文字が含まれています",
                    ));
                }
            };
            nibbles.push(n);
        }
        // 奇数桁の場合は符号拡張/ゼロ拡張でバイト境界へ揃える
        let first_nibble = nibbles.first().copied().unwrap_or(0);
        let pad_nibble = if !is_unsigned && (first_nibble & 0x8) != 0 {
            0x0Fu8
        } else {
            0x00u8
        };
        let mut bytes_be = Vec::with_capacity(nibbles.len().div_ceil(2));
        let mut idx = 0usize;
        if nibbles.len() % 2 == 1 {
            bytes_be.push((pad_nibble << 4) | first_nibble);
            idx = 1;
        }
        while idx + 1 < nibbles.len() {
            let hi = nibbles.get(idx).copied().unwrap_or(0);
            let lo = nibbles.get(idx + 1).copied().unwrap_or(0);
            bytes_be.push((hi << 4) | lo);
            idx += 2;
        }
        Ok(Self::from_bytes_be(bytes_be.as_slice(), is_unsigned))
    }

    /// `.NET 11` 互換の大文字 16 進文字列表現を返します。
    pub fn to_hex_string(&self, is_unsigned: bool) -> String {
        if self.is_zero() {
            return String::from("0");
        }
        let bytes = self.to_bytes_be(is_unsigned);
        let digits = b"0123456789ABCDEF";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in &bytes {
            let hi = digits.get((b >> 4) as usize).copied().unwrap_or(b'0') as char;
            let lo = digits.get((b & 0x0F) as usize).copied().unwrap_or(b'0') as char;
            out.push(hi);
            out.push(lo);
        }
        // .NET の "X" 互換: 符号なし時は先頭余分な '0' を除去、符号付き時は必要な符号ニブルを 1 桁だけ残す
        let trimmed = if is_unsigned {
            let t = out.trim_start_matches('0');
            if t.is_empty() { "0" } else { t }
        } else if !self.negative {
            let t = out.trim_start_matches('0');
            if t.is_empty() {
                "0"
            } else if matches!(t.bytes().next(), Some(b'8' | b'9' | b'A'..=b'F')) {
                return alloc::format!("0{t}");
            } else {
                t
            }
        } else {
            let mut slice = out.as_str();
            while slice.len() >= 2 && slice.starts_with('F') {
                let next_byte = slice.bytes().nth(1).unwrap_or(b'0');
                if matches!(next_byte, b'8' | b'9' | b'A'..=b'F') {
                    slice = slice.get(1..).unwrap_or(slice);
                } else {
                    break;
                }
            }
            slice
        };
        String::from(trimmed)
    }
}

impl FromStr for BigInteger {
    type Err = MathError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for BigInteger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_zero() {
            return f.write_str("0");
        }
        if self.negative {
            f.write_str("-")?;
        }
        let mut chunks: Vec<u32> = Vec::new();
        self.with_limbs(|limbs| {
            let mut cur = limbs.to_vec();
            while !cur.is_empty() {
                let (next, rem) = div_rem_u32(cur.as_slice(), 1_000_000_000);
                chunks.push(rem);
                cur = next;
            }
        });
        let mut first = true;
        for &c in chunks.iter().rev() {
            if first {
                write!(f, "{c}")?;
                first = false;
            } else {
                write!(f, "{c:09}")?;
            }
        }
        Ok(())
    }
}
