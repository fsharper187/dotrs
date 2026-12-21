use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::hash::{Hash, Hasher};

use crate::error::{MathError, MathErrorKind};
use crate::ieee_bits::scale_b_f64;

#[derive(Clone, Debug)]
pub(crate) enum BigRepr {
    /// 絶対値 `0..=u128::MAX`（最大 4 リム、ゼロアロケーション）
    Inline(u128),
    /// 絶対値 `> u128::MAX`（リトルエンディアン 32-bit リム、5 リム以上、最上位リム非ゼロ）
    Heap(Vec<u32>),
}

/// 任意精度符号付き整数（.NET の `System.Numerics.BigInteger` 相当）。
///
/// 小整数（`|x| <= u128::MAX`）はヒープ確保なしでインライン保持し、
/// 超過時は 32 ビットリム配列で自動拡張します。
#[derive(Clone, Debug)]
pub struct BigInteger {
    pub(crate) negative: bool,
    pub(crate) repr: BigRepr,
}

impl Default for BigInteger {
    fn default() -> Self {
        Self::ZERO
    }
}

impl BigInteger {
    pub const ZERO: Self = Self {
        negative: false,
        repr: BigRepr::Inline(0),
    };
    pub const ONE: Self = Self {
        negative: false,
        repr: BigRepr::Inline(1),
    };
    pub const MINUS_ONE: Self = Self {
        negative: true,
        repr: BigRepr::Inline(1),
    };

    /// リトルエンディアン 32-bit リム配列から一意正規化済みの `BigInteger` を構築する。
    pub(crate) fn from_limbs(negative: bool, mut limbs: Vec<u32>) -> Self {
        while let Some(&0) = limbs.last() {
            limbs.pop();
        }
        match limbs.as_slice() {
            [] => Self::ZERO,
            [a] => Self {
                negative,
                repr: BigRepr::Inline(*a as u128),
            },
            [a, b] => Self {
                negative,
                repr: BigRepr::Inline((*a as u128) | ((*b as u128) << 32)),
            },
            [a, b, c] => Self {
                negative,
                repr: BigRepr::Inline((*a as u128) | ((*b as u128) << 32) | ((*c as u128) << 64)),
            },
            [a, b, c, d] => Self {
                negative,
                repr: BigRepr::Inline(
                    (*a as u128)
                        | ((*b as u128) << 32)
                        | ((*c as u128) << 64)
                        | ((*d as u128) << 96),
                ),
            },
            _ => Self {
                negative,
                repr: BigRepr::Heap(limbs),
            },
        }
    }

    /// 絶対値のリトルエンディアン 32-bit リム列を参照するためのヘルパ（ゼロは空スライス）。
    pub(crate) fn with_limbs<R>(&self, f: impl FnOnce(&[u32]) -> R) -> R {
        match &self.repr {
            BigRepr::Inline(0) => f(&[]),
            BigRepr::Inline(v) => {
                let l0 = *v as u32;
                let l1 = (*v >> 32) as u32;
                let l2 = (*v >> 64) as u32;
                let l3 = (*v >> 96) as u32;
                if l3 != 0 {
                    f(&[l0, l1, l2, l3])
                } else if l2 != 0 {
                    f(&[l0, l1, l2])
                } else if l1 != 0 {
                    f(&[l0, l1])
                } else {
                    f(&[l0])
                }
            }
            BigRepr::Heap(vec) => f(vec.as_slice()),
        }
    }

    pub const fn from_i8(v: i8) -> Self {
        Self::from_i128(v as i128)
    }
    pub const fn from_i16(v: i16) -> Self {
        Self::from_i128(v as i128)
    }
    pub const fn from_i32(v: i32) -> Self {
        Self::from_i128(v as i128)
    }
    pub const fn from_i64(v: i64) -> Self {
        Self::from_i128(v as i128)
    }
    pub const fn from_isize(v: isize) -> Self {
        Self::from_i128(v as i128)
    }
    pub const fn from_i128(v: i128) -> Self {
        if v == 0 {
            Self::ZERO
        } else {
            Self {
                negative: v < 0,
                repr: BigRepr::Inline(v.unsigned_abs()),
            }
        }
    }
    pub const fn from_u8(v: u8) -> Self {
        Self::from_u128(v as u128)
    }
    pub const fn from_u16(v: u16) -> Self {
        Self::from_u128(v as u128)
    }
    pub const fn from_u32(v: u32) -> Self {
        Self::from_u128(v as u128)
    }
    pub const fn from_u64(v: u64) -> Self {
        Self::from_u128(v as u128)
    }
    pub const fn from_usize(v: usize) -> Self {
        Self::from_u128(v as u128)
    }
    pub const fn from_u128(v: u128) -> Self {
        Self {
            negative: false,
            repr: BigRepr::Inline(v),
        }
    }

    pub const fn is_zero(&self) -> bool {
        matches!(self.repr, BigRepr::Inline(0))
    }

    pub const fn is_one(&self) -> bool {
        !self.negative && matches!(self.repr, BigRepr::Inline(1))
    }

    pub fn is_even(&self) -> bool {
        match &self.repr {
            BigRepr::Inline(v) => (v & 1) == 0,
            BigRepr::Heap(v) => v.first().is_none_or(|&w| (w & 1) == 0),
        }
    }

    pub const fn sign(&self) -> i32 {
        if self.is_zero() {
            0
        } else if self.negative {
            -1
        } else {
            1
        }
    }

    /// 正の 2 のべき乗かを判定します（`<= 0` は `false`、`.NET` `IsPowerOfTwo` 準拠）。
    pub fn is_power_of_two(&self) -> bool {
        if self.negative || self.is_zero() {
            return false;
        }
        self.with_limbs(|limbs| {
            let mut found_one = false;
            for &w in limbs {
                if w == 0 {
                    continue;
                }
                if found_one || !w.is_power_of_two() {
                    return false;
                }
                found_one = true;
            }
            found_one
        })
    }

    pub fn abs(&self) -> Self {
        if !self.negative {
            return self.clone();
        }
        Self {
            negative: false,
            repr: self.repr.clone(),
        }
    }

    pub fn min<'a>(&'a self, other: &'a Self) -> &'a Self {
        if self <= other { self } else { other }
    }

    pub fn max<'a>(&'a self, other: &'a Self) -> &'a Self {
        if self >= other { self } else { other }
    }

    pub fn try_clamp(&self, min: &Self, max: &Self) -> Result<Self, MathError> {
        if min > max {
            return Err(MathError::new(
                MathErrorKind::InvalidRange,
                "BigInteger::try_clamp の最小値が最大値を上回っています",
            ));
        }
        if self < min {
            Ok(min.clone())
        } else if self > max {
            Ok(max.clone())
        } else {
            Ok(self.clone())
        }
    }

    pub fn try_to_u128(&self) -> Option<u128> {
        if self.negative {
            return None;
        }
        match self.repr {
            BigRepr::Inline(v) => Some(v),
            BigRepr::Heap(_) => None,
        }
    }

    pub fn try_to_i128(&self) -> Option<i128> {
        match self.repr {
            BigRepr::Inline(v) => {
                if !self.negative {
                    i128::try_from(v).ok()
                } else if v == (1u128 << 127) {
                    Some(i128::MIN)
                } else {
                    i128::try_from(v).ok().map(|x| -x)
                }
            }
            BigRepr::Heap(_) => None,
        }
    }

    pub fn try_to_u64(&self) -> Option<u64> {
        u64::try_from(self.try_to_u128()?).ok()
    }
    pub fn try_to_u32(&self) -> Option<u32> {
        u32::try_from(self.try_to_u128()?).ok()
    }
    pub fn try_to_u16(&self) -> Option<u16> {
        u16::try_from(self.try_to_u128()?).ok()
    }
    pub fn try_to_u8(&self) -> Option<u8> {
        u8::try_from(self.try_to_u128()?).ok()
    }
    pub fn try_to_usize(&self) -> Option<usize> {
        usize::try_from(self.try_to_u128()?).ok()
    }
    pub fn try_to_i64(&self) -> Option<i64> {
        i64::try_from(self.try_to_i128()?).ok()
    }
    pub fn try_to_i32(&self) -> Option<i32> {
        i32::try_from(self.try_to_i128()?).ok()
    }
    pub fn try_to_i16(&self) -> Option<i16> {
        i16::try_from(self.try_to_i128()?).ok()
    }
    pub fn try_to_i8(&self) -> Option<i8> {
        i8::try_from(self.try_to_i128()?).ok()
    }
    pub fn try_to_isize(&self) -> Option<isize> {
        isize::try_from(self.try_to_i128()?).ok()
    }

    /// 絶対値の有効ビット長を返す（内部用: `0` は `0`）。
    pub(crate) fn mag_bit_length(&self) -> usize {
        self.with_limbs(|limbs| {
            let Some(&top) = limbs.last() else {
                return 0;
            };
            (limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
        })
    }

    /// `.NET 11` `BigInteger.GetBitLength()` 互換のビット長を返します（負数 `-m` は `bit_len(m - 1)`）。
    pub fn get_bit_length(&self) -> usize {
        if self.is_zero() {
            return 0;
        }
        if !self.negative {
            return self.mag_bit_length();
        }
        let mag_minus_one = self.abs_minus_one_limbs();
        bit_len_of_limbs(mag_minus_one.as_slice())
    }

    /// 負数時の `|self| - 1` のリム列を返す（内部用）。
    pub(crate) fn abs_minus_one_limbs(&self) -> Vec<u32> {
        self.with_limbs(|limbs| {
            let mut out = limbs.to_vec();
            for slot in out.iter_mut() {
                if *slot != 0 {
                    *slot -= 1;
                    break;
                }
                *slot = u32::MAX;
            }
            while let Some(&0) = out.last() {
                out.pop();
            }
            out
        })
    }

    /// IEEE 754 `f64` へ最近接偶数丸めで変換します（指数 1024 以上は `±∞`）。
    pub fn to_f64(&self) -> f64 {
        if self.is_zero() {
            return 0.0;
        }
        let bits_len = self.mag_bit_length();
        if bits_len > 1024 {
            return if self.negative {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            };
        }
        let (mant53, round_bit, sticky) = self.with_limbs(|limbs| {
            let top_idx = limbs.len() - 1;
            let shift_top = bits_len - 1;
            // 最上位から 53 ビット + guard/sticky を抽出
            let mut acc = 0u64;
            let mut fetched = 0usize;
            let mut idx = top_idx as isize;
            let top_bits = (bits_len - top_idx * 32) as u32;
            let mut cur_word = limbs.get(top_idx).copied().unwrap_or(0);
            let mut avail = top_bits;
            let mut sticky_any = false;
            let mut guard = 0u64;

            while fetched < 54 && idx >= 0 {
                let need = 54 - fetched;
                if avail <= need as u32 {
                    let mask = if avail == 32 {
                        u32::MAX
                    } else {
                        (1u32 << avail) - 1
                    };
                    let chunk = (cur_word & mask) as u64;
                    acc = (acc << avail) | chunk;
                    fetched += avail as usize;
                    idx -= 1;
                    if idx >= 0 {
                        cur_word = limbs.get(idx as usize).copied().unwrap_or(0);
                        avail = 32;
                    } else {
                        avail = 0;
                    }
                } else {
                    let drop = avail - (need as u32);
                    let mask = if need == 32 {
                        u32::MAX
                    } else {
                        (1u32 << need) - 1
                    };
                    let chunk = ((cur_word >> drop) & mask) as u64;
                    acc = (acc << need) | chunk;
                    fetched += need;
                    let low_mask = (1u32 << drop) - 1;
                    if (cur_word & low_mask) != 0 {
                        sticky_any = true;
                    }
                    idx -= 1;
                    break;
                }
            }
            while idx >= 0 {
                if limbs.get(idx as usize).copied().unwrap_or(0) != 0 {
                    sticky_any = true;
                    break;
                }
                idx -= 1;
            }
            let _ = shift_top;
            let m53 = if fetched <= 53 {
                acc << (53 - fetched)
            } else {
                guard = acc & 1;
                acc >> 1
            };
            (m53, guard, sticky_any)
        });
        let mut rounded = mant53;
        let mut exp = (bits_len - 1) as i32;
        if round_bit != 0 && (sticky || (rounded & 1) != 0) {
            rounded += 1;
            if rounded >= (1u64 << 53) {
                rounded >>= 1;
                exp += 1;
            }
        }
        if exp > 1023 {
            return if self.negative {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            };
        }
        let mag = scale_b_f64(rounded as f64, exp - 52);
        if self.negative { -mag } else { mag }
    }

    /// `.NET 11` 互換のリトルエンディアンバイト列から復元します。
    pub fn from_bytes_le(bytes: &[u8], is_unsigned: bool) -> Self {
        if bytes.is_empty() {
            return Self::ZERO;
        }
        let last = bytes.last().copied().unwrap_or(0);
        let negative = !is_unsigned && (last & 0x80) != 0;
        let limb_count = bytes.len().div_ceil(4);
        let mut limbs = Vec::with_capacity(limb_count);
        for chunk in bytes.chunks(4) {
            let mut word = if negative { u32::MAX } else { 0u32 };
            for (i, &b) in chunk.iter().enumerate() {
                let shift = (i as u32) * 8;
                word = (word & !(0xFFu32 << shift)) | ((b as u32) << shift);
            }
            limbs.push(word);
        }
        if negative {
            // 2 の補数から絶対値へ反転: (!w) + 1
            let mut carry = 1u64;
            for slot in limbs.iter_mut() {
                let sum = (!*slot as u64) + carry;
                *slot = sum as u32;
                carry = sum >> 32;
            }
            if carry != 0 {
                limbs.push(carry as u32);
            }
        }
        Self::from_limbs(negative, limbs)
    }

    /// `.NET 11` 互換のビッグエンディアンバイト列から復元します。
    pub fn from_bytes_be(bytes: &[u8], is_unsigned: bool) -> Self {
        let mut rev = Vec::with_capacity(bytes.len());
        rev.extend(bytes.iter().copied().rev());
        Self::from_bytes_le(&rev, is_unsigned)
    }

    /// `.NET 11` 互換のリトルエンディアンバイト列へ変換します（負数かつ `is_unsigned == true` 時は `Err`）。
    pub fn try_to_bytes_le(&self, is_unsigned: bool) -> Result<Vec<u8>, MathError> {
        if self.is_zero() {
            return Ok(vec![0u8]);
        }
        if is_unsigned && self.negative {
            return Err(MathError::new(
                MathErrorKind::Overflow,
                "負の BigInteger は符号なしバイト列へ変換できません",
            ));
        }
        if !self.negative {
            let mut out = self.mag_to_bytes_le();
            if !is_unsigned && out.last().is_some_and(|&b| (b & 0x80) != 0) {
                out.push(0x00);
            }
            return Ok(out);
        }
        // 負数の 2 の補数バイト列
        let mag = self.mag_to_bytes_le();
        let mut out = Vec::with_capacity(mag.len() + 1);
        let mut carry = 1u16;
        for &b in &mag {
            let s = ((!b) as u16) + carry;
            out.push(s as u8);
            carry = s >> 8;
        }
        while out.len() > 1 {
            let len = out.len();
            let last = out.get(len - 1).copied().unwrap_or(0);
            let prev = out.get(len - 2).copied().unwrap_or(0);
            if last == 0xFF && (prev & 0x80) != 0 {
                out.pop();
            } else {
                break;
            }
        }
        if out.last().is_some_and(|&b| (b & 0x80) == 0) {
            out.push(0xFF);
        }
        Ok(out)
    }

    /// リトルエンディアンバイト列へ変換します（負数かつ `is_unsigned` 時は符号付き表現にフォールバック）。
    pub fn to_bytes_le(&self, is_unsigned: bool) -> Vec<u8> {
        match self.try_to_bytes_le(is_unsigned) {
            Ok(v) => v,
            Err(_) => self.try_to_bytes_le(false).unwrap_or_else(|_| vec![0u8]),
        }
    }

    /// `.NET 11` 互換のビッグエンディアンバイト列へ変換します（負数かつ `is_unsigned == true` 時は `Err`）。
    pub fn try_to_bytes_be(&self, is_unsigned: bool) -> Result<Vec<u8>, MathError> {
        let mut bytes = self.try_to_bytes_le(is_unsigned)?;
        bytes.reverse();
        Ok(bytes)
    }

    /// ビッグエンディアンバイト列へ変換します。
    pub fn to_bytes_be(&self, is_unsigned: bool) -> Vec<u8> {
        let mut bytes = self.to_bytes_le(is_unsigned);
        bytes.reverse();
        bytes
    }

    /// `.NET 11` `BigInteger.GetByteCount(isUnsigned)` 互換のバイト長を返します（負数かつ `is_unsigned == true` 時は `Err`）。
    pub fn get_byte_count(&self, is_unsigned: bool) -> Result<usize, MathError> {
        if self.is_zero() {
            return Ok(1);
        }
        if !self.negative {
            let bl = self.mag_bit_length();
            return Ok(if is_unsigned {
                bl.div_ceil(8)
            } else {
                (bl + 1).div_ceil(8)
            });
        }
        if is_unsigned {
            return Err(MathError::new(
                MathErrorKind::Overflow,
                "負の BigInteger の符号なしバイト数は取得できません",
            ));
        }
        let m1_bits = bit_len_of_limbs(self.abs_minus_one_limbs().as_slice());
        Ok((m1_bits + 1).div_ceil(8))
    }

    fn mag_to_bytes_le(&self) -> Vec<u8> {
        self.with_limbs(|limbs| {
            let mut out = Vec::with_capacity(limbs.len() * 4);
            for &w in limbs {
                out.extend_from_slice(&w.to_le_bytes());
            }
            while out.len() > 1 && out.last() == Some(&0) {
                out.pop();
            }
            out
        })
    }
}

pub(crate) fn bit_len_of_limbs(limbs: &[u32]) -> usize {
    let mut len = limbs.len();
    while len > 0 && limbs.get(len - 1).copied().unwrap_or(0) == 0 {
        len -= 1;
    }
    if len == 0 {
        return 0;
    }
    let top = limbs.get(len - 1).copied().unwrap_or(0);
    (len - 1) * 32 + (32 - top.leading_zeros() as usize)
}

impl PartialEq for BigInteger {
    fn eq(&self, other: &Self) -> bool {
        if self.negative != other.negative {
            return false;
        }
        match (&self.repr, &other.repr) {
            (BigRepr::Inline(a), BigRepr::Inline(b)) => a == b,
            (BigRepr::Heap(a), BigRepr::Heap(b)) => a == b,
            _ => false,
        }
    }
}
impl Eq for BigInteger {}

impl Hash for BigInteger {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.negative.hash(state);
        self.with_limbs(|limbs| {
            limbs.len().hash(state);
            for &w in limbs {
                w.hash(state);
            }
        });
    }
}

impl Ord for BigInteger {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.negative, other.negative) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => self.cmp_mag(other),
            (true, true) => other.cmp_mag(self),
        }
    }
}
impl PartialOrd for BigInteger {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

macro_rules! impl_from_prim {
    ($t:ty, $fn_name:ident) => {
        impl From<$t> for BigInteger {
            fn from(value: $t) -> Self {
                Self::$fn_name(value)
            }
        }
    };
}
impl_from_prim!(i8, from_i8);
impl_from_prim!(i16, from_i16);
impl_from_prim!(i32, from_i32);
impl_from_prim!(i64, from_i64);
impl_from_prim!(i128, from_i128);
impl_from_prim!(isize, from_isize);
impl_from_prim!(u8, from_u8);
impl_from_prim!(u16, from_u16);
impl_from_prim!(u32, from_u32);
impl_from_prim!(u64, from_u64);
impl_from_prim!(u128, from_u128);
impl_from_prim!(usize, from_usize);
