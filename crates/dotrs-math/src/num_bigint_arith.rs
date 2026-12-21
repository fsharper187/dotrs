use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use crate::num_bigint_core::BigInteger;

const KARATSUBA_THRESHOLD: usize = 32;

pub(crate) fn cmp_mag_limbs(a: &[u32], b: &[u32]) -> Ordering {
    let mut al = a.len();
    while al > 0 && a.get(al - 1).copied().unwrap_or(0) == 0 {
        al -= 1;
    }
    let mut bl = b.len();
    while bl > 0 && b.get(bl - 1).copied().unwrap_or(0) == 0 {
        bl -= 1;
    }
    match al.cmp(&bl) {
        Ordering::Equal => {
            for i in (0..al).rev() {
                let aw = a.get(i).copied().unwrap_or(0);
                let bw = b.get(i).copied().unwrap_or(0);
                if aw != bw {
                    return aw.cmp(&bw);
                }
            }
            Ordering::Equal
        }
        other => other,
    }
}

pub(crate) fn add_mag_limbs(a: &[u32], b: &[u32]) -> Vec<u32> {
    let len = a.len().max(b.len());
    let mut out = Vec::with_capacity(len + 1);
    let mut carry = 0u64;
    for i in 0..len {
        let aw = a.get(i).copied().unwrap_or(0) as u64;
        let bw = b.get(i).copied().unwrap_or(0) as u64;
        let sum = aw + bw + carry;
        out.push(sum as u32);
        carry = sum >> 32;
    }
    if carry != 0 {
        out.push(carry as u32);
    }
    out
}

/// 前提: `a >= b`（符号なし絶対値比較）。
pub(crate) fn sub_mag_limbs(a: &[u32], b: &[u32]) -> Vec<u32> {
    let len = a.len().max(b.len());
    let mut out = Vec::with_capacity(len);
    let mut borrow = 0i64;
    for i in 0..len {
        let aw = a.get(i).copied().unwrap_or(0) as i64;
        let bw = b.get(i).copied().unwrap_or(0) as i64;
        let mut diff = aw - bw - borrow;
        if diff < 0 {
            diff += 1i64 << 32;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out.push(diff as u32);
    }
    while let Some(&0) = out.last() {
        out.pop();
    }
    out
}

fn schoolbook_mul(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut out = vec![0u32; a.len() + b.len()];
    for (i, &aw) in a.iter().enumerate() {
        if aw == 0 {
            continue;
        }
        let aw64 = aw as u64;
        let mut carry = 0u64;
        for (j, &bw) in b.iter().enumerate() {
            if let Some(slot) = out.get_mut(i + j) {
                let prod = aw64 * (bw as u64) + (*slot as u64) + carry;
                *slot = prod as u32;
                carry = prod >> 32;
            }
        }
        let mut pos = i + b.len();
        while carry != 0 {
            if let Some(slot) = out.get_mut(pos) {
                let sum = (*slot as u64) + carry;
                *slot = sum as u32;
                carry = sum >> 32;
                pos += 1;
            } else {
                out.push(carry as u32);
                break;
            }
        }
    }
    while let Some(&0) = out.last() {
        out.pop();
    }
    out
}

fn add_into_shifted(dst: &mut Vec<u32>, src: &[u32], word_shift: usize) {
    if src.is_empty() {
        return;
    }
    let need = word_shift + src.len();
    if dst.len() < need {
        dst.resize(need, 0);
    }
    let mut carry = 0u64;
    for (i, &sw) in src.iter().enumerate() {
        if let Some(slot) = dst.get_mut(word_shift + i) {
            let sum = (*slot as u64) + (sw as u64) + carry;
            *slot = sum as u32;
            carry = sum >> 32;
        }
    }
    let mut pos = word_shift + src.len();
    while carry != 0 {
        if let Some(slot) = dst.get_mut(pos) {
            let sum = (*slot as u64) + carry;
            *slot = sum as u32;
            carry = sum >> 32;
            pos += 1;
        } else {
            dst.push(carry as u32);
            break;
        }
    }
}

/// 筆算と Karatsuba 分割統治のハイブリッド多倍長乗算（テストからの直接検証用にも公開）。
pub(crate) fn mul_schoolbook_public(a: &[u32], b: &[u32]) -> Vec<u32> {
    schoolbook_mul(a, b)
}

pub(crate) fn mul_karatsuba_limbs(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    if a.len() < KARATSUBA_THRESHOLD || b.len() < KARATSUBA_THRESHOLD {
        return schoolbook_mul(a, b);
    }
    let m = a.len().max(b.len()) / 2;
    let a0 = a.get(..m.min(a.len())).unwrap_or(&[]);
    let a1 = if a.len() > m {
        a.get(m..).unwrap_or(&[])
    } else {
        &[]
    };
    let b0 = b.get(..m.min(b.len())).unwrap_or(&[]);
    let b1 = if b.len() > m {
        b.get(m..).unwrap_or(&[])
    } else {
        &[]
    };

    let z0 = mul_karatsuba_limbs(a0, b0);
    let z2 = mul_karatsuba_limbs(a1, b1);
    let sa = add_mag_limbs(a0, a1);
    let sb = add_mag_limbs(b0, b1);
    let z_all = mul_karatsuba_limbs(sa.as_slice(), sb.as_slice());
    let z0_plus_z2 = add_mag_limbs(z0.as_slice(), z2.as_slice());
    let z1 = sub_mag_limbs(z_all.as_slice(), z0_plus_z2.as_slice());

    let mut out = vec![0u32; a.len() + b.len()];
    add_into_shifted(&mut out, z0.as_slice(), 0);
    add_into_shifted(&mut out, z1.as_slice(), m);
    add_into_shifted(&mut out, z2.as_slice(), 2 * m);
    while let Some(&0) = out.last() {
        out.pop();
    }
    out
}

pub(crate) fn mul_small_limbs(a: &[u32], factor: u32) -> Vec<u32> {
    if a.is_empty() || factor == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(a.len() + 1);
    let f = factor as u64;
    let mut carry = 0u64;
    for &aw in a {
        let p = (aw as u64) * f + carry;
        out.push(p as u32);
        carry = p >> 32;
    }
    if carry != 0 {
        out.push(carry as u32);
    }
    out
}

pub(crate) fn add_small_limbs(a: &mut Vec<u32>, val: u32) {
    let mut carry = val as u64;
    for slot in a.iter_mut() {
        if carry == 0 {
            return;
        }
        let s = (*slot as u64) + carry;
        *slot = s as u32;
        carry = s >> 32;
    }
    if carry != 0 {
        a.push(carry as u32);
    }
}

impl BigInteger {
    pub(crate) fn cmp_mag(&self, other: &Self) -> Ordering {
        self.with_limbs(|a| other.with_limbs(|b| cmp_mag_limbs(a, b)))
    }

    pub(crate) fn add_ref(&self, rhs: &Self) -> Self {
        if self.is_zero() {
            return rhs.clone();
        }
        if rhs.is_zero() {
            return self.clone();
        }
        if self.negative == rhs.negative {
            let limbs = self.with_limbs(|a| rhs.with_limbs(|b| add_mag_limbs(a, b)));
            Self::from_limbs(self.negative, limbs)
        } else {
            match self.cmp_mag(rhs) {
                Ordering::Equal => Self::ZERO,
                Ordering::Greater => {
                    let limbs = self.with_limbs(|a| rhs.with_limbs(|b| sub_mag_limbs(a, b)));
                    Self::from_limbs(self.negative, limbs)
                }
                Ordering::Less => {
                    let limbs = rhs.with_limbs(|a| self.with_limbs(|b| sub_mag_limbs(a, b)));
                    Self::from_limbs(rhs.negative, limbs)
                }
            }
        }
    }

    pub(crate) fn sub_ref(&self, rhs: &Self) -> Self {
        if rhs.is_zero() {
            return self.clone();
        }
        let neg_rhs = rhs.neg_ref();
        self.add_ref(&neg_rhs)
    }

    pub(crate) fn neg_ref(&self) -> Self {
        if self.is_zero() {
            Self::ZERO
        } else {
            Self {
                negative: !self.negative,
                repr: self.repr.clone(),
            }
        }
    }

    pub(crate) fn mul_ref(&self, rhs: &Self) -> Self {
        if self.is_zero() || rhs.is_zero() {
            return Self::ZERO;
        }
        let neg = self.negative ^ rhs.negative;
        let limbs = self.with_limbs(|a| rhs.with_limbs(|b| mul_karatsuba_limbs(a, b)));
        Self::from_limbs(neg, limbs)
    }

    /// テスト検証用: 筆算乗算のみで乗算を行う。
    pub fn mul_schoolbook_for_verify(&self, rhs: &Self) -> Self {
        if self.is_zero() || rhs.is_zero() {
            return Self::ZERO;
        }
        let neg = self.negative ^ rhs.negative;
        let limbs = self.with_limbs(|a| rhs.with_limbs(|b| mul_schoolbook_public(a, b)));
        Self::from_limbs(neg, limbs)
    }
}

impl Neg for BigInteger {
    type Output = Self;
    fn neg(self) -> Self {
        self.neg_ref()
    }
}
impl Neg for &BigInteger {
    type Output = BigInteger;
    fn neg(self) -> BigInteger {
        self.neg_ref()
    }
}

macro_rules! impl_bigint_binop {
    ($trait:ident, $method:ident, $assign:ident, $assign_method:ident, $helper:ident) => {
        impl $trait for BigInteger {
            type Output = Self;
            fn $method(self, rhs: Self) -> Self {
                self.$helper(&rhs)
            }
        }
        impl $trait<&BigInteger> for BigInteger {
            type Output = Self;
            fn $method(self, rhs: &Self) -> Self {
                self.$helper(rhs)
            }
        }
        impl $trait<BigInteger> for &BigInteger {
            type Output = BigInteger;
            fn $method(self, rhs: BigInteger) -> BigInteger {
                self.$helper(&rhs)
            }
        }
        impl $trait<&BigInteger> for &BigInteger {
            type Output = BigInteger;
            fn $method(self, rhs: &BigInteger) -> BigInteger {
                self.$helper(rhs)
            }
        }
        impl $assign for BigInteger {
            fn $assign_method(&mut self, rhs: Self) {
                *self = self.$helper(&rhs);
            }
        }
        impl $assign<&BigInteger> for BigInteger {
            fn $assign_method(&mut self, rhs: &Self) {
                *self = self.$helper(rhs);
            }
        }
    };
}

impl_bigint_binop!(Add, add, AddAssign, add_assign, add_ref);
impl_bigint_binop!(Sub, sub, SubAssign, sub_assign, sub_ref);
impl_bigint_binop!(Mul, mul, MulAssign, mul_assign, mul_ref);
