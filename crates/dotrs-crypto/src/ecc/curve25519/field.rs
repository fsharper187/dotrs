use crate::ct::{ct_eq_u8, ct_select_u64, zeroize_u64s};

const MASK51: u64 = (1u64 << 51) - 1;
const FOUR_P0: u64 = 4u64 * ((1u64 << 51) - 19);
const FOUR_P_REST: u64 = 4u64 * ((1u64 << 51) - 1);

/// 素体 $\mathbb{F}_{2^{255}-19}$ の元（$5 \times 51$-bit リム表現、リトルエンディアン）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FieldElement(pub(crate) [u64; 5]);

impl FieldElement {
    pub(crate) const ZERO: Self = Self([0, 0, 0, 0, 0]);
    pub(crate) const ONE: Self = Self([1, 0, 0, 0, 0]);
    pub(crate) const SQRT_M1: Self = Self::compute_sqrt_m1();

    /// `u64` 整数から素体の元をコンパイル時に構築します。
    pub(crate) const fn from_u64(v: u64) -> Self {
        Self([v & MASK51, v >> 51, 0, 0, 0])
    }

    const fn compute_sqrt_m1() -> Self {
        let two = Self::from_u64(2);
        let (t250, _) = two.pow250();
        let z8 = two.pow2k(t250, 3);
        z8.mul(&Self::from_u64(8)).canonical_const()
    }

    /// 32 バイト列から bit 255 をマスクした 5 リムおよび最上位ビットを取り出します。
    #[inline(always)]
    const fn unpack_255_le(bytes: &[u8; 32]) -> ([u64; 5], u8) {
        let [
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
            b8,
            b9,
            b10,
            b11,
            b12,
            b13,
            b14,
            b15,
            b16,
            b17,
            b18,
            b19,
            b20,
            b21,
            b22,
            b23,
            b24,
            b25,
            b26,
            b27,
            b28,
            b29,
            b30,
            b31,
        ] = *bytes;
        let sign = (b31 >> 7) & 1;
        let w0 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
        let w1 = u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
        let w2 = u64::from_le_bytes([b16, b17, b18, b19, b20, b21, b22, b23]);
        let w3 = u64::from_le_bytes([b24, b25, b26, b27, b28, b29, b30, b31 & 0x7F]);

        let l0 = w0 & MASK51;
        let l1 = ((w0 >> 51) | (w1 << 13)) & MASK51;
        let l2 = ((w1 >> 38) | (w2 << 26)) & MASK51;
        let l3 = ((w2 >> 25) | (w3 << 39)) & MASK51;
        let l4 = (w3 >> 12) & MASK51;
        ([l0, l1, l2, l3, l4], sign)
    }

    /// RFC 7748 §5 に従い最上位ビット 255 をマスクし、$u \ge p$ も $\bmod p$ として受理します。
    pub(crate) fn from_bytes_rfc7748(bytes: &[u8; 32]) -> Self {
        let (limbs, _) = Self::unpack_255_le(bytes);
        Self(limbs).canonical()
    }

    /// RFC 8032 §5.1.3 に従い符号ビットを分離し、非カノニカルな $y \ge p$ を定数時間で拒否します。
    pub(crate) fn from_bytes_canonical_255(bytes: &[u8; 32]) -> Option<(Self, u8)> {
        let (limbs, sign) = Self::unpack_255_le(bytes);
        let [l0, l1, l2, l3, l4] = limbs;
        let mut c = l0.wrapping_add(19) >> 51;
        c = l1.wrapping_add(c) >> 51;
        c = l2.wrapping_add(c) >> 51;
        c = l3.wrapping_add(c) >> 51;
        c = l4.wrapping_add(c) >> 51;
        if ct_eq_u8(c as u8, 0) == 1 {
            Some((Self(limbs), sign))
        } else {
            None
        }
    }

    /// 弱正規化（全リム $< 2^{51}$ へ 2 周キャリー伝播）。
    #[inline(always)]
    const fn reduce_weak_pass(mut l: [u64; 5]) -> [u64; 5] {
        let [mut l0, mut l1, mut l2, mut l3, mut l4] = l;
        let c0 = l0 >> 51;
        l0 &= MASK51;
        l1 += c0;
        let c1 = l1 >> 51;
        l1 &= MASK51;
        l2 += c1;
        let c2 = l2 >> 51;
        l2 &= MASK51;
        l3 += c2;
        let c3 = l3 >> 51;
        l3 &= MASK51;
        l4 += c3;
        let c4 = l4 >> 51;
        l4 &= MASK51;

        l0 += c4 * 19;
        let c0b = l0 >> 51;
        l0 &= MASK51;
        l1 += c0b;
        let c1b = l1 >> 51;
        l1 &= MASK51;
        l2 += c1b;
        l = [l0, l1, l2, l3, l4];
        l
    }

    /// コンパイル時用の定数時間完全正規化 $[0, p - 1]$。
    pub(crate) const fn canonical_const(self) -> Self {
        let [mut l0, mut l1, mut l2, mut l3, mut l4] =
            Self::reduce_weak_pass(Self::reduce_weak_pass(self.0));

        let mut q = l0.wrapping_add(19) >> 51;
        q = l1.wrapping_add(q) >> 51;
        q = l2.wrapping_add(q) >> 51;
        q = l3.wrapping_add(q) >> 51;
        q = l4.wrapping_add(q) >> 51;

        let mask = 0u64.wrapping_sub(q);
        l0 = l0.wrapping_add(19 & mask);

        let c0 = l0 >> 51;
        l0 &= MASK51;
        l1 += c0;
        let c1 = l1 >> 51;
        l1 &= MASK51;
        l2 += c1;
        let c2 = l2 >> 51;
        l2 &= MASK51;
        l3 += c2;
        let c3 = l3 >> 51;
        l3 &= MASK51;
        l4 = l4.wrapping_add(c3) & MASK51;

        Self([l0, l1, l2, l3, l4])
    }

    /// 一意なカノニカル範囲 $[0, p - 1]$ へ定数時間で正規化します。
    pub(crate) fn canonical(self) -> Self {
        let [mut l0, mut l1, mut l2, mut l3, mut l4] =
            Self::reduce_weak_pass(Self::reduce_weak_pass(self.0));

        let mut q = l0.wrapping_add(19) >> 51;
        q = l1.wrapping_add(q) >> 51;
        q = l2.wrapping_add(q) >> 51;
        q = l3.wrapping_add(q) >> 51;
        q = l4.wrapping_add(q) >> 51;

        l0 = l0.wrapping_add(ct_select_u64(0, 19, q as u8));

        let c0 = l0 >> 51;
        l0 &= MASK51;
        l1 += c0;
        let c1 = l1 >> 51;
        l1 &= MASK51;
        l2 += c1;
        let c2 = l2 >> 51;
        l2 &= MASK51;
        l3 += c2;
        let c3 = l3 >> 51;
        l3 &= MASK51;
        l4 = l4.wrapping_add(c3) & MASK51;

        Self([l0, l1, l2, l3, l4])
    }

    /// 32 バイトのリトルエンディアン一意表現へ変換します。
    pub(crate) fn to_bytes(self) -> [u8; 32] {
        let [l0, l1, l2, l3, l4] = self.canonical().0;
        let w0 = l0 | (l1 << 51);
        let w1 = (l1 >> 13) | (l2 << 38);
        let w2 = (l2 >> 26) | (l3 << 25);
        let w3 = (l3 >> 39) | (l4 << 12);

        let [b0, b1, b2, b3, b4, b5, b6, b7] = w0.to_le_bytes();
        let [b8, b9, b10, b11, b12, b13, b14, b15] = w1.to_le_bytes();
        let [b16, b17, b18, b19, b20, b21, b22, b23] = w2.to_le_bytes();
        let [b24, b25, b26, b27, b28, b29, b30, b31] = w3.to_le_bytes();
        [
            b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17, b18,
            b19, b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31,
        ]
    }

    /// 定数時間加算 `(self + rhs) mod p`。
    #[inline(always)]
    pub(crate) const fn add(&self, rhs: &Self) -> Self {
        let [a0, a1, a2, a3, a4] = self.0;
        let [b0, b1, b2, b3, b4] = rhs.0;
        Self(Self::reduce_weak_pass([
            a0 + b0,
            a1 + b1,
            a2 + b2,
            a3 + b3,
            a4 + b4,
        ]))
    }

    /// 定数時間減算 `(self - rhs) mod p`。
    #[inline(always)]
    pub(crate) const fn sub(&self, rhs: &Self) -> Self {
        let [a0, a1, a2, a3, a4] = self.0;
        let [b0, b1, b2, b3, b4] = rhs.0;
        Self(Self::reduce_weak_pass([
            a0 + FOUR_P0 - b0,
            a1 + FOUR_P_REST - b1,
            a2 + FOUR_P_REST - b2,
            a3 + FOUR_P_REST - b3,
            a4 + FOUR_P_REST - b4,
        ]))
    }

    /// 定数時間反元 `(-self) mod p`。
    #[inline(always)]
    pub(crate) const fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    /// 定数時間乗算 `(self * rhs) mod p`。
    pub(crate) const fn mul(&self, rhs: &Self) -> Self {
        let [a0, a1, a2, a3, a4] = self.0;
        let [b0, b1, b2, b3, b4] = rhs.0;

        let a0 = a0 as u128;
        let a1 = a1 as u128;
        let a2 = a2 as u128;
        let a3 = a3 as u128;
        let a4 = a4 as u128;

        let b0 = b0 as u128;
        let b1 = b1 as u128;
        let b2 = b2 as u128;
        let b3 = b3 as u128;
        let b4 = b4 as u128;

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mask = MASK51 as u128;
        let mut l0 = (t0 & mask) as u64;
        t1 += t0 >> 51;
        let mut l1 = (t1 & mask) as u64;
        t2 += t1 >> 51;
        let mut l2 = (t2 & mask) as u64;
        t3 += t2 >> 51;
        let l3 = (t3 & mask) as u64;
        t4 += t3 >> 51;
        let l4 = (t4 & mask) as u64;
        let c4 = t4 >> 51;

        t0 = (l0 as u128) + c4 * 19;
        l0 = (t0 & mask) as u64;
        let c0b = (t0 >> 51) as u64;
        l1 += c0b;
        let c1b = l1 >> 51;
        l1 &= MASK51;
        l2 += c1b;

        Self([l0, l1, l2, l3, l4])
    }

    /// 定数時間小定数乗算 `(self * rhs) mod p`（`rhs <= 2^{17}` 程度を想定）。
    #[inline(always)]
    pub(crate) const fn mul_u64(&self, rhs: u64) -> Self {
        let [a0, a1, a2, a3, a4] = self.0;
        let r = rhs as u128;
        let mask = MASK51 as u128;

        let mut t0 = (a0 as u128) * r;
        let mut l0 = (t0 & mask) as u64;
        let t1 = (a1 as u128) * r + (t0 >> 51);
        let mut l1 = (t1 & mask) as u64;
        let t2 = (a2 as u128) * r + (t1 >> 51);
        let mut l2 = (t2 & mask) as u64;
        let t3 = (a3 as u128) * r + (t2 >> 51);
        let l3 = (t3 & mask) as u64;
        let t4 = (a4 as u128) * r + (t3 >> 51);
        let l4 = (t4 & mask) as u64;
        let c4 = t4 >> 51;

        t0 = (l0 as u128) + c4 * 19;
        l0 = (t0 & mask) as u64;
        l1 += (t0 >> 51) as u64;
        let c1 = l1 >> 51;
        l1 &= MASK51;
        l2 += c1;

        Self([l0, l1, l2, l3, l4])
    }

    /// 定数時間平方 `(self^2) mod p`。
    #[inline(always)]
    pub(crate) const fn square(&self) -> Self {
        self.mul(self)
    }

    const fn pow2k(&self, mut x: Self, k: u32) -> Self {
        let mut i = 0u32;
        while i < k {
            x = x.square();
            i += 1;
        }
        x
    }

    /// 加算連鎖により `(self^{2^{250}-1}, self^{11}) mod p` を計算します。
    const fn pow250(&self) -> (Self, Self) {
        let z2 = self.square();
        let t2 = z2.mul(self);
        let z8 = self.pow2k(z2, 2);
        let z11 = z8.mul(&t2);

        let t4 = self.pow2k(t2, 2).mul(&t2);
        let t5 = self.pow2k(t4, 1).mul(self);
        let t10 = self.pow2k(t5, 5).mul(&t5);
        let t20 = self.pow2k(t10, 10).mul(&t10);
        let t40 = self.pow2k(t20, 20).mul(&t20);
        let t50 = self.pow2k(t40, 10).mul(&t10);
        let t100 = self.pow2k(t50, 50).mul(&t50);
        let t200 = self.pow2k(t100, 100).mul(&t100);
        let t250 = self.pow2k(t200, 50).mul(&t50);
        (t250, z11)
    }

    /// フェルマー小定理 $a^{p-2} \bmod p$ による定数時間乗法逆元。
    pub(crate) const fn invert(&self) -> Self {
        let (t250, z11) = self.pow250();
        self.pow2k(t250, 5).mul(&z11)
    }

    /// 平方根計算用の `self^{(p+3)/8} mod p` を定数時間で計算します。
    pub(crate) const fn pow_p_plus_3_div_8(&self) -> Self {
        let (t250, _) = self.pow250();
        let t252 = self.pow2k(t250, 2);
        t252.mul(&self.square())
    }

    /// `choice == 0` なら `a`、`choice != 0` なら `b` を定数時間で選択します。
    pub(crate) fn ct_select(a: &Self, b: &Self, choice: u8) -> Self {
        let [a0, a1, a2, a3, a4] = a.0;
        let [b0, b1, b2, b3, b4] = b.0;
        Self([
            ct_select_u64(a0, b0, choice),
            ct_select_u64(a1, b1, choice),
            ct_select_u64(a2, b2, choice),
            ct_select_u64(a3, b3, choice),
            ct_select_u64(a4, b4, choice),
        ])
    }

    /// 定数時間等価比較（等しければ `1`、異なれば `0`）。
    pub(crate) fn ct_eq(&self, rhs: &Self) -> u8 {
        let [a0, a1, a2, a3, a4] = self.canonical().0;
        let [b0, b1, b2, b3, b4] = rhs.canonical().0;
        let diff = (a0 ^ b0) | (a1 ^ b1) | (a2 ^ b2) | (a3 ^ b3) | (a4 ^ b4);
        let nonzero = ((diff | diff.wrapping_neg()) >> 63) as u8;
        nonzero ^ 1
    }

    /// 零元かどうかを定数時間で判定します（零元なら `1`、非ゼロなら `0`）。
    pub(crate) fn ct_is_zero(&self) -> u8 {
        self.ct_eq(&Self::ZERO)
    }

    /// カノニカル表現における最下位ビット（奇数なら `1`、偶数なら `0`）を返します。
    pub(crate) fn is_odd(&self) -> u8 {
        let [l0, _, _, _, _] = self.canonical().0;
        (l0 & 1) as u8
    }

    /// リム配列を安全にゼロクリアします。
    pub(crate) fn zeroize(&mut self) {
        zeroize_u64s(&mut self.0);
    }
}
