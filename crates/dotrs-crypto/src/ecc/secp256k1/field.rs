use crate::ct::{ct_eq_u8, zeroize_u64s};
use crate::ecc::{
    adc64, add_limbs_256, be_bytes_to_limbs_256, ct_eq_limbs_256, ct_is_zero_limbs_256,
    ct_select_limbs_256, limbs_to_be_bytes_256, mac64, sub_limbs_256,
};

/// `secp256k1` 素体位数 $p = 2^{256} - 2^{32} - 977$（リトルエンディアン 4 リム）。
const P: [u64; 4] = [
    0xFFFF_FFFE_FFFF_FC2F,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
];

/// $2^{256} - p = 2^{32} + 977$。
const P_REDUCTION_C: u64 = 0x0000_0001_0000_03D1;

/// フェルマー逆元用の指数 $p - 2$。
const P_MINUS_2: [u64; 4] = [
    0xFFFF_FFFE_FFFF_FC2D,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
];

/// 平方根計算用の指数 $(p + 1) / 4$（$p \equiv 3 \pmod 4$）。
const P_PLUS_1_DIV_4: [u64; 4] = [
    0xFFFF_FFFF_BFFF_FF0C,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x3FFF_FFFF_FFFF_FFFF,
];

/// `secp256k1` 素体 $\mathbb{F}_p$ の元（常に正規化値 $0 \le x < p$）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FieldElement(pub(crate) [u64; 4]);

impl FieldElement {
    pub(crate) const ZERO: Self = Self([0, 0, 0, 0]);
    pub(crate) const ONE: Self = Self([1, 0, 0, 0]);
    pub(crate) const B: Self = Self([7, 0, 0, 0]);
    pub(crate) const B3: Self = Self([21, 0, 0, 0]);

    /// 32 バイトのビッグエンディアン表現を検証し、$0 \le x < p$ であれば生成します。
    pub(crate) fn from_be_bytes_strict(bytes: &[u8; 32]) -> Option<Self> {
        let limbs = be_bytes_to_limbs_256(bytes);
        let (_, borrow) = sub_limbs_256(&limbs, &P);
        if ct_eq_u8(borrow as u8, 1) == 1 {
            Some(Self(limbs))
        } else {
            None
        }
    }

    /// 32 バイトのビッグエンディアン表現へ変換します。
    pub(crate) fn to_be_bytes(self) -> [u8; 32] {
        limbs_to_be_bytes_256(&self.0)
    }

    /// 零元かどうかを定数時間で判定します（`0` または `1` ではなく `bool` 相当）。
    pub(crate) fn is_zero(&self) -> bool {
        ct_is_zero_limbs_256(&self.0) == 1
    }

    /// 奇数かどうか（最下位ビット）を定数時間で返します（`0` または `1`）。
    pub(crate) fn is_odd(&self) -> u8 {
        let [l0, _, _, _] = self.0;
        (l0 & 1) as u8
    }

    /// 定数時間等価比較（等しければ `1`、異なれば `0`）。
    pub(crate) fn ct_eq(&self, rhs: &Self) -> u8 {
        ct_eq_limbs_256(&self.0, &rhs.0)
    }

    /// `choice == 0` なら `a`、`choice != 0` なら `b` を定数時間で選択します。
    pub(crate) fn ct_select(a: &Self, b: &Self, choice: u8) -> Self {
        Self(ct_select_limbs_256(&a.0, &b.0, choice))
    }

    /// 定数時間加算 `(self + rhs) mod p`。
    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let (sum, carry) = add_limbs_256(&self.0, &rhs.0);
        let (diff, borrow) = sub_limbs_256(&sum, &P);
        // carry == borrow なら sum >= P なので diff を選択、carry != borrow なら underflow なので sum を選択
        let underflow = ct_eq_u8(carry as u8, borrow as u8) ^ 1;
        Self(ct_select_limbs_256(&diff, &sum, underflow))
    }

    /// 定数時間減算 `(self - rhs) mod p`。
    pub(crate) fn sub(&self, rhs: &Self) -> Self {
        let (diff, borrow) = sub_limbs_256(&self.0, &rhs.0);
        let (diff_plus_p, _) = add_limbs_256(&diff, &P);
        Self(ct_select_limbs_256(&diff, &diff_plus_p, borrow as u8))
    }

    /// 定数時間反元 `(-self) mod p`。
    pub(crate) fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    /// 512-bit 積 `[r0..r7]` を疑似メルセンヌ素数 $p = 2^{256} - C$ で定数時間縮約します。
    #[inline(always)]
    fn reduce_wide(r: [u64; 8]) -> Self {
        let [r0, r1, r2, r3, r4, r5, r6, r7] = r;

        // 1 段目畳み込み: [r0..r3] + [r4..r7] * C -> ([t0..t3], t4)
        let (t0, c) = mac64(r0, r4, P_REDUCTION_C, 0);
        let (t1, c) = mac64(r1, r5, P_REDUCTION_C, c);
        let (t2, c) = mac64(r2, r6, P_REDUCTION_C, c);
        let (t3, t4) = mac64(r3, r7, P_REDUCTION_C, c);

        // 2 段目畳み込み: t4 * C は最大 C^2 < 2^65 のため u128 で厳密に扱う
        let m = (t4 as u128).wrapping_mul(P_REDUCTION_C as u128);
        let m_lo = m as u64;
        let m_hi = (m >> 64) as u64;

        let (u0, c) = adc64(t0, m_lo, 0);
        let (u1, c) = adc64(t1, m_hi, c);
        let (u2, c) = adc64(t2, 0, c);
        let (u3, u4) = adc64(t3, 0, c);

        // u < 2p が保証されているため 1 回の定数時間条件減算で [0, p - 1] へ収まる
        let u = [u0, u1, u2, u3];
        let (diff, borrow) = sub_limbs_256(&u, &P);
        let underflow = ct_eq_u8(u4 as u8, borrow as u8) ^ 1;
        Self(ct_select_limbs_256(&diff, &u, underflow))
    }

    /// 定数時間乗算 `(self * rhs) mod p`。
    pub(crate) fn mul(&self, rhs: &Self) -> Self {
        let [a0, a1, a2, a3] = self.0;
        let [b0, b1, b2, b3] = rhs.0;

        let (r0, c) = mac64(0, a0, b0, 0);
        let (r1, c) = mac64(0, a0, b1, c);
        let (r2, c) = mac64(0, a0, b2, c);
        let (r3, r4) = mac64(0, a0, b3, c);

        let (r1, c) = mac64(r1, a1, b0, 0);
        let (r2, c) = mac64(r2, a1, b1, c);
        let (r3, c) = mac64(r3, a1, b2, c);
        let (r4, r5) = mac64(r4, a1, b3, c);

        let (r2, c) = mac64(r2, a2, b0, 0);
        let (r3, c) = mac64(r3, a2, b1, c);
        let (r4, c) = mac64(r4, a2, b2, c);
        let (r5, r6) = mac64(r5, a2, b3, c);

        let (r3, c) = mac64(r3, a3, b0, 0);
        let (r4, c) = mac64(r4, a3, b1, c);
        let (r5, c) = mac64(r5, a3, b2, c);
        let (r6, r7) = mac64(r6, a3, b3, c);

        Self::reduce_wide([r0, r1, r2, r3, r4, r5, r6, r7])
    }

    /// 定数時間平方 `(self^2) mod p`。
    pub(crate) fn square(&self) -> Self {
        self.mul(self)
    }

    /// 固定公開指数 `exp` による定数時間べき乗 `self^exp mod p`。
    fn pow_fixed(&self, exp: &[u64; 4]) -> Self {
        let [e0, e1, e2, e3] = *exp;
        let mut acc = Self::ONE;
        for limb in [e3, e2, e1, e0] {
            for shift in (0..64).rev() {
                acc = acc.square();
                let mul_acc = acc.mul(self);
                let bit = ((limb >> shift) & 1) as u8;
                acc = Self::ct_select(&acc, &mul_acc, bit);
            }
        }
        acc
    }

    /// フェルマー小定理 $a^{p-2} \bmod p$ による定数時間乗法逆元（`0` に対しては `0`）。
    pub(crate) fn invert(&self) -> Self {
        self.pow_fixed(&P_MINUS_2)
    }

    /// 平方根 `sqrt(self) mod p` を計算し、指定パリティ `want_odd`（`0` または `1`）に一致する解を返します。
    ///
    /// 非平方残余の場合は `None` を返します。
    pub(crate) fn sqrt_with_parity(&self, want_odd: u8) -> Option<Self> {
        let cand = self.pow_fixed(&P_PLUS_1_DIV_4);
        let neg_cand = cand.neg();
        let parity_mismatch = (cand.is_odd() ^ (want_odd & 1)) & 1;
        let y = Self::ct_select(&cand, &neg_cand, parity_mismatch);

        let sq_ok = y.square().ct_eq(self);
        let parity_ok = ct_eq_u8(y.is_odd(), want_odd & 1);
        if (sq_ok & parity_ok) == 1 {
            Some(y)
        } else {
            None
        }
    }

    /// メモリ内容を安全にゼロクリアします。
    pub(crate) fn zeroize(&mut self) {
        zeroize_u64s(&mut self.0);
    }
}
