use crate::ct::{ct_eq_u8, zeroize_u64s};
use crate::ecc::{
    add_limbs_256, be_bytes_to_limbs_256, compute_mont_inv_neg, compute_r_mod_256,
    compute_r2_mod_256, ct_eq_limbs_256, ct_is_zero_limbs_256, ct_select_limbs_256,
    limbs_to_be_bytes_256, mont_mul_256, mont_mul_const_256, mont_reduce_256, sub_limbs_256,
};

/// NIST P-256 素体位数 $p = 2^{256} - 2^{224} + 2^{192} + 2^{96} - 1$（リトルエンディアン 4 リム）。
const P: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
];

/// $-p^{-1} \bmod 2^{64} = 1$。
const P_INV_NEG: u64 = compute_mont_inv_neg(0xFFFF_FFFF_FFFF_FFFF);

/// $R \bmod p = 2^{256} \bmod p$。
const R_MOD_P: [u64; 4] = compute_r_mod_256(&P);

/// $R^2 \bmod p = 2^{512} \bmod p$。
const R2_MOD_P: [u64; 4] = compute_r2_mod_256(&P);

/// フェルマー逆元用の指数 $p - 2$。
const P_MINUS_2: [u64; 4] = [
    0xFFFF_FFFF_FFFF_FFFD,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
];

/// 平方根計算用の指数 $(p + 1) / 4$（$p \equiv 3 \pmod 4$）。
const P_PLUS_1_DIV_4: [u64; 4] = [
    0x0000_0000_0000_0000,
    0x0000_0000_4000_0000,
    0x4000_0000_0000_0000,
    0x3FFF_FFFF_C000_0000,
];

/// NIST P-256 曲線係数 $b$（通常表現・リトルエンディアン 4 リム）。
const B_CANONICAL: [u64; 4] = [
    0x3BCE_3C3E_27D2_604B,
    0x651D_06B0_CC53_B0F6,
    0xB3EB_BD55_7698_86BC,
    0x5AC6_35D8_AA3A_93E7,
];

/// NIST P-256 素体 $\mathbb{F}_p$ の元（内部では常時正規化されたモンゴメリ表現 $x R \bmod p$ を保持）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FieldElement(pub(crate) [u64; 4]);

impl FieldElement {
    pub(crate) const ZERO: Self = Self([0, 0, 0, 0]);
    pub(crate) const ONE: Self = Self(R_MOD_P);
    pub(crate) const B: Self = Self::from_canonical_const(B_CANONICAL);

    /// 通常表現の 4 リム定数をコンパイル時にモンゴメリ表現へ変換します。
    pub(crate) const fn from_canonical_const(limbs: [u64; 4]) -> Self {
        Self(mont_mul_const_256(&limbs, &R2_MOD_P, &P, P_INV_NEG))
    }

    /// 32 バイトのビッグエンディアン表現を検証し、$0 \le x < p$ であれば生成します。
    pub(crate) fn from_be_bytes_strict(bytes: &[u8; 32]) -> Option<Self> {
        let limbs = be_bytes_to_limbs_256(bytes);
        let (_, borrow) = sub_limbs_256(&limbs, &P);
        if ct_eq_u8(borrow as u8, 1) == 1 {
            Some(Self(mont_mul_256(&limbs, &R2_MOD_P, &P, P_INV_NEG)))
        } else {
            None
        }
    }

    /// 内部のモンゴメリ表現から通常表現 $[0, p - 1]$ へ変換します。
    fn to_canonical_limbs(self) -> [u64; 4] {
        let [l0, l1, l2, l3] = self.0;
        mont_reduce_256([l0, l1, l2, l3, 0, 0, 0, 0], &P, P_INV_NEG)
    }

    /// 32 バイトのビッグエンディアン表現へ変換します。
    pub(crate) fn to_be_bytes(self) -> [u8; 32] {
        limbs_to_be_bytes_256(&self.to_canonical_limbs())
    }

    /// 零元かどうかを定数時間で判定します。
    pub(crate) fn is_zero(&self) -> bool {
        ct_is_zero_limbs_256(&self.0) == 1
    }

    /// 通常表現における最下位ビット（奇数なら `1`、偶数なら `0`）を定数時間で返します。
    pub(crate) fn is_odd(&self) -> u8 {
        let [l0, _, _, _] = self.to_canonical_limbs();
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

    /// 定数時間モンゴメリ乗算 `(self * rhs) mod p`。
    pub(crate) fn mul(&self, rhs: &Self) -> Self {
        Self(mont_mul_256(&self.0, &rhs.0, &P, P_INV_NEG))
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
