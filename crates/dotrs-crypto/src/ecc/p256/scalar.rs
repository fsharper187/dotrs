use crate::ct::{Zeroize, ct_eq_u8, zeroize_u64s};
use crate::ecc::{
    add_limbs_256, be_bytes_to_limbs_256, compute_mont_inv_neg, compute_r_mod_256,
    compute_r2_mod_256, ct_is_zero_limbs_256, ct_select_limbs_256, limbs_to_be_bytes_256,
    mont_mul_256, mont_reduce_256, sub_limbs_256,
};

/// NIST P-256 群位数 $n$ のビッグエンディアン表現。
pub(crate) const ORDER_N_BE: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

/// 群位数 $n$（リトルエンディアン 4 リム）。
const N: [u64; 4] = [
    0xF3B9_CAC2_FC63_2551,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
];

/// 半位数 $\lfloor n / 2 \rfloor$（Low-S 正規化判定上限）。
const HALF_N: [u64; 4] = [
    0x79DC_E561_7E31_92A8,
    0xDE73_7D56_D38B_CF42,
    0x7FFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_8000_0000,
];

/// フェルマー逆元用の指数 $n - 2$。
const N_MINUS_2: [u64; 4] = [
    0xF3B9_CAC2_FC63_254F,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
];

/// $-n^{-1} \bmod 2^{64}$。
const N_INV_NEG: u64 = compute_mont_inv_neg(0xF3B9_CAC2_FC63_2551);

/// $R \bmod n = 2^{256} \bmod n$。
const R_MOD_N: [u64; 4] = compute_r_mod_256(&N);

/// $R^2 \bmod n = 2^{512} \bmod n$。
const R2_MOD_N: [u64; 4] = compute_r2_mod_256(&N);

/// NIST P-256 スカラー体 $\mathbb{F}_n$ の元（常に正規化値 $0 \le s < n$）。
#[derive(Clone)]
pub(crate) struct Scalar([u64; 4]);

impl Scalar {
    pub(crate) const ZERO: Self = Self([0, 0, 0, 0]);

    /// 32 バイトのビッグエンディアン表現を検証し、$1 \le s < n$ であれば生成します。
    pub(crate) fn from_be_bytes_nonzero(bytes: &[u8; 32]) -> Option<Self> {
        let mut limbs = be_bytes_to_limbs_256(bytes);
        let (mut diff, borrow) = sub_limbs_256(&limbs, &N);
        let is_nonzero = ct_is_zero_limbs_256(&limbs) ^ 1;
        let is_lt_n = ct_eq_u8(borrow as u8, 1);
        zeroize_u64s(&mut diff);
        if (is_nonzero & is_lt_n) == 1 {
            Some(Self(limbs))
        } else {
            zeroize_u64s(&mut limbs);
            None
        }
    }

    /// 32 バイトのビッグエンディアン整数 $z$ を $\bmod n$ へ定数時間で縮約して生成します。
    pub(crate) fn from_be_bytes_mod_n(bytes: &[u8; 32]) -> Self {
        let mut limbs = be_bytes_to_limbs_256(bytes);
        let (mut diff, borrow) = sub_limbs_256(&limbs, &N);
        let reduced = ct_select_limbs_256(&diff, &limbs, borrow as u8);
        zeroize_u64s(&mut limbs);
        zeroize_u64s(&mut diff);
        Self(reduced)
    }

    /// 32 バイトのビッグエンディアン表現へ変換します。
    pub(crate) fn to_be_bytes(&self) -> [u8; 32] {
        limbs_to_be_bytes_256(&self.0)
    }

    /// 内部 4 リム配列のコピーを返します。
    pub(crate) fn limbs(&self) -> [u64; 4] {
        self.0
    }

    /// 零元かどうかを定数時間で判定します。
    pub(crate) fn is_zero(&self) -> bool {
        ct_is_zero_limbs_256(&self.0) == 1
    }

    /// Low-S 境界を超過しているか（$s > \lfloor n / 2 \rfloor$）を定数時間で判定します。
    pub(crate) fn is_high_s(&self) -> bool {
        let (mut diff, borrow) = sub_limbs_256(&HALF_N, &self.0);
        zeroize_u64s(&mut diff);
        ct_eq_u8(borrow as u8, 1) == 1
    }

    /// `choice == 0` なら `a`、`choice != 0` なら `b` を定数時間で選択します。
    pub(crate) fn ct_select(a: &Self, b: &Self, choice: u8) -> Self {
        Self(ct_select_limbs_256(&a.0, &b.0, choice))
    }

    /// 定数時間加算 `(self + rhs) mod n`。
    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let (mut sum, carry) = add_limbs_256(&self.0, &rhs.0);
        let (mut diff, borrow) = sub_limbs_256(&sum, &N);
        let underflow = ct_eq_u8(carry as u8, borrow as u8) ^ 1;
        let out = ct_select_limbs_256(&diff, &sum, underflow);
        zeroize_u64s(&mut sum);
        zeroize_u64s(&mut diff);
        Self(out)
    }

    /// 定数時間減算 `(self - rhs) mod n`。
    pub(crate) fn sub(&self, rhs: &Self) -> Self {
        let (mut diff, borrow) = sub_limbs_256(&self.0, &rhs.0);
        let (mut diff_plus_n, _) = add_limbs_256(&diff, &N);
        let out = ct_select_limbs_256(&diff, &diff_plus_n, borrow as u8);
        zeroize_u64s(&mut diff);
        zeroize_u64s(&mut diff_plus_n);
        Self(out)
    }

    /// 定数時間反元 `(-self) mod n`。
    pub(crate) fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    /// High-S の場合は `n - s`、すでに Low-S の場合は `s` を定数時間で返します。
    pub(crate) fn normalize_low_s(&self) -> Self {
        let high = u8::from(self.is_high_s());
        let negated = self.neg();
        Self::ct_select(self, &negated, high)
    }

    /// 定数時間乗算 `(self * rhs) mod n`。
    pub(crate) fn mul(&self, rhs: &Self) -> Self {
        let mut t = mont_mul_256(&self.0, &rhs.0, &N, N_INV_NEG);
        let out = mont_mul_256(&t, &R2_MOD_N, &N, N_INV_NEG);
        zeroize_u64s(&mut t);
        Self(out)
    }

    /// フェルマー小定理 $k^{n-2} \bmod n$ による定数時間乗法逆元。
    pub(crate) fn invert(&self) -> Self {
        let mut base_mont = mont_mul_256(&self.0, &R2_MOD_N, &N, N_INV_NEG);
        let mut acc = R_MOD_N;
        let [e0, e1, e2, e3] = N_MINUS_2;

        for limb in [e3, e2, e1, e0] {
            for shift in (0..64).rev() {
                acc = mont_mul_256(&acc, &acc, &N, N_INV_NEG);
                let mut mul_acc = mont_mul_256(&acc, &base_mont, &N, N_INV_NEG);
                let bit = ((limb >> shift) & 1) as u8;
                acc = ct_select_limbs_256(&acc, &mul_acc, bit);
                zeroize_u64s(&mut mul_acc);
            }
        }

        let [a0, a1, a2, a3] = acc;
        let out = mont_reduce_256([a0, a1, a2, a3, 0, 0, 0, 0], &N, N_INV_NEG);
        zeroize_u64s(&mut base_mont);
        zeroize_u64s(&mut acc);
        Self(out)
    }
}

impl Zeroize for Scalar {
    fn zeroize(&mut self) {
        zeroize_u64s(&mut self.0);
    }
}

impl Drop for Scalar {
    fn drop(&mut self) {
        zeroize_u64s(&mut self.0);
    }
}
