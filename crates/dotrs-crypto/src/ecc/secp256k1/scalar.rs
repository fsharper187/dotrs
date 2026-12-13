use crate::ct::{Zeroize, ct_eq_u8, zeroize_u64s};
use crate::ecc::{
    adc64, add_limbs_256, be_bytes_to_limbs_256, ct_is_zero_limbs_256, ct_select_limbs_256,
    limbs_to_be_bytes_256, mac64, sub_limbs_256,
};

/// `secp256k1` 群位数 $n$ のビッグエンディアン表現。
pub(crate) const ORDER_N_BE: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

/// 群位数 $n$（リトルエンディアン 4 リム）。
const N: [u64; 4] = [
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
];

/// 半位数 $\lfloor n / 2 \rfloor$（BIP-62 Low-S 判定上限）。
const HALF_N: [u64; 4] = [
    0xDFE9_2F46_681B_20A0,
    0x5D57_6E73_57A4_501D,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
];

/// フェルマー逆元用の指数 $n - 2$。
const N_MINUS_2: [u64; 4] = [
    0xBFD2_5E8C_D036_413F,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
];

/// $2^{256} - n = \text{0x1\_45512319\_50B75FC4\_402DA173\_2FC9BEBF}$ の下位 2 リム。
/// 第 3 リム（$2^{128}$ 桁）が `1`（129-bit 定数）であることに注意。
const REDUCE_K0: u64 = 0x402D_A173_2FC9_BEBF;
const REDUCE_K1: u64 = 0x4551_2319_50B7_5FC4;

/// `secp256k1` スカラー体 $\mathbb{F}_n$ の元（常に正規化値 $0 \le s < n$）。
#[derive(Clone)]
pub(crate) struct Scalar([u64; 4]);

impl Scalar {
    pub(crate) const ZERO: Self = Self([0, 0, 0, 0]);
    pub(crate) const ONE: Self = Self([1, 0, 0, 0]);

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

    /// 512-bit 積 `[r0..r7]` を 129-bit 定数 $K = 2^{256} - n = 2^{128} + K_1 2^{64} + K_0$ の
    /// 3 段畳み込みで $\bmod n$ へ定数時間縮約します。
    fn reduce_wide(r: [u64; 8]) -> Self {
        let [r0, r1, r2, r3, r4, r5, r6, r7] = r;

        // Fold 1: X1 = [r0..r3] + [r4..r7] * (K0 + K1*2^64 + 1*2^128) < 2^385 (7 リム)
        let (m0, c) = mac64(r0, r4, REDUCE_K0, 0);
        let (m1, c) = mac64(r1, r5, REDUCE_K0, c);
        let (m2, c) = mac64(r2, r6, REDUCE_K0, c);
        let (m3, m4) = mac64(r3, r7, REDUCE_K0, c);

        let (m1, c) = mac64(m1, r4, REDUCE_K1, 0);
        let (m2, c) = mac64(m2, r5, REDUCE_K1, c);
        let (m3, c) = mac64(m3, r6, REDUCE_K1, c);
        let (m4, m5) = mac64(m4, r7, REDUCE_K1, c);

        let (m2, c) = adc64(m2, r4, 0);
        let (m3, c) = adc64(m3, r5, c);
        let (m4, c) = adc64(m4, r6, c);
        let (m5, m6) = adc64(m5, r7, c);

        // Fold 2: X2 = [m0..m3] + [m4, m5, m6] * (K0 + K1*2^64 + 1*2^128) < 5 * 2^256 (5 リム)
        let (p0, c) = mac64(m0, m4, REDUCE_K0, 0);
        let (p1, c) = mac64(m1, m5, REDUCE_K0, c);
        let (p2, c) = mac64(m2, m6, REDUCE_K0, c);
        let (p3, p4) = adc64(m3, 0, c);

        let (p1, c) = mac64(p1, m4, REDUCE_K1, 0);
        let (p2, c) = mac64(p2, m5, REDUCE_K1, c);
        let (p3, c) = mac64(p3, m6, REDUCE_K1, c);
        let p4 = p4.wrapping_add(c);

        let (p2, c) = adc64(p2, m4, 0);
        let (p3, c) = adc64(p3, m5, c);
        let p4 = p4.wrapping_add(m6).wrapping_add(c);

        // Fold 3: X3 = [p0..p3] + p4 * (K0 + K1*2^64 + 1*2^128) < 2n (p4 <= 4)
        let (u0, c) = mac64(p0, p4, REDUCE_K0, 0);
        let (u1, c) = mac64(p1, p4, REDUCE_K1, c);
        let (u2, c) = adc64(p2, p4, c);
        let (u3, u4) = adc64(p3, 0, c);

        let mut u = [u0, u1, u2, u3];
        let (mut diff, borrow) = sub_limbs_256(&u, &N);
        let underflow = ct_eq_u8(u4 as u8, borrow as u8) ^ 1;
        let out = ct_select_limbs_256(&diff, &u, underflow);

        let mut scratch = [
            m0, m1, m2, m3, m4, m5, m6, p0, p1, p2, p3, p4, u0, u1, u2, u3, u4,
        ];
        zeroize_u64s(&mut scratch);
        zeroize_u64s(&mut u);
        zeroize_u64s(&mut diff);
        Self(out)
    }

    /// 定数時間乗算 `(self * rhs) mod n`。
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

        let mut prod = [r0, r1, r2, r3, r4, r5, r6, r7];
        let out = Self::reduce_wide(prod);
        zeroize_u64s(&mut prod);
        out
    }

    /// 定数時間平方 `(self^2) mod n`。
    pub(crate) fn square(&self) -> Self {
        self.mul(self)
    }

    /// 固定公開指数 `exp` による定数時間べき乗 `self^exp mod n`。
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

    /// フェルマー小定理 $k^{n-2} \bmod n$ による定数時間乗法逆元。
    pub(crate) fn invert(&self) -> Self {
        self.pow_fixed(&N_MINUS_2)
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
