use crate::ct::{ct_cswap_limbs, ct_eq_u8, zeroize_u64s};
use crate::ecc::curve25519::field::FieldElement;
use crate::ecc::{adc64, ct_select_limbs_256, mul_wide_256, sub_limbs_256};

/// Edwards 曲線パラメータ $d = -121665 / 121666 \bmod p$。
const EDWARDS_D: FieldElement = FieldElement::from_u64(121_665)
    .neg()
    .mul(&FieldElement::from_u64(121_666).invert())
    .canonical_const();

/// Edwards 曲線パラメータ $2d \bmod p$。
const EDWARDS_2D: FieldElement = EDWARDS_D.add(&EDWARDS_D).canonical_const();

/// Ed25519 ベースポイント $B_y = 4 / 5 \bmod p$。
const BASE_Y: FieldElement = FieldElement::from_u64(4)
    .mul(&FieldElement::from_u64(5).invert())
    .canonical_const();

/// Ed25519 ベースポイント $B_x$（$x^2 = (y^2 - 1)(d y^2 + 1)^{-1} \bmod p$ の正の偶数根）。
const BASE_X: FieldElement = compute_base_x();

const fn eq_const_fe(a: &FieldElement, b: &FieldElement) -> bool {
    let [a0, a1, a2, a3, a4] = a.canonical_const().0;
    let [b0, b1, b2, b3, b4] = b.canonical_const().0;
    (a0 == b0) & (a1 == b1) & (a2 == b2) & (a3 == b3) & (a4 == b4)
}

const fn compute_base_x() -> FieldElement {
    let y2 = BASE_Y.square();
    let u = y2.sub(&FieldElement::ONE);
    let v = y2.mul(&EDWARDS_D).add(&FieldElement::ONE);
    let w = u.mul(&v.invert());
    let beta = w.pow_p_plus_3_div_8();
    let cand = if eq_const_fe(&beta.square(), &w) {
        beta
    } else {
        beta.mul(&FieldElement::SQRT_M1)
    };
    let can = cand.canonical_const();
    let [l0, _, _, _, _] = can.0;
    if (l0 & 1) == 1 {
        can.neg().canonical_const()
    } else {
        can
    }
}

/// Ed25519 群位数 $L = 2^{252} + 27742317777372353535851937790883648493$（リトルエンディアン 4 リム）。
pub(crate) const ORDER_L: [u64; 4] = [
    0x5812_631A_5CF5_D3ED,
    0x14DE_F9DE_A2F7_9CD6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

/// Twisted Edwards 拡張座標 $(X : Y : Z : T)$ 上の点（$xy = ZT$）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EdwardsPoint {
    x: FieldElement,
    y: FieldElement,
    z: FieldElement,
    t: FieldElement,
}

impl EdwardsPoint {
    pub(crate) const IDENTITY: Self = Self {
        x: FieldElement::ZERO,
        y: FieldElement::ONE,
        z: FieldElement::ONE,
        t: FieldElement::ZERO,
    };

    /// RFC 8032 Ed25519 ベースポイント $B$ を返します。
    pub(crate) const fn basepoint() -> Self {
        Self {
            x: BASE_X,
            y: BASE_Y,
            z: FieldElement::ONE,
            t: BASE_X.mul(&BASE_Y).canonical_const(),
        }
    }

    #[inline(always)]
    fn ct_cswap(a: &mut Self, b: &mut Self, swap: u8) {
        ct_cswap_limbs(&mut a.x.0, &mut b.x.0, swap);
        ct_cswap_limbs(&mut a.y.0, &mut b.y.0, swap);
        ct_cswap_limbs(&mut a.z.0, &mut b.z.0, swap);
        ct_cswap_limbs(&mut a.t.0, &mut b.t.0, swap);
    }

    /// Hisil–Wong–Carter–Dawson 拡張座標完全加法（$a = -1$、同点倍算・単位元対応）。
    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let a = self.y.sub(&self.x).mul(&rhs.y.sub(&rhs.x));
        let b = self.y.add(&self.x).mul(&rhs.y.add(&rhs.x));
        let c = self.t.mul(&EDWARDS_2D).mul(&rhs.t);
        let d = self.z.add(&self.z).mul(&rhs.z);
        let e = b.sub(&a);
        let f = d.sub(&c);
        let g = d.add(&c);
        let h = b.add(&a);

        Self {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }

    /// 秘密スカラー（リトルエンディアン 32B）に対する定数時間スカラー倍算（Montgomery Ladder）。
    pub(crate) fn mul_scalar(&self, scalar_le: &[u8; 32]) -> Self {
        let mut r0 = Self::IDENTITY;
        let mut r1 = *self;
        let mut prev_bit: u8 = 0;

        for &byte in scalar_le.iter().rev() {
            for shift in (0..8).rev() {
                let bit = (byte >> shift) & 1;
                let swap = prev_bit ^ bit;
                Self::ct_cswap(&mut r0, &mut r1, swap);
                prev_bit = bit;

                r1 = r0.add(&r1);
                r0 = r0.add(&r0);
            }
        }
        Self::ct_cswap(&mut r0, &mut r1, prev_bit);
        r1.zeroize();
        r0
    }

    /// アフィン正規化点と RFC 8032 準拠の 32 バイト圧縮表現を返します。
    pub(crate) fn to_affine_canonical_and_bytes(&self) -> (Self, [u8; 32]) {
        let mut z_inv = self.z.invert();
        let x = self.x.mul(&z_inv).canonical();
        let y = self.y.mul(&z_inv).canonical();
        let t = x.mul(&y).canonical();
        z_inv.zeroize();

        let mut out = y.to_bytes();
        let sign = (x.is_odd() & 1) << 7;
        if let Some(last) = out.get_mut(31) {
            *last |= sign;
        }
        let affine = Self {
            x,
            y,
            z: FieldElement::ONE,
            t,
        };
        (affine, out)
    }

    /// 点を RFC 8032 準拠の 32 バイト圧縮表現へエンコードします。
    pub(crate) fn compress(&self) -> [u8; 32] {
        let (mut affine, bytes) = self.to_affine_canonical_and_bytes();
        affine.zeroize();
        bytes
    }

    /// RFC 8032 §5.1.3 に従い 32 バイト圧縮表現を厳格検証付きでデコードします。
    ///
    /// 非カノニカルな $y \ge p$、曲線外の点（平方非残余）、および負のゼロ ($-0$) を拒否します。
    pub(crate) fn decompress(bytes: &[u8; 32]) -> Option<Self> {
        let (y, sign) = FieldElement::from_bytes_canonical_255(bytes)?;
        let y2 = y.square();
        let u = y2.sub(&FieldElement::ONE);
        let v = y2.mul(&EDWARDS_D).add(&FieldElement::ONE);
        let w = u.mul(&v.invert());

        let beta = w.pow_p_plus_3_div_8();
        let is_direct = beta.square().ct_eq(&w);
        let beta_i = beta.mul(&FieldElement::SQRT_M1);
        let x_cand = FieldElement::ct_select(&beta_i, &beta, is_direct);

        if x_cand.square().ct_eq(&w) == 0 {
            return None;
        }
        if (x_cand.ct_is_zero() & sign) == 1 {
            return None;
        }

        let need_neg = (x_cand.is_odd() ^ sign) & 1;
        let x = FieldElement::ct_select(&x_cand, &x_cand.neg(), need_neg).canonical();
        let y_can = y.canonical();
        let t = x.mul(&y_can).canonical();

        Some(Self {
            x,
            y: y_can,
            z: FieldElement::ONE,
            t,
        })
    }

    /// 点が単位元 $\mathcal{O} = (0 : 1 : 1 : 0)$ かどうかを定数時間で判定します。
    pub(crate) fn is_identity(&self) -> bool {
        (self.x.ct_is_zero() & self.y.ct_eq(&self.z)) == 1
    }

    /// `[8]P == O`（8-torsion 低位数部分群の点）かどうかを判定します。
    pub(crate) fn is_small_order(&self) -> bool {
        let p2 = self.add(self);
        let p4 = p2.add(&p2);
        let p8 = p4.add(&p4);
        p8.is_identity()
    }

    /// 座標を安全にゼロクリアします。
    pub(crate) fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
        self.t.zeroize();
    }
}

#[inline(always)]
fn le_bytes_to_limbs_256(bytes: &[u8; 32]) -> [u64; 4] {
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
    [
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
        u64::from_le_bytes([b16, b17, b18, b19, b20, b21, b22, b23]),
        u64::from_le_bytes([b24, b25, b26, b27, b28, b29, b30, b31]),
    ]
}

#[inline(always)]
fn limbs_to_le_bytes_256(limbs: &[u64; 4]) -> [u8; 32] {
    let [l0, l1, l2, l3] = *limbs;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = l0.to_le_bytes();
    let [b8, b9, b10, b11, b12, b13, b14, b15] = l1.to_le_bytes();
    let [b16, b17, b18, b19, b20, b21, b22, b23] = l2.to_le_bytes();
    let [b24, b25, b26, b27, b28, b29, b30, b31] = l3.to_le_bytes();
    [
        b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17, b18, b19,
        b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31,
    ]
}

#[inline(always)]
fn le_bytes_to_limbs_512(bytes: &[u8; 64]) -> [u64; 8] {
    let mut limbs = [0u64; 8];
    for (chunk, slot) in bytes.chunks_exact(8).zip(limbs.iter_mut()) {
        if let Ok(arr) = <[u8; 8]>::try_from(chunk) {
            *slot = u64::from_le_bytes(arr);
        }
    }
    limbs
}

/// 32 バイトのリトルエンディアン整数が群位数 $L$ 未満 ($S < L$) かを定数時間で検査します。
pub(crate) fn is_canonical_scalar_l(s_le: &[u8; 32]) -> bool {
    let mut limbs = le_bytes_to_limbs_256(s_le);
    let (mut diff, borrow) = sub_limbs_256(&limbs, &ORDER_L);
    let ok = ct_eq_u8(borrow as u8, 1) == 1;
    zeroize_u64s(&mut limbs);
    zeroize_u64s(&mut diff);
    ok
}

/// 512 ビット整数（リトルエンディアン 8 リム）を定数時間バイナリシフト減算で $\bmod L$ へ縮約します。
fn reduce_limbs_512_mod_l(x: &[u64; 8]) -> [u64; 4] {
    let mut rem = [0u64; 4];
    let [x0, x1, x2, x3, x4, x5, x6, x7] = *x;

    for limb in [x7, x6, x5, x4, x3, x2, x1, x0] {
        for shift in (0..64).rev() {
            let bit = (limb >> shift) & 1;
            let [r0, r1, r2, r3] = rem;
            let mut shifted = [
                (r0 << 1) | bit,
                (r1 << 1) | (r0 >> 63),
                (r2 << 1) | (r1 >> 63),
                (r3 << 1) | (r2 >> 63),
            ];
            let (mut diff, borrow) = sub_limbs_256(&shifted, &ORDER_L);
            rem = ct_select_limbs_256(&diff, &shifted, borrow as u8);
            zeroize_u64s(&mut shifted);
            zeroize_u64s(&mut diff);
        }
    }
    rem
}

/// 64 バイトのリトルエンディアン整数（SHA-512 出力等）を $\bmod L$ へ厳密縮約します。
pub(crate) fn reduce_512_mod_l(digest_le: &[u8; 64]) -> [u8; 32] {
    let mut wide = le_bytes_to_limbs_512(digest_le);
    let mut rem = reduce_limbs_512_mod_l(&wide);
    let out = limbs_to_le_bytes_256(&rem);
    zeroize_u64s(&mut wide);
    zeroize_u64s(&mut rem);
    out
}

/// リトルエンディアン 32B スカラーに対し $S = (r + k \cdot a) \bmod L$ を計算します。
pub(crate) fn mul_add_mod_l(r_le: &[u8; 32], k_le: &[u8; 32], a_le: &[u8; 32]) -> [u8; 32] {
    let mut r = le_bytes_to_limbs_256(r_le);
    let mut k = le_bytes_to_limbs_256(k_le);
    let mut a = le_bytes_to_limbs_256(a_le);

    let mut prod = mul_wide_256(&k, &a);
    let [p0, p1, p2, p3, p4, p5, p6, p7] = prod;
    let [r0, r1, r2, r3] = r;

    let (s0, c) = adc64(p0, r0, 0);
    let (s1, c) = adc64(p1, r1, c);
    let (s2, c) = adc64(p2, r2, c);
    let (s3, c) = adc64(p3, r3, c);
    let (s4, c) = adc64(p4, 0, c);
    let (s5, c) = adc64(p5, 0, c);
    let (s6, c) = adc64(p6, 0, c);
    let (s7, _) = adc64(p7, 0, c);

    let mut sum = [s0, s1, s2, s3, s4, s5, s6, s7];
    let mut rem = reduce_limbs_512_mod_l(&sum);
    let out = limbs_to_le_bytes_256(&rem);

    zeroize_u64s(&mut r);
    zeroize_u64s(&mut k);
    zeroize_u64s(&mut a);
    zeroize_u64s(&mut prod);
    zeroize_u64s(&mut sum);
    zeroize_u64s(&mut rem);
    out
}
