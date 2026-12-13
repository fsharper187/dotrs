use crate::ct::{ct_cswap_limbs, zeroize_u64s};
use crate::ecc::secp256k1::field::FieldElement;
use crate::ecc::secp256k1::scalar::Scalar;
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};

/// SEC 2 `secp256k1` ベースポイント $G_x$。
const GX: FieldElement = FieldElement([
    0x59F2_815B_16F8_1798,
    0x029B_FCDB_2DCE_28D9,
    0x55A0_6295_CE87_0B07,
    0x79BE_667E_F9DC_BBAC,
]);

/// SEC 2 `secp256k1` ベースポイント $G_y$。
const GY: FieldElement = FieldElement([
    0x9C47_D08F_FB10_D4B8,
    0xFD17_B448_A685_5419,
    0x5DA4_FBFC_0E11_08A8,
    0x483A_DA77_26A3_C465,
]);

/// アフィン座標 $(x, y)$ 上の有効な `secp256k1` 曲線点（無限遠点は含みません）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AffinePoint {
    pub(crate) x: FieldElement,
    pub(crate) y: FieldElement,
}

impl AffinePoint {
    /// SEC1 エンコード（圧縮 33B または非圧縮 65B）から曲線上の妥当性を検証して復元します。
    pub(crate) fn from_sec1_bytes(bytes: &[u8]) -> CryptoResult<Self> {
        let (&tag, rest) = bytes.split_first().ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "SEC1 公開鍵バイト列が空です",
            )
        })?;

        match tag {
            0x04 => {
                let raw = <&[u8; 64]>::try_from(rest).map_err(|_| {
                    CryptoError::new(
                        CryptoErrorKind::InvalidPublicKey,
                        "非圧縮 SEC1 公開鍵は 65 バイトである必要があります",
                    )
                })?;
                let (x_slice, y_slice) = (raw.get(..32), raw.get(32..64));
                let x_arr = x_slice
                    .and_then(|s| <&[u8; 32]>::try_from(s).ok())
                    .ok_or_else(|| {
                        CryptoError::new(
                            CryptoErrorKind::InvalidPublicKey,
                            "非圧縮 SEC1 公開鍵の X 座標長が不正です",
                        )
                    })?;
                let y_arr = y_slice
                    .and_then(|s| <&[u8; 32]>::try_from(s).ok())
                    .ok_or_else(|| {
                        CryptoError::new(
                            CryptoErrorKind::InvalidPublicKey,
                            "非圧縮 SEC1 公開鍵の Y 座標長が不正です",
                        )
                    })?;

                let x = FieldElement::from_be_bytes_strict(x_arr).ok_or_else(|| {
                    CryptoError::new(
                        CryptoErrorKind::InvalidPublicKey,
                        "公開鍵の X 座標が素体位数を超過しています",
                    )
                })?;
                let y = FieldElement::from_be_bytes_strict(y_arr).ok_or_else(|| {
                    CryptoError::new(
                        CryptoErrorKind::InvalidPublicKey,
                        "公開鍵の Y 座標が素体位数を超過しています",
                    )
                })?;

                let lhs = y.square();
                let rhs = x.square().mul(&x).add(&FieldElement::B);
                if lhs.ct_eq(&rhs) != 1 {
                    return Err(CryptoError::new(
                        CryptoErrorKind::InvalidPublicKey,
                        "公開鍵の座標が secp256k1 曲線方程式を満たしていません",
                    ));
                }
                Ok(Self { x, y })
            }
            0x02 | 0x03 => {
                let x_arr = <&[u8; 32]>::try_from(rest).map_err(|_| {
                    CryptoError::new(
                        CryptoErrorKind::InvalidPublicKey,
                        "圧縮 SEC1 公開鍵は 33 バイトである必要があります",
                    )
                })?;
                let x = FieldElement::from_be_bytes_strict(x_arr).ok_or_else(|| {
                    CryptoError::new(
                        CryptoErrorKind::InvalidPublicKey,
                        "公開鍵の X 座標が素体位数を超過しています",
                    )
                })?;

                let rhs = x.square().mul(&x).add(&FieldElement::B);
                let y = rhs.sqrt_with_parity(tag & 1).ok_or_else(|| {
                    CryptoError::new(
                        CryptoErrorKind::InvalidPublicKey,
                        "圧縮公開鍵の X 座標が secp256k1 曲線上の平方残余ではありません",
                    )
                })?;
                Ok(Self { x, y })
            }
            _ => Err(CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "SEC1 公開鍵のプレフィックスが不正です（無限遠点 0x00 等は使用できません）",
            )),
        }
    }

    /// 33 バイトの SEC1 圧縮形式へ変換します。
    pub(crate) fn to_compressed_bytes(self) -> [u8; 33] {
        let mut out = [0u8; 33];
        if let Some(tag) = out.get_mut(0) {
            *tag = 0x02 | (self.y.is_odd() & 1);
        }
        if let Some(dst) = out.get_mut(1..33) {
            dst.copy_from_slice(&self.x.to_be_bytes());
        }
        out
    }

    /// 65 バイトの SEC1 非圧縮形式へ変換します。
    pub(crate) fn to_uncompressed_bytes(self) -> [u8; 65] {
        let mut out = [0u8; 65];
        if let Some(tag) = out.get_mut(0) {
            *tag = 0x04;
        }
        if let Some(dst) = out.get_mut(1..33) {
            dst.copy_from_slice(&self.x.to_be_bytes());
        }
        if let Some(dst) = out.get_mut(33..65) {
            dst.copy_from_slice(&self.y.to_be_bytes());
        }
        out
    }

    /// 射影座標 $(X : Y : 1)$ へ持ち上げます。
    pub(crate) fn to_projective(self) -> ProjectivePoint {
        ProjectivePoint {
            x: self.x,
            y: self.y,
            z: FieldElement::ONE,
        }
    }

    /// 座標を安全にゼロクリアします。
    pub(crate) fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
    }
}

/// 同次射影座標 $(X : Y : Z)$ 上の点（完全加法公式用）。
#[derive(Clone, Copy)]
pub(crate) struct ProjectivePoint {
    x: FieldElement,
    y: FieldElement,
    z: FieldElement,
}

impl ProjectivePoint {
    pub(crate) const IDENTITY: Self = Self {
        x: FieldElement::ZERO,
        y: FieldElement::ONE,
        z: FieldElement::ZERO,
    };

    pub(crate) const GENERATOR: Self = Self {
        x: GX,
        y: GY,
        z: FieldElement::ONE,
    };

    #[inline(always)]
    fn ct_cswap(a: &mut Self, b: &mut Self, swap: u8) {
        ct_cswap_limbs(&mut a.x.0, &mut b.x.0, swap);
        ct_cswap_limbs(&mut a.y.0, &mut b.y.0, swap);
        ct_cswap_limbs(&mut a.z.0, &mut b.z.0, swap);
    }

    /// Renes–Costello–Batina (ePrint 2015/1060, Algorithm 7: $a = 0, b = 7$) 完全射影加法。
    ///
    /// 無限遠点 $\mathcal{O}$・同点倍算 $P + P$・逆元加算 $P + (-P) = \mathcal{O}$ の
    /// 全ケースを分岐ゼロ・定数時間で計算します。
    pub(crate) fn add(&self, rhs: &Self) -> Self {
        let mut t0 = self.x.mul(&rhs.x);
        let mut t1 = self.y.mul(&rhs.y);
        let mut t2 = self.z.mul(&rhs.z);

        let mut t3 = self.x.add(&self.y);
        let mut t4 = rhs.x.add(&rhs.y);
        t3 = t3.mul(&t4);
        t4 = t0.add(&t1);
        t3 = t3.sub(&t4);

        t4 = self.y.add(&self.z);
        let mut x3 = rhs.y.add(&rhs.z);
        t4 = t4.mul(&x3);
        x3 = t1.add(&t2);
        t4 = t4.sub(&x3);

        x3 = self.x.add(&self.z);
        let mut y3 = rhs.x.add(&rhs.z);
        x3 = x3.mul(&y3);
        y3 = t0.add(&t2);
        y3 = x3.sub(&y3);

        x3 = t0.add(&t0);
        t0 = x3.add(&t0);
        t2 = FieldElement::B3.mul(&t2);

        let mut z3 = t1.add(&t2);
        t1 = t1.sub(&t2);
        y3 = FieldElement::B3.mul(&y3);

        x3 = t4.mul(&y3);
        t2 = t3.mul(&t1);
        x3 = t2.sub(&x3);

        y3 = y3.mul(&t0);
        t1 = t1.mul(&z3);
        y3 = t1.add(&y3);

        t0 = t0.mul(&t3);
        z3 = z3.mul(&t4);
        z3 = z3.add(&t0);

        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// 秘密スカラー `scalar` に対する分岐ゼロ・配列参照ゼロの定数時間スカラー倍算 `[scalar] * self`
    /// （Montgomery ラダー + `ct_cswap_limbs`）。
    pub(crate) fn mul_scalar(&self, scalar: &Scalar) -> Self {
        let mut r0 = Self::IDENTITY;
        let mut r1 = *self;
        let mut prev_bit: u8 = 0;

        let mut limbs = scalar.limbs();
        let [l0, l1, l2, l3] = limbs;
        for limb in [l3, l2, l1, l0] {
            for shift in (0..64).rev() {
                let bit = ((limb >> shift) & 1) as u8;
                let swap = prev_bit ^ bit;
                Self::ct_cswap(&mut r0, &mut r1, swap);
                prev_bit = bit;

                r1 = r0.add(&r1);
                r0 = r0.add(&r0);
            }
        }
        Self::ct_cswap(&mut r0, &mut r1, prev_bit);
        r1.zeroize();
        zeroize_u64s(&mut limbs);
        r0
    }

    /// アフィン座標へ変換します（無限遠点の場合は `None`）。
    pub(crate) fn to_affine(&self) -> Option<AffinePoint> {
        if self.z.is_zero() {
            return None;
        }
        let mut z_inv = self.z.invert();
        let x = self.x.mul(&z_inv);
        let y = self.y.mul(&z_inv);
        z_inv.zeroize();
        Some(AffinePoint { x, y })
    }

    /// 座標を安全にゼロクリアします。
    pub(crate) fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}
