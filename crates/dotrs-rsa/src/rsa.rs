use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, RandomNumberGenerator, Zeroizing,
};

use crate::bigint::{
    CtUint, ct_eq, ct_lt, ct_mod_inv_odd, ct_rem, div_exact_public, gcd_public, mod_sub, mul_full,
};
use crate::montgomery::MontCtx;
use crate::params::RsaParameters;
use crate::prime::{PUBLIC_EXPONENT_U64, generate_prime_pair};

const MIN_KEY_BITS: usize = 2048;
const MAX_KEY_BITS: usize = 4096;

#[derive(Clone)]
pub(super) struct RsaCrt {
    pub(super) p: CtUint,
    pub(super) q: CtUint,
    pub(super) dp: CtUint,
    pub(super) dq: CtUint,
    pub(super) q_inv: CtUint,
    pub(super) mont_p: MontCtx,
    pub(super) mont_q: MontCtx,
}

#[derive(Clone)]
pub(super) struct RsaPrivateKey {
    pub(super) d: CtUint,
    pub(super) crt: Option<RsaCrt>,
}

/// Pure Safe Rust・定数時間モンゴメリ乗算・CRT＋ブラインディングを備えた RSA 鍵型です。
///
/// 2048 / 3072 / 4096-bit 鍵の生成、および `2048..=4096`-bit（8 bit 単位）鍵のインポート・
/// 暗号化/復号（OAEP / PKCS#1 v1.5）・署名/検証（PKCS#1 v1.5 / PSS）・
/// PKCS#1 / SPKI / PKCS#8 の DER・PEM 入出力を提供します。
#[derive(Clone)]
pub struct Rsa {
    pub(super) key_size_bits: usize,
    pub(super) modulus_len: usize,
    pub(super) n: CtUint,
    pub(super) e_be: Vec<u8>,
    pub(super) mont_n: MontCtx,
    pub(super) priv_key: Option<RsaPrivateKey>,
}

impl Rsa {
    /// 指定ビット長（`2048`, `3072`, `4096`）の RSA 鍵ペア（$e = 65537$）を新規生成します。
    pub fn generate(key_size_bits: usize) -> CryptoResult<Self> {
        if !matches!(key_size_bits, 2048 | 3072 | 4096) {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidKeyLength,
                "RSA 鍵生成は 2048 / 3072 / 4096 ビットのみ対応しています",
            ));
        }

        let modulus_len = key_size_bits / 8;
        let n_limbs = modulus_len / 8;
        let p_limbs = n_limbs / 2;

        let (p, q) = generate_prime_pair(key_size_bits)?;
        let n = mul_full(&p, &q);
        if n.bit_len() != key_size_bits {
            return Err(CryptoError::new(
                CryptoErrorKind::RandomGenerationFailed,
                "生成した RSA モジュラスのビット長が不正です",
            ));
        }

        let mut p_minus_1 = p.clone();
        let _ = p_minus_1.sub_u64_in_place(1);
        let mut q_minus_1 = q.clone();
        let _ = q_minus_1.sub_u64_in_place(1);

        // lambda = lcm(p - 1, q - 1) = ((p - 1) / gcd(p - 1, q - 1)) * (q - 1)
        let g = gcd_public(p_minus_1.clone(), q_minus_1.clone());
        let p1_div_g = div_exact_public(&p_minus_1, &g).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "RSA 鍵生成の LCM 計算に失敗しました",
            )
        })?;
        let lambda = mul_full(&p1_div_g, &q_minus_1);

        let d = compute_d_from_lambda(&lambda, PUBLIC_EXPONENT_U64, n_limbs).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "RSA 秘密指数 d の算出に失敗しました",
            )
        })?;
        let dp = ct_rem(&d, &p_minus_1);
        let dq = ct_rem(&d, &q_minus_1);
        let q_inv = ct_mod_inv_odd(&q, &p).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "RSA CRT inverse_q の算出に失敗しました",
            )
        })?;

        let mont_n = MontCtx::from_odd_modulus(&n).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "RSA モジュラスのモンゴメリ構築に失敗しました",
            )
        })?;
        let mont_p = MontCtx::from_odd_modulus(&p).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "RSA 素数 p のモンゴメリ構築に失敗しました",
            )
        })?;
        let mont_q = MontCtx::from_odd_modulus(&q).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "RSA 素数 q のモンゴメリ構築に失敗しました",
            )
        })?;

        let p_norm = p.resize_exact(p_limbs).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "RSA 素数 p の正規化に失敗しました",
            )
        })?;
        let q_norm = q.resize_exact(p_limbs).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "RSA 素数 q の正規化に失敗しました",
            )
        })?;

        let e_be = vec![0x01, 0x00, 0x01];
        let rsa = Self {
            key_size_bits,
            modulus_len,
            n,
            e_be,
            mont_n,
            priv_key: Some(RsaPrivateKey {
                d,
                crt: Some(RsaCrt {
                    p: p_norm,
                    q: q_norm,
                    dp,
                    dq,
                    q_inv,
                    mont_p,
                    mont_q,
                }),
            }),
        };
        rsa.verify_pairwise_consistency()?;
        Ok(rsa)
    }

    /// `RsaParameters` を厳格検証して `Rsa` インスタンスを構築します。
    pub fn from_parameters(params: &RsaParameters) -> CryptoResult<Self> {
        // .NET 11 ImportParameters 整合: modulus / exponent の先頭 0x00 を拒否する
        let Some(&first_n) = params.modulus.first() else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidKeyLength,
                "RSA モジュラスが空です",
            ));
        };
        if first_n == 0 || (first_n & 0x80) == 0 {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidKeyLength,
                "RSA モジュラス長は 2048..=4096 ビット（8 ビット単位・先頭ゼロなし）である必要があります",
            ));
        }
        let n_bytes = params.modulus.as_slice();
        let last_n = n_bytes.last().copied().unwrap_or(0);
        let modulus_len = n_bytes.len();
        let key_size_bits = modulus_len.saturating_mul(8);
        if !(MIN_KEY_BITS..=MAX_KEY_BITS).contains(&key_size_bits) {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidKeyLength,
                "RSA モジュラス長は 2048..=4096 ビットである必要があります",
            ));
        }
        if (last_n & 1) == 0 {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "RSA モジュラスは奇数である必要があります",
            ));
        }

        let Some(&first_e) = params.exponent.first() else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "RSA 公開指数 e が空です",
            ));
        };
        if first_e == 0 {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "RSA 公開指数 e に先頭ゼロバイトは許可されません",
            ));
        }
        let e_bytes = params.exponent.as_slice();
        let last_e = e_bytes.last().copied().unwrap_or(0);
        if (last_e & 1) == 0 || (e_bytes.len() == 1 && last_e < 3) {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "RSA 公開指数 e は 3 以上の奇数である必要があります",
            ));
        }

        let n_limbs = modulus_len.div_ceil(8);
        let n = CtUint::from_be_bytes_padded(n_bytes, n_limbs).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "RSA モジュラスの変換に失敗しました",
            )
        })?;
        let e_int = CtUint::from_be_bytes_padded(e_bytes, n_limbs).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "RSA 公開指数 e がモジュラス以上です",
            )
        })?;
        if ct_lt(&e_int, &n) != 1 {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "RSA 公開指数 e はモジュラス n 未満である必要があります",
            ));
        }

        let mont_n = MontCtx::from_odd_modulus(&n).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "RSA モジュラスのモンゴメリ構築に失敗しました",
            )
        })?;

        let crt_present_count = [
            params.p.is_some(),
            params.q.is_some(),
            params.dp.is_some(),
            params.dq.is_some(),
            params.inverse_q.is_some(),
        ]
        .iter()
        .filter(|&&b| b)
        .count();

        let priv_key = match (&params.d, crt_present_count) {
            (None, 0) => None,
            (Some(d_raw), 0) => {
                let d = parse_private_d(d_raw, modulus_len, &n, n_limbs)?;
                Some(RsaPrivateKey { d, crt: None })
            }
            (Some(d_raw), 5) => {
                let d = parse_private_d(d_raw, modulus_len, &n, n_limbs)?;
                let (Some(p_raw), Some(q_raw), Some(dp_raw), Some(dq_raw), Some(iq_raw)) = (
                    params.p.as_deref(),
                    params.q.as_deref(),
                    params.dp.as_deref(),
                    params.dq.as_deref(),
                    params.inverse_q.as_deref(),
                ) else {
                    return Err(CryptoError::new(
                        CryptoErrorKind::InvalidPrivateKey,
                        "RSA CRT パラメータが欠落しています",
                    ));
                };
                let max_half_bytes = modulus_len / 2;
                let crt = validate_and_build_crt(
                    p_raw,
                    q_raw,
                    dp_raw,
                    dq_raw,
                    iq_raw,
                    max_half_bytes,
                    &n,
                    &d,
                )?;
                Some(RsaPrivateKey { d, crt: Some(crt) })
            }
            _ => {
                return Err(CryptoError::new(
                    CryptoErrorKind::InvalidPrivateKey,
                    "RSA 秘密鍵パラメータの組が不完全です",
                ));
            }
        };

        let rsa = Self {
            key_size_bits,
            modulus_len,
            n,
            e_be: e_bytes.to_vec(),
            mont_n,
            priv_key,
        };
        if rsa.priv_key.is_some() {
            rsa.verify_pairwise_consistency()?;
        }
        Ok(rsa)
    }

    /// 鍵長（ビット単位）を返します。
    pub const fn key_size_bits(&self) -> usize {
        self.key_size_bits
    }

    /// モジュラスのバイト長 `k` を返します。
    pub const fn modulus_byte_len(&self) -> usize {
        self.modulus_len
    }

    /// 秘密鍵を保持しているかを返します。
    pub const fn has_private_key(&self) -> bool {
        self.priv_key.is_some()
    }

    /// `.NET 11` `ExportParameters` 準拠の `RsaParameters` を返します。
    pub fn export_parameters(
        &self,
        include_private_parameters: bool,
    ) -> CryptoResult<RsaParameters> {
        let modulus = self.n.to_be_bytes_fixed(self.modulus_len);
        let exponent = self.e_be.clone();
        if !include_private_parameters {
            return Ok(RsaParameters::from_public(modulus, exponent));
        }
        let Some(ref pk) = self.priv_key else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "公開鍵のみのインスタンスから秘密鍵パラメータは出力できません",
            ));
        };
        let d = Some(pk.d.to_be_bytes_fixed(self.modulus_len));
        let half = self.modulus_len / 2;
        let (p, q, dp, dq, inverse_q) = match pk.crt {
            Some(ref c) => (
                Some(c.p.to_be_bytes_fixed(half)),
                Some(c.q.to_be_bytes_fixed(half)),
                Some(c.dp.to_be_bytes_fixed(half)),
                Some(c.dq.to_be_bytes_fixed(half)),
                Some(c.q_inv.to_be_bytes_fixed(half)),
            ),
            None => (None, None, None, None, None),
        };
        Ok(RsaParameters {
            modulus,
            exponent,
            d,
            p,
            q,
            dp,
            dq,
            inverse_q,
        })
    }

    pub(super) fn sign_encoded_message(&self, em: &[u8]) -> CryptoResult<Vec<u8>> {
        let em_int =
            CtUint::from_be_bytes_padded(em, self.mont_n.limbs_len()).ok_or_else(|| {
                CryptoError::new(
                    CryptoErrorKind::InvalidParameter,
                    "RSA 署名エンコードブロックがモジュラス範囲外です",
                )
            })?;
        if ct_lt(&em_int, &self.n) != 1 {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "RSA 署名エンコードブロックがモジュラス以上です",
            ));
        }
        let sig_int = self.private_op_blinded(&em_int)?;
        // Bellcore フォールト攻撃対策: 出力前に s^e ≡ EM (mod n) を必ず再検証
        let check_em = self.mont_n.mod_pow_public(&sig_int, &self.e_be);
        if ct_eq(&check_em, &em_int) != 1 {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "RSA 署名の自己検証に失敗しました",
            ));
        }
        Ok(sig_int.to_be_bytes_fixed(self.modulus_len))
    }

    /// CSPRNG ブラインディング付き定数時間秘密鍵演算（CRT 対応）です。
    pub(super) fn private_op_blinded(&self, c: &CtUint) -> CryptoResult<CtUint> {
        let Some(ref pk) = self.priv_key else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "秘密鍵を保持していません",
            ));
        };

        let n_limbs = self.mont_n.limbs_len();
        let one = CtUint::from_u64(1, n_limbs);
        let mut r_buf = Zeroizing::new(vec![0u8; self.modulus_len]);

        // CSPRNG 乱数 r ∈ [2, n-1], gcd(r, n) = 1 を生成
        let (r, r_inv) = loop {
            RandomNumberGenerator::fill_bytes(&mut r_buf)?;
            let Some(cand) = CtUint::from_be_bytes_padded(&r_buf, n_limbs) else {
                continue;
            };
            if ct_lt(&one, &cand) != 1 || ct_lt(&cand, &self.n) != 1 {
                continue;
            }
            if let Some(inv) = ct_mod_inv_odd(&cand, &self.n) {
                break (cand, inv);
            }
        };

        // c' = c * r^e mod n
        let r_e = self.mont_n.mod_pow_public(&r, &self.e_be);
        let c_mont = self.mont_n.to_mont(c);
        let re_mont = self.mont_n.to_mont(&r_e);
        let c_blind = self
            .mont_n
            .from_mont(&self.mont_n.mul_mont(&c_mont, &re_mont));

        // m' = (c')^d mod n (CRT 保持時は Garner 合成)
        let m_blind = match pk.crt {
            Some(ref crt) => {
                let c_p = ct_rem(&c_blind, &crt.p);
                let c_q = ct_rem(&c_blind, &crt.q);
                let m1 = crt.mont_p.mod_pow_ct(&c_p, &crt.dp);
                let m2 = crt.mont_q.mod_pow_ct(&c_q, &crt.dq);
                let m2_mod_p = ct_rem(&m2, &crt.p);
                let diff = mod_sub(&m1, &m2_mod_p, &crt.p);
                let diff_mont = crt.mont_p.to_mont(&diff);
                let qinv_mont = crt.mont_p.to_mont(&crt.q_inv);
                let h = crt
                    .mont_p
                    .from_mont(&crt.mont_p.mul_mont(&diff_mont, &qinv_mont));
                let hq = mul_full(&h, &crt.q);
                let hq_resized = hq.resize_exact(n_limbs).ok_or_else(|| {
                    CryptoError::new(
                        CryptoErrorKind::InvalidPrivateKey,
                        "RSA CRT 合成結果がモジュラス幅を超過しました",
                    )
                })?;
                let mut m2_full = m2.resize_exact(n_limbs).ok_or_else(|| {
                    CryptoError::new(
                        CryptoErrorKind::InvalidPrivateKey,
                        "RSA CRT 中間値の変換に失敗しました",
                    )
                })?;
                let _ = m2_full.ct_add_cond_assign(&hq_resized, 1);
                m2_full
            }
            None => self.mont_n.mod_pow_ct(&c_blind, &pk.d),
        };

        // m = m' * r^-1 mod n
        let mb_mont = self.mont_n.to_mont(&m_blind);
        let rinv_mont = self.mont_n.to_mont(&r_inv);
        Ok(self
            .mont_n
            .from_mont(&self.mont_n.mul_mont(&mb_mont, &rinv_mont)))
    }

    fn verify_pairwise_consistency(&self) -> CryptoResult<()> {
        let n_limbs = self.mont_n.limbs_len();
        for probe in [2u64, 3u64] {
            let m = CtUint::from_u64(probe, n_limbs);
            let c = self.mont_n.mod_pow_public(&m, &self.e_be);
            let m_back = self.private_op_blinded(&c)?;
            if ct_eq(&m_back, &m) != 1 {
                return Err(CryptoError::new(
                    CryptoErrorKind::InvalidPrivateKey,
                    "RSA 公開鍵と秘密鍵の整合性検証に失敗しました",
                ));
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Rsa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rsa")
            .field("key_size_bits", &self.key_size_bits)
            .field("has_private_key", &self.priv_key.is_some())
            .finish()
    }
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let skip = bytes.iter().take_while(|&&b| b == 0).count();
    bytes.get(skip..).unwrap_or(&[])
}

fn parse_private_d(
    d_raw: &[u8],
    modulus_len: usize,
    n: &CtUint,
    n_limbs: usize,
) -> CryptoResult<CtUint> {
    if d_raw.len() > modulus_len {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA 秘密指数 d のバイト長がモジュラス長を超過しています",
        ));
    }
    let trimmed = trim_leading_zeros(d_raw);
    if trimmed.is_empty() {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA 秘密指数 d が空またはゼロです",
        ));
    }
    let d = CtUint::from_be_bytes_padded(trimmed, n_limbs).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA 秘密指数 d がモジュラス長を超過しています",
        )
    })?;
    let one = CtUint::from_u64(1, n_limbs);
    if ct_lt(&one, &d) != 1 || ct_lt(&d, n) != 1 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA 秘密指数 d の値域が不正です",
        ));
    }
    Ok(d)
}

#[allow(clippy::too_many_arguments)]
fn validate_and_build_crt(
    p_raw: &[u8],
    q_raw: &[u8],
    dp_raw: &[u8],
    dq_raw: &[u8],
    iq_raw: &[u8],
    max_half_bytes: usize,
    n: &CtUint,
    d: &CtUint,
) -> CryptoResult<RsaCrt> {
    if p_raw.len() > max_half_bytes
        || q_raw.len() > max_half_bytes
        || dp_raw.len() > max_half_bytes
        || dq_raw.len() > max_half_bytes
        || iq_raw.len() > max_half_bytes
    {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA CRT パラメータのバイト長が規定範囲を超過しています",
        ));
    }
    let p_bytes = trim_leading_zeros(p_raw);
    let q_bytes = trim_leading_zeros(q_raw);
    let dp_bytes = trim_leading_zeros(dp_raw);
    let dq_bytes = trim_leading_zeros(dq_raw);
    let iq_bytes = trim_leading_zeros(iq_raw);
    if p_bytes.is_empty() || q_bytes.is_empty() {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA CRT 素数 p/q が空です",
        ));
    }
    let p_limbs = p_bytes.len().max(q_bytes.len()).div_ceil(8);
    let p = CtUint::from_be_bytes_padded(p_bytes, p_limbs).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA CRT 素数 p の変換に失敗しました",
        )
    })?;
    let q = CtUint::from_be_bytes_padded(q_bytes, p_limbs).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA CRT 素数 q の変換に失敗しました",
        )
    })?;
    let one_p = CtUint::from_u64(1, p_limbs);
    if p.is_even() || q.is_even() || ct_lt(&one_p, &p) != 1 || ct_lt(&one_p, &q) != 1 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA CRT 素数 p/q は 3 以上の奇数である必要があります",
        ));
    }

    let prod = mul_full(&p, &q);
    if ct_eq(&prod, n) != 1 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA CRT 検証失敗: p * q != n",
        ));
    }

    let dp = CtUint::from_be_bytes_padded(dp_bytes, p_limbs).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA CRT dp の長さが不正です",
        )
    })?;
    let dq = CtUint::from_be_bytes_padded(dq_bytes, p_limbs).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA CRT dq の長さが不正です",
        )
    })?;
    let q_inv = CtUint::from_be_bytes_padded(iq_bytes, p_limbs).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA CRT inverse_q の長さが不正です",
        )
    })?;

    let mut p_minus_1 = p.clone();
    let _ = p_minus_1.sub_u64_in_place(1);
    let mut q_minus_1 = q.clone();
    let _ = q_minus_1.sub_u64_in_place(1);

    let expected_dp = ct_rem(d, &p_minus_1);
    let expected_dq = ct_rem(d, &q_minus_1);
    if ct_eq(&dp, &expected_dp) != 1 || ct_eq(&dq, &expected_dq) != 1 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA CRT 検証失敗: dp または dq が d と整合しません",
        ));
    }
    if ct_lt(&q_inv, &p) != 1 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA CRT 検証失敗: inverse_q >= p",
        ));
    }
    let q_times_inv = ct_rem(&mul_full(&q, &q_inv), &p);
    if ct_eq(&q_times_inv, &one_p) != 1 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA CRT 検証失敗: q * inverse_q != 1 (mod p)",
        ));
    }

    let mont_p = MontCtx::from_odd_modulus(&p).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA CRT p のモンゴメリ構築に失敗しました",
        )
    })?;
    let mont_q = MontCtx::from_odd_modulus(&q).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "RSA CRT q のモンゴメリ構築に失敗しました",
        )
    })?;

    Ok(RsaCrt {
        p,
        q,
        dp,
        dq,
        q_inv,
        mont_p,
        mont_q,
    })
}

/// `e * d ≡ 1 (mod lambda)` を満たす最小正整数 `d` を `k * lambda + 1` を `e` で割って算出します。
fn compute_d_from_lambda(lambda: &CtUint, e: u64, n_limbs: usize) -> Option<CtUint> {
    let rem = lambda.rem_u64(e);
    if rem == 0 {
        return None;
    }
    let target = e.wrapping_sub(1);
    let mut k_found: Option<u64> = None;
    for k in 1..e {
        let prod = (k as u128).wrapping_mul(rem as u128);
        if prod.checked_rem(e as u128) == Some(target as u128) {
            k_found = Some(k);
            break;
        }
    }
    let k = k_found?;

    let mut num = CtUint::zeros(lambda.len().saturating_add(1));
    let mut carry = 1u128;
    for i in 0..lambda.len() {
        let prod = (lambda.limb_at(i) as u128)
            .wrapping_mul(k as u128)
            .wrapping_add(carry);
        if let Some(slot) = num.as_limbs_mut().get_mut(i) {
            *slot = prod as u64;
        }
        carry = prod >> 64;
    }
    if let Some(top) = num.as_limbs_mut().get_mut(lambda.len()) {
        *top = carry as u64;
    }

    let r = num.div_rem_u64_in_place(e);
    if r != 0 {
        return None;
    }
    num.resize_exact(n_limbs)
}
