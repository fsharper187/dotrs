mod core;
mod ntt;
mod packing;
mod params;
mod rounding;
mod sample;

use ::core::fmt;
use alloc::string::String;
use alloc::vec::Vec;

use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, RandomNumberGenerator, Zeroizing, fixed_time_eq,
};

use crate::asn1_pqc::{
    LatticePrivateKeyChoice, decode_any_pem, decode_pkcs8_pem, decode_spki_pem,
    encode_lattice_pkcs8_both, encode_lattice_pkcs8_expanded, encode_lattice_pkcs8_seed,
    encode_pkcs8_pem, encode_spki_pem, encode_spki_raw, parse_lattice_pkcs8_choice,
    parse_pkcs8_raw, parse_spki_raw, unsupported_err,
};
use crate::mldsa::core::{
    ExpandedPublicKey, ExpandedSecretKey, compute_mu, expand_public_key, import_secret_key_checked,
    keygen_internal, sign_mu_internal, verify_mu_internal,
};
use crate::mldsa::params::{MU_BYTES, PRIVATE_SEED_BYTES, alg_from_oid_body, params_for};
use crate::prehash::{PqcPreHashAlgorithm, build_pre_hash_msg_prime, build_pure_msg_prime};

/// NIST FIPS 204（ML-DSA）のパラメータセット種別です。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MLDsaAlgorithm {
    /// `ML-DSA-44`（セキュリティカテゴリ 2）
    MLDsa44,
    /// `ML-DSA-65`（セキュリティカテゴリ 3）
    MLDsa65,
    /// `ML-DSA-87`（セキュリティカテゴリ 5）
    MLDsa87,
}

impl MLDsaAlgorithm {
    /// 全 3 パラメータセットの一覧です。
    pub const ALL: [Self; 3] = [Self::MLDsa44, Self::MLDsa65, Self::MLDsa87];

    /// `.NET 11` 準拠のアルゴリズム名称文字列を返します。
    pub const fn name(self) -> &'static str {
        params_for(self).name
    }

    /// 公開鍵のバイト長を返します。
    pub const fn public_key_size_in_bytes(self) -> usize {
        params_for(self).pk_len
    }

    /// 秘密鍵（拡張形式）のバイト長を返します。
    pub const fn secret_key_size_in_bytes(self) -> usize {
        params_for(self).sk_len
    }

    /// `.NET 11` `PrivateKeySizeInBytes` 対応エイリアスです。
    pub const fn private_key_size_in_bytes(self) -> usize {
        params_for(self).sk_len
    }

    /// 署名のバイト長を返します。
    pub const fn signature_size_in_bytes(self) -> usize {
        params_for(self).sig_len
    }

    /// 秘密シードのバイト長（常に 32 バイト）を返します。
    pub const fn private_seed_size_in_bytes(self) -> usize {
        PRIVATE_SEED_BYTES
    }

    /// 外部 `mu` のバイト長（常に 64 バイト）を返します。
    pub const fn mu_size_in_bytes(self) -> usize {
        MU_BYTES
    }

    /// NIST CSOR OID ドット表記文字列を返します。
    pub const fn oid_str(self) -> &'static str {
        params_for(self).oid_str
    }
}

impl fmt::Display for MLDsaAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// NIST FIPS 204（ML-DSA）耐量子電子署名の実装です。
///
/// 行列 `A`・多項式ベクタ・秘密鍵はすべてヒープ上に確保し、秘密成分は `Drop` 時にゼロ化されます。
pub struct MLDsa {
    alg: MLDsaAlgorithm,
    pk: ExpandedPublicKey,
    sk: Option<ExpandedSecretKey>,
    seed: Option<Zeroizing<[u8; PRIVATE_SEED_BYTES]>>,
}

impl MLDsa {
    /// 指定されたアルゴリズムで CSPRNG から新しい ML-DSA 鍵ペアを生成します。
    pub fn generate_key(alg: MLDsaAlgorithm) -> CryptoResult<Self> {
        let mut seed = Zeroizing::new([0u8; PRIVATE_SEED_BYTES]);
        RandomNumberGenerator::fill_bytes(&mut *seed)?;
        Self::import_private_seed(alg, &*seed)
    }

    /// 32 バイト秘密シード `xi` から決定論的に ML-DSA 鍵ペアを導出します。
    pub fn import_private_seed(alg: MLDsaAlgorithm, seed: &[u8]) -> CryptoResult<Self> {
        if seed.len() != PRIVATE_SEED_BYTES {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidKeyLength,
                "ML-DSA 秘密シードは 32 バイトである必要があります",
            ));
        }
        let mut xi = Zeroizing::new([0u8; PRIVATE_SEED_BYTES]);
        xi.copy_from_slice(seed);
        let (pk, sk) = keygen_internal(params_for(alg), &xi);
        Ok(Self {
            alg,
            pk,
            sk: Some(sk),
            seed: Some(xi),
        })
    }

    /// 公開鍵バイト列をインポートします。
    pub fn import_public_key(alg: MLDsaAlgorithm, pk_bytes: &[u8]) -> CryptoResult<Self> {
        let pk = expand_public_key(params_for(alg), pk_bytes)?;
        Ok(Self {
            alg,
            pk,
            sk: None,
            seed: None,
        })
    }

    /// 拡張秘密鍵バイト列を整合性検査（`s1/s2` 範囲・`t0'` 再導出・`tr` 一致）付きでインポートします。
    pub fn import_secret_key(alg: MLDsaAlgorithm, sk_bytes: &[u8]) -> CryptoResult<Self> {
        let (pk, sk) = import_secret_key_checked(params_for(alg), sk_bytes)?;
        Ok(Self {
            alg,
            pk,
            sk: Some(sk),
            seed: None,
        })
    }

    /// `.NET 11` `ImportMLDsaPrivateKey` 対応エイリアスです。
    pub fn import_private_key(alg: MLDsaAlgorithm, sk_bytes: &[u8]) -> CryptoResult<Self> {
        Self::import_secret_key(alg, sk_bytes)
    }

    /// この鍵のアルゴリズム種別を返します。
    pub const fn algorithm(&self) -> MLDsaAlgorithm {
        self.alg
    }

    /// 秘密鍵を保持しているかを返します。
    pub const fn has_private_key(&self) -> bool {
        self.sk.is_some()
    }

    /// 元の 32 バイト秘密シードを保持しているかを返します。
    pub const fn has_private_seed(&self) -> bool {
        self.seed.is_some()
    }

    /// 公開鍵バイト列をエクスポートします。
    pub fn export_public_key(&self) -> Vec<u8> {
        self.pk.raw_pk.clone()
    }

    /// 拡張秘密鍵バイト列をエクスポートします（秘密鍵保持必須）。
    pub fn export_secret_key(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        let Some(ref sk) = self.sk else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "公開鍵のみの ML-DSA インスタンスから秘密鍵はエクスポートできません",
            ));
        };
        Ok(sk.raw_sk.clone())
    }

    /// `.NET 11` `ExportMLDsaPrivateKey` 対応エイリアスです。
    pub fn export_private_key(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        self.export_secret_key()
    }

    /// 元の 32 バイト秘密シードをエクスポートします（シード保持必須）。
    pub fn export_private_seed(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        let Some(ref seed) = self.seed else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "この ML-DSA インスタンスは秘密シードを保持していません",
            ));
        };
        Ok(Zeroizing::new(seed.to_vec()))
    }

    /// 空コンテキストの Pure Hedged 署名を生成します。
    pub fn sign_data(&self, data: &[u8]) -> CryptoResult<Vec<u8>> {
        self.sign_data_with_context(data, &[])
    }

    /// コンテキスト（`0..=255` バイト）付きの Pure Hedged 署名を生成します。
    pub fn sign_data_with_context(&self, data: &[u8], context: &[u8]) -> CryptoResult<Vec<u8>> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        RandomNumberGenerator::fill_bytes(&mut *rnd)?;
        self.sign_deterministic(data, context, &rnd)
    }

    /// 明示乱数 `rnd`（決定論モードは `[0u8; 32]`）を指定して Pure 署名を生成します。
    pub fn sign_deterministic(
        &self,
        data: &[u8],
        context: &[u8],
        rnd: &[u8; 32],
    ) -> CryptoResult<Vec<u8>> {
        let msg_prime = build_pure_msg_prime(context, data)?;
        self.sign_internal(&msg_prime, rnd)
    }

    /// 事前構築済み `M'` と `rnd` による FIPS 204 内部署名（ACVP KAT 直結）です。
    pub fn sign_internal(&self, msg_prime: &[u8], rnd: &[u8; 32]) -> CryptoResult<Vec<u8>> {
        let mu = compute_mu(&self.pk.tr, msg_prime);
        self.sign_mu_with_rnd(&mu, rnd)
    }

    /// 外部 `mu`（64 バイト）に対する Hedged 署名を生成します（`.NET 11` `SignMu` 対応）。
    pub fn sign_mu(&self, external_mu: &[u8]) -> CryptoResult<Vec<u8>> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        RandomNumberGenerator::fill_bytes(&mut *rnd)?;
        self.sign_mu_with_rnd(external_mu, &rnd)
    }

    /// 外部 `mu`（64 バイト）と明示乱数 `rnd` による署名を生成します。
    pub fn sign_mu_with_rnd(&self, external_mu: &[u8], rnd: &[u8; 32]) -> CryptoResult<Vec<u8>> {
        let Some(ref sk) = self.sk else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "秘密鍵を保持していないため署名できません",
            ));
        };
        if external_mu.len() != MU_BYTES {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "ML-DSA 外部 mu は 64 バイトである必要があります",
            ));
        }
        let mut mu = [0u8; MU_BYTES];
        mu.copy_from_slice(external_mu);
        Ok(sign_mu_internal(
            params_for(self.alg),
            &self.pk,
            sk,
            &mu,
            rnd,
        ))
    }

    /// FIPS 204 `HashML-DSA`（PreHash）Hedged 署名を生成します。
    pub fn sign_pre_hash(
        &self,
        hash: &[u8],
        hash_alg: PqcPreHashAlgorithm,
        context: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        RandomNumberGenerator::fill_bytes(&mut *rnd)?;
        self.sign_pre_hash_deterministic(hash, hash_alg, context, &rnd)
    }

    /// FIPS 204 `HashML-DSA`（PreHash）決定論署名を生成します。
    pub fn sign_pre_hash_deterministic(
        &self,
        hash: &[u8],
        hash_alg: PqcPreHashAlgorithm,
        context: &[u8],
        rnd: &[u8; 32],
    ) -> CryptoResult<Vec<u8>> {
        let msg_prime = build_pre_hash_msg_prime(context, hash_alg, hash)?;
        self.sign_internal(&msg_prime, rnd)
    }

    /// メッセージをプリハッシュ化して `HashML-DSA` 署名を生成します。
    pub fn sign_data_pre_hash(
        &self,
        data: &[u8],
        hash_alg: PqcPreHashAlgorithm,
        context: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let digest = hash_alg.hash_message(data);
        self.sign_pre_hash(&digest, hash_alg, context)
    }

    /// 空コンテキストの Pure 署名を検証します。
    pub fn verify_data(&self, data: &[u8], signature: &[u8]) -> CryptoResult<bool> {
        self.verify_data_with_context(data, signature, &[])
    }

    /// コンテキスト（`0..=255` バイト）付きの Pure 署名を検証します。
    pub fn verify_data_with_context(
        &self,
        data: &[u8],
        signature: &[u8],
        context: &[u8],
    ) -> CryptoResult<bool> {
        let msg_prime = build_pure_msg_prime(context, data)?;
        Ok(self.verify_internal(&msg_prime, signature))
    }

    /// 事前構築済み `M'` に対する FIPS 204 内部署名検証（ACVP KAT 直結）です。
    pub fn verify_internal(&self, msg_prime: &[u8], signature: &[u8]) -> bool {
        let mu = compute_mu(&self.pk.tr, msg_prime);
        verify_mu_internal(params_for(self.alg), &self.pk, &mu, signature)
    }

    /// 外部 `mu`（64 バイト）に対する署名を検証します（`.NET 11` `VerifyMu` 対応）。
    pub fn verify_mu(&self, external_mu: &[u8], signature: &[u8]) -> CryptoResult<bool> {
        if external_mu.len() != MU_BYTES {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "ML-DSA 外部 mu は 64 バイトである必要があります",
            ));
        }
        let mut mu = [0u8; MU_BYTES];
        mu.copy_from_slice(external_mu);
        Ok(verify_mu_internal(
            params_for(self.alg),
            &self.pk,
            &mu,
            signature,
        ))
    }

    /// FIPS 204 `HashML-DSA`（PreHash）署名を検証します。
    pub fn verify_pre_hash(
        &self,
        hash: &[u8],
        signature: &[u8],
        hash_alg: PqcPreHashAlgorithm,
        context: &[u8],
    ) -> CryptoResult<bool> {
        let msg_prime = build_pre_hash_msg_prime(context, hash_alg, hash)?;
        Ok(self.verify_internal(&msg_prime, signature))
    }

    /// メッセージをプリハッシュ化して `HashML-DSA` 署名を検証します。
    pub fn verify_data_pre_hash(
        &self,
        data: &[u8],
        signature: &[u8],
        hash_alg: PqcPreHashAlgorithm,
        context: &[u8],
    ) -> CryptoResult<bool> {
        let digest = hash_alg.hash_message(data);
        self.verify_pre_hash(&digest, signature, hash_alg, context)
    }

    /// X.509 SPKI DER から公開鍵を読み込みます。
    pub fn from_spki_der(der: &[u8]) -> CryptoResult<Self> {
        let (oid, raw_pk) = parse_spki_raw(der)?;
        let alg = alg_from_oid_body(oid).ok_or_else(unsupported_err)?;
        Self::import_public_key(alg, raw_pk)
    }

    /// X.509 SPKI PEM から公開鍵を読み込みます。
    pub fn from_spki_pem(pem: &str) -> CryptoResult<Self> {
        Self::from_spki_der(&decode_spki_pem(pem)?)
    }

    /// PKCS#8 DER から秘密鍵を読み込みます（`seed` / `expandedKey` / `both` の全 3 形式対応）。
    pub fn from_pkcs8_der(der: &[u8]) -> CryptoResult<Self> {
        let (oid, priv_octets, v2_pub) = parse_pkcs8_raw(der)?;
        let alg = alg_from_oid_body(oid).ok_or_else(unsupported_err)?;
        let key = match parse_lattice_pkcs8_choice(priv_octets)? {
            LatticePrivateKeyChoice::Seed(seed) => Self::import_private_seed(alg, seed)?,
            LatticePrivateKeyChoice::Expanded(sk) => Self::import_secret_key(alg, sk)?,
            LatticePrivateKeyChoice::Both { seed, expanded } => {
                let derived = Self::import_private_seed(alg, seed)?;
                let matches = match derived.sk {
                    Some(ref sk) => fixed_time_eq(&sk.raw_sk, expanded),
                    None => false,
                };
                if !matches {
                    return Err(CryptoError::new(
                        CryptoErrorKind::InvalidPrivateKey,
                        "ML-DSA PKCS#8 both 形式のシード展開結果と拡張秘密鍵が一致しません",
                    ));
                }
                derived
            }
        };
        if let Some(pub_bytes) = v2_pub {
            if !fixed_time_eq(&key.pk.raw_pk, pub_bytes) {
                return Err(CryptoError::new(
                    CryptoErrorKind::InvalidPrivateKey,
                    "ML-DSA PKCS#8 v2 内の公開鍵が秘密鍵と一致しません",
                ));
            }
        }
        Ok(key)
    }

    /// PKCS#8 PEM から秘密鍵を読み込みます。
    pub fn from_pkcs8_pem(pem: &str) -> CryptoResult<Self> {
        let der = decode_pkcs8_pem(pem)?;
        Self::from_pkcs8_der(&der)
    }

    /// PEM ラベル（`PUBLIC KEY` / `PRIVATE KEY`）を自動判別して読み込みます。
    pub fn from_pem(pem: &str) -> CryptoResult<Self> {
        let (is_priv, der) = decode_any_pem(pem)?;
        if is_priv {
            Self::from_pkcs8_der(&der)
        } else {
            Self::from_spki_der(&der)
        }
    }

    /// X.509 SPKI DER へエクスポートします。
    pub fn to_spki_der(&self) -> Vec<u8> {
        encode_spki_raw(params_for(self.alg).oid_body, &self.pk.raw_pk)
    }

    /// X.509 SPKI PEM へエクスポートします。
    pub fn to_spki_pem(&self) -> String {
        encode_spki_pem(&self.to_spki_der())
    }

    /// PKCS#8 DER へエクスポートします（シード保持時は `[0]` `seed`、非保持時は `expandedKey`）。
    pub fn to_pkcs8_der(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        let oid = params_for(self.alg).oid_body;
        if let Some(ref seed) = self.seed {
            return Ok(encode_lattice_pkcs8_seed(oid, &**seed));
        }
        let Some(ref sk) = self.sk else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "公開鍵のみの ML-DSA インスタンスから PKCS#8 は出力できません",
            ));
        };
        Ok(encode_lattice_pkcs8_expanded(oid, &sk.raw_sk))
    }

    /// PKCS#8 `both`（`SEQUENCE { seed, expandedKey }`）DER へエクスポートします（シード保持必須）。
    pub fn to_pkcs8_both_der(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        let (Some(ref seed), Some(ref sk)) = (self.seed.as_ref(), self.sk.as_ref()) else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "PKCS#8 both 形式出力には秘密シードの保持が必要です",
            ));
        };
        Ok(encode_lattice_pkcs8_both(
            params_for(self.alg).oid_body,
            &***seed,
            &sk.raw_sk,
        ))
    }

    /// PKCS#8 PEM へエクスポートします。
    pub fn to_pkcs8_pem(&self) -> CryptoResult<Zeroizing<String>> {
        let der = self.to_pkcs8_der()?;
        Ok(encode_pkcs8_pem(&der))
    }

    /// `.NET 11` `ImportSubjectPublicKeyInfo` 対応エイリアスです。
    pub fn import_subject_public_key_info(der: &[u8]) -> CryptoResult<Self> {
        Self::from_spki_der(der)
    }

    /// `.NET 11` `ImportPkcs8PrivateKey` 対応エイリアスです。
    pub fn import_pkcs8_private_key(der: &[u8]) -> CryptoResult<Self> {
        Self::from_pkcs8_der(der)
    }

    /// `.NET 11` `ImportFromPem` 対応エイリアスです。
    pub fn import_from_pem(pem: &str) -> CryptoResult<Self> {
        Self::from_pem(pem)
    }

    /// `.NET 11` `ExportSubjectPublicKeyInfo` 対応エイリアスです。
    pub fn export_subject_public_key_info(&self) -> Vec<u8> {
        self.to_spki_der()
    }

    /// `.NET 11` `ExportSubjectPublicKeyInfoPem` 対応エイリアスです。
    pub fn export_subject_public_key_info_pem(&self) -> String {
        self.to_spki_pem()
    }

    /// `.NET 11` `ExportPkcs8PrivateKey` 対応エイリアスです。
    pub fn export_pkcs8_private_key(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        self.to_pkcs8_der()
    }

    /// `.NET 11` `ExportPkcs8PrivateKeyPem` 対応エイリアスです。
    pub fn export_pkcs8_private_key_pem(&self) -> CryptoResult<Zeroizing<String>> {
        self.to_pkcs8_pem()
    }
}

impl fmt::Debug for MLDsa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MLDsa")
            .field("algorithm", &self.alg)
            .field("has_private_key", &self.sk.is_some())
            .field("has_private_seed", &self.seed.is_some())
            .finish()
    }
}
