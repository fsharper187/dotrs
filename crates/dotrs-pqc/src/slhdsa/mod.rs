mod adrs;
mod hypertree;
mod params;
mod thash;
mod wots_fors;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, RandomNumberGenerator, Zeroizing, fixed_time_eq,
};

use crate::asn1_pqc::{
    decode_any_pem, decode_pkcs8_pem, decode_spki_pem, encode_pkcs8_pem, encode_pkcs8_raw,
    encode_spki_pem, encode_spki_raw, parse_pkcs8_raw, parse_spki_raw, unsupported_err,
};
use crate::prehash::{PqcPreHashAlgorithm, build_pre_hash_msg_prime, build_pure_msg_prime};
use crate::slhdsa::hypertree::{
    compute_top_root, slh_keygen_internal, slh_sign_internal, slh_verify_internal,
};
use crate::slhdsa::params::{alg_from_oid_body, params_for};

/// NIST FIPS 205（SLH-DSA）の全 12 パラメータセット種別です。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SlhDsaAlgorithm {
    /// `SLH-DSA-SHA2-128s`
    SlhDsaSha2_128s,
    /// `SLH-DSA-SHA2-128f`
    SlhDsaSha2_128f,
    /// `SLH-DSA-SHA2-192s`
    SlhDsaSha2_192s,
    /// `SLH-DSA-SHA2-192f`
    SlhDsaSha2_192f,
    /// `SLH-DSA-SHA2-256s`
    SlhDsaSha2_256s,
    /// `SLH-DSA-SHA2-256f`
    SlhDsaSha2_256f,
    /// `SLH-DSA-SHAKE-128s`
    SlhDsaShake128s,
    /// `SLH-DSA-SHAKE-128f`
    SlhDsaShake128f,
    /// `SLH-DSA-SHAKE-192s`
    SlhDsaShake192s,
    /// `SLH-DSA-SHAKE-192f`
    SlhDsaShake192f,
    /// `SLH-DSA-SHAKE-256s`
    SlhDsaShake256s,
    /// `SLH-DSA-SHAKE-256f`
    SlhDsaShake256f,
}

impl SlhDsaAlgorithm {
    /// 全 12 パラメータセットの一覧です。
    pub const ALL: [Self; 12] = [
        Self::SlhDsaSha2_128s,
        Self::SlhDsaSha2_128f,
        Self::SlhDsaSha2_192s,
        Self::SlhDsaSha2_192f,
        Self::SlhDsaSha2_256s,
        Self::SlhDsaSha2_256f,
        Self::SlhDsaShake128s,
        Self::SlhDsaShake128f,
        Self::SlhDsaShake192s,
        Self::SlhDsaShake192f,
        Self::SlhDsaShake256s,
        Self::SlhDsaShake256f,
    ];

    /// `.NET 11` 準拠のアルゴリズム名称文字列を返します。
    pub const fn name(self) -> &'static str {
        params_for(self).name
    }

    /// セキュリティパラメータ `n`（バイト単位）を返します。
    pub const fn security_bytes(self) -> usize {
        params_for(self).n
    }

    /// 公開鍵（`PK.seed || PK.root`、`2n` バイト）のサイズを返します。
    pub const fn public_key_size_in_bytes(self) -> usize {
        params_for(self).pk_len
    }

    /// 秘密鍵（`SK.seed || SK.prf || PK.seed || PK.root`、`4n` バイト）のサイズを返します。
    pub const fn secret_key_size_in_bytes(self) -> usize {
        params_for(self).sk_len
    }

    /// `.NET 11` `PrivateKeySizeInBytes` 対応エイリアスです。
    pub const fn private_key_size_in_bytes(self) -> usize {
        params_for(self).sk_len
    }

    /// 秘密シード（`SK.seed || SK.prf || PK.seed`、`3n` バイト）のサイズを返します。
    pub const fn private_seed_size_in_bytes(self) -> usize {
        params_for(self).seed_len
    }

    /// 署名のバイト長を返します。
    pub const fn signature_size_in_bytes(self) -> usize {
        params_for(self).sig_len
    }

    /// NIST CSOR OID ドット表記文字列を返します。
    pub const fn oid_str(self) -> &'static str {
        params_for(self).oid_str
    }
}

impl fmt::Display for SlhDsaAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// NIST FIPS 205（SLH-DSA）ステートレスハッシュ電子署名の実装です。
///
/// 秘密鍵および最大 49,856 バイトの署名バッファはすべてヒープ上に確保し、
/// 秘密鍵は `Drop` 時に自動でゼロ消去されます。
pub struct SlhDsa {
    alg: SlhDsaAlgorithm,
    pk: Vec<u8>,
    sk: Option<Zeroizing<Vec<u8>>>,
}

impl SlhDsa {
    /// 指定されたアルゴリズムで CSPRNG から新しい SLH-DSA 鍵ペアを生成します。
    pub fn generate_key(alg: SlhDsaAlgorithm) -> CryptoResult<Self> {
        let params = params_for(alg);
        let mut seed = Zeroizing::new(alloc::vec![0u8; params.seed_len]);
        RandomNumberGenerator::fill_bytes(&mut *seed)?;
        Self::import_private_seed(alg, &*seed)
    }

    /// `3n` バイト秘密シード（`SK.seed || SK.prf || PK.seed`）から決定論的に鍵ペアを導出します。
    pub fn import_private_seed(alg: SlhDsaAlgorithm, seed: &[u8]) -> CryptoResult<Self> {
        let params = params_for(alg);
        if seed.len() != params.seed_len {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidKeyLength,
                "SLH-DSA 秘密シードのバイト長が規定サイズ (3n) と一致しません",
            ));
        }
        let n = params.n;
        let sk_seed = seed.get(..n).unwrap_or(&[]);
        let sk_prf = seed.get(n..n.saturating_mul(2)).unwrap_or(&[]);
        let pk_seed = seed.get(n.saturating_mul(2)..).unwrap_or(&[]);
        let (pk, sk) = slh_keygen_internal(params, sk_seed, sk_prf, pk_seed);
        Ok(Self {
            alg,
            pk,
            sk: Some(sk),
        })
    }

    /// `2n` バイト公開鍵（`PK.seed || PK.root`）をインポートします。
    pub fn import_public_key(alg: SlhDsaAlgorithm, pk_bytes: &[u8]) -> CryptoResult<Self> {
        let params = params_for(alg);
        if pk_bytes.len() != params.pk_len {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidKeyLength,
                "SLH-DSA 公開鍵のバイト長が規定サイズ (2n) と一致しません",
            ));
        }
        Ok(Self {
            alg,
            pk: pk_bytes.to_vec(),
            sk: None,
        })
    }

    /// `4n` バイト秘密鍵をトップ XMSS ルート再計算・定数時間一致検証付きでインポートします。
    pub fn import_secret_key(alg: SlhDsaAlgorithm, sk_bytes: &[u8]) -> CryptoResult<Self> {
        let params = params_for(alg);
        if sk_bytes.len() != params.sk_len {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidKeyLength,
                "SLH-DSA 秘密鍵のバイト長が規定サイズ (4n) と一致しません",
            ));
        }
        let n = params.n;
        let sk_seed = sk_bytes.get(..n).unwrap_or(&[]);
        let pk_seed = sk_bytes
            .get(n.saturating_mul(2)..n.saturating_mul(3))
            .unwrap_or(&[]);
        let pk_root_stored = sk_bytes.get(n.saturating_mul(3)..).unwrap_or(&[]);
        let pk_root_derived = compute_top_root(params, sk_seed, pk_seed);
        if !fixed_time_eq(pk_root_derived.as_n(n), pk_root_stored) {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "SLH-DSA 秘密鍵の PK.root 整合性検証に失敗しました",
            ));
        }
        let pk = sk_bytes.get(n.saturating_mul(2)..).unwrap_or(&[]).to_vec();
        Ok(Self {
            alg,
            pk,
            sk: Some(Zeroizing::new(sk_bytes.to_vec())),
        })
    }

    /// `.NET 11` `ImportSlhDsaPrivateKey` 対応エイリアスです。
    pub fn import_private_key(alg: SlhDsaAlgorithm, sk_bytes: &[u8]) -> CryptoResult<Self> {
        Self::import_secret_key(alg, sk_bytes)
    }

    /// この鍵のアルゴリズム種別を返します。
    pub const fn algorithm(&self) -> SlhDsaAlgorithm {
        self.alg
    }

    /// 秘密鍵を保持しているかを返します。
    pub const fn has_private_key(&self) -> bool {
        self.sk.is_some()
    }

    /// `2n` バイト公開鍵をエクスポートします。
    pub fn export_public_key(&self) -> Vec<u8> {
        self.pk.clone()
    }

    /// `4n` バイト秘密鍵をエクスポートします（秘密鍵保持必須）。
    pub fn export_secret_key(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        let Some(ref sk) = self.sk else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "公開鍵のみの SLH-DSA インスタンスから秘密鍵はエクスポートできません",
            ));
        };
        Ok(sk.clone())
    }

    /// `.NET 11` `ExportSlhDsaPrivateKey` 対応エイリアスです。
    pub fn export_private_key(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        self.export_secret_key()
    }

    /// `3n` バイト秘密シード（`SK.seed || SK.prf || PK.seed`）をエクスポートします。
    pub fn export_private_seed(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        let Some(ref sk) = self.sk else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "公開鍵のみの SLH-DSA インスタンスから秘密シードはエクスポートできません",
            ));
        };
        let seed_len = params_for(self.alg).seed_len;
        let slice = sk.get(..seed_len).unwrap_or(&[]);
        Ok(Zeroizing::new(slice.to_vec()))
    }

    /// 空コンテキストの Pure Hedged 署名を生成します。
    pub fn sign_data(&self, data: &[u8]) -> CryptoResult<Vec<u8>> {
        self.sign_data_with_context(data, &[])
    }

    /// コンテキスト（`0..=255` バイト）付きの Pure Hedged 署名を生成します。
    pub fn sign_data_with_context(&self, data: &[u8], context: &[u8]) -> CryptoResult<Vec<u8>> {
        let n = params_for(self.alg).n;
        let mut opt_rand = Zeroizing::new(alloc::vec![0u8; n]);
        RandomNumberGenerator::fill_bytes(&mut *opt_rand)?;
        self.sign_deterministic(data, context, Some(&*opt_rand))
    }

    /// FIPS 205 決定論または明示乱数 `opt_rand` 指定で Pure 署名を生成します。
    ///
    /// `opt_rand` が `None` の場合は決定論モード（`addrnd = PK.seed`）で署名します。
    pub fn sign_deterministic(
        &self,
        data: &[u8],
        context: &[u8],
        opt_rand: Option<&[u8]>,
    ) -> CryptoResult<Vec<u8>> {
        let msg_prime = build_pure_msg_prime(context, data)?;
        let n = params_for(self.alg).n;
        match opt_rand {
            Some(r) => self.sign_internal(&msg_prime, r),
            None => {
                let pk_seed = self.pk.get(..n).unwrap_or(&[]);
                self.sign_internal(&msg_prime, pk_seed)
            }
        }
    }

    /// 事前構築済み `M'` と `n` バイト `addrnd` による FIPS 205 内部署名（ACVP KAT 直結）です。
    pub fn sign_internal(&self, msg_prime: &[u8], addrnd: &[u8]) -> CryptoResult<Vec<u8>> {
        let Some(ref sk) = self.sk else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "秘密鍵を保持していないため署名できません",
            ));
        };
        let params = params_for(self.alg);
        if addrnd.len() != params.n {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "SLH-DSA addrnd のバイト長がパラメータ n と一致しません",
            ));
        }
        Ok(slh_sign_internal(params, sk, msg_prime, addrnd))
    }

    /// FIPS 205 `HashSLH-DSA`（PreHash）Hedged 署名を生成します。
    pub fn sign_pre_hash(
        &self,
        hash: &[u8],
        hash_alg: PqcPreHashAlgorithm,
        context: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let n = params_for(self.alg).n;
        let mut opt_rand = Zeroizing::new(alloc::vec![0u8; n]);
        RandomNumberGenerator::fill_bytes(&mut *opt_rand)?;
        self.sign_pre_hash_deterministic(hash, hash_alg, context, Some(&*opt_rand))
    }

    /// FIPS 205 `HashSLH-DSA`（PreHash）決定論署名を生成します。
    pub fn sign_pre_hash_deterministic(
        &self,
        hash: &[u8],
        hash_alg: PqcPreHashAlgorithm,
        context: &[u8],
        opt_rand: Option<&[u8]>,
    ) -> CryptoResult<Vec<u8>> {
        let msg_prime = build_pre_hash_msg_prime(context, hash_alg, hash)?;
        let n = params_for(self.alg).n;
        match opt_rand {
            Some(r) => self.sign_internal(&msg_prime, r),
            None => {
                let pk_seed = self.pk.get(..n).unwrap_or(&[]);
                self.sign_internal(&msg_prime, pk_seed)
            }
        }
    }

    /// メッセージをプリハッシュ化して `HashSLH-DSA` 署名を生成します。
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

    /// 事前構築済み `M'` に対する FIPS 205 内部署名検証（ACVP KAT 直結）です。
    pub fn verify_internal(&self, msg_prime: &[u8], signature: &[u8]) -> bool {
        slh_verify_internal(params_for(self.alg), &self.pk, msg_prime, signature)
    }

    /// FIPS 205 `HashSLH-DSA`（PreHash）署名を検証します。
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

    /// メッセージをプリハッシュ化して `HashSLH-DSA` 署名を検証します。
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

    /// PKCS#8 DER から秘密鍵を読み込みます（RFC 9909 / `.NET 11` 準拠：外側 `OCTET STRING` 直下に生 `4n` B）。
    pub fn from_pkcs8_der(der: &[u8]) -> CryptoResult<Self> {
        let (oid, priv_octets, v2_pub) = parse_pkcs8_raw(der)?;
        let alg = alg_from_oid_body(oid).ok_or_else(unsupported_err)?;
        let key = Self::import_secret_key(alg, priv_octets)?;
        if let Some(pub_bytes) = v2_pub {
            if !fixed_time_eq(&key.pk, pub_bytes) {
                return Err(CryptoError::new(
                    CryptoErrorKind::InvalidPrivateKey,
                    "SLH-DSA PKCS#8 v2 内の公開鍵が秘密鍵と一致しません",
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
        encode_spki_raw(params_for(self.alg).oid_body, &self.pk)
    }

    /// X.509 SPKI PEM へエクスポートします。
    pub fn to_spki_pem(&self) -> String {
        encode_spki_pem(&self.to_spki_der())
    }

    /// PKCS#8 DER へエクスポートします（RFC 9909 / `.NET 11` 準拠：外側 `OCTET STRING` 直下に生 `4n` B）。
    pub fn to_pkcs8_der(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        let Some(ref sk) = self.sk else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "公開鍵のみの SLH-DSA インスタンスから PKCS#8 は出力できません",
            ));
        };
        Ok(encode_pkcs8_raw(params_for(self.alg).oid_body, sk))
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

impl fmt::Debug for SlhDsa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhDsa")
            .field("algorithm", &self.alg)
            .field("has_private_key", &self.sk.is_some())
            .finish()
    }
}
