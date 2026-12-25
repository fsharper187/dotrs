mod params;
mod pke_kem;
mod poly;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, RandomNumberGenerator, Zeroizing, fixed_time_eq,
};

use crate::asn1_pqc::{
    LatticePrivateKeyChoice, decode_any_pem, decode_pkcs8_pem, decode_spki_pem,
    encode_lattice_pkcs8_both, encode_lattice_pkcs8_expanded, encode_lattice_pkcs8_seed,
    encode_pkcs8_pem, encode_spki_pem, encode_spki_raw, parse_lattice_pkcs8_choice,
    parse_pkcs8_raw, parse_spki_raw, unsupported_err,
};
use crate::mlkem::params::{
    PRIVATE_SEED_BYTES, SHARED_SECRET_BYTES, alg_from_oid_body, params_for,
};
use crate::mlkem::pke_kem::{
    mlkem_decaps_internal, mlkem_encaps_internal, mlkem_keygen_internal,
    validate_decapsulation_key, validate_encapsulation_key,
};

/// NIST FIPS 203（ML-KEM）のパラメータセット種別です。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MLKemAlgorithm {
    /// `ML-KEM-512`（セキュリティカテゴリ 1）
    MLKem512,
    /// `ML-KEM-768`（セキュリティカテゴリ 3）
    MLKem768,
    /// `ML-KEM-1024`（セキュリティカテゴリ 5）
    MLKem1024,
}

impl MLKemAlgorithm {
    /// 全 3 パラメータセットの一覧です。
    pub const ALL: [Self; 3] = [Self::MLKem512, Self::MLKem768, Self::MLKem1024];

    /// `.NET 11` 準拠のアルゴリズム名称文字列を返します。
    pub const fn name(self) -> &'static str {
        params_for(self).name
    }

    /// 公開鍵（カプセル化鍵 `ek`）のバイト長を返します。
    pub const fn encapsulation_key_size_in_bytes(self) -> usize {
        params_for(self).ek_len
    }

    /// 秘密鍵（デカプセル化鍵 `dk`）のバイト長を返します。
    pub const fn decapsulation_key_size_in_bytes(self) -> usize {
        params_for(self).dk_len
    }

    /// 暗号文のバイト長を返します。
    pub const fn ciphertext_size_in_bytes(self) -> usize {
        params_for(self).ct_len
    }

    /// 共有秘密のバイト長（常に 32 バイト）を返します。
    pub const fn shared_secret_size_in_bytes(self) -> usize {
        SHARED_SECRET_BYTES
    }

    /// 秘密シード（`d || z`）のバイト長（常に 64 バイト）を返します。
    pub const fn private_seed_size_in_bytes(self) -> usize {
        PRIVATE_SEED_BYTES
    }

    /// NIST CSOR OID ドット表記文字列を返します。
    pub const fn oid_str(self) -> &'static str {
        params_for(self).oid_str
    }
}

impl fmt::Display for MLKemAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// NIST FIPS 203（ML-KEM）耐量子鍵カプセル化メカニズム（KEM）の実装です。
///
/// 秘密鍵および秘密シードはヒープ上に確保し、`Drop` 時に自動でゼロ消去されます。
pub struct MLKem {
    alg: MLKemAlgorithm,
    ek: Vec<u8>,
    dk: Option<Zeroizing<Vec<u8>>>,
    seed: Option<Zeroizing<[u8; PRIVATE_SEED_BYTES]>>,
}

impl MLKem {
    /// 指定されたアルゴリズムで CSPRNG から新しい ML-KEM 鍵ペアを生成します。
    pub fn generate_key(alg: MLKemAlgorithm) -> CryptoResult<Self> {
        let mut seed = Zeroizing::new([0u8; PRIVATE_SEED_BYTES]);
        RandomNumberGenerator::fill_bytes(&mut *seed)?;
        Self::import_private_seed(alg, &*seed)
    }

    /// 64 バイトの秘密シード（`d || z`）から決定論的に ML-KEM 鍵ペアを導出します。
    pub fn import_private_seed(alg: MLKemAlgorithm, seed: &[u8]) -> CryptoResult<Self> {
        if seed.len() != PRIVATE_SEED_BYTES {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidKeyLength,
                "ML-KEM 秘密シードは 64 バイトである必要があります",
            ));
        }
        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        if let Some(s) = seed.get(..32) {
            d.copy_from_slice(s);
        }
        if let Some(s) = seed.get(32..64) {
            z.copy_from_slice(s);
        }
        let mut seed_owned = Zeroizing::new([0u8; PRIVATE_SEED_BYTES]);
        seed_owned.copy_from_slice(seed);
        let (ek, dk) = mlkem_keygen_internal(params_for(alg), &d, &z);
        Ok(Self {
            alg,
            ek,
            dk: Some(dk),
            seed: Some(seed_owned),
        })
    }

    /// 公開鍵（カプセル化鍵 `ek`）を FIPS 203 §7.2 モジュラス厳格検査付きで読み込みます。
    pub fn import_encapsulation_key(alg: MLKemAlgorithm, ek: &[u8]) -> CryptoResult<Self> {
        validate_encapsulation_key(params_for(alg), ek)?;
        Ok(Self {
            alg,
            ek: ek.to_vec(),
            dk: None,
            seed: None,
        })
    }

    /// 秘密鍵（デカプセル化鍵 `dk`）を FIPS 203 §7.2/§7.3 整合検査付きで読み込みます。
    ///
    /// 拡張秘密鍵のみからインポートされたインスタンスでは `export_private_seed` は `Err` を返します。
    pub fn import_decapsulation_key(alg: MLKemAlgorithm, dk: &[u8]) -> CryptoResult<Self> {
        let ek = validate_decapsulation_key(params_for(alg), dk)?;
        Ok(Self {
            alg,
            ek,
            dk: Some(Zeroizing::new(dk.to_vec())),
            seed: None,
        })
    }

    /// この鍵のアルゴリズム種別を返します。
    pub const fn algorithm(&self) -> MLKemAlgorithm {
        self.alg
    }

    /// 秘密鍵（デカプセル化鍵）を保持しているかを返します。
    pub const fn has_private_key(&self) -> bool {
        self.dk.is_some()
    }

    /// 元の 64 バイト秘密シードを保持しているかを返します。
    pub const fn has_private_seed(&self) -> bool {
        self.seed.is_some()
    }

    /// 公開鍵（カプセル化鍵 `ek`）をエクスポートします。
    pub fn export_encapsulation_key(&self) -> Vec<u8> {
        self.ek.clone()
    }

    /// 秘密鍵（デカプセル化鍵 `dk`）をエクスポートします（秘密鍵保持必須）。
    pub fn export_decapsulation_key(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        let Some(ref dk) = self.dk else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "公開鍵のみの ML-KEM インスタンスから秘密鍵はエクスポートできません",
            ));
        };
        Ok(dk.clone())
    }

    /// 元の 64 バイト秘密シード（`d || z`）をエクスポートします（シード保持必須）。
    pub fn export_private_seed(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        let Some(ref seed) = self.seed else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "この ML-KEM インスタンスは秘密シードを保持していません",
            ));
        };
        Ok(Zeroizing::new(seed.to_vec()))
    }

    /// CSPRNG から乱数 `m` を生成してカプセル化し、`(ciphertext, shared_secret)` を返します。
    pub fn encapsulate(&self) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
        let mut m = Zeroizing::new([0u8; 32]);
        RandomNumberGenerator::fill_bytes(&mut *m)?;
        Ok(mlkem_encaps_internal(params_for(self.alg), &self.ek, &m))
    }

    /// 32 バイト乱数 `m` を明示指定して決定論的にカプセル化します（KAT・ACVP 検証用）。
    pub fn encapsulate_deterministic(&self, m: &[u8]) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
        if m.len() != 32 {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "ML-KEM 決定論カプセル化の乱数 m は 32 バイトである必要があります",
            ));
        }
        let mut m_arr = Zeroizing::new([0u8; 32]);
        m_arr.copy_from_slice(m);
        Ok(mlkem_encaps_internal(
            params_for(self.alg),
            &self.ek,
            &m_arr,
        ))
    }

    /// 暗号文をデカプセル化し、32 バイトの共有秘密を返します。
    ///
    /// 長さが正当な改ざん暗号文に対しては、FIPS 203 Algorithm 18 の暗黙拒否に従い、
    /// エラーではなく擬似乱数共有秘密を定数時間で返します。
    pub fn decapsulate(&self, ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
        let Some(ref dk) = self.dk else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "秘密鍵を保持していないためデカプセル化できません",
            ));
        };
        let params = params_for(self.alg);
        if ciphertext.len() != params.ct_len {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "ML-KEM 暗号文のバイト長が規定サイズと一致しません",
            ));
        }
        Ok(mlkem_decaps_internal(params, dk, ciphertext))
    }

    /// X.509 SPKI DER から公開鍵を読み込みます。
    pub fn from_spki_der(der: &[u8]) -> CryptoResult<Self> {
        let (oid, raw_pk) = parse_spki_raw(der)?;
        let alg = alg_from_oid_body(oid).ok_or_else(unsupported_err)?;
        Self::import_encapsulation_key(alg, raw_pk)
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
            LatticePrivateKeyChoice::Expanded(dk) => Self::import_decapsulation_key(alg, dk)?,
            LatticePrivateKeyChoice::Both { seed, expanded } => {
                let derived = Self::import_private_seed(alg, seed)?;
                let matches = match derived.dk {
                    Some(ref dk) => fixed_time_eq(dk, expanded),
                    None => false,
                };
                if !matches {
                    return Err(CryptoError::new(
                        CryptoErrorKind::InvalidPrivateKey,
                        "ML-KEM PKCS#8 both 形式のシード展開結果と拡張秘密鍵が一致しません",
                    ));
                }
                derived
            }
        };
        if let Some(pub_bytes) = v2_pub {
            if !fixed_time_eq(&key.ek, pub_bytes) {
                return Err(CryptoError::new(
                    CryptoErrorKind::InvalidPrivateKey,
                    "ML-KEM PKCS#8 v2 内の公開鍵が秘密鍵と一致しません",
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
        encode_spki_raw(params_for(self.alg).oid_body, &self.ek)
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
        let Some(ref dk) = self.dk else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "公開鍵のみの ML-KEM インスタンスから PKCS#8 は出力できません",
            ));
        };
        Ok(encode_lattice_pkcs8_expanded(oid, dk))
    }

    /// PKCS#8 `both`（`SEQUENCE { seed, expandedKey }`）DER へエクスポートします（シード保持必須）。
    pub fn to_pkcs8_both_der(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        let (Some(ref seed), Some(ref dk)) = (self.seed.as_ref(), self.dk.as_ref()) else {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "PKCS#8 both 形式出力には秘密シードの保持が必要です",
            ));
        };
        Ok(encode_lattice_pkcs8_both(
            params_for(self.alg).oid_body,
            &***seed,
            dk,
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

impl fmt::Debug for MLKem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MLKem")
            .field("algorithm", &self.alg)
            .field("has_private_key", &self.dk.is_some())
            .field("has_private_seed", &self.seed.is_some())
            .finish()
    }
}
