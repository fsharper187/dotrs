use alloc::string::String;
use alloc::vec::Vec;

use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, RandomNumberGenerator, Zeroizing, zeroize_bytes,
};

use crate::asn1_keys::{
    LABEL_PRIVATE_KEY, LABEL_PUBLIC_KEY, LABEL_RSA_PRIVATE_KEY, LABEL_RSA_PUBLIC_KEY,
    decode_private_pem, decode_public_pem, encode_pkcs1_private_der, encode_pkcs1_public_der,
    encode_pkcs8_private_der, encode_private_pem, encode_public_pem, encode_spki_der,
    parse_any_pem, parse_pkcs1_private_der, parse_pkcs1_public_der, parse_pkcs8_private_der,
    parse_spki_der,
};
use crate::bigint::{CtUint, ct_lt};
use crate::padding_enc::{
    constant_time_oaep_unpad, constant_time_pkcs1_unpad, generic_decrypt_error, oaep_pad_with_seed,
    pkcs1_v15_encrypt_pad,
};
use crate::padding_sig::{
    pkcs1_v15_sign_encode, pkcs1_v15_sign_verify, pss_encode_random, pss_encode_with_salt,
    pss_verify,
};
use crate::params::{RsaEncryptionPadding, RsaHashAlgorithm, RsaParameters, RsaSignaturePadding};
use crate::rsa::Rsa;

impl Rsa {
    /// PKCS#1 `RSAPublicKey` DER から読み込みます。
    pub fn from_pkcs1_public_der(der: &[u8]) -> CryptoResult<Self> {
        Self::from_parameters(&parse_pkcs1_public_der(der)?)
    }

    /// PKCS#1 公開鍵 PEM (`-----BEGIN RSA PUBLIC KEY-----`) から読み込みます。
    pub fn from_pkcs1_public_pem(pem: &str) -> CryptoResult<Self> {
        Self::from_pkcs1_public_der(&decode_public_pem(pem, LABEL_RSA_PUBLIC_KEY)?)
    }

    /// X.509 `SubjectPublicKeyInfo` DER から読み込みます。
    pub fn from_spki_der(der: &[u8]) -> CryptoResult<Self> {
        Self::from_parameters(&parse_spki_der(der)?)
    }

    /// X.509 SPKI PEM (`-----BEGIN PUBLIC KEY-----`) から読み込みます。
    pub fn from_spki_pem(pem: &str) -> CryptoResult<Self> {
        Self::from_spki_der(&decode_public_pem(pem, LABEL_PUBLIC_KEY)?)
    }

    /// PKCS#1 `RSAPrivateKey` DER から読み込みます。
    pub fn from_pkcs1_private_der(der: &[u8]) -> CryptoResult<Self> {
        Self::from_parameters(&parse_pkcs1_private_der(der)?)
    }

    /// PKCS#1 秘密鍵 PEM (`-----BEGIN RSA PRIVATE KEY-----`) から読み込みます。
    pub fn from_pkcs1_private_pem(pem: &str) -> CryptoResult<Self> {
        let der = decode_private_pem(pem, LABEL_RSA_PRIVATE_KEY)?;
        Self::from_pkcs1_private_der(&der)
    }

    /// PKCS#8 `PrivateKeyInfo` DER から読み込みます。
    pub fn from_pkcs8_der(der: &[u8]) -> CryptoResult<Self> {
        Self::from_parameters(&parse_pkcs8_private_der(der)?)
    }

    /// PKCS#8 秘密鍵 PEM (`-----BEGIN PRIVATE KEY-----`) から読み込みます。
    pub fn from_pkcs8_pem(pem: &str) -> CryptoResult<Self> {
        let der = decode_private_pem(pem, LABEL_PRIVATE_KEY)?;
        Self::from_pkcs8_der(&der)
    }

    /// 4 種 RSA PEM ラベルを自動判別して読み込みます。
    pub fn from_pem(pem: &str) -> CryptoResult<Self> {
        Self::from_parameters(&parse_any_pem(pem)?)
    }

    /// PKCS#1 `RSAPublicKey` DER へエクスポートします。
    pub fn to_pkcs1_public_der(&self) -> Vec<u8> {
        let params = RsaParameters::from_public(
            self.n.to_be_bytes_fixed(self.modulus_len),
            self.e_be.clone(),
        );
        encode_pkcs1_public_der(&params)
    }

    /// PKCS#1 公開鍵 PEM (`-----BEGIN RSA PUBLIC KEY-----`) へエクスポートします。
    pub fn to_pkcs1_public_pem(&self) -> String {
        encode_public_pem(LABEL_RSA_PUBLIC_KEY, &self.to_pkcs1_public_der())
    }

    /// X.509 `SubjectPublicKeyInfo` DER へエクスポートします。
    pub fn to_spki_der(&self) -> Vec<u8> {
        let params = RsaParameters::from_public(
            self.n.to_be_bytes_fixed(self.modulus_len),
            self.e_be.clone(),
        );
        encode_spki_der(&params)
    }

    /// X.509 SPKI PEM (`-----BEGIN PUBLIC KEY-----`) へエクスポートします。
    pub fn to_spki_pem(&self) -> String {
        encode_public_pem(LABEL_PUBLIC_KEY, &self.to_spki_der())
    }

    /// PKCS#1 `RSAPrivateKey` DER へエクスポートします（秘密鍵＋CRT 保持必須）。
    pub fn to_pkcs1_private_der(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        let params = self.export_parameters(true)?;
        encode_pkcs1_private_der(&params)
    }

    /// PKCS#1 秘密鍵 PEM (`-----BEGIN RSA PRIVATE KEY-----`) へエクスポートします。
    pub fn to_pkcs1_private_pem(&self) -> CryptoResult<Zeroizing<String>> {
        let der = self.to_pkcs1_private_der()?;
        Ok(encode_private_pem(LABEL_RSA_PRIVATE_KEY, &der))
    }

    /// PKCS#8 `PrivateKeyInfo` DER へエクスポートします（秘密鍵＋CRT 保持必須）。
    pub fn to_pkcs8_der(&self) -> CryptoResult<Zeroizing<Vec<u8>>> {
        let params = self.export_parameters(true)?;
        encode_pkcs8_private_der(&params)
    }

    /// PKCS#8 秘密鍵 PEM (`-----BEGIN PRIVATE KEY-----`) へエクスポートします。
    pub fn to_pkcs8_pem(&self) -> CryptoResult<Zeroizing<String>> {
        let der = self.to_pkcs8_der()?;
        Ok(encode_private_pem(LABEL_PRIVATE_KEY, &der))
    }

    /// 平文を RSA 暗号化します（OAEP または PKCS#1 v1.5）。
    pub fn encrypt(
        &self,
        plaintext: &[u8],
        padding: RsaEncryptionPadding,
    ) -> CryptoResult<Vec<u8>> {
        let em = match padding {
            RsaEncryptionPadding::Pkcs1 => pkcs1_v15_encrypt_pad(plaintext, self.modulus_len)?,
            RsaEncryptionPadding::Oaep(hash) => {
                let seed = Zeroizing::new(RandomNumberGenerator::get_bytes(hash.output_size())?);
                oaep_pad_with_seed(plaintext, self.modulus_len, hash, &[], &seed)?
            }
            RsaEncryptionPadding::OaepWithLabel { hash, label } => {
                let seed = Zeroizing::new(RandomNumberGenerator::get_bytes(hash.output_size())?);
                oaep_pad_with_seed(plaintext, self.modulus_len, hash, &label, &seed)?
            }
        };
        let m_int =
            CtUint::from_be_bytes_padded(&em, self.mont_n.limbs_len()).ok_or_else(|| {
                CryptoError::new(
                    CryptoErrorKind::InvalidParameter,
                    "RSA エンコードブロックがモジュラス範囲外です",
                )
            })?;
        let c = self.mont_n.mod_pow_public(&m_int, &self.e_be);
        Ok(c.to_be_bytes_fixed(self.modulus_len))
    }

    /// 明示シードを指定して決定論的に RSA-OAEP 暗号化します（KAT・クロス突合用）。
    pub fn encrypt_oaep_with_seed(
        &self,
        plaintext: &[u8],
        hash: RsaHashAlgorithm,
        label: &[u8],
        seed: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let em = oaep_pad_with_seed(plaintext, self.modulus_len, hash, label, seed)?;
        let m_int =
            CtUint::from_be_bytes_padded(&em, self.mont_n.limbs_len()).ok_or_else(|| {
                CryptoError::new(
                    CryptoErrorKind::InvalidParameter,
                    "RSA-OAEP エンコードブロックがモジュラス範囲外です",
                )
            })?;
        let c = self.mont_n.mod_pow_public(&m_int, &self.e_be);
        Ok(c.to_be_bytes_fixed(self.modulus_len))
    }

    /// 暗号文を RSA 復号します（CRT＋ブラインディング・定数時間アンパッド）。
    pub fn decrypt(
        &self,
        ciphertext: &[u8],
        padding: RsaEncryptionPadding,
    ) -> CryptoResult<Vec<u8>> {
        if self.priv_key.is_none() {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "秘密鍵を保持していないため復号できません",
            ));
        }
        if ciphertext.len() != self.modulus_len {
            return Err(generic_decrypt_error());
        }
        let c_int = CtUint::from_be_bytes_padded(ciphertext, self.mont_n.limbs_len())
            .ok_or_else(generic_decrypt_error)?;
        if ct_lt(&c_int, &self.n) != 1 {
            return Err(generic_decrypt_error());
        }

        let m_int = self.private_op_blinded(&c_int)?;
        let mut em = Zeroizing::new(m_int.to_be_bytes_fixed(self.modulus_len));

        let res = match padding {
            RsaEncryptionPadding::Pkcs1 => constant_time_pkcs1_unpad(&em),
            RsaEncryptionPadding::Oaep(hash) => constant_time_oaep_unpad(&em, hash, &[]),
            RsaEncryptionPadding::OaepWithLabel { hash, label } => {
                constant_time_oaep_unpad(&em, hash, &label)
            }
        };
        zeroize_bytes(&mut em);
        res
    }

    /// データをハッシュ化して RSA 署名を生成します（Bellcore 再検証付き）。
    pub fn sign_data(
        &self,
        data: &[u8],
        hash_alg: RsaHashAlgorithm,
        padding: RsaSignaturePadding,
    ) -> CryptoResult<Vec<u8>> {
        let digest = hash_alg.hash(data);
        self.sign_hash(&digest, hash_alg, padding)
    }

    /// 事前計算ハッシュに対して RSA 署名を生成します（Bellcore 再検証付き）。
    pub fn sign_hash(
        &self,
        hash: &[u8],
        hash_alg: RsaHashAlgorithm,
        padding: RsaSignaturePadding,
    ) -> CryptoResult<Vec<u8>> {
        if self.priv_key.is_none() {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "秘密鍵を保持していないため署名できません",
            ));
        }
        if hash.len() != hash_alg.output_size() {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "ハッシュバイト長が指定アルゴリズムの出力長と一致しません",
            ));
        }
        let em = match padding {
            RsaSignaturePadding::Pkcs1 => pkcs1_v15_sign_encode(hash, hash_alg, self.modulus_len)?,
            RsaSignaturePadding::Pss => {
                pss_encode_random(hash, hash_alg, self.key_size_bits, hash_alg.output_size())?
            }
            RsaSignaturePadding::PssWithSaltLen(salt_len) => {
                pss_encode_random(hash, hash_alg, self.key_size_bits, salt_len)?
            }
        };
        self.sign_encoded_message(&em)
    }

    /// 明示ソルトを指定して決定論的に RSA-PSS 署名（生データ入力）を生成します。
    pub fn sign_pss_with_salt(
        &self,
        data: &[u8],
        hash_alg: RsaHashAlgorithm,
        salt: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let digest = hash_alg.hash(data);
        self.sign_hash_pss_with_salt(&digest, hash_alg, salt)
    }

    /// 明示ソルトを指定して決定論的に RSA-PSS 署名（事前計算ハッシュ入力）を生成します。
    pub fn sign_hash_pss_with_salt(
        &self,
        hash: &[u8],
        hash_alg: RsaHashAlgorithm,
        salt: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        if self.priv_key.is_none() {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "秘密鍵を保持していないため署名できません",
            ));
        }
        let em = pss_encode_with_salt(hash, hash_alg, self.key_size_bits, salt)?;
        self.sign_encoded_message(&em)
    }

    /// データをハッシュ化して RSA 署名を検証します。
    pub fn verify_data(
        &self,
        data: &[u8],
        signature: &[u8],
        hash_alg: RsaHashAlgorithm,
        padding: RsaSignaturePadding,
    ) -> CryptoResult<bool> {
        let digest = hash_alg.hash(data);
        self.verify_hash(&digest, signature, hash_alg, padding)
    }

    /// 事前計算ハッシュに対する RSA 署名を検証します。
    pub fn verify_hash(
        &self,
        hash: &[u8],
        signature: &[u8],
        hash_alg: RsaHashAlgorithm,
        padding: RsaSignaturePadding,
    ) -> CryptoResult<bool> {
        if hash.len() != hash_alg.output_size() {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "ハッシュバイト長が指定アルゴリズムの出力長と一致しません",
            ));
        }
        if signature.len() != self.modulus_len {
            return Ok(false);
        }
        let Some(s_int) = CtUint::from_be_bytes_padded(signature, self.mont_n.limbs_len()) else {
            return Ok(false);
        };
        if ct_lt(&s_int, &self.n) != 1 {
            return Ok(false);
        }

        let em_int = self.mont_n.mod_pow_public(&s_int, &self.e_be);
        let em = em_int.to_be_bytes_fixed(self.modulus_len);

        let ok = match padding {
            RsaSignaturePadding::Pkcs1 => {
                pkcs1_v15_sign_verify(&em, hash, hash_alg, self.modulus_len)
            }
            RsaSignaturePadding::Pss => pss_verify(
                &em,
                hash,
                hash_alg,
                self.key_size_bits,
                hash_alg.output_size(),
            ),
            RsaSignaturePadding::PssWithSaltLen(salt_len) => {
                pss_verify(&em, hash, hash_alg, self.key_size_bits, salt_len)
            }
        };
        Ok(ok)
    }
}
