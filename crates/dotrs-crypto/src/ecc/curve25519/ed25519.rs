use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::ct::{Zeroizing, fixed_time_eq, zeroize_bytes};
use crate::ecc::curve25519::edwards::{
    EdwardsPoint, is_canonical_scalar_l, mul_add_mod_l, reduce_512_mod_l,
};
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::hash::Sha512;
use crate::pem::der::OID_ED25519;
use crate::pem::{
    PrivateKey, PublicKey, decode_pkcs8_pem_label, decode_spki_pem_label,
    encode_curve25519_pkcs8_der, encode_curve25519_spki_der, encode_pem, encode_pem_secret,
};
use crate::rng::RandomNumberGenerator;

fn clamp_scalar_bytes(scalar: &mut [u8; 32]) {
    if let Some(first) = scalar.get_mut(0) {
        *first &= 248;
    }
    if let Some(last) = scalar.get_mut(31) {
        *last &= 127;
        *last |= 64;
    }
}

/// RFC 8032 準拠の Ed25519 署名用秘密鍵（32 バイトシード）です。
///
/// 内部のシード・拡張秘密スカラー・ナンスプレフィックスはドロップ時に自動ゼロ消去され、
/// `Debug` 出力も秘匿されます。
#[derive(Clone)]
pub struct Ed25519SigningKey {
    seed: [u8; Self::SEED_SIZE],
    clamped_scalar: [u8; 32],
    prefix: [u8; 32],
    verifying_key: Ed25519VerifyingKey,
}

impl Ed25519SigningKey {
    /// 秘密シードのバイト長（32 バイト）です。
    pub const SEED_SIZE: usize = 32;

    /// OS の暗号論的乱数生成器を用いて新しい Ed25519 秘密鍵を生成します。
    pub fn create_random() -> CryptoResult<Self> {
        let mut seed = Zeroizing::new([0u8; Self::SEED_SIZE]);
        RandomNumberGenerator::fill_bytes(seed.as_mut_slice())?;
        Ok(Self::from_bytes(&seed))
    }

    /// 32 バイトの秘密シードから Ed25519 秘密鍵と対応する公開鍵を構築します。
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        let mut expanded = Sha512::hash(seed);
        let mut clamped_scalar = [0u8; 32];
        let mut prefix = [0u8; 32];

        if let Some(src) = expanded.get(..32) {
            clamped_scalar.copy_from_slice(src);
        }
        if let Some(src) = expanded.get(32..64) {
            prefix.copy_from_slice(src);
        }
        zeroize_bytes(&mut expanded);

        clamp_scalar_bytes(&mut clamped_scalar);
        let mut point = EdwardsPoint::basepoint().mul_scalar(&clamped_scalar);
        let (canonical_point, public_bytes) = point.to_affine_canonical_and_bytes();
        point.zeroize();

        Self {
            seed: *seed,
            clamped_scalar,
            prefix,
            verifying_key: Ed25519VerifyingKey {
                bytes: public_bytes,
                point: canonical_point,
            },
        }
    }

    /// 任意長バイトスライスから長さを検証して Ed25519 秘密鍵を生成します。
    pub fn from_slice(seed: &[u8]) -> CryptoResult<Self> {
        let arr = <&[u8; Self::SEED_SIZE]>::try_from(seed).map_err(|_| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "Ed25519 秘密鍵シードは 32 バイトである必要があります",
            )
        })?;
        Ok(Self::from_bytes(arr))
    }

    /// 32 バイトの秘密シードを返します（ドロップ時自動ゼロ化）。
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.seed)
    }

    /// この秘密鍵に対応する公開鍵（検証鍵）を返します。
    pub fn verifying_key(&self) -> Ed25519VerifyingKey {
        self.verifying_key
    }

    /// RFC 8032 §5.1.6 に従ってメッセージへ決定論的 Ed25519 署名を行います。
    pub fn sign(&self, message: &[u8]) -> Ed25519Signature {
        let mut r_hasher = Sha512::new();
        r_hasher.update(&self.prefix);
        r_hasher.update(message);
        let mut r_digest = r_hasher.finalize();
        let mut r_scalar = reduce_512_mod_l(&r_digest);
        zeroize_bytes(&mut r_digest);

        let r_point = EdwardsPoint::basepoint().mul_scalar(&r_scalar);
        let r_bytes = r_point.compress();

        let mut k_hasher = Sha512::new();
        k_hasher.update(&r_bytes);
        k_hasher.update(&self.verifying_key.bytes);
        k_hasher.update(message);
        let mut k_digest = k_hasher.finalize();
        let mut k_scalar = reduce_512_mod_l(&k_digest);
        zeroize_bytes(&mut k_digest);

        let s_bytes = mul_add_mod_l(&r_scalar, &k_scalar, &self.clamped_scalar);
        zeroize_bytes(&mut r_scalar);
        zeroize_bytes(&mut k_scalar);

        let mut sig = [0u8; Ed25519Signature::SIGNATURE_SIZE];
        if let Some(dst) = sig.get_mut(..32) {
            dst.copy_from_slice(&r_bytes);
        }
        if let Some(dst) = sig.get_mut(32..64) {
            dst.copy_from_slice(&s_bytes);
        }
        Ed25519Signature { bytes: sig }
    }

    /// PKCS#8 DER バイト列から Ed25519 秘密鍵を読み込みます。
    pub fn from_pkcs8_der(der: &[u8]) -> CryptoResult<Self> {
        match PrivateKey::from_pkcs8_der(der)? {
            PrivateKey::Ed25519(sk) => Ok(sk),
            _ => Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "PKCS#8 秘密鍵のアルゴリズムが Ed25519 ではありません",
            )),
        }
    }

    /// PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`) 文字列から Ed25519 秘密鍵を読み込みます。
    pub fn from_pkcs8_pem(pem: &str) -> CryptoResult<Self> {
        let der = decode_pkcs8_pem_label(pem)?;
        Self::from_pkcs8_der(&der)
    }

    /// Ed25519 秘密鍵を RFC 8410 準拠 PKCS#8 DER バイト列（自動ゼロ化ラッパー付き）へエンコードします。
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        encode_curve25519_pkcs8_der(OID_ED25519, &self.seed)
    }

    /// Ed25519 秘密鍵を PKCS#8 PEM 文字列（自動ゼロ化ラッパー付き）へエンコードします。
    pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        encode_pem_secret("PRIVATE KEY", &self.to_pkcs8_der())
    }
}

impl Drop for Ed25519SigningKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
        zeroize_bytes(&mut self.clamped_scalar);
        zeroize_bytes(&mut self.prefix);
    }
}

impl fmt::Debug for Ed25519SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ed25519SigningKey([REDACTED])")
    }
}

/// RFC 8032 準拠の Ed25519 公開鍵（厳格カノニカル検証付き）です。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ed25519VerifyingKey {
    bytes: [u8; Self::PUBLIC_KEY_SIZE],
    point: EdwardsPoint,
}

impl Ed25519VerifyingKey {
    /// 公開鍵のバイト長（32 バイト）です。
    pub const PUBLIC_KEY_SIZE: usize = 32;

    /// 32 バイト配列からカノニカル性・曲線妥当性・低位数非該当を検証して公開鍵を生成します。
    pub fn from_bytes(bytes: &[u8; 32]) -> CryptoResult<Self> {
        let point = EdwardsPoint::decompress(bytes).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "Ed25519 公開鍵の座標エンコードが非正規または曲線外です",
            )
        })?;
        if point.is_small_order() {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "Ed25519 公開鍵が低位数部分群の不正な点です",
            ));
        }
        Ok(Self {
            bytes: *bytes,
            point,
        })
    }

    /// 任意長バイトスライスから長さと曲線妥当性を検証して公開鍵を生成します。
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        let arr = <&[u8; Self::PUBLIC_KEY_SIZE]>::try_from(bytes).map_err(|_| {
            CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "Ed25519 公開鍵は 32 バイトである必要があります",
            )
        })?;
        Self::from_bytes(arr)
    }

    /// 32 バイトの圧縮公開鍵表現を返します。
    pub fn to_bytes(&self) -> [u8; 32] {
        self.bytes
    }

    /// RFC 8032 §5.1.7 厳格カノニカル規則に従って Ed25519 署名を検証します。
    ///
    /// 署名展性を防ぐため $S \ge L$ のスカラーおよび非カノニカルな点 $R$ ($y \ge p$・$-0$・曲線外)
    /// を即座に `CryptoErrorKind::SignatureVerificationFailed` で拒否します。
    pub fn verify(&self, message: &[u8], signature: &Ed25519Signature) -> CryptoResult<()> {
        let r_bytes = signature
            .bytes
            .get(..32)
            .and_then(|s| <[u8; 32]>::try_from(s).ok())
            .ok_or_else(|| {
                CryptoError::new(
                    CryptoErrorKind::SignatureVerificationFailed,
                    "Ed25519 署名の R 領域長が不正です",
                )
            })?;
        let s_bytes = signature
            .bytes
            .get(32..64)
            .and_then(|s| <[u8; 32]>::try_from(s).ok())
            .ok_or_else(|| {
                CryptoError::new(
                    CryptoErrorKind::SignatureVerificationFailed,
                    "Ed25519 署名の S 領域長が不正です",
                )
            })?;

        if !is_canonical_scalar_l(&s_bytes) {
            return Err(CryptoError::new(
                CryptoErrorKind::SignatureVerificationFailed,
                "Ed25519 署名の S 値が群位数 L 以上（非正規表現）です",
            ));
        }

        let r_point = EdwardsPoint::decompress(&r_bytes).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::SignatureVerificationFailed,
                "Ed25519 署名の R 点が非正規または曲線外です",
            )
        })?;

        let mut k_hasher = Sha512::new();
        k_hasher.update(&r_bytes);
        k_hasher.update(&self.bytes);
        k_hasher.update(message);
        let k_digest = k_hasher.finalize();
        let k_scalar = reduce_512_mod_l(&k_digest);

        let lhs = EdwardsPoint::basepoint().mul_scalar(&s_bytes).compress();
        let rhs = r_point.add(&self.point.mul_scalar(&k_scalar)).compress();

        if fixed_time_eq(&lhs, &rhs) {
            Ok(())
        } else {
            Err(CryptoError::new(
                CryptoErrorKind::SignatureVerificationFailed,
                "Ed25519 署名の検証に失敗しました",
            ))
        }
    }

    /// SPKI (`SubjectPublicKeyInfo`) DER バイト列から Ed25519 公開鍵を読み込みます。
    pub fn from_spki_der(der: &[u8]) -> CryptoResult<Self> {
        match PublicKey::from_spki_der(der)? {
            PublicKey::Ed25519(vk) => Ok(vk),
            _ => Err(CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "SPKI 公開鍵のアルゴリズムが Ed25519 ではありません",
            )),
        }
    }

    /// SPKI PEM (`-----BEGIN PUBLIC KEY-----`) 文字列から Ed25519 公開鍵を読み込みます。
    pub fn from_spki_pem(pem: &str) -> CryptoResult<Self> {
        let der = decode_spki_pem_label(pem)?;
        Self::from_spki_der(&der)
    }

    /// Ed25519 公開鍵を RFC 8410 準拠 SPKI DER バイト列へエンコードします。
    pub fn to_spki_der(&self) -> Vec<u8> {
        encode_curve25519_spki_der(OID_ED25519, &self.bytes)
    }

    /// Ed25519 公開鍵を SPKI PEM (`-----BEGIN PUBLIC KEY-----`) 文字列へエンコードします。
    pub fn to_spki_pem(&self) -> String {
        encode_pem("PUBLIC KEY", &self.to_spki_der())
    }
}

/// RFC 8032 Ed25519 署名（64 バイト：`R || S`）を保持する型です。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ed25519Signature {
    bytes: [u8; Self::SIGNATURE_SIZE],
}

impl Ed25519Signature {
    /// 署名のバイト長（64 バイト）です。
    pub const SIGNATURE_SIZE: usize = 64;

    /// 64 バイト配列から Ed25519 署名を生成します。
    pub fn from_bytes(bytes: &[u8; 64]) -> Self {
        Self { bytes: *bytes }
    }

    /// 任意長バイトスライスから長さを検証して Ed25519 署名を生成します。
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        let arr = <&[u8; Self::SIGNATURE_SIZE]>::try_from(bytes).map_err(|_| {
            CryptoError::new(
                CryptoErrorKind::InvalidSignature,
                "Ed25519 署名は 64 バイトである必要があります",
            )
        })?;
        Ok(Self::from_bytes(arr))
    }

    /// 64 バイト配列として署名を返します。
    pub fn to_bytes(&self) -> [u8; 64] {
        self.bytes
    }
}
