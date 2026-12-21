pub(crate) mod field;
pub(crate) mod point;
pub(crate) mod scalar;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::ct::{Zeroize, Zeroizing, fixed_time_eq, zeroize_bytes};
use crate::ecc::p256::point::{AffinePoint, ProjectivePoint};
use crate::ecc::p256::scalar::{ORDER_N_BE, Scalar};
use crate::ecc::{Rfc6979HmacDrbg, decode_ecdsa_der, encode_ecdsa_der};
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::hash::Sha256;
use crate::pem::der::OID_P256;
use crate::pem::{
    PrivateKey, PublicKey, decode_pkcs8_pem_label, decode_sec1_pem_label, decode_spki_pem_label,
    encode_ec_pkcs8_der, encode_ec_sec1_der, encode_ec_spki_der, encode_pem, encode_pem_secret,
    parse_p256_sec1_der,
};
use crate::rng::RandomNumberGenerator;

/// NIST P-256 (`secp256r1` / `prime256v1`) 楕円曲線暗号の秘密鍵（署名・ECDH 用）です。
///
/// 内部のスカラー値はドロップ時にメモリ上から安全にゼロ消去され、`Debug` 出力も秘匿されます。
#[derive(Clone)]
pub struct P256SigningKey {
    scalar: Scalar,
}

impl P256SigningKey {
    /// OS の暗号論的乱数生成器を用いて新しい NIST P-256 秘密鍵を生成します。
    pub fn create_random() -> CryptoResult<Self> {
        let mut candidate = Zeroizing::new([0u8; 32]);
        loop {
            RandomNumberGenerator::fill_bytes(candidate.as_mut_slice())?;
            if let Some(scalar) = Scalar::from_be_bytes_nonzero(&candidate) {
                return Ok(Self { scalar });
            }
        }
    }

    /// 32 バイトのビッグエンディアン表現から秘密鍵を生成します（$1 \le d < n$ を検証）。
    pub fn from_bytes(bytes: &[u8; 32]) -> CryptoResult<Self> {
        let scalar = Scalar::from_be_bytes_nonzero(bytes).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "P-256 秘密鍵の値が有効範囲 (1..n) 外です",
            )
        })?;
        Ok(Self { scalar })
    }

    /// 任意長バイトスライスから長さと値域を検証して秘密鍵を生成します。
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        let arr = <&[u8; 32]>::try_from(bytes).map_err(|_| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "P-256 秘密鍵は 32 バイトである必要があります",
            )
        })?;
        Self::from_bytes(arr)
    }

    /// 秘密鍵を 32 バイトのビッグエンディアン配列として返します（ドロップ時自動ゼロ化）。
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.scalar.to_be_bytes())
    }

    /// この秘密鍵に対応する公開鍵（検証鍵）を導出します。
    pub fn verifying_key(&self) -> P256VerifyingKey {
        let mut proj = ProjectivePoint::GENERATOR.mul_scalar(&self.scalar);
        let point = proj.to_affine().unwrap_or(AffinePoint {
            x: field::FieldElement::ZERO,
            y: field::FieldElement::ZERO,
        });
        proj.zeroize();
        P256VerifyingKey { point }
    }

    /// メッセージを SHA-256 でハッシュ化し、RFC 6979 決定論的 `k` と Low-S 正規化で署名します。
    pub fn sign(&self, message: &[u8]) -> P256Signature {
        let mut digest = Sha256::hash(message);
        let sig = self.sign_prehashed(&digest);
        zeroize_bytes(&mut digest);
        sig
    }

    /// 事前計算済み 32 バイトダイジェストに対し、RFC 6979 決定論的 `k` と Low-S 正規化で署名します。
    pub fn sign_prehashed(&self, digest: &[u8; 32]) -> P256Signature {
        let priv_bytes = self.to_bytes();
        let mut drbg = Rfc6979HmacDrbg::new(&priv_bytes, digest, &ORDER_N_BE);
        drop(priv_bytes);

        let z = Scalar::from_be_bytes_mod_n(digest);

        loop {
            let k_bytes = drbg.next_k();
            let Some(k) = Scalar::from_be_bytes_nonzero(&k_bytes) else {
                continue;
            };

            let mut r_proj = ProjectivePoint::GENERATOR.mul_scalar(&k);
            let Some(mut r_aff) = r_proj.to_affine() else {
                r_proj.zeroize();
                continue;
            };
            r_proj.zeroize();

            let mut r_be = r_aff.x.to_be_bytes();
            r_aff.zeroize();
            let r = Scalar::from_be_bytes_mod_n(&r_be);
            zeroize_bytes(&mut r_be);
            if r.is_zero() {
                continue;
            }

            let mut k_inv = k.invert();
            let mut r_d = r.mul(&self.scalar);
            let mut z_plus_rd = z.add(&r_d);
            let mut s_raw = k_inv.mul(&z_plus_rd);
            k_inv.zeroize();
            r_d.zeroize();
            z_plus_rd.zeroize();

            if s_raw.is_zero() {
                continue;
            }

            let mut s_low = s_raw.normalize_low_s();
            s_raw.zeroize();

            let r_bytes = r.to_be_bytes();
            let s_bytes = s_low.to_be_bytes();
            s_low.zeroize();
            return P256Signature {
                r: r_bytes,
                s: s_bytes,
            };
        }
    }

    /// 相手の公開鍵と ECDH 鍵共有を実行し、共有点の X 座標（32B）を返します。
    pub fn diffie_hellman(
        &self,
        peer_public: &P256VerifyingKey,
    ) -> CryptoResult<Zeroizing<[u8; 32]>> {
        if !peer_public.point.is_on_curve() {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "P-256 相手公開鍵が曲線上に存在しません",
            ));
        }

        let mut shared_proj = peer_public.point.to_projective().mul_scalar(&self.scalar);
        let Some(mut shared_aff) = shared_proj.to_affine() else {
            shared_proj.zeroize();
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "P-256 ECDH 共有点が無限遠点になりました",
            ));
        };
        shared_proj.zeroize();

        let secret = Zeroizing::new(shared_aff.x.to_be_bytes());
        shared_aff.zeroize();
        Ok(secret)
    }

    /// PKCS#8 DER バイト列から NIST P-256 秘密鍵を読み込みます。
    pub fn from_pkcs8_der(der: &[u8]) -> CryptoResult<Self> {
        match PrivateKey::from_pkcs8_der(der)? {
            PrivateKey::P256(sk) => Ok(sk),
            _ => Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "PKCS#8 秘密鍵のアルゴリズムが P-256 ではありません",
            )),
        }
    }

    /// PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`) 文字列から NIST P-256 秘密鍵を読み込みます。
    pub fn from_pkcs8_pem(pem: &str) -> CryptoResult<Self> {
        let der = decode_pkcs8_pem_label(pem)?;
        Self::from_pkcs8_der(&der)
    }

    /// NIST P-256 秘密鍵を PKCS#8 DER バイト列（自動ゼロ化ラッパー付き）へエンコードします。
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        let sk_bytes = self.to_bytes();
        let pk_bytes = self.verifying_key().to_uncompressed_bytes();
        encode_ec_pkcs8_der(OID_P256, &sk_bytes, &pk_bytes)
    }

    /// NIST P-256 秘密鍵を PKCS#8 PEM 文字列（自動ゼロ化ラッパー付き）へエンコードします。
    pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        encode_pem_secret("PRIVATE KEY", &self.to_pkcs8_der())
    }

    /// SEC1 (`ECPrivateKey`) DER バイト列から NIST P-256 秘密鍵を読み込みます。
    ///
    /// `[0]` 曲線 OID が存在する場合は P-256 との一致を検証し、省略されている場合は P-256 として解釈します。
    pub fn from_sec1_der(der: &[u8]) -> CryptoResult<Self> {
        parse_p256_sec1_der(der)
    }

    /// SEC1 PEM (`-----BEGIN EC PRIVATE KEY-----`) 文字列から NIST P-256 秘密鍵を読み込みます。
    pub fn from_sec1_pem(pem: &str) -> CryptoResult<Self> {
        let der = decode_sec1_pem_label(pem)?;
        Self::from_sec1_der(&der)
    }

    /// NIST P-256 秘密鍵を SEC1 (`ECPrivateKey`) DER バイト列へエンコードします。
    pub fn to_sec1_der(&self) -> Zeroizing<Vec<u8>> {
        let sk_bytes = self.to_bytes();
        let pk_bytes = self.verifying_key().to_uncompressed_bytes();
        encode_ec_sec1_der(Some(OID_P256), &sk_bytes, &pk_bytes)
    }

    /// NIST P-256 秘密鍵を SEC1 PEM (`-----BEGIN EC PRIVATE KEY-----`) 文字列へエンコードします。
    pub fn to_sec1_pem(&self) -> Zeroizing<String> {
        encode_pem_secret("EC PRIVATE KEY", &self.to_sec1_der())
    }
}

impl Drop for P256SigningKey {
    fn drop(&mut self) {
        self.scalar.zeroize();
    }
}

impl fmt::Debug for P256SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("P256SigningKey([REDACTED])")
    }
}

/// NIST P-256 (`secp256r1` / `prime256v1`) 楕円曲線暗号の公開鍵（署名検証・ECDH 用）です。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P256VerifyingKey {
    point: AffinePoint,
}

impl P256VerifyingKey {
    /// SEC1 エンコードされた公開鍵（圧縮 33B または非圧縮 65B）を曲線検証付きで読み込みます。
    pub fn from_sec1_bytes(bytes: &[u8]) -> CryptoResult<Self> {
        let point = AffinePoint::from_sec1_bytes(bytes)?;
        Ok(Self { point })
    }

    /// 33 バイトの圧縮 SEC1 形式で公開鍵を返します。
    pub fn to_compressed_bytes(&self) -> [u8; 33] {
        self.point.to_compressed_bytes()
    }

    /// 65 バイトの非圧縮 SEC1 形式で公開鍵を返します。
    pub fn to_uncompressed_bytes(&self) -> [u8; 65] {
        self.point.to_uncompressed_bytes()
    }

    /// 圧縮または非圧縮の SEC1 形式バイト列を `Vec<u8>` として返します。
    pub fn to_sec1_bytes(&self, compressed: bool) -> Vec<u8> {
        if compressed {
            self.to_compressed_bytes().to_vec()
        } else {
            self.to_uncompressed_bytes().to_vec()
        }
    }

    /// メッセージを SHA-256 でハッシュ化し、FIPS 186-5 / RFC 7518 準拠で ECDSA 署名を検証します。
    ///
    /// TLS・X.509・JWT (`ES256`)・OpenSSL・.NET との相互運用のため、
    /// $1 \le r < n$ かつ $1 \le s < n$（High-S を含む正規範囲）の有効署名を受理します。
    pub fn verify(&self, message: &[u8], signature: &P256Signature) -> CryptoResult<()> {
        let digest = Sha256::hash(message);
        self.verify_prehashed(&digest, signature)
    }

    /// 事前計算済み 32 バイトダイジェストに対し、FIPS 186-5 準拠で ECDSA 署名を検証します。
    pub fn verify_prehashed(
        &self,
        digest: &[u8; 32],
        signature: &P256Signature,
    ) -> CryptoResult<()> {
        let r = Scalar::from_be_bytes_nonzero(&signature.r).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::SignatureVerificationFailed,
                "P-256 署名の R 値が有効範囲外です",
            )
        })?;
        let s = Scalar::from_be_bytes_nonzero(&signature.s).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::SignatureVerificationFailed,
                "P-256 署名の S 値が有効範囲外です",
            )
        })?;

        let z = Scalar::from_be_bytes_mod_n(digest);
        let w = s.invert();
        let u1 = z.mul(&w);
        let u2 = r.mul(&w);

        let r_point = ProjectivePoint::GENERATOR
            .mul_scalar(&u1)
            .add(&self.point.to_projective().mul_scalar(&u2));
        let aff = r_point.to_affine().ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::SignatureVerificationFailed,
                "P-256 署名の検証点が無限遠点になりました",
            )
        })?;

        let x_mod_n = Scalar::from_be_bytes_mod_n(&aff.x.to_be_bytes());
        if fixed_time_eq(&x_mod_n.to_be_bytes(), &signature.r) {
            Ok(())
        } else {
            Err(CryptoError::new(
                CryptoErrorKind::SignatureVerificationFailed,
                "P-256 ECDSA 署名の検証に失敗しました",
            ))
        }
    }

    /// メッセージを SHA-256 でハッシュ化し、ASN.1 DER エンコードされた ECDSA 署名を検証します。
    pub fn verify_der(&self, message: &[u8], der_signature: &[u8]) -> CryptoResult<()> {
        let signature = P256Signature::from_der(der_signature)?;
        self.verify(message, &signature)
    }

    /// 事前計算済み 32 バイトダイジェストに対し、ASN.1 DER エンコードされた ECDSA 署名を検証します。
    pub fn verify_prehashed_der(
        &self,
        digest: &[u8; 32],
        der_signature: &[u8],
    ) -> CryptoResult<()> {
        let signature = P256Signature::from_der(der_signature)?;
        self.verify_prehashed(digest, &signature)
    }

    /// SPKI (`SubjectPublicKeyInfo`) DER バイト列から NIST P-256 公開鍵を読み込みます。
    pub fn from_spki_der(der: &[u8]) -> CryptoResult<Self> {
        match PublicKey::from_spki_der(der)? {
            PublicKey::P256(vk) => Ok(vk),
            _ => Err(CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "SPKI 公開鍵のアルゴリズムが P-256 ではありません",
            )),
        }
    }

    /// SPKI PEM (`-----BEGIN PUBLIC KEY-----`) 文字列から NIST P-256 公開鍵を読み込みます。
    pub fn from_spki_pem(pem: &str) -> CryptoResult<Self> {
        let der = decode_spki_pem_label(pem)?;
        Self::from_spki_der(&der)
    }

    /// NIST P-256 公開鍵を SPKI DER バイト列（非圧縮 65B 表現）へエンコードします。
    pub fn to_spki_der(&self) -> Vec<u8> {
        encode_ec_spki_der(OID_P256, &self.to_uncompressed_bytes())
    }

    /// NIST P-256 公開鍵を SPKI PEM (`-----BEGIN PUBLIC KEY-----`) 文字列へエンコードします。
    pub fn to_spki_pem(&self) -> String {
        encode_pem("PUBLIC KEY", &self.to_spki_der())
    }
}

/// NIST P-256 ECDSA 署名 `(r, s)` を保持する型です。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P256Signature {
    r: [u8; 32],
    s: [u8; 32],
}

impl P256Signature {
    fn from_components(r: [u8; 32], s: [u8; 32]) -> CryptoResult<Self> {
        let _r_scalar = Scalar::from_be_bytes_nonzero(&r).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidSignature,
                "P-256 署名の R 値が有効範囲 (1..n) 外です",
            )
        })?;
        let _s_scalar = Scalar::from_be_bytes_nonzero(&s).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidSignature,
                "P-256 署名の S 値が有効範囲 (1..n) 外です",
            )
        })?;
        Ok(Self { r, s })
    }

    /// 64 バイトの固定長表現（`r || s`、各 32B ビッグエンディアン）から署名を生成します。
    pub fn from_bytes(bytes: &[u8; 64]) -> CryptoResult<Self> {
        let r = bytes
            .get(..32)
            .and_then(|s| <[u8; 32]>::try_from(s).ok())
            .ok_or_else(|| {
                CryptoError::new(
                    CryptoErrorKind::InvalidSignature,
                    "P-256 署名の R 領域長が不正です",
                )
            })?;
        let s = bytes
            .get(32..64)
            .and_then(|s| <[u8; 32]>::try_from(s).ok())
            .ok_or_else(|| {
                CryptoError::new(
                    CryptoErrorKind::InvalidSignature,
                    "P-256 署名の S 領域長が不正です",
                )
            })?;
        Self::from_components(r, s)
    }

    /// 任意長バイトスライスから 64 バイト固定長署名（`r || s`）を読み込みます。
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        let arr = <&[u8; 64]>::try_from(bytes).map_err(|_| {
            CryptoError::new(
                CryptoErrorKind::InvalidSignature,
                "P-256 署名は 64 バイトである必要があります",
            )
        })?;
        Self::from_bytes(arr)
    }

    /// 64 バイトの固定長表現（`r || s`）を返します。
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        if let Some(dst) = out.get_mut(..32) {
            dst.copy_from_slice(&self.r);
        }
        if let Some(dst) = out.get_mut(32..64) {
            dst.copy_from_slice(&self.s);
        }
        out
    }

    /// ITU-T X.690 厳格 ASN.1 DER 形式の署名を読み込みます。
    pub fn from_der(der: &[u8]) -> CryptoResult<Self> {
        let (r, s) = decode_ecdsa_der(der)?;
        Self::from_components(r, s)
    }

    /// 厳格 ASN.1 DER 形式へエンコードしたバイト列を返します。
    pub fn to_der(&self) -> Vec<u8> {
        encode_ecdsa_der(&self.r, &self.s)
    }

    /// `r` 成分の 32 バイトビッグエンディアン配列を返します。
    pub fn r_bytes(&self) -> [u8; 32] {
        self.r
    }

    /// `s` 成分の 32 バイトビッグエンディアン配列を返します。
    pub fn s_bytes(&self) -> [u8; 32] {
        self.s
    }

    /// `s` 成分が Low-S（$1 \le s \le \lfloor n / 2 \rfloor$）を満たすかを返します。
    pub fn is_low_s(&self) -> bool {
        Scalar::from_be_bytes_nonzero(&self.s).is_some_and(|s| !s.is_high_s())
    }

    /// `s` 成分を Low-S（必要なら `n - s`）へ正規化した署名を返します。
    pub fn normalize_s(&self) -> Self {
        match Scalar::from_be_bytes_nonzero(&self.s) {
            Some(s) => Self {
                r: self.r,
                s: s.normalize_low_s().to_be_bytes(),
            },
            None => *self,
        }
    }
}

/// NIST P-256 の秘密鍵と相手公開鍵を用いて ECDH 共有秘密（共有点の X 座標 32B）を計算します。
pub fn p256_ecdh(
    secret: &P256SigningKey,
    peer_public: &P256VerifyingKey,
) -> CryptoResult<Zeroizing<[u8; 32]>> {
    secret.diffie_hellman(peer_public)
}
