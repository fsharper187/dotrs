use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::ct::{Zeroizing, ct_cswap_limbs, fixed_time_eq, zeroize_bytes};
use crate::ecc::curve25519::field::FieldElement;
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::pem::der::OID_X25519;
use crate::pem::{
    PrivateKey, PublicKey, decode_pkcs8_pem_label, decode_spki_pem_label,
    encode_curve25519_pkcs8_der, encode_curve25519_spki_der, encode_pem, encode_pem_secret,
};
use crate::rng::RandomNumberGenerator;

const BASEPOINT_U: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// RFC 7748 §5 準拠の定数時間 X25519 Montgomery Ladder スカラー倍算。
fn x25519_raw(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    if let Some(first) = k.get_mut(0) {
        *first &= 248;
    }
    if let Some(last) = k.get_mut(31) {
        *last &= 127;
        *last |= 64;
    }

    let mut x_1 = FieldElement::from_bytes_rfc7748(u_bytes);
    let mut x_2 = FieldElement::ONE;
    let mut z_2 = FieldElement::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = FieldElement::ONE;
    let mut swap: u8 = 0;

    for t in (0usize..=254).rev() {
        let byte = k.get(t >> 3).copied().unwrap_or(0);
        let k_t = (byte >> (t & 7)) & 1;
        swap ^= k_t;
        ct_cswap_limbs(&mut x_2.0, &mut x_3.0, swap);
        ct_cswap_limbs(&mut z_2.0, &mut z_3.0, swap);
        swap = k_t;

        let mut a = x_2.add(&z_2);
        let mut aa = a.square();
        let mut b = x_2.sub(&z_2);
        let mut bb = b.square();
        let mut e = aa.sub(&bb);
        let mut c = x_3.add(&z_3);
        let mut d = x_3.sub(&z_3);
        let mut da = d.mul(&a);
        let mut cb = c.mul(&b);

        x_3 = da.add(&cb).square();
        z_3 = x_1.mul(&da.sub(&cb).square());
        x_2 = aa.mul(&bb);
        z_2 = e.mul(&aa.add(&e.mul_u64(121_665)));

        a.zeroize();
        aa.zeroize();
        b.zeroize();
        bb.zeroize();
        e.zeroize();
        c.zeroize();
        d.zeroize();
        da.zeroize();
        cb.zeroize();
    }

    ct_cswap_limbs(&mut x_2.0, &mut x_3.0, swap);
    ct_cswap_limbs(&mut z_2.0, &mut z_3.0, swap);

    let mut z2_inv = z_2.invert();
    let mut res = x_2.mul(&z2_inv);
    let out = res.to_bytes();

    zeroize_bytes(&mut k);
    x_1.zeroize();
    x_2.zeroize();
    z_2.zeroize();
    x_3.zeroize();
    z_3.zeroize();
    z2_inv.zeroize();
    res.zeroize();
    out
}

/// RFC 7748 準拠の X25519 鍵共有用秘密鍵（32 バイト）です。
///
/// 保持している秘密バイト列はドロップ時に自動ゼロ消去され、`Debug` 出力も秘匿されます。
#[derive(Clone)]
pub struct X25519SecretKey {
    bytes: [u8; Self::KEY_SIZE],
}

impl X25519SecretKey {
    /// 鍵のバイト長（32 バイト）です。
    pub const KEY_SIZE: usize = 32;

    /// OS の暗号論的乱数生成器を用いて新しい X25519 秘密鍵を生成します。
    pub fn create_random() -> CryptoResult<Self> {
        let mut bytes = Zeroizing::new([0u8; Self::KEY_SIZE]);
        RandomNumberGenerator::fill_bytes(bytes.as_mut_slice())?;
        Ok(Self { bytes: *bytes })
    }

    /// 32 バイトの秘密鍵データからインスタンスを生成します。
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// 任意長バイトスライスから長さを検証して X25519 秘密鍵を生成します。
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        let arr = <&[u8; Self::KEY_SIZE]>::try_from(bytes).map_err(|_| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "X25519 秘密鍵は 32 バイトである必要があります",
            )
        })?;
        Ok(Self::from_bytes(*arr))
    }

    /// 32 バイトの秘密鍵データを返します（ドロップ時自動ゼロ化）。
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.bytes)
    }

    /// RFC 7748 §6.1 に従って対応する X25519 公開鍵を導出します。
    pub fn public_key(&self) -> X25519PublicKey {
        X25519PublicKey::from_bytes(x25519_raw(&self.bytes, &BASEPOINT_U))
    }

    /// 相手の X25519 公開鍵との定数時間 Diffie-Hellman 鍵共有を実行します。
    ///
    /// 低位数点等により共有秘密がオールゼロとなった場合は必ずゼロ消去のうえ
    /// `CryptoErrorKind::InvalidPublicKey` を返します。
    pub fn diffie_hellman(
        &self,
        peer_public: &X25519PublicKey,
    ) -> CryptoResult<Zeroizing<[u8; 32]>> {
        let mut shared = x25519_raw(&self.bytes, &peer_public.bytes);
        if fixed_time_eq(&shared, &[0u8; Self::KEY_SIZE]) {
            zeroize_bytes(&mut shared);
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "低位数点との X25519 共有秘密がゼロになりました",
            ));
        }
        let out = Zeroizing::new(shared);
        zeroize_bytes(&mut shared);
        Ok(out)
    }

    /// PKCS#8 DER バイト列から X25519 秘密鍵を読み込みます。
    pub fn from_pkcs8_der(der: &[u8]) -> CryptoResult<Self> {
        match PrivateKey::from_pkcs8_der(der)? {
            PrivateKey::X25519(sk) => Ok(sk),
            _ => Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "PKCS#8 秘密鍵のアルゴリズムが X25519 ではありません",
            )),
        }
    }

    /// PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`) 文字列から X25519 秘密鍵を読み込みます。
    pub fn from_pkcs8_pem(pem: &str) -> CryptoResult<Self> {
        let der = decode_pkcs8_pem_label(pem)?;
        Self::from_pkcs8_der(&der)
    }

    /// X25519 秘密鍵を RFC 8410 準拠 PKCS#8 DER バイト列（自動ゼロ化ラッパー付き）へエンコードします。
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        encode_curve25519_pkcs8_der(OID_X25519, &self.bytes)
    }

    /// X25519 秘密鍵を PKCS#8 PEM 文字列（自動ゼロ化ラッパー付き）へエンコードします。
    pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        encode_pem_secret("PRIVATE KEY", &self.to_pkcs8_der())
    }
}

impl Drop for X25519SecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

impl fmt::Debug for X25519SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519SecretKey([REDACTED])")
    }
}

/// RFC 7748 準拠の X25519 公開鍵（Montgomery $u$ 座標 32 バイト）です。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X25519PublicKey {
    bytes: [u8; Self::KEY_SIZE],
}

impl X25519PublicKey {
    /// 公開鍵のバイト長（32 バイト）です。
    pub const KEY_SIZE: usize = 32;

    /// 32 バイト配列から X25519 公開鍵を生成します。
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// 任意長バイトスライスから長さを検証して X25519 公開鍵を生成します。
    pub fn from_slice(bytes: &[u8]) -> CryptoResult<Self> {
        let arr = <&[u8; Self::KEY_SIZE]>::try_from(bytes).map_err(|_| {
            CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "X25519 公開鍵は 32 バイトである必要があります",
            )
        })?;
        Ok(Self::from_bytes(*arr))
    }

    /// 32 バイトの公開鍵表現を返します。
    pub fn to_bytes(&self) -> [u8; 32] {
        self.bytes
    }

    /// SPKI (`SubjectPublicKeyInfo`) DER バイト列から X25519 公開鍵を読み込みます。
    pub fn from_spki_der(der: &[u8]) -> CryptoResult<Self> {
        match PublicKey::from_spki_der(der)? {
            PublicKey::X25519(pk) => Ok(pk),
            _ => Err(CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "SPKI 公開鍵のアルゴリズムが X25519 ではありません",
            )),
        }
    }

    /// SPKI PEM (`-----BEGIN PUBLIC KEY-----`) 文字列から X25519 公開鍵を読み込みます。
    pub fn from_spki_pem(pem: &str) -> CryptoResult<Self> {
        let der = decode_spki_pem_label(pem)?;
        Self::from_spki_der(&der)
    }

    /// X25519 公開鍵を RFC 8410 準拠 SPKI DER バイト列へエンコードします。
    pub fn to_spki_der(&self) -> Vec<u8> {
        encode_curve25519_spki_der(OID_X25519, &self.bytes)
    }

    /// X25519 公開鍵を SPKI PEM (`-----BEGIN PUBLIC KEY-----`) 文字列へエンコードします。
    pub fn to_spki_pem(&self) -> String {
        encode_pem("PUBLIC KEY", &self.to_spki_der())
    }
}

/// X25519 秘密鍵と相手公開鍵を用いて RFC 7748 鍵共有（32 バイト共有秘密）を計算します。
pub fn x25519_diffie_hellman(
    secret: &X25519SecretKey,
    peer_public: &X25519PublicKey,
) -> CryptoResult<Zeroizing<[u8; 32]>> {
    secret.diffie_hellman(peer_public)
}
