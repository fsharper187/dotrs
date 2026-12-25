use alloc::vec::Vec;
use core::fmt;

use dotrs_crypto::System::Security::Cryptography::{
    Sha1, Sha3_256, Sha3_384, Sha3_512, Sha256, Sha384, Sha512, Zeroize, zeroize_bytes,
};

/// RSA パディング・署名で利用するハッシュアルゴリズムです。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RsaHashAlgorithm {
    /// SHA-1（レガシー互換用途限定）
    Sha1,
    /// SHA-256
    Sha256,
    /// SHA-384
    Sha384,
    /// SHA-512
    Sha512,
    /// SHA3-256
    Sha3_256,
    /// SHA3-384
    Sha3_384,
    /// SHA3-512
    Sha3_512,
}

impl RsaHashAlgorithm {
    /// 出力ダイジェストのバイト長を返します。
    pub const fn output_size(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 | Self::Sha3_256 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 => 64,
        }
    }

    /// アルゴリズム名を返します。
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha384 => "SHA384",
            Self::Sha512 => "SHA512",
            Self::Sha3_256 => "SHA3-256",
            Self::Sha3_384 => "SHA3-384",
            Self::Sha3_512 => "SHA3-512",
        }
    }

    /// 入力バイト列のハッシュダイジェストを算出します。
    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::hash(data).to_vec(),
            Self::Sha256 => Sha256::hash(data).to_vec(),
            Self::Sha384 => Sha384::hash(data).to_vec(),
            Self::Sha512 => Sha512::hash(data).to_vec(),
            Self::Sha3_256 => Sha3_256::hash(data).to_vec(),
            Self::Sha3_384 => Sha3_384::hash(data).to_vec(),
            Self::Sha3_512 => Sha3_512::hash(data).to_vec(),
        }
    }

    /// `(seed || counter_be)` のハッシュダイジェストを算出します（MGF1 用）。
    fn hash_seed_counter(self, seed: &[u8], counter_be: &[u8; 4]) -> Vec<u8> {
        match self {
            Self::Sha1 => {
                let mut h = Sha1::new();
                h.update(seed);
                h.update(counter_be);
                h.finalize().to_vec()
            }
            Self::Sha256 => {
                let mut h = Sha256::new();
                h.update(seed);
                h.update(counter_be);
                h.finalize().to_vec()
            }
            Self::Sha384 => {
                let mut h = Sha384::new();
                h.update(seed);
                h.update(counter_be);
                h.finalize().to_vec()
            }
            Self::Sha512 => {
                let mut h = Sha512::new();
                h.update(seed);
                h.update(counter_be);
                h.finalize().to_vec()
            }
            Self::Sha3_256 => {
                let mut h = Sha3_256::new();
                h.update(seed);
                h.update(counter_be);
                h.finalize().to_vec()
            }
            Self::Sha3_384 => {
                let mut h = Sha3_384::new();
                h.update(seed);
                h.update(counter_be);
                h.finalize().to_vec()
            }
            Self::Sha3_512 => {
                let mut h = Sha3_512::new();
                h.update(seed);
                h.update(counter_be);
                h.finalize().to_vec()
            }
        }
    }
}

/// RSA 暗号化・復号のパディング方式です（`.NET 11` `RSAEncryptionPadding` 対応）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RsaEncryptionPadding {
    /// PKCS#1 v1.5 暗号化パディング
    Pkcs1,
    /// RSA-OAEP（空ラベル）
    Oaep(RsaHashAlgorithm),
    /// RSA-OAEP（任意ラベル指定）
    OaepWithLabel {
        hash: RsaHashAlgorithm,
        label: Vec<u8>,
    },
}

impl RsaEncryptionPadding {
    /// PKCS#1 v1.5 暗号化パディングを返します。
    pub const fn pkcs1() -> Self {
        Self::Pkcs1
    }

    /// 指定ハッシュの RSA-OAEP（空ラベル）を返します。
    pub const fn oaep(hash: RsaHashAlgorithm) -> Self {
        Self::Oaep(hash)
    }

    /// OAEP-SHA1（空ラベル）を返します。
    pub const fn oaep_sha1() -> Self {
        Self::Oaep(RsaHashAlgorithm::Sha1)
    }

    /// OAEP-SHA256（空ラベル）を返します。
    pub const fn oaep_sha256() -> Self {
        Self::Oaep(RsaHashAlgorithm::Sha256)
    }

    /// OAEP-SHA384（空ラベル）を返します。
    pub const fn oaep_sha384() -> Self {
        Self::Oaep(RsaHashAlgorithm::Sha384)
    }

    /// OAEP-SHA512（空ラベル）を返します。
    pub const fn oaep_sha512() -> Self {
        Self::Oaep(RsaHashAlgorithm::Sha512)
    }

    /// OAEP-SHA3-256（空ラベル）を返します。
    pub const fn oaep_sha3_256() -> Self {
        Self::Oaep(RsaHashAlgorithm::Sha3_256)
    }

    /// OAEP-SHA3-384（空ラベル）を返します。
    pub const fn oaep_sha3_384() -> Self {
        Self::Oaep(RsaHashAlgorithm::Sha3_384)
    }

    /// OAEP-SHA3-512（空ラベル）を返します。
    pub const fn oaep_sha3_512() -> Self {
        Self::Oaep(RsaHashAlgorithm::Sha3_512)
    }

    /// 指定ハッシュおよび任意ラベル付きの RSA-OAEP を返します。
    pub fn oaep_with_label(hash: RsaHashAlgorithm, label: Vec<u8>) -> Self {
        if label.is_empty() {
            Self::Oaep(hash)
        } else {
            Self::OaepWithLabel { hash, label }
        }
    }
}

/// RSA 署名・検証のパディング方式です（`.NET 11` `RSASignaturePadding` 対応）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RsaSignaturePadding {
    /// RSASSA-PKCS1-v1_5
    Pkcs1,
    /// RSASSA-PSS（既定ソルト長＝ハッシュ出力長）
    Pss,
    /// RSASSA-PSS（明示ソルト長指定）
    PssWithSaltLen(usize),
}

impl RsaSignaturePadding {
    /// RSASSA-PKCS1-v1_5 を返します。
    pub const fn pkcs1() -> Self {
        Self::Pkcs1
    }

    /// 既定ソルト長（ハッシュ出力長）の RSASSA-PSS を返します。
    pub const fn pss() -> Self {
        Self::Pss
    }

    /// 明示ソルト長を指定した RSASSA-PSS を返します。
    pub const fn pss_with_salt_len(salt_len: usize) -> Self {
        Self::PssWithSaltLen(salt_len)
    }
}

/// `.NET 11` `RSAParameters` に対応する RSA 鍵パラメータ構造体です（ビッグエンディアン）。
///
/// 秘密鍵成分（`d`, `p`, `q`, `dp`, `dq`, `inverse_q`）は `Drop` 時に確実にゼロ消去され、
/// `Debug` 出力には公開・秘密バイト列を含めません。
#[derive(Clone, PartialEq, Eq)]
pub struct RsaParameters {
    pub modulus: Vec<u8>,
    pub exponent: Vec<u8>,
    pub d: Option<Vec<u8>>,
    pub p: Option<Vec<u8>>,
    pub q: Option<Vec<u8>>,
    pub dp: Option<Vec<u8>>,
    pub dq: Option<Vec<u8>>,
    pub inverse_q: Option<Vec<u8>>,
}

impl RsaParameters {
    /// 公開鍵パラメータのみを持つ `RsaParameters` を生成します。
    pub fn from_public(modulus: Vec<u8>, exponent: Vec<u8>) -> Self {
        Self {
            modulus,
            exponent,
            d: None,
            p: None,
            q: None,
            dp: None,
            dq: None,
            inverse_q: None,
        }
    }

    /// 秘密鍵成分を保持しているかを返します。
    pub const fn has_private_key(&self) -> bool {
        self.d.is_some()
            || self.p.is_some()
            || self.q.is_some()
            || self.dp.is_some()
            || self.dq.is_some()
            || self.inverse_q.is_some()
    }
}

impl Zeroize for RsaParameters {
    fn zeroize(&mut self) {
        if let Some(ref mut v) = self.d {
            v.zeroize();
        }
        if let Some(ref mut v) = self.p {
            v.zeroize();
        }
        if let Some(ref mut v) = self.q {
            v.zeroize();
        }
        if let Some(ref mut v) = self.dp {
            v.zeroize();
        }
        if let Some(ref mut v) = self.dq {
            v.zeroize();
        }
        if let Some(ref mut v) = self.inverse_q {
            v.zeroize();
        }
    }
}

impl Drop for RsaParameters {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for RsaParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RsaParameters")
            .field("modulus_len", &self.modulus.len())
            .field("exponent_len", &self.exponent.len())
            .field("has_private_key", &self.has_private_key())
            .finish()
    }
}

/// RFC 8017 Appendix B.2.1 の MGF1 マスクを `target` へ XOR 適用します。
pub(crate) fn mgf1_xor(hash: RsaHashAlgorithm, seed: &[u8], target: &mut [u8]) {
    let h_len = hash.output_size();
    let mut counter: u32 = 0;
    for chunk in target.chunks_mut(h_len) {
        let ctr_be = counter.to_be_bytes();
        let mut digest = hash.hash_seed_counter(seed, &ctr_be);
        for (dst, &m) in chunk.iter_mut().zip(digest.iter()) {
            *dst ^= m;
        }
        zeroize_bytes(&mut digest);
        counter = counter.wrapping_add(1);
    }
}
