use crate::ct::{Zeroizing, zeroize_bytes};
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::mac::hmac::{HmacSha256, HmacSha384, HmacSha512};

macro_rules! impl_hkdf {
    (
        struct_doc: $struct_doc:literal,
        name: $name:ident,
        hmac: $hmac:ty,
        prk_size: $prk_size:expr
    ) => {
        #[doc = $struct_doc]
        pub struct $name;

        impl $name {
            /// Extract 段階で生成される疑似ランダム鍵（PRK）のサイズ（バイト単位）です。
            pub const PRK_SIZE: usize = $prk_size;
            /// Expand 段階で生成可能な出力鍵長の上限（`255 * PRK_SIZE` バイト）です。
            pub const MAX_OUTPUT_SIZE: usize = 255 * Self::PRK_SIZE;

            /// HKDF-Extract 段階を実行し、入力鍵素材 `ikm` と任意の `salt` から PRK を抽出します。
            ///
            /// `salt` が `None` または空スライスの場合は `PRK_SIZE` バイトのゼロ列をソルトとして使用します。
            pub fn extract(salt: Option<&[u8]>, ikm: &[u8]) -> Zeroizing<[u8; Self::PRK_SIZE]> {
                let default_salt = [0u8; Self::PRK_SIZE];
                let salt_bytes = match salt {
                    Some(s) if !s.is_empty() => s,
                    _ => &default_salt,
                };
                Zeroizing::new(<$hmac>::mac(salt_bytes, ikm))
            }

            /// HKDF-Expand 段階を実行し、疑似ランダム鍵 `prk` とコンテキスト情報 `info` から `okm` を導出します。
            ///
            /// `prk.len() < PRK_SIZE` の場合は `InvalidKeyLength`、
            /// `okm.len() > MAX_OUTPUT_SIZE` の場合は `InvalidOutputLength` を返します（エラー時は `okm` をゼロ消去します）。
            pub fn expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> CryptoResult<()> {
                if prk.len() < Self::PRK_SIZE {
                    zeroize_bytes(okm);
                    return Err(CryptoError::new(
                        CryptoErrorKind::InvalidKeyLength,
                        "HKDF の疑似ランダム鍵 (PRK) が短すぎます",
                    ));
                }
                if okm.len() > Self::MAX_OUTPUT_SIZE {
                    zeroize_bytes(okm);
                    return Err(CryptoError::new(
                        CryptoErrorKind::InvalidOutputLength,
                        "HKDF の出力鍵長が上限 255 * HashLen を超えています",
                    ));
                }
                if okm.is_empty() {
                    return Ok(());
                }

                let base_hmac = <$hmac>::new(prk);
                let mut prev_t = [0u8; Self::PRK_SIZE];

                for (idx, chunk) in okm.chunks_mut(Self::PRK_SIZE).enumerate() {
                    let Some(counter_usize) = idx.checked_add(1) else {
                        zeroize_bytes(&mut prev_t);
                        zeroize_bytes(okm);
                        return Err(CryptoError::new(
                            CryptoErrorKind::InvalidOutputLength,
                            "HKDF の出力鍵長が上限 255 * HashLen を超えています",
                        ));
                    };
                    let Ok(counter) = u8::try_from(counter_usize) else {
                        zeroize_bytes(&mut prev_t);
                        zeroize_bytes(okm);
                        return Err(CryptoError::new(
                            CryptoErrorKind::InvalidOutputLength,
                            "HKDF の出力鍵長が上限 255 * HashLen を超えています",
                        ));
                    };

                    let mut hmac = base_hmac.clone();
                    if idx > 0 {
                        hmac.update(&prev_t);
                    }
                    hmac.update(info);
                    hmac.update(&[counter]);

                    let mut block = hmac.finalize();
                    if let Some(src) = block.get(..chunk.len()) {
                        chunk.copy_from_slice(src);
                    }
                    prev_t.copy_from_slice(&block);
                    zeroize_bytes(&mut block);
                }

                zeroize_bytes(&mut prev_t);
                Ok(())
            }

            /// Extract と Expand を一括実行し、導出鍵を `okm` へ書き込みます。
            pub fn derive_key(
                salt: Option<&[u8]>,
                ikm: &[u8],
                info: &[u8],
                okm: &mut [u8],
            ) -> CryptoResult<()> {
                let prk = Self::extract(salt, ikm);
                Self::expand(prk.as_ref(), info, okm)
            }

            /// Extract と Expand を一括実行し、固定長 `N` バイトの導出鍵を `Zeroizing<[u8; N]>` として返します。
            pub fn derive_array<const N: usize>(
                salt: Option<&[u8]>,
                ikm: &[u8],
                info: &[u8],
            ) -> CryptoResult<Zeroizing<[u8; N]>> {
                let mut out = Zeroizing::new([0u8; N]);
                Self::derive_key(salt, ikm, info, out.as_mut())?;
                Ok(out)
            }
        }
    };
}

impl_hkdf!(
    struct_doc: "RFC 5869 準拠の HKDF-SHA-256 鍵導出関数です。",
    name: HkdfSha256,
    hmac: HmacSha256,
    prk_size: 32
);

impl_hkdf!(
    struct_doc: "RFC 5869 準拠の HKDF-SHA-384 鍵導出関数です。",
    name: HkdfSha384,
    hmac: HmacSha384,
    prk_size: 48
);

impl_hkdf!(
    struct_doc: "RFC 5869 準拠の HKDF-SHA-512 鍵導出関数です。",
    name: HkdfSha512,
    hmac: HmacSha512,
    prk_size: 64
);
