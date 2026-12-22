use core::fmt;

use crate::ct::{fixed_time_eq, zeroize_bytes};
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::hash::{Sha3_256, Sha3_384, Sha3_512};

macro_rules! impl_hmac_sha3 {
    (
        struct_doc: $struct_doc:literal,
        new_doc: $new_doc:literal,
        mac_doc: $mac_doc:literal,
        name: $name:ident,
        hash: $hash:ty,
        block_size: $block_size:expr,
        tag_size: $tag_size:expr,
        debug_label: $debug_label:literal
    ) => {
        #[doc = $struct_doc]
        #[derive(Clone)]
        pub struct $name {
            inner: $hash,
            inner_init: $hash,
            outer_init: $hash,
        }

        impl $name {
            /// 内部ハッシュ関数のブロックサイズ（スポンジ rate・バイト単位）です。
            pub const BLOCK_SIZE: usize = $block_size;
            /// 生成される認証タグ（MAC）のサイズ（バイト単位）です。
            pub const TAG_SIZE: usize = $tag_size;

            #[doc = $new_doc]
            pub fn new(key: &[u8]) -> Self {
                let mut key_block = [0u8; Self::BLOCK_SIZE];
                if key.len() > Self::BLOCK_SIZE {
                    let mut hashed = <$hash>::hash(key);
                    if let Some(dst) = key_block.get_mut(..hashed.len()) {
                        dst.copy_from_slice(&hashed);
                    }
                    zeroize_bytes(&mut hashed);
                } else if let Some(dst) = key_block.get_mut(..key.len()) {
                    dst.copy_from_slice(key);
                }

                let mut pad_block = [0u8; Self::BLOCK_SIZE];
                for (dst, &k) in pad_block.iter_mut().zip(key_block.iter()) {
                    *dst = k ^ 0x36;
                }
                let mut inner_init = <$hash>::new();
                inner_init.update(&pad_block);
                zeroize_bytes(&mut pad_block);

                for (dst, &k) in pad_block.iter_mut().zip(key_block.iter()) {
                    *dst = k ^ 0x5c;
                }
                zeroize_bytes(&mut key_block);

                let mut outer_init = <$hash>::new();
                outer_init.update(&pad_block);
                zeroize_bytes(&mut pad_block);

                let inner = inner_init.clone();
                Self {
                    inner,
                    inner_init,
                    outer_init,
                }
            }

            /// メッセージのチャンクを追加して HMAC 状態を更新します。
            pub fn update(&mut self, data: &[u8]) {
                self.inner.update(data);
            }

            /// 計算を確定して認証タグを返します（完了時に内部状態は消去されます）。
            pub fn finalize(mut self) -> [u8; Self::TAG_SIZE] {
                let mut inner_digest = self.inner.finalize_reset();
                self.outer_init.update(&inner_digest);
                zeroize_bytes(&mut inner_digest);
                self.outer_init.finalize_reset()
            }

            /// 計算を確定して認証タグを返し、同一鍵の初期状態へリセットします。
            pub fn finalize_reset(&mut self) -> [u8; Self::TAG_SIZE] {
                let mut inner_digest = self.inner.finalize_reset();
                self.inner = self.inner_init.clone();
                let mut outer = self.outer_init.clone();
                outer.update(&inner_digest);
                zeroize_bytes(&mut inner_digest);
                outer.finalize()
            }

            /// 内部状態を同一鍵の初期状態へリセットします。
            pub fn reset(&mut self) {
                self.inner = self.inner_init.clone();
            }

            /// 計算した認証タグと期待値 `expected_tag` を定数時間で比較検証します。
            pub fn verify(self, expected_tag: &[u8]) -> CryptoResult<()> {
                let mut computed = self.finalize();
                let ok = fixed_time_eq(&computed, expected_tag);
                zeroize_bytes(&mut computed);
                if ok {
                    Ok(())
                } else {
                    Err(CryptoError::new(
                        CryptoErrorKind::AuthenticationFailed,
                        "HMAC-SHA3 タグの検証に失敗しました",
                    ))
                }
            }

            #[doc = $mac_doc]
            pub fn mac(key: &[u8], data: &[u8]) -> [u8; Self::TAG_SIZE] {
                let mut ctx = Self::new(key);
                ctx.update(data);
                ctx.finalize()
            }

            /// 指定された鍵とデータから HMAC-SHA3 を計算し、期待されるタグと定数時間で比較検証します。
            pub fn verify_tag(key: &[u8], data: &[u8], expected_tag: &[u8]) -> CryptoResult<()> {
                let mut ctx = Self::new(key);
                ctx.update(data);
                ctx.verify(expected_tag)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($debug_label)
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                self.inner.reset();
                self.inner_init.reset();
                self.outer_init.reset();
            }
        }
    };
}

impl_hmac_sha3!(
    struct_doc: "RFC 2104 / FIPS 202 準拠の HMAC-SHA3-256 メッセージ認証コード計算機です（ブロック長 136B）。",
    new_doc: "指定された秘密鍵から `HmacSha3_256` インスタンスを生成します。",
    mac_doc: "指定された鍵とデータに対する HMAC-SHA3-256 タグをワンショットで計算します。",
    name: HmacSha3_256,
    hash: Sha3_256,
    block_size: 136,
    tag_size: 32,
    debug_label: "HmacSha3_256([REDACTED])"
);

impl_hmac_sha3!(
    struct_doc: "RFC 2104 / FIPS 202 準拠の HMAC-SHA3-384 メッセージ認証コード計算機です（ブロック長 104B）。",
    new_doc: "指定された秘密鍵から `HmacSha3_384` インスタンスを生成します。",
    mac_doc: "指定された鍵とデータに対する HMAC-SHA3-384 タグをワンショットで計算します。",
    name: HmacSha3_384,
    hash: Sha3_384,
    block_size: 104,
    tag_size: 48,
    debug_label: "HmacSha3_384([REDACTED])"
);

impl_hmac_sha3!(
    struct_doc: "RFC 2104 / FIPS 202 準拠の HMAC-SHA3-512 メッセージ認証コード計算機です（ブロック長 72B）。",
    new_doc: "指定された秘密鍵から `HmacSha3_512` インスタンスを生成します。",
    mac_doc: "指定された鍵とデータに対する HMAC-SHA3-512 タグをワンショットで計算します。",
    name: HmacSha3_512,
    hash: Sha3_512,
    block_size: 72,
    tag_size: 64,
    debug_label: "HmacSha3_512([REDACTED])"
);
