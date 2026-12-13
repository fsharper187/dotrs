use crate::ct::zeroize_bytes;
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::mac::hmac::{HmacSha1, HmacSha256, HmacSha384, HmacSha512};

macro_rules! pbkdf2_impl {
    ($hmac:ty, $password:expr, $salt:expr, $iterations:expr, $output:expr) => {{
        if $iterations == 0 {
            zeroize_bytes($output);
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "PBKDF2 の反復回数は 1 以上である必要があります",
            ));
        }

        let max_len = (u32::MAX as u128).saturating_mul(<$hmac>::TAG_SIZE as u128);
        if $output.is_empty() || ($output.len() as u128) > max_len {
            zeroize_bytes($output);
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidOutputLength,
                "PBKDF2 の出力鍵長が不正です",
            ));
        }

        let base_hmac = <$hmac>::new($password);
        let mut u = [0u8; <$hmac>::TAG_SIZE];
        let mut acc = [0u8; <$hmac>::TAG_SIZE];

        for (idx, chunk) in $output.chunks_mut(<$hmac>::TAG_SIZE).enumerate() {
            let Some(block_usize) = idx.checked_add(1) else {
                zeroize_bytes(&mut u);
                zeroize_bytes(&mut acc);
                zeroize_bytes($output);
                return Err(CryptoError::new(
                    CryptoErrorKind::InvalidOutputLength,
                    "PBKDF2 の出力鍵長が不正です",
                ));
            };
            let Ok(block_index) = u32::try_from(block_usize) else {
                zeroize_bytes(&mut u);
                zeroize_bytes(&mut acc);
                zeroize_bytes($output);
                return Err(CryptoError::new(
                    CryptoErrorKind::InvalidOutputLength,
                    "PBKDF2 の出力鍵長が不正です",
                ));
            };

            let mut first = base_hmac.clone();
            first.update($salt);
            first.update(&block_index.to_be_bytes());
            u = first.finalize();
            acc.copy_from_slice(&u);

            for _ in 1..$iterations {
                let mut round = base_hmac.clone();
                round.update(&u);
                u = round.finalize();
                for (a, &b) in acc.iter_mut().zip(u.iter()) {
                    *a ^= b;
                }
            }

            if let Some(src) = acc.get(..chunk.len()) {
                chunk.copy_from_slice(src);
            }
            zeroize_bytes(&mut u);
            zeroize_bytes(&mut acc);
        }

        Ok(())
    }};
}

/// RFC 8018 §5.2 準拠の PBKDF2 パスワードベース鍵導出関数です。
pub struct Pbkdf2;

impl Pbkdf2 {
    /// PBKDF2-HMAC-SHA-256 により `password` と `salt` から鍵を導出します。
    pub fn pbkdf2_hmac_sha256(
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        output: &mut [u8],
    ) -> CryptoResult<()> {
        pbkdf2_impl!(HmacSha256, password, salt, iterations, output)
    }

    /// PBKDF2-HMAC-SHA-384 により `password` と `salt` から鍵を導出します。
    pub fn pbkdf2_hmac_sha384(
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        output: &mut [u8],
    ) -> CryptoResult<()> {
        pbkdf2_impl!(HmacSha384, password, salt, iterations, output)
    }

    /// PBKDF2-HMAC-SHA-512 により `password` と `salt` から鍵を導出します。
    pub fn pbkdf2_hmac_sha512(
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        output: &mut [u8],
    ) -> CryptoResult<()> {
        pbkdf2_impl!(HmacSha512, password, salt, iterations, output)
    }

    /// レガシープロトコル互換用の PBKDF2-HMAC-SHA1 です。新規用途には `pbkdf2_hmac_sha256` または `pbkdf2_hmac_sha512` を使用してください。
    pub fn pbkdf2_hmac_sha1(
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        output: &mut [u8],
    ) -> CryptoResult<()> {
        pbkdf2_impl!(HmacSha1, password, salt, iterations, output)
    }
}
