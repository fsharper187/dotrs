use alloc::vec::Vec;
use core::fmt;
use core::hint::black_box;

use crate::aead::aes_ct::{AesRoundKeys, expand_key_128, expand_key_192, expand_key_256};
use crate::ct::{ct_eq_u8, zeroize_bytes};
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::rng::RandomNumberGenerator;

#[derive(Clone)]
enum AesCbcKeys {
    K128(AesRoundKeys<11>),
    K192(AesRoundKeys<13>),
    K256(AesRoundKeys<15>),
}

impl AesCbcKeys {
    const fn key_size(&self) -> usize {
        match self {
            Self::K128(_) => 16,
            Self::K192(_) => 24,
            Self::K256(_) => 32,
        }
    }

    #[inline]
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Self::K128(rk) => rk.encrypt_block(block),
            Self::K192(rk) => rk.encrypt_block(block),
            Self::K256(rk) => rk.encrypt_block(block),
        }
    }

    #[inline]
    fn decrypt_block(&self, block: &mut [u8; 16]) {
        match self {
            Self::K128(rk) => rk.decrypt_block(block),
            Self::K192(rk) => rk.decrypt_block(block),
            Self::K256(rk) => rk.decrypt_block(block),
        }
    }

    #[inline]
    fn decrypt_two_blocks(&self, b0: &mut [u8; 16], b1: &mut [u8; 16]) {
        match self {
            Self::K128(rk) => rk.decrypt_two_blocks(b0, b1),
            Self::K192(rk) => rk.decrypt_two_blocks(b0, b1),
            Self::K256(rk) => rk.decrypt_two_blocks(b0, b1),
        }
    }

    fn zeroize(&mut self) {
        match self {
            Self::K128(rk) => rk.zeroize(),
            Self::K192(rk) => rk.zeroize(),
            Self::K256(rk) => rk.zeroize(),
        }
    }
}

/// 定数時間ビットスライス AES（128 / 192 / 256-bit）による CBC モード暗号化・復号実装です。
///
/// S-Box テーブル参照を一切使用せず、PKCS#7 パディング解除は秘密値に依存する早期分岐のない
/// 定数時間ビットマスク検証（`constant_time_unpad`）を行います。
#[derive(Clone)]
pub struct AesCbc {
    keys: AesCbcKeys,
}

impl AesCbc {
    /// AES ブロックサイズ（16 バイト）です。
    pub const BLOCK_SIZE: usize = 16;
    /// IV（初期化ベクトル）サイズ（16 バイト）です。
    pub const IV_SIZE: usize = 16;

    /// 16 バイト鍵（AES-128-CBC）でインスタンスを生成します。
    pub fn new_128(key: &[u8; 16]) -> Self {
        Self {
            keys: AesCbcKeys::K128(expand_key_128(key)),
        }
    }

    /// 24 バイト鍵（AES-192-CBC）でインスタンスを生成します。
    pub fn new_192(key: &[u8; 24]) -> Self {
        Self {
            keys: AesCbcKeys::K192(expand_key_192(key)),
        }
    }

    /// 32 バイト鍵（AES-256-CBC）でインスタンスを生成します。
    pub fn new_256(key: &[u8; 32]) -> Self {
        Self {
            keys: AesCbcKeys::K256(expand_key_256(key)),
        }
    }

    /// 鍵長（16 / 24 / 32 バイト）を検証して `AesCbc` インスタンスを生成します。
    pub fn from_key_slice(key: &[u8]) -> CryptoResult<Self> {
        if let Ok(k128) = <&[u8; 16]>::try_from(key) {
            return Ok(Self::new_128(k128));
        }
        if let Ok(k192) = <&[u8; 24]>::try_from(key) {
            return Ok(Self::new_192(k192));
        }
        if let Ok(k256) = <&[u8; 32]>::try_from(key) {
            return Ok(Self::new_256(k256));
        }
        Err(CryptoError::new(
            CryptoErrorKind::InvalidKeyLength,
            "AesCbc の鍵長は 16 / 24 / 32 バイトである必要があります",
        ))
    }

    /// `from_key_slice` のエイリアスです。
    pub fn create(key: &[u8]) -> CryptoResult<Self> {
        Self::from_key_slice(key)
    }

    /// OS の暗号論的乱数生成器を用いて 16 バイト IV を生成します。
    pub fn generate_iv() -> CryptoResult<[u8; 16]> {
        RandomNumberGenerator::get_array::<{ Self::IV_SIZE }>()
    }

    /// 保持している鍵長（16 / 24 / 32 バイト）を返します。
    pub const fn key_size(&self) -> usize {
        self.keys.key_size()
    }

    /// PKCS#7 パディング付きで AES-CBC 暗号化します（既定モード）。
    pub fn encrypt(&self, iv: &[u8], plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        self.encrypt_pkcs7(iv, plaintext)
    }

    /// PKCS#7 パディングを定数時間検証（`constant_time_unpad`）して AES-CBC 復号します（既定モード）。
    pub fn decrypt(&self, iv: &[u8], ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
        self.decrypt_pkcs7(iv, ciphertext)
    }

    /// PKCS#7 パディング付きで AES-CBC 暗号化します。
    pub fn encrypt_pkcs7(&self, iv: &[u8], plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        let iv_arr = validate_iv(iv)?;
        let rem = plaintext.len().checked_rem(Self::BLOCK_SIZE).unwrap_or(0);
        let pad_len = Self::BLOCK_SIZE.saturating_sub(rem);
        let total_len = plaintext.len().checked_add(pad_len).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidOutputLength,
                "AES-CBC 出力サイズが上限を超えています",
            )
        })?;
        let mut buf = Vec::with_capacity(total_len);
        buf.extend_from_slice(plaintext);
        buf.resize(total_len, pad_len as u8);
        self.encrypt_blocks_in_place(iv_arr, &mut buf);
        Ok(buf)
    }

    /// PKCS#7 パディングを定数時間で検証・除去して AES-CBC 復号します。
    ///
    /// パディング検証に失敗した場合は復号バッファ全体をゼロ消去したうえでエラーを返します。
    pub fn decrypt_pkcs7(&self, iv: &[u8], ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
        let iv_arr = validate_iv(iv)?;
        if ciphertext.is_empty() || ciphertext.len().checked_rem(Self::BLOCK_SIZE) != Some(0) {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "AES-CBC (PKCS#7) の暗号文は空でない 16 バイト倍数である必要があります",
            ));
        }
        let mut buf = ciphertext.to_vec();
        self.decrypt_blocks_in_place(iv_arr, &mut buf);

        let Some(unpadded_len) = constant_time_unpad(&buf) else {
            zeroize_bytes(&mut buf);
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "AES-CBC の PKCS#7 パディング検証に失敗しました",
            ));
        };
        if let Some(tail) = buf.get_mut(unpadded_len..) {
            zeroize_bytes(tail);
        }
        buf.truncate(unpadded_len);
        Ok(buf)
    }

    /// パディングなし（NoPadding）で AES-CBC 暗号化します（空入力は空出力を返します）。
    pub fn encrypt_no_padding(&self, iv: &[u8], plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        let mut buf = plaintext.to_vec();
        self.encrypt_no_padding_in_place(iv, &mut buf)?;
        Ok(buf)
    }

    /// パディングなし（NoPadding）で AES-CBC インプレース暗号化します。
    pub fn encrypt_no_padding_in_place(&self, iv: &[u8], buffer: &mut [u8]) -> CryptoResult<()> {
        let iv_arr = validate_iv(iv)?;
        if buffer.len().checked_rem(Self::BLOCK_SIZE) != Some(0) {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "AES-CBC (NoPadding) の入力長は 16 バイト倍数である必要があります",
            ));
        }
        if buffer.is_empty() {
            return Ok(());
        }
        self.encrypt_blocks_in_place(iv_arr, buffer);
        Ok(())
    }

    /// パディングなし（NoPadding）で AES-CBC 復号します（空入力は空出力を返します）。
    pub fn decrypt_no_padding(&self, iv: &[u8], ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
        let mut buf = ciphertext.to_vec();
        self.decrypt_no_padding_in_place(iv, &mut buf)?;
        Ok(buf)
    }

    /// パディングなし（NoPadding）で AES-CBC インプレース復号します。
    pub fn decrypt_no_padding_in_place(&self, iv: &[u8], buffer: &mut [u8]) -> CryptoResult<()> {
        let iv_arr = validate_iv(iv)?;
        if buffer.len().checked_rem(Self::BLOCK_SIZE) != Some(0) {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "AES-CBC (NoPadding) の入力長は 16 バイト倍数である必要があります",
            ));
        }
        if buffer.is_empty() {
            return Ok(());
        }
        self.decrypt_blocks_in_place(iv_arr, buffer);
        Ok(())
    }

    /// ワンショットで PKCS#7 パディング付き AES-CBC 暗号化を行います。
    pub fn encrypt_cbc_pkcs7(key: &[u8], iv: &[u8], plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        Self::from_key_slice(key)?.encrypt_pkcs7(iv, plaintext)
    }

    /// ワンショットで PKCS#7 パディング付き AES-CBC 復号を行います。
    pub fn decrypt_cbc_pkcs7(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
        Self::from_key_slice(key)?.decrypt_pkcs7(iv, ciphertext)
    }

    /// ワンショットで NoPadding AES-CBC 暗号化を行います。
    pub fn encrypt_cbc_no_padding(
        key: &[u8],
        iv: &[u8],
        plaintext: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        Self::from_key_slice(key)?.encrypt_no_padding(iv, plaintext)
    }

    /// ワンショットで NoPadding AES-CBC 復号を行います。
    pub fn decrypt_cbc_no_padding(
        key: &[u8],
        iv: &[u8],
        ciphertext: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        Self::from_key_slice(key)?.decrypt_no_padding(iv, ciphertext)
    }

    /// 単一 16 バイトブロックを AES-128/192/256 でインプレース暗号化します（FIPS 197 検証用）。
    #[doc(hidden)]
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.keys.encrypt_block(block);
    }

    /// 単一 16 バイトブロックを AES-128/192/256 でインプレース復号します（FIPS 197 検証用）。
    #[doc(hidden)]
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        self.keys.decrypt_block(block);
    }

    fn encrypt_blocks_in_place(&self, iv: &[u8; 16], buffer: &mut [u8]) {
        let mut prev = *iv;
        for chunk in buffer.chunks_exact_mut(Self::BLOCK_SIZE) {
            if let Ok(block) = <&mut [u8; 16]>::try_from(chunk) {
                for (b, &p) in block.iter_mut().zip(prev.iter()) {
                    *b ^= p;
                }
                self.keys.encrypt_block(block);
                prev.copy_from_slice(block);
            }
        }
        zeroize_bytes(&mut prev);
    }

    fn decrypt_blocks_in_place(&self, iv: &[u8; 16], buffer: &mut [u8]) {
        let mut prev = *iv;
        let mut pairs = buffer.chunks_exact_mut(32);
        for pair in &mut pairs {
            let mut c0 = [0u8; 16];
            let mut c1 = [0u8; 16];
            if let Some(s0) = pair.get(..16) {
                c0.copy_from_slice(s0);
            }
            if let Some(s1) = pair.get(16..32) {
                c1.copy_from_slice(s1);
            }
            let mut p0 = c0;
            let mut p1 = c1;
            self.keys.decrypt_two_blocks(&mut p0, &mut p1);
            for (b, &pv) in p0.iter_mut().zip(prev.iter()) {
                *b ^= pv;
            }
            for (b, &pv) in p1.iter_mut().zip(c0.iter()) {
                *b ^= pv;
            }
            if let Some(d0) = pair.get_mut(..16) {
                d0.copy_from_slice(&p0);
            }
            if let Some(d1) = pair.get_mut(16..32) {
                d1.copy_from_slice(&p1);
            }
            prev = c1;
            zeroize_bytes(&mut c0);
            zeroize_bytes(&mut c1);
            zeroize_bytes(&mut p0);
            zeroize_bytes(&mut p1);
        }

        for chunk in pairs.into_remainder().chunks_exact_mut(Self::BLOCK_SIZE) {
            if let Ok(block) = <&mut [u8; 16]>::try_from(chunk) {
                let mut ct = *block;
                self.keys.decrypt_block(block);
                for (b, &pv) in block.iter_mut().zip(prev.iter()) {
                    *b ^= pv;
                }
                prev = ct;
                zeroize_bytes(&mut ct);
            }
        }
        zeroize_bytes(&mut prev);
    }
}

impl fmt::Debug for AesCbc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AesCbc([REDACTED])")
    }
}

impl Drop for AesCbc {
    fn drop(&mut self) {
        self.keys.zeroize();
    }
}

fn validate_iv(iv: &[u8]) -> CryptoResult<&[u8; 16]> {
    <&[u8; 16]>::try_from(iv).map_err(|_| {
        CryptoError::new(
            CryptoErrorKind::InvalidNonceLength,
            "AesCbc の IV 長は 16 バイトである必要があります",
        )
    })
}

/// `a <= b` を定数時間で判定します（`a <= b` なら `1`、それ以外は `0`）。
#[inline(always)]
fn ct_le_u8(a: u8, b: u8) -> u8 {
    let diff = (b as u16).wrapping_sub(a as u16);
    // b >= a なら borrow (bit 8) は 0
    let borrow = (diff >> 8) & 1;
    black_box((1u16 ^ borrow) as u8)
}

/// 秘密依存の早期分岐ゼロで PKCS#7 パディングを検証します（`padding_side_channel` 防御）。
fn constant_time_unpad(buf: &[u8]) -> Option<usize> {
    let len = buf.len();
    if len < 16 || len.checked_rem(16) != Some(0) {
        return None;
    }
    let last_start = len.saturating_sub(16);
    let last_block = buf.get(last_start..len)?;
    let pad_len = *last_block.get(15)?;

    let in_range = ct_le_u8(1, pad_len) & ct_le_u8(pad_len, 16);
    let mut valid = in_range;
    for (idx, &byte) in last_block.iter().enumerate() {
        let dist = 16usize.saturating_sub(idx) as u8;
        let is_pad_byte = ct_le_u8(dist, pad_len);
        let matches = ct_eq_u8(byte, pad_len);
        valid &= (1u8 ^ is_pad_byte) | matches;
    }

    if black_box(valid) == 1 {
        Some(len.saturating_sub(pad_len as usize))
    } else {
        None
    }
}
