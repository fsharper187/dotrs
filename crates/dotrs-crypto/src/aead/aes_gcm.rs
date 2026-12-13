use alloc::vec::Vec;
use core::fmt;
use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

use crate::aead::aes_ct::{
    AesRoundKeys, encrypt_block_raw, encrypt_two_blocks_raw, expand_key_128, expand_key_256,
};
use crate::ct::{Zeroizing, fixed_time_eq, zeroize_bytes};
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::rng::RandomNumberGenerator;

const GHASH_R: u128 = 0xE100_0000_0000_0000_0000_0000_0000_0000;
const MAX_GCM_MESSAGE_LEN: u64 = (1u64 << 36) - 32;

/// 定数時間ビットスライス AES-128 とテーブルレス GHASH による AES-128-GCM 認証付き暗号（AEAD）実装です。
///
/// NIST SP 800-38D に準拠し、S-Box および GHASH における秘密依存の配列ルックアップと分岐を
/// 完全に排除しています。復号時の認証タグ検証に失敗した場合はバッファ全体をゼロ消去します。
#[derive(Clone)]
pub struct Aes128Gcm {
    round_keys: AesRoundKeys<11>,
    h: u128,
}

impl Aes128Gcm {
    /// 暗号鍵のサイズ（バイト単位：16 バイト / 128 ビット）です。
    pub const KEY_SIZE: usize = 16;
    /// ナンス（ノンス）のサイズ（バイト単位：12 バイト / 96 ビット）です。
    pub const NONCE_SIZE: usize = 12;
    /// GCM 認証タグのサイズ（バイト単位：16 バイト / 128 ビット）です。
    pub const TAG_SIZE: usize = 16;

    /// 16 バイトの固定長鍵から `Aes128Gcm` インスタンスを生成します。
    pub fn new(key: &[u8; 16]) -> Self {
        let round_keys = expand_key_128(key);
        let h = derive_ghash_subkey(round_keys.as_slice());
        Self { round_keys, h }
    }

    /// 任意長バイトスライスから長さを検証して `Aes128Gcm` インスタンスを生成します。
    ///
    /// 鍵長が 16 バイトでない場合は `CryptoErrorKind::InvalidKeyLength` を返します。
    pub fn from_key_slice(key: &[u8]) -> CryptoResult<Self> {
        let key_array = <&[u8; Self::KEY_SIZE]>::try_from(key).map_err(|_| {
            CryptoError::new(
                CryptoErrorKind::InvalidKeyLength,
                "Aes128Gcm の鍵長は 16 バイトである必要があります",
            )
        })?;
        Ok(Self::new(key_array))
    }

    /// OS の暗号論的乱数生成器を用いて新しいランダム鍵でインスタンスを生成します。
    pub fn create_random() -> CryptoResult<Self> {
        let key = Self::generate_key()?;
        Ok(Self::new(&key))
    }

    /// OS の暗号論的乱数生成器を用いて 16 バイトの新しい暗号鍵を生成します。
    pub fn generate_key() -> CryptoResult<Zeroizing<[u8; 16]>> {
        let mut key = Zeroizing::new([0u8; Self::KEY_SIZE]);
        RandomNumberGenerator::fill_bytes(key.as_mut_slice())?;
        Ok(key)
    }

    /// OS の暗号論的乱数生成器を用いて 12 バイトの新しいナンスを生成します。
    pub fn generate_nonce() -> CryptoResult<[u8; 12]> {
        RandomNumberGenerator::get_array::<{ Self::NONCE_SIZE }>()
    }

    /// バッファをインプレースで暗号化し、分離された 16 バイトの認証タグを返します。
    pub fn encrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> CryptoResult<[u8; 16]> {
        gcm_encrypt_in_place_detached(self.round_keys.as_slice(), self.h, nonce, aad, buffer)
    }

    /// 分離された認証タグを定数時間で検証したうえで、バッファをインプレースで復号します。
    ///
    /// タグ検証に失敗した場合は復号を行わず、呼び出し元バッファ全体を `0x00` でゼロクリアしてから
    /// `CryptoErrorKind::AuthenticationFailed` を返します。
    pub fn decrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> CryptoResult<()> {
        gcm_decrypt_in_place_detached(self.round_keys.as_slice(), self.h, nonce, aad, buffer, tag)
    }

    /// 平文を暗号化し、末尾に 16 バイトの認証タグを連結した `Vec<u8>` を返します。
    pub fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        gcm_encrypt_alloc(self.round_keys.as_slice(), self.h, nonce, aad, plaintext)
    }

    /// 認証タグ付きの暗号文（`ciphertext || tag`）を検証して復号し、平文 `Vec<u8>` を返します。
    ///
    /// 入力長が 16 バイト未満の場合は `CryptoErrorKind::InvalidTagLength`、
    /// タグ検証に失敗した場合は `CryptoErrorKind::AuthenticationFailed` を返します。
    pub fn decrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        gcm_decrypt_alloc(
            self.round_keys.as_slice(),
            self.h,
            nonce,
            aad,
            ciphertext_and_tag,
        )
    }

    /// 単一 16 バイトブロックを AES-128 でインプレース暗号化します（FIPS 197 検証用）。
    #[doc(hidden)]
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.round_keys.encrypt_block(block);
    }
}

impl fmt::Debug for Aes128Gcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Aes128Gcm([REDACTED])")
    }
}

impl Drop for Aes128Gcm {
    fn drop(&mut self) {
        self.round_keys.zeroize();
        zeroize_u128(&mut self.h);
    }
}

/// 定数時間ビットスライス AES-256 とテーブルレス GHASH による AES-256-GCM 認証付き暗号（AEAD）実装です。
///
/// NIST SP 800-38D に準拠し、S-Box および GHASH における秘密依存の配列ルックアップと分岐を
/// 完全に排除しています。復号時の認証タグ検証に失敗した場合はバッファ全体をゼロ消去します。
#[derive(Clone)]
pub struct Aes256Gcm {
    round_keys: AesRoundKeys<15>,
    h: u128,
}

impl Aes256Gcm {
    /// 暗号鍵のサイズ（バイト単位：32 バイト / 256 ビット）です。
    pub const KEY_SIZE: usize = 32;
    /// ナンス（ノンス）のサイズ（バイト単位：12 バイト / 96 ビット）です。
    pub const NONCE_SIZE: usize = 12;
    /// GCM 認証タグのサイズ（バイト単位：16 バイト / 128 ビット）です。
    pub const TAG_SIZE: usize = 16;

    /// 32 バイトの固定長鍵から `Aes256Gcm` インスタンスを生成します。
    pub fn new(key: &[u8; 32]) -> Self {
        let round_keys = expand_key_256(key);
        let h = derive_ghash_subkey(round_keys.as_slice());
        Self { round_keys, h }
    }

    /// 任意長バイトスライスから長さを検証して `Aes256Gcm` インスタンスを生成します。
    ///
    /// 鍵長が 32 バイトでない場合は `CryptoErrorKind::InvalidKeyLength` を返します。
    pub fn from_key_slice(key: &[u8]) -> CryptoResult<Self> {
        let key_array = <&[u8; Self::KEY_SIZE]>::try_from(key).map_err(|_| {
            CryptoError::new(
                CryptoErrorKind::InvalidKeyLength,
                "Aes256Gcm の鍵長は 32 バイトである必要があります",
            )
        })?;
        Ok(Self::new(key_array))
    }

    /// OS の暗号論的乱数生成器を用いて新しいランダム鍵でインスタンスを生成します。
    pub fn create_random() -> CryptoResult<Self> {
        let key = Self::generate_key()?;
        Ok(Self::new(&key))
    }

    /// OS の暗号論的乱数生成器を用いて 32 バイトの新しい暗号鍵を生成します。
    pub fn generate_key() -> CryptoResult<Zeroizing<[u8; 32]>> {
        let mut key = Zeroizing::new([0u8; Self::KEY_SIZE]);
        RandomNumberGenerator::fill_bytes(key.as_mut_slice())?;
        Ok(key)
    }

    /// OS の暗号論的乱数生成器を用いて 12 バイトの新しいナンスを生成します。
    pub fn generate_nonce() -> CryptoResult<[u8; 12]> {
        RandomNumberGenerator::get_array::<{ Self::NONCE_SIZE }>()
    }

    /// バッファをインプレースで暗号化し、分離された 16 バイトの認証タグを返します。
    pub fn encrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> CryptoResult<[u8; 16]> {
        gcm_encrypt_in_place_detached(self.round_keys.as_slice(), self.h, nonce, aad, buffer)
    }

    /// 分離された認証タグを定数時間で検証したうえで、バッファをインプレースで復号します。
    ///
    /// タグ検証に失敗した場合は復号を行わず、呼び出し元バッファ全体を `0x00` でゼロクリアしてから
    /// `CryptoErrorKind::AuthenticationFailed` を返します。
    pub fn decrypt_in_place_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> CryptoResult<()> {
        gcm_decrypt_in_place_detached(self.round_keys.as_slice(), self.h, nonce, aad, buffer, tag)
    }

    /// 平文を暗号化し、末尾に 16 バイトの認証タグを連結した `Vec<u8>` を返します。
    pub fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        gcm_encrypt_alloc(self.round_keys.as_slice(), self.h, nonce, aad, plaintext)
    }

    /// 認証タグ付きの暗号文（`ciphertext || tag`）を検証して復号し、平文 `Vec<u8>` を返します。
    ///
    /// 入力長が 16 バイト未満の場合は `CryptoErrorKind::InvalidTagLength`、
    /// タグ検証に失敗した場合は `CryptoErrorKind::AuthenticationFailed` を返します。
    pub fn decrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext_and_tag: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        gcm_decrypt_alloc(
            self.round_keys.as_slice(),
            self.h,
            nonce,
            aad,
            ciphertext_and_tag,
        )
    }

    /// 単一 16 バイトブロックを AES-256 でインプレース暗号化します（FIPS 197 検証用）。
    #[doc(hidden)]
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.round_keys.encrypt_block(block);
    }
}

impl fmt::Debug for Aes256Gcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Aes256Gcm([REDACTED])")
    }
}

impl Drop for Aes256Gcm {
    fn drop(&mut self) {
        self.round_keys.zeroize();
        zeroize_u128(&mut self.h);
    }
}

#[inline(never)]
fn zeroize_u128(val: &mut u128) {
    *val = 0;
    black_box(val);
    compiler_fence(Ordering::SeqCst);
}

fn derive_ghash_subkey(rk: &[[u32; 8]]) -> u128 {
    let mut h_block = [0u8; 16];
    encrypt_block_raw(rk, &mut h_block);
    let h = u128::from_be_bytes(h_block);
    zeroize_bytes(&mut h_block);
    h
}

fn validate_gcm_lengths(aad_len: usize, msg_len: usize) -> CryptoResult<()> {
    if (msg_len as u64) > MAX_GCM_MESSAGE_LEN || (aad_len as u64).checked_mul(8).is_none() {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidOutputLength,
            "AES-GCM の入力データ長が SP 800-38D の許容上限を超えています",
        ));
    }
    Ok(())
}

#[inline]
fn make_j0(nonce: &[u8; 12]) -> [u8; 16] {
    let &[n0, n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11] = nonce;
    [n0, n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11, 0, 0, 0, 1]
}

#[inline]
fn inc_32(block: &mut [u8; 16]) {
    let [_, _, _, _, _, _, _, _, _, _, _, _, c0, c1, c2, c3] = *block;
    let next = u32::from_be_bytes([c0, c1, c2, c3])
        .wrapping_add(1)
        .to_be_bytes();
    if let Some(tail) = block.get_mut(12..16) {
        tail.copy_from_slice(&next);
    }
}

/// NIST SP 800-38D §6.3 Algorithm 1 に準拠したテーブルレス定数時間 GF(2^128) 乗算です。
fn ghash_mul(x: u128, h: u128) -> u128 {
    let mut z = 0u128;
    let mut v = h;
    let mut cur_x = x;

    for _ in 0..128 {
        let x_msb = cur_x >> 127;
        let x_mask = black_box(0u128.wrapping_sub(x_msb));
        z ^= v & x_mask;

        let v_lsb = v & 1;
        let r_mask = black_box(0u128.wrapping_sub(v_lsb));
        v = (v >> 1) ^ (GHASH_R & r_mask);
        cur_x <<= 1;
    }

    z
}

fn ghash_feed_bytes(y: &mut u128, h: u128, data: &[u8]) {
    let mut chunks = data.chunks_exact(16);
    for chunk in &mut chunks {
        if let Ok(block) = <&[u8; 16]>::try_from(chunk) {
            let x = u128::from_be_bytes(*block);
            *y = ghash_mul(*y ^ x, h);
        }
    }

    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut pad = [0u8; 16];
        if let Some(dst) = pad.get_mut(..rem.len()) {
            dst.copy_from_slice(rem);
        }
        let x = u128::from_be_bytes(pad);
        zeroize_bytes(&mut pad);
        *y = ghash_mul(*y ^ x, h);
    }
}

fn ghash(h: u128, aad: &[u8], ciphertext: &[u8]) -> u128 {
    let mut y = 0u128;
    ghash_feed_bytes(&mut y, h, aad);
    ghash_feed_bytes(&mut y, h, ciphertext);

    let aad_bits = (aad.len() as u64).wrapping_mul(8) as u128;
    let ct_bits = (ciphertext.len() as u64).wrapping_mul(8) as u128;
    let len_block = (aad_bits << 64) | ct_bits;
    ghash_mul(y ^ len_block, h)
}

fn apply_gctr(rk: &[[u32; 8]], j0: &[u8; 16], buffer: &mut [u8]) {
    let mut cb = *j0;
    let mut ks0 = [0u8; 16];
    let mut ks1 = [0u8; 16];

    let mut two_blocks = buffer.chunks_exact_mut(32);
    for pair in &mut two_blocks {
        inc_32(&mut cb);
        ks0.copy_from_slice(&cb);
        inc_32(&mut cb);
        ks1.copy_from_slice(&cb);
        encrypt_two_blocks_raw(rk, &mut ks0, &mut ks1);

        if let Some(first) = pair.get_mut(..16) {
            for (dst, &k) in first.iter_mut().zip(ks0.iter()) {
                *dst ^= k;
            }
        }
        if let Some(second) = pair.get_mut(16..32) {
            for (dst, &k) in second.iter_mut().zip(ks1.iter()) {
                *dst ^= k;
            }
        }
        zeroize_bytes(&mut ks0);
        zeroize_bytes(&mut ks1);
    }

    for chunk in two_blocks.into_remainder().chunks_mut(16) {
        inc_32(&mut cb);
        ks0.copy_from_slice(&cb);
        encrypt_block_raw(rk, &mut ks0);
        for (dst, &k) in chunk.iter_mut().zip(ks0.iter()) {
            *dst ^= k;
        }
        zeroize_bytes(&mut ks0);
    }

    zeroize_bytes(&mut cb);
}

fn compute_gcm_tag(
    rk: &[[u32; 8]],
    h: u128,
    j0: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; 16] {
    let mut mask = *j0;
    encrypt_block_raw(rk, &mut mask);
    let mut s_bytes = ghash(h, aad, ciphertext).to_be_bytes();
    let mut tag = [0u8; 16];
    for ((dst, &s), &m) in tag.iter_mut().zip(s_bytes.iter()).zip(mask.iter()) {
        *dst = s ^ m;
    }
    zeroize_bytes(&mut mask);
    zeroize_bytes(&mut s_bytes);
    tag
}

fn gcm_encrypt_in_place_detached(
    rk: &[[u32; 8]],
    h: u128,
    nonce: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
) -> CryptoResult<[u8; 16]> {
    validate_gcm_lengths(aad.len(), buffer.len())?;
    let mut j0 = make_j0(nonce);
    apply_gctr(rk, &j0, buffer);
    let tag = compute_gcm_tag(rk, h, &j0, aad, buffer);
    zeroize_bytes(&mut j0);
    Ok(tag)
}

fn gcm_decrypt_in_place_detached(
    rk: &[[u32; 8]],
    h: u128,
    nonce: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; 16],
) -> CryptoResult<()> {
    validate_gcm_lengths(aad.len(), buffer.len())?;
    let mut j0 = make_j0(nonce);
    let mut expected_tag = compute_gcm_tag(rk, h, &j0, aad, buffer);
    let tag_ok = fixed_time_eq(&expected_tag, tag);
    zeroize_bytes(&mut expected_tag);

    if !tag_ok {
        zeroize_bytes(&mut j0);
        zeroize_bytes(buffer);
        return Err(CryptoError::new(
            CryptoErrorKind::AuthenticationFailed,
            "AES-GCM の認証タグ検証に失敗しました",
        ));
    }

    apply_gctr(rk, &j0, buffer);
    zeroize_bytes(&mut j0);
    Ok(())
}

fn gcm_encrypt_alloc(
    rk: &[[u32; 8]],
    h: u128,
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> CryptoResult<Vec<u8>> {
    validate_gcm_lengths(aad.len(), plaintext.len())?;
    let total_len = plaintext.len().checked_add(16).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidOutputLength,
            "AES-GCM の出力長がサイズ上限を超えています",
        )
    })?;

    let mut output = Vec::with_capacity(total_len);
    output.extend_from_slice(plaintext);
    let tag = gcm_encrypt_in_place_detached(rk, h, nonce, aad, &mut output)?;
    output.extend_from_slice(&tag);
    Ok(output)
}

fn gcm_decrypt_alloc(
    rk: &[[u32; 8]],
    h: u128,
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> CryptoResult<Vec<u8>> {
    let ct_len = ciphertext_and_tag.len().checked_sub(16).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidTagLength,
            "AES-GCM の入力データが認証タグ長 (16 バイト) 未満です",
        )
    })?;
    validate_gcm_lengths(aad.len(), ct_len)?;

    let ct_slice = ciphertext_and_tag.get(..ct_len).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidTagLength,
            "AES-GCM の暗号文領域を取得できませんでした",
        )
    })?;
    let tag_slice = ciphertext_and_tag.get(ct_len..).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidTagLength,
            "AES-GCM の認証タグ領域を取得できませんでした",
        )
    })?;
    let tag = <&[u8; 16]>::try_from(tag_slice).map_err(|_| {
        CryptoError::new(
            CryptoErrorKind::InvalidTagLength,
            "AES-GCM の認証タグ長が不正です",
        )
    })?;

    let mut j0 = make_j0(nonce);
    let mut expected_tag = compute_gcm_tag(rk, h, &j0, aad, ct_slice);
    let tag_ok = fixed_time_eq(&expected_tag, tag);
    zeroize_bytes(&mut expected_tag);

    if !tag_ok {
        zeroize_bytes(&mut j0);
        return Err(CryptoError::new(
            CryptoErrorKind::AuthenticationFailed,
            "AES-GCM の認証タグ検証に失敗しました",
        ));
    }

    let mut plaintext = Vec::with_capacity(ct_len);
    plaintext.extend_from_slice(ct_slice);
    apply_gctr(rk, &j0, &mut plaintext);
    zeroize_bytes(&mut j0);
    Ok(plaintext)
}
