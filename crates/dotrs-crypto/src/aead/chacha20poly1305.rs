use alloc::vec::Vec;
use core::fmt;
use core::hint::black_box;

use crate::ct::{Zeroizing, fixed_time_eq, zeroize_bytes, zeroize_u32s};
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::rng::RandomNumberGenerator;

const CHACHA20_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
const MAX_MESSAGE_LEN: u64 = (u32::MAX as u64 - 1) * 64;
const PAD16_ZEROS: [u8; 16] = [0u8; 16];

/// RFC 8439 準拠の ChaCha20-Poly1305 認証付き暗号（AEAD）実装です。
///
/// キャッシュタイミング攻撃に対して本質的に耐性のある純粋整数演算（ARX および
/// 5 × 26-bit リム Poly1305）で構成され、復号時の認証タグ検証に失敗した場合は
/// 呼び出し元バッファを全ゼロ消去して未認証平文の漏洩を防ぎます。
#[derive(Clone)]
pub struct ChaCha20Poly1305 {
    key: [u32; 8],
}

impl ChaCha20Poly1305 {
    /// 暗号鍵のサイズ（バイト単位：32 バイト / 256 ビット）です。
    pub const KEY_SIZE: usize = 32;
    /// ナンス（ノンス）のサイズ（バイト単位：12 バイト / 96 ビット）です。
    pub const NONCE_SIZE: usize = 12;
    /// Poly1305 認証タグのサイズ（バイト単位：16 バイト / 128 ビット）です。
    pub const TAG_SIZE: usize = 16;

    /// 32 バイトの固定長鍵から `ChaCha20Poly1305` インスタンスを生成します。
    pub fn new(key: &[u8; 32]) -> Self {
        let mut words = [0u32; 8];
        for (chunk, slot) in key.chunks_exact(4).zip(words.iter_mut()) {
            if let Ok(bytes) = <&[u8; 4]>::try_from(chunk) {
                *slot = u32::from_le_bytes(*bytes);
            }
        }
        Self { key: words }
    }

    /// 任意長バイトスライスから長さを検証して `ChaCha20Poly1305` インスタンスを生成します。
    ///
    /// 鍵長が 32 バイトでない場合は `CryptoErrorKind::InvalidKeyLength` を返します。
    pub fn from_key_slice(key: &[u8]) -> CryptoResult<Self> {
        let key_array = <&[u8; Self::KEY_SIZE]>::try_from(key).map_err(|_| {
            CryptoError::new(
                CryptoErrorKind::InvalidKeyLength,
                "ChaCha20Poly1305 の鍵長は 32 バイトである必要があります",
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
        validate_message_len(buffer.len())?;
        let nonce_words = parse_nonce(nonce);
        chacha20_apply_keystream(&self.key, &nonce_words, 1, buffer);
        let tag = compute_aead_tag(&self.key, &nonce_words, aad, buffer);
        Ok(tag)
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
        validate_message_len(buffer.len())?;
        let nonce_words = parse_nonce(nonce);
        let mut expected_tag = compute_aead_tag(&self.key, &nonce_words, aad, buffer);
        let tag_ok = fixed_time_eq(&expected_tag, tag);
        zeroize_bytes(&mut expected_tag);

        if !tag_ok {
            zeroize_bytes(buffer);
            return Err(CryptoError::new(
                CryptoErrorKind::AuthenticationFailed,
                "ChaCha20Poly1305 の認証タグ検証に失敗しました",
            ));
        }

        chacha20_apply_keystream(&self.key, &nonce_words, 1, buffer);
        Ok(())
    }

    /// 平文を暗号化し、末尾に 16 バイトの認証タグを連結した `Vec<u8>` を返します。
    pub fn encrypt(&self, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        validate_message_len(plaintext.len())?;
        let total_len = plaintext.len().checked_add(Self::TAG_SIZE).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidOutputLength,
                "ChaCha20Poly1305 の出力長がサイズ上限を超えています",
            )
        })?;

        let mut output = Vec::with_capacity(total_len);
        output.extend_from_slice(plaintext);
        let tag = self.encrypt_in_place_detached(nonce, aad, &mut output)?;
        output.extend_from_slice(&tag);
        Ok(output)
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
        let ct_len = ciphertext_and_tag
            .len()
            .checked_sub(Self::TAG_SIZE)
            .ok_or_else(|| {
                CryptoError::new(
                    CryptoErrorKind::InvalidTagLength,
                    "ChaCha20Poly1305 の入力データが認証タグ長 (16 バイト) 未満です",
                )
            })?;
        validate_message_len(ct_len)?;

        let ct_slice = ciphertext_and_tag.get(..ct_len).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidTagLength,
                "ChaCha20Poly1305 の暗号文領域を取得できませんでした",
            )
        })?;
        let tag_slice = ciphertext_and_tag.get(ct_len..).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidTagLength,
                "ChaCha20Poly1305 の認証タグ領域を取得できませんでした",
            )
        })?;
        let tag = <&[u8; Self::TAG_SIZE]>::try_from(tag_slice).map_err(|_| {
            CryptoError::new(
                CryptoErrorKind::InvalidTagLength,
                "ChaCha20Poly1305 の認証タグ長が不正です",
            )
        })?;

        let nonce_words = parse_nonce(nonce);
        let mut expected_tag = compute_aead_tag(&self.key, &nonce_words, aad, ct_slice);
        let tag_ok = fixed_time_eq(&expected_tag, tag);
        zeroize_bytes(&mut expected_tag);

        if !tag_ok {
            return Err(CryptoError::new(
                CryptoErrorKind::AuthenticationFailed,
                "ChaCha20Poly1305 の認証タグ検証に失敗しました",
            ));
        }

        let mut plaintext = Vec::with_capacity(ct_len);
        plaintext.extend_from_slice(ct_slice);
        chacha20_apply_keystream(&self.key, &nonce_words, 1, &mut plaintext);
        Ok(plaintext)
    }
}

impl fmt::Debug for ChaCha20Poly1305 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChaCha20Poly1305([REDACTED])")
    }
}

impl Drop for ChaCha20Poly1305 {
    fn drop(&mut self) {
        zeroize_u32s(&mut self.key);
    }
}

fn validate_message_len(len: usize) -> CryptoResult<()> {
    if (len as u64) > MAX_MESSAGE_LEN {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidOutputLength,
            "ChaCha20Poly1305 の入力データ長が 32-bit カウンタ上限を超えています",
        ));
    }
    Ok(())
}

fn parse_nonce(nonce: &[u8; 12]) -> [u32; 3] {
    let &[n0, n1, n2, n3, n4, n5, n6, n7, n8, n9, n10, n11] = nonce;
    [
        u32::from_le_bytes([n0, n1, n2, n3]),
        u32::from_le_bytes([n4, n5, n6, n7]),
        u32::from_le_bytes([n8, n9, n10, n11]),
    ]
}

#[inline(always)]
fn quarter_round(a: &mut u32, b: &mut u32, c: &mut u32, d: &mut u32) {
    *a = a.wrapping_add(*b);
    *d = (*d ^ *a).rotate_left(16);

    *c = c.wrapping_add(*d);
    *b = (*b ^ *c).rotate_left(12);

    *a = a.wrapping_add(*b);
    *d = (*d ^ *a).rotate_left(8);

    *c = c.wrapping_add(*d);
    *b = (*b ^ *c).rotate_left(7);
}

fn chacha20_block(key: &[u32; 8], counter: u32, nonce: &[u32; 3], out: &mut [u8; 64]) {
    let [c0, c1, c2, c3] = CHACHA20_CONSTANTS;
    let [k0, k1, k2, k3, k4, k5, k6, k7] = *key;
    let [n0, n1, n2] = *nonce;

    let mut initial = [
        c0, c1, c2, c3, k0, k1, k2, k3, k4, k5, k6, k7, counter, n0, n1, n2,
    ];
    let [
        mut s0,
        mut s1,
        mut s2,
        mut s3,
        mut s4,
        mut s5,
        mut s6,
        mut s7,
        mut s8,
        mut s9,
        mut s10,
        mut s11,
        mut s12,
        mut s13,
        mut s14,
        mut s15,
    ] = initial;

    for _ in 0..10 {
        quarter_round(&mut s0, &mut s4, &mut s8, &mut s12);
        quarter_round(&mut s1, &mut s5, &mut s9, &mut s13);
        quarter_round(&mut s2, &mut s6, &mut s10, &mut s14);
        quarter_round(&mut s3, &mut s7, &mut s11, &mut s15);

        quarter_round(&mut s0, &mut s5, &mut s10, &mut s15);
        quarter_round(&mut s1, &mut s6, &mut s11, &mut s12);
        quarter_round(&mut s2, &mut s7, &mut s8, &mut s13);
        quarter_round(&mut s3, &mut s4, &mut s9, &mut s14);
    }

    let mut working = [
        s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15,
    ];
    let mut out_words = [0u32; 16];
    for ((dst, &w), &init) in out_words.iter_mut().zip(working.iter()).zip(initial.iter()) {
        *dst = w.wrapping_add(init);
    }

    for (dst_chunk, &word) in out.chunks_exact_mut(4).zip(out_words.iter()) {
        dst_chunk.copy_from_slice(&word.to_le_bytes());
    }

    zeroize_u32s(&mut initial);
    zeroize_u32s(&mut working);
    zeroize_u32s(&mut out_words);
}

fn chacha20_apply_keystream(
    key: &[u32; 8],
    nonce: &[u32; 3],
    start_counter: u32,
    buffer: &mut [u8],
) {
    let mut counter = start_counter;
    let mut keystream = [0u8; 64];

    for chunk in buffer.chunks_mut(64) {
        chacha20_block(key, counter, nonce, &mut keystream);
        for (dst, &ks) in chunk.iter_mut().zip(keystream.iter()) {
            *dst ^= ks;
        }
        zeroize_bytes(&mut keystream);
        counter = counter.wrapping_add(1);
    }
}

fn decode_u32x4_le(bytes: &[u8; 16]) -> [u32; 4] {
    let &[
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
    ] = bytes;
    [
        u32::from_le_bytes([b0, b1, b2, b3]),
        u32::from_le_bytes([b4, b5, b6, b7]),
        u32::from_le_bytes([b8, b9, b10, b11]),
        u32::from_le_bytes([b12, b13, b14, b15]),
    ]
}

struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    h: [u32; 5],
    pad: [u32; 4],
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        let mut s_bytes = [0u8; 16];
        if let Some(src) = key.get(..16) {
            r_bytes.copy_from_slice(src);
        }
        if let Some(src) = key.get(16..32) {
            s_bytes.copy_from_slice(src);
        }

        for idx in [3usize, 7, 11, 15] {
            if let Some(b) = r_bytes.get_mut(idx) {
                *b &= 15;
            }
        }
        for idx in [4usize, 8, 12] {
            if let Some(b) = r_bytes.get_mut(idx) {
                *b &= 252;
            }
        }

        let mut rt = decode_u32x4_le(&r_bytes);
        let [w0, w1, w2, w3] = rt;
        let r0 = w0 & 0x03ff_ffff;
        let r1 = ((w0 >> 26) | (w1 << 6)) & 0x03ff_ffff;
        let r2 = ((w1 >> 20) | (w2 << 12)) & 0x03ff_ffff;
        let r3 = ((w2 >> 14) | (w3 << 18)) & 0x03ff_ffff;
        let r4 = (w3 >> 8) & 0x03ff_ffff;

        let pad = decode_u32x4_le(&s_bytes);
        zeroize_bytes(&mut r_bytes);
        zeroize_bytes(&mut s_bytes);
        zeroize_u32s(&mut rt);

        Self {
            r: [r0, r1, r2, r3, r4],
            s: [
                r1.wrapping_mul(5),
                r2.wrapping_mul(5),
                r3.wrapping_mul(5),
                r4.wrapping_mul(5),
            ],
            h: [0u32; 5],
            pad,
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8; 16], hibit: u32) {
        let [r0, r1, r2, r3, r4] = self.r;
        let [s1, s2, s3, s4] = self.s;
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;

        let [m0, m1, m2, m3] = decode_u32x4_le(block);
        h0 = h0.wrapping_add(m0 & 0x03ff_ffff);
        h1 = h1.wrapping_add(((m0 >> 26) | (m1 << 6)) & 0x03ff_ffff);
        h2 = h2.wrapping_add(((m1 >> 20) | (m2 << 12)) & 0x03ff_ffff);
        h3 = h3.wrapping_add(((m2 >> 14) | (m3 << 18)) & 0x03ff_ffff);
        h4 = h4.wrapping_add((m3 >> 8) | hibit);

        let d0 = (h0 as u64)
            .wrapping_mul(r0 as u64)
            .wrapping_add((h1 as u64).wrapping_mul(s4 as u64))
            .wrapping_add((h2 as u64).wrapping_mul(s3 as u64))
            .wrapping_add((h3 as u64).wrapping_mul(s2 as u64))
            .wrapping_add((h4 as u64).wrapping_mul(s1 as u64));
        let d1 = (h0 as u64)
            .wrapping_mul(r1 as u64)
            .wrapping_add((h1 as u64).wrapping_mul(r0 as u64))
            .wrapping_add((h2 as u64).wrapping_mul(s4 as u64))
            .wrapping_add((h3 as u64).wrapping_mul(s3 as u64))
            .wrapping_add((h4 as u64).wrapping_mul(s2 as u64));
        let d2 = (h0 as u64)
            .wrapping_mul(r2 as u64)
            .wrapping_add((h1 as u64).wrapping_mul(r1 as u64))
            .wrapping_add((h2 as u64).wrapping_mul(r0 as u64))
            .wrapping_add((h3 as u64).wrapping_mul(s4 as u64))
            .wrapping_add((h4 as u64).wrapping_mul(s3 as u64));
        let d3 = (h0 as u64)
            .wrapping_mul(r3 as u64)
            .wrapping_add((h1 as u64).wrapping_mul(r2 as u64))
            .wrapping_add((h2 as u64).wrapping_mul(r1 as u64))
            .wrapping_add((h3 as u64).wrapping_mul(r0 as u64))
            .wrapping_add((h4 as u64).wrapping_mul(s4 as u64));
        let d4 = (h0 as u64)
            .wrapping_mul(r4 as u64)
            .wrapping_add((h1 as u64).wrapping_mul(r3 as u64))
            .wrapping_add((h2 as u64).wrapping_mul(r2 as u64))
            .wrapping_add((h3 as u64).wrapping_mul(r1 as u64))
            .wrapping_add((h4 as u64).wrapping_mul(r0 as u64));

        let mut c = d0 >> 26;
        let nh0 = (d0 as u32) & 0x03ff_ffff;
        let d1 = d1.wrapping_add(c);
        c = d1 >> 26;
        let nh1 = (d1 as u32) & 0x03ff_ffff;
        let d2 = d2.wrapping_add(c);
        c = d2 >> 26;
        let nh2 = (d2 as u32) & 0x03ff_ffff;
        let d3 = d3.wrapping_add(c);
        c = d3 >> 26;
        let nh3 = (d3 as u32) & 0x03ff_ffff;
        let d4 = d4.wrapping_add(c);
        c = d4 >> 26;
        let nh4 = (d4 as u32) & 0x03ff_ffff;

        let wrap = (nh0 as u64).wrapping_add(c.wrapping_mul(5));
        let final_h0 = (wrap as u32) & 0x03ff_ffff;
        let final_c = (wrap >> 26) as u32;
        let final_h1 = nh1.wrapping_add(final_c);

        self.h = [final_h0, final_h1, nh2, nh3, nh4];
    }

    fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }

        let mut rest = data;
        if self.buf_len > 0 {
            let need = 16usize.saturating_sub(self.buf_len);
            if data.len() < need {
                let end = self.buf_len.saturating_add(data.len());
                if let Some(dst) = self.buf.get_mut(self.buf_len..end) {
                    dst.copy_from_slice(data);
                    self.buf_len = end;
                }
                return;
            }

            if let (Some(dst), Some(src)) = (self.buf.get_mut(self.buf_len..16), data.get(..need)) {
                dst.copy_from_slice(src);
                let mut block = self.buf;
                self.process_block(&block, 1u32 << 24);
                zeroize_bytes(&mut block);
            }
            zeroize_bytes(&mut self.buf);
            self.buf_len = 0;
            rest = match data.get(need..) {
                Some(tail) => tail,
                None => &[],
            };
        }

        let mut chunks = rest.chunks_exact(16);
        for chunk in &mut chunks {
            if let Ok(block) = <&[u8; 16]>::try_from(chunk) {
                self.process_block(block, 1u32 << 24);
            }
        }

        let rem = chunks.remainder();
        if !rem.is_empty()
            && let Some(dst) = self.buf.get_mut(..rem.len())
        {
            dst.copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            if let Some(slot) = self.buf.get_mut(self.buf_len) {
                *slot = 0x01;
            }
            let tail_start = self.buf_len.saturating_add(1);
            if let Some(tail) = self.buf.get_mut(tail_start..) {
                tail.fill(0);
            }
            let mut block = self.buf;
            self.process_block(&block, 0);
            zeroize_bytes(&mut block);
            zeroize_bytes(&mut self.buf);
            self.buf_len = 0;
        }

        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 = h2.wrapping_add(c);
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 = h3.wrapping_add(c);
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 = h4.wrapping_add(c);
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 = h0.wrapping_add(c.wrapping_mul(5));
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 = h1.wrapping_add(c);

        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4_raw = h4.wrapping_add(c);
        let mask = black_box(0u32.wrapping_sub(g4_raw >> 26));
        let g4 = g4_raw & 0x03ff_ffff;

        let inv_mask = !mask;
        let sel0 = (h0 & inv_mask) | (g0 & mask);
        let sel1 = (h1 & inv_mask) | (g1 & mask);
        let sel2 = (h2 & inv_mask) | (g2 & mask);
        let sel3 = (h3 & inv_mask) | (g3 & mask);
        let sel4 = (h4 & inv_mask) | (g4 & mask);

        let w0 = sel0 | (sel1 << 26);
        let w1 = (sel1 >> 6) | (sel2 << 20);
        let w2 = (sel2 >> 12) | (sel3 << 14);
        let w3 = (sel3 >> 18) | (sel4 << 8);

        let [p0, p1, p2, p3] = self.pad;
        let f0 = (w0 as u64).wrapping_add(p0 as u64);
        let f1 = (w1 as u64).wrapping_add(p1 as u64).wrapping_add(f0 >> 32);
        let f2 = (w2 as u64).wrapping_add(p2 as u64).wrapping_add(f1 >> 32);
        let f3 = (w3 as u64).wrapping_add(p3 as u64).wrapping_add(f2 >> 32);

        let mut out_words = [f0 as u32, f1 as u32, f2 as u32, f3 as u32];
        let mut tag = [0u8; 16];
        for (dst_chunk, &word) in tag.chunks_exact_mut(4).zip(out_words.iter()) {
            dst_chunk.copy_from_slice(&word.to_le_bytes());
        }
        zeroize_u32s(&mut out_words);
        tag
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        zeroize_u32s(&mut self.r);
        zeroize_u32s(&mut self.s);
        zeroize_u32s(&mut self.h);
        zeroize_u32s(&mut self.pad);
        zeroize_bytes(&mut self.buf);
        self.buf_len = 0;
    }
}

fn feed_pad16(poly: &mut Poly1305, len: usize) {
    let rem = len & 15;
    if rem != 0 {
        let pad_len = 16usize.saturating_sub(rem);
        if let Some(pad) = PAD16_ZEROS.get(..pad_len) {
            poly.update(pad);
        }
    }
}

fn compute_aead_tag(key: &[u32; 8], nonce: &[u32; 3], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut otk_block = [0u8; 64];
    chacha20_block(key, 0, nonce, &mut otk_block);

    let mut poly_key = [0u8; 32];
    if let Some(src) = otk_block.get(..32) {
        poly_key.copy_from_slice(src);
    }
    zeroize_bytes(&mut otk_block);

    let mut poly = Poly1305::new(&poly_key);
    zeroize_bytes(&mut poly_key);

    poly.update(aad);
    feed_pad16(&mut poly, aad.len());
    poly.update(ciphertext);
    feed_pad16(&mut poly, ciphertext.len());
    poly.update(&(aad.len() as u64).to_le_bytes());
    poly.update(&(ciphertext.len() as u64).to_le_bytes());
    poly.finalize()
}
