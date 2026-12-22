use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::ct::{fixed_time_eq, zeroize_bytes, zeroize_u64s};
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};

/// RFC 7693 §2.6 BLAKE2b 初期ベクトルです。
const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// RFC 7693 §2.7 BLAKE2b メッセージスケジュール置換表（12 ラウンド）です。
const SIGMA: [[u8; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

#[inline(always)]
fn g_mix(a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64, x: u64, y: u64) {
    *a = a.wrapping_add(*b).wrapping_add(x);
    *d = (*d ^ *a).rotate_right(32);
    *c = c.wrapping_add(*d);
    *b = (*b ^ *c).rotate_right(24);
    *a = a.wrapping_add(*b).wrapping_add(y);
    *d = (*d ^ *a).rotate_right(16);
    *c = c.wrapping_add(*d);
    *b = (*b ^ *c).rotate_right(63);
}

#[inline(always)]
fn load_msg(m: &[u64; 16], idx: u8) -> u64 {
    m.get(idx as usize).copied().unwrap_or(0)
}

fn compress_blake2b(h: &mut [u64; 8], block: &[u8; 128], total_bytes: u128, is_last: bool) {
    let mut m = [0u64; 16];
    for (slot, chunk) in m.iter_mut().zip(block.chunks_exact(8)) {
        if let Ok(bytes) = <[u8; 8]>::try_from(chunk) {
            *slot = u64::from_le_bytes(bytes);
        }
    }

    let [h0, h1, h2, h3, h4, h5, h6, h7] = *h;
    let [i0, i1, i2, i3, i4, i5, i6, i7] = IV;
    let t0 = total_bytes as u64;
    let t1 = (total_bytes >> 64) as u64;
    let f0 = if is_last { u64::MAX } else { 0u64 };

    let mut v0 = h0;
    let mut v1 = h1;
    let mut v2 = h2;
    let mut v3 = h3;
    let mut v4 = h4;
    let mut v5 = h5;
    let mut v6 = h6;
    let mut v7 = h7;
    let mut v8 = i0;
    let mut v9 = i1;
    let mut v10 = i2;
    let mut v11 = i3;
    let mut v12 = i4 ^ t0;
    let mut v13 = i5 ^ t1;
    let mut v14 = i6 ^ f0;
    let mut v15 = i7;

    for s in &SIGMA {
        let &[
            s0,
            s1,
            s2,
            s3,
            s4,
            s5,
            s6,
            s7,
            s8,
            s9,
            s10,
            s11,
            s12,
            s13,
            s14,
            s15,
        ] = s;
        g_mix(
            &mut v0,
            &mut v4,
            &mut v8,
            &mut v12,
            load_msg(&m, s0),
            load_msg(&m, s1),
        );
        g_mix(
            &mut v1,
            &mut v5,
            &mut v9,
            &mut v13,
            load_msg(&m, s2),
            load_msg(&m, s3),
        );
        g_mix(
            &mut v2,
            &mut v6,
            &mut v10,
            &mut v14,
            load_msg(&m, s4),
            load_msg(&m, s5),
        );
        g_mix(
            &mut v3,
            &mut v7,
            &mut v11,
            &mut v15,
            load_msg(&m, s6),
            load_msg(&m, s7),
        );
        g_mix(
            &mut v0,
            &mut v5,
            &mut v10,
            &mut v15,
            load_msg(&m, s8),
            load_msg(&m, s9),
        );
        g_mix(
            &mut v1,
            &mut v6,
            &mut v11,
            &mut v12,
            load_msg(&m, s10),
            load_msg(&m, s11),
        );
        g_mix(
            &mut v2,
            &mut v7,
            &mut v8,
            &mut v13,
            load_msg(&m, s12),
            load_msg(&m, s13),
        );
        g_mix(
            &mut v3,
            &mut v4,
            &mut v9,
            &mut v14,
            load_msg(&m, s14),
            load_msg(&m, s15),
        );
    }

    *h = [
        h0 ^ v0 ^ v8,
        h1 ^ v1 ^ v9,
        h2 ^ v2 ^ v10,
        h3 ^ v3 ^ v11,
        h4 ^ v4 ^ v12,
        h5 ^ v5 ^ v13,
        h6 ^ v6 ^ v14,
        h7 ^ v7 ^ v15,
    ];
    zeroize_u64s(&mut m);
}

const fn init_state(key_len: usize, output_len: usize) -> [u64; 8] {
    let mut h = IV;
    let [h0, h1, h2, h3, h4, h5, h6, h7] = h;
    let param0 = 0x0101_0000u64 ^ ((key_len as u64) << 8) ^ (output_len as u64);
    h = [h0 ^ param0, h1, h2, h3, h4, h5, h6, h7];
    h
}

/// RFC 7693 準拠の BLAKE2b 暗号学的ハッシュおよび鍵付き MAC 計算機です。
#[derive(Clone)]
pub struct Blake2b {
    h: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_bytes: u128,
    output_len: usize,
    init_key: [u8; 64],
    init_key_len: usize,
}

impl Blake2b {
    /// ブロックサイズ（バイト単位）です。
    pub const BLOCK_SIZE: usize = 128;
    /// 標準 BLAKE2b-512 の出力サイズ（バイト単位）です。
    pub const OUTPUT_SIZE: usize = 64;
    /// 最大出力サイズ（バイト単位）です。
    pub const MAX_OUTPUT_SIZE: usize = 64;
    /// 最大鍵サイズ（バイト単位）です。
    pub const MAX_KEY_SIZE: usize = 64;

    /// 標準 64 バイト出力（BLAKE2b-512）・鍵なしのインスタンスを生成します。
    pub const fn new() -> Self {
        Self {
            h: init_state(0, Self::OUTPUT_SIZE),
            buf: [0u8; 128],
            buf_len: 0,
            total_bytes: 0,
            output_len: Self::OUTPUT_SIZE,
            init_key: [0u8; 64],
            init_key_len: 0,
        }
    }

    /// 指定出力長（`1..=64` バイト）・鍵なしの `Blake2b` インスタンスを生成します。
    pub fn create_with_output_len(output_len: usize) -> CryptoResult<Self> {
        Self::create_keyed(&[], output_len)
    }

    /// 指定鍵（`0..=64` バイト）および出力長（`1..=64` バイト）で `Blake2b` インスタンスを生成します。
    pub fn create_keyed(key: &[u8], output_len: usize) -> CryptoResult<Self> {
        if output_len == 0 || output_len > Self::MAX_OUTPUT_SIZE {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidOutputLength,
                "BLAKE2b の出力長は 1..=64 バイトである必要があります",
            ));
        }
        if key.len() > Self::MAX_KEY_SIZE {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidKeyLength,
                "BLAKE2b の鍵長は 0..=64 バイトである必要があります",
            ));
        }

        let mut init_key = [0u8; 64];
        if !key.is_empty()
            && let Some(dst) = init_key.get_mut(..key.len())
        {
            dst.copy_from_slice(key);
        }

        let mut ctx = Self {
            h: init_state(key.len(), output_len),
            buf: [0u8; 128],
            buf_len: 0,
            total_bytes: 0,
            output_len,
            init_key,
            init_key_len: key.len(),
        };
        if !key.is_empty() {
            if let Some(dst) = ctx.buf.get_mut(..key.len()) {
                dst.copy_from_slice(key);
            }
            ctx.buf_len = Self::BLOCK_SIZE;
        }
        Ok(ctx)
    }

    /// 設定されている出力ダイジェスト長（バイト単位）を返します。
    pub const fn output_len(&self) -> usize {
        self.output_len
    }

    /// 入力バイト列を追加して状態を更新します。
    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }

        let mut rest = data;
        if self.buf_len == Self::BLOCK_SIZE {
            self.total_bytes = self.total_bytes.wrapping_add(Self::BLOCK_SIZE as u128);
            compress_blake2b(&mut self.h, &self.buf, self.total_bytes, false);
            self.buf_len = 0;
        }

        let avail = Self::BLOCK_SIZE.saturating_sub(self.buf_len);
        if rest.len() <= avail {
            let end = self.buf_len.saturating_add(rest.len());
            if let Some(dst) = self.buf.get_mut(self.buf_len..end) {
                dst.copy_from_slice(rest);
                self.buf_len = end;
            }
            return;
        }

        if self.buf_len > 0 {
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.buf_len..Self::BLOCK_SIZE),
                rest.get(..avail),
            ) {
                dst.copy_from_slice(src);
            }
            self.total_bytes = self.total_bytes.wrapping_add(Self::BLOCK_SIZE as u128);
            compress_blake2b(&mut self.h, &self.buf, self.total_bytes, false);
            self.buf_len = 0;
            rest = rest.get(avail..).unwrap_or(&[]);
        }

        while rest.len() > Self::BLOCK_SIZE {
            if let Some(head) = rest.get(..Self::BLOCK_SIZE)
                && let Ok(block) = <&[u8; 128]>::try_from(head)
            {
                self.total_bytes = self.total_bytes.wrapping_add(Self::BLOCK_SIZE as u128);
                compress_blake2b(&mut self.h, block, self.total_bytes, false);
            }
            rest = rest.get(Self::BLOCK_SIZE..).unwrap_or(&[]);
        }

        if !rest.is_empty()
            && let Some(dst) = self.buf.get_mut(..rest.len())
        {
            dst.copy_from_slice(rest);
            self.buf_len = rest.len();
        }
    }

    /// 計算を確定して `output_len` バイトのダイジェストを返し、内部状態を消去します。
    pub fn finalize(mut self) -> Vec<u8> {
        let out = self.finalize_reset();
        self.clear();
        out
    }

    /// 計算を確定して `out` へ書き込みます（`out.len() != self.output_len()` 時はエラー）。
    pub fn finalize_into(mut self, out: &mut [u8]) -> CryptoResult<()> {
        if out.len() != self.output_len {
            zeroize_bytes(out);
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidOutputLength,
                "出力バッファ長が BLAKE2b の出力長設定と一致しません",
            ));
        }
        let mut digest = self.finalize_reset();
        out.copy_from_slice(&digest);
        zeroize_bytes(&mut digest);
        self.clear();
        Ok(())
    }

    /// 計算を確定してダイジェストを返し、初期鍵・出力長を維持して状態をリセットします。
    pub fn finalize_reset(&mut self) -> Vec<u8> {
        if let Some(tail) = self.buf.get_mut(self.buf_len..) {
            tail.fill(0);
        }
        let final_total = self.total_bytes.wrapping_add(self.buf_len as u128);
        compress_blake2b(&mut self.h, &self.buf, final_total, true);

        let mut full = [0u8; 64];
        for (dst, &word) in full.chunks_exact_mut(8).zip(self.h.iter()) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        let mut out = vec![0u8; self.output_len];
        if let Some(src) = full.get(..self.output_len) {
            out.copy_from_slice(src);
        }
        zeroize_bytes(&mut full);
        self.reset();
        out
    }

    /// 初期鍵・出力長設定を維持したまま内部状態をリセットします。
    pub fn reset(&mut self) {
        zeroize_u64s(&mut self.h);
        zeroize_bytes(&mut self.buf);
        self.h = init_state(self.init_key_len, self.output_len);
        self.total_bytes = 0;
        self.buf_len = 0;
        if self.init_key_len > 0 {
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(..self.init_key_len),
                self.init_key.get(..self.init_key_len),
            ) {
                dst.copy_from_slice(src);
            }
            self.buf_len = Self::BLOCK_SIZE;
        }
    }

    /// 計算した MAC タグを期待値と定数時間で比較検証します。
    pub fn verify(self, expected_tag: &[u8]) -> CryptoResult<()> {
        let mut computed = self.finalize();
        let ok = fixed_time_eq(&computed, expected_tag);
        zeroize_bytes(&mut computed);
        if ok {
            Ok(())
        } else {
            Err(CryptoError::new(
                CryptoErrorKind::AuthenticationFailed,
                "BLAKE2b タグの検証に失敗しました",
            ))
        }
    }

    /// 入力バイト列の BLAKE2b-512（64 バイト）をワンショットで計算します。
    pub fn hash(data: &[u8]) -> [u8; 64] {
        let mut hasher = Self::new();
        hasher.update(data);
        let mut out = [0u8; 64];
        let _ = hasher.finalize_into(&mut out);
        out
    }

    /// 入力バイト列の BLAKE2b-256（32 バイト）をワンショットで計算します。
    pub fn hash_256(data: &[u8]) -> [u8; 32] {
        let mut hasher = Self {
            h: init_state(0, 32),
            buf: [0u8; 128],
            buf_len: 0,
            total_bytes: 0,
            output_len: 32,
            init_key: [0u8; 64],
            init_key_len: 0,
        };
        hasher.update(data);
        let mut out = [0u8; 32];
        let _ = hasher.finalize_into(&mut out);
        out
    }

    /// 任意出力長（`1..=64` バイト）の BLAKE2b ハッシュをワンショットで計算します。
    pub fn hash_with_output_len(data: &[u8], output_len: usize) -> CryptoResult<Vec<u8>> {
        let mut hasher = Self::create_with_output_len(output_len)?;
        hasher.update(data);
        Ok(hasher.finalize())
    }

    /// 指定された鍵・データ・出力長から BLAKE2b 鍵付き MAC をワンショットで計算します。
    pub fn mac(key: &[u8], data: &[u8], output_len: usize) -> CryptoResult<Vec<u8>> {
        let mut hasher = Self::create_keyed(key, output_len)?;
        hasher.update(data);
        Ok(hasher.finalize())
    }

    /// 指定された鍵・データから BLAKE2b MAC を計算し、期待値タグと定数時間で検証します。
    pub fn verify_tag(key: &[u8], data: &[u8], expected_tag: &[u8]) -> CryptoResult<()> {
        let mut hasher = Self::create_keyed(key, expected_tag.len())?;
        hasher.update(data);
        hasher.verify(expected_tag)
    }

    fn clear(&mut self) {
        zeroize_u64s(&mut self.h);
        zeroize_bytes(&mut self.buf);
        zeroize_bytes(&mut self.init_key);
        self.buf_len = 0;
        self.total_bytes = 0;
        self.init_key_len = 0;
    }
}

impl Default for Blake2b {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Blake2b {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Blake2b([REDACTED])")
    }
}

impl Drop for Blake2b {
    fn drop(&mut self) {
        self.clear();
    }
}
