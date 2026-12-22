use alloc::vec::Vec;

use crate::ct::{zeroize_bytes, zeroize_u64s};
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::hash::Blake2b;

use super::{ARGON2_VERSION, Argon2Params};

/// Argon2id アルゴリズム識別子（RFC 9106 §3.2: `y = 2`）です。
pub(super) const ARGON2_TYPE_ID: u32 = 2;
/// 1 ブロックあたりの `u64` ワード数（1024 バイト）です。
pub(super) const BLOCK_WORDS: usize = 128;
/// 1 ブロックあたりのバイト数です。
pub(super) const BLOCK_BYTES: usize = 1024;
/// 同期ポイント数（スライス数）です。
pub(super) const SYNC_POINTS: u32 = 4;

/// 解放時に全ブロックを確実にゼロ消去する Argon2 作業メモリラッパーです。
pub(super) struct MemoryBlocks {
    words: Vec<u64>,
    lane_length: usize,
}

impl MemoryBlocks {
    pub(super) fn create(total_blocks: usize, lane_length: usize) -> CryptoResult<Self> {
        let total_words = total_blocks.checked_mul(BLOCK_WORDS).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "Argon2id のメモリ確保サイズがオーバーフローしました",
            )
        })?;
        let mut words = Vec::new();
        words.try_reserve_exact(total_words).map_err(|_| {
            CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "Argon2id の作業メモリ確保に失敗しました",
            )
        })?;
        words.resize(total_words, 0u64);
        Ok(Self { words, lane_length })
    }

    fn block_offset(&self, lane: usize, col: usize) -> Option<usize> {
        let block_idx = lane.checked_mul(self.lane_length)?.checked_add(col)?;
        block_idx.checked_mul(BLOCK_WORDS)
    }

    pub(super) fn read_block(&self, lane: usize, col: usize, out: &mut [u64; BLOCK_WORDS]) {
        if let Some(off) = self.block_offset(lane, col)
            && let Some(src) = self.words.get(off..off.saturating_add(BLOCK_WORDS))
        {
            out.copy_from_slice(src);
        }
    }

    pub(super) fn block_mut(&mut self, lane: usize, col: usize) -> Option<&mut [u64]> {
        let off = self.block_offset(lane, col)?;
        self.words.get_mut(off..off.saturating_add(BLOCK_WORDS))
    }
}

impl Drop for MemoryBlocks {
    fn drop(&mut self) {
        zeroize_u64s(self.words.as_mut_slice());
    }
}

#[inline(always)]
fn f_blamka(x: u64, y: u64) -> u64 {
    let x_lo = (x as u32) as u64;
    let y_lo = (y as u32) as u64;
    x.wrapping_add(y)
        .wrapping_add(2u64.wrapping_mul(x_lo.wrapping_mul(y_lo)))
}

#[inline(always)]
fn gb(a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64) {
    *a = f_blamka(*a, *b);
    *d = (*d ^ *a).rotate_right(32);
    *c = f_blamka(*c, *d);
    *b = (*b ^ *c).rotate_right(24);
    *a = f_blamka(*a, *b);
    *d = (*d ^ *a).rotate_right(16);
    *c = f_blamka(*c, *d);
    *b = (*b ^ *c).rotate_right(63);
}

#[inline]
fn blake2b_round_p(v: &mut [u64; 16]) {
    let [
        mut v0,
        mut v1,
        mut v2,
        mut v3,
        mut v4,
        mut v5,
        mut v6,
        mut v7,
        mut v8,
        mut v9,
        mut v10,
        mut v11,
        mut v12,
        mut v13,
        mut v14,
        mut v15,
    ] = *v;
    gb(&mut v0, &mut v4, &mut v8, &mut v12);
    gb(&mut v1, &mut v5, &mut v9, &mut v13);
    gb(&mut v2, &mut v6, &mut v10, &mut v14);
    gb(&mut v3, &mut v7, &mut v11, &mut v15);
    gb(&mut v0, &mut v5, &mut v10, &mut v15);
    gb(&mut v1, &mut v6, &mut v11, &mut v12);
    gb(&mut v2, &mut v7, &mut v8, &mut v13);
    gb(&mut v3, &mut v4, &mut v9, &mut v14);
    *v = [
        v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
    ];
}

#[inline(always)]
pub(super) fn get_w(arr: &[u64; BLOCK_WORDS], idx: usize) -> u64 {
    arr.get(idx).copied().unwrap_or(0)
}

#[inline(always)]
pub(super) fn set_w(arr: &mut [u64; BLOCK_WORDS], idx: usize, val: u64) {
    if let Some(slot) = arr.get_mut(idx) {
        *slot = val;
    }
}

/// RFC 9106 §3.5 圧縮関数 `G(X, Y)` を実行します。
pub(super) fn compress_g(
    x: &[u64; BLOCK_WORDS],
    y: &[u64; BLOCK_WORDS],
    out: &mut [u64; BLOCK_WORDS],
    xor_with_out: bool,
) {
    let mut r = [0u64; BLOCK_WORDS];
    for ((rd, &xw), &yw) in r.iter_mut().zip(x.iter()).zip(y.iter()) {
        *rd = xw ^ yw;
    }
    let mut z = r;

    // 8 行（各 16 u64）に P を適用
    for row in z.chunks_exact_mut(16) {
        if let Ok(arr) = <&mut [u64; 16]>::try_from(row) {
            blake2b_round_p(arr);
        }
    }

    // 8 列（16 バイトレジスタ単位 = 2 u64 ペア × 8 行）に P を適用
    for col in 0usize..8 {
        let base = col.saturating_mul(2);
        let mut v = [
            get_w(&z, base),
            get_w(&z, base.saturating_add(1)),
            get_w(&z, base.saturating_add(16)),
            get_w(&z, base.saturating_add(17)),
            get_w(&z, base.saturating_add(32)),
            get_w(&z, base.saturating_add(33)),
            get_w(&z, base.saturating_add(48)),
            get_w(&z, base.saturating_add(49)),
            get_w(&z, base.saturating_add(64)),
            get_w(&z, base.saturating_add(65)),
            get_w(&z, base.saturating_add(80)),
            get_w(&z, base.saturating_add(81)),
            get_w(&z, base.saturating_add(96)),
            get_w(&z, base.saturating_add(97)),
            get_w(&z, base.saturating_add(112)),
            get_w(&z, base.saturating_add(113)),
        ];
        blake2b_round_p(&mut v);
        let [
            v0,
            v1,
            v2,
            v3,
            v4,
            v5,
            v6,
            v7,
            v8,
            v9,
            v10,
            v11,
            v12,
            v13,
            v14,
            v15,
        ] = v;
        set_w(&mut z, base, v0);
        set_w(&mut z, base.saturating_add(1), v1);
        set_w(&mut z, base.saturating_add(16), v2);
        set_w(&mut z, base.saturating_add(17), v3);
        set_w(&mut z, base.saturating_add(32), v4);
        set_w(&mut z, base.saturating_add(33), v5);
        set_w(&mut z, base.saturating_add(48), v6);
        set_w(&mut z, base.saturating_add(49), v7);
        set_w(&mut z, base.saturating_add(64), v8);
        set_w(&mut z, base.saturating_add(65), v9);
        set_w(&mut z, base.saturating_add(80), v10);
        set_w(&mut z, base.saturating_add(81), v11);
        set_w(&mut z, base.saturating_add(96), v12);
        set_w(&mut z, base.saturating_add(97), v13);
        set_w(&mut z, base.saturating_add(112), v14);
        set_w(&mut z, base.saturating_add(113), v15);
    }

    if xor_with_out {
        for ((od, &rw), &zw) in out.iter_mut().zip(r.iter()).zip(z.iter()) {
            *od ^= rw ^ zw;
        }
    } else {
        for ((od, &rw), &zw) in out.iter_mut().zip(r.iter()).zip(z.iter()) {
            *od = rw ^ zw;
        }
    }

    zeroize_u64s(&mut r);
    zeroize_u64s(&mut z);
}

/// RFC 9106 §3.2 可変長ハッシュ `H'^X`（`out.len()` バイト出力）です。
pub(super) fn blake2b_long(input: &[u8], out: &mut [u8]) -> CryptoResult<()> {
    let out_len_u32 = u32::try_from(out.len()).map_err(|_| {
        CryptoError::new(
            CryptoErrorKind::InvalidOutputLength,
            "Argon2id の可変長ハッシュ出力長が上限を超えています",
        )
    })?;
    let len_le = out_len_u32.to_le_bytes();

    if out.len() <= 64 {
        let mut h = Blake2b::create_with_output_len(out.len())?;
        h.update(&len_le);
        h.update(input);
        return h.finalize_into(out);
    }

    let r = out.len().saturating_add(31) / 32;
    let rounds = r.saturating_sub(2);
    let mut h0 = Blake2b::new();
    h0.update(&len_le);
    h0.update(input);
    let mut v_prev = [0u8; 64];
    h0.finalize_into(&mut v_prev)?;

    if let (Some(dst), Some(src)) = (out.get_mut(..32), v_prev.get(..32)) {
        dst.copy_from_slice(src);
    }

    let mut written = 32usize;
    for _ in 1..rounds {
        let mut next = Blake2b::new();
        next.update(&v_prev);
        next.finalize_into(&mut v_prev)?;
        if let (Some(dst), Some(src)) = (
            out.get_mut(written..written.saturating_add(32)),
            v_prev.get(..32),
        ) {
            dst.copy_from_slice(src);
        }
        written = written.saturating_add(32);
    }

    let rem = out.len().saturating_sub(written);
    let mut last = Blake2b::create_with_output_len(rem)?;
    last.update(&v_prev);
    let res = if let Some(dst) = out.get_mut(written..) {
        last.finalize_into(dst)
    } else {
        Ok(())
    };
    zeroize_bytes(&mut v_prev);
    res
}

pub(super) fn compute_h0(
    params: &Argon2Params,
    output_len: usize,
    password: &[u8],
    salt: &[u8],
) -> CryptoResult<[u8; 64]> {
    let pw_len = u32::try_from(password.len()).map_err(|_| {
        CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "Argon2id のパスワード長が上限を超えています",
        )
    })?;
    let salt_len = u32::try_from(salt.len()).map_err(|_| {
        CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "Argon2id のソルト長が上限を超えています",
        )
    })?;
    let secret_len = u32::try_from(params.secret().len()).map_err(|_| {
        CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "Argon2id のシークレット長が上限を超えています",
        )
    })?;
    let ad_len = u32::try_from(params.associated_data().len()).map_err(|_| {
        CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "Argon2id の関連データ長が上限を超えています",
        )
    })?;
    let out_len_u32 = u32::try_from(output_len).map_err(|_| {
        CryptoError::new(
            CryptoErrorKind::InvalidOutputLength,
            "Argon2id の出力長が上限を超えています",
        )
    })?;

    let mut h = Blake2b::new();
    h.update(&params.p_cost().to_le_bytes());
    h.update(&out_len_u32.to_le_bytes());
    h.update(&params.m_cost_kib().to_le_bytes());
    h.update(&params.t_cost().to_le_bytes());
    h.update(&ARGON2_VERSION.to_le_bytes());
    h.update(&ARGON2_TYPE_ID.to_le_bytes());
    h.update(&pw_len.to_le_bytes());
    h.update(password);
    h.update(&salt_len.to_le_bytes());
    h.update(salt);
    h.update(&secret_len.to_le_bytes());
    h.update(params.secret());
    h.update(&ad_len.to_le_bytes());
    h.update(params.associated_data());

    let mut h0 = [0u8; 64];
    h.finalize_into(&mut h0)?;
    Ok(h0)
}

pub(super) fn next_addresses(
    zero_block: &[u64; BLOCK_WORDS],
    input_block: &mut [u64; BLOCK_WORDS],
    addr_block: &mut [u64; BLOCK_WORDS],
) {
    if let Some(counter) = input_block.get_mut(6) {
        *counter = counter.wrapping_add(1);
    }
    let mut tmp = [0u64; BLOCK_WORDS];
    compress_g(zero_block, input_block, &mut tmp, false);
    compress_g(zero_block, &tmp, addr_block, false);
    zeroize_u64s(&mut tmp);
}

pub(super) fn index_alpha(
    pass: u32,
    slice: u32,
    index: u32,
    lane_length: u32,
    segment_length: u32,
    pseudo_rand: u32,
    same_lane: bool,
) -> u32 {
    let ref_area_size = if pass == 0 {
        if slice == 0 {
            index.saturating_sub(1)
        } else if same_lane {
            slice
                .saturating_mul(segment_length)
                .saturating_add(index)
                .saturating_sub(1)
        } else {
            slice
                .saturating_mul(segment_length)
                .saturating_sub(if index == 0 { 1 } else { 0 })
        }
    } else if same_lane {
        lane_length
            .saturating_sub(segment_length)
            .saturating_add(index)
            .saturating_sub(1)
    } else {
        lane_length
            .saturating_sub(segment_length)
            .saturating_sub(if index == 0 { 1 } else { 0 })
    };

    let pr = pseudo_rand as u64;
    let rel = (pr.wrapping_mul(pr)) >> 32;
    let scaled = ((ref_area_size as u64).wrapping_mul(rel)) >> 32;
    let rel_pos = (ref_area_size as u64)
        .saturating_sub(1)
        .saturating_sub(scaled);

    let start_pos = if pass != 0 && slice != SYNC_POINTS.saturating_sub(1) {
        slice.saturating_add(1).saturating_mul(segment_length)
    } else {
        0
    };
    let combined = (start_pos as u64).wrapping_add(rel_pos);
    let lane_u64 = lane_length as u64;
    let rem = if lane_u64 > 0 {
        combined.checked_rem(lane_u64).unwrap_or(0)
    } else {
        0
    };
    rem as u32
}
