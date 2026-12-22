mod compress;
mod phc;

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use self::compress::{
    ARGON2_TYPE_ID, BLOCK_BYTES, BLOCK_WORDS, MemoryBlocks, SYNC_POINTS, blake2b_long, compress_g,
    compute_h0, get_w, index_alpha, next_addresses, set_w,
};
use crate::ct::{Zeroizing, fixed_time_eq, zeroize_bytes, zeroize_u64s};
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};

/// Argon2 バージョン番号（RFC 9106 §3.2: `v = 0x13 = 19`）です。
pub(crate) const ARGON2_VERSION: u32 = 0x13;
/// RFC 9106 並列度上限（`2^24 - 1`）です。
const MAX_PARALLELISM_SPEC: u32 = 0x00FF_FFFF;

/// OOM および CPU 枯渇 DoS を防ぐための Argon2id リソース上限設定です。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Quota {
    /// 許容する最大メモリコスト（KiB 単位・既定 `262_144` = 256 MiB）です。
    pub max_memory_kib: u32,
    /// 許容する最大反復回数（既定 `16`）です。
    pub max_time_cost: u32,
    /// 許容する最大並列度（レーン数・既定 `16`）です。
    pub max_parallelism: u32,
    /// 許容する最大出力タグ長（バイト単位・既定 `128`）です。
    pub max_output_len: usize,
}

impl Argon2Quota {
    /// 既定の上限値（メモリ 256 MiB / 反復 16 / 並列度 16 / 出力長 128 B）を生成します。
    pub const fn new() -> Self {
        Self {
            max_memory_kib: 262_144,
            max_time_cost: 16,
            max_parallelism: 16,
            max_output_len: 128,
        }
    }

    /// 最大メモリコスト（KiB）を設定します。
    pub const fn with_max_memory_kib(mut self, max_memory_kib: u32) -> Self {
        self.max_memory_kib = max_memory_kib;
        self
    }

    /// 最大反復回数を設定します。
    pub const fn with_max_time_cost(mut self, max_time_cost: u32) -> Self {
        self.max_time_cost = max_time_cost;
        self
    }

    /// 最大並列度を設定します。
    pub const fn with_max_parallelism(mut self, max_parallelism: u32) -> Self {
        self.max_parallelism = max_parallelism;
        self
    }

    /// 最大出力タグ長（バイト）を設定します。
    pub const fn with_max_output_len(mut self, max_output_len: usize) -> Self {
        self.max_output_len = max_output_len;
        self
    }

    /// メモリ確保を行う前にパラメータと出力長が上限以内かを検証します。
    pub fn check(&self, params: &Argon2Params, output_len: usize) -> CryptoResult<()> {
        if params.m_cost_kib > self.max_memory_kib {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "Argon2id のメモリコストが Argon2Quota 上限を超えています",
            ));
        }
        if params.t_cost > self.max_time_cost {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "Argon2id の反復回数が Argon2Quota 上限を超えています",
            ));
        }
        if params.p_cost > self.max_parallelism {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "Argon2id の並列度が Argon2Quota 上限を超えています",
            ));
        }
        if output_len > self.max_output_len {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidOutputLength,
                "Argon2id の出力長が Argon2Quota 上限を超えています",
            ));
        }
        Ok(())
    }
}

impl Default for Argon2Quota {
    fn default() -> Self {
        Self::new()
    }
}

/// RFC 9106 Argon2id の計算パラメータです。
#[derive(Clone)]
pub struct Argon2Params {
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    output_len: usize,
    secret: Zeroizing<Vec<u8>>,
    associated_data: Vec<u8>,
}

impl Argon2Params {
    /// 値域を検証して `Argon2Params` を生成します。
    ///
    /// - `1 <= p_cost <= 2^24 - 1`
    /// - `t_cost >= 1`
    /// - `m_cost_kib >= 8 * p_cost`
    /// - `4 <= output_len <= u32::MAX`
    pub fn create(
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
        output_len: usize,
    ) -> CryptoResult<Self> {
        if p_cost == 0 || p_cost > MAX_PARALLELISM_SPEC {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "Argon2id の並列度は 1..=16777215 である必要があります",
            ));
        }
        if t_cost == 0 {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "Argon2id の反復回数は 1 以上である必要があります",
            ));
        }
        let min_mem = p_cost.checked_mul(8).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "Argon2id のメモリコスト計算がオーバーフローしました",
            )
        })?;
        if m_cost_kib < min_mem {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "Argon2id のメモリコストは 8 * p_cost KiB 以上である必要があります",
            ));
        }
        if output_len < 4 || u32::try_from(output_len).is_err() {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidOutputLength,
                "Argon2id の出力長は 4 バイト以上である必要があります",
            ));
        }
        Ok(Self {
            m_cost_kib,
            t_cost,
            p_cost,
            output_len,
            secret: Zeroizing::new(Vec::new()),
            associated_data: Vec::new(),
        })
    }

    /// OWASP 推奨プリセット（`m = 19456 KiB`, `t = 2`, `p = 1`, 出力 32 B）を生成します。
    pub const fn owasp_recommended() -> Self {
        Self {
            m_cost_kib: 19_456,
            t_cost: 2,
            p_cost: 1,
            output_len: 32,
            secret: Zeroizing::new(Vec::new()),
            associated_data: Vec::new(),
        }
    }

    /// RFC 9106 第 2 推奨プリセット（`m = 65536 KiB`, `t = 3`, `p = 4`, 出力 32 B）を生成します。
    pub const fn rfc9106_second_recommended() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 4,
            output_len: 32,
            secret: Zeroizing::new(Vec::new()),
            associated_data: Vec::new(),
        }
    }

    /// オプションの秘密鍵（ペッパー `K`）を設定します。
    pub fn with_secret(mut self, secret: &[u8]) -> Self {
        self.secret = Zeroizing::new(secret.to_vec());
        self
    }

    /// オプションの関連データ（`X`）を設定します。
    pub fn with_associated_data(mut self, associated_data: &[u8]) -> Self {
        self.associated_data = associated_data.to_vec();
        self
    }

    /// メモリコスト（KiB）を返します。
    pub const fn m_cost_kib(&self) -> u32 {
        self.m_cost_kib
    }

    /// 反復回数を返します。
    pub const fn t_cost(&self) -> u32 {
        self.t_cost
    }

    /// 並列度（レーン数）を返します。
    pub const fn p_cost(&self) -> u32 {
        self.p_cost
    }

    /// 出力タグ長（バイト）を返します。
    pub const fn output_len(&self) -> usize {
        self.output_len
    }

    /// オプションの秘密鍵参照を返します。
    pub fn secret(&self) -> &[u8] {
        self.secret.as_slice()
    }

    /// オプションの関連データ参照を返します。
    pub fn associated_data(&self) -> &[u8] {
        self.associated_data.as_slice()
    }
}

impl PartialEq for Argon2Params {
    fn eq(&self, other: &Self) -> bool {
        self.m_cost_kib == other.m_cost_kib
            && self.t_cost == other.t_cost
            && self.p_cost == other.p_cost
            && self.output_len == other.output_len
            && fixed_time_eq(self.secret.as_slice(), other.secret.as_slice())
            && self.associated_data == other.associated_data
    }
}

impl Eq for Argon2Params {}

impl fmt::Debug for Argon2Params {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Argon2Params")
            .field("m_cost_kib", &self.m_cost_kib)
            .field("t_cost", &self.t_cost)
            .field("p_cost", &self.p_cost)
            .field("output_len", &self.output_len)
            .field("secret", &"[REDACTED]")
            .field("associated_data_len", &self.associated_data.len())
            .finish()
    }
}

/// RFC 9106 準拠の Argon2id（`v = 0x13 = 19`）パスワードハッシュ・鍵導出関数です。
pub struct Argon2id;

impl Argon2id {
    /// RFC 9106 Argon2id バージョン番号（`19`）です。
    pub const VERSION: u32 = ARGON2_VERSION;

    /// 既定の `Argon2Quota` を適用して鍵を `Vec<u8>` で導出します。
    pub fn derive_key(
        password: &[u8],
        salt: &[u8],
        params: &Argon2Params,
    ) -> CryptoResult<Zeroizing<Vec<u8>>> {
        Self::derive_key_with_quota(password, salt, params, &Argon2Quota::default())
    }

    /// 指定した `Argon2Quota` をヒープ確保前に適用して鍵を `Vec<u8>` で導出します。
    pub fn derive_key_with_quota(
        password: &[u8],
        salt: &[u8],
        params: &Argon2Params,
        quota: &Argon2Quota,
    ) -> CryptoResult<Zeroizing<Vec<u8>>> {
        quota.check(params, params.output_len)?;
        let mut out = Zeroizing::new(vec![0u8; params.output_len]);
        Self::derive_key_into_with_quota(password, salt, params, quota, out.as_mut_slice())?;
        Ok(out)
    }

    /// 既定の `Argon2Quota` を適用して導出鍵を `out` へ書き込みます。
    pub fn derive_key_into(
        password: &[u8],
        salt: &[u8],
        params: &Argon2Params,
        out: &mut [u8],
    ) -> CryptoResult<()> {
        Self::derive_key_into_with_quota(password, salt, params, &Argon2Quota::default(), out)
    }

    /// 指定した `Argon2Quota` をヒープ確保前に適用して導出鍵を `out` へ書き込みます。
    pub fn derive_key_into_with_quota(
        password: &[u8],
        salt: &[u8],
        params: &Argon2Params,
        quota: &Argon2Quota,
        out: &mut [u8],
    ) -> CryptoResult<()> {
        if out.len() < 4 || u32::try_from(out.len()).is_err() {
            zeroize_bytes(out);
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidOutputLength,
                "Argon2id の出力長は 4 バイト以上である必要があります",
            ));
        }
        if let Err(err) = quota.check(params, out.len()) {
            zeroize_bytes(out);
            return Err(err);
        }
        if salt.len() < 8 {
            zeroize_bytes(out);
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "Argon2id のソルト長は 8 バイト以上である必要があります",
            ));
        }

        let sync_lanes = params.p_cost.checked_mul(SYNC_POINTS).ok_or_else(|| {
            zeroize_bytes(out);
            CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "Argon2id のレーン分割計算がオーバーフローしました",
            )
        })?;
        let segment_length = params.m_cost_kib.checked_div(sync_lanes).unwrap_or(0);
        if segment_length < 2 {
            zeroize_bytes(out);
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "Argon2id のメモリコストが並列度に対して不足しています",
            ));
        }
        let lane_length = segment_length.checked_mul(SYNC_POINTS).ok_or_else(|| {
            zeroize_bytes(out);
            CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "Argon2id のレーン長計算がオーバーフローしました",
            )
        })?;
        let total_blocks = (lane_length as usize)
            .checked_mul(params.p_cost as usize)
            .ok_or_else(|| {
                zeroize_bytes(out);
                CryptoError::new(
                    CryptoErrorKind::InvalidParameter,
                    "Argon2id の総ブロック数計算がオーバーフローしました",
                )
            })?;

        let mut h0 = match compute_h0(params, out.len(), password, salt) {
            Ok(v) => v,
            Err(e) => {
                zeroize_bytes(out);
                return Err(e);
            }
        };

        let mut memory = match MemoryBlocks::create(total_blocks, lane_length as usize) {
            Ok(m) => m,
            Err(e) => {
                zeroize_bytes(&mut h0);
                zeroize_bytes(out);
                return Err(e);
            }
        };

        // 各レーンの先頭 2 ブロックを H'^1024 で初期化
        let mut seed_in = [0u8; 72];
        if let Some(dst) = seed_in.get_mut(..64) {
            dst.copy_from_slice(&h0);
        }
        zeroize_bytes(&mut h0);
        let mut block_bytes = [0u8; BLOCK_BYTES];

        for lane in 0..params.p_cost {
            if let Some(dst) = seed_in.get_mut(68..72) {
                dst.copy_from_slice(&lane.to_le_bytes());
            }
            for col in 0u32..2 {
                if let Some(dst) = seed_in.get_mut(64..68) {
                    dst.copy_from_slice(&col.to_le_bytes());
                }
                if let Err(e) = blake2b_long(&seed_in, &mut block_bytes) {
                    zeroize_bytes(&mut seed_in);
                    zeroize_bytes(&mut block_bytes);
                    zeroize_bytes(out);
                    return Err(e);
                }
                if let Some(dst_block) = memory.block_mut(lane as usize, col as usize) {
                    for (slot, chunk) in dst_block.iter_mut().zip(block_bytes.chunks_exact(8)) {
                        if let Ok(b) = <[u8; 8]>::try_from(chunk) {
                            *slot = u64::from_le_bytes(b);
                        }
                    }
                }
            }
        }
        zeroize_bytes(&mut seed_in);
        zeroize_bytes(&mut block_bytes);

        let zero_block = [0u64; BLOCK_WORDS];
        let mut input_block = [0u64; BLOCK_WORDS];
        let mut addr_block = [0u64; BLOCK_WORDS];
        let mut prev_block = [0u64; BLOCK_WORDS];
        let mut ref_block = [0u64; BLOCK_WORDS];
        let mut curr_block = [0u64; BLOCK_WORDS];

        for pass in 0..params.t_cost {
            for slice in 0..SYNC_POINTS {
                let data_independent = pass == 0 && slice < 2;
                let start_index = if pass == 0 && slice == 0 { 2u32 } else { 0u32 };

                for lane in 0..params.p_cost {
                    if data_independent {
                        input_block.fill(0);
                        set_w(&mut input_block, 0, pass as u64);
                        set_w(&mut input_block, 1, lane as u64);
                        set_w(&mut input_block, 2, slice as u64);
                        set_w(&mut input_block, 3, total_blocks as u64);
                        set_w(&mut input_block, 4, params.t_cost as u64);
                        set_w(&mut input_block, 5, ARGON2_TYPE_ID as u64);
                    }

                    for index in start_index..segment_length {
                        let curr_offset =
                            slice.saturating_mul(segment_length).saturating_add(index);
                        let prev_offset = if curr_offset == 0 {
                            lane_length.saturating_sub(1)
                        } else {
                            curr_offset.saturating_sub(1)
                        };
                        memory.read_block(lane as usize, prev_offset as usize, &mut prev_block);

                        let pseudo_rand = if data_independent {
                            if index.checked_rem(128) == Some(0)
                                || (pass == 0 && slice == 0 && index == 2)
                            {
                                next_addresses(&zero_block, &mut input_block, &mut addr_block);
                            }
                            let addr_idx = index.checked_rem(128).unwrap_or(0) as usize;
                            get_w(&addr_block, addr_idx)
                        } else {
                            get_w(&prev_block, 0)
                        };

                        let j1 = pseudo_rand as u32;
                        let j2 = (pseudo_rand >> 32) as u32;
                        let ref_lane = if pass == 0 && slice == 0 {
                            lane
                        } else {
                            j2.checked_rem(params.p_cost).unwrap_or(0)
                        };
                        let ref_index = index_alpha(
                            pass,
                            slice,
                            index,
                            lane_length,
                            segment_length,
                            j1,
                            ref_lane == lane,
                        );
                        memory.read_block(ref_lane as usize, ref_index as usize, &mut ref_block);

                        if pass > 0 {
                            memory.read_block(lane as usize, curr_offset as usize, &mut curr_block);
                            compress_g(&prev_block, &ref_block, &mut curr_block, true);
                        } else {
                            compress_g(&prev_block, &ref_block, &mut curr_block, false);
                        }
                        if let Some(dst_block) =
                            memory.block_mut(lane as usize, curr_offset as usize)
                        {
                            dst_block.copy_from_slice(&curr_block);
                        }
                    }
                }
            }
        }

        zeroize_u64s(&mut input_block);
        zeroize_u64s(&mut addr_block);
        zeroize_u64s(&mut prev_block);
        zeroize_u64s(&mut ref_block);

        // 全レーンの最終ブロックを XOR して H'^output_len へ通す
        let last_col = lane_length.saturating_sub(1) as usize;
        memory.read_block(0, last_col, &mut curr_block);
        for lane in 1..params.p_cost {
            memory.read_block(lane as usize, last_col, &mut ref_block);
            for (dst, &src) in curr_block.iter_mut().zip(ref_block.iter()) {
                *dst ^= src;
            }
        }
        zeroize_u64s(&mut ref_block);

        let mut final_bytes = [0u8; BLOCK_BYTES];
        for (dst, &w) in final_bytes.chunks_exact_mut(8).zip(curr_block.iter()) {
            dst.copy_from_slice(&w.to_le_bytes());
        }
        zeroize_u64s(&mut curr_block);

        let res = blake2b_long(&final_bytes, out);
        zeroize_bytes(&mut final_bytes);
        if res.is_err() {
            zeroize_bytes(out);
        }
        res
    }
}
