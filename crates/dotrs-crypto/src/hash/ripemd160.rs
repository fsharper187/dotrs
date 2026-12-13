use core::fmt;

use crate::ct::{zeroize_bytes, zeroize_u32s};
use crate::hash::{pad_block64, update_block64};

const H_RIPEMD160_INIT: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

const KL: [u32; 5] = [
    0x0000_0000,
    0x5a82_7999,
    0x6ed9_eba1,
    0x8f1b_bcdc,
    0xa953_fd4e,
];

const KR: [u32; 5] = [
    0x50a2_8be6,
    0x5c4d_d124,
    0x6d70_3ef3,
    0x7a6d_76e9,
    0x0000_0000,
];

const RL: [usize; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, //
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8, //
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, //
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2, //
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];

const RR: [usize; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, //
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2, //
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, //
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14, //
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];

const SL: [u32; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, //
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12, //
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, //
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, //
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];

const SR: [u32; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, //
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11, //
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, //
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8, //
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];

#[inline]
const fn round_fn(round: usize, x: u32, y: u32, z: u32) -> u32 {
    match round {
        0 => x ^ y ^ z,
        1 => (x & y) | ((!x) & z),
        2 => (x | (!y)) ^ z,
        3 => (x & z) | (y & (!z)),
        _ => x ^ (y | (!z)),
    }
}

fn compress_ripemd160(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut x = [0u32; 16];
    for (chunk, slot) in block.chunks_exact(4).zip(x.iter_mut()) {
        if let Ok(bytes) = <[u8; 4]>::try_from(chunk) {
            *slot = u32::from_le_bytes(bytes);
        }
    }

    let [mut al, mut bl, mut cl, mut dl, mut el] = *state;
    let [mut ar, mut br, mut cr, mut dr, mut er] = *state;

    for j in 0..80 {
        let round = j / 16;

        let rl = RL.get(j).copied().unwrap_or(0);
        let sl = SL.get(j).copied().unwrap_or(0);
        let kl = KL.get(round).copied().unwrap_or(0);
        let xl = x.get(rl).copied().unwrap_or(0);
        let fl = round_fn(round, bl, cl, dl);
        let tl = al
            .wrapping_add(fl)
            .wrapping_add(xl)
            .wrapping_add(kl)
            .rotate_left(sl)
            .wrapping_add(el);
        al = el;
        el = dl;
        dl = cl.rotate_left(10);
        cl = bl;
        bl = tl;

        let r_round = 4usize.saturating_sub(round);
        let rr = RR.get(j).copied().unwrap_or(0);
        let sr = SR.get(j).copied().unwrap_or(0);
        let kr = KR.get(round).copied().unwrap_or(0);
        let xr = x.get(rr).copied().unwrap_or(0);
        let fr = round_fn(r_round, br, cr, dr);
        let tr = ar
            .wrapping_add(fr)
            .wrapping_add(xr)
            .wrapping_add(kr)
            .rotate_left(sr)
            .wrapping_add(er);
        ar = er;
        er = dr;
        dr = cr.rotate_left(10);
        cr = br;
        br = tr;
    }

    let [h0, h1, h2, h3, h4] = *state;
    let next_h0 = h1.wrapping_add(cl).wrapping_add(dr);
    let next_h1 = h2.wrapping_add(dl).wrapping_add(er);
    let next_h2 = h3.wrapping_add(el).wrapping_add(ar);
    let next_h3 = h4.wrapping_add(al).wrapping_add(br);
    let next_h4 = h0.wrapping_add(bl).wrapping_add(cr);
    *state = [next_h0, next_h1, next_h2, next_h3, next_h4];

    zeroize_u32s(&mut x);
}

/// ISO/IEC 10118-3 準拠の RIPEMD-160 暗号学的ハッシュ計算機です。
#[derive(Clone)]
pub struct Ripemd160 {
    state: [u32; 5],
    buffer: [u8; 64],
    buffer_len: usize,
    total_bytes: u64,
}

impl Ripemd160 {
    /// ブロックサイズ（バイト単位）です。
    pub const BLOCK_SIZE: usize = 64;
    /// ダイジェスト出力サイズ（バイト単位）です。
    pub const OUTPUT_SIZE: usize = 20;

    /// 初期状態の `Ripemd160` インスタンスを生成します。
    pub const fn new() -> Self {
        Self {
            state: H_RIPEMD160_INIT,
            buffer: [0u8; 64],
            buffer_len: 0,
            total_bytes: 0,
        }
    }

    /// 入力バイト列を追加してハッシュ状態を更新します。
    pub fn update(&mut self, data: &[u8]) {
        update_block64(
            &mut self.state,
            &mut self.buffer,
            &mut self.buffer_len,
            &mut self.total_bytes,
            data,
            compress_ripemd160,
        );
    }

    /// 計算を確定して 20 バイトのダイジェストを返します（完了時に内部状態は消去されます）。
    pub fn finalize(mut self) -> [u8; Self::OUTPUT_SIZE] {
        self.finalize_reset()
    }

    /// 計算を確定して 20 バイトのダイジェストを返し、インスタンスを初期状態へリセットします。
    pub fn finalize_reset(&mut self) -> [u8; Self::OUTPUT_SIZE] {
        let bit_len = self.total_bytes.wrapping_mul(8).to_le_bytes();
        pad_block64(
            &mut self.state,
            &mut self.buffer,
            &mut self.buffer_len,
            bit_len,
            compress_ripemd160,
        );
        let mut out = [0u8; Self::OUTPUT_SIZE];
        for (dst, &word) in out.chunks_exact_mut(4).zip(self.state.iter()) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        self.reset();
        out
    }

    /// 内部状態とバッファを安全にゼロ消去したうえで初期状態へ戻します。
    pub fn reset(&mut self) {
        zeroize_u32s(&mut self.state);
        self.state = H_RIPEMD160_INIT;
        zeroize_bytes(&mut self.buffer);
        self.buffer_len = 0;
        self.total_bytes = 0;
    }

    /// 入力バイト列の RIPEMD-160 ダイジェストをワンショットで計算します。
    pub fn hash(data: &[u8]) -> [u8; Self::OUTPUT_SIZE] {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }
}

impl Default for Ripemd160 {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Ripemd160 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ripemd160([REDACTED])")
    }
}

impl Drop for Ripemd160 {
    fn drop(&mut self) {
        zeroize_u32s(&mut self.state);
        zeroize_bytes(&mut self.buffer);
        self.buffer_len = 0;
        self.total_bytes = 0;
    }
}
