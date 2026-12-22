use crate::ct::zeroize_u32s;

const RCON_128: [u32; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
const RCON_192: [u32; 8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];
const RCON_256_MAIN: [u32; 6] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20];

/// 定数時間ビットスライス表現で保持する AES ラウンド鍵列です。
#[derive(Clone)]
pub(crate) struct AesRoundKeys<const N: usize> {
    rk: [[u32; 8]; N],
}

impl<const N: usize> AesRoundKeys<N> {
    #[inline]
    pub(crate) fn as_slice(&self) -> &[[u32; 8]] {
        &self.rk
    }

    #[inline]
    pub(crate) fn encrypt_block(&self, block: &mut [u8; 16]) {
        encrypt_block_raw(&self.rk, block);
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn encrypt_two_blocks(&self, b0: &mut [u8; 16], b1: &mut [u8; 16]) {
        encrypt_two_blocks_raw(&self.rk, b0, b1);
    }

    #[inline]
    pub(crate) fn decrypt_block(&self, block: &mut [u8; 16]) {
        decrypt_block_raw(&self.rk, block);
    }

    #[inline]
    pub(crate) fn decrypt_two_blocks(&self, b0: &mut [u8; 16], b1: &mut [u8; 16]) {
        decrypt_two_blocks_raw(&self.rk, b0, b1);
    }

    pub(crate) fn zeroize(&mut self) {
        for slot in &mut self.rk {
            zeroize_u32s(slot);
        }
    }
}

impl<const N: usize> Drop for AesRoundKeys<N> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[inline(always)]
fn swap_move(a: &mut u32, b: &mut u32, mask_lo: u32, mask_hi: u32, shift: u32) {
    let na = (*a & mask_lo) | ((*b << shift) & mask_hi);
    let nb = ((*a >> shift) & mask_lo) | (*b & mask_hi);
    *a = na;
    *b = nb;
}

/// 自己逆元の 8×8 ビット直交変換により 2 ブロック分の状態と 8 ビットプレーンを相互変換します。
#[inline]
fn ortho(q: &mut [u32; 8]) {
    let [
        mut q0,
        mut q1,
        mut q2,
        mut q3,
        mut q4,
        mut q5,
        mut q6,
        mut q7,
    ] = *q;

    swap_move(&mut q0, &mut q1, 0x5555_5555, 0xAAAA_AAAA, 1);
    swap_move(&mut q2, &mut q3, 0x5555_5555, 0xAAAA_AAAA, 1);
    swap_move(&mut q4, &mut q5, 0x5555_5555, 0xAAAA_AAAA, 1);
    swap_move(&mut q6, &mut q7, 0x5555_5555, 0xAAAA_AAAA, 1);

    swap_move(&mut q0, &mut q2, 0x3333_3333, 0xCCCC_CCCC, 2);
    swap_move(&mut q1, &mut q3, 0x3333_3333, 0xCCCC_CCCC, 2);
    swap_move(&mut q4, &mut q6, 0x3333_3333, 0xCCCC_CCCC, 2);
    swap_move(&mut q5, &mut q7, 0x3333_3333, 0xCCCC_CCCC, 2);

    swap_move(&mut q0, &mut q4, 0x0F0F_0F0F, 0xF0F0_F0F0, 4);
    swap_move(&mut q1, &mut q5, 0x0F0F_0F0F, 0xF0F0_F0F0, 4);
    swap_move(&mut q2, &mut q6, 0x0F0F_0F0F, 0xF0F0_F0F0, 4);
    swap_move(&mut q3, &mut q7, 0x0F0F_0F0F, 0xF0F0_F0F0, 4);

    *q = [q0, q1, q2, q3, q4, q5, q6, q7];
}

#[inline(always)]
fn gf2p2_mul(a1: u32, a0: u32, b1: u32, b0: u32) -> (u32, u32) {
    let p = (a1 ^ a0) & (b1 ^ b0);
    (p ^ (a1 & b1), p ^ (a0 & b0))
}

#[inline(always)]
fn gf2p2_scale_n(a1: u32, a0: u32) -> (u32, u32) {
    (a1 ^ a0, a1)
}

#[inline(always)]
fn gf2p4_mul(a: (u32, u32, u32, u32), b: (u32, u32, u32, u32)) -> (u32, u32, u32, u32) {
    let (a3, a2, a1, a0) = a;
    let (b3, b2, b1, b0) = b;
    let (hi1, hi0) = gf2p2_mul(a3, a2, b3, b2);
    let (lo1, lo0) = gf2p2_mul(a1, a0, b1, b0);
    let (s1, s0) = gf2p2_mul(a3 ^ a1, a2 ^ a0, b3 ^ b1, b2 ^ b0);
    let (p1, p0) = gf2p2_scale_n(s1, s0);
    (hi1 ^ p1, hi0 ^ p0, lo1 ^ p1, lo0 ^ p0)
}

#[inline(always)]
fn gf2p4_inv(a: (u32, u32, u32, u32)) -> (u32, u32, u32, u32) {
    let (a3, a2, a1, a0) = a;
    let (m1, m0) = gf2p2_mul(a3, a2, a1, a0);
    let s1 = a3 ^ a1;
    let s0 = a2 ^ a0;
    let d1 = m1 ^ (s0 ^ s1);
    let d0 = m0 ^ s0;
    let (r3, r2) = gf2p2_mul(a1, a0, d0, d1);
    let (r1, r0) = gf2p2_mul(a3, a2, d0, d1);
    (r3, r2, r1, r0)
}

/// テーブル参照ゼロの純粋ブールゲート回路により 32 バイト同時並列で AES S-Box を計算します。
#[inline]
fn bitslice_sbox(q: &mut [u32; 8]) {
    let [q0, q1, q2, q3, q4, q5, q6, q7] = *q;

    let t0 = q1 ^ q0;
    let t1 = q5 ^ q4;
    let h3 = t1 ^ t0;
    let l0 = h3 ^ q3;
    let t2 = q3 ^ q2;
    let h1 = t2 ^ t0;
    let h0 = q6 ^ q2 ^ t0;
    let h2 = q6 ^ q5 ^ t2 ^ q0;
    let l2 = h2 ^ q1;
    let l1 = l2 ^ q4;
    let l3 = q7 ^ q4 ^ t2 ^ q0;

    let s3 = h3 ^ l3;
    let s2 = h2 ^ l2;
    let s1 = h1 ^ l1;
    let s0 = h0 ^ l0;
    let sq3 = s2 ^ s1 ^ s0;
    let sq2 = s3 ^ s0;
    let sq1 = s2;
    let sq0 = s3;

    let (m3, m2, m1, m0) = gf2p4_mul((h3, h2, h1, h0), (l3, l2, l1, l0));
    let theta_inv = gf2p4_inv((m3 ^ sq3, m2 ^ sq2, m1 ^ sq1, m0 ^ sq0));
    let (gh3, gh2, gh1, gh0) = gf2p4_mul((l3, l2, l1, l0), theta_inv);
    let (gl3, gl2, gl1, gl0) = gf2p4_mul((h3, h2, h1, h0), theta_inv);

    let ta = gh1 ^ gh0;
    let tb = gh3 ^ ta;
    let v6 = tb ^ gl0;
    let v2 = tb ^ gl1;
    let v4 = gl2 ^ gl1;
    let v3 = gh3 ^ gl0;
    let v1 = gh2 ^ gl2;
    let v5 = v3 ^ gh0 ^ gl2;
    let v0 = v1 ^ gh0 ^ gl1 ^ gl0;
    let v7 = gh2 ^ gh1 ^ gl3 ^ gl1;

    let q01 = v0 ^ v1;
    let q23 = v2 ^ v3;
    let q45 = v4 ^ v5;
    let q67 = v6 ^ v7;

    *q = [
        !(v0 ^ q45 ^ q67),
        !(q01 ^ v5 ^ q67),
        v2 ^ q67 ^ q01,
        q23 ^ v7 ^ q01,
        v4 ^ q01 ^ q23,
        !(q45 ^ v1 ^ q23),
        !(v6 ^ q23 ^ q45),
        q67 ^ v3 ^ q45,
    ];
}

/// AES 逆アフィン変換（`A^{-1}(y)`）を定数時間ビットスライス上で適用します。
#[inline]
fn inv_affine(q: &mut [u32; 8]) {
    let [q0, q1, q2, q3, q4, q5, q6, q7] = *q;
    *q = [
        !(q2 ^ q5 ^ q7),
        q3 ^ q6 ^ q0,
        !(q4 ^ q7 ^ q1),
        q5 ^ q0 ^ q2,
        q6 ^ q1 ^ q3,
        q7 ^ q2 ^ q4,
        q0 ^ q3 ^ q5,
        q1 ^ q4 ^ q6,
    ];
}

/// テーブル参照ゼロの定数時間ビットスライス逆 AES S-Box を適用します。
///
/// 恒等式 `S^{-1}(y) = A^{-1}(S(A^{-1}(y)))` により順方向回路をそのまま再利用します。
#[inline]
fn bitslice_inv_sbox(q: &mut [u32; 8]) {
    inv_affine(q);
    bitslice_sbox(q);
    inv_affine(q);
}

#[inline(always)]
fn shift_rows_plane(w: u32) -> u32 {
    (w & 0x0000_00FF)
        | ((w & 0x0000_FC00) >> 2)
        | ((w & 0x0000_0300) << 6)
        | ((w & 0x00F0_0000) >> 4)
        | ((w & 0x000F_0000) << 4)
        | ((w & 0xC000_0000) >> 6)
        | ((w & 0x3F00_0000) << 2)
}

#[inline(always)]
fn inv_shift_rows_plane(w: u32) -> u32 {
    (w & 0x0000_00FF)
        | ((w & 0x0000_3F00) << 2)
        | ((w & 0x0000_C000) >> 6)
        | ((w & 0x00F0_0000) >> 4)
        | ((w & 0x000F_0000) << 4)
        | ((w & 0xFC00_0000) >> 2)
        | ((w & 0x0300_0000) << 6)
}

#[inline]
fn shift_rows(q: &mut [u32; 8]) {
    let [q0, q1, q2, q3, q4, q5, q6, q7] = *q;
    *q = [
        shift_rows_plane(q0),
        shift_rows_plane(q1),
        shift_rows_plane(q2),
        shift_rows_plane(q3),
        shift_rows_plane(q4),
        shift_rows_plane(q5),
        shift_rows_plane(q6),
        shift_rows_plane(q7),
    ];
}

#[inline]
fn inv_shift_rows(q: &mut [u32; 8]) {
    let [q0, q1, q2, q3, q4, q5, q6, q7] = *q;
    *q = [
        inv_shift_rows_plane(q0),
        inv_shift_rows_plane(q1),
        inv_shift_rows_plane(q2),
        inv_shift_rows_plane(q3),
        inv_shift_rows_plane(q4),
        inv_shift_rows_plane(q5),
        inv_shift_rows_plane(q6),
        inv_shift_rows_plane(q7),
    ];
}

#[inline(always)]
fn xtime_bitslice(q: [u32; 8]) -> [u32; 8] {
    let [q0, q1, q2, q3, q4, q5, q6, q7] = q;
    [q7, q0 ^ q7, q1, q2 ^ q7, q3 ^ q7, q4, q5, q6]
}

#[inline]
fn inv_mix_columns(q: &mut [u32; 8]) {
    let [q0, q1, q2, q3, q4, q5, q6, q7] = *q;
    let d = [
        q0 ^ q0.rotate_right(16),
        q1 ^ q1.rotate_right(16),
        q2 ^ q2.rotate_right(16),
        q3 ^ q3.rotate_right(16),
        q4 ^ q4.rotate_right(16),
        q5 ^ q5.rotate_right(16),
        q6 ^ q6.rotate_right(16),
        q7 ^ q7.rotate_right(16),
    ];
    let [x0, x1, x2, x3, x4, x5, x6, x7] = xtime_bitslice(xtime_bitslice(d));
    *q = [
        q0 ^ x0,
        q1 ^ x1,
        q2 ^ x2,
        q3 ^ x3,
        q4 ^ x4,
        q5 ^ x5,
        q6 ^ x6,
        q7 ^ x7,
    ];
    mix_columns(q);
}

#[inline(always)]
fn mix_row_plane(qi: u32, xtime_bi: u32) -> u32 {
    xtime_bi ^ qi.rotate_right(8) ^ qi.rotate_right(16) ^ qi.rotate_right(24)
}

#[inline]
fn mix_columns(q: &mut [u32; 8]) {
    let [q0, q1, q2, q3, q4, q5, q6, q7] = *q;
    let b0 = q0 ^ q0.rotate_right(8);
    let b1 = q1 ^ q1.rotate_right(8);
    let b2 = q2 ^ q2.rotate_right(8);
    let b3 = q3 ^ q3.rotate_right(8);
    let b4 = q4 ^ q4.rotate_right(8);
    let b5 = q5 ^ q5.rotate_right(8);
    let b6 = q6 ^ q6.rotate_right(8);
    let b7 = q7 ^ q7.rotate_right(8);

    *q = [
        mix_row_plane(q0, b7),
        mix_row_plane(q1, b0 ^ b7),
        mix_row_plane(q2, b1),
        mix_row_plane(q3, b2 ^ b7),
        mix_row_plane(q4, b3 ^ b7),
        mix_row_plane(q5, b4),
        mix_row_plane(q6, b5),
        mix_row_plane(q7, b6),
    ];
}

#[inline]
fn add_round_key(q: &mut [u32; 8], rk: &[u32; 8]) {
    let [q0, q1, q2, q3, q4, q5, q6, q7] = *q;
    let [k0, k1, k2, k3, k4, k5, k6, k7] = *rk;
    *q = [
        q0 ^ k0,
        q1 ^ k1,
        q2 ^ k2,
        q3 ^ k3,
        q4 ^ k4,
        q5 ^ k5,
        q6 ^ k6,
        q7 ^ k7,
    ];
}

#[inline]
fn decode_block_le(block: &[u8; 16]) -> [u32; 4] {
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
    ] = block;
    [
        u32::from_le_bytes([b0, b1, b2, b3]),
        u32::from_le_bytes([b4, b5, b6, b7]),
        u32::from_le_bytes([b8, b9, b10, b11]),
        u32::from_le_bytes([b12, b13, b14, b15]),
    ]
}

#[inline]
fn encode_block_le(words: &[u32; 4], out: &mut [u8; 16]) {
    for (dst, &w) in out.chunks_exact_mut(4).zip(words.iter()) {
        dst.copy_from_slice(&w.to_le_bytes());
    }
}

fn sub_word(w: u32) -> u32 {
    let mut q = [w, 0, 0, 0, 0, 0, 0, 0];
    ortho(&mut q);
    bitslice_sbox(&mut q);
    ortho(&mut q);
    let [res, ..] = q;
    zeroize_u32s(&mut q);
    res
}

fn pack_round_key(w0: u32, w1: u32, w2: u32, w3: u32) -> [u32; 8] {
    let mut q = [w0, w0, w1, w1, w2, w2, w3, w3];
    ortho(&mut q);
    q
}

/// AES-128 鍵（16 バイト）から定数時間ビットスライス用の 11 ラウンド鍵を展開します。
pub(crate) fn expand_key_128(key: &[u8; 16]) -> AesRoundKeys<11> {
    let mut raw = decode_block_le(key);
    let [mut w0, mut w1, mut w2, mut w3] = raw;
    zeroize_u32s(&mut raw);

    let mut rk = [[0u32; 8]; 11];
    let mut iter = rk.iter_mut();
    if let Some(first) = iter.next() {
        *first = pack_round_key(w0, w1, w2, w3);
    }

    for (slot, &rcon) in iter.zip(RCON_128.iter()) {
        w0 ^= sub_word(w3.rotate_right(8)) ^ rcon;
        w1 ^= w0;
        w2 ^= w1;
        w3 ^= w2;
        *slot = pack_round_key(w0, w1, w2, w3);
    }

    let mut tmp = [w0, w1, w2, w3];
    zeroize_u32s(&mut tmp);
    AesRoundKeys { rk }
}

/// AES-192 鍵（24 バイト）から定数時間ビットスライス用の 13 ラウンド鍵を展開します。
pub(crate) fn expand_key_192(key: &[u8; 24]) -> AesRoundKeys<13> {
    let mut words = [0u32; 52];
    let mut seed = [0u32; 6];
    for (chunk, slot) in key.chunks_exact(4).zip(seed.iter_mut()) {
        if let Ok(bytes) = <&[u8; 4]>::try_from(chunk) {
            *slot = u32::from_le_bytes(*bytes);
        }
    }
    let [mut w0, mut w1, mut w2, mut w3, mut w4, mut w5] = seed;
    zeroize_u32s(&mut seed);

    let mut pos = 0usize;
    let initial = [w0, w1, w2, w3, w4, w5];
    if let Some(dst) = words.get_mut(..6) {
        dst.copy_from_slice(&initial);
    }
    pos = pos.saturating_add(6);

    for &rcon in RCON_192.iter() {
        w0 ^= sub_word(w5.rotate_right(8)) ^ rcon;
        w1 ^= w0;
        w2 ^= w1;
        w3 ^= w2;
        w4 ^= w3;
        w5 ^= w4;
        for &w in &[w0, w1, w2, w3, w4, w5] {
            if let Some(slot) = words.get_mut(pos) {
                *slot = w;
                pos = pos.saturating_add(1);
            }
        }
    }

    let mut rk = [[0u32; 8]; 13];
    for (rk_slot, chunk) in rk.iter_mut().zip(words.chunks_exact(4)) {
        if let &[k0, k1, k2, k3] = chunk {
            *rk_slot = pack_round_key(k0, k1, k2, k3);
        }
    }

    let mut tmp = [w0, w1, w2, w3, w4, w5];
    zeroize_u32s(&mut tmp);
    zeroize_u32s(&mut words);
    AesRoundKeys { rk }
}

/// AES-256 鍵（32 バイト）から定数時間ビットスライス用の 15 ラウンド鍵を展開します。
pub(crate) fn expand_key_256(key: &[u8; 32]) -> AesRoundKeys<15> {
    let mut raw = [0u32; 8];
    for (chunk, slot) in key.chunks_exact(4).zip(raw.iter_mut()) {
        if let Ok(bytes) = <&[u8; 4]>::try_from(chunk) {
            *slot = u32::from_le_bytes(*bytes);
        }
    }
    let [
        mut w0,
        mut w1,
        mut w2,
        mut w3,
        mut w4,
        mut w5,
        mut w6,
        mut w7,
    ] = raw;
    zeroize_u32s(&mut raw);

    let mut rk = [[0u32; 8]; 15];
    let mut iter = rk.iter_mut();
    if let Some(rk0) = iter.next() {
        *rk0 = pack_round_key(w0, w1, w2, w3);
    }
    if let Some(rk1) = iter.next() {
        *rk1 = pack_round_key(w4, w5, w6, w7);
    }

    for &rcon in RCON_256_MAIN.iter() {
        w0 ^= sub_word(w7.rotate_right(8)) ^ rcon;
        w1 ^= w0;
        w2 ^= w1;
        w3 ^= w2;
        if let Some(slot) = iter.next() {
            *slot = pack_round_key(w0, w1, w2, w3);
        }

        w4 ^= sub_word(w3);
        w5 ^= w4;
        w6 ^= w5;
        w7 ^= w6;
        if let Some(slot) = iter.next() {
            *slot = pack_round_key(w4, w5, w6, w7);
        }
    }

    w0 ^= sub_word(w7.rotate_right(8)) ^ 0x40;
    w1 ^= w0;
    w2 ^= w1;
    w3 ^= w2;
    if let Some(last) = iter.next() {
        *last = pack_round_key(w0, w1, w2, w3);
    }

    let mut tmp = [w0, w1, w2, w3, w4, w5, w6, w7];
    zeroize_u32s(&mut tmp);
    AesRoundKeys { rk }
}

fn encrypt_q_rounds(rk: &[[u32; 8]], q: &mut [u32; 8]) {
    let Some((first_rk, rest)) = rk.split_first() else {
        return;
    };
    let Some((last_rk, mid_rks)) = rest.split_last() else {
        return;
    };

    add_round_key(q, first_rk);
    for round_key in mid_rks {
        bitslice_sbox(q);
        shift_rows(q);
        mix_columns(q);
        add_round_key(q, round_key);
    }
    bitslice_sbox(q);
    shift_rows(q);
    add_round_key(q, last_rk);
}

/// 単一 16 バイトブロックを定数時間ビットスライス AES でインプレース暗号化します。
pub(crate) fn encrypt_block_raw(rk: &[[u32; 8]], block: &mut [u8; 16]) {
    let mut u = decode_block_le(block);
    let [u0, u1, u2, u3] = u;
    let mut q = [u0, 0, u1, 0, u2, 0, u3, 0];
    ortho(&mut q);
    encrypt_q_rounds(rk, &mut q);
    ortho(&mut q);

    let [o0, _, o1, _, o2, _, o3, _] = q;
    let mut out_words = [o0, o1, o2, o3];
    encode_block_le(&out_words, block);

    zeroize_u32s(&mut u);
    zeroize_u32s(&mut q);
    zeroize_u32s(&mut out_words);
}

/// 2 つの 16 バイトブロックを定数時間ビットスライス AES で同時並列暗号化します。
pub(crate) fn encrypt_two_blocks_raw(rk: &[[u32; 8]], b0: &mut [u8; 16], b1: &mut [u8; 16]) {
    let mut u = decode_block_le(b0);
    let mut v = decode_block_le(b1);
    let [u0, u1, u2, u3] = u;
    let [v0, v1, v2, v3] = v;
    let mut q = [u0, v0, u1, v1, u2, v2, u3, v3];
    ortho(&mut q);
    encrypt_q_rounds(rk, &mut q);
    ortho(&mut q);

    let [o0, p0, o1, p1, o2, p2, o3, p3] = q;
    let mut out0 = [o0, o1, o2, o3];
    let mut out1 = [p0, p1, p2, p3];
    encode_block_le(&out0, b0);
    encode_block_le(&out1, b1);

    zeroize_u32s(&mut u);
    zeroize_u32s(&mut v);
    zeroize_u32s(&mut q);
    zeroize_u32s(&mut out0);
    zeroize_u32s(&mut out1);
}

fn decrypt_q_rounds(rk: &[[u32; 8]], q: &mut [u32; 8]) {
    let Some((first_rk, rest)) = rk.split_first() else {
        return;
    };
    let Some((last_rk, mid_rks)) = rest.split_last() else {
        return;
    };

    add_round_key(q, last_rk);
    inv_shift_rows(q);
    bitslice_inv_sbox(q);
    for round_key in mid_rks.iter().rev() {
        add_round_key(q, round_key);
        inv_mix_columns(q);
        inv_shift_rows(q);
        bitslice_inv_sbox(q);
    }
    add_round_key(q, first_rk);
}

/// 単一 16 バイトブロックを定数時間ビットスライス AES でインプレース復号します。
pub(crate) fn decrypt_block_raw(rk: &[[u32; 8]], block: &mut [u8; 16]) {
    let mut u = decode_block_le(block);
    let [u0, u1, u2, u3] = u;
    let mut q = [u0, 0, u1, 0, u2, 0, u3, 0];
    ortho(&mut q);
    decrypt_q_rounds(rk, &mut q);
    ortho(&mut q);

    let [o0, _, o1, _, o2, _, o3, _] = q;
    let mut out_words = [o0, o1, o2, o3];
    encode_block_le(&out_words, block);

    zeroize_u32s(&mut u);
    zeroize_u32s(&mut q);
    zeroize_u32s(&mut out_words);
}

/// 2 つの 16 バイトブロックを定数時間ビットスライス AES で同時並列復号します。
pub(crate) fn decrypt_two_blocks_raw(rk: &[[u32; 8]], b0: &mut [u8; 16], b1: &mut [u8; 16]) {
    let mut u = decode_block_le(b0);
    let mut v = decode_block_le(b1);
    let [u0, u1, u2, u3] = u;
    let [v0, v1, v2, v3] = v;
    let mut q = [u0, v0, u1, v1, u2, v2, u3, v3];
    ortho(&mut q);
    decrypt_q_rounds(rk, &mut q);
    ortho(&mut q);

    let [o0, p0, o1, p1, o2, p2, o3, p3] = q;
    let mut out0 = [o0, o1, o2, o3];
    let mut out1 = [p0, p1, p2, p3];
    encode_block_le(&out0, b0);
    encode_block_le(&out1, b1);

    zeroize_u32s(&mut u);
    zeroize_u32s(&mut v);
    zeroize_u32s(&mut q);
    zeroize_u32s(&mut out0);
    zeroize_u32s(&mut out1);
}
