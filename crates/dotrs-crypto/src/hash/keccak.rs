use crate::ct::{zeroize_bytes, zeroize_u64s};

/// Keccak-f[1600] 24 ラウンド置換のラウンド定数表です（FIPS 202 §3.2.5）。
const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Keccak-f[1600] 24 ラウンド置換を直接添字ゼロでインプレース実行します。
pub(crate) fn keccak_f1600(state: &mut [u64; 25]) {
    let [
        mut a00,
        mut a01,
        mut a02,
        mut a03,
        mut a04,
        mut a05,
        mut a06,
        mut a07,
        mut a08,
        mut a09,
        mut a10,
        mut a11,
        mut a12,
        mut a13,
        mut a14,
        mut a15,
        mut a16,
        mut a17,
        mut a18,
        mut a19,
        mut a20,
        mut a21,
        mut a22,
        mut a23,
        mut a24,
    ] = *state;

    for &rc in &RC {
        // Theta
        let c0 = a00 ^ a05 ^ a10 ^ a15 ^ a20;
        let c1 = a01 ^ a06 ^ a11 ^ a16 ^ a21;
        let c2 = a02 ^ a07 ^ a12 ^ a17 ^ a22;
        let c3 = a03 ^ a08 ^ a13 ^ a18 ^ a23;
        let c4 = a04 ^ a09 ^ a14 ^ a19 ^ a24;

        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);

        a00 ^= d0;
        a05 ^= d0;
        a10 ^= d0;
        a15 ^= d0;
        a20 ^= d0;
        a01 ^= d1;
        a06 ^= d1;
        a11 ^= d1;
        a16 ^= d1;
        a21 ^= d1;
        a02 ^= d2;
        a07 ^= d2;
        a12 ^= d2;
        a17 ^= d2;
        a22 ^= d2;
        a03 ^= d3;
        a08 ^= d3;
        a13 ^= d3;
        a18 ^= d3;
        a23 ^= d3;
        a04 ^= d4;
        a09 ^= d4;
        a14 ^= d4;
        a19 ^= d4;
        a24 ^= d4;

        // Rho and Pi
        let b00 = a00;
        let b10 = a01.rotate_left(1);
        let b20 = a02.rotate_left(62);
        let b05 = a03.rotate_left(28);
        let b15 = a04.rotate_left(27);
        let b16 = a05.rotate_left(36);
        let b01 = a06.rotate_left(44);
        let b11 = a07.rotate_left(6);
        let b21 = a08.rotate_left(55);
        let b06 = a09.rotate_left(20);
        let b07 = a10.rotate_left(3);
        let b17 = a11.rotate_left(10);
        let b02 = a12.rotate_left(43);
        let b12 = a13.rotate_left(25);
        let b22 = a14.rotate_left(39);
        let b23 = a15.rotate_left(41);
        let b08 = a16.rotate_left(45);
        let b18 = a17.rotate_left(15);
        let b03 = a18.rotate_left(21);
        let b13 = a19.rotate_left(8);
        let b14 = a20.rotate_left(18);
        let b24 = a21.rotate_left(2);
        let b09 = a22.rotate_left(61);
        let b19 = a23.rotate_left(56);
        let b04 = a24.rotate_left(14);

        // Chi
        a00 = b00 ^ ((!b01) & b02);
        a01 = b01 ^ ((!b02) & b03);
        a02 = b02 ^ ((!b03) & b04);
        a03 = b03 ^ ((!b04) & b00);
        a04 = b04 ^ ((!b00) & b01);

        a05 = b05 ^ ((!b06) & b07);
        a06 = b06 ^ ((!b07) & b08);
        a07 = b07 ^ ((!b08) & b09);
        a08 = b08 ^ ((!b09) & b05);
        a09 = b09 ^ ((!b05) & b06);

        a10 = b10 ^ ((!b11) & b12);
        a11 = b11 ^ ((!b12) & b13);
        a12 = b12 ^ ((!b13) & b14);
        a13 = b13 ^ ((!b14) & b10);
        a14 = b14 ^ ((!b10) & b11);

        a15 = b15 ^ ((!b16) & b17);
        a16 = b16 ^ ((!b17) & b18);
        a17 = b17 ^ ((!b18) & b19);
        a18 = b18 ^ ((!b19) & b15);
        a19 = b19 ^ ((!b15) & b16);

        a20 = b20 ^ ((!b21) & b22);
        a21 = b21 ^ ((!b22) & b23);
        a22 = b22 ^ ((!b23) & b24);
        a23 = b23 ^ ((!b24) & b20);
        a24 = b24 ^ ((!b20) & b21);

        // Iota
        a00 ^= rc;
    }

    *state = [
        a00, a01, a02, a03, a04, a05, a06, a07, a08, a09, a10, a11, a12, a13, a14, a15, a16, a17,
        a18, a19, a20, a21, a22, a23, a24,
    ];
}

/// SHA-3 / Keccak256 / SHAKE 共通の非ジェネリック Keccak スポンジ状態です。
#[derive(Clone)]
pub(crate) struct KeccakCore {
    state: [u64; 25],
    buf: [u8; 168],
    pos: usize,
    rate: usize,
    domain_suffix: u8,
    squeezing: bool,
}

impl KeccakCore {
    /// 指定された rate（8 の倍数・最大 168）とドメイン分離サフィックスで初期化します。
    pub(crate) const fn new(rate: usize, domain_suffix: u8) -> Self {
        Self {
            state: [0u64; 25],
            buf: [0u8; 168],
            pos: 0,
            rate,
            domain_suffix,
            squeezing: false,
        }
    }

    /// 現在搾り出しフェーズへ遷移済みかを返します。
    pub(crate) const fn is_squeezing(&self) -> bool {
        self.squeezing
    }

    /// 吸収フェーズ中に入力バイト列を状態へ吸収します。
    ///
    /// 既に搾り出しフェーズへ遷移済みの場合は状態を変更せず `false` を返します。
    pub(crate) fn absorb(&mut self, data: &[u8]) -> bool {
        if self.squeezing {
            return false;
        }
        if data.is_empty() {
            return true;
        }

        let rate = self.rate;
        let mut rest = data;

        if self.pos > 0 {
            let need = rate.saturating_sub(self.pos);
            let take = rest.len().min(need);
            if let (Some(dst), Some(src)) = (
                self.buf.get_mut(self.pos..self.pos.saturating_add(take)),
                rest.get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            self.pos = self.pos.saturating_add(take);
            rest = rest.get(take..).unwrap_or(&[]);
            if self.pos == rate {
                self.xor_buf_and_permute();
                self.pos = 0;
            }
        }

        let mut chunks = rest.chunks_exact(rate);
        for chunk in &mut chunks {
            self.xor_block_and_permute(chunk);
        }

        let rem = chunks.remainder();
        if !rem.is_empty()
            && let Some(dst) = self.buf.get_mut(..rem.len())
        {
            dst.copy_from_slice(rem);
            self.pos = rem.len();
        }
        true
    }

    /// 搾り出しフェーズへ遷移し、任意バイト数を連続して `out` へ抽出します。
    pub(crate) fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.pad_and_switch_to_squeeze();
        }

        let rate = self.rate;
        let mut remaining = out;
        while !remaining.is_empty() {
            if self.pos == rate {
                keccak_f1600(&mut self.state);
                self.fill_buf_from_state();
                self.pos = 0;
            }
            let avail = rate.saturating_sub(self.pos);
            let take = remaining.len().min(avail);
            if let (Some(dst), Some(src)) = (
                remaining.get_mut(..take),
                self.buf.get(self.pos..self.pos.saturating_add(take)),
            ) {
                dst.copy_from_slice(src);
            }
            self.pos = self.pos.saturating_add(take);
            remaining = remaining.get_mut(take..).unwrap_or(&mut []);
        }
    }

    /// 内部状態とバッファを安全にゼロ消去し、吸収フェーズ初期状態へ戻します。
    pub(crate) fn reset(&mut self) {
        self.clear();
        self.pos = 0;
        self.squeezing = false;
    }

    /// 内部状態とバッファを安全にゼロ消去します。
    pub(crate) fn clear(&mut self) {
        zeroize_u64s(&mut self.state);
        zeroize_bytes(&mut self.buf);
    }

    fn pad_and_switch_to_squeeze(&mut self) {
        let rate = self.rate;
        if let Some(tail) = self.buf.get_mut(self.pos..rate) {
            tail.fill(0);
        }
        if let Some(slot) = self.buf.get_mut(self.pos) {
            *slot ^= self.domain_suffix;
        }
        if let Some(last) = self.buf.get_mut(rate.saturating_sub(1)) {
            *last |= 0x80;
        }
        self.xor_buf_and_permute();
        self.fill_buf_from_state();
        self.pos = 0;
        self.squeezing = true;
    }

    fn xor_buf_and_permute(&mut self) {
        let rate = self.rate;
        if let Some(block) = self.buf.get(..rate) {
            for (slot, chunk) in self.state.iter_mut().zip(block.chunks_exact(8)) {
                if let Ok(bytes) = <[u8; 8]>::try_from(chunk) {
                    *slot ^= u64::from_le_bytes(bytes);
                }
            }
        }
        keccak_f1600(&mut self.state);
    }

    fn xor_block_and_permute(&mut self, block: &[u8]) {
        for (slot, chunk) in self.state.iter_mut().zip(block.chunks_exact(8)) {
            if let Ok(bytes) = <[u8; 8]>::try_from(chunk) {
                *slot ^= u64::from_le_bytes(bytes);
            }
        }
        keccak_f1600(&mut self.state);
    }

    fn fill_buf_from_state(&mut self) {
        let rate = self.rate;
        if let Some(dst_rate) = self.buf.get_mut(..rate) {
            for (dst, &word) in dst_rate.chunks_exact_mut(8).zip(self.state.iter()) {
                dst.copy_from_slice(&word.to_le_bytes());
            }
        }
    }
}

impl Drop for KeccakCore {
    fn drop(&mut self) {
        self.clear();
        self.pos = 0;
        self.squeezing = false;
    }
}
