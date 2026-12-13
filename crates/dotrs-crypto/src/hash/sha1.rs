use core::fmt;

use crate::ct::{zeroize_bytes, zeroize_u32s};
use crate::hash::{pad_block64, update_block64};

const H1_INIT: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

fn compress_sha1(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for (chunk, slot) in block.chunks_exact(4).zip(w.iter_mut()) {
        if let Ok(bytes) = <[u8; 4]>::try_from(chunk) {
            *slot = u32::from_be_bytes(bytes);
        }
    }

    for i in 16usize..80 {
        let w3 = w.get(i.wrapping_sub(3)).copied().unwrap_or(0);
        let w8 = w.get(i.wrapping_sub(8)).copied().unwrap_or(0);
        let w14 = w.get(i.wrapping_sub(14)).copied().unwrap_or(0);
        let w16 = w.get(i.wrapping_sub(16)).copied().unwrap_or(0);
        let next = (w3 ^ w8 ^ w14 ^ w16).rotate_left(1);
        if let Some(slot) = w.get_mut(i) {
            *slot = next;
        }
    }

    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (idx, &wt) in w.iter().enumerate() {
        let (f, k) = match idx {
            0..=19 => ((b & c) ^ ((!b) & d), 0x5a82_7999u32),
            20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
            40..=59 => ((b & c) ^ (b & d) ^ (c & d), 0x8f1b_bcdcu32),
            _ => (b ^ c ^ d, 0xca62_c1d6u32),
        };

        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wt);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    for (dst, addend) in state.iter_mut().zip([a, b, c, d, e].iter()) {
        *dst = dst.wrapping_add(*addend);
    }
    zeroize_u32s(&mut w);
}

/// FIPS 180-4 準拠の SHA-1 ハッシュ計算機です（レガシープロトコル互換限定）。
///
/// 注意: SHA-1 は衝突攻撃に対して脆弱であり、新規のデジタル署名・証明書検証・整合性保証には使用してはなりません。
/// 本実装は Step 12 の RFC 6455 WebSocket ハンドシェイク（`Sec-WebSocket-Accept`）、TDS、
/// およびレガシー PBKDF2-HMAC-SHA1 等のプロトコル互換用途に限定して提供されます。
/// 通常の用途には `Sha256` / `Sha384` / `Sha512` を使用してください。
#[derive(Clone)]
pub struct Sha1 {
    state: [u32; 5],
    buffer: [u8; 64],
    buffer_len: usize,
    total_bytes: u64,
}

impl Sha1 {
    /// ブロックサイズ（バイト単位）です。
    pub const BLOCK_SIZE: usize = 64;
    /// ダイジェスト出力サイズ（バイト単位）です。
    pub const OUTPUT_SIZE: usize = 20;

    /// 初期状態の `Sha1` インスタンスを生成します。
    pub const fn new() -> Self {
        Self {
            state: H1_INIT,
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
            compress_sha1,
        );
    }

    /// 計算を確定して 20 バイトのダイジェストを返します（完了時に内部状態は消去されます）。
    pub fn finalize(mut self) -> [u8; Self::OUTPUT_SIZE] {
        self.finalize_reset()
    }

    /// 計算を確定して 20 バイトのダイジェストを返し、インスタンスを初期状態へリセットします。
    pub fn finalize_reset(&mut self) -> [u8; Self::OUTPUT_SIZE] {
        let bit_len = self.total_bytes.wrapping_mul(8).to_be_bytes();
        pad_block64(
            &mut self.state,
            &mut self.buffer,
            &mut self.buffer_len,
            bit_len,
            compress_sha1,
        );
        let mut out = [0u8; Self::OUTPUT_SIZE];
        for (dst, &word) in out.chunks_exact_mut(4).zip(self.state.iter()) {
            dst.copy_from_slice(&word.to_be_bytes());
        }
        self.reset();
        out
    }

    /// 内部状態とバッファを安全にゼロ消去したうえで初期状態へ戻します。
    pub fn reset(&mut self) {
        zeroize_u32s(&mut self.state);
        self.state = H1_INIT;
        zeroize_bytes(&mut self.buffer);
        self.buffer_len = 0;
        self.total_bytes = 0;
    }

    /// 入力バイト列の SHA-1 ダイジェストをワンショットで計算します。
    ///
    /// 注意: SHA-1 は衝突攻撃に対して脆弱であり、新規のデジタル署名・証明書検証・整合性保証には使用してはなりません。
    /// 本実装は Step 12 の RFC 6455 WebSocket ハンドシェイク（`Sec-WebSocket-Accept`）、TDS、
    /// およびレガシー PBKDF2-HMAC-SHA1 等のプロトコル互換用途に限定して提供されます。
    /// 通常の用途には `Sha256` / `Sha384` / `Sha512` を使用してください。
    pub fn hash(data: &[u8]) -> [u8; Self::OUTPUT_SIZE] {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Sha1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sha1([REDACTED])")
    }
}

impl Drop for Sha1 {
    fn drop(&mut self) {
        zeroize_u32s(&mut self.state);
        zeroize_bytes(&mut self.buffer);
        self.buffer_len = 0;
        self.total_bytes = 0;
    }
}
