use alloc::vec;
use alloc::vec::Vec;

use crate::common::{CompressionError, CompressionErrorKind, CompressionResult};

pub use self::encoder::ZstdHuffEncoder;
use super::fse::FseDecodeTable;

mod encoder;

/// Zstandard Huffman 符号の最大ビット長（RFC 8878 §4.2）
pub const ZSTD_HUFF_MAX_BITS: u8 = 11;

#[inline]
const fn corrupt(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::CorruptData, msg)
}

#[inline]
const fn eof(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::UnexpectedEof, msg)
}

/// Zstandard Huffman および FSE ヘッダ復号用の逆方向ビットストリーム補助器
#[derive(Clone, Debug)]
struct HuffBackwardStream<'a> {
    bytes: &'a [u8],
    cursor: usize,
    acc: u64,
    bits: u8,
    overflow: bool,
}

impl<'a> HuffBackwardStream<'a> {
    fn create(bytes: &'a [u8]) -> CompressionResult<Self> {
        let Some(&last) = bytes.last() else {
            return Err(corrupt("逆方向ビットストリームが空です"));
        };
        if last == 0 {
            return Err(corrupt("逆方向ビットストリームの終端バイトが 0x00 です"));
        }
        let top = 7u8.saturating_sub(last.leading_zeros() as u8);
        let init_bits = last & (1u8 << top).wrapping_sub(1);
        let acc = if top == 0 {
            0u64
        } else {
            u64::from(init_bits) << 64u8.saturating_sub(top)
        };
        let mut stream = Self {
            bytes,
            cursor: bytes.len().saturating_sub(1),
            acc,
            bits: top,
            overflow: false,
        };
        stream.reload();
        Ok(stream)
    }

    fn reload(&mut self) {
        while self.bits <= 56 && self.cursor > 0 {
            let next_idx = self.cursor.saturating_sub(1);
            let Some(&b) = self.bytes.get(next_idx) else {
                break;
            };
            self.cursor = next_idx;
            self.acc |= u64::from(b) << 56u8.saturating_sub(self.bits);
            self.bits = self.bits.saturating_add(8);
        }
    }

    fn peek_bits(&mut self, n: u8) -> u32 {
        if n == 0 {
            return 0;
        }
        if self.bits < n && self.cursor > 0 {
            self.reload();
        }
        (self.acc >> 64u8.saturating_sub(n)) as u32
    }

    fn drop_bits(&mut self, n: u8) {
        if n == 0 {
            return;
        }
        if self.bits < n && self.cursor > 0 {
            self.reload();
        }
        if self.bits >= n {
            self.acc <<= n;
            self.bits = self.bits.saturating_sub(n);
        } else {
            self.acc = 0;
            self.bits = 0;
            self.overflow = true;
        }
    }

    fn read_bits(&mut self, n: u8) -> (u32, bool) {
        let val = self.peek_bits(n);
        self.drop_bits(n);
        (val, self.overflow)
    }

    fn is_exhausted_clean(&self) -> bool {
        self.cursor == 0 && self.bits == 0 && !self.overflow
    }
}

fn sum_valid_weights(weights: &[u8]) -> CompressionResult<u32> {
    let mut weight_sum = 0u32;
    for &w in weights {
        if w > ZSTD_HUFF_MAX_BITS {
            return Err(corrupt("Huffman 重みが最大値 11 を超過しています"));
        }
        if w > 0 {
            weight_sum = weight_sum.saturating_add(1u32 << w.saturating_sub(1));
        }
    }
    Ok(weight_sum)
}

/// 最終シンボルの重みを残余重み和から導出します。
fn finalize_weights(weights: &mut Vec<u8>) -> CompressionResult<()> {
    if weights.is_empty() || weights.len() > 255 {
        return Err(corrupt("Huffman ヘッダの重み数が仕様範囲外です"));
    }
    let weight_sum = sum_valid_weights(weights)?;
    if weight_sum == 0 {
        return Err(corrupt("Huffman 重みの合計がゼロです"));
    }
    let max_bits = 32u32.saturating_sub(weight_sum.leading_zeros()) as u8;
    if max_bits == 0 || max_bits > ZSTD_HUFF_MAX_BITS {
        return Err(corrupt("Huffman 最大ビット長が 1..=11 の範囲外です"));
    }
    let rem = (1u32 << max_bits)
        .checked_sub(weight_sum)
        .ok_or_else(|| corrupt("Huffman 重み和が 2 の冪を超過しています"))?;
    if rem == 0 || !rem.is_power_of_two() {
        return Err(corrupt("Huffman 残余重みが 2 の冪ではありません"));
    }
    let last_weight = (rem.trailing_zeros() as u8).saturating_add(1);
    if last_weight > ZSTD_HUFF_MAX_BITS {
        return Err(corrupt("導出された最終 Huffman 重みが 11 を超過しています"));
    }
    weights.push(last_weight);
    Ok(())
}

/// 重み配列（最終シンボル含む）を検証し、`max_bits` を返します。
pub(super) fn validate_full_weights(weights: &[u8]) -> CompressionResult<u8> {
    if weights.is_empty() || weights.len() > 256 {
        return Err(corrupt("Huffman 重み配列の長さが 1..=256 の範囲外です"));
    }
    let weight_sum = sum_valid_weights(weights)?;
    if weight_sum < 2 || !weight_sum.is_power_of_two() {
        return Err(corrupt(
            "Huffman 重み合計が有効な 2 の冪（>= 2）ではありません",
        ));
    }
    let max_bits = weight_sum.trailing_zeros() as u8;
    if max_bits == 0 || max_bits > ZSTD_HUFF_MAX_BITS {
        return Err(corrupt("Huffman 最大ビット長が仕様範囲外です"));
    }
    Ok(max_bits)
}

fn push_fse_weight(
    fse_table: &FseDecodeTable,
    state: u16,
    weights: &mut Vec<u8>,
) -> CompressionResult<(u8, u16)> {
    let e = fse_table.entry(state)?;
    if e.symbol > ZSTD_HUFF_MAX_BITS || weights.len() >= 255 {
        return Err(corrupt("Huffman FSE 重み値が不正またはシンボル数超過です"));
    }
    weights.push(e.symbol);
    Ok((e.num_bits, e.new_state_base))
}

/// FSE 圧縮された Huffman 重みヘッダを復号します（RFC 8878 §4.2.1.2）。
fn decode_fse_weights(payload: &[u8]) -> CompressionResult<Vec<u8>> {
    let (fse_table, ncount_len) = FseDecodeTable::parse_ncount(payload, 12, 6)?;
    let fse_stream = payload
        .get(ncount_len..)
        .ok_or_else(|| corrupt("Huffman FSE 重みビットストリームが欠落しています"))?;
    if fse_stream.is_empty() {
        return Err(corrupt("Huffman FSE 重みビットストリームが空です"));
    }

    let mut stream = HuffBackwardStream::create(fse_stream)?;
    let acc_log = fse_table.accuracy_log();
    let (s1_init, ov1) = stream.read_bits(acc_log);
    let (s2_init, ov2) = stream.read_bits(acc_log);
    if ov1 || ov2 {
        return Err(corrupt(
            "Huffman FSE ヘッダの初期状態読み取りに失敗しました",
        ));
    }

    let mut state1 = s1_init as u16;
    let mut state2 = s2_init as u16;
    let mut weights = Vec::with_capacity(256);

    loop {
        let (nb1, base1) = push_fse_weight(&fse_table, state1, &mut weights)?;
        let (low1, ov1) = stream.read_bits(nb1);
        if ov1 {
            let _ = push_fse_weight(&fse_table, state2, &mut weights)?;
            break;
        }
        state1 = base1.saturating_add(low1 as u16);

        let (nb2, base2) = push_fse_weight(&fse_table, state2, &mut weights)?;
        let (low2, ov2) = stream.read_bits(nb2);
        if ov2 {
            let _ = push_fse_weight(&fse_table, state1, &mut weights)?;
            break;
        }
        state2 = base2.saturating_add(low2 as u16);
    }

    Ok(weights)
}

/// Zstandard Huffman 復号器（最大 11bit ルックアップテーブル）
#[derive(Clone, Debug)]
pub struct ZstdHuffDecoder {
    max_bits: u8,
    symbols: Vec<u8>,
    num_bits: Vec<u8>,
}

impl ZstdHuffDecoder {
    /// RFC 8878 §4.2.1 準拠の Huffman ツリーヘッダを解析し、`(完全重み配列, 消費バイト数)` を返します。
    pub(crate) fn parse_header_weights(input: &[u8]) -> CompressionResult<(Vec<u8>, usize)> {
        let &header_byte = input
            .first()
            .ok_or_else(|| eof("Huffman ヘッダバイトの読み取り中に EOF に達しました"))?;

        let (mut weights, consumed) = if header_byte < 128 {
            let comp_size = usize::from(header_byte);
            if comp_size == 0 {
                return Err(corrupt("Huffman FSE ヘッダサイズがゼロです"));
            }
            let end = 1usize.saturating_add(comp_size);
            let payload = input
                .get(1..end)
                .ok_or_else(|| eof("Huffman FSE ヘッダの途中で入力終端に達しました"))?;
            (decode_fse_weights(payload)?, end)
        } else {
            let num_weights = usize::from(header_byte).saturating_sub(127);
            let end = 1usize.saturating_add(num_weights.saturating_add(1) / 2);
            let payload = input
                .get(1..end)
                .ok_or_else(|| eof("Huffman 4bit 直接重みヘッダの途中で入力終端に達しました"))?;
            let mut direct = Vec::with_capacity(num_weights.saturating_add(1));
            for &b in payload {
                for w in [b >> 4, b & 0x0F] {
                    if w > ZSTD_HUFF_MAX_BITS {
                        return Err(corrupt("Huffman 4bit 直接重みが 11 を超過しています"));
                    }
                    direct.push(w);
                    if direct.len() == num_weights {
                        break;
                    }
                }
                if direct.len() == num_weights {
                    break;
                }
            }
            (direct, end)
        };

        finalize_weights(&mut weights)?;
        Ok((weights, consumed))
    }

    /// RFC 8878 §4.2.1 準拠の Huffman ツリーヘッダを解析し、`(復号器, 消費バイト数)` を返します。
    pub fn parse_header(input: &[u8]) -> CompressionResult<(Self, usize)> {
        let (weights, consumed) = Self::parse_header_weights(input)?;
        let decoder = Self::from_weights(&weights)?;
        Ok((decoder, consumed))
    }

    /// 完全な重み列から `ZstdHuffDecoder` を構築します。
    pub fn from_weights(weights: &[u8]) -> CompressionResult<Self> {
        let max_bits = validate_full_weights(weights)?;
        let table_size = 1usize << max_bits;
        let mut symbols = vec![0u8; table_size];
        let mut num_bits = vec![0u8; table_size];
        let mut pos = 0usize;

        for w in 1..=max_bits {
            let repeat = 1usize << w.saturating_sub(1);
            let code_len = max_bits.saturating_add(1).saturating_sub(w);
            for (sym_idx, &sym_w) in weights.iter().enumerate() {
                if sym_w != w {
                    continue;
                }
                let sym = sym_idx as u8;
                for _ in 0..repeat {
                    let s_slot = symbols
                        .get_mut(pos)
                        .ok_or_else(|| corrupt("Huffman 復号テーブル構築位置が範囲外です"))?;
                    let b_slot = num_bits
                        .get_mut(pos)
                        .ok_or_else(|| corrupt("Huffman ビット長テーブル構築位置が範囲外です"))?;
                    *s_slot = sym;
                    *b_slot = code_len;
                    pos = pos.saturating_add(1);
                }
            }
        }

        if pos != table_size {
            return Err(corrupt(
                "Huffman 復号テーブルの構築スロット数が一致しません",
            ));
        }
        Ok(Self {
            max_bits,
            symbols,
            num_bits,
        })
    }

    /// 1 ストリーム Huffman 圧縮データを `expected_len` バイト復号して `out` へ追記します。
    pub fn decode_1stream(
        &self,
        src: &[u8],
        expected_len: usize,
        out: &mut Vec<u8>,
    ) -> CompressionResult<()> {
        let mut stream = HuffBackwardStream::create(src)?;
        out.reserve(expected_len);

        for _ in 0..expected_len {
            let look = stream.peek_bits(self.max_bits) as usize;
            let &sym = self
                .symbols
                .get(look)
                .ok_or_else(|| corrupt("Huffman ルックアップインデックスが範囲外です"))?;
            let &nb = self
                .num_bits
                .get(look)
                .ok_or_else(|| corrupt("Huffman ビット長ルックアップが範囲外です"))?;
            stream.drop_bits(nb);
            if stream.overflow {
                return Err(eof("Huffman ストリームの途中で有効ビットが尽きました"));
            }
            out.push(sym);
        }

        if !stream.is_exhausted_clean() {
            return Err(corrupt(
                "Huffman 1 ストリーム復号後に余剰ビットが残存しています",
            ));
        }
        Ok(())
    }

    /// 6 バイトジャンプテーブル付き 4 ストリーム Huffman データを復号して `out` へ追記します。
    pub fn decode_4streams(
        &self,
        src: &[u8],
        expected_len: usize,
        out: &mut Vec<u8>,
    ) -> CompressionResult<()> {
        if expected_len < 4 {
            return Err(corrupt("4 ストリーム Huffman の展開長が 4 未満です"));
        }
        let jump = src.get(0..6).ok_or_else(|| {
            eof("4 ストリーム Huffman の 6 バイトジャンプテーブルが不足しています")
        })?;
        let [b0, b1, b2, b3, b4, b5] = jump else {
            return Err(corrupt(
                "4 ストリーム Huffman ジャンプテーブル解析に失敗しました",
            ));
        };

        let s1 = usize::from(u16::from_le_bytes([*b0, *b1]));
        let s2 = usize::from(u16::from_le_bytes([*b2, *b3]));
        let s3 = usize::from(u16::from_le_bytes([*b4, *b5]));
        let body = src
            .get(6..)
            .ok_or_else(|| corrupt("4 ストリーム Huffman 本体スライスが存在しません"))?;

        let off2 = s1;
        let off3 = off2
            .checked_add(s2)
            .ok_or_else(|| corrupt("4 ストリームジャンプサイズがオーバーフローしました"))?;
        let off4 = off3
            .checked_add(s3)
            .ok_or_else(|| corrupt("4 ストリームジャンプサイズがオーバーフローしました"))?;
        if off4 >= body.len() {
            return Err(corrupt(
                "4 ストリームジャンプ合計が圧縮データ長を超過しています",
            ));
        }

        let seg_len = expected_len.saturating_add(3) / 4;
        let seg4_len = expected_len
            .checked_sub(seg_len.saturating_mul(3))
            .ok_or_else(|| corrupt("第 4 セグメント長計算に失敗しました"))?;

        let segs_meta = [
            (0usize, off2, seg_len),
            (off2, off3, seg_len),
            (off3, off4, seg_len),
        ];
        for &(start, end, len) in &segs_meta {
            let seg = body
                .get(start..end)
                .ok_or_else(|| corrupt("4 ストリームセグメント範囲が無効です"))?;
            self.decode_1stream(seg, len, out)?;
        }
        let seg4 = body
            .get(off4..)
            .ok_or_else(|| corrupt("第 4 ストリーム範囲が無効です"))?;
        self.decode_1stream(seg4, seg4_len, out)
    }
}
