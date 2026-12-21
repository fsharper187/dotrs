use alloc::vec;
use alloc::vec::Vec;

use crate::common::{BackwardBitWriter, CompressionError, CompressionErrorKind, CompressionResult};
use crate::zstd::fse::FseEncodeTable;

use super::{ZSTD_HUFF_MAX_BITS, validate_full_weights};

#[inline]
const fn invalid(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::InvalidParameter, msg)
}

fn pop_min_huff_node(
    active: &[(u64, usize)],
    leaf_idx: &mut usize,
    int_freqs: &[u64],
    int_read: &mut usize,
) -> Option<(u64, usize)> {
    let k = active.len();
    match (
        active.get(*leaf_idx).map(|&(f, _)| (f, *leaf_idx)),
        int_freqs
            .get(*int_read)
            .map(|&f| (f, k.saturating_add(*int_read))),
    ) {
        (Some((lf, lid)), Some((inf, _iid))) if lf <= inf => {
            *leaf_idx = leaf_idx.saturating_add(1);
            Some((lf, lid))
        }
        (Some(_), Some((inf, iid))) => {
            *int_read = int_read.saturating_add(1);
            Some((inf, iid))
        }
        (Some(l), None) => {
            *leaf_idx = leaf_idx.saturating_add(1);
            Some(l)
        }
        (None, Some(i)) => {
            *int_read = int_read.saturating_add(1);
            Some(i)
        }
        (None, None) => None,
    }
}

/// 頻度配列から深さ制限 (`<= max_bits`) 付き符号長配列を生成します。
fn build_limited_code_lengths(counts: &[u32; 256], max_bits: u8) -> CompressionResult<[u8; 256]> {
    if max_bits == 0 || max_bits > ZSTD_HUFF_MAX_BITS {
        return Err(invalid(
            "Zstandard Huffman 最大ビット長は 1..=11 の範囲である必要があります",
        ));
    }

    let mut lengths = [0u8; 256];
    let mut active: Vec<(u64, usize)> = counts
        .iter()
        .enumerate()
        .filter_map(|(sym, &c)| {
            if c > 0 {
                Some((u64::from(c), sym))
            } else {
                None
            }
        })
        .collect();

    if active.is_empty() {
        return Err(invalid("Huffman 木の構築対象シンボルが空です"));
    }
    if active.len() == 1 {
        if let Some(&(_, only_sym)) = active.first() {
            let dummy = if only_sym == 0 { 1usize } else { 0usize };
            if let Some(slot) = lengths.get_mut(only_sym) {
                *slot = 1;
            }
            if let Some(slot) = lengths.get_mut(dummy) {
                *slot = 1;
            }
        }
        return Ok(lengths);
    }
    if active.len() > (1usize << max_bits) {
        return Err(invalid(
            "非ゼロシンボル数が指定された最大ビット長上限を超過しています",
        ));
    }

    active.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let k = active.len();
    let total_nodes = k.saturating_mul(2).saturating_sub(1);
    let mut parent = vec![usize::MAX; total_nodes];
    let mut int_freqs: Vec<u64> = Vec::with_capacity(k.saturating_sub(1));
    let mut leaf_idx = 0usize;
    let mut int_read = 0usize;

    for _ in 0..k.saturating_sub(1) {
        let Some((f1, id1)) = pop_min_huff_node(&active, &mut leaf_idx, &int_freqs, &mut int_read)
        else {
            break;
        };
        let Some((f2, id2)) = pop_min_huff_node(&active, &mut leaf_idx, &int_freqs, &mut int_read)
        else {
            break;
        };
        let new_id = k.saturating_add(int_freqs.len());
        if let Some(slot) = parent.get_mut(id1) {
            *slot = new_id;
        }
        if let Some(slot) = parent.get_mut(id2) {
            *slot = new_id;
        }
        int_freqs.push(f1.saturating_add(f2));
    }

    let mut depths = vec![0u8; total_nodes];
    for id in (0..total_nodes.saturating_sub(1)).rev() {
        let p_depth = parent.get(id).and_then(|&p| depths.get(p).copied());
        if let (Some(pd), Some(slot)) = (p_depth, depths.get_mut(id)) {
            *slot = pd.saturating_add(1);
        }
    }

    let mut sym_lens: Vec<(u8, u64, usize)> = active
        .iter()
        .enumerate()
        .map(|(i, &(f, s))| (depths.get(i).copied().unwrap_or(1).clamp(1, max_bits), f, s))
        .collect();

    let target = 1u32 << max_bits;
    let mut kraft: u32 = sym_lens
        .iter()
        .map(|&(l, _, _)| 1u32 << max_bits.saturating_sub(l))
        .sum();

    while kraft > target {
        let Some((pos, _)) = sym_lens
            .iter()
            .enumerate()
            .filter(|&(_, &(l, _, _))| l < max_bits)
            .max_by(|a, b| a.1.0.cmp(&b.1.0).then_with(|| b.1.1.cmp(&a.1.1)))
        else {
            break;
        };
        if let Some(slot) = sym_lens.get_mut(pos) {
            slot.0 = slot.0.saturating_add(1);
            kraft = kraft.saturating_sub(1u32 << max_bits.saturating_sub(slot.0));
        }
    }

    while kraft < target {
        let deficit = target.saturating_sub(kraft);
        let Some((pos, _)) = sym_lens
            .iter()
            .enumerate()
            .filter(|&(_, &(l, _, _))| l > 1 && (1u32 << max_bits.saturating_sub(l)) <= deficit)
            .min_by(|a, b| a.1.0.cmp(&b.1.0).then_with(|| b.1.1.cmp(&a.1.1)))
        else {
            break;
        };
        if let Some(slot) = sym_lens.get_mut(pos) {
            let old_len = slot.0;
            slot.0 = old_len.saturating_sub(1);
            kraft = kraft.saturating_add(1u32 << max_bits.saturating_sub(old_len));
        }
    }

    for &(len, _, sym) in &sym_lens {
        if let Some(slot) = lengths.get_mut(sym) {
            *slot = len;
        }
    }
    Ok(lengths)
}

/// FSE 2 状態インターリーブで Huffman 重みヘッダを符号化します（符号化不可時は `None`）。
fn try_encode_fse_weights(header_weights: &[u8]) -> CompressionResult<Option<Vec<u8>>> {
    let k = header_weights.len();
    if k < 2 {
        return Ok(None);
    }

    let mut counts = [0u32; 13];
    for &w in header_weights {
        if w > ZSTD_HUFF_MAX_BITS {
            return Ok(None);
        }
        if let Some(slot) = counts.get_mut(usize::from(w)) {
            *slot = slot.saturating_add(1);
        }
    }
    if counts.iter().filter(|&&c| c > 0).count() < 2 {
        return Ok(None);
    }

    let (norm, acc_log) = FseEncodeTable::normalize_counts(&counts, 12, 6)?;
    let fse_enc = FseEncodeTable::from_normalized(&norm, acc_log)?;

    let mut out = Vec::with_capacity(64);
    fse_enc.write_ncount(&mut out)?;
    let mut bw = BackwardBitWriter::with_capacity(64);
    let get_w = |idx: usize| header_weights.get(idx).copied().unwrap_or(0);

    let m = k / 2;
    let (mut s1, mut s2) = if k % 2 == 0 {
        (
            fse_enc.init_state_for_first(get_w(m.saturating_mul(2).saturating_sub(2))),
            fse_enc.init_state_for_first(get_w(m.saturating_mul(2).saturating_sub(1))),
        )
    } else {
        let mut s1 = fse_enc.init_state_for_first(get_w(m.saturating_mul(2)));
        let s2 = fse_enc.init_state_for_first(get_w(m.saturating_mul(2).saturating_sub(1)));
        fse_enc.encode_symbol(
            &mut s1,
            get_w(m.saturating_mul(2).saturating_sub(2)),
            &mut bw,
        )?;
        (s1, s2)
    };

    for i in (0..m.saturating_sub(1)).rev() {
        fse_enc.encode_symbol(
            &mut s2,
            get_w(i.saturating_mul(2).saturating_add(1)),
            &mut bw,
        )?;
        fse_enc.encode_symbol(&mut s1, get_w(i.saturating_mul(2)), &mut bw)?;
    }
    fse_enc.flush_state(s2, &mut bw);
    fse_enc.flush_state(s1, &mut bw);

    out.extend_from_slice(&bw.finish());
    if out.len() >= 128 {
        return Ok(None);
    }
    Ok(Some(out))
}

/// Zstandard Huffman 符号化器（1 / 4 ストリームおよびヘッダ直列化対応）
#[derive(Clone, Debug)]
pub struct ZstdHuffEncoder {
    max_bits: u8,
    weights: Vec<u8>,
    codes: Vec<u16>,
    bits: Vec<u8>,
}

impl ZstdHuffEncoder {
    /// リテラル頻度配列（256 要素）から深さ制限付き `ZstdHuffEncoder` を構築します。
    pub fn from_counts(counts: &[u32; 256], max_bits: u8) -> CompressionResult<Self> {
        let lengths = build_limited_code_lengths(counts, max_bits)?;
        let actual_max = lengths.iter().copied().max().unwrap_or(0);
        if actual_max == 0 || actual_max > max_bits {
            return Err(invalid("有効な Huffman 符号長が構築できませんでした"));
        }

        let mut weights = vec![0u8; 256];
        for (sym_idx, &len) in lengths.iter().enumerate() {
            if len > 0 {
                if let Some(slot) = weights.get_mut(sym_idx) {
                    *slot = actual_max.saturating_add(1).saturating_sub(len);
                }
            }
        }
        Self::from_weights(&weights)
    }

    /// 重み列から `ZstdHuffEncoder` を構築します（256 要素未満は 0 パディング）。
    pub fn from_weights(weights: &[u8]) -> CompressionResult<Self> {
        let max_bits = validate_full_weights(weights)?;
        let mut full_weights = vec![0u8; 256];
        for (idx, &w) in weights.iter().enumerate() {
            if let Some(slot) = full_weights.get_mut(idx) {
                *slot = w;
            }
        }

        let mut codes = vec![0u16; 256];
        let mut bits = vec![0u8; 256];
        let mut pos = 0usize;

        for w in 1..=max_bits {
            let span = 1usize << w.saturating_sub(1);
            let code_len = max_bits.saturating_add(1).saturating_sub(w);
            for (sym_idx, &sym_w) in full_weights.iter().enumerate() {
                if sym_w != w {
                    continue;
                }
                if let Some(c_slot) = codes.get_mut(sym_idx) {
                    *c_slot = (pos >> w.saturating_sub(1)) as u16;
                }
                if let Some(b_slot) = bits.get_mut(sym_idx) {
                    *b_slot = code_len;
                }
                pos = pos.saturating_add(span);
            }
        }

        Ok(Self {
            max_bits,
            weights: full_weights,
            codes,
            bits,
        })
    }

    /// 256 要素の重みテーブル参照を返します。
    pub fn weights(&self) -> &[u8] {
        &self.weights
    }

    /// Huffman ツリーヘッダを FSE 圧縮または 4bit 直接表現の最小形式で `out` へ出力します。
    pub fn serialize_header(&self, out: &mut Vec<u8>) -> CompressionResult<()> {
        let last_nonzero = self
            .weights
            .iter()
            .rposition(|&w| w > 0)
            .ok_or_else(|| invalid("有効な Huffman 重みが存在しません"))?;
        if last_nonzero == 0 {
            return Err(invalid(
                "Huffman ヘッダの構築には 2 つ以上の非ゼロシンボルが必要です",
            ));
        }

        let header_weights = self
            .weights
            .get(..last_nonzero)
            .ok_or_else(|| invalid("Huffman ヘッダ重みスライスの取得に失敗しました"))?;

        let (fse_bytes, dir_len) = (
            try_encode_fse_weights(header_weights)?,
            (header_weights.len() <= 128)
                .then(|| 1usize.saturating_add(header_weights.len().saturating_add(1) / 2)),
        );
        if let Some(bytes) = fse_bytes {
            if dir_len.is_none_or(|d| 1usize.saturating_add(bytes.len()) < d) {
                out.push(bytes.len() as u8);
                out.extend_from_slice(&bytes);
                return Ok(());
            }
        }
        if dir_len.is_some() {
            out.push(header_weights.len().saturating_add(127) as u8);
            for pair in header_weights.chunks(2) {
                let hi = pair.first().copied().unwrap_or(0);
                let lo = pair.get(1).copied().unwrap_or(0);
                out.push((hi << 4) | (lo & 0x0F));
            }
            return Ok(());
        }
        Err(invalid(
            "Huffman 重みヘッダを仕様上限サイズ内で直列化できませんでした",
        ))
    }

    /// リテラル列を 1 ストリーム Huffman 形式へ符号化します。
    pub fn encode_1stream(&self, literals: &[u8]) -> CompressionResult<Vec<u8>> {
        let mut bw = BackwardBitWriter::with_capacity(literals.len().max(4));
        for &sym in literals.iter().rev() {
            let idx = usize::from(sym);
            let len = self.bits.get(idx).copied().unwrap_or(0);
            if len == 0 || len > self.max_bits {
                return Err(invalid(
                    "Huffman テーブルに未登録のリテラルシンボルが含まれています",
                ));
            }
            let code = self.codes.get(idx).copied().unwrap_or(0);
            bw.write_bits(u32::from(code), len);
        }
        Ok(bw.finish())
    }

    /// リテラル列を 6 バイトジャンプテーブル付き 4 ストリーム Huffman 形式へ符号化します。
    pub fn encode_4streams(&self, literals: &[u8]) -> CompressionResult<Vec<u8>> {
        if literals.len() < 4 || literals.len() == 5 {
            return Err(invalid(
                "4 ストリーム Huffman 符号化は 4 バイトまたは 6 バイト以上の入力が必要です",
            ));
        }

        let seg_len = literals.len().saturating_add(3) / 4;
        let off2 = seg_len;
        let off3 = seg_len.saturating_mul(2);
        let off4 = seg_len.saturating_mul(3);
        let segs = [
            self.encode_1stream(
                literals
                    .get(0..off2)
                    .ok_or_else(|| invalid("分割範囲が不正です"))?,
            )?,
            self.encode_1stream(
                literals
                    .get(off2..off3)
                    .ok_or_else(|| invalid("分割範囲が不正です"))?,
            )?,
            self.encode_1stream(
                literals
                    .get(off3..off4)
                    .ok_or_else(|| invalid("分割範囲が不正です"))?,
            )?,
            self.encode_1stream(
                literals
                    .get(off4..)
                    .ok_or_else(|| invalid("分割範囲が不正です"))?,
            )?,
        ];

        let mut out = Vec::with_capacity(6usize.saturating_add(segs.iter().map(Vec::len).sum()));
        for seg in segs.iter().take(3) {
            let sz = u16::try_from(seg.len())
                .map_err(|_| invalid("4 ストリームセグメントが 64 KiB を超過しました"))?;
            out.extend_from_slice(&sz.to_le_bytes());
        }
        for seg in &segs {
            out.extend_from_slice(seg);
        }
        Ok(out)
    }

    /// 頻度配列 `counts` を符号化した場合の出力バイト数（ジャンプテーブル含む）を見積もります。
    pub fn estimate_encoded_bytes(&self, counts: &[u32; 256], four_streams: bool) -> usize {
        let mut total_bits = 0usize;
        for (sym_idx, &count) in counts.iter().enumerate() {
            if count == 0 {
                continue;
            }
            let len = self.bits.get(sym_idx).copied().unwrap_or(0);
            if len == 0 {
                return usize::MAX / 2;
            }
            total_bits =
                total_bits.saturating_add((count as usize).saturating_mul(usize::from(len)));
        }
        if four_streams {
            6usize
                .saturating_add(total_bits.saturating_add(31) / 8)
                .saturating_add(4)
        } else {
            (total_bits.saturating_add(8) / 8).max(1)
        }
    }
}
