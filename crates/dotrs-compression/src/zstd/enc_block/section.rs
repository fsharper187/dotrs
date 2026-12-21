use alloc::vec::Vec;

use crate::common::{BackwardBitWriter, CompressionError, CompressionErrorKind, CompressionResult};
use crate::zstd::enc_fast::RawSequence;
use crate::zstd::fse::FseEncodeTable;
use crate::zstd::huff::{ZSTD_HUFF_MAX_BITS, ZstdHuffEncoder};
use crate::zstd::tables::{
    LL_DEFAULT_DIST, ML_DEFAULT_DIST, OF_DEFAULT_DIST, encode_ll_code, encode_ml_code,
    encode_of_code,
};

use super::BlockEncodeState;

const MAX_LL_SYMBOL: usize = 35;
const MAX_OF_SYMBOL: usize = 31;
const MAX_ML_SYMBOL: usize = 52;
const MAX_LL_LOG: u8 = 9;
const MAX_OF_LOG: u8 = 8;
const MAX_ML_LOG: u8 = 9;
const PREDEFINED_LL_LOG: u8 = 6;
const PREDEFINED_OF_LOG: u8 = 5;
const PREDEFINED_ML_LOG: u8 = 6;

#[inline]
const fn invalid(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::InvalidParameter, msg)
}

fn build_raw_rle_lit_header(lbt: u8, len: usize) -> ([u8; 3], usize) {
    if len < 32 {
        ([lbt | ((len as u8) << 3), 0, 0], 1)
    } else if len < 4096 {
        let [b0, b1] = (u16::from(lbt) | (1u16 << 2) | ((len as u16) << 4)).to_le_bytes();
        ([b0, b1, 0], 2)
    } else {
        let [b0, b1, b2, _] = (u32::from(lbt) | (3u32 << 2) | ((len as u32) << 4)).to_le_bytes();
        ([b0, b1, b2], 3)
    }
}

fn write_raw_rle_lit_header(lbt: u8, len: usize, out: &mut Vec<u8>) {
    let (hdr, hlen) = build_raw_rle_lit_header(lbt, len);
    if let Some(s) = hdr.get(..hlen) {
        out.extend_from_slice(s);
    }
}

fn build_huff_lit_header(
    lbt: u8,
    four: bool,
    regen: usize,
    comp: usize,
) -> Option<([u8; 5], usize)> {
    if !four {
        if regen >= 1024 || comp >= 1024 {
            return None;
        }
        let v = u32::from(lbt) | ((regen as u32) << 4) | ((comp as u32) << 14);
        let [b0, b1, b2, _] = v.to_le_bytes();
        Some(([b0, b1, b2, 0, 0], 3))
    } else if regen < 1024 && comp < 1024 {
        let v = u32::from(lbt) | (1u32 << 2) | ((regen as u32) << 4) | ((comp as u32) << 14);
        let [b0, b1, b2, _] = v.to_le_bytes();
        Some(([b0, b1, b2, 0, 0], 3))
    } else if regen < 16_384 && comp < 16_384 {
        let v = u32::from(lbt) | (2u32 << 2) | ((regen as u32) << 4) | ((comp as u32) << 18);
        let [b0, b1, b2, b3] = v.to_le_bytes();
        Some(([b0, b1, b2, b3, 0], 4))
    } else if regen < 262_144 && comp < 262_144 {
        let v = u64::from(lbt) | (3u64 << 2) | ((regen as u64) << 4) | ((comp as u64) << 22);
        let [b0, b1, b2, b3, b4, _, _, _] = v.to_le_bytes();
        Some(([b0, b1, b2, b3, b4], 5))
    } else {
        None
    }
}

fn encode_huff_candidate(
    enc: &ZstdHuffEncoder,
    literals: &[u8],
    lbt: u8,
    treeless: bool,
    four: bool,
) -> Option<(usize, ([u8; 5], usize), Vec<u8>)> {
    let mut payload = Vec::new();
    if !treeless && enc.serialize_header(&mut payload).is_err() {
        return None;
    }
    let stream_bytes = if four {
        enc.encode_4streams(literals).ok()?
    } else {
        enc.encode_1stream(literals).ok()?
    };
    payload.extend_from_slice(&stream_bytes);
    let hdr = build_huff_lit_header(lbt, four, literals.len(), payload.len())?;
    Some((hdr.1.saturating_add(payload.len()), hdr, payload))
}

pub(super) fn encode_literals_section(
    literals: &[u8],
    prev_huff: &mut Option<ZstdHuffEncoder>,
    out: &mut Vec<u8>,
) -> CompressionResult<()> {
    let len = literals.len();
    if len == 0 {
        write_raw_rle_lit_header(0, 0, out);
        return Ok(());
    }

    let mut counts = [0u32; 256];
    let mut non_zero = 0usize;
    let mut only_sym = 0u8;
    for &b in literals {
        if let Some(slot) = counts.get_mut(usize::from(b)) {
            if *slot == 0 {
                non_zero = non_zero.saturating_add(1);
                only_sym = b;
            }
            *slot = slot.saturating_add(1);
        }
    }

    let raw_hlen = build_raw_rle_lit_header(0, len).1;
    let raw_sz = raw_hlen.saturating_add(len);
    if non_zero <= 1 {
        if raw_hlen.saturating_add(1) <= raw_sz {
            write_raw_rle_lit_header(1, len, out);
            out.push(only_sym);
        } else {
            write_raw_rle_lit_header(0, len, out);
            out.extend_from_slice(literals);
        }
        return Ok(());
    }

    let mut best_sz = raw_sz;
    let mut best_choice: Option<(([u8; 5], usize), Vec<u8>, Option<ZstdHuffEncoder>)> = None;
    let allow_one = len < 1024;
    let allow_four = len == 4 || len >= 6;

    if let Some(prev) = prev_huff.as_ref() {
        for four in [false, true] {
            if (four && !allow_four) || (!four && !allow_one) {
                continue;
            }
            if prev.estimate_encoded_bytes(&counts, four) <= best_sz.saturating_add(4) {
                if let Some((total_sz, hdr, payload)) =
                    encode_huff_candidate(prev, literals, 3, true, four)
                {
                    if total_sz < best_sz {
                        best_sz = total_sz;
                        best_choice = Some((hdr, payload, None));
                    }
                }
            }
        }
    }

    if len >= 16 {
        if let Ok(new_huff) = ZstdHuffEncoder::from_counts(&counts, ZSTD_HUFF_MAX_BITS) {
            for four in [false, true] {
                if (four && !allow_four) || (!four && !allow_one) {
                    continue;
                }
                if new_huff.estimate_encoded_bytes(&counts, four) <= best_sz.saturating_add(4) {
                    if let Some((total_sz, hdr, payload)) =
                        encode_huff_candidate(&new_huff, literals, 2, false, four)
                    {
                        if total_sz < best_sz {
                            best_sz = total_sz;
                            best_choice = Some((hdr, payload, Some(new_huff.clone())));
                        }
                    }
                }
            }
        }
    }

    if let Some(((hdr_bytes, hlen), payload, maybe_new_huff)) = best_choice {
        if let Some(s) = hdr_bytes.get(..hlen) {
            out.extend_from_slice(s);
        }
        out.extend_from_slice(&payload);
        if let Some(h) = maybe_new_huff {
            *prev_huff = Some(h);
        }
    } else {
        write_raw_rle_lit_header(0, len, out);
        out.extend_from_slice(literals);
    }
    Ok(())
}

#[derive(Clone)]
enum ChosenSeqMode {
    Predefined(FseEncodeTable),
    Rle(u8),
    Fse(FseEncodeTable, Vec<u8>),
    RepeatTable(FseEncodeTable),
    RepeatRle,
}

impl ChosenSeqMode {
    const fn mode_bits(&self) -> u8 {
        match self {
            Self::Predefined(_) => 0,
            Self::Rle(_) => 1,
            Self::Fse(_, _) => 2,
            Self::RepeatTable(_) | Self::RepeatRle => 3,
        }
    }

    fn write_header(&self, out: &mut Vec<u8>) {
        match self {
            Self::Rle(sym) => out.push(*sym),
            Self::Fse(_, hdr) => out.extend_from_slice(hdr),
            Self::Predefined(_) | Self::RepeatTable(_) | Self::RepeatRle => {}
        }
    }

    fn init_state(&self, sym: u8) -> u16 {
        match self {
            Self::Predefined(t) | Self::Fse(t, _) | Self::RepeatTable(t) => {
                t.init_state_for_first(sym)
            }
            Self::Rle(_) | Self::RepeatRle => 0,
        }
    }

    fn encode_sym(
        &self,
        st: &mut u16,
        sym: u8,
        bw: &mut BackwardBitWriter,
    ) -> CompressionResult<()> {
        match self {
            Self::Predefined(t) | Self::Fse(t, _) | Self::RepeatTable(t) => {
                t.encode_symbol(st, sym, bw)
            }
            Self::Rle(_) | Self::RepeatRle => Ok(()),
        }
    }

    fn flush_state(&self, st: u16, bw: &mut BackwardBitWriter) {
        match self {
            Self::Predefined(t) | Self::Fse(t, _) | Self::RepeatTable(t) => t.flush_state(st, bw),
            Self::Rle(_) | Self::RepeatRle => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn choose_seq_mode(
    counts: &[u32],
    predefined_dist: &[i16],
    predefined_log: u8,
    max_sym: usize,
    max_log: u8,
    prev_table: &mut Option<FseEncodeTable>,
    prev_rle: &mut Option<u8>,
) -> CompressionResult<ChosenSeqMode> {
    let mut non_zero = 0usize;
    let mut only_sym = 0u8;
    for (idx, &c) in counts.iter().enumerate() {
        if c > 0 {
            non_zero = non_zero.saturating_add(1);
            only_sym = idx as u8;
        }
    }
    if let Some(rle_sym) = *prev_rle {
        if non_zero == 1 && only_sym == rle_sym {
            return Ok(ChosenSeqMode::RepeatRle);
        }
    }

    let mut best_cost = u32::MAX;
    let mut best_mode: Option<ChosenSeqMode> = None;

    if let Some(prev) = prev_table.as_ref() {
        let est = prev.estimate_bits(counts);
        if est < u32::MAX / 2 && est < best_cost {
            best_cost = est;
            best_mode = Some(ChosenSeqMode::RepeatTable(prev.clone()));
        }
    }
    if non_zero == 1 && 2048 < best_cost {
        best_cost = 2048;
        best_mode = Some(ChosenSeqMode::Rle(only_sym));
    }
    if let Ok(pre) = FseEncodeTable::from_normalized(predefined_dist, predefined_log) {
        let est = pre.estimate_bits(counts);
        if est < u32::MAX / 2 && est < best_cost {
            best_cost = est;
            best_mode = Some(ChosenSeqMode::Predefined(pre));
        }
    }
    if non_zero >= 2 {
        if let Ok((norm, acc_log)) = FseEncodeTable::normalize_counts(counts, max_sym, max_log) {
            if let Ok(fse) = FseEncodeTable::from_normalized(&norm, acc_log) {
                let mut hdr = Vec::with_capacity(32);
                if fse.write_ncount(&mut hdr).is_ok() {
                    let est = fse.estimate_bits(counts);
                    let fse_cost = (hdr.len() as u32).saturating_mul(2048).saturating_add(est);
                    if est < u32::MAX / 2 && fse_cost < best_cost {
                        best_mode = Some(ChosenSeqMode::Fse(fse, hdr));
                    }
                }
            }
        }
    }

    let chosen = best_mode
        .ok_or_else(|| invalid("シーケンステーブルの符号化モードを決定できませんでした"))?;
    match &chosen {
        ChosenSeqMode::Predefined(t) | ChosenSeqMode::Fse(t, _) => {
            *prev_table = Some(t.clone());
            *prev_rle = None;
        }
        ChosenSeqMode::Rle(sym) => {
            *prev_table = None;
            *prev_rle = Some(*sym);
        }
        ChosenSeqMode::RepeatTable(_) | ChosenSeqMode::RepeatRle => {}
    }
    Ok(chosen)
}

fn write_num_sequences(n: usize, out: &mut Vec<u8>) -> CompressionResult<()> {
    if n < 128 {
        out.push(n as u8);
    } else if n < 0x7F00 {
        out.push(((n >> 8) as u8).saturating_add(128));
        out.push((n & 0xFF) as u8);
    } else {
        let rem_u16 = u16::try_from(n.saturating_sub(0x7F00))
            .map_err(|_| invalid("シーケンス数が 3 バイト上限を超過しました"))?;
        out.push(255);
        out.extend_from_slice(&rem_u16.to_le_bytes());
    }
    Ok(())
}

#[inline]
fn write_offset_extra(bw: &mut BackwardBitWriter, ofe: u32, ofb: u8) {
    if ofb <= 25 {
        bw.write_bits(ofe, ofb);
    } else {
        bw.write_bits(ofe & 0xFFFF, 16);
        bw.write_bits(ofe >> 16, ofb.saturating_sub(16));
    }
}

type SeqTriple = ((u8, u32, u8), (u8, u32, u8), (u8, u32, u8));

pub(super) fn encode_sequences_section(
    sequences: &[RawSequence],
    state: &mut BlockEncodeState,
    out: &mut Vec<u8>,
) -> CompressionResult<()> {
    if sequences.is_empty() {
        out.push(0);
        return Ok(());
    }
    write_num_sequences(sequences.len(), out)?;

    let mut ll_counts = [0u32; MAX_LL_SYMBOL + 1];
    let mut of_counts = [0u32; MAX_OF_SYMBOL + 1];
    let mut ml_counts = [0u32; MAX_ML_SYMBOL + 1];
    let mut encoded: Vec<SeqTriple> = Vec::with_capacity(sequences.len());

    for seq in sequences {
        let ll = encode_ll_code(seq.lit_len);
        let of = encode_of_code(seq.offset_code);
        let ml = encode_ml_code(seq.match_len);
        if let Some(s) = ll_counts.get_mut(usize::from(ll.0)) {
            *s = s.saturating_add(1);
        }
        if let Some(s) = of_counts.get_mut(usize::from(of.0)) {
            *s = s.saturating_add(1);
        }
        if let Some(s) = ml_counts.get_mut(usize::from(ml.0)) {
            *s = s.saturating_add(1);
        }
        encoded.push((ll, of, ml));
    }

    let ll_m = choose_seq_mode(
        &ll_counts,
        &LL_DEFAULT_DIST,
        PREDEFINED_LL_LOG,
        MAX_LL_SYMBOL,
        MAX_LL_LOG,
        &mut state.prev_ll,
        &mut state.prev_ll_rle,
    )?;
    let of_m = choose_seq_mode(
        &of_counts,
        &OF_DEFAULT_DIST,
        PREDEFINED_OF_LOG,
        MAX_OF_SYMBOL,
        MAX_OF_LOG,
        &mut state.prev_of,
        &mut state.prev_of_rle,
    )?;
    let ml_m = choose_seq_mode(
        &ml_counts,
        &ML_DEFAULT_DIST,
        PREDEFINED_ML_LOG,
        MAX_ML_SYMBOL,
        MAX_ML_LOG,
        &mut state.prev_ml,
        &mut state.prev_ml_rle,
    )?;

    out.push((ll_m.mode_bits() << 6) | (of_m.mode_bits() << 4) | (ml_m.mode_bits() << 2));
    ll_m.write_header(out);
    of_m.write_header(out);
    ml_m.write_header(out);

    let Some(&(last_ll, last_of, last_ml)) = encoded.last() else {
        return Ok(());
    };
    let mut ll_s = ll_m.init_state(last_ll.0);
    let mut of_s = of_m.init_state(last_of.0);
    let mut ml_s = ml_m.init_state(last_ml.0);

    let mut bw = BackwardBitWriter::with_capacity(encoded.len().saturating_mul(4).max(16));
    bw.write_bits(last_ll.1, last_ll.2);
    bw.write_bits(last_ml.1, last_ml.2);
    write_offset_extra(&mut bw, last_of.1, last_of.2);

    for &(ll, of, ml) in encoded.iter().rev().skip(1) {
        of_m.encode_sym(&mut of_s, of.0, &mut bw)?;
        ml_m.encode_sym(&mut ml_s, ml.0, &mut bw)?;
        ll_m.encode_sym(&mut ll_s, ll.0, &mut bw)?;
        bw.write_bits(ll.1, ll.2);
        bw.write_bits(ml.1, ml.2);
        write_offset_extra(&mut bw, of.1, of.2);
    }

    ml_m.flush_state(ml_s, &mut bw);
    of_m.flush_state(of_s, &mut bw);
    ll_m.flush_state(ll_s, &mut bw);
    out.extend_from_slice(&bw.finish());
    Ok(())
}
