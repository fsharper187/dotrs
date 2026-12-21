use alloc::vec::Vec;
use dotrs_core::System::IO::Hashing::XxHash64;

use crate::common::{
    CompressionError, CompressionErrorKind, CompressionLevel, CompressionResult, FlushMode,
    SansIoEncoder,
};

use self::section::{encode_literals_section, encode_sequences_section};
use super::dict::ZstdDictionary;
use super::enc_fast::RawSequence;
use super::enc_opt::MatchEngine;
use super::fse::FseEncodeTable;
use super::huff::ZstdHuffEncoder;
use super::params::{ZstdEncoderOptions, ZstdParams};

mod section;

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const MAX_BLOCK_SIZE_LIMIT: usize = 128 * 1024;

/// ブロック間で引き継がれるエントロピー符号化テーブルおよび繰り返しオフセット状態
#[derive(Clone, Debug)]
pub(crate) struct BlockEncodeState {
    pub(crate) rep: [u32; 3],
    pub(crate) prev_huff: Option<ZstdHuffEncoder>,
    pub(crate) prev_ll: Option<FseEncodeTable>,
    pub(crate) prev_of: Option<FseEncodeTable>,
    pub(crate) prev_ml: Option<FseEncodeTable>,
    pub(crate) prev_ll_rle: Option<u8>,
    pub(crate) prev_of_rle: Option<u8>,
    pub(crate) prev_ml_rle: Option<u8>,
}

impl BlockEncodeState {
    pub(crate) fn new() -> Self {
        Self {
            rep: [1, 4, 8],
            prev_huff: None,
            prev_ll: None,
            prev_of: None,
            prev_ml: None,
            prev_ll_rle: None,
            prev_of_rle: None,
            prev_ml_rle: None,
        }
    }

    pub(crate) fn reset(&mut self) {
        *self = Self::new();
    }
}

fn write_block_header(is_last: bool, block_type: u8, block_size: usize, out: &mut Vec<u8>) {
    let raw = ((block_size as u32) << 3) | (u32::from(block_type) << 1) | u32::from(is_last);
    let [b0, b1, b2, _] = raw.to_le_bytes();
    out.extend_from_slice(&[b0, b1, b2]);
}

/// 1 ブロック分の圧縮出力を試み、非圧縮（Raw）または RLE より大きい場合は自動退避します。
pub(crate) fn encode_compressed_or_fallback_block(
    block_src: &[u8],
    literals: &[u8],
    sequences: &[RawSequence],
    state: &mut BlockEncodeState,
    is_last: bool,
    out: &mut Vec<u8>,
) -> CompressionResult<()> {
    if block_src.is_empty() {
        write_block_header(is_last, 0, 0, out);
        return Ok(());
    }
    if let Some(&first_byte) = block_src.first() {
        if block_src.iter().all(|&b| b == first_byte) {
            write_block_header(is_last, 1, block_src.len(), out);
            out.push(first_byte);
            return Ok(());
        }
    }

    let mut trial = state.clone();
    let mut comp_payload = Vec::with_capacity(block_src.len());
    encode_literals_section(literals, &mut trial.prev_huff, &mut comp_payload)?;
    encode_sequences_section(sequences, &mut trial, &mut comp_payload)?;

    if comp_payload.len() < block_src.len() {
        *state = trial;
        write_block_header(is_last, 2, comp_payload.len(), out);
        out.extend_from_slice(&comp_payload);
    } else {
        write_block_header(is_last, 0, block_src.len(), out);
        out.extend_from_slice(block_src);
    }
    Ok(())
}

/// RFC 8878 準拠の Sans-I/O Zstandard エンコーダ
#[derive(Clone, Debug)]
pub struct ZstdEncoder {
    options: ZstdEncoderOptions,
    params: ZstdParams,
    window_size: usize,
    matcher: MatchEngine,
    block_state: BlockEncodeState,
    history_buf: Vec<u8>,
    pending_start: usize,
    xxh64: XxHash64,
    header_written: bool,
    finished: bool,
    dict_id: u32,
    literals_scratch: Vec<u8>,
    seq_scratch: Vec<RawSequence>,
}

impl ZstdEncoder {
    /// 指定した圧縮レベルで `ZstdEncoder` を生成します。
    pub fn new(level: CompressionLevel) -> Self {
        Self::with_options(ZstdEncoderOptions::new().with_level(level))
    }

    fn build_with_hint(options: ZstdEncoderOptions, size_hint: Option<u64>) -> Self {
        let params = options.effective_params();
        let window_size = 1usize
            .checked_shl(u32::from(params.window_log))
            .unwrap_or(1 << 23);
        let matcher = MatchEngine::from_params(&params, size_hint);
        Self {
            options,
            params,
            window_size,
            matcher,
            block_state: BlockEncodeState::new(),
            history_buf: Vec::new(),
            pending_start: 0,
            xxh64: XxHash64::with_seed(0),
            header_written: false,
            finished: false,
            dict_id: 0,
            literals_scratch: Vec::new(),
            seq_scratch: Vec::new(),
        }
    }

    /// 指定した `ZstdEncoderOptions` で `ZstdEncoder` を生成します。
    pub fn with_options(options: ZstdEncoderOptions) -> Self {
        Self::build_with_hint(options, options.pledged_size)
    }

    /// 指定した `ZstdEncoderOptions` と辞書を用いて `ZstdEncoder` を生成します。
    pub fn with_dictionary(options: ZstdEncoderOptions, dict: ZstdDictionary) -> Self {
        let hint = options
            .pledged_size
            .map(|p| p.saturating_add(dict.content().len() as u64));
        let mut enc = Self::build_with_hint(options, hint);
        enc.dict_id = dict.dictionary_id();
        let content = dict.content();
        let dict_slice = content
            .get(content.len().saturating_sub(enc.window_size)..)
            .unwrap_or(&[]);
        if !dict_slice.is_empty() {
            enc.history_buf.extend_from_slice(dict_slice);
            enc.pending_start = dict_slice.len();
            enc.matcher.warm_up(&enc.history_buf, dict_slice.len());
        }
        if let Some((huff, ll, of, ml, rep)) = dict.build_encode_tables() {
            enc.block_state.rep = rep;
            enc.block_state.prev_huff = Some(huff);
            enc.block_state.prev_ll = Some(ll);
            enc.block_state.prev_of = Some(of);
            enc.block_state.prev_ml = Some(ml);
        }
        enc
    }

    /// エンコーダの内部状態を初期状態へリセットし、新規フレームを圧縮可能にします。
    pub fn reset(&mut self) {
        self.matcher.reset();
        self.block_state.reset();
        self.history_buf.clear();
        self.pending_start = 0;
        self.xxh64.reset();
        self.header_written = false;
        self.finished = false;
        self.dict_id = 0;
        self.literals_scratch.clear();
        self.seq_scratch.clear();
    }

    fn write_frame_header(&mut self, oneshot_total: Option<u64>, out: &mut Vec<u8>) {
        out.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
        let pledged = self.options.pledged_size.or(oneshot_total);
        let single_segment = pledged.is_some_and(|sz| sz <= self.window_size as u64);
        let fcs_flag = match (pledged, single_segment) {
            (None, _) => 0u8,
            (Some(sz), true) if sz <= 255 => 0u8,
            (Some(sz), _) if (256..=65_791).contains(&sz) => 1u8,
            (Some(sz), _) if sz <= u64::from(u32::MAX) => 2u8,
            (Some(_), _) => 3u8,
        };
        let dict_id_flag = match self.dict_id {
            0 => 0u8,
            1..=255 => 1u8,
            256..=65_535 => 2u8,
            _ => 3u8,
        };
        let fhd = (fcs_flag << 6)
            | (u8::from(single_segment) << 5)
            | (u8::from(self.options.checksum) << 2)
            | dict_id_flag;
        out.push(fhd);
        if !single_segment {
            out.push(self.params.window_log.saturating_sub(10) << 3);
        }
        match dict_id_flag {
            0 => {}
            1 => out.push(self.dict_id as u8),
            2 => out.extend_from_slice(&(self.dict_id as u16).to_le_bytes()),
            _ => out.extend_from_slice(&self.dict_id.to_le_bytes()),
        }
        if let Some(sz) = pledged {
            match fcs_flag {
                0 => out.push(sz as u8),
                1 => out.extend_from_slice(&(sz.saturating_sub(256) as u16).to_le_bytes()),
                2 => out.extend_from_slice(&(sz as u32).to_le_bytes()),
                _ => out.extend_from_slice(&sz.to_le_bytes()),
            }
        }
        self.header_written = true;
    }

    fn emit_block(
        &mut self,
        block_len: usize,
        is_last: bool,
        out: &mut Vec<u8>,
    ) -> CompressionResult<()> {
        let block_start = self.pending_start;
        let block_end = block_start.saturating_add(block_len);

        if block_len == 0 || self.options.level == CompressionLevel::NoCompression {
            let block_src = self.history_buf.get(block_start..block_end).unwrap_or(&[]);
            write_block_header(is_last, 0, block_src.len(), out);
            out.extend_from_slice(block_src);
        } else {
            let slice_to_end = self.history_buf.get(..block_end).unwrap_or(&[]);
            let block_src = slice_to_end.get(block_start..block_end).unwrap_or(&[]);
            let mut trial_rep = self.block_state.rep;
            self.matcher.find_matches(
                slice_to_end,
                block_start,
                self.window_size,
                &mut trial_rep,
                &mut self.literals_scratch,
                &mut self.seq_scratch,
            );
            let prev_rep = self.block_state.rep;
            self.block_state.rep = trial_rep;
            let pre_len = out.len();
            encode_compressed_or_fallback_block(
                block_src,
                &self.literals_scratch,
                &self.seq_scratch,
                &mut self.block_state,
                is_last,
                out,
            )?;
            if let Some(&hdr_b0) = out.get(pre_len) {
                if ((hdr_b0 >> 1) & 3) != 2 {
                    self.block_state.rep = prev_rep;
                }
            }
        }

        self.pending_start = block_end;
        if self.pending_start >= self.window_size.saturating_mul(2) {
            let drop_len = self.pending_start.saturating_sub(self.window_size);
            self.history_buf.drain(..drop_len);
            self.pending_start = self.pending_start.saturating_sub(drop_len);
            self.matcher.advance_base(drop_len);
        }
        Ok(())
    }

    /// 入力チャンクを圧縮して `output` へ追記し、`(消費バイト数, 完了フラグ)` を返します。
    pub fn encode_step(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        flush: FlushMode,
    ) -> CompressionResult<(usize, bool)> {
        if self.finished {
            return Ok((0, true));
        }
        if !input.is_empty() {
            self.history_buf.extend_from_slice(input);
            if self.options.checksum {
                self.xxh64.update(input);
            }
        }
        let consumed = input.len();
        let max_block = self.window_size.min(MAX_BLOCK_SIZE_LIMIT);

        loop {
            let pending = self.history_buf.len().saturating_sub(self.pending_start);
            match flush {
                FlushMode::None => {
                    if pending < max_block {
                        break;
                    }
                    if !self.header_written {
                        self.write_frame_header(None, output);
                    }
                    self.emit_block(max_block, false, output)?;
                }
                FlushMode::Sync => {
                    if pending == 0 {
                        break;
                    }
                    if !self.header_written {
                        self.write_frame_header(None, output);
                    }
                    self.emit_block(pending.min(max_block), false, output)?;
                }
                FlushMode::Finish => {
                    if !self.header_written {
                        self.write_frame_header(Some(pending as u64), output);
                    }
                    if pending > max_block {
                        self.emit_block(max_block, false, output)?;
                    } else {
                        self.emit_block(pending, true, output)?;
                        if self.options.checksum {
                            let chk = self.xxh64.current_hash_u64() as u32;
                            output.extend_from_slice(&chk.to_le_bytes());
                        }
                        self.finished = true;
                        break;
                    }
                }
            }
        }

        Ok((consumed, self.finished))
    }
}

impl SansIoEncoder for ZstdEncoder {
    fn encode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        flush: FlushMode,
    ) -> CompressionResult<(usize, bool)> {
        self.encode_step(input, output, flush)
    }
}

/// バイト列全体を RFC 8878 Zstandard 形式で一括圧縮します。
pub fn zstd_compress(data: &[u8], level: CompressionLevel) -> CompressionResult<Vec<u8>> {
    let opts = ZstdEncoderOptions::new()
        .with_level(level)
        .with_pledged_size(Some(data.len() as u64));
    let mut encoder = ZstdEncoder::with_options(opts);
    let mut out = Vec::with_capacity((data.len() / 2).saturating_add(32));
    let (consumed, finished) = encoder.encode_step(data, &mut out, FlushMode::Finish)?;
    if !finished || consumed != data.len() {
        return Err(CompressionError::new(
            CompressionErrorKind::CorruptData,
            "Zstandard 一括圧縮が入力末尾まで完了しませんでした",
        ));
    }
    Ok(out)
}
