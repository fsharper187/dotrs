use alloc::string::String;
use alloc::vec::Vec;

use super::{Encoding, EncodingError, EncodingErrorKind, EncodingOptions, ebcdic, japanese, utf};

/// デコード時のバイト列 → 文字列置換マップ
#[derive(Clone, Debug)]
pub struct DecodeMap<'a> {
    entries: &'a [(&'a [u8], &'a str)],
    order: Option<Vec<usize>>,
}

impl<'a> DecodeMap<'a> {
    /// バイト列昇順にソート済みの静的スライスからヒープ確保なしでマップを構築します。
    pub const fn from_sorted_slice(entries: &'a [(&'a [u8], &'a str)]) -> Self {
        Self {
            entries,
            order: None,
        }
    }

    /// 任意の順序のスライスから探索用インデックスを構築してマップを生成します。
    pub fn from_entries(entries: &'a [(&'a [u8], &'a str)]) -> Self {
        let mut indices: Vec<usize> = (0..entries.len()).collect();
        indices.sort_by(|&lhs, &rhs| {
            let lkey = entries.get(lhs).map(|e| e.0).unwrap_or(&[]);
            let rkey = entries.get(rhs).map(|e| e.0).unwrap_or(&[]);
            lkey.cmp(rkey)
        });
        Self {
            entries,
            order: Some(indices),
        }
    }

    /// 指定バイト列に対応する代替文字列を検索します（$O(\log K)$）。
    pub fn lookup(&self, bytes: &[u8]) -> Option<&'a str> {
        match &self.order {
            None => {
                let idx = self
                    .entries
                    .binary_search_by(|entry| entry.0.cmp(bytes))
                    .ok()?;
                self.entries.get(idx).map(|entry| entry.1)
            }
            Some(indices) => {
                let pos = indices
                    .binary_search_by(|&idx| {
                        let key = self.entries.get(idx).map(|e| e.0).unwrap_or(&[]);
                        key.cmp(bytes)
                    })
                    .ok()?;
                let entry_idx = *indices.get(pos)?;
                self.entries.get(entry_idx).map(|entry| entry.1)
            }
        }
    }
}

/// エンコード時の文字 → 代替文字列置換マップ
#[derive(Clone, Debug)]
pub struct EncodeMap<'a> {
    entries: &'a [(char, &'a str)],
    order: Option<Vec<usize>>,
}

impl<'a> EncodeMap<'a> {
    /// 文字コード昇順にソート済みの静的スライスからヒープ確保なしでマップを構築します。
    pub const fn from_sorted_slice(entries: &'a [(char, &'a str)]) -> Self {
        Self {
            entries,
            order: None,
        }
    }

    /// 任意の順序のスライスから探索用インデックスを構築してマップを生成します。
    pub fn from_entries(entries: &'a [(char, &'a str)]) -> Self {
        let mut indices: Vec<usize> = (0..entries.len()).collect();
        indices.sort_by(|&lhs, &rhs| {
            let lkey = entries.get(lhs).map(|e| e.0).unwrap_or('\0');
            let rkey = entries.get(rhs).map(|e| e.0).unwrap_or('\0');
            lkey.cmp(&rkey)
        });
        Self {
            entries,
            order: Some(indices),
        }
    }

    /// 指定文字に対応する代替文字列を検索します（$O(\log K)$）。
    pub fn lookup(&self, ch: char) -> Option<&'a str> {
        match &self.order {
            None => {
                let idx = self
                    .entries
                    .binary_search_by_key(&ch, |entry| entry.0)
                    .ok()?;
                self.entries.get(idx).map(|entry| entry.1)
            }
            Some(indices) => {
                let pos = indices
                    .binary_search_by(|&idx| {
                        let key = self.entries.get(idx).map(|e| e.0).unwrap_or('\0');
                        key.cmp(&ch)
                    })
                    .ok()?;
                let entry_idx = *indices.get(pos)?;
                self.entries.get(entry_idx).map(|entry| entry.1)
            }
        }
    }
}

/// デコードフックへ渡される未変換バイト列情報
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnmappedBytes<'a> {
    pub offset: usize,
    pub bytes: &'a [u8],
    pub kind: EncodingErrorKind,
}

/// エンコードフックへ渡される未変換文字情報
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnmappedChar {
    pub offset: usize,
    pub ch: char,
}

pub(super) enum SinkShiftState<'a> {
    None,
    Iso(&'a mut japanese::IsoState),
    Ebcdic(&'a mut bool),
}

/// エンコードフック内でシフト状態や出力整合性を保って代替出力を書き込むシンク
pub struct EncodeSink<'a> {
    encoding: Encoding,
    options: EncodingOptions,
    source_offset: usize,
    out: &'a mut Vec<u8>,
    shift_state: SinkShiftState<'a>,
}

impl<'a> EncodeSink<'a> {
    pub(super) fn with_shift_state(
        encoding: Encoding,
        options: EncodingOptions,
        source_offset: usize,
        out: &'a mut Vec<u8>,
        shift_state: SinkShiftState<'a>,
    ) -> Self {
        Self {
            encoding,
            options,
            source_offset,
            out,
            shift_state,
        }
    }

    /// 代替文字列をターゲットエンコーディングで厳密エンコードして書き込みます。
    pub fn write_replacement_str(&mut self, s: &str) -> Result<(), EncodingError> {
        match &mut self.shift_state {
            SinkShiftState::Ebcdic(st) => ebcdic::encode_strict_into(
                self.encoding,
                s,
                self.options,
                self.source_offset,
                Some(*st),
                self.out,
            ),
            SinkShiftState::Iso(st) => japanese::sink_write_replacement(
                self.encoding,
                s,
                self.options,
                self.source_offset,
                Some(*st),
                self.out,
            ),
            SinkShiftState::None => japanese::sink_write_replacement(
                self.encoding,
                s,
                self.options,
                self.source_offset,
                None,
                self.out,
            ),
        }
    }

    /// 生の 1 バイト系バイト列をそのまま出力バッファへ書き込みます。
    pub fn write_raw_sbcs(&mut self, bytes: &[u8]) -> Result<(), EncodingError> {
        match &mut self.shift_state {
            SinkShiftState::Ebcdic(st) => {
                ebcdic::sink_write_raw_sbcs(self.encoding, self.source_offset, *st, bytes, self.out)
            }
            SinkShiftState::Iso(st) => {
                japanese::sink_write_raw_sbcs(Some(*st), bytes, self.out);
                Ok(())
            }
            SinkShiftState::None => {
                japanese::sink_write_raw_sbcs(None, bytes, self.out);
                Ok(())
            }
        }
    }

    /// 生の 2 バイト文字ペア（DBCS 外字等）を出力バッファへ書き込みます。
    pub fn write_raw_dbcs_pair(&mut self, b1: u8, b2: u8) -> Result<(), EncodingError> {
        match &mut self.shift_state {
            SinkShiftState::Ebcdic(st) => ebcdic::sink_write_raw_dbcs_pair(
                self.encoding,
                self.source_offset,
                *st,
                b1,
                b2,
                self.out,
            ),
            SinkShiftState::Iso(st) => {
                japanese::sink_write_raw_dbcs_pair(Some(*st), b1, b2, self.out);
                Ok(())
            }
            SinkShiftState::None => {
                japanese::sink_write_raw_dbcs_pair(None, b1, b2, self.out);
                Ok(())
            }
        }
    }
}

pub(super) enum DecodeFallback<'a> {
    Strict,
    Replace(&'a str),
    Map(&'a DecodeMap<'a>),
    Hook(&'a mut dyn FnMut(UnmappedBytes<'_>) -> Result<String, EncodingError>),
}

pub(super) enum EncodeFallback<'a> {
    Strict,
    Replace(&'a str),
    Map(&'a EncodeMap<'a>),
    Hook(&'a mut dyn FnMut(UnmappedChar, &mut EncodeSink<'_>) -> Result<(), EncodingError>),
}

pub(super) fn apply_decode_fallback(
    encoding: Encoding,
    fallback: &mut DecodeFallback<'_>,
    offset: usize,
    bytes: &[u8],
    kind: EncodingErrorKind,
    message: &'static str,
    out: &mut String,
) -> Result<(), EncodingError> {
    match fallback {
        DecodeFallback::Strict => Err(EncodingError::new(
            kind,
            encoding,
            offset,
            bytes.len(),
            message,
        )),
        DecodeFallback::Replace(rep) => {
            out.push_str(rep);
            Ok(())
        }
        DecodeFallback::Map(map) => {
            if let Some(rep) = map.lookup(bytes) {
                out.push_str(rep);
                Ok(())
            } else {
                Err(EncodingError::new(
                    kind,
                    encoding,
                    offset,
                    bytes.len(),
                    message,
                ))
            }
        }
        DecodeFallback::Hook(hook) => {
            let info = UnmappedBytes {
                offset,
                bytes,
                kind,
            };
            let rep = hook(info)?;
            out.push_str(&rep);
            Ok(())
        }
    }
}

pub(super) fn apply_encode_fallback(
    encoding: Encoding,
    options: EncodingOptions,
    fallback: &mut EncodeFallback<'_>,
    offset: usize,
    ch: char,
    message: &'static str,
    out: &mut Vec<u8>,
) -> Result<(), EncodingError> {
    match fallback {
        EncodeFallback::Strict => Err(EncodingError::new(
            EncodingErrorKind::UnmappableChar(ch),
            encoding,
            offset,
            ch.len_utf8(),
            message,
        )),
        EncodeFallback::Replace(rep) => {
            utf::encode_strict_into(encoding, rep, options, offset, out)
        }
        EncodeFallback::Map(map) => {
            if let Some(rep) = map.lookup(ch) {
                utf::encode_strict_into(encoding, rep, options, offset, out)
            } else {
                Err(EncodingError::new(
                    EncodingErrorKind::UnmappableChar(ch),
                    encoding,
                    offset,
                    ch.len_utf8(),
                    message,
                ))
            }
        }
        EncodeFallback::Hook(hook) => {
            let mut sink =
                EncodeSink::with_shift_state(encoding, options, offset, out, SinkShiftState::None);
            hook(UnmappedChar { offset, ch }, &mut sink)
        }
    }
}
