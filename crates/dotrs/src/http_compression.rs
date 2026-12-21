use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use dotrs_compression::__internal::SansIoDecoder;
use dotrs_compression::System::IO::Compression::{
    CompressionError, CompressionErrorKind, DeflateDecoder, GZipDecoder, ZLibDecoder, ZstdDecoder,
};
use dotrs_core::System::IO::{IoError, IoErrorKind, IoResult};
use dotrs_net::System::Net::Http::{ContentDecoder, HttpClientBuilder, HttpResult};

fn drive_sans_io_decode_comp<D: SansIoDecoder>(
    decoder: &mut D,
    finished: &mut bool,
    input: &[u8],
    output: &mut Vec<u8>,
    eof: bool,
) -> Result<usize, CompressionError> {
    if *finished {
        if input.is_empty() && eof {
            return Ok(0);
        }
        if !input.is_empty() {
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "圧縮ストリーム終端の後に余分なデータが存在します",
            ));
        }
        return Ok(0);
    }

    let mut total_consumed = 0usize;
    loop {
        let remaining = input.get(total_consumed..).unwrap_or(&[]);
        let out_before = output.len();
        let (consumed, done) = decoder.decode_chunk(remaining, output, eof)?;
        if consumed > remaining.len() {
            return Err(CompressionError::new(
                CompressionErrorKind::CorruptData,
                "デコーダが入力長を超える消費バイト数を返しました",
            ));
        }
        total_consumed = total_consumed.saturating_add(consumed);
        if done {
            *finished = true;
            if total_consumed < input.len() {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "圧縮ストリーム終端の後に余分なデータが存在します",
                ));
            }
            return Ok(total_consumed);
        }

        let produced = output.len().saturating_sub(out_before);
        if total_consumed >= input.len() || (consumed == 0 && produced == 0) {
            if eof && total_consumed >= input.len() && consumed == 0 && produced == 0 {
                return Err(CompressionError::new(
                    CompressionErrorKind::UnexpectedEof,
                    "圧縮データの終端が途中で途切れています",
                ));
            }
            return Ok(total_consumed);
        }
    }
}

fn drive_sans_io_decode<D: SansIoDecoder>(
    decoder: &mut D,
    finished: &mut bool,
    input: &[u8],
    output: &mut Vec<u8>,
    eof: bool,
) -> IoResult<usize> {
    drive_sans_io_decode_comp(decoder, finished, input, output, eof).map_err(IoError::from)
}

fn drive_http_content_decoder<D: SansIoDecoder>(
    decoder: &mut D,
    started: &mut bool,
    finished: &mut bool,
    input: &[u8],
    output: &mut Vec<u8>,
    eof: bool,
) -> IoResult<usize> {
    if *finished {
        if input.is_empty() && eof {
            return Ok(0);
        }
        if !input.is_empty() {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "圧縮ストリーム終端の後に余分なデータが存在します",
            ));
        }
        return Ok(0);
    }

    if !*started {
        if input.is_empty() {
            if eof {
                *finished = true;
            }
            return Ok(0);
        }
        *started = true;
    }

    drive_sans_io_decode(decoder, finished, input, output, eof)
}

/// `Content-Encoding: gzip` 用の `HttpClient` ストリーミングデコーダ
#[derive(Clone, Debug)]
pub struct GZipContentDecoder {
    decoder: GZipDecoder,
    started: bool,
    finished: bool,
}

impl GZipContentDecoder {
    /// 初期状態の `GZipContentDecoder` を生成します。
    pub fn new() -> Self {
        Self {
            decoder: GZipDecoder::new(),
            started: false,
            finished: false,
        }
    }
}

impl Default for GZipContentDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ContentDecoder for GZipContentDecoder {
    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, eof: bool) -> IoResult<usize> {
        drive_http_content_decoder(
            &mut self.decoder,
            &mut self.started,
            &mut self.finished,
            input,
            output,
            eof,
        )
    }
}

/// RFC 1950 ZLib コンテナ専用の `HttpClient` ストリーミングデコーダ
#[derive(Clone, Debug)]
pub struct ZLibContentDecoder {
    decoder: ZLibDecoder,
    started: bool,
    finished: bool,
}

impl ZLibContentDecoder {
    /// 初期状態の `ZLibContentDecoder` を生成します。
    pub fn new() -> Self {
        Self {
            decoder: ZLibDecoder::new(),
            started: false,
            finished: false,
        }
    }
}

impl Default for ZLibContentDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ContentDecoder for ZLibContentDecoder {
    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, eof: bool) -> IoResult<usize> {
        drive_http_content_decoder(
            &mut self.decoder,
            &mut self.started,
            &mut self.finished,
            input,
            output,
            eof,
        )
    }
}

fn is_zlib_header(cmf: u8, flg: u8) -> bool {
    (cmf & 0x0F) == 8 && (cmf >> 4) <= 7 && ((u16::from(cmf) << 8) | u16::from(flg)) % 31 == 0
}

#[derive(Clone, Debug)]
enum DeflateProbeMode {
    ProbeEmpty,
    ProbeOne {
        first: u8,
    },
    ZLibWithFallback {
        decoder: ZLibDecoder,
        replay: Vec<u8>,
    },
    ZLib(ZLibDecoder),
    Raw(DeflateDecoder),
}

/// RFC 9110 `Content-Encoding: deflate`（ZLib ラッパー / Raw Deflate 両互換）の自動判別デコーダ
#[derive(Clone, Debug)]
pub struct DeflateContentDecoder {
    mode: DeflateProbeMode,
    started: bool,
    finished: bool,
}

impl DeflateContentDecoder {
    /// 初期状態の `DeflateContentDecoder` を生成します。
    pub fn new() -> Self {
        Self {
            mode: DeflateProbeMode::ProbeEmpty,
            started: false,
            finished: false,
        }
    }

    fn step_zlib_with_fallback(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        eof: bool,
    ) -> Result<usize, CompressionError> {
        let out_before = output.len();
        let DeflateProbeMode::ZLibWithFallback {
            mut decoder,
            mut replay,
        } = core::mem::replace(&mut self.mode, DeflateProbeMode::ProbeEmpty)
        else {
            return Err(CompressionError::new(
                CompressionErrorKind::InvalidParameter,
                "DeflateContentDecoder の内部状態が不正です",
            ));
        };

        match drive_sans_io_decode_comp(&mut decoder, &mut self.finished, input, output, eof) {
            Ok(consumed) => {
                if self.finished || output.len() > out_before {
                    self.mode = DeflateProbeMode::ZLib(decoder);
                } else if replay.len().saturating_add(consumed) <= 512 {
                    if let Some(used) = input.get(..consumed) {
                        replay.extend_from_slice(used);
                    }
                    self.mode = DeflateProbeMode::ZLibWithFallback { decoder, replay };
                } else {
                    self.mode = DeflateProbeMode::ZLib(decoder);
                }
                Ok(consumed)
            }
            Err(err) => {
                if err.kind() == CompressionErrorKind::ChecksumMismatch {
                    self.mode = DeflateProbeMode::ZLib(decoder);
                    return Err(err);
                }
                output.truncate(out_before);
                self.finished = false;
                let mut raw = DeflateDecoder::new();
                if !replay.is_empty() {
                    let mut replay_done = false;
                    let replay_consumed = drive_sans_io_decode_comp(
                        &mut raw,
                        &mut replay_done,
                        &replay,
                        output,
                        false,
                    )?;
                    if replay_consumed != replay.len() || (replay_done && !input.is_empty()) {
                        self.mode = DeflateProbeMode::Raw(raw);
                        return Err(CompressionError::new(
                            CompressionErrorKind::CorruptData,
                            "Deflate フォールバック再生中に不正データを検出しました",
                        ));
                    }
                    if replay_done {
                        self.finished = true;
                        self.mode = DeflateProbeMode::Raw(raw);
                        return Ok(0);
                    }
                }
                let res =
                    drive_sans_io_decode_comp(&mut raw, &mut self.finished, input, output, eof);
                self.mode = DeflateProbeMode::Raw(raw);
                res
            }
        }
    }
}

impl Default for DeflateContentDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ContentDecoder for DeflateContentDecoder {
    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, eof: bool) -> IoResult<usize> {
        if self.finished {
            if input.is_empty() && eof {
                return Ok(0);
            }
            if !input.is_empty() {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "圧縮ストリーム終端の後に余分なデータが存在します",
                ));
            }
            return Ok(0);
        }

        if !self.started {
            if input.is_empty() {
                if eof {
                    self.finished = true;
                }
                return Ok(0);
            }
            self.started = true;
        }

        let current_mode = core::mem::replace(&mut self.mode, DeflateProbeMode::ProbeEmpty);
        match current_mode {
            DeflateProbeMode::ZLib(mut dec) => {
                let res = drive_sans_io_decode(&mut dec, &mut self.finished, input, output, eof);
                self.mode = DeflateProbeMode::ZLib(dec);
                res
            }
            DeflateProbeMode::Raw(mut dec) => {
                let res = drive_sans_io_decode(&mut dec, &mut self.finished, input, output, eof);
                self.mode = DeflateProbeMode::Raw(dec);
                res
            }
            DeflateProbeMode::ZLibWithFallback { decoder, replay } => {
                self.mode = DeflateProbeMode::ZLibWithFallback { decoder, replay };
                self.step_zlib_with_fallback(input, output, eof)
                    .map_err(IoError::from)
            }
            DeflateProbeMode::ProbeEmpty => {
                if input.is_empty() {
                    if !eof {
                        return Ok(0);
                    }
                    let mut raw = DeflateDecoder::new();
                    let res =
                        drive_sans_io_decode(&mut raw, &mut self.finished, input, output, true);
                    self.mode = DeflateProbeMode::Raw(raw);
                    return res;
                }
                if input.len() == 1 {
                    let Some(&first) = input.first() else {
                        return Ok(0);
                    };
                    if !eof {
                        self.mode = DeflateProbeMode::ProbeOne { first };
                        return Ok(1);
                    }
                    let mut raw = DeflateDecoder::new();
                    let res =
                        drive_sans_io_decode(&mut raw, &mut self.finished, input, output, true);
                    self.mode = DeflateProbeMode::Raw(raw);
                    return res;
                }

                let (Some(&cmf), Some(&flg)) = (input.first(), input.get(1)) else {
                    return Ok(0);
                };
                if is_zlib_header(cmf, flg) {
                    self.mode = DeflateProbeMode::ZLibWithFallback {
                        decoder: ZLibDecoder::new(),
                        replay: Vec::new(),
                    };
                    self.step_zlib_with_fallback(input, output, eof)
                        .map_err(IoError::from)
                } else {
                    let mut raw = DeflateDecoder::new();
                    let res =
                        drive_sans_io_decode(&mut raw, &mut self.finished, input, output, eof);
                    self.mode = DeflateProbeMode::Raw(raw);
                    res
                }
            }
            DeflateProbeMode::ProbeOne { first } => {
                if input.is_empty() {
                    if !eof {
                        self.mode = DeflateProbeMode::ProbeOne { first };
                        return Ok(0);
                    }
                    let mut raw = DeflateDecoder::new();
                    let res =
                        drive_sans_io_decode(&mut raw, &mut self.finished, &[first], output, true);
                    self.mode = DeflateProbeMode::Raw(raw);
                    return res.map(|_| 0);
                }

                let Some(&second) = input.first() else {
                    self.mode = DeflateProbeMode::ProbeOne { first };
                    return Ok(0);
                };
                if is_zlib_header(first, second) {
                    let mut zdec = ZLibDecoder::new();
                    let mut dummy_done = false;
                    let _ =
                        drive_sans_io_decode(&mut zdec, &mut dummy_done, &[first], output, false)?;
                    self.mode = DeflateProbeMode::ZLibWithFallback {
                        decoder: zdec,
                        replay: vec![first],
                    };
                    self.step_zlib_with_fallback(input, output, eof)
                        .map_err(IoError::from)
                } else {
                    let mut raw = DeflateDecoder::new();
                    let mut dummy_done = false;
                    let _ =
                        drive_sans_io_decode(&mut raw, &mut dummy_done, &[first], output, false)?;
                    if dummy_done {
                        self.mode = DeflateProbeMode::Raw(raw);
                        return Err(IoError::new(
                            IoErrorKind::InvalidData,
                            "圧縮ストリーム終端の後に余分なデータが存在します",
                        ));
                    }
                    let res =
                        drive_sans_io_decode(&mut raw, &mut self.finished, input, output, eof);
                    self.mode = DeflateProbeMode::Raw(raw);
                    res
                }
            }
        }
    }
}

/// `Content-Encoding: zstd` 用の `HttpClient` ストリーミングデコーダ
#[derive(Clone, Debug)]
pub struct ZstandardContentDecoder {
    decoder: ZstdDecoder,
    started: bool,
    finished: bool,
}

impl ZstandardContentDecoder {
    /// 初期状態の `ZstandardContentDecoder` を生成します。
    pub fn new() -> Self {
        Self {
            decoder: ZstdDecoder::new(),
            started: false,
            finished: false,
        }
    }
}

impl Default for ZstandardContentDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ContentDecoder for ZstandardContentDecoder {
    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, eof: bool) -> IoResult<usize> {
        drive_http_content_decoder(
            &mut self.decoder,
            &mut self.started,
            &mut self.finished,
            input,
            output,
            eof,
        )
    }
}

/// 有効化されている圧縮フィーチャに応じた全 `ContentDecoder` を `"gzip"`, `"deflate"`, `"zstd"` の順で登録します。
pub fn register_all_decoders(mut builder: HttpClientBuilder) -> HttpResult<HttpClientBuilder> {
    builder =
        builder.register_content_decoder("gzip", || Ok(Box::new(GZipContentDecoder::new())))?;
    builder = builder
        .register_content_decoder("deflate", || Ok(Box::new(DeflateContentDecoder::new())))?;
    builder = builder
        .register_content_decoder("zstd", || Ok(Box::new(ZstandardContentDecoder::new())))?;
    Ok(builder)
}

/// `HttpClientBuilder` へ `dotrs` 標準の圧縮デコーダ群を一括登録する拡張トレイト
pub trait HttpClientBuilderCompressionExt {
    /// 有効な圧縮コーデック（`"gzip"`, `"deflate"`, `"zstd"`）を一括登録します。
    fn register_compression_decoders(self) -> HttpResult<HttpClientBuilder>;
}

impl HttpClientBuilderCompressionExt for HttpClientBuilder {
    fn register_compression_decoders(self) -> HttpResult<HttpClientBuilder> {
        register_all_decoders(self)
    }
}
