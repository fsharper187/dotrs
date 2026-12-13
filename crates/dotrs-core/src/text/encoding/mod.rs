use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::io::{IoError, IoErrorKind};

pub use detect::DetectedEncoding;
pub use japanese::normalize_japanese_symbols;
pub use record::{FieldPad, PadDirection};
pub use stream::{EncodingReader, EncodingWriter};

mod detect;
mod ebcdic;
mod japanese;
mod record;
mod stream;
mod tables;
mod utf;

/// Pure Safe Rust による文字エンコーディング種別（全 13 種）
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Encoding {
    #[default]
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
    Ascii,
    Latin1,
    ShiftJis,
    EucJp,
    Iso2022Jp,
    Cp930,
    Cp939,
}

impl Encoding {
    /// IANA 標準（または IBM 標準）の文字エンコーディング名を返します。
    pub const fn name(self) -> &'static str {
        match self {
            Self::Utf8 => "utf-8",
            Self::Utf8Bom => "utf-8-bom",
            Self::Utf16Le => "utf-16le",
            Self::Utf16Be => "utf-16be",
            Self::Utf32Le => "utf-32le",
            Self::Utf32Be => "utf-32be",
            Self::Ascii => "us-ascii",
            Self::Latin1 => "iso-8859-1",
            Self::ShiftJis => "shift_jis",
            Self::EucJp => "euc-jp",
            Self::Iso2022Jp => "iso-2022-jp",
            Self::Cp930 => "IBM930",
            Self::Cp939 => "IBM939",
        }
    }

    /// ラベル文字列（ASCII 大小文字・前後空白無視）からエンコーディングを解決します。
    pub fn from_name(label: &str) -> Option<Self> {
        let trimmed = label.trim_matches(|c: char| c.is_ascii_whitespace());
        if trimmed.is_empty() || trimmed.len() > 32 || !trimmed.is_ascii() {
            return None;
        }
        let mut buf = [0u8; 32];
        let mut len = 0usize;
        for &b in trimmed.as_bytes() {
            let slot = buf.get_mut(len)?;
            *slot = b.to_ascii_lowercase();
            len += 1;
        }
        let norm = buf.get(..len)?;
        match norm {
            b"utf-8" | b"utf8" | b"unicode-1-1-utf-8" | b"cp65001" => Some(Self::Utf8),
            b"utf-8-bom" | b"utf8-bom" | b"utf-8-sig" | b"utf8-sig" | b"utf8bom" => {
                Some(Self::Utf8Bom)
            }
            b"utf-16le" | b"utf16le" | b"utf-16" | b"utf16" | b"ucs-2" | b"ucs-2le" | b"ucs2"
            | b"unicode" | b"cp1200" => Some(Self::Utf16Le),
            b"utf-16be" | b"utf16be" | b"ucs-2be" | b"unicodefffe" | b"cp1201" => {
                Some(Self::Utf16Be)
            }
            b"utf-32le" | b"utf32le" | b"utf-32" | b"utf32" | b"ucs-4le" | b"cp12000" => {
                Some(Self::Utf32Le)
            }
            b"utf-32be" | b"utf32be" | b"ucs-4be" | b"cp12001" => Some(Self::Utf32Be),
            b"us-ascii" | b"ascii" | b"ansi_x3.4-1968" | b"iso-ir-6" | b"cp367" | b"ibm367"
            | b"csascii" | b"cp20127" => Some(Self::Ascii),
            b"iso-8859-1" | b"iso_8859-1" | b"iso8859-1" | b"iso88591" | b"latin1" | b"latin-1"
            | b"l1" | b"cp819" | b"ibm819" | b"csisolatin1" | b"cp28591" => Some(Self::Latin1),
            b"shift_jis" | b"shift-jis" | b"sjis" | b"s-jis" | b"cp932" | b"windows-31j"
            | b"ms932" | b"cswindows31j" | b"csshiftjis" | b"x-sjis" | b"ms_kanji" => {
                Some(Self::ShiftJis)
            }
            b"euc-jp"
            | b"euc_jp"
            | b"eucjp"
            | b"x-euc-jp"
            | b"cseucpkdfmtjapanese"
            | b"cp51932" => Some(Self::EucJp),
            b"iso-2022-jp" | b"iso2022-jp" | b"iso2022jp" | b"csiso2022jp" | b"jis"
            | b"cp50220" => Some(Self::Iso2022Jp),
            b"ibm930" | b"cp930" | b"ibm-930" | b"cp-930" | b"ccsid930" | b"ccsid-930"
            | b"csibm930" | b"cp50930" | b"50930" => Some(Self::Cp930),
            b"ibm939" | b"cp939" | b"ibm-939" | b"cp-939" | b"ccsid939" | b"ccsid-939"
            | b"csibm939" | b"cp50939" | b"50939" => Some(Self::Cp939),
            _ => None,
        }
    }

    /// Windows / IBM 互換のコードページ番号を返します。
    pub const fn code_page(self) -> Option<u32> {
        match self {
            Self::Utf8 | Self::Utf8Bom => Some(65001),
            Self::Utf16Le => Some(1200),
            Self::Utf16Be => Some(1201),
            Self::Utf32Le => Some(12000),
            Self::Utf32Be => Some(12001),
            Self::Ascii => Some(20127),
            Self::Latin1 => Some(28591),
            Self::ShiftJis => Some(932),
            Self::EucJp => Some(51932),
            Self::Iso2022Jp => Some(50220),
            Self::Cp930 => Some(930),
            Self::Cp939 => Some(939),
        }
    }

    /// コードページ番号からエンコーディングを解決します。
    pub const fn from_code_page(cp: u32) -> Option<Self> {
        match cp {
            65001 => Some(Self::Utf8),
            1200 => Some(Self::Utf16Le),
            1201 => Some(Self::Utf16Be),
            12000 => Some(Self::Utf32Le),
            12001 => Some(Self::Utf32Be),
            20127 => Some(Self::Ascii),
            28591 => Some(Self::Latin1),
            932 => Some(Self::ShiftJis),
            51932 => Some(Self::EucJp),
            50220 => Some(Self::Iso2022Jp),
            930 | 50930 => Some(Self::Cp930),
            939 | 50939 => Some(Self::Cp939),
            _ => None,
        }
    }

    /// このエンコーディングに対応する BOM バイト列（存在しない場合は空スライス）を返します。
    pub const fn bom_bytes(self) -> &'static [u8] {
        match self {
            Self::Utf8Bom => b"\xEF\xBB\xBF",
            Self::Utf16Le => b"\xFF\xFE",
            Self::Utf16Be => b"\xFE\xFF",
            Self::Utf32Le => b"\xFF\xFE\x00\x00",
            Self::Utf32Be => b"\x00\x00\xFE\xFF",
            Self::Utf8
            | Self::Ascii
            | Self::Latin1
            | Self::ShiftJis
            | Self::EucJp
            | Self::Iso2022Jp
            | Self::Cp930
            | Self::Cp939 => b"",
        }
    }

    /// 1 バイト固定長エンコーディング（`Ascii` / `Latin1`）であるかを返します。
    pub const fn is_single_byte(self) -> bool {
        matches!(self, Self::Ascii | Self::Latin1)
    }

    /// EBCDIC 系エンコーディング（`Cp930` / `Cp939`）であるかを返します。
    pub const fn is_ebcdic(self) -> bool {
        matches!(self, Self::Cp930 | Self::Cp939)
    }

    /// 既定オプション・厳密モードでバイト列を文字列へデコードします。
    #[inline]
    pub fn decode(self, bytes: &[u8]) -> Result<String, EncodingError> {
        self.decode_with_options(bytes, EncodingOptions::new())
    }

    /// 既定オプション・厳密モードでバイト列を文字列へデコードします（`decode` の明示的別名）。
    #[inline]
    pub fn decode_strict(self, bytes: &[u8]) -> Result<String, EncodingError> {
        self.decode_with_options(bytes, EncodingOptions::new())
    }

    /// 指定オプション・厳密モードでバイト列を文字列へデコードします。
    #[inline]
    pub fn decode_with_options(
        self,
        bytes: &[u8],
        options: EncodingOptions,
    ) -> Result<String, EncodingError> {
        self.decode_dispatch(bytes, options, DecodeFallback::Strict)
    }

    /// 不正シーケンスを `U+FFFD` へ置き換えてデコードします。
    #[inline]
    pub fn decode_lossy(self, bytes: &[u8]) -> String {
        self.decode_replace(bytes, "\u{FFFD}")
    }

    /// 不正シーケンスを指定した代替文字列へ置き換えてデコードします。
    #[inline]
    pub fn decode_replace(self, bytes: &[u8], replacement: &str) -> String {
        self.decode_dispatch(
            bytes,
            EncodingOptions::new(),
            DecodeFallback::Replace(replacement),
        )
        .unwrap_or_default()
    }

    /// 外部置換マップを参照しながらデコードします。
    #[inline]
    pub fn decode_with_map(
        self,
        bytes: &[u8],
        map: &DecodeMap<'_>,
    ) -> Result<String, EncodingError> {
        self.decode_dispatch(bytes, EncodingOptions::new(), DecodeFallback::Map(map))
    }

    /// 不正・未定義バイト列を動的フックへ委譲しながらデコードします。
    #[inline]
    pub fn decode_with_hook<F>(self, bytes: &[u8], mut hook: F) -> Result<String, EncodingError>
    where
        F: FnMut(UnmappedBytes<'_>) -> Result<String, EncodingError>,
    {
        self.decode_dispatch(
            bytes,
            EncodingOptions::new(),
            DecodeFallback::Hook(&mut hook),
        )
    }

    /// 既定オプション・厳密モードで文字列をバイト列へエンコードします。
    #[inline]
    pub fn encode(self, text: &str) -> Result<Vec<u8>, EncodingError> {
        self.encode_with_options(text, EncodingOptions::new())
    }

    /// 既定オプション・厳密モードで文字列をバイト列へエンコードします（`encode` の明示的別名）。
    #[inline]
    pub fn encode_strict(self, text: &str) -> Result<Vec<u8>, EncodingError> {
        self.encode_with_options(text, EncodingOptions::new())
    }

    /// 指定オプション・厳密モードで文字列をバイト列へエンコードします。
    #[inline]
    pub fn encode_with_options(
        self,
        text: &str,
        options: EncodingOptions,
    ) -> Result<Vec<u8>, EncodingError> {
        self.encode_dispatch(text, options, EncodeFallback::Strict)
    }

    /// 表現できない文字を `'?'` へ置き換えてエンコードします。
    #[inline]
    pub fn encode_lossy(self, text: &str) -> Vec<u8> {
        self.encode_dispatch(text, EncodingOptions::new(), EncodeFallback::Replace("?"))
            .unwrap_or_default()
    }

    /// 表現できない文字を指定した代替文字列へ置き換えてエンコードします。
    #[inline]
    pub fn encode_replace(self, text: &str, replacement: &str) -> Result<Vec<u8>, EncodingError> {
        self.encode_dispatch(
            text,
            EncodingOptions::new(),
            EncodeFallback::Replace(replacement),
        )
    }

    /// 外部置換マップを参照しながらエンコードします。
    #[inline]
    pub fn encode_with_map(
        self,
        text: &str,
        map: &EncodeMap<'_>,
    ) -> Result<Vec<u8>, EncodingError> {
        self.encode_dispatch(text, EncodingOptions::new(), EncodeFallback::Map(map))
    }

    /// 表現できない文字を動的フックへ委譲しながらエンコードします。
    #[inline]
    pub fn encode_with_hook<F>(self, text: &str, mut hook: F) -> Result<Vec<u8>, EncodingError>
    where
        F: FnMut(UnmappedChar, &mut EncodeSink<'_>) -> Result<(), EncodingError>,
    {
        self.encode_dispatch(
            text,
            EncodingOptions::new(),
            EncodeFallback::Hook(&mut hook),
        )
    }

    #[inline]
    fn decode_dispatch(
        self,
        bytes: &[u8],
        options: EncodingOptions,
        fallback: DecodeFallback<'_>,
    ) -> Result<String, EncodingError> {
        match self {
            Self::Utf8 => utf::decode_utf8(self, bytes, options, fallback),
            Self::Utf8Bom => utf::decode_utf8(self, bytes, options, fallback),
            Self::Utf16Le => utf::decode_utf16(self, bytes, true, options, fallback),
            Self::Utf16Be => utf::decode_utf16(self, bytes, false, options, fallback),
            Self::Utf32Le => utf::decode_utf32(self, bytes, true, options, fallback),
            Self::Utf32Be => utf::decode_utf32(self, bytes, false, options, fallback),
            Self::Ascii => utf::decode_ascii(self, bytes, fallback),
            Self::Latin1 => Ok(utf::decode_latin1(bytes)),
            Self::ShiftJis => japanese::decode_shift_jis(bytes, options, fallback),
            Self::EucJp => japanese::decode_euc_jp(bytes, options, fallback),
            Self::Iso2022Jp => japanese::decode_iso2022_jp(bytes, options, fallback),
            Self::Cp930 | Self::Cp939 => ebcdic::decode_ebcdic(self, bytes, options, fallback),
        }
    }

    #[inline]
    fn encode_dispatch(
        self,
        text: &str,
        options: EncodingOptions,
        fallback: EncodeFallback<'_>,
    ) -> Result<Vec<u8>, EncodingError> {
        match self {
            Self::Utf8 => Ok(utf::encode_utf8(text, false)),
            Self::Utf8Bom => Ok(utf::encode_utf8(text, true)),
            Self::Utf16Le => Ok(utf::encode_utf16(text, true)),
            Self::Utf16Be => Ok(utf::encode_utf16(text, false)),
            Self::Utf32Le => Ok(utf::encode_utf32(text, true)),
            Self::Utf32Be => Ok(utf::encode_utf32(text, false)),
            Self::Ascii => utf::encode_ascii(self, text, options, fallback),
            Self::Latin1 => utf::encode_latin1(self, text, options, fallback),
            Self::ShiftJis => japanese::encode_shift_jis(text, options, fallback),
            Self::EucJp => japanese::encode_euc_jp(text, options, fallback),
            Self::Iso2022Jp => japanese::encode_iso2022_jp(text, options, fallback),
            Self::Cp930 | Self::Cp939 => ebcdic::encode_ebcdic(self, text, options, fallback),
        }
    }
}

/// 文字コード変換エラーの分類
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodingErrorKind {
    InvalidByteSequence,
    UnexpectedEof,
    UnmappableChar(char),
    UndefinedCode,
    InvalidConfiguration,
}

/// 文字コード変換時に発生する詳細エラー（オフセット・長さ・理由付き）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodingError {
    kind: EncodingErrorKind,
    encoding: Encoding,
    offset: usize,
    length: usize,
    message: &'static str,
}

impl EncodingError {
    /// エラー詳細を生成します。
    pub const fn new(
        kind: EncodingErrorKind,
        encoding: Encoding,
        offset: usize,
        length: usize,
        message: &'static str,
    ) -> Self {
        Self {
            kind,
            encoding,
            offset,
            length,
            message,
        }
    }

    /// エラー種別を返します。
    pub const fn kind(&self) -> EncodingErrorKind {
        self.kind
    }

    /// 発生元のエンコーディングを返します。
    pub const fn encoding(&self) -> Encoding {
        self.encoding
    }

    /// エラーが発生した入力先頭からのバイトオフセットを返します。
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// 問題のシーケンスのバイト長（または文字の UTF-8 バイト長）を返します。
    pub const fn length(&self) -> usize {
        self.length
    }

    /// エラー理由の日本語メッセージを返します。
    pub const fn message(&self) -> &'static str {
        self.message
    }
}

impl fmt::Display for EncodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            EncodingErrorKind::UnmappableChar(ch) => write!(
                f,
                "文字コード変換エラー ({}, offset={}, len={}, char=U+{:04X}): {}",
                self.encoding.name(),
                self.offset,
                self.length,
                ch as u32,
                self.message
            ),
            _ => write!(
                f,
                "文字コード変換エラー ({}, {:?}, offset={}, len={}): {}",
                self.encoding.name(),
                self.kind,
                self.offset,
                self.length,
                self.message
            ),
        }
    }
}

impl core::error::Error for EncodingError {}

impl From<EncodingError> for IoError {
    fn from(err: EncodingError) -> Self {
        let kind = if matches!(err.encoding, Encoding::Utf8 | Encoding::Utf8Bom)
            && matches!(
                err.kind,
                EncodingErrorKind::InvalidByteSequence | EncodingErrorKind::UnexpectedEof
            ) {
            IoErrorKind::InvalidUtf8
        } else {
            IoErrorKind::InvalidData
        };
        Self::new(kind, err.message)
    }
}

/// 異体字・記号のデコード統一スタイル方針
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum GlyphStyle {
    #[default]
    Standard,
    PreferWindows31J,
    PreferJisStandard,
}

/// 文字コード変換の詳細オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodingOptions {
    pub strip_bom_on_decode: bool,
    pub accept_compat_variants_on_encode: bool,
    pub decode_glyph_style: GlyphStyle,
}

impl Default for EncodingOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl EncodingOptions {
    /// 既定オプション（BOM 除去有効・互換異体字受理有効・`GlyphStyle::Standard`）を返します。
    pub const fn new() -> Self {
        Self {
            strip_bom_on_decode: true,
            accept_compat_variants_on_encode: true,
            decode_glyph_style: GlyphStyle::Standard,
        }
    }

    /// デコード時の先頭 BOM 自動除去を設定します。
    pub const fn with_strip_bom_on_decode(mut self, strip: bool) -> Self {
        self.strip_bom_on_decode = strip;
        self
    }

    /// エンコード時の互換異体字（波ダッシュ等）自動受理を設定します。
    pub const fn with_accept_compat_variants_on_encode(mut self, accept: bool) -> Self {
        self.accept_compat_variants_on_encode = accept;
        self
    }

    /// デコード時の記号スタイル方針を設定します。
    pub const fn with_decode_glyph_style(mut self, style: GlyphStyle) -> Self {
        self.decode_glyph_style = style;
        self
    }
}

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

enum SinkShiftState<'a> {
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
    fn with_shift_state(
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
