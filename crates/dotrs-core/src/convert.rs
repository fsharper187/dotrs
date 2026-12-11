use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Base64 / Base64Url / Hex のエンコード・デコードエラー
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConvertError {
    InvalidLength,
    InvalidCharacter,
    InvalidPadding,
}

impl fmt::Display for ConvertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("変換元データの長さが不正です"),
            Self::InvalidCharacter => f.write_str("変換元に許可されていない文字が含まれています"),
            Self::InvalidPadding => f.write_str("Base64 パディングの形式が不正です"),
        }
    }
}

impl core::error::Error for ConvertError {}

/// バイナリとテキスト表現（Base64 / Base64Url / Hex）の相互変換ユーティリティ（.NET `System.Convert` 相当）。
pub struct Convert;

const BASE64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

impl Convert {
    /// RFC 4648 標準 Base64 文字列（パディング `=` あり）へ変換します。
    pub fn to_base64_string(bytes: &[u8]) -> String {
        encode_base64_with_table(bytes, BASE64_STD, true)
    }

    /// RFC 4648 標準 Base64 をデコードします（ASCII 空白 ` `, `\t`, `\r`, `\n` は無視し、パディングは厳格検証）。
    pub fn from_base64(text: &str) -> Result<Vec<u8>, ConvertError> {
        let mut clean = Vec::with_capacity(text.len());
        for &b in text.as_bytes() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                continue;
            }
            if b != b'=' && decode_base64_std_char(b).is_none() {
                return Err(ConvertError::InvalidCharacter);
            }
            clean.push(b);
        }
        if clean.is_empty() {
            return Ok(Vec::new());
        }
        if !clean.len().is_multiple_of(4) {
            return Err(ConvertError::InvalidLength);
        }
        decode_base64_bytes(&clean, true, decode_base64_std_char)
    }

    /// RFC 4648 §5 の URL 安全 Base64Url（パディング `=` なし）へ変換します。
    pub fn to_base64_url_string(bytes: &[u8]) -> String {
        encode_base64_with_table(bytes, BASE64_URL, false)
    }

    /// Base64Url をデコードします（パディング `=` の有無どちらも受理し、剰余 1 文字は `InvalidLength`）。
    pub fn from_base64_url(text: &str) -> Result<Vec<u8>, ConvertError> {
        let bytes = text.as_bytes();
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let mut has_padding = false;
        for &b in bytes {
            if b == b'=' {
                has_padding = true;
            } else if decode_base64_url_char(b).is_none() {
                return Err(ConvertError::InvalidCharacter);
            }
        }
        if has_padding && !bytes.len().is_multiple_of(4) {
            return Err(ConvertError::InvalidPadding);
        }
        if bytes.len() % 4 == 1 {
            return Err(ConvertError::InvalidLength);
        }
        decode_base64_bytes(bytes, false, decode_base64_url_char)
    }

    /// 大文字 16 進文字列へ変換します（.NET `Convert.ToHexString` 相当）。
    pub fn to_hex_string(bytes: &[u8]) -> String {
        encode_hex_with_table(bytes, HEX_UPPER)
    }

    /// 小文字 16 進文字列へ変換します（.NET `Convert.ToHexStringLower` 相当）。
    pub fn to_hex_string_lower(bytes: &[u8]) -> String {
        encode_hex_with_table(bytes, HEX_LOWER)
    }

    /// 16 進文字列（大文字・小文字混在可）をバイト列へデコードします。
    pub fn from_hex(text: &str) -> Result<Vec<u8>, ConvertError> {
        let bytes = text.as_bytes();
        if !bytes.len().is_multiple_of(2) {
            return Err(ConvertError::InvalidLength);
        }
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for pair in bytes.chunks_exact(2) {
            let &[hi_b, lo_b] = pair else {
                return Err(ConvertError::InvalidLength);
            };
            let hi = decode_hex_nibble(hi_b).ok_or(ConvertError::InvalidCharacter)?;
            let lo = decode_hex_nibble(lo_b).ok_or(ConvertError::InvalidCharacter)?;
            out.push((hi << 4) | lo);
        }
        Ok(out)
    }
}

fn encode_base64_with_table(bytes: &[u8], table: &[u8; 64], pad: bool) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let out_cap = bytes.len().div_ceil(3).saturating_mul(4);
    let mut out = String::with_capacity(out_cap);
    let mut chunks = bytes.chunks_exact(3);
    for chunk in &mut chunks {
        let &[b0, b1, b2] = chunk else {
            break;
        };
        let n = ((b0 as usize) << 16) | ((b1 as usize) << 8) | (b2 as usize);
        push_table_char(&mut out, table, (n >> 18) & 0x3F);
        push_table_char(&mut out, table, (n >> 12) & 0x3F);
        push_table_char(&mut out, table, (n >> 6) & 0x3F);
        push_table_char(&mut out, table, n & 0x3F);
    }

    match chunks.remainder() {
        [b0] => {
            let n = (*b0 as usize) << 4;
            push_table_char(&mut out, table, (n >> 6) & 0x3F);
            push_table_char(&mut out, table, n & 0x3F);
            if pad {
                out.push('=');
                out.push('=');
            }
        }
        [b0, b1] => {
            let n = ((*b0 as usize) << 10) | ((*b1 as usize) << 2);
            push_table_char(&mut out, table, (n >> 12) & 0x3F);
            push_table_char(&mut out, table, (n >> 6) & 0x3F);
            push_table_char(&mut out, table, n & 0x3F);
            if pad {
                out.push('=');
            }
        }
        _ => {}
    }

    out
}

fn push_table_char(out: &mut String, table: &[u8; 64], idx: usize) {
    if let Some(&b) = table.get(idx) {
        out.push(b as char);
    }
}

fn decode_base64_bytes(
    bytes: &[u8],
    require_padded_chunks: bool,
    decode_char: fn(u8) -> Option<u8>,
) -> Result<Vec<u8>, ConvertError> {
    let mut pad_count = 0usize;
    let mut seen_pad = false;
    for &b in bytes {
        if b == b'=' {
            seen_pad = true;
            pad_count = pad_count.saturating_add(1);
            if pad_count > 2 {
                return Err(ConvertError::InvalidPadding);
            }
        } else if seen_pad {
            return Err(ConvertError::InvalidPadding);
        }
    }

    let data_len = bytes.len().saturating_sub(pad_count);
    let Some(data) = bytes.get(..data_len) else {
        return Err(ConvertError::InvalidLength);
    };
    if require_padded_chunks && !bytes.len().is_multiple_of(4) {
        return Err(ConvertError::InvalidLength);
    }
    if data.len() % 4 == 1 {
        return Err(ConvertError::InvalidLength);
    }

    let mut out = Vec::with_capacity((data.len() / 4) * 3 + 2);
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        let &[c0, c1, c2, c3] = chunk else {
            return Err(ConvertError::InvalidLength);
        };
        let v0 = decode_char(c0).ok_or(ConvertError::InvalidCharacter)?;
        let v1 = decode_char(c1).ok_or(ConvertError::InvalidCharacter)?;
        let v2 = decode_char(c2).ok_or(ConvertError::InvalidCharacter)?;
        let v3 = decode_char(c3).ok_or(ConvertError::InvalidCharacter)?;
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
    }

    match chunks.remainder() {
        [] => {}
        [c0, c1] => {
            let v0 = decode_char(*c0).ok_or(ConvertError::InvalidCharacter)?;
            let v1 = decode_char(*c1).ok_or(ConvertError::InvalidCharacter)?;
            if (v1 & 0x0F) != 0 {
                return Err(ConvertError::InvalidPadding);
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        [c0, c1, c2] => {
            let v0 = decode_char(*c0).ok_or(ConvertError::InvalidCharacter)?;
            let v1 = decode_char(*c1).ok_or(ConvertError::InvalidCharacter)?;
            let v2 = decode_char(*c2).ok_or(ConvertError::InvalidCharacter)?;
            if (v2 & 0x03) != 0 {
                return Err(ConvertError::InvalidPadding);
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        _ => return Err(ConvertError::InvalidLength),
    }

    Ok(out)
}

fn decode_base64_std_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_url_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn encode_hex_with_table(bytes: &[u8], table: &[u8; 16]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        if let Some(&hi) = table.get((b >> 4) as usize) {
            out.push(hi as char);
        }
        if let Some(&lo) = table.get((b & 0x0F) as usize) {
            out.push(lo as char);
        }
    }
    out
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
