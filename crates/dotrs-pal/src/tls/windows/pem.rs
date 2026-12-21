use super::{BCRYPT_ECDSA_PRIVATE_P256_MAGIC, BCRYPT_ECDSA_PRIVATE_P384_MAGIC, CRYPT_E_BAD_ENCODE};
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;

pub(super) const OID_EC_PUBLIC_KEY_DER: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
pub(super) const OID_RSA_ENCRYPTION_DER: &[u8] =
    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
const OID_P256_DER: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_P384_DER: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
pub(super) const TAG_OCTET_STRING: u8 = 0x04;
pub(super) const TAG_OBJECT_IDENTIFIER: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
pub(super) const TAG_CTX_CONSTRUCTED_0: u8 = 0xA0;
pub(super) const TAG_CTX_CONSTRUCTED_1: u8 = 0xA1;

/// ドロップ時に中身を必ずゼロ消去する秘密バイト列ガード
pub(super) struct ZeroizeVec(pub(super) Vec<u8>);

impl Drop for ZeroizeVec {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(self.0.as_mut_slice());
    }
}

/// ドロップ時に中身を必ずゼロ消去する UTF-16 パスワード・秘密バッファガード
pub(super) struct ZeroizeU16Vec(pub(super) Vec<u16>);

impl Drop for ZeroizeU16Vec {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(self.0.as_mut_slice());
    }
}

const fn encode_b64_char(v: u8) -> u8 {
    match v {
        0..=25 => b'A' + v,
        26..=51 => b'a' + (v - 26),
        52..=61 => b'0' + (v - 52),
        62 => b'+',
        _ => b'/',
    }
}

const fn decode_b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn is_horizontal_ws(line: &str) -> bool {
    line.bytes().all(|b| b == b' ' || b == b'\t')
}

fn decode_b64_quantum(q: &[u8; 4], out: &mut Vec<u8>) -> Result<bool, u32> {
    let [b0, b1, b2, b3] = *q;
    if b0 == b'=' || b1 == b'=' {
        return Err(CRYPT_E_BAD_ENCODE);
    }
    let v0 = decode_b64_val(b0).ok_or(CRYPT_E_BAD_ENCODE)?;
    let v1 = decode_b64_val(b1).ok_or(CRYPT_E_BAD_ENCODE)?;

    if b2 == b'=' {
        if b3 != b'=' || (v1 & 0x0F) != 0 {
            return Err(CRYPT_E_BAD_ENCODE);
        }
        out.push((v0 << 2) | (v1 >> 4));
        return Ok(true);
    }
    let v2 = decode_b64_val(b2).ok_or(CRYPT_E_BAD_ENCODE)?;
    if b3 == b'=' {
        if (v2 & 0x03) != 0 {
            return Err(CRYPT_E_BAD_ENCODE);
        }
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        return Ok(true);
    }
    let v3 = decode_b64_val(b3).ok_or(CRYPT_E_BAD_ENCODE)?;
    out.push((v0 << 2) | (v1 >> 4));
    out.push((v1 << 4) | (v2 >> 2));
    out.push((v2 << 6) | v3);
    Ok(false)
}

/// PEM テキストから全ブロックを厳密にデコードします。
pub(super) fn decode_pem_blocks(
    pem: &str,
    required_label: Option<&str>,
) -> Result<Vec<(String, ZeroizeVec)>, u32> {
    if pem.is_empty() {
        return Err(CRYPT_E_BAD_ENCODE);
    }
    let mut blocks = Vec::new();
    let mut current_label: Option<&str> = None;
    let mut current_der = ZeroizeVec(Vec::new());
    let mut quantum = ZeroizeVec(alloc::vec![0u8; 4]);
    let mut q_len = 0usize;
    let mut seen_padding = false;
    let mut has_b64 = false;

    for raw_line in pem.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.contains('\r') {
            return Err(CRYPT_E_BAD_ENCODE);
        }
        if current_label.is_none() {
            if is_horizontal_ws(line) {
                continue;
            }
            let Some(rest) = line.strip_prefix("-----BEGIN ") else {
                return Err(CRYPT_E_BAD_ENCODE);
            };
            let Some(label) = rest.strip_suffix("-----") else {
                return Err(CRYPT_E_BAD_ENCODE);
            };
            if label.is_empty() || label.starts_with([' ', '-']) || label.ends_with([' ', '-']) {
                return Err(CRYPT_E_BAD_ENCODE);
            }
            if let Some(req) = required_label
                && label != req
            {
                return Err(CRYPT_E_BAD_ENCODE);
            }
            current_label = Some(label);
            current_der.0.clear();
            q_len = 0;
            seen_padding = false;
            has_b64 = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("-----END ") {
            let Some(end_label) = rest.strip_suffix("-----") else {
                return Err(CRYPT_E_BAD_ENCODE);
            };
            if Some(end_label) != current_label
                || q_len != 0
                || !has_b64
                || current_der.0.is_empty()
            {
                return Err(CRYPT_E_BAD_ENCODE);
            }
            let finished = core::mem::take(&mut current_der.0);
            blocks.push((String::from(end_label), ZeroizeVec(finished)));
            current_label = None;
            continue;
        }
        if line.is_empty() || line.starts_with("-----") {
            return Err(CRYPT_E_BAD_ENCODE);
        }
        for &b in line.as_bytes() {
            if seen_padding {
                return Err(CRYPT_E_BAD_ENCODE);
            }
            has_b64 = true;
            if let Some(slot) = quantum.0.get_mut(q_len) {
                *slot = b;
            }
            q_len = q_len.saturating_add(1);
            if q_len == 4 {
                let q_arr =
                    <[u8; 4]>::try_from(quantum.0.as_slice()).map_err(|_| CRYPT_E_BAD_ENCODE)?;
                seen_padding = decode_b64_quantum(&q_arr, &mut current_der.0)?;
                q_len = 0;
            }
        }
    }
    if current_label.is_some() || blocks.is_empty() {
        return Err(CRYPT_E_BAD_ENCODE);
    }
    Ok(blocks)
}

/// DER バイト列を指定ラベルの 64 文字折り返し PEM 文字列へエンコードします。
pub(super) fn encode_pem_block(label: &str, der: &[u8]) -> String {
    let b64_len = der.len().div_ceil(3).saturating_mul(4);
    let lines = if b64_len == 0 {
        0
    } else {
        b64_len.div_ceil(64)
    };
    let cap = 32usize
        .saturating_add(label.len().saturating_mul(2))
        .saturating_add(b64_len)
        .saturating_add(lines);
    let mut out = String::with_capacity(cap);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");

    let mut col = 0usize;
    let mut enc = [0u8; 4];
    for chunk in der.chunks(3) {
        let count = match chunk {
            [b0, b1, b2] => {
                enc = [
                    encode_b64_char(b0 >> 2),
                    encode_b64_char(((b0 & 0x03) << 4) | (b1 >> 4)),
                    encode_b64_char(((b1 & 0x0F) << 2) | (b2 >> 6)),
                    encode_b64_char(b2 & 0x3F),
                ];
                4
            }
            [b0, b1] => {
                enc = [
                    encode_b64_char(b0 >> 2),
                    encode_b64_char(((b0 & 0x03) << 4) | (b1 >> 4)),
                    encode_b64_char((b1 & 0x0F) << 2),
                    b'=',
                ];
                4
            }
            [b0] => {
                enc = [
                    encode_b64_char(b0 >> 2),
                    encode_b64_char((b0 & 0x03) << 4),
                    b'=',
                    b'=',
                ];
                4
            }
            _ => 0,
        };
        if let Some(slice) = enc.get(..count) {
            for &ch in slice {
                out.push(ch as char);
                col = col.saturating_add(1);
                if col == 64 {
                    out.push('\n');
                    col = 0;
                }
            }
        }
    }
    enc.fill(0);
    core::hint::black_box(&mut enc);
    if col > 0 {
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// ゼロコピー ASN.1 DER カーソル
pub(super) struct DerSlice<'a> {
    rest: &'a [u8],
}

impl<'a> DerSlice<'a> {
    pub(super) const fn new(input: &'a [u8]) -> Self {
        Self { rest: input }
    }
    pub(super) const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }
    pub(super) fn peek_tag(&self) -> Option<u8> {
        self.rest.first().copied()
    }
    pub(super) const fn expect_end(&self) -> Result<(), u32> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(CRYPT_E_BAD_ENCODE)
        }
    }
    pub(super) fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), u32> {
        let (&tag, after_tag) = self.rest.split_first().ok_or(CRYPT_E_BAD_ENCODE)?;
        if (tag & 0x1F) == 0x1F {
            return Err(CRYPT_E_BAD_ENCODE);
        }
        let (&len_head, after_len_head) = after_tag.split_first().ok_or(CRYPT_E_BAD_ENCODE)?;
        let (len, after_len) = if (len_head & 0x80) == 0 {
            (usize::from(len_head), after_len_head)
        } else {
            if len_head == 0x80 || len_head == 0xFF {
                return Err(CRYPT_E_BAD_ENCODE);
            }
            let num_octets = usize::from(len_head & 0x7F);
            if num_octets > size_of::<usize>() {
                return Err(CRYPT_E_BAD_ENCODE);
            }
            let len_bytes = after_len_head.get(..num_octets).ok_or(CRYPT_E_BAD_ENCODE)?;
            let next_slice = after_len_head.get(num_octets..).ok_or(CRYPT_E_BAD_ENCODE)?;
            if len_bytes.first() == Some(&0x00) {
                return Err(CRYPT_E_BAD_ENCODE);
            }
            let mut acc = 0usize;
            for &b in len_bytes {
                acc = acc
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(usize::from(b)))
                    .ok_or(CRYPT_E_BAD_ENCODE)?;
            }
            if acc < 128 {
                return Err(CRYPT_E_BAD_ENCODE);
            }
            (acc, next_slice)
        };
        let val = after_len.get(..len).ok_or(CRYPT_E_BAD_ENCODE)?;
        let rem = after_len.get(len..).ok_or(CRYPT_E_BAD_ENCODE)?;
        self.rest = rem;
        Ok((tag, val))
    }
    pub(super) fn read_expected(&mut self, expected_tag: u8) -> Result<&'a [u8], u32> {
        let (tag, val) = self.read_tlv()?;
        if tag != expected_tag {
            return Err(CRYPT_E_BAD_ENCODE);
        }
        Ok(val)
    }
    pub(super) fn read_sequence<T, F>(&mut self, f: F) -> Result<T, u32>
    where
        F: FnOnce(&mut DerSlice<'a>) -> Result<T, u32>,
    {
        let body = self.read_expected(TAG_SEQUENCE)?;
        let mut sub = DerSlice::new(body);
        let res = f(&mut sub)?;
        sub.expect_end()?;
        Ok(res)
    }
    pub(super) fn read_small_u8_int(&mut self) -> Result<u8, u32> {
        let body = self.read_expected(TAG_INTEGER)?;
        if body.len() != 1 {
            return Err(CRYPT_E_BAD_ENCODE);
        }
        let val = body.first().copied().ok_or(CRYPT_E_BAD_ENCODE)?;
        if (val & 0x80) != 0 {
            return Err(CRYPT_E_BAD_ENCODE);
        }
        Ok(val)
    }
    pub(super) fn read_bit_string_bytes(&mut self) -> Result<&'a [u8], u32> {
        let raw = self.read_expected(TAG_BIT_STRING)?;
        let (&unused, body) = raw.split_first().ok_or(CRYPT_E_BAD_ENCODE)?;
        if unused != 0 || body.is_empty() {
            return Err(CRYPT_E_BAD_ENCODE);
        }
        Ok(body)
    }
}

/// SEC1 / PKCS#8 で取り扱う NIST EC 曲線種別
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EcCurveKind {
    P256,
    P384,
}

impl EcCurveKind {
    pub(super) const fn key_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
        }
    }
    pub(super) const fn private_magic(self) -> u32 {
        match self {
            Self::P256 => BCRYPT_ECDSA_PRIVATE_P256_MAGIC,
            Self::P384 => BCRYPT_ECDSA_PRIVATE_P384_MAGIC,
        }
    }
    pub(super) fn from_oid(oid: &[u8]) -> Option<Self> {
        if oid == OID_P256_DER {
            Some(Self::P256)
        } else if oid == OID_P384_DER {
            Some(Self::P384)
        } else {
            None
        }
    }
}
