use alloc::string::String;
use alloc::vec::Vec;

use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, Zeroizing, decode_pem, decode_pem_secret,
    encode_pem, encode_pem_secret,
};

use crate::params::RsaParameters;

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OBJECT_IDENTIFIER: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_CTX_CONSTRUCTED_0: u8 = 0xA0;

/// `rsaEncryption` (`1.2.840.113549.1.1.1`) の DER エンコード済み本体バイト列です。
const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

pub(crate) const LABEL_RSA_PUBLIC_KEY: &str = "RSA PUBLIC KEY";
pub(crate) const LABEL_PUBLIC_KEY: &str = "PUBLIC KEY";
pub(crate) const LABEL_RSA_PRIVATE_KEY: &str = "RSA PRIVATE KEY";
pub(crate) const LABEL_PRIVATE_KEY: &str = "PRIVATE KEY";
pub(crate) const LABEL_ENCRYPTED_PRIVATE_KEY: &str = "ENCRYPTED PRIVATE KEY";

const fn der_err(message: &'static str) -> CryptoError {
    CryptoError::new(CryptoErrorKind::InvalidAsn1Der, message)
}

const fn pem_err(message: &'static str) -> CryptoError {
    CryptoError::new(CryptoErrorKind::InvalidPem, message)
}

const fn unsupported_err() -> CryptoError {
    CryptoError::new(
        CryptoErrorKind::UnsupportedAlgorithm,
        "未対応の暗号アルゴリズムまたは暗号化秘密鍵形式です",
    )
}

/// 厳格な確定長 ASN.1 DER リーダーです。
struct DerReader<'a> {
    rest: &'a [u8],
}

impl<'a> DerReader<'a> {
    const fn new(input: &'a [u8]) -> Self {
        Self { rest: input }
    }

    const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    const fn expect_end(&self) -> CryptoResult<()> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(der_err(
                "ASN.1 DER コンテナ末尾に予期しない余剰バイトが存在します",
            ))
        }
    }

    fn read_tlv(&mut self) -> CryptoResult<(u8, &'a [u8])> {
        let (&tag, after_tag) = self
            .rest
            .split_first()
            .ok_or_else(|| der_err("ASN.1 DER タグ位置で入力が途切れています"))?;
        if (tag & 0x1F) == 0x1F {
            return Err(der_err("未対応の High-tag-number 形式の ASN.1 タグです"));
        }

        let (&len_head, after_len_head) = after_tag
            .split_first()
            .ok_or_else(|| der_err("ASN.1 DER 長さバイトが途切れています"))?;

        let (len, after_len) = if (len_head & 0x80) == 0 {
            (usize::from(len_head), after_len_head)
        } else {
            if len_head == 0x80 {
                return Err(der_err("ASN.1 DER の不定長形式 (0x80) は禁止されています"));
            }
            if len_head == 0xFF {
                return Err(der_err("ASN.1 DER の予約長さタグ (0xFF) は不正です"));
            }
            let num_octets = usize::from(len_head & 0x7F);
            if num_octets > core::mem::size_of::<usize>() {
                return Err(der_err(
                    "ASN.1 DER 長形式バイト数が usize 幅を超過しています",
                ));
            }
            let len_bytes = after_len_head
                .get(..num_octets)
                .ok_or_else(|| der_err("ASN.1 DER 長形式バイト列が途切れています"))?;
            let next_slice = after_len_head
                .get(num_octets..)
                .ok_or_else(|| der_err("ASN.1 DER 長形式終端が不正です"))?;
            if len_bytes.first() == Some(&0x00) {
                return Err(der_err("ASN.1 DER 長形式に冗長な先頭ゼロが含まれています"));
            }
            let mut acc = 0usize;
            for &b in len_bytes {
                acc = acc
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(usize::from(b)))
                    .ok_or_else(|| der_err("ASN.1 DER 要素長がオーバーフローしました"))?;
            }
            if acc < 128 {
                return Err(der_err(
                    "ASN.1 DER に非最短の長形式エンコーディングが含まれています",
                ));
            }
            (acc, next_slice)
        };

        let val = after_len
            .get(..len)
            .ok_or_else(|| der_err("ASN.1 DER 要素長が残余入力を超過しています"))?;
        let remainder = after_len
            .get(len..)
            .ok_or_else(|| der_err("ASN.1 DER 要素終端が不正です"))?;
        self.rest = remainder;
        Ok((tag, val))
    }

    fn read_expected_tlv(&mut self, expected_tag: u8) -> CryptoResult<&'a [u8]> {
        let (tag, val) = self.read_tlv()?;
        if tag != expected_tag {
            return Err(der_err("ASN.1 DER タグが期待値と一致しません"));
        }
        Ok(val)
    }

    fn read_sequence<T, F>(&mut self, f: F) -> CryptoResult<T>
    where
        F: FnOnce(&mut DerReader<'a>) -> CryptoResult<T>,
    {
        let body = self.read_expected_tlv(TAG_SEQUENCE)?;
        let mut sub = DerReader::new(body);
        let result = f(&mut sub)?;
        sub.expect_end()?;
        Ok(result)
    }

    /// 2 の補数最小正整数規則を厳格検証し、先頭符号 `0x00` を除いたビッグエンディアン表現を返します。
    fn read_uint_bytes(&mut self) -> CryptoResult<&'a [u8]> {
        let raw = self.read_expected_tlv(TAG_INTEGER)?;
        let (&first, tail) = raw
            .split_first()
            .ok_or_else(|| der_err("ASN.1 DER INTEGER の内容が空です"))?;
        if (first & 0x80) != 0 {
            return Err(der_err("ASN.1 DER INTEGER に負数が含まれています"));
        }
        if first == 0x00 {
            if let Some(&second) = tail.first() {
                if (second & 0x80) == 0 {
                    return Err(der_err(
                        "ASN.1 DER INTEGER に冗長な先頭ゼロが含まれています",
                    ));
                }
                return Ok(tail);
            }
        }
        Ok(raw)
    }

    fn read_small_u8_version(&mut self) -> CryptoResult<u8> {
        let bytes = self.read_uint_bytes()?;
        if bytes.len() != 1 {
            return Err(der_err("ASN.1 DER バージョン番号が不正です"));
        }
        bytes
            .first()
            .copied()
            .ok_or_else(|| der_err("ASN.1 DER バージョン番号が空です"))
    }

    fn read_null(&mut self) -> CryptoResult<()> {
        let val = self.read_expected_tlv(TAG_NULL)?;
        if !val.is_empty() {
            return Err(der_err("ASN.1 DER NULL の長さが 0 ではありません"));
        }
        Ok(())
    }

    fn read_oid(&mut self) -> CryptoResult<&'a [u8]> {
        let oid = self.read_expected_tlv(TAG_OBJECT_IDENTIFIER)?;
        if oid.is_empty() {
            return Err(der_err("ASN.1 DER OID が空です"));
        }
        Ok(oid)
    }

    fn read_octet_string(&mut self) -> CryptoResult<&'a [u8]> {
        self.read_expected_tlv(TAG_OCTET_STRING)
    }

    fn read_bit_string_bytes(&mut self) -> CryptoResult<&'a [u8]> {
        let raw = self.read_expected_tlv(TAG_BIT_STRING)?;
        let (&unused_bits, payload) = raw
            .split_first()
            .ok_or_else(|| der_err("ASN.1 DER BIT STRING が空です"))?;
        if unused_bits != 0 {
            return Err(der_err(
                "ASN.1 DER BIT STRING の unused_bits は 0 である必要があります",
            ));
        }
        Ok(payload)
    }
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
        return;
    }
    let be = len.to_be_bytes();
    let skip = be.iter().take_while(|&&b| b == 0).count();
    if let Some(minimal) = be.get(skip..) {
        out.push(0x80 | (minimal.len() as u8));
        out.extend_from_slice(minimal);
    }
}

/// 秘密鍵出力にも安全な自動ゼロ化バッファ付きの ASN.1 DER ライターです。
struct DerWriter {
    buf: Zeroizing<Vec<u8>>,
}

impl DerWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Zeroizing::new(Vec::with_capacity(cap)),
        }
    }

    fn as_slice(&self) -> &[u8] {
        self.buf.as_slice()
    }

    fn write_tlv(&mut self, tag: u8, value: &[u8]) {
        self.buf.push(tag);
        push_der_len(&mut self.buf, value.len());
        self.buf.extend_from_slice(value);
    }

    fn write_u8_integer(&mut self, val: u8) {
        self.buf.push(TAG_INTEGER);
        if val < 128 {
            self.buf.push(1);
            self.buf.push(val);
        } else {
            self.buf.push(2);
            self.buf.push(0x00);
            self.buf.push(val);
        }
    }

    /// 符号なしビッグエンディアンバイト列を DER 正整数（最小 2 の補数形式）で出力します。
    fn write_uint_bytes(&mut self, raw: &[u8]) {
        let skip = raw.iter().take_while(|&&b| b == 0).count();
        let trimmed = raw.get(skip..).unwrap_or(&[]);
        self.buf.push(TAG_INTEGER);
        let Some(&first) = trimmed.first() else {
            self.buf.push(1);
            self.buf.push(0);
            return;
        };
        if (first & 0x80) != 0 {
            push_der_len(&mut self.buf, trimmed.len().saturating_add(1));
            self.buf.push(0x00);
            self.buf.extend_from_slice(trimmed);
        } else {
            push_der_len(&mut self.buf, trimmed.len());
            self.buf.extend_from_slice(trimmed);
        }
    }

    fn write_null(&mut self) {
        self.buf.push(TAG_NULL);
        self.buf.push(0x00);
    }

    fn write_oid(&mut self, oid_body: &[u8]) {
        self.write_tlv(TAG_OBJECT_IDENTIFIER, oid_body);
    }

    fn write_octet_string(&mut self, bytes: &[u8]) {
        self.write_tlv(TAG_OCTET_STRING, bytes);
    }

    fn write_bit_string(&mut self, bytes: &[u8]) {
        self.buf.push(TAG_BIT_STRING);
        push_der_len(&mut self.buf, bytes.len().saturating_add(1));
        self.buf.push(0x00);
        self.buf.extend_from_slice(bytes);
    }

    fn write_sequence(&mut self, body: &DerWriter) {
        self.write_tlv(TAG_SEQUENCE, body.as_slice());
    }

    fn finish_secret(self) -> Zeroizing<Vec<u8>> {
        self.buf
    }

    fn finish_public(mut self) -> Vec<u8> {
        core::mem::take(&mut *self.buf)
    }
}

fn read_rsa_algorithm_id(reader: &mut DerReader<'_>) -> CryptoResult<()> {
    reader.read_sequence(|alg| {
        let oid = alg.read_oid()?;
        if oid != OID_RSA_ENCRYPTION {
            return Err(unsupported_err());
        }
        alg.read_null()?;
        Ok(())
    })
}

fn encode_rsa_algorithm_id() -> DerWriter {
    let mut alg = DerWriter::with_capacity(16);
    alg.write_oid(OID_RSA_ENCRYPTION);
    alg.write_null();
    alg
}

/// PKCS#1 `RSAPublicKey` DER をパースし `RsaParameters`（公開成分のみ）へ変換します。
pub(crate) fn parse_pkcs1_public_der(der: &[u8]) -> CryptoResult<RsaParameters> {
    let mut top = DerReader::new(der);
    let (n, e) = top.read_sequence(|seq| {
        let n = seq.read_uint_bytes()?.to_vec();
        let e = seq.read_uint_bytes()?.to_vec();
        Ok((n, e))
    })?;
    top.expect_end()?;
    Ok(RsaParameters::from_public(n, e))
}

/// X.509 `SubjectPublicKeyInfo` DER をパースし `RsaParameters`（公開成分のみ）へ変換します。
pub(crate) fn parse_spki_der(der: &[u8]) -> CryptoResult<RsaParameters> {
    let mut top = DerReader::new(der);
    let pub_bits = top.read_sequence(|seq| {
        read_rsa_algorithm_id(seq)?;
        seq.read_bit_string_bytes()
    })?;
    top.expect_end()?;
    parse_pkcs1_public_der(pub_bits)
}

/// PKCS#1 `RSAPrivateKey` (version 0) DER をパースし `RsaParameters` へ変換します。
pub(crate) fn parse_pkcs1_private_der(der: &[u8]) -> CryptoResult<RsaParameters> {
    let mut top = DerReader::new(der);
    let params = top.read_sequence(|seq| {
        let version = seq.read_small_u8_version()?;
        if version != 0 {
            return Err(der_err(
                "PKCS#1 RSAPrivateKey の version は 0 である必要があります",
            ));
        }
        let modulus = seq.read_uint_bytes()?.to_vec();
        let exponent = seq.read_uint_bytes()?.to_vec();
        let d = seq.read_uint_bytes()?.to_vec();
        let p = seq.read_uint_bytes()?.to_vec();
        let q = seq.read_uint_bytes()?.to_vec();
        let dp = seq.read_uint_bytes()?.to_vec();
        let dq = seq.read_uint_bytes()?.to_vec();
        let inverse_q = seq.read_uint_bytes()?.to_vec();
        Ok(RsaParameters {
            modulus,
            exponent,
            d: Some(d),
            p: Some(p),
            q: Some(q),
            dp: Some(dp),
            dq: Some(dq),
            inverse_q: Some(inverse_q),
        })
    })?;
    top.expect_end()?;
    Ok(params)
}

/// PKCS#8 `PrivateKeyInfo` (version 0) DER をパースし `RsaParameters` へ変換します。
pub(crate) fn parse_pkcs8_private_der(der: &[u8]) -> CryptoResult<RsaParameters> {
    let mut top = DerReader::new(der);
    let inner_octets = top.read_sequence(|seq| {
        let version = seq.read_small_u8_version()?;
        if version != 0 {
            return Err(der_err("PKCS#8 version は 0 である必要があります"));
        }
        read_rsa_algorithm_id(seq)?;
        let octets = seq.read_octet_string()?;
        if seq.peek_tag() == Some(TAG_CTX_CONSTRUCTED_0) {
            let attrs = seq.read_expected_tlv(TAG_CTX_CONSTRUCTED_0)?;
            let mut ar = DerReader::new(attrs);
            while !ar.is_empty() {
                let _ = ar.read_tlv()?;
            }
        }
        Ok(octets)
    })?;
    top.expect_end()?;
    parse_pkcs1_private_der(inner_octets)
}

/// PKCS#1 `RSAPublicKey` DER へエンコードします。
pub(crate) fn encode_pkcs1_public_der(params: &RsaParameters) -> Vec<u8> {
    let mut body = DerWriter::with_capacity(params.modulus.len().saturating_add(32));
    body.write_uint_bytes(&params.modulus);
    body.write_uint_bytes(&params.exponent);
    let mut top = DerWriter::with_capacity(body.as_slice().len().saturating_add(8));
    top.write_sequence(&body);
    top.finish_public()
}

/// X.509 `SubjectPublicKeyInfo` DER へエンコードします。
pub(crate) fn encode_spki_der(params: &RsaParameters) -> Vec<u8> {
    let alg = encode_rsa_algorithm_id();
    let pkcs1 = encode_pkcs1_public_der(params);
    let mut body = DerWriter::with_capacity(pkcs1.len().saturating_add(32));
    body.write_sequence(&alg);
    body.write_bit_string(&pkcs1);
    let mut top = DerWriter::with_capacity(body.as_slice().len().saturating_add(8));
    top.write_sequence(&body);
    top.finish_public()
}

/// PKCS#1 `RSAPrivateKey` (version 0) DER へエンコードします。
pub(crate) fn encode_pkcs1_private_der(params: &RsaParameters) -> CryptoResult<Zeroizing<Vec<u8>>> {
    let (Some(d), Some(p), Some(q), Some(dp), Some(dq), Some(iq)) = (
        params.d.as_deref(),
        params.p.as_deref(),
        params.q.as_deref(),
        params.dp.as_deref(),
        params.dq.as_deref(),
        params.inverse_q.as_deref(),
    ) else {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "PKCS#1 秘密鍵出力には CRT を含む全秘密成分が必要です",
        ));
    };
    let mut body = DerWriter::with_capacity(params.modulus.len().saturating_mul(5));
    body.write_u8_integer(0);
    body.write_uint_bytes(&params.modulus);
    body.write_uint_bytes(&params.exponent);
    body.write_uint_bytes(d);
    body.write_uint_bytes(p);
    body.write_uint_bytes(q);
    body.write_uint_bytes(dp);
    body.write_uint_bytes(dq);
    body.write_uint_bytes(iq);
    let mut top = DerWriter::with_capacity(body.as_slice().len().saturating_add(8));
    top.write_sequence(&body);
    Ok(top.finish_secret())
}

/// PKCS#8 `PrivateKeyInfo` (version 0) DER へエンコードします。
pub(crate) fn encode_pkcs8_private_der(params: &RsaParameters) -> CryptoResult<Zeroizing<Vec<u8>>> {
    let pkcs1 = encode_pkcs1_private_der(params)?;
    let alg = encode_rsa_algorithm_id();
    let mut body = DerWriter::with_capacity(pkcs1.len().saturating_add(32));
    body.write_u8_integer(0);
    body.write_sequence(&alg);
    body.write_octet_string(&pkcs1);
    let mut top = DerWriter::with_capacity(body.as_slice().len().saturating_add(8));
    top.write_sequence(&body);
    Ok(top.finish_secret())
}

/// PEM 文字列からラベルを検査して DER をデコードします（公開鍵用）。
pub(crate) fn decode_public_pem(pem: &str, expected_label: &str) -> CryptoResult<Vec<u8>> {
    let (label, der) = decode_pem(pem)?;
    if label != expected_label {
        return Err(pem_err("RSA 公開鍵 PEM のラベルが期待値と一致しません"));
    }
    Ok(der)
}

/// PEM 文字列からラベルを検査して DER をデコードします（秘密鍵用）。
pub(crate) fn decode_private_pem(
    pem: &str,
    expected_label: &str,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    let (label, der) = decode_pem_secret(pem)?;
    if label == LABEL_ENCRYPTED_PRIVATE_KEY {
        return Err(unsupported_err());
    }
    if label != expected_label {
        return Err(pem_err("RSA 秘密鍵 PEM のラベルが期待値と一致しません"));
    }
    Ok(der)
}

/// 4 種 RSA PEM ラベル（PKCS#1 Pub / SPKI / PKCS#1 Priv / PKCS#8）を自動判別して読み込みます。
pub(crate) fn parse_any_pem(pem: &str) -> CryptoResult<RsaParameters> {
    let (label, der) = decode_pem_secret(pem)?;
    if label == LABEL_RSA_PUBLIC_KEY {
        parse_pkcs1_public_der(&der)
    } else if label == LABEL_PUBLIC_KEY {
        parse_spki_der(&der)
    } else if label == LABEL_RSA_PRIVATE_KEY {
        parse_pkcs1_private_der(&der)
    } else if label == LABEL_PRIVATE_KEY {
        parse_pkcs8_private_der(&der)
    } else if label == LABEL_ENCRYPTED_PRIVATE_KEY {
        Err(unsupported_err())
    } else {
        Err(pem_err("未対応の RSA PEM ラベルです"))
    }
}

pub(crate) fn encode_public_pem(label: &str, der: &[u8]) -> String {
    encode_pem(label, der)
}

pub(crate) fn encode_private_pem(label: &str, der: &[u8]) -> Zeroizing<String> {
    encode_pem_secret(label, der)
}
