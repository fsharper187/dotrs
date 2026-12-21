use alloc::vec::Vec;

use crate::ct::Zeroizing;
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::pem::KeyAlgorithm;

pub(crate) const TAG_INTEGER: u8 = 0x02;
pub(crate) const TAG_BIT_STRING: u8 = 0x03;
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_OBJECT_IDENTIFIER: u8 = 0x06;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
pub(crate) const TAG_CTX_PRIMITIVE_1: u8 = 0x81;
pub(crate) const TAG_CTX_CONSTRUCTED_0: u8 = 0xA0;
pub(crate) const TAG_CTX_CONSTRUCTED_1: u8 = 0xA1;

/// `id-ecPublicKey` (`1.2.840.10045.2.1`) の DER エンコード済み本体バイト列です。
pub(crate) const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// NIST P-256 (`1.2.840.10045.3.1.7`) の DER エンコード済み本体バイト列です。
pub(crate) const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
/// `secp256k1` (`1.3.132.0.10`) の DER エンコード済み本体バイト列です。
pub(crate) const OID_SECP256K1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x0A];
/// X25519 (`1.3.101.110`) の DER エンコード済み本体バイト列です。
pub(crate) const OID_X25519: &[u8] = &[0x2B, 0x65, 0x6E];
/// Ed25519 (`1.3.101.112`) の DER エンコード済み本体バイト列です。
pub(crate) const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];

pub(crate) const fn der_err(message: &'static str) -> CryptoError {
    CryptoError::new(CryptoErrorKind::InvalidAsn1Der, message)
}

fn validate_oid_syntax(oid: &[u8]) -> CryptoResult<()> {
    let Some(&last) = oid.last() else {
        return Err(der_err("ASN.1 OBJECT IDENTIFIER の内容が空です"));
    };
    if (last & 0x80) != 0 {
        return Err(der_err(
            "ASN.1 OBJECT IDENTIFIER の末尾サブ識別子が完結していません",
        ));
    }

    let mut at_subid_start = true;
    for &b in oid {
        if at_subid_start && b == 0x80 {
            return Err(der_err(
                "ASN.1 OBJECT IDENTIFIER に非最短（冗長 0x80）サブ識別子が含まれています",
            ));
        }
        at_subid_start = (b & 0x80) == 0;
    }

    Ok(())
}

/// 100% Panic-Free で厳格な確定長 ASN.1 DER リーダーです。
pub(crate) struct DerReader<'a> {
    rest: &'a [u8],
}

impl<'a> DerReader<'a> {
    pub(crate) const fn new(input: &'a [u8]) -> Self {
        Self { rest: input }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub(crate) fn peek_tag(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    pub(crate) const fn expect_end(&self) -> CryptoResult<()> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(der_err(
                "ASN.1 DER コンテナ末尾に予期しない余剰バイトが存在します",
            ))
        }
    }

    pub(crate) fn read_tlv(&mut self) -> CryptoResult<(u8, &'a [u8])> {
        let (&tag, after_tag) = self
            .rest
            .split_first()
            .ok_or_else(|| der_err("ASN.1 DER 要素のタグ位置で入力が途切れています"))?;
        if (tag & 0x1F) == 0x1F {
            return Err(der_err("未対応の High-tag-number 形式の ASN.1 タグです"));
        }

        let (&len_head, after_len_head) = after_tag
            .split_first()
            .ok_or_else(|| der_err("ASN.1 DER 要素の長さバイトが途切れています"))?;

        let (len, after_len) = if (len_head & 0x80) == 0 {
            (usize::from(len_head), after_len_head)
        } else {
            if len_head == 0x80 {
                return Err(der_err(
                    "ASN.1 DER で不定長エンコーディング (0x80) は禁止されています",
                ));
            }
            if len_head == 0xFF {
                return Err(der_err("ASN.1 DER の予約済み長さタグ (0xFF) は不正です"));
            }

            let num_octets = usize::from(len_head & 0x7F);
            if num_octets > core::mem::size_of::<usize>() {
                return Err(der_err(
                    "ASN.1 DER の長形式バイト数が usize 幅を超過しています",
                ));
            }

            let len_bytes = after_len_head
                .get(..num_octets)
                .ok_or_else(|| der_err("ASN.1 DER 長形式のバイト列が途中で途切れています"))?;
            let next_slice = after_len_head
                .get(num_octets..)
                .ok_or_else(|| der_err("ASN.1 DER 長形式の終端境界が不正です"))?;

            if len_bytes.first() == Some(&0x00) {
                return Err(der_err(
                    "ASN.1 DER 長形式に冗長な先頭ゼロバイトが含まれています",
                ));
            }

            let mut acc: usize = 0;
            for &b in len_bytes {
                acc = acc
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(usize::from(b)))
                    .ok_or_else(|| {
                        der_err("ASN.1 DER 要素長が usize 上限をオーバーフローしました")
                    })?;
            }

            if acc < 128 {
                return Err(der_err(
                    "ASN.1 DER に非最短の長形式エンコーディング（128 未満の長形式）が含まれています",
                ));
            }

            (acc, next_slice)
        };

        let val = after_len
            .get(..len)
            .ok_or_else(|| der_err("ASN.1 DER 要素長が残余入力サイズを超過しています"))?;
        let remainder = after_len
            .get(len..)
            .ok_or_else(|| der_err("ASN.1 DER 要素の終端境界が不正です"))?;

        self.rest = remainder;
        Ok((tag, val))
    }

    pub(crate) fn read_expected_tlv(&mut self, expected_tag: u8) -> CryptoResult<&'a [u8]> {
        let (tag, val) = self.read_tlv()?;
        if tag != expected_tag {
            return Err(der_err("ASN.1 DER 要素のタグが期待値と一致しません"));
        }
        Ok(val)
    }

    pub(crate) fn read_sequence<T, F>(&mut self, f: F) -> CryptoResult<T>
    where
        F: FnOnce(&mut DerReader<'a>) -> CryptoResult<T>,
    {
        let body = self.read_expected_tlv(TAG_SEQUENCE)?;
        let mut sub = DerReader::new(body);
        let result = f(&mut sub)?;
        sub.expect_end()?;
        Ok(result)
    }

    pub(crate) fn read_context_explicit<T, F>(&mut self, expected_tag: u8, f: F) -> CryptoResult<T>
    where
        F: FnOnce(&mut DerReader<'a>) -> CryptoResult<T>,
    {
        let body = self.read_expected_tlv(expected_tag)?;
        let mut sub = DerReader::new(body);
        let result = f(&mut sub)?;
        sub.expect_end()?;
        Ok(result)
    }

    pub(crate) fn read_uint_bytes(&mut self) -> CryptoResult<&'a [u8]> {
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
                        "ASN.1 DER INTEGER に冗長な先頭ゼロバイトが含まれています",
                    ));
                }
                return Ok(tail);
            }
        }

        Ok(raw)
    }

    pub(crate) fn read_small_u8_version(&mut self) -> CryptoResult<u8> {
        let bytes = self.read_uint_bytes()?;
        if bytes.len() != 1 {
            return Err(der_err(
                "ASN.1 DER バージョン番号が 1 バイト範囲を超えています",
            ));
        }
        let Some(&v) = bytes.first() else {
            return Err(der_err("ASN.1 DER バージョン番号が空です"));
        };
        Ok(v)
    }

    pub(crate) fn read_octet_string(&mut self) -> CryptoResult<&'a [u8]> {
        self.read_expected_tlv(TAG_OCTET_STRING)
    }

    pub(crate) fn parse_bit_string_body(raw: &'a [u8]) -> CryptoResult<&'a [u8]> {
        let (&unused_bits, payload) = raw
            .split_first()
            .ok_or_else(|| der_err("ASN.1 DER BIT STRING の内容が空です"))?;
        if unused_bits != 0 {
            return Err(der_err(
                "ASN.1 DER BIT STRING の unused_bits は 0 である必要があります",
            ));
        }
        Ok(payload)
    }

    pub(crate) fn read_bit_string_bytes(&mut self) -> CryptoResult<&'a [u8]> {
        let raw = self.read_expected_tlv(TAG_BIT_STRING)?;
        Self::parse_bit_string_body(raw)
    }

    pub(crate) fn read_oid(&mut self) -> CryptoResult<&'a [u8]> {
        let oid = self.read_expected_tlv(TAG_OBJECT_IDENTIFIER)?;
        validate_oid_syntax(oid)?;
        Ok(oid)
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

/// 秘密データ生成にも安全な自動ゼロ化バッファ付きの ASN.1 DER ライターです。
pub(crate) struct DerWriter {
    buf: Zeroizing<Vec<u8>>,
}

impl DerWriter {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Zeroizing::new(Vec::with_capacity(cap)),
        }
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        self.buf.as_slice()
    }

    pub(crate) fn write_tlv(&mut self, tag: u8, value: &[u8]) {
        self.buf.push(tag);
        push_der_len(&mut self.buf, value.len());
        self.buf.extend_from_slice(value);
    }

    pub(crate) fn write_u8_integer(&mut self, val: u8) {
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

    pub(crate) fn write_octet_string(&mut self, bytes: &[u8]) {
        self.write_tlv(TAG_OCTET_STRING, bytes);
    }

    pub(crate) fn write_bit_string(&mut self, bytes: &[u8]) {
        self.buf.push(TAG_BIT_STRING);
        push_der_len(&mut self.buf, bytes.len().saturating_add(1));
        self.buf.push(0x00);
        self.buf.extend_from_slice(bytes);
    }

    pub(crate) fn write_oid(&mut self, oid_body: &[u8]) {
        self.write_tlv(TAG_OBJECT_IDENTIFIER, oid_body);
    }

    pub(crate) fn write_sequence(&mut self, body: &DerWriter) {
        self.write_tlv(TAG_SEQUENCE, body.as_slice());
    }

    pub(crate) fn write_context_explicit(&mut self, tag: u8, body: &DerWriter) {
        self.write_tlv(tag, body.as_slice());
    }

    pub(crate) fn finish_secret(self) -> Zeroizing<Vec<u8>> {
        self.buf
    }

    pub(crate) fn finish_public(mut self) -> Vec<u8> {
        core::mem::take(&mut *self.buf)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ParsedAlg {
    Supported(KeyAlgorithm),
    Unsupported,
}

pub(crate) fn parse_curve_oid(curve_oid: &[u8]) -> CryptoResult<ParsedAlg> {
    if curve_oid == OID_P256 {
        Ok(ParsedAlg::Supported(KeyAlgorithm::P256))
    } else if curve_oid == OID_SECP256K1 {
        Ok(ParsedAlg::Supported(KeyAlgorithm::Secp256k1))
    } else if curve_oid == OID_EC_PUBLIC_KEY || curve_oid == OID_ED25519 || curve_oid == OID_X25519
    {
        Err(der_err(
            "楕円曲線 OID の位置に不正なアルゴリズム OID が指定されています",
        ))
    } else {
        Ok(ParsedAlg::Unsupported)
    }
}

pub(crate) fn parse_algorithm_identifier(reader: &mut DerReader<'_>) -> CryptoResult<ParsedAlg> {
    reader.read_sequence(|alg_seq| {
        let alg_oid = alg_seq.read_oid()?;
        if alg_oid == OID_ED25519 {
            if !alg_seq.is_empty() {
                return Err(der_err(
                    "Ed25519 AlgorithmIdentifier に不要な parameters が含まれています",
                ));
            }
            return Ok(ParsedAlg::Supported(KeyAlgorithm::Ed25519));
        }
        if alg_oid == OID_X25519 {
            if !alg_seq.is_empty() {
                return Err(der_err(
                    "X25519 AlgorithmIdentifier に不要な parameters が含まれています",
                ));
            }
            return Ok(ParsedAlg::Supported(KeyAlgorithm::X25519));
        }
        if alg_oid == OID_EC_PUBLIC_KEY {
            let curve_oid = alg_seq.read_oid()?;
            return parse_curve_oid(curve_oid);
        }
        if alg_oid == OID_P256 || alg_oid == OID_SECP256K1 {
            return Err(der_err(
                "AlgorithmIdentifier のアルゴリズム OID 位置に曲線 OID が直接指定されています",
            ));
        }

        while !alg_seq.is_empty() {
            let _ = alg_seq.read_tlv()?;
        }
        Ok(ParsedAlg::Unsupported)
    })
}

pub(crate) fn encode_curve25519_spki_der(alg_oid: &[u8], pub_32b: &[u8; 32]) -> Vec<u8> {
    let mut alg = DerWriter::with_capacity(8);
    alg.write_oid(alg_oid);

    let mut spki = DerWriter::with_capacity(48);
    spki.write_sequence(&alg);
    spki.write_bit_string(pub_32b);

    let mut top = DerWriter::with_capacity(50);
    top.write_sequence(&spki);
    top.finish_public()
}

pub(crate) fn encode_ec_spki_der(curve_oid: &[u8], pub_65b: &[u8; 65]) -> Vec<u8> {
    let mut alg = DerWriter::with_capacity(24);
    alg.write_oid(OID_EC_PUBLIC_KEY);
    alg.write_oid(curve_oid);

    let mut spki = DerWriter::with_capacity(96);
    spki.write_sequence(&alg);
    spki.write_bit_string(pub_65b);

    let mut top = DerWriter::with_capacity(100);
    top.write_sequence(&spki);
    top.finish_public()
}

pub(crate) fn encode_curve25519_pkcs8_der(
    alg_oid: &[u8],
    raw_32b: &[u8; 32],
) -> Zeroizing<Vec<u8>> {
    let mut alg = DerWriter::with_capacity(8);
    alg.write_oid(alg_oid);

    let mut inner_oct = DerWriter::with_capacity(36);
    inner_oct.write_octet_string(raw_32b);

    let mut pkcs8 = DerWriter::with_capacity(48);
    pkcs8.write_u8_integer(0);
    pkcs8.write_sequence(&alg);
    pkcs8.write_octet_string(inner_oct.as_slice());

    let mut top = DerWriter::with_capacity(52);
    top.write_sequence(&pkcs8);
    top.finish_secret()
}

pub(crate) fn encode_ec_sec1_der(
    curve_oid: Option<&[u8]>,
    secret_32b: &[u8; 32],
    pub_65b: &[u8; 65],
) -> Zeroizing<Vec<u8>> {
    let mut body = DerWriter::with_capacity(128);
    body.write_u8_integer(1);
    body.write_octet_string(secret_32b);

    if let Some(oid) = curve_oid {
        let mut p_ctx = DerWriter::with_capacity(16);
        p_ctx.write_oid(oid);
        body.write_context_explicit(TAG_CTX_CONSTRUCTED_0, &p_ctx);
    }

    let mut pub_ctx = DerWriter::with_capacity(72);
    pub_ctx.write_bit_string(pub_65b);
    body.write_context_explicit(TAG_CTX_CONSTRUCTED_1, &pub_ctx);

    let mut top = DerWriter::with_capacity(136);
    top.write_sequence(&body);
    top.finish_secret()
}

pub(crate) fn encode_ec_pkcs8_der(
    curve_oid: &[u8],
    secret_32b: &[u8; 32],
    pub_65b: &[u8; 65],
) -> Zeroizing<Vec<u8>> {
    let mut alg = DerWriter::with_capacity(24);
    alg.write_oid(OID_EC_PUBLIC_KEY);
    alg.write_oid(curve_oid);

    let inner_ec = encode_ec_sec1_der(None, secret_32b, pub_65b);

    let mut pkcs8 = DerWriter::with_capacity(160);
    pkcs8.write_u8_integer(0);
    pkcs8.write_sequence(&alg);
    pkcs8.write_octet_string(&inner_ec);

    let mut top = DerWriter::with_capacity(168);
    top.write_sequence(&pkcs8);
    top.finish_secret()
}
