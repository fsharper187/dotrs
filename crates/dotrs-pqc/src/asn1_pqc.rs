use alloc::string::String;
use alloc::vec::Vec;

use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, Zeroizing, decode_pem, decode_pem_secret,
    encode_pem, encode_pem_secret,
};

pub(crate) const TAG_INTEGER: u8 = 0x02;
pub(crate) const TAG_BIT_STRING: u8 = 0x03;
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_OBJECT_IDENTIFIER: u8 = 0x06;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
pub(crate) const TAG_CTX_PRIMITIVE_0: u8 = 0x80;
pub(crate) const TAG_CTX_PRIMITIVE_1: u8 = 0x81;
pub(crate) const TAG_CTX_CONSTRUCTED_0: u8 = 0xA0;

pub(crate) const LABEL_PUBLIC_KEY: &str = "PUBLIC KEY";
pub(crate) const LABEL_PRIVATE_KEY: &str = "PRIVATE KEY";
pub(crate) const LABEL_ENCRYPTED_PRIVATE_KEY: &str = "ENCRYPTED PRIVATE KEY";

// NIST CSOR OID 本体 (2.16.840.1.101.3.4.*)
pub(crate) const OID_MLKEM_512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01];
pub(crate) const OID_MLKEM_768: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
pub(crate) const OID_MLKEM_1024: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03];

#[allow(dead_code)]
pub(crate) const OID_MLDSA_44: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
#[allow(dead_code)]
pub(crate) const OID_MLDSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
#[allow(dead_code)]
pub(crate) const OID_MLDSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

#[allow(dead_code)]
pub(crate) const OID_SLHDSA_SHA2_128S: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14];
#[allow(dead_code)]
pub(crate) const OID_SLHDSA_SHA2_128F: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x15];
#[allow(dead_code)]
pub(crate) const OID_SLHDSA_SHA2_192S: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x16];
#[allow(dead_code)]
pub(crate) const OID_SLHDSA_SHA2_192F: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x17];
#[allow(dead_code)]
pub(crate) const OID_SLHDSA_SHA2_256S: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x18];
#[allow(dead_code)]
pub(crate) const OID_SLHDSA_SHA2_256F: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x19];
#[allow(dead_code)]
pub(crate) const OID_SLHDSA_SHAKE_128S: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1A];
#[allow(dead_code)]
pub(crate) const OID_SLHDSA_SHAKE_128F: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1B];
#[allow(dead_code)]
pub(crate) const OID_SLHDSA_SHAKE_192S: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1C];
#[allow(dead_code)]
pub(crate) const OID_SLHDSA_SHAKE_192F: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1D];
#[allow(dead_code)]
pub(crate) const OID_SLHDSA_SHAKE_256S: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1E];
#[allow(dead_code)]
pub(crate) const OID_SLHDSA_SHAKE_256F: &[u8] =
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1F];

pub(crate) const fn der_err(message: &'static str) -> CryptoError {
    CryptoError::new(CryptoErrorKind::InvalidAsn1Der, message)
}

pub(crate) const fn pem_err(message: &'static str) -> CryptoError {
    CryptoError::new(CryptoErrorKind::InvalidPem, message)
}

pub(crate) const fn unsupported_err() -> CryptoError {
    CryptoError::new(
        CryptoErrorKind::UnsupportedAlgorithm,
        "未対応の PQC アルゴリズム OID または暗号化秘密鍵形式です",
    )
}

fn validate_oid_syntax(oid: &[u8]) -> CryptoResult<()> {
    let Some(&last) = oid.last() else {
        return Err(der_err("ASN.1 OBJECT IDENTIFIER が空です"));
    };
    if (last & 0x80) != 0 {
        return Err(der_err(
            "ASN.1 OBJECT IDENTIFIER の末尾サブ識別子が完結していません",
        ));
    }
    let mut at_start = true;
    for &b in oid {
        if at_start && b == 0x80 {
            return Err(der_err(
                "ASN.1 OBJECT IDENTIFIER に非最短サブ識別子が含まれています",
            ));
        }
        at_start = (b & 0x80) == 0;
    }
    Ok(())
}

/// 厳格な確定長 ASN.1 DER リーダーです。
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

    pub(crate) fn read_expected_tlv(&mut self, expected_tag: u8) -> CryptoResult<&'a [u8]> {
        let (tag, val) = self.read_tlv()?;
        if tag != expected_tag {
            return Err(der_err("ASN.1 DER タグが期待値と一致しません"));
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

    pub(crate) fn read_small_u8_version(&mut self) -> CryptoResult<u8> {
        let raw = self.read_expected_tlv(TAG_INTEGER)?;
        let (&first, tail) = raw
            .split_first()
            .ok_or_else(|| der_err("ASN.1 DER INTEGER が空です"))?;
        if (first & 0x80) != 0 {
            return Err(der_err("ASN.1 DER INTEGER に負数が含まれています"));
        }
        if !tail.is_empty() {
            return Err(der_err("ASN.1 DER バージョン番号が不正です"));
        }
        Ok(first)
    }

    pub(crate) fn read_oid(&mut self) -> CryptoResult<&'a [u8]> {
        let oid = self.read_expected_tlv(TAG_OBJECT_IDENTIFIER)?;
        validate_oid_syntax(oid)?;
        Ok(oid)
    }

    pub(crate) fn read_octet_string(&mut self) -> CryptoResult<&'a [u8]> {
        self.read_expected_tlv(TAG_OCTET_STRING)
    }

    pub(crate) fn parse_bit_string_body(raw: &'a [u8]) -> CryptoResult<&'a [u8]> {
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

    pub(crate) fn read_bit_string_bytes(&mut self) -> CryptoResult<&'a [u8]> {
        let raw = self.read_expected_tlv(TAG_BIT_STRING)?;
        Self::parse_bit_string_body(raw)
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

/// 秘密データ生成にも安全な自動ゼロ化バッファ付き ASN.1 DER ライターです。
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

    pub(crate) fn write_oid(&mut self, oid_body: &[u8]) {
        self.write_tlv(TAG_OBJECT_IDENTIFIER, oid_body);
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

    pub(crate) fn write_sequence(&mut self, body: &DerWriter) {
        self.write_tlv(TAG_SEQUENCE, body.as_slice());
    }

    pub(crate) fn finish_secret(self) -> Zeroizing<Vec<u8>> {
        self.buf
    }

    pub(crate) fn finish_public(mut self) -> Vec<u8> {
        core::mem::take(&mut *self.buf)
    }
}

/// `AlgorithmIdentifier` を厳格検証します（PQC 全 18 種で `parameters` は ABSENT 必須）。
pub(crate) fn read_alg_id_no_params<'a>(reader: &mut DerReader<'a>) -> CryptoResult<&'a [u8]> {
    reader.read_sequence(|alg_seq| {
        let oid = alg_seq.read_oid()?;
        if !alg_seq.is_empty() {
            return Err(der_err(
                "PQC AlgorithmIdentifier の parameters は省略必須です（NULL 等は不可）",
            ));
        }
        Ok(oid)
    })
}

/// X.509 SPKI DER を `(oid_body, raw_public_key)` に分解します。
pub(crate) fn parse_spki_raw(der: &[u8]) -> CryptoResult<(&[u8], &[u8])> {
    let mut top = DerReader::new(der);
    let pair = top.read_sequence(|seq| {
        let oid = read_alg_id_no_params(seq)?;
        let raw_pk = seq.read_bit_string_bytes()?;
        Ok((oid, raw_pk))
    })?;
    top.expect_end()?;
    Ok(pair)
}

/// PKCS#8 `PrivateKeyInfo` / `OneAsymmetricKey` DER を分解します。
pub(crate) fn parse_pkcs8_raw(der: &[u8]) -> CryptoResult<(&[u8], &[u8], Option<&[u8]>)> {
    let mut top = DerReader::new(der);
    let triple = top.read_sequence(|seq| {
        let version = seq.read_small_u8_version()?;
        if version > 1 {
            return Err(der_err(
                "PKCS#8 version は 0 (v1) または 1 (v2) である必要があります",
            ));
        }
        let oid = read_alg_id_no_params(seq)?;
        let priv_octets = seq.read_octet_string()?;
        if seq.peek_tag() == Some(TAG_CTX_CONSTRUCTED_0) {
            let attrs = seq.read_expected_tlv(TAG_CTX_CONSTRUCTED_0)?;
            let mut ar = DerReader::new(attrs);
            while !ar.is_empty() {
                let _ = ar.read_tlv()?;
            }
        }
        let v2_pub = if seq.peek_tag() == Some(TAG_CTX_PRIMITIVE_1) {
            if version != 1 {
                return Err(der_err(
                    "PKCS#8 v1 には公開鍵フィールド [1] を付与できません",
                ));
            }
            let raw_pub = seq.read_expected_tlv(TAG_CTX_PRIMITIVE_1)?;
            Some(DerReader::parse_bit_string_body(raw_pub)?)
        } else {
            None
        };
        Ok((oid, priv_octets, v2_pub))
    })?;
    top.expect_end()?;
    Ok(triple)
}

/// IETF LAMPS RFC 9881 / RFC 9935 の `PrivateKey CHOICE` を解析します。
pub(crate) enum LatticePrivateKeyChoice<'a> {
    /// `seed [0] IMPLICIT OCTET STRING`（タグ `0x80`）
    Seed(&'a [u8]),
    /// `expandedKey OCTET STRING`（タグ `0x04`）
    Expanded(&'a [u8]),
    /// `both SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }`（タグ `0x30`）
    Both { seed: &'a [u8], expanded: &'a [u8] },
}

pub(crate) fn parse_lattice_pkcs8_choice(
    priv_octets: &[u8],
) -> CryptoResult<LatticePrivateKeyChoice<'_>> {
    let mut inner = DerReader::new(priv_octets);
    let choice = match inner.peek_tag() {
        Some(TAG_CTX_PRIMITIVE_0) => {
            let seed = inner.read_expected_tlv(TAG_CTX_PRIMITIVE_0)?;
            LatticePrivateKeyChoice::Seed(seed)
        }
        Some(TAG_OCTET_STRING) => {
            let expanded = inner.read_octet_string()?;
            LatticePrivateKeyChoice::Expanded(expanded)
        }
        Some(TAG_SEQUENCE) => {
            let (seed, expanded) = inner.read_sequence(|seq| {
                let s = seq.read_octet_string()?;
                let e = seq.read_octet_string()?;
                Ok((s, e))
            })?;
            LatticePrivateKeyChoice::Both { seed, expanded }
        }
        _ => {
            return Err(der_err(
                "PKCS#8 秘密鍵の内部 CHOICE 構造（seed / expandedKey / both）が不正です",
            ));
        }
    };
    inner.expect_end()?;
    Ok(choice)
}

pub(crate) fn encode_spki_raw(oid_body: &[u8], raw_pk: &[u8]) -> Vec<u8> {
    let mut alg = DerWriter::with_capacity(oid_body.len().saturating_add(4));
    alg.write_oid(oid_body);

    let mut body = DerWriter::with_capacity(raw_pk.len().saturating_add(32));
    body.write_sequence(&alg);
    body.write_bit_string(raw_pk);

    let mut top = DerWriter::with_capacity(body.as_slice().len().saturating_add(8));
    top.write_sequence(&body);
    top.finish_public()
}

pub(crate) fn encode_pkcs8_raw(oid_body: &[u8], priv_octets: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut alg = DerWriter::with_capacity(oid_body.len().saturating_add(4));
    alg.write_oid(oid_body);

    let mut body = DerWriter::with_capacity(priv_octets.len().saturating_add(32));
    body.write_u8_integer(0);
    body.write_sequence(&alg);
    body.write_octet_string(priv_octets);

    let mut top = DerWriter::with_capacity(body.as_slice().len().saturating_add(8));
    top.write_sequence(&body);
    top.finish_secret()
}

pub(crate) fn encode_lattice_pkcs8_seed(oid_body: &[u8], seed: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut inner = DerWriter::with_capacity(seed.len().saturating_add(8));
    inner.write_tlv(TAG_CTX_PRIMITIVE_0, seed);
    encode_pkcs8_raw(oid_body, inner.as_slice())
}

pub(crate) fn encode_lattice_pkcs8_expanded(
    oid_body: &[u8],
    expanded: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut inner = DerWriter::with_capacity(expanded.len().saturating_add(8));
    inner.write_octet_string(expanded);
    encode_pkcs8_raw(oid_body, inner.as_slice())
}

pub(crate) fn encode_lattice_pkcs8_both(
    oid_body: &[u8],
    seed: &[u8],
    expanded: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut pair =
        DerWriter::with_capacity(seed.len().saturating_add(expanded.len()).saturating_add(16));
    pair.write_octet_string(seed);
    pair.write_octet_string(expanded);
    let mut inner = DerWriter::with_capacity(pair.as_slice().len().saturating_add(8));
    inner.write_sequence(&pair);
    encode_pkcs8_raw(oid_body, inner.as_slice())
}

pub(crate) fn decode_spki_pem(pem: &str) -> CryptoResult<Vec<u8>> {
    let (label, der) = decode_pem(pem)?;
    if label != LABEL_PUBLIC_KEY {
        return Err(pem_err(
            "SPKI PEM のラベルは PUBLIC KEY である必要があります",
        ));
    }
    Ok(der)
}

pub(crate) fn decode_pkcs8_pem(pem: &str) -> CryptoResult<Zeroizing<Vec<u8>>> {
    let (label, der) = decode_pem_secret(pem)?;
    if label == LABEL_ENCRYPTED_PRIVATE_KEY {
        return Err(unsupported_err());
    }
    if label != LABEL_PRIVATE_KEY {
        return Err(pem_err(
            "PKCS#8 PEM のラベルは PRIVATE KEY である必要があります",
        ));
    }
    Ok(der)
}

pub(crate) fn encode_spki_pem(der: &[u8]) -> String {
    encode_pem(LABEL_PUBLIC_KEY, der)
}

pub(crate) fn encode_pkcs8_pem(der: &[u8]) -> Zeroizing<String> {
    encode_pem_secret(LABEL_PRIVATE_KEY, der)
}

pub(crate) fn decode_any_pem(pem: &str) -> CryptoResult<(bool, Zeroizing<Vec<u8>>)> {
    let (label, der) = decode_pem_secret(pem)?;
    if label == LABEL_PUBLIC_KEY {
        Ok((false, der))
    } else if label == LABEL_PRIVATE_KEY {
        Ok((true, der))
    } else if label == LABEL_ENCRYPTED_PRIVATE_KEY {
        Err(unsupported_err())
    } else {
        Err(pem_err(
            "PEM ラベルは PUBLIC KEY または PRIVATE KEY である必要があります",
        ))
    }
}
