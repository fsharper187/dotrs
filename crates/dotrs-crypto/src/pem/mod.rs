pub(crate) mod der;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::ct::{Zeroizing, fixed_time_eq, zeroize_bytes};
use crate::ecc::{
    Ed25519SigningKey, Ed25519VerifyingKey, P256SigningKey, P256VerifyingKey, Secp256k1SigningKey,
    Secp256k1VerifyingKey, X25519PublicKey, X25519SecretKey,
};
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::pem::der::{
    DerReader, ParsedAlg, TAG_CTX_CONSTRUCTED_0, TAG_CTX_CONSTRUCTED_1, TAG_CTX_PRIMITIVE_1,
    der_err, parse_algorithm_identifier, parse_curve_oid,
};
pub(crate) use crate::pem::der::{
    encode_curve25519_pkcs8_der, encode_curve25519_spki_der, encode_ec_pkcs8_der,
    encode_ec_sec1_der, encode_ec_spki_der,
};

const LABEL_PRIVATE_KEY: &str = "PRIVATE KEY";
const LABEL_EC_PRIVATE_KEY: &str = "EC PRIVATE KEY";
const LABEL_ENCRYPTED_PRIVATE_KEY: &str = "ENCRYPTED PRIVATE KEY";
const LABEL_PUBLIC_KEY: &str = "PUBLIC KEY";

/// PEM / ASN.1 DER 鍵パーサーが対応する楕円曲線アルゴリズム種別です。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyAlgorithm {
    /// NIST P-256 (`secp256r1` / `prime256v1`)
    P256,
    /// `secp256k1`
    Secp256k1,
    /// Ed25519 (RFC 8032 / RFC 8410)
    Ed25519,
    /// X25519 (RFC 7748 / RFC 8410)
    X25519,
}

/// 統一表現の秘密鍵列挙型です（`Debug` 出力は常に秘匿されます）。
#[derive(Clone)]
pub enum PrivateKey {
    /// NIST P-256 秘密鍵
    P256(P256SigningKey),
    /// `secp256k1` 秘密鍵
    Secp256k1(Secp256k1SigningKey),
    /// Ed25519 秘密鍵
    Ed25519(Ed25519SigningKey),
    /// X25519 秘密鍵
    X25519(X25519SecretKey),
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey([REDACTED])")
    }
}

/// 統一表現の公開鍵列挙型です。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// NIST P-256 公開鍵
    P256(P256VerifyingKey),
    /// `secp256k1` 公開鍵
    Secp256k1(Secp256k1VerifyingKey),
    /// Ed25519 公開鍵
    Ed25519(Ed25519VerifyingKey),
    /// X25519 公開鍵
    X25519(X25519PublicKey),
}

const fn pem_err(message: &'static str) -> CryptoError {
    CryptoError::new(CryptoErrorKind::InvalidPem, message)
}

const fn unsupported_err() -> CryptoError {
    CryptoError::new(
        CryptoErrorKind::UnsupportedAlgorithm,
        "未対応の暗号アルゴリズムまたは曲線 OID です（D-44 により拡張暗号は別クレート分離対象です）",
    )
}

const fn encode_b64_val(v: u8) -> u8 {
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

fn validate_pem_label(label: &str) -> CryptoResult<()> {
    let bytes = label.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(pem_err("PEM ラベルが空です"));
    };
    let Some(&last) = bytes.last() else {
        return Err(pem_err("PEM ラベルが空です"));
    };
    if first == b' ' || first == b'-' || last == b' ' || last == b'-' {
        return Err(pem_err(
            "PEM ラベルの先頭または末尾に空白・ハイフンは使用できません",
        ));
    }

    let mut prev_space = false;
    for &b in bytes {
        if b == b' ' {
            if prev_space {
                return Err(pem_err("PEM ラベル内に連続した空白は使用できません"));
            }
            prev_space = true;
        } else if (0x21..=0x7E).contains(&b) {
            prev_space = false;
        } else {
            return Err(pem_err("PEM ラベルに使用できない文字が含まれています"));
        }
    }
    Ok(())
}

fn is_horizontal_ws(line: &str) -> bool {
    line.bytes().all(|b| b == b' ' || b == b'\t')
}

fn decode_b64_quantum(q: &[u8; 4], out: &mut Vec<u8>) -> CryptoResult<bool> {
    let [b0, b1, b2, b3] = *q;
    if b0 == b'=' || b1 == b'=' {
        return Err(pem_err("PEM Base64 のパディング '=' の位置が不正です"));
    }

    let v0 =
        decode_b64_val(b0).ok_or_else(|| pem_err("PEM Base64 に不正な文字が含まれています"))?;
    let v1 =
        decode_b64_val(b1).ok_or_else(|| pem_err("PEM Base64 に不正な文字が含まれています"))?;

    if b2 == b'=' {
        if b3 != b'=' {
            return Err(pem_err("PEM Base64 のパディング形式が不正です"));
        }
        if (v1 & 0x0F) != 0 {
            return Err(pem_err("PEM Base64 の余りビットがゼロではありません"));
        }
        out.push((v0 << 2) | (v1 >> 4));
        return Ok(true);
    }

    let v2 =
        decode_b64_val(b2).ok_or_else(|| pem_err("PEM Base64 に不正な文字が含まれています"))?;
    if b3 == b'=' {
        if (v2 & 0x03) != 0 {
            return Err(pem_err("PEM Base64 の余りビットがゼロではありません"));
        }
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        return Ok(true);
    }

    let v3 =
        decode_b64_val(b3).ok_or_else(|| pem_err("PEM Base64 に不正な文字が含まれています"))?;
    out.push((v0 << 2) | (v1 >> 4));
    out.push((v1 << 4) | (v2 >> 2));
    out.push((v2 << 6) | v3);
    Ok(false)
}

/// 秘密鍵向けの PEM テキストを検証・デコードし、`(ラベル, 自動ゼロ化 DER バイト列)` を返します。
pub fn decode_pem_secret(pem: &str) -> CryptoResult<(String, Zeroizing<Vec<u8>>)> {
    if pem.is_empty() {
        return Err(pem_err("PEM 入力が空です"));
    }

    let cap = (pem.len() / 4).saturating_mul(3).saturating_add(4);
    let mut out = Zeroizing::new(Vec::with_capacity(cap));
    let mut quantum = Zeroizing::new([0u8; 4]);
    let mut q_len: usize = 0;
    let mut seen_padding = false;
    let mut has_b64_data = false;

    let mut begin_label: Option<&str> = None;
    let mut end_seen = false;

    for raw_line in pem.split('\n') {
        let line = match raw_line.strip_suffix('\r') {
            Some(trimmed) => trimmed,
            None => raw_line,
        };
        if line.contains('\r') {
            return Err(pem_err("PEM 行の途中に不正な CR 文字が含まれています"));
        }

        if begin_label.is_none() {
            if is_horizontal_ws(line) {
                continue;
            }
            let Some(rest) = line.strip_prefix("-----BEGIN ") else {
                return Err(pem_err("PEM ヘッダの前に不正なデータが存在します"));
            };
            let Some(label) = rest.strip_suffix("-----") else {
                return Err(pem_err("PEM BEGIN ヘッダの終端が不正です"));
            };
            validate_pem_label(label)?;
            begin_label = Some(label);
            continue;
        }

        if end_seen {
            if !is_horizontal_ws(line) {
                return Err(pem_err("PEM フッタの後に予期しない余剰データが存在します"));
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix("-----END ") {
            let Some(end_label) = rest.strip_suffix("-----") else {
                return Err(pem_err("PEM END フッタの終端が不正です"));
            };
            validate_pem_label(end_label)?;
            if Some(end_label) != begin_label {
                return Err(pem_err("PEM の BEGIN ラベルと END ラベルが一致しません"));
            }
            end_seen = true;
            continue;
        }

        if line.is_empty() || line.starts_with("-----") {
            return Err(pem_err("PEM Base64 ボディ内に不正な行が含まれています"));
        }

        for &b in line.as_bytes() {
            if seen_padding {
                return Err(pem_err("PEM Base64 パディングの後に余分な文字が存在します"));
            }
            has_b64_data = true;
            if let Some(slot) = quantum.get_mut(q_len) {
                *slot = b;
            }
            q_len = q_len.saturating_add(1);
            if q_len == 4 {
                seen_padding = decode_b64_quantum(&quantum, &mut out)?;
                q_len = 0;
            }
        }
    }

    let Some(label) = begin_label else {
        return Err(pem_err("PEM BEGIN ヘッダが見つかりません"));
    };
    if !end_seen {
        return Err(pem_err("PEM END フッタが見つかりません"));
    }
    if q_len != 0 {
        return Err(pem_err("PEM Base64 の文字数が 4 の倍数ではありません"));
    }
    if !has_b64_data || out.is_empty() {
        return Err(pem_err("PEM Base64 ボディが空です"));
    }

    Ok((String::from(label), out))
}

/// PEM テキストを検証・デコードし、`(ラベル, DER バイト列)` を返します。
pub fn decode_pem(pem: &str) -> CryptoResult<(String, Vec<u8>)> {
    let (label, mut der) = decode_pem_secret(pem)?;
    Ok((label, core::mem::take(&mut *der)))
}

/// 秘密鍵向けのラベルと DER バイト列を 64 文字折り返し PEM（`Zeroizing<String>`）へエンコードします。
pub fn encode_pem_secret(label: &str, der: &[u8]) -> Zeroizing<String> {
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

    let mut out = Zeroizing::new(String::with_capacity(cap));
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");

    let mut line_col: usize = 0;
    let mut enc = [0u8; 4];

    for chunk in der.chunks(3) {
        let count = match chunk {
            [b0, b1, b2] => {
                enc = [
                    encode_b64_val(b0 >> 2),
                    encode_b64_val(((b0 & 0x03) << 4) | (b1 >> 4)),
                    encode_b64_val(((b1 & 0x0F) << 2) | (b2 >> 6)),
                    encode_b64_val(b2 & 0x3F),
                ];
                4
            }
            [b0, b1] => {
                enc = [
                    encode_b64_val(b0 >> 2),
                    encode_b64_val(((b0 & 0x03) << 4) | (b1 >> 4)),
                    encode_b64_val((b1 & 0x0F) << 2),
                    b'=',
                ];
                4
            }
            [b0] => {
                enc = [
                    encode_b64_val(b0 >> 2),
                    encode_b64_val((b0 & 0x03) << 4),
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
                line_col = line_col.saturating_add(1);
                if line_col == 64 {
                    out.push('\n');
                    line_col = 0;
                }
            }
        }
    }

    zeroize_bytes(&mut enc);

    if line_col > 0 {
        out.push('\n');
    }

    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// ラベルと DER バイト列を 64 文字折り返し PEM 文字列へエンコードします。
pub fn encode_pem(label: &str, der: &[u8]) -> String {
    let mut pem = encode_pem_secret(label, der);
    core::mem::take(&mut *pem)
}

fn decode_private_pem_expected(
    pem: &str,
    expected_label: &str,
    err_msg: &'static str,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    let (label, der) = decode_pem_secret(pem)?;
    if label == LABEL_ENCRYPTED_PRIVATE_KEY {
        return Err(unsupported_err());
    }
    if label != expected_label {
        return Err(pem_err(err_msg));
    }
    Ok(der)
}

pub(crate) fn decode_pkcs8_pem_label(pem: &str) -> CryptoResult<Zeroizing<Vec<u8>>> {
    decode_private_pem_expected(
        pem,
        LABEL_PRIVATE_KEY,
        "PKCS#8 PEM のラベルは PRIVATE KEY である必要があります",
    )
}

pub(crate) fn decode_sec1_pem_label(pem: &str) -> CryptoResult<Zeroizing<Vec<u8>>> {
    decode_private_pem_expected(
        pem,
        LABEL_EC_PRIVATE_KEY,
        "SEC1 PEM のラベルは EC PRIVATE KEY である必要があります",
    )
}

pub(crate) fn decode_spki_pem_label(pem: &str) -> CryptoResult<Vec<u8>> {
    let (label, der) = decode_pem(pem)?;
    if label != LABEL_PUBLIC_KEY {
        return Err(pem_err(
            "SPKI PEM のラベルは PUBLIC KEY である必要があります",
        ));
    }
    Ok(der)
}

fn verify_ec_pub_match(key: &PrivateKey, pub_bytes: &[u8], msg: &'static str) -> CryptoResult<()> {
    match key {
        PrivateKey::P256(sk) => {
            let parsed = P256VerifyingKey::from_sec1_bytes(pub_bytes)?;
            if parsed != sk.verifying_key() {
                return Err(CryptoError::new(CryptoErrorKind::InvalidPrivateKey, msg));
            }
        }
        PrivateKey::Secp256k1(sk) => {
            let parsed = Secp256k1VerifyingKey::from_sec1_bytes(pub_bytes)?;
            if parsed != sk.verifying_key() {
                return Err(CryptoError::new(CryptoErrorKind::InvalidPrivateKey, msg));
            }
        }
        PrivateKey::Ed25519(sk) => {
            if pub_bytes.len() != 32 || !fixed_time_eq(&sk.verifying_key().to_bytes(), pub_bytes) {
                return Err(CryptoError::new(CryptoErrorKind::InvalidPrivateKey, msg));
            }
        }
        PrivateKey::X25519(sk) => {
            if pub_bytes.len() != 32 || !fixed_time_eq(&sk.public_key().to_bytes(), pub_bytes) {
                return Err(CryptoError::new(CryptoErrorKind::InvalidPrivateKey, msg));
            }
        }
    }
    Ok(())
}

fn parse_sec1_der_inner(
    der: &[u8],
    expected_curve: Option<KeyAlgorithm>,
    require_params: bool,
    in_pkcs8: bool,
) -> CryptoResult<PrivateKey> {
    let mut top = DerReader::new(der);
    let (priv_octets, opt_curve_oid, opt_pub) = top.read_sequence(|seq| {
        let version = seq.read_small_u8_version()?;
        if version != 1 {
            return Err(der_err(
                "SEC1 ECPrivateKey の version は 1 である必要があります",
            ));
        }
        let priv_octets = seq.read_octet_string()?;
        let opt_curve_oid = if seq.peek_tag() == Some(TAG_CTX_CONSTRUCTED_0) {
            Some(seq.read_context_explicit(TAG_CTX_CONSTRUCTED_0, |ctx| ctx.read_oid())?)
        } else {
            None
        };
        let opt_pub =
            if seq.peek_tag() == Some(TAG_CTX_CONSTRUCTED_1) {
                Some(seq.read_context_explicit(TAG_CTX_CONSTRUCTED_1, |ctx| {
                    ctx.read_bit_string_bytes()
                })?)
            } else {
                None
            };
        Ok((priv_octets, opt_curve_oid, opt_pub))
    })?;
    top.expect_end()?;

    let curve = match opt_curve_oid {
        Some(oid) => match parse_curve_oid(oid)? {
            ParsedAlg::Supported(c) => {
                if let Some(exp) = expected_curve {
                    if c != exp {
                        let msg = if in_pkcs8 {
                            "PKCS#8 外側曲線 OID と内側 ECPrivateKey の曲線 OID が一致しません"
                        } else {
                            "SEC1 秘密鍵の曲線 OID が要求された鍵型と一致しません"
                        };
                        return Err(CryptoError::new(CryptoErrorKind::InvalidPrivateKey, msg));
                    }
                }
                c
            }
            ParsedAlg::Unsupported => {
                if in_pkcs8 {
                    return Err(CryptoError::new(
                        CryptoErrorKind::InvalidPrivateKey,
                        "PKCS#8 外側曲線 OID と内側 ECPrivateKey の曲線 OID が一致しません",
                    ));
                }
                return Err(unsupported_err());
            }
        },
        None => {
            if require_params {
                return Err(der_err(
                    "汎用 SEC1 秘密鍵には曲線 OID パラメータ [0] が必須です",
                ));
            }
            expected_curve.ok_or_else(|| der_err("SEC1 秘密鍵の曲線 OID が特定できません"))?
        }
    };

    if priv_octets.is_empty() || priv_octets.len() > 32 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "EC 秘密鍵のバイト長が不正です (1..=32 バイト)",
        ));
    }

    let mut raw_key = Zeroizing::new([0u8; 32]);
    let offset = 32usize.saturating_sub(priv_octets.len());
    if let Some(dst) = raw_key.get_mut(offset..) {
        dst.copy_from_slice(priv_octets);
    }

    let key = match curve {
        KeyAlgorithm::P256 => PrivateKey::P256(P256SigningKey::from_bytes(&raw_key)?),
        KeyAlgorithm::Secp256k1 => {
            PrivateKey::Secp256k1(Secp256k1SigningKey::from_bytes(&raw_key)?)
        }
        KeyAlgorithm::Ed25519 | KeyAlgorithm::X25519 => {
            return Err(der_err("SEC1 形式は Curve25519 鍵では使用できません"));
        }
    };

    if let Some(pub_bytes) = opt_pub {
        verify_ec_pub_match(
            &key,
            pub_bytes,
            "ECPrivateKey 内の公開鍵が秘密鍵から導出した公開鍵と一致しません",
        )?;
    }

    Ok(key)
}

pub(crate) fn parse_p256_sec1_der(der: &[u8]) -> CryptoResult<P256SigningKey> {
    match parse_sec1_der_inner(der, Some(KeyAlgorithm::P256), false, false)? {
        PrivateKey::P256(sk) => Ok(sk),
        _ => Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "P-256 秘密鍵ではありません",
        )),
    }
}

pub(crate) fn parse_secp256k1_sec1_der(der: &[u8]) -> CryptoResult<Secp256k1SigningKey> {
    match parse_sec1_der_inner(der, Some(KeyAlgorithm::Secp256k1), false, false)? {
        PrivateKey::Secp256k1(sk) => Ok(sk),
        _ => Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "secp256k1 秘密鍵ではありません",
        )),
    }
}

impl PrivateKey {
    /// この秘密鍵の暗号アルゴリズム種別を返します。
    pub const fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::P256(_) => KeyAlgorithm::P256,
            Self::Secp256k1(_) => KeyAlgorithm::Secp256k1,
            Self::Ed25519(_) => KeyAlgorithm::Ed25519,
            Self::X25519(_) => KeyAlgorithm::X25519,
        }
    }

    /// この秘密鍵に対応する公開鍵を導出します。
    pub fn public_key(&self) -> PublicKey {
        match self {
            Self::P256(sk) => PublicKey::P256(sk.verifying_key()),
            Self::Secp256k1(sk) => PublicKey::Secp256k1(sk.verifying_key()),
            Self::Ed25519(sk) => PublicKey::Ed25519(sk.verifying_key()),
            Self::X25519(sk) => PublicKey::X25519(sk.public_key()),
        }
    }

    /// PKCS#8 (`PrivateKeyInfo` / `OneAsymmetricKey`) DER バイト列から秘密鍵を読み込みます。
    pub fn from_pkcs8_der(der: &[u8]) -> CryptoResult<Self> {
        let mut top = DerReader::new(der);
        let (parsed_alg, priv_octets, v2_pub) = top.read_sequence(|seq| {
            let version = seq.read_small_u8_version()?;
            if version > 1 {
                return Err(der_err(
                    "PKCS#8 version は 0 (v1) または 1 (v2) である必要があります",
                ));
            }

            let parsed_alg = parse_algorithm_identifier(seq)?;
            let priv_octets = seq.read_octet_string()?;

            if seq.peek_tag() == Some(TAG_CTX_CONSTRUCTED_0) {
                let attrs = seq.read_expected_tlv(TAG_CTX_CONSTRUCTED_0)?;
                let mut attr_reader = DerReader::new(attrs);
                while !attr_reader.is_empty() {
                    let _ = attr_reader.read_tlv()?;
                }
            }

            let v2_pub = if seq.peek_tag() == Some(TAG_CTX_PRIMITIVE_1) {
                if version != 1 {
                    return Err(der_err(
                        "PKCS#8 v1 には [1] publicKey フィールドを付与できません",
                    ));
                }
                let raw_pub = seq.read_expected_tlv(TAG_CTX_PRIMITIVE_1)?;
                Some(DerReader::parse_bit_string_body(raw_pub)?)
            } else {
                None
            };

            Ok((parsed_alg, priv_octets, v2_pub))
        })?;
        top.expect_end()?;

        let alg = match parsed_alg {
            ParsedAlg::Supported(a) => a,
            ParsedAlg::Unsupported => return Err(unsupported_err()),
        };

        let key = match alg {
            KeyAlgorithm::Ed25519 => {
                let mut inner = DerReader::new(priv_octets);
                let raw_32 = inner.read_octet_string()?;
                inner.expect_end()?;
                Self::Ed25519(Ed25519SigningKey::from_slice(raw_32)?)
            }
            KeyAlgorithm::X25519 => {
                let mut inner = DerReader::new(priv_octets);
                let raw_32 = inner.read_octet_string()?;
                inner.expect_end()?;
                Self::X25519(X25519SecretKey::from_slice(raw_32)?)
            }
            KeyAlgorithm::P256 | KeyAlgorithm::Secp256k1 => {
                parse_sec1_der_inner(priv_octets, Some(alg), false, true)?
            }
        };

        if let Some(pub_bytes) = v2_pub {
            verify_ec_pub_match(
                &key,
                pub_bytes,
                "PKCS#8 v2 の公開鍵が秘密鍵から導出した公開鍵と一致しません",
            )?;
        }

        Ok(key)
    }

    /// PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`) 文字列から秘密鍵を読み込みます。
    pub fn from_pkcs8_pem(pem: &str) -> CryptoResult<Self> {
        let der = decode_pkcs8_pem_label(pem)?;
        Self::from_pkcs8_der(&der)
    }

    /// SEC1 (`ECPrivateKey`) DER バイト列から秘密鍵を読み込みます（曲線識別 OID `[0]` 必須）。
    pub fn from_sec1_der(der: &[u8]) -> CryptoResult<Self> {
        parse_sec1_der_inner(der, None, true, false)
    }

    /// SEC1 PEM (`-----BEGIN EC PRIVATE KEY-----`) 文字列から秘密鍵を読み込みます。
    pub fn from_sec1_pem(pem: &str) -> CryptoResult<Self> {
        let der = decode_sec1_pem_label(pem)?;
        Self::from_sec1_der(&der)
    }

    /// PEM ラベルを自動判別して PKCS#8 または SEC1 形式の秘密鍵を読み込みます。
    pub fn from_pem(pem: &str) -> CryptoResult<Self> {
        let (label, der) = decode_pem_secret(pem)?;
        if label == LABEL_PRIVATE_KEY {
            Self::from_pkcs8_der(&der)
        } else if label == LABEL_EC_PRIVATE_KEY {
            Self::from_sec1_der(&der)
        } else if label == LABEL_ENCRYPTED_PRIVATE_KEY {
            Err(unsupported_err())
        } else {
            Err(pem_err(
                "秘密鍵 PEM のラベルが PRIVATE KEY または EC PRIVATE KEY ではありません",
            ))
        }
    }

    /// 秘密鍵を PKCS#8 DER バイト列（自動ゼロ化ラッパー付き）へエンコードします。
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::P256(sk) => sk.to_pkcs8_der(),
            Self::Secp256k1(sk) => sk.to_pkcs8_der(),
            Self::Ed25519(sk) => sk.to_pkcs8_der(),
            Self::X25519(sk) => sk.to_pkcs8_der(),
        }
    }

    /// 秘密鍵を PKCS#8 PEM 文字列（自動ゼロ化ラッパー付き）へエンコードします。
    pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        let der = self.to_pkcs8_der();
        encode_pem_secret(LABEL_PRIVATE_KEY, &der)
    }
}

impl PublicKey {
    /// この公開鍵の暗号アルゴリズム種別を返します。
    pub const fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::P256(_) => KeyAlgorithm::P256,
            Self::Secp256k1(_) => KeyAlgorithm::Secp256k1,
            Self::Ed25519(_) => KeyAlgorithm::Ed25519,
            Self::X25519(_) => KeyAlgorithm::X25519,
        }
    }

    /// SPKI (`SubjectPublicKeyInfo`) DER バイト列から公開鍵を読み込みます。
    pub fn from_spki_der(der: &[u8]) -> CryptoResult<Self> {
        let mut top = DerReader::new(der);
        let (parsed_alg, key_bytes) = top.read_sequence(|seq| {
            let parsed_alg = parse_algorithm_identifier(seq)?;
            let key_bytes = seq.read_bit_string_bytes()?;
            Ok((parsed_alg, key_bytes))
        })?;
        top.expect_end()?;

        let alg = match parsed_alg {
            ParsedAlg::Supported(a) => a,
            ParsedAlg::Unsupported => return Err(unsupported_err()),
        };

        match alg {
            KeyAlgorithm::P256 => Ok(Self::P256(P256VerifyingKey::from_sec1_bytes(key_bytes)?)),
            KeyAlgorithm::Secp256k1 => Ok(Self::Secp256k1(Secp256k1VerifyingKey::from_sec1_bytes(
                key_bytes,
            )?)),
            KeyAlgorithm::Ed25519 => Ok(Self::Ed25519(Ed25519VerifyingKey::from_slice(key_bytes)?)),
            KeyAlgorithm::X25519 => Ok(Self::X25519(X25519PublicKey::from_slice(key_bytes)?)),
        }
    }

    /// SPKI PEM (`-----BEGIN PUBLIC KEY-----`) 文字列から公開鍵を読み込みます。
    pub fn from_spki_pem(pem: &str) -> CryptoResult<Self> {
        let der = decode_spki_pem_label(pem)?;
        Self::from_spki_der(&der)
    }

    /// 公開鍵を SPKI DER バイト列へエンコードします。
    pub fn to_spki_der(&self) -> Vec<u8> {
        match self {
            Self::P256(vk) => vk.to_spki_der(),
            Self::Secp256k1(vk) => vk.to_spki_der(),
            Self::Ed25519(vk) => vk.to_spki_der(),
            Self::X25519(pk) => pk.to_spki_der(),
        }
    }

    /// 公開鍵を SPKI PEM 文字列へエンコードします。
    pub fn to_spki_pem(&self) -> String {
        encode_pem(LABEL_PUBLIC_KEY, &self.to_spki_der())
    }
}
