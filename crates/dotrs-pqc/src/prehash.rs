use alloc::vec::Vec;
use core::fmt;

use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, Sha3_256, Sha3_384, Sha3_512, Sha256, Sha384,
    Sha512, Shake128, Shake256, Zeroizing,
};

const DER_OID_SHA256: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
];
const DER_OID_SHA384: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
];
const DER_OID_SHA512: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
];
const DER_OID_SHA3_256: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08,
];
const DER_OID_SHA3_384: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09,
];
const DER_OID_SHA3_512: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0A,
];
const DER_OID_SHAKE128: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0B,
];
const DER_OID_SHAKE256: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0C,
];

/// `HashML-DSA`（FIPS 204 §5.4）および `HashSLH-DSA`（FIPS 205 §10.2.1）用のプリハッシュ識別子です。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PqcPreHashAlgorithm {
    /// SHA-256（出力 32 バイト / OID `2.16.840.1.101.3.4.2.1`）
    Sha256,
    /// SHA-384（出力 48 バイト / OID `2.16.840.1.101.3.4.2.2`）
    Sha384,
    /// SHA-512（出力 64 バイト / OID `2.16.840.1.101.3.4.2.3`）
    Sha512,
    /// SHA3-256（出力 32 バイト / OID `2.16.840.1.101.3.4.2.8`）
    Sha3_256,
    /// SHA3-384（出力 48 バイト / OID `2.16.840.1.101.3.4.2.9`）
    Sha3_384,
    /// SHA3-512（出力 64 バイト / OID `2.16.840.1.101.3.4.2.10`）
    Sha3_512,
    /// SHAKE128（出力 32 バイト / OID `2.16.840.1.101.3.4.2.11`）
    Shake128,
    /// SHAKE256（出力 64 バイト / OID `2.16.840.1.101.3.4.2.12`）
    Shake256,
}

impl PqcPreHashAlgorithm {
    /// サポートする全 8 プリハッシュアルゴリズムの一覧です。
    pub const ALL: [Self; 8] = [
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
        Self::Shake128,
        Self::Shake256,
    ];

    /// アルゴリズムの標準名称を返します。
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA256",
            Self::Sha384 => "SHA384",
            Self::Sha512 => "SHA512",
            Self::Sha3_256 => "SHA3-256",
            Self::Sha3_384 => "SHA3-384",
            Self::Sha3_512 => "SHA3-512",
            Self::Shake128 => "SHAKE128",
            Self::Shake256 => "SHAKE256",
        }
    }

    /// 期待されるダイジェスト出力長（バイト単位）を返します。
    pub const fn output_size_in_bytes(self) -> usize {
        match self {
            Self::Sha256 | Self::Sha3_256 | Self::Shake128 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 | Self::Shake256 => 64,
        }
    }

    /// NIST CSOR OID ドット表記文字列を返します。
    pub const fn oid_str(self) -> &'static str {
        match self {
            Self::Sha256 => "2.16.840.1.101.3.4.2.1",
            Self::Sha384 => "2.16.840.1.101.3.4.2.2",
            Self::Sha512 => "2.16.840.1.101.3.4.2.3",
            Self::Sha3_256 => "2.16.840.1.101.3.4.2.8",
            Self::Sha3_384 => "2.16.840.1.101.3.4.2.9",
            Self::Sha3_512 => "2.16.840.1.101.3.4.2.10",
            Self::Shake128 => "2.16.840.1.101.3.4.2.11",
            Self::Shake256 => "2.16.840.1.101.3.4.2.12",
        }
    }

    /// DER エンコード済み OBJECT IDENTIFIER TLV（タグ `0x06` + 長さ `0x09` + 本体 9 バイト）を返します。
    pub const fn der_oid_tlv(self) -> &'static [u8; 11] {
        match self {
            Self::Sha256 => &DER_OID_SHA256,
            Self::Sha384 => &DER_OID_SHA384,
            Self::Sha512 => &DER_OID_SHA512,
            Self::Sha3_256 => &DER_OID_SHA3_256,
            Self::Sha3_384 => &DER_OID_SHA3_384,
            Self::Sha3_512 => &DER_OID_SHA3_512,
            Self::Shake128 => &DER_OID_SHAKE128,
            Self::Shake256 => &DER_OID_SHAKE256,
        }
    }

    /// OID ドット表記文字列から `PqcPreHashAlgorithm` を解決します。
    pub fn from_oid_str(oid: &str) -> CryptoResult<Self> {
        match oid {
            "2.16.840.1.101.3.4.2.1" => Ok(Self::Sha256),
            "2.16.840.1.101.3.4.2.2" => Ok(Self::Sha384),
            "2.16.840.1.101.3.4.2.3" => Ok(Self::Sha512),
            "2.16.840.1.101.3.4.2.8" => Ok(Self::Sha3_256),
            "2.16.840.1.101.3.4.2.9" => Ok(Self::Sha3_384),
            "2.16.840.1.101.3.4.2.10" => Ok(Self::Sha3_512),
            "2.16.840.1.101.3.4.2.11" => Ok(Self::Shake128),
            "2.16.840.1.101.3.4.2.12" => Ok(Self::Shake256),
            _ => Err(CryptoError::new(
                CryptoErrorKind::UnsupportedAlgorithm,
                "未対応の PQC プリハッシュ OID です",
            )),
        }
    }

    /// 入力メッセージをこのアルゴリズムでハッシュ化し、規定長のダイジェストを返します。
    pub fn hash_message(self, data: &[u8]) -> Zeroizing<Vec<u8>> {
        let out = match self {
            Self::Sha256 => Sha256::hash(data).to_vec(),
            Self::Sha384 => Sha384::hash(data).to_vec(),
            Self::Sha512 => Sha512::hash(data).to_vec(),
            Self::Sha3_256 => Sha3_256::hash(data).to_vec(),
            Self::Sha3_384 => Sha3_384::hash(data).to_vec(),
            Self::Sha3_512 => Sha3_512::hash(data).to_vec(),
            Self::Shake128 => Shake128::hash_to_vec(data, 32),
            Self::Shake256 => Shake256::hash_to_vec(data, 64),
        };
        Zeroizing::new(out)
    }
}

impl fmt::Display for PqcPreHashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Pure モード用のメッセージ表現 `M' = 0x00 || len(ctx) || ctx || M` を構築します。
#[allow(dead_code)]
pub(crate) fn build_pure_msg_prime(context: &[u8], data: &[u8]) -> CryptoResult<Vec<u8>> {
    if context.len() > 255 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "コンテキスト文字列長は 255 バイト以下である必要があります",
        ));
    }
    let total = 2usize
        .saturating_add(context.len())
        .saturating_add(data.len());
    let mut out = Vec::with_capacity(total);
    out.push(0x00);
    out.push(context.len() as u8);
    out.extend_from_slice(context);
    out.extend_from_slice(data);
    Ok(out)
}

/// PreHash モード用のメッセージ表現 `M' = 0x01 || len(ctx) || ctx || DER_OID || PH_M` を構築します。
#[allow(dead_code)]
pub(crate) fn build_pre_hash_msg_prime(
    context: &[u8],
    alg: PqcPreHashAlgorithm,
    hash: &[u8],
) -> CryptoResult<Vec<u8>> {
    if context.len() > 255 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "コンテキスト文字列長は 255 バイト以下である必要があります",
        ));
    }
    if hash.len() != alg.output_size_in_bytes() {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "プリハッシュのバイト長が指定アルゴリズムの出力長と一致しません",
        ));
    }
    let der_oid = alg.der_oid_tlv();
    let total = 2usize
        .saturating_add(context.len())
        .saturating_add(der_oid.len())
        .saturating_add(hash.len());
    let mut out = Vec::with_capacity(total);
    out.push(0x01);
    out.push(context.len() as u8);
    out.extend_from_slice(context);
    out.extend_from_slice(der_oid);
    out.extend_from_slice(hash);
    Ok(out)
}
