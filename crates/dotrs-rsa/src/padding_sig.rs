use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;

use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, RandomNumberGenerator, Zeroizing, fixed_time_eq,
    zeroize_bytes,
};

use crate::params::{RsaHashAlgorithm, mgf1_xor};

// RFC 8017 §9.2 DigestInfo DER プレフィックス（明示 NULL: 05 00 付き）
const PREFIX_SHA1: &[u8] = &[
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
];
const PREFIX_SHA256: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const PREFIX_SHA384: &[u8] = &[
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];
const PREFIX_SHA512: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

// RFC 9688 DigestInfo DER プレフィックス（SHA-3: parameters 省略 ABSENT 版）
const PREFIX_SHA3_256_ABSENT: &[u8] = &[
    0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08, 0x04,
    0x20,
];
const PREFIX_SHA3_384_ABSENT: &[u8] = &[
    0x30, 0x3f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09, 0x04,
    0x30,
];
const PREFIX_SHA3_512_ABSENT: &[u8] = &[
    0x30, 0x4f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a, 0x04,
    0x40,
];

// SHA-3 相互運用検証用: parameters に明示 NULL (05 00) を伴う形式
const PREFIX_SHA3_256_NULL: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08, 0x05,
    0x00, 0x04, 0x20,
];
const PREFIX_SHA3_384_NULL: &[u8] = &[
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09, 0x05,
    0x00, 0x04, 0x30,
];
const PREFIX_SHA3_512_NULL: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0a, 0x05,
    0x00, 0x04, 0x40,
];

fn digest_info_prefix_for_sign(hash_alg: RsaHashAlgorithm) -> &'static [u8] {
    match hash_alg {
        RsaHashAlgorithm::Sha1 => PREFIX_SHA1,
        RsaHashAlgorithm::Sha256 => PREFIX_SHA256,
        RsaHashAlgorithm::Sha384 => PREFIX_SHA384,
        RsaHashAlgorithm::Sha512 => PREFIX_SHA512,
        RsaHashAlgorithm::Sha3_256 => PREFIX_SHA3_256_ABSENT,
        RsaHashAlgorithm::Sha3_384 => PREFIX_SHA3_384_ABSENT,
        RsaHashAlgorithm::Sha3_512 => PREFIX_SHA3_512_ABSENT,
    }
}

fn digest_info_alt_null_prefix(hash_alg: RsaHashAlgorithm) -> Option<&'static [u8]> {
    match hash_alg {
        RsaHashAlgorithm::Sha3_256 => Some(PREFIX_SHA3_256_NULL),
        RsaHashAlgorithm::Sha3_384 => Some(PREFIX_SHA3_384_NULL),
        RsaHashAlgorithm::Sha3_512 => Some(PREFIX_SHA3_512_NULL),
        _ => None,
    }
}

fn build_pkcs1_v15_em(prefix: &[u8], digest: &[u8], k: usize) -> CryptoResult<Vec<u8>> {
    let t_len = prefix.len().saturating_add(digest.len());
    if k < t_len.saturating_add(11) {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "モジュラス長が PKCS#1 v1.5 署名エンコードに不足しています",
        ));
    }

    let ps_len = k.saturating_sub(t_len).saturating_sub(3);
    let mut em = vec![0xFFu8; k];
    if let Some(b0) = em.get_mut(0) {
        *b0 = 0x00;
    }
    if let Some(b1) = em.get_mut(1) {
        *b1 = 0x01;
    }
    if let Some(sep) = em.get_mut(2usize.saturating_add(ps_len)) {
        *sep = 0x00;
    }
    let t_start = k.saturating_sub(t_len);
    if let Some(p_dst) = em.get_mut(t_start..t_start.saturating_add(prefix.len())) {
        p_dst.copy_from_slice(prefix);
    }
    if let Some(d_dst) = em.get_mut(k.saturating_sub(digest.len())..k) {
        d_dst.copy_from_slice(digest);
    }
    Ok(em)
}

/// EMSA-PKCS1-v1_5 署名生成用 `EM` を完全構築します。
pub(crate) fn pkcs1_v15_sign_encode(
    digest: &[u8],
    hash_alg: RsaHashAlgorithm,
    k: usize,
) -> CryptoResult<Vec<u8>> {
    let prefix = digest_info_prefix_for_sign(hash_alg);
    build_pkcs1_v15_em(prefix, digest, k)
}

/// EMSA-PKCS1-v1_5 署名検証を行います。
///
/// 復号 `EM` を ASN.1 解析せず、正規 DER `DigestInfo` から期待される `k` バイト列 `EM'` を
/// 完全構築したうえで `fixed_time_eq` 比較します（末尾ゴミ付加偽造の完全遮断）。
/// SHA-3 は RFC 9688 ABSENT 版と明示 `NULL` 付き版の双方を定数時間評価します。
pub(crate) fn pkcs1_v15_sign_verify(
    em: &[u8],
    digest: &[u8],
    hash_alg: RsaHashAlgorithm,
    k: usize,
) -> bool {
    if em.len() != k {
        return false;
    }
    let Ok(expected_primary) = build_pkcs1_v15_em(digest_info_prefix_for_sign(hash_alg), digest, k)
    else {
        return false;
    };
    let ok_primary = if fixed_time_eq(em, &expected_primary) {
        1u8
    } else {
        0u8
    };
    let ok_alt = match digest_info_alt_null_prefix(hash_alg) {
        Some(alt_prefix) => match build_pkcs1_v15_em(alt_prefix, digest, k) {
            Ok(expected_alt) => {
                if fixed_time_eq(em, &expected_alt) {
                    1u8
                } else {
                    0u8
                }
            }
            Err(_) => 0u8,
        },
        None => 0u8,
    };
    black_box(ok_primary | ok_alt) == 1
}

/// EMSA-PSS 署名エンコード（RFC 8017 §9.1.1・明示ソルト指定版）です。
pub(crate) fn pss_encode_with_salt(
    m_hash: &[u8],
    hash_alg: RsaHashAlgorithm,
    mod_bits: usize,
    salt: &[u8],
) -> CryptoResult<Vec<u8>> {
    let em_bits = mod_bits.saturating_sub(1);
    let em_len = em_bits.div_ceil(8);
    let h_len = hash_alg.output_size();
    let s_len = salt.len();

    if m_hash.len() != h_len {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "RSA-PSS 入力ハッシュ長がアルゴリズム出力長と一致しません",
        ));
    }
    if em_len < h_len.saturating_add(s_len).saturating_add(2) {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "RSA-PSS のソルト長がモジュラス容量上限を超えています",
        ));
    }

    // M' = 0x00*8 || mHash || salt
    let mut m_prime = Zeroizing::new(vec![
        0u8;
        8usize.saturating_add(h_len).saturating_add(s_len)
    ]);
    if let Some(dst) = m_prime.get_mut(8..8usize.saturating_add(h_len)) {
        dst.copy_from_slice(m_hash);
    }
    if let Some(dst) = m_prime.get_mut(8usize.saturating_add(h_len)..) {
        dst.copy_from_slice(salt);
    }
    let h = hash_alg.hash(&m_prime);

    let db_len = em_len.saturating_sub(h_len).saturating_sub(1);
    let mut db = Zeroizing::new(vec![0u8; db_len]);
    let ps_len = db_len.saturating_sub(s_len).saturating_sub(1);
    if let Some(sep) = db.get_mut(ps_len) {
        *sep = 0x01;
    }
    if let Some(dst) = db.get_mut(ps_len.saturating_add(1)..db_len) {
        dst.copy_from_slice(salt);
    }

    mgf1_xor(hash_alg, &h, &mut db);

    let top_zero_bits = em_len.saturating_mul(8).saturating_sub(em_bits);
    let top_mask = if top_zero_bits >= 8 {
        0u8
    } else {
        0xFFu8 >> top_zero_bits
    };
    if let Some(first) = db.first_mut() {
        *first &= top_mask;
    }

    let k = mod_bits.div_ceil(8);
    let mut em = vec![0u8; k];
    let em_offset = k.saturating_sub(em_len);
    if let Some(dst) = em.get_mut(em_offset..em_offset.saturating_add(db_len)) {
        dst.copy_from_slice(&db);
    }
    if let Some(dst) = em.get_mut(
        em_offset.saturating_add(db_len)..em_offset.saturating_add(db_len).saturating_add(h_len),
    ) {
        dst.copy_from_slice(&h);
    }
    if let Some(last) = em.last_mut() {
        *last = 0xBC;
    }
    Ok(em)
}

/// EMSA-PSS 署名エンコード用のランダムソルトを生成してエンコードします。
pub(crate) fn pss_encode_random(
    m_hash: &[u8],
    hash_alg: RsaHashAlgorithm,
    mod_bits: usize,
    salt_len: usize,
) -> CryptoResult<Vec<u8>> {
    let mut salt = Zeroizing::new(vec![0u8; salt_len]);
    if salt_len > 0 {
        RandomNumberGenerator::fill_bytes(&mut salt)?;
    }
    pss_encode_with_salt(m_hash, hash_alg, mod_bits, &salt)
}

/// EMSA-PSS 署名検証（RFC 8017 §9.1.2）です。
pub(crate) fn pss_verify(
    em_full: &[u8],
    m_hash: &[u8],
    hash_alg: RsaHashAlgorithm,
    mod_bits: usize,
    salt_len: usize,
) -> bool {
    let em_bits = mod_bits.saturating_sub(1);
    let em_len = em_bits.div_ceil(8);
    let h_len = hash_alg.output_size();
    let k = mod_bits.div_ceil(8);

    if em_full.len() != k || m_hash.len() != h_len {
        return false;
    }
    if em_len < h_len.saturating_add(salt_len).saturating_add(2) {
        return false;
    }

    // k > em_len の場合の先頭ゼロ検査
    let em_offset = k.saturating_sub(em_len);
    if let Some(leading) = em_full.get(..em_offset)
        && leading.iter().any(|&b| b != 0)
    {
        return false;
    }
    let Some(em) = em_full.get(em_offset..) else {
        return false;
    };
    if em.last().copied() != Some(0xBC) {
        return false;
    }

    let db_len = em_len.saturating_sub(h_len).saturating_sub(1);
    let Some(masked_db) = em.get(..db_len) else {
        return false;
    };
    let Some(h) = em.get(db_len..db_len.saturating_add(h_len)) else {
        return false;
    };

    let top_zero_bits = em_len.saturating_mul(8).saturating_sub(em_bits);
    let forbidden_mask = if top_zero_bits == 0 {
        0u8
    } else if top_zero_bits >= 8 {
        0xFFu8
    } else {
        0xFFu8 << (8usize.saturating_sub(top_zero_bits))
    };
    if (masked_db.first().copied().unwrap_or(0) & forbidden_mask) != 0 {
        return false;
    }

    let mut db = masked_db.to_vec();
    mgf1_xor(hash_alg, h, &mut db);
    if let Some(first) = db.first_mut() {
        *first &= !forbidden_mask;
    }

    let ps_len = db_len.saturating_sub(salt_len).saturating_sub(1);
    if let Some(ps) = db.get(..ps_len)
        && ps.iter().any(|&b| b != 0)
    {
        zeroize_bytes(&mut db);
        return false;
    }
    if db.get(ps_len).copied() != Some(0x01) {
        zeroize_bytes(&mut db);
        return false;
    }
    let Some(salt) = db.get(ps_len.saturating_add(1)..db_len) else {
        zeroize_bytes(&mut db);
        return false;
    };

    let mut m_prime = vec![0u8; 8usize.saturating_add(h_len).saturating_add(salt_len)];
    if let Some(dst) = m_prime.get_mut(8..8usize.saturating_add(h_len)) {
        dst.copy_from_slice(m_hash);
    }
    if let Some(dst) = m_prime.get_mut(8usize.saturating_add(h_len)..) {
        dst.copy_from_slice(salt);
    }
    let h_prime = hash_alg.hash(&m_prime);
    zeroize_bytes(&mut db);
    zeroize_bytes(&mut m_prime);

    fixed_time_eq(h, &h_prime)
}
