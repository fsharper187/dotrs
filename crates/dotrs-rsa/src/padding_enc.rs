use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;

use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, RandomNumberGenerator, Zeroizing, fixed_time_eq,
    zeroize_bytes,
};

use crate::params::{RsaHashAlgorithm, mgf1_xor};

/// サイドチャネル漏洩を防ぐための単一の汎用復号エラーです。
pub(crate) const fn generic_decrypt_error() -> CryptoError {
    CryptoError::new(
        CryptoErrorKind::AuthenticationFailed,
        "RSA 暗号文の復号に失敗しました",
    )
}

/// `a == b` を定数時間で判定します（一致時 `1`、不一致時 `0`）。
#[inline(always)]
fn ct_eq_u8(a: u8, b: u8) -> u8 {
    let diff = (a ^ b) as u16;
    let eq = (diff.wrapping_sub(1) >> 8) & 1;
    black_box(eq as u8)
}

/// `a != 0` を定数時間で判定します（非ゼロ時 `1`、ゼロ時 `0`）。
#[inline(always)]
fn ct_nonzero_u8(a: u8) -> u8 {
    1u8 ^ ct_eq_u8(a, 0)
}

/// `a < b`（usize）を定数時間で判定します（`a < b` なら `1`、それ以外は `0`）。
#[inline(always)]
fn ct_lt_usize(a: usize, b: usize) -> u8 {
    let d = a.wrapping_sub(b);
    let borrow = (!a & b) | ((!a | b) & d);
    black_box(((borrow >> (usize::BITS - 1)) & 1) as u8)
}

/// `choice == 1` なら `b`、`choice == 0` なら `a` を定数時間で選択します。
#[inline(always)]
fn ct_select_usize(a: usize, b: usize, choice: u8) -> usize {
    let mask = 0usize.wrapping_sub(black_box((choice & 1) as usize));
    a ^ (mask & (a ^ b))
}

/// RSA-OAEP（EME-OAEP）エンコード（明示シード指定・決定論テスト対応）です。
pub(crate) fn oaep_pad_with_seed(
    plaintext: &[u8],
    k: usize,
    hash: RsaHashAlgorithm,
    label: &[u8],
    seed: &[u8],
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    let h_len = hash.output_size();
    let overhead = h_len.saturating_mul(2).saturating_add(2);
    if k < overhead || plaintext.len() > k.saturating_sub(overhead) {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "RSA-OAEP の平文長がモジュラス容量上限を超えています",
        ));
    }
    if seed.len() != h_len {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "RSA-OAEP シード長がハッシュ出力長と一致しません",
        ));
    }

    let db_len = k.saturating_sub(h_len).saturating_sub(1);
    let mut db = Zeroizing::new(vec![0u8; db_len]);
    let mut l_hash = hash.hash(label);
    if let Some(dst) = db.get_mut(..h_len) {
        dst.copy_from_slice(&l_hash);
    }
    zeroize_bytes(&mut l_hash);

    let m_start = db_len.saturating_sub(plaintext.len());
    if let Some(sep) = db.get_mut(m_start.saturating_sub(1)) {
        *sep = 0x01;
    }
    if let Some(dst) = db.get_mut(m_start..db_len) {
        dst.copy_from_slice(plaintext);
    }

    let mut masked_db = Zeroizing::new(db.to_vec());
    mgf1_xor(hash, seed, &mut masked_db);

    let mut masked_seed = Zeroizing::new(seed.to_vec());
    mgf1_xor(hash, &masked_db, &mut masked_seed);

    let mut em = Zeroizing::new(vec![0u8; k]);
    if let Some(dst) = em.get_mut(1..1usize.saturating_add(h_len)) {
        dst.copy_from_slice(&masked_seed);
    }
    if let Some(dst) = em.get_mut(1usize.saturating_add(h_len)..k) {
        dst.copy_from_slice(&masked_db);
    }
    Ok(em)
}

/// RSA-OAEP（EME-OAEP）デコード（早期リターンゼロの `manger_side_channel` 耐性実装）です。
pub(crate) fn constant_time_oaep_unpad(
    em: &[u8],
    hash: RsaHashAlgorithm,
    label: &[u8],
) -> CryptoResult<Vec<u8>> {
    let k = em.len();
    let h_len = hash.output_size();
    let overhead = h_len.saturating_mul(2).saturating_add(2);
    if k < overhead {
        return Err(generic_decrypt_error());
    }

    let y = em.first().copied().unwrap_or(1);
    let y_ok = ct_eq_u8(y, 0);

    let masked_seed_slice = em
        .get(1..1usize.saturating_add(h_len))
        .ok_or_else(generic_decrypt_error)?;
    let masked_db_slice = em
        .get(1usize.saturating_add(h_len)..k)
        .ok_or_else(generic_decrypt_error)?;

    let mut seed = Zeroizing::new(masked_seed_slice.to_vec());
    mgf1_xor(hash, masked_db_slice, &mut seed);

    let mut db = Zeroizing::new(masked_db_slice.to_vec());
    mgf1_xor(hash, &seed, &mut db);

    let mut expected_l_hash = hash.hash(label);
    let db_l_hash = db.get(..h_len).ok_or_else(generic_decrypt_error)?;
    let l_hash_ok = if fixed_time_eq(db_l_hash, &expected_l_hash) {
        1u8
    } else {
        0u8
    };
    zeroize_bytes(&mut expected_l_hash);

    // DB[h_len..] 全体を早期リターンなしで走査し 0x00...0x00 || 0x01 を検査
    let mut seen_one: u8 = 0;
    let mut bad_byte: u8 = 0;
    let mut sep_idx: usize = h_len;
    if let Some(tail) = db.get(h_len..) {
        for (rel_idx, &b) in tail.iter().enumerate() {
            let is_zero = ct_eq_u8(b, 0);
            let is_one = ct_eq_u8(b, 1);
            let first_one = (1u8 ^ seen_one) & is_one;
            sep_idx = ct_select_usize(sep_idx, h_len.saturating_add(rel_idx), first_one);
            bad_byte |= (1u8 ^ seen_one) & (1u8 ^ is_zero) & (1u8 ^ is_one);
            seen_one |= is_one;
        }
    }

    let valid = black_box(y_ok & l_hash_ok & seen_one & (1u8 ^ bad_byte));
    let m_start = sep_idx.saturating_add(1);
    let out_len = db.len().saturating_sub(m_start);

    // 成功/失敗にかかわらず全領域から安全にコピーし、失敗時はゼロ消去して単一エラーを返す
    let mut msg = vec![0u8; db.len().saturating_sub(h_len)];
    if valid == 1
        && let Some(src) = db.get(m_start..)
        && let Some(dst) = msg.get_mut(..out_len)
    {
        dst.copy_from_slice(src);
        msg.truncate(out_len);
        return Ok(msg);
    }
    zeroize_bytes(&mut msg);
    Err(generic_decrypt_error())
}

/// PKCS#1 v1.5（EME-PKCS1-v1_5）暗号化パディングです（CSPRNG 非ゼロ PS 8B 以上）。
pub(crate) fn pkcs1_v15_encrypt_pad(
    plaintext: &[u8],
    k: usize,
) -> CryptoResult<Zeroizing<Vec<u8>>> {
    if k < 11 || plaintext.len() > k.saturating_sub(11) {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "RSA PKCS#1 v1.5 の平文長がモジュラス容量上限を超えています",
        ));
    }

    let ps_len = k.saturating_sub(plaintext.len()).saturating_sub(3);
    let mut em = Zeroizing::new(vec![0u8; k]);
    if let Some(b1) = em.get_mut(1) {
        *b1 = 0x02;
    }

    if let Some(ps_dst) = em.get_mut(2..2usize.saturating_add(ps_len)) {
        let mut idx = 0usize;
        let mut rnd = [0u8; 64];
        while idx < ps_dst.len() {
            RandomNumberGenerator::fill_bytes(&mut rnd)?;
            for &b in &rnd {
                if b != 0 {
                    if let Some(slot) = ps_dst.get_mut(idx) {
                        *slot = b;
                    }
                    idx = idx.saturating_add(1);
                    if idx >= ps_dst.len() {
                        break;
                    }
                }
            }
        }
        zeroize_bytes(&mut rnd);
    }

    let m_start = k.saturating_sub(plaintext.len());
    if let Some(dst) = em.get_mut(m_start..k) {
        dst.copy_from_slice(plaintext);
    }
    Ok(em)
}

/// PKCS#1 v1.5（EME-PKCS1-v1_5）復号アンパッド（早期リターンゼロの `bleichenbacher_side_channel` 耐性実装）です。
pub(crate) fn constant_time_pkcs1_unpad(em: &[u8]) -> CryptoResult<Vec<u8>> {
    let k = em.len();
    if k < 11 {
        return Err(generic_decrypt_error());
    }

    let b0_ok = ct_eq_u8(em.first().copied().unwrap_or(1), 0x00);
    let b1_ok = ct_eq_u8(em.get(1).copied().unwrap_or(0), 0x02);

    // 2..k 全体を早期リターンなしで走査し、最初の 0x00 位置を定数時間で取得
    let mut found_zero: u8 = 0;
    let mut sep_idx: usize = 0;
    if let Some(tail) = em.get(2..) {
        for (rel_idx, &b) in tail.iter().enumerate() {
            let is_zero = ct_eq_u8(b, 0x00);
            let first_zero = (1u8 ^ found_zero) & is_zero;
            sep_idx = ct_select_usize(sep_idx, 2usize.saturating_add(rel_idx), first_zero);
            found_zero |= is_zero;
        }
    }

    // PS は 8 バイト以上（最初の 0x00 の位置 sep_idx >= 10）
    let ps_len_ok = 1u8 ^ ct_lt_usize(sep_idx, 10);
    let valid = black_box(b0_ok & b1_ok & found_zero & ps_len_ok);

    let m_start = sep_idx.saturating_add(1);
    let out_len = k.saturating_sub(m_start);
    let mut out = vec![0u8; k.saturating_sub(11)];

    // 失敗時はゼロ消去して単一の汎用復号エラーを返す
    if valid == 1
        && let Some(src) = em.get(m_start..k)
    {
        let mut msg = vec![0u8; out_len];
        msg.copy_from_slice(src);
        zeroize_bytes(&mut out);
        return Ok(msg);
    }

    // 非選択分岐のバイト数漏れを抑えるためダミー演算を実行
    let mut sink = 0u8;
    for &b in em {
        sink |= ct_nonzero_u8(b);
    }
    let _ = black_box(sink);
    zeroize_bytes(&mut out);
    Err(generic_decrypt_error())
}
