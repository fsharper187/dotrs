use alloc::vec;
use alloc::vec::Vec;

use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, Zeroize,
};

use crate::mldsa::ntt::{MlDsaPoly, PolyVec};
use crate::mldsa::params::{DSA_N, MlDsaParams};
use crate::mldsa::rounding::{from_centered, to_centered};
use crate::mldsa::sample::unpack_gamma1_poly;

fn pack_bits_lsb(vals: &[u32; DSA_N], bits: usize, out: &mut [u8]) {
    out.fill(0);
    let mut bit_pos: usize = 0;
    let mask = (1u32 << bits).wrapping_sub(1);
    for &raw in vals {
        let mut v = raw & mask;
        for _ in 0..bits {
            let byte_idx = bit_pos >> 3;
            let bit_idx = (bit_pos & 7) as u32;
            if let Some(dst) = out.get_mut(byte_idx) {
                *dst |= ((v & 1) as u8) << bit_idx;
            }
            v >>= 1;
            bit_pos = bit_pos.saturating_add(1);
        }
    }
}

fn unpack_bits_lsb(bytes: &[u8], bits: usize, out: &mut [u32; DSA_N]) {
    let mut bit_pos: usize = 0;
    for slot in out.iter_mut() {
        let mut val: u32 = 0;
        for k in 0..bits {
            let byte_idx = bit_pos >> 3;
            let bit_idx = (bit_pos & 7) as u32;
            let b = bytes.get(byte_idx).copied().unwrap_or(0);
            val |= u32::from((b >> bit_idx) & 1) << (k as u32);
            bit_pos = bit_pos.saturating_add(1);
        }
        *slot = val;
    }
}

pub(crate) fn pack_t1(poly: &MlDsaPoly, out: &mut [u8]) {
    pack_bits_lsb(&poly.coeffs, 10, out);
}

pub(crate) fn unpack_t1(bytes: &[u8]) -> MlDsaPoly {
    let mut poly = MlDsaPoly::zero();
    unpack_bits_lsb(bytes, 10, &mut poly.coeffs);
    poly
}

pub(crate) fn pack_t0(poly: &MlDsaPoly, out: &mut [u8]) {
    let mut encoded = [0u32; DSA_N];
    for (dst, &c) in encoded.iter_mut().zip(poly.coeffs.iter()) {
        *dst = (4096i32.wrapping_sub(to_centered(c))) as u32;
    }
    pack_bits_lsb(&encoded, 13, out);
    encoded.fill(0);
}

pub(crate) fn unpack_t0(bytes: &[u8]) -> MlDsaPoly {
    let mut raw = [0u32; DSA_N];
    unpack_bits_lsb(bytes, 13, &mut raw);
    let mut poly = MlDsaPoly::zero();
    for (dst, &v) in poly.coeffs.iter_mut().zip(raw.iter()) {
        *dst = from_centered(4096i32.wrapping_sub(v as i32));
    }
    raw.fill(0);
    poly
}

pub(crate) fn pack_eta(poly: &MlDsaPoly, eta: u32, out: &mut [u8]) {
    let bits = if eta == 2 { 3usize } else { 4usize };
    let mut encoded = [0u32; DSA_N];
    for (dst, &c) in encoded.iter_mut().zip(poly.coeffs.iter()) {
        *dst = ((eta as i32).wrapping_sub(to_centered(c))) as u32;
    }
    pack_bits_lsb(&encoded, bits, out);
    encoded.fill(0);
}

/// FIPS 204 §7.1: `s1` / `s2` 係数が `[0, 2*eta]`（すなわち `[-eta, eta]`）範囲内か厳格検証します。
pub(crate) fn unpack_eta_checked(bytes: &[u8], eta: u32) -> CryptoResult<MlDsaPoly> {
    let bits = if eta == 2 { 3usize } else { 4usize };
    let max_val = eta.wrapping_mul(2);
    let mut raw = [0u32; DSA_N];
    unpack_bits_lsb(bytes, bits, &mut raw);
    let mut poly = MlDsaPoly::zero();
    for (dst, &v) in poly.coeffs.iter_mut().zip(raw.iter()) {
        if v > max_val {
            raw.fill(0);
            poly.zeroize();
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "ML-DSA 秘密鍵の s1/s2 係数が許容範囲 [-eta, eta] 外です",
            ));
        }
        *dst = from_centered((eta as i32).wrapping_sub(v as i32));
    }
    raw.fill(0);
    Ok(poly)
}

pub(crate) fn pack_z(poly: &MlDsaPoly, gamma1: u32, out: &mut [u8]) {
    let bits = if gamma1 == (1 << 17) {
        18usize
    } else {
        20usize
    };
    let mut encoded = [0u32; DSA_N];
    for (dst, &c) in encoded.iter_mut().zip(poly.coeffs.iter()) {
        *dst = ((gamma1 as i32).wrapping_sub(to_centered(c))) as u32;
    }
    pack_bits_lsb(&encoded, bits, out);
    encoded.fill(0);
}

pub(crate) fn unpack_z(bytes: &[u8], gamma1: u32) -> MlDsaPoly {
    let bits = if gamma1 == (1 << 17) {
        18usize
    } else {
        20usize
    };
    let mut poly = MlDsaPoly::zero();
    unpack_gamma1_poly(bytes, bits, gamma1, &mut poly);
    poly
}

pub(crate) fn pack_w1(w1: &PolyVec, params: &MlDsaParams) -> Vec<u8> {
    let bits = if params.w1_poly_bytes == 192 {
        6usize
    } else {
        4usize
    };
    let mut out = vec![0u8; params.k.saturating_mul(params.w1_poly_bytes)];
    for (i, p) in w1.polys.iter().enumerate() {
        let off = i.saturating_mul(params.w1_poly_bytes);
        if let Some(dst) = out.get_mut(off..off.saturating_add(params.w1_poly_bytes)) {
            pack_bits_lsb(&p.coeffs, bits, dst);
        }
    }
    out
}

/// 公開鍵 `pk = rho || t1_packed` をエンコードします。
pub(crate) fn pk_encode(params: &MlDsaParams, rho: &[u8; 32], t1: &PolyVec) -> Vec<u8> {
    let mut out = vec![0u8; params.pk_len];
    if let Some(dst) = out.get_mut(..32) {
        dst.copy_from_slice(rho);
    }
    for (i, p) in t1.polys.iter().enumerate() {
        let off = 32usize.saturating_add(i.saturating_mul(params.t1_poly_bytes));
        if let Some(dst) = out.get_mut(off..off.saturating_add(params.t1_poly_bytes)) {
            pack_t1(p, dst);
        }
    }
    out
}

/// 公開鍵 `pk` を `(rho, t1)` にデコードします。
pub(crate) fn pk_decode(params: &MlDsaParams, pk: &[u8]) -> CryptoResult<([u8; 32], PolyVec)> {
    if pk.len() != params.pk_len {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidKeyLength,
            "ML-DSA 公開鍵のバイト長が規定サイズと一致しません",
        ));
    }
    let mut rho = [0u8; 32];
    if let Some(src) = pk.get(..32) {
        rho.copy_from_slice(src);
    }
    let mut t1 = PolyVec::zeros(params.k);
    for (i, p) in t1.polys.iter_mut().enumerate() {
        let off = 32usize.saturating_add(i.saturating_mul(params.t1_poly_bytes));
        if let Some(src) = pk.get(off..off.saturating_add(params.t1_poly_bytes)) {
            *p = unpack_t1(src);
        }
    }
    Ok((rho, t1))
}

/// FIPS 204 Algorithm 20: `HintBitPack(h)`。
pub(crate) fn hint_bit_pack(h: &[Vec<u8>], omega: usize, k: usize, out: &mut [u8]) {
    out.fill(0);
    let mut index: usize = 0;
    for (i, h_i) in h.iter().enumerate() {
        for (j, &bit) in h_i.iter().enumerate() {
            if bit != 0 {
                if let Some(slot) = out.get_mut(index) {
                    *slot = j as u8;
                }
                index = index.saturating_add(1);
            }
        }
        if let Some(slot) = out.get_mut(omega.saturating_add(i)) {
            *slot = index as u8;
        }
    }
    let _ = k;
}

/// FIPS 204 §7.2 Algorithm 21: 厳格検査付き `HintBitUnpack(y)`。
///
/// 以下のいずれかに該当する場合は非正規エンコードとして `None` を返します：
/// - `limit < index` または `limit > omega`
/// - 同一多項式内でヒント添字が狭義単調増加でない（`prev >= pos`）
/// - `index..omega` の未使用領域に非ゼロバイトが残っている
pub(crate) fn hint_bit_unpack(y: &[u8], omega: usize, k: usize) -> Option<Vec<Vec<u8>>> {
    if y.len() != omega.saturating_add(k) {
        return None;
    }
    let mut h = vec![vec![0u8; DSA_N]; k];
    let mut index: usize = 0;
    for (i, h_i) in h.iter_mut().enumerate() {
        let limit = usize::from(*y.get(omega.saturating_add(i))?);
        if limit < index || limit > omega {
            return None;
        }
        let first = index;
        while index < limit {
            let pos = usize::from(*y.get(index)?);
            if index > first {
                let prev = usize::from(*y.get(index.saturating_sub(1))?);
                if pos <= prev {
                    return None;
                }
            }
            if let Some(slot) = h_i.get_mut(pos) {
                *slot = 1;
            }
            index = index.saturating_add(1);
        }
    }
    let mut pad = index;
    while pad < omega {
        if *y.get(pad)? != 0 {
            return None;
        }
        pad = pad.saturating_add(1);
    }
    Some(h)
}

/// 署名を `(c_tilde, z, h)` からバイト列へエンコードします。
pub(crate) fn sig_encode(
    params: &MlDsaParams,
    c_tilde: &[u8],
    z: &PolyVec,
    h: &[Vec<u8>],
) -> Vec<u8> {
    let mut out = vec![0u8; params.sig_len];
    if let Some(dst) = out.get_mut(..params.c_tilde_bytes) {
        dst.copy_from_slice(c_tilde);
    }
    let mut off = params.c_tilde_bytes;
    for p in &z.polys {
        let end = off.saturating_add(params.z_poly_bytes);
        if let Some(dst) = out.get_mut(off..end) {
            pack_z(p, params.gamma1, dst);
        }
        off = end;
    }
    if let Some(dst) = out.get_mut(off..) {
        hint_bit_pack(h, params.omega, params.k, dst);
    }
    out
}

/// 署名を厳格検査付きで `(c_tilde, z, h)` にデコードします。
pub(crate) fn sig_decode(
    params: &MlDsaParams,
    sig: &[u8],
) -> Option<(Vec<u8>, PolyVec, Vec<Vec<u8>>)> {
    if sig.len() != params.sig_len {
        return None;
    }
    let c_tilde = sig.get(..params.c_tilde_bytes)?.to_vec();
    let mut off = params.c_tilde_bytes;
    let mut z = PolyVec::zeros(params.l);
    for p in &mut z.polys {
        let end = off.saturating_add(params.z_poly_bytes);
        let slice = sig.get(off..end)?;
        *p = unpack_z(slice, params.gamma1);
        off = end;
    }
    let h_bytes = sig.get(off..)?;
    let h = hint_bit_unpack(h_bytes, params.omega, params.k)?;
    Some((c_tilde, z, h))
}
