use alloc::vec;
use alloc::vec::Vec;

use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, Sha3_256, Sha3_512, Shake256, Zeroize, Zeroizing,
};

use crate::ct::{ct_bytes_eq, ct_select_bytes};
use crate::mlkem::params::{MlKemParams, SHARED_SECRET_BYTES};
use crate::mlkem::poly::{
    MlKemPoly, MlKemVec, byte_decode_12_checked, byte_decode_d, byte_encode_d, multiply_ntts_add,
    poly_compress_encode, poly_decode_decompress, sample_ntt, sample_poly_cbd,
};

fn split_array_32(src: &[u8], offset: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Some(s) = src.get(offset..offset.saturating_add(32)) {
        out.copy_from_slice(s);
    }
    out
}

/// FIPS 203 Algorithm 13: `K-PKE.KeyGen(d)`。
fn kpke_keygen(params: &MlKemParams, d: &[u8; 32]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let k = params.k;
    let mut g_in = Zeroizing::new([0u8; 33]);
    if let Some(dst) = g_in.get_mut(..32) {
        dst.copy_from_slice(d);
    }
    if let Some(last) = g_in.get_mut(32) {
        *last = k as u8;
    }
    let g_out = Zeroizing::new(Sha3_512::hash(&*g_in));
    let rho = split_array_32(&*g_out, 0);
    let sigma = Zeroizing::new(split_array_32(&*g_out, 32));

    let mut nonce: u8 = 0;
    let mut s = MlKemVec::zeros(k);
    for p in &mut s.polys {
        *p = sample_poly_cbd(&sigma, nonce, params.eta1);
        nonce = nonce.wrapping_add(1);
    }
    let mut e = MlKemVec::zeros(k);
    for p in &mut e.polys {
        *p = sample_poly_cbd(&sigma, nonce, params.eta1);
        nonce = nonce.wrapping_add(1);
    }

    s.ntt();
    e.ntt();

    let mut t = MlKemVec::zeros(k);
    for (i, t_i) in t.polys.iter_mut().enumerate() {
        for (j, s_j) in s.polys.iter().enumerate() {
            let a_ij = sample_ntt(&rho, j as u8, i as u8);
            multiply_ntts_add(&a_ij, s_j, t_i);
        }
        if let Some(e_i) = e.polys.get(i) {
            t_i.add_assign(e_i);
        }
    }

    let mut ek_pke = vec![0u8; params.ek_len];
    for (i, t_i) in t.polys.iter().enumerate() {
        let off = i.saturating_mul(384);
        if let Some(dst) = ek_pke.get_mut(off..off.saturating_add(384)) {
            byte_encode_d(t_i, 12, dst);
        }
    }
    if let Some(dst) = ek_pke.get_mut(k.saturating_mul(384)..) {
        dst.copy_from_slice(&rho);
    }

    let mut dk_pke = Zeroizing::new(vec![0u8; params.dk_pke_len]);
    for (i, s_i) in s.polys.iter().enumerate() {
        let off = i.saturating_mul(384);
        if let Some(dst) = dk_pke.get_mut(off..off.saturating_add(384)) {
            byte_encode_d(s_i, 12, dst);
        }
    }

    (ek_pke, dk_pke)
}

/// FIPS 203 Algorithm 14: `K-PKE.Encrypt(ek_PKE, m, r)`。
fn kpke_encrypt(params: &MlKemParams, ek_pke: &[u8], m: &[u8; 32], r: &[u8; 32]) -> Vec<u8> {
    let k = params.k;
    let mut t_hat = MlKemVec::zeros(k);
    for (i, t_i) in t_hat.polys.iter_mut().enumerate() {
        let off = i.saturating_mul(384);
        if let Some(src) = ek_pke.get(off..off.saturating_add(384)) {
            *t_i = byte_decode_d(src, 12);
        }
    }
    let rho = split_array_32(ek_pke, k.saturating_mul(384));

    let mut nonce: u8 = 0;
    let mut y = MlKemVec::zeros(k);
    for p in &mut y.polys {
        *p = sample_poly_cbd(r, nonce, params.eta1);
        nonce = nonce.wrapping_add(1);
    }
    let mut e1 = MlKemVec::zeros(k);
    for p in &mut e1.polys {
        *p = sample_poly_cbd(r, nonce, params.eta2);
        nonce = nonce.wrapping_add(1);
    }
    let mut e2 = sample_poly_cbd(r, nonce, params.eta2);

    y.ntt();

    let mut u = MlKemVec::zeros(k);
    for (i, u_i) in u.polys.iter_mut().enumerate() {
        for (j, y_j) in y.polys.iter().enumerate() {
            let a_t_ij = sample_ntt(&rho, i as u8, j as u8);
            multiply_ntts_add(&a_t_ij, y_j, u_i);
        }
    }
    u.ntt_inv();
    for (u_i, e1_i) in u.polys.iter_mut().zip(e1.polys.iter()) {
        u_i.add_assign(e1_i);
    }

    let mut v = MlKemPoly::zero();
    for (t_j, y_j) in t_hat.polys.iter().zip(y.polys.iter()) {
        multiply_ntts_add(t_j, y_j, &mut v);
    }
    v.ntt_inv();
    v.add_assign(&e2);
    let mut mu = poly_decode_decompress(m, 1);
    v.add_assign(&mu);
    mu.zeroize();
    e2.zeroize();

    let mut ct = vec![0u8; params.ct_len];
    let c1_poly_len = (params.du as usize).saturating_mul(32);
    for (i, u_i) in u.polys.iter().enumerate() {
        let off = i.saturating_mul(c1_poly_len);
        if let Some(dst) = ct.get_mut(off..off.saturating_add(c1_poly_len)) {
            poly_compress_encode(u_i, params.du, dst);
        }
    }
    if let Some(dst) = ct.get_mut(params.c1_len..) {
        poly_compress_encode(&v, params.dv, dst);
    }
    v.zeroize();
    ct
}

/// FIPS 203 Algorithm 15: `K-PKE.Decrypt(dk_PKE, c)`。
fn kpke_decrypt(params: &MlKemParams, dk_pke: &[u8], ct: &[u8]) -> Zeroizing<[u8; 32]> {
    let k = params.k;
    let c1_poly_len = (params.du as usize).saturating_mul(32);
    let mut u = MlKemVec::zeros(k);
    for (i, u_i) in u.polys.iter_mut().enumerate() {
        let off = i.saturating_mul(c1_poly_len);
        if let Some(src) = ct.get(off..off.saturating_add(c1_poly_len)) {
            *u_i = poly_decode_decompress(src, params.du);
        }
    }
    let v = poly_decode_decompress(ct.get(params.c1_len..).unwrap_or(&[]), params.dv);

    let mut s_hat = MlKemVec::zeros(k);
    for (i, s_i) in s_hat.polys.iter_mut().enumerate() {
        let off = i.saturating_mul(384);
        if let Some(src) = dk_pke.get(off..off.saturating_add(384)) {
            *s_i = byte_decode_d(src, 12);
        }
    }

    u.ntt();
    let mut w = v;
    let mut inner = MlKemPoly::zero();
    for (s_i, u_i) in s_hat.polys.iter().zip(u.polys.iter()) {
        multiply_ntts_add(s_i, u_i, &mut inner);
    }
    inner.ntt_inv();
    w.sub_assign(&inner);
    inner.zeroize();

    let mut m = Zeroizing::new([0u8; 32]);
    poly_compress_encode(&w, 1, &mut *m);
    w.zeroize();
    m
}

/// FIPS 203 Algorithm 16: `ML-KEM.KeyGen_internal(d, z)`。
pub(crate) fn mlkem_keygen_internal(
    params: &MlKemParams,
    d: &[u8; 32],
    z: &[u8; 32],
) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let (ek, dk_pke) = kpke_keygen(params, d);
    let h_ek = Sha3_256::hash(&ek);
    let mut dk = Zeroizing::new(Vec::with_capacity(params.dk_len));
    dk.extend_from_slice(&dk_pke);
    dk.extend_from_slice(&ek);
    dk.extend_from_slice(&h_ek);
    dk.extend_from_slice(z);
    (ek, dk)
}

/// FIPS 203 §7.2: 公開鍵（`ek`）の長さと全 12-bit 係数 `< 3329` を厳格検証します。
pub(crate) fn validate_encapsulation_key(params: &MlKemParams, ek: &[u8]) -> CryptoResult<()> {
    if ek.len() != params.ek_len {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidKeyLength,
            "ML-KEM 公開鍵のバイト長が規定サイズと一致しません",
        ));
    }
    for i in 0..params.k {
        let off = i.saturating_mul(384);
        let slice = ek.get(off..off.saturating_add(384)).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPublicKey,
                "ML-KEM 公開鍵境界が不正です",
            )
        })?;
        let mut poly = byte_decode_12_checked(slice, CryptoErrorKind::InvalidPublicKey)?;
        poly.zeroize();
    }
    Ok(())
}

/// FIPS 203 §7.3: 秘密鍵（`dk`）の長さ・内包 `ek` モジュラス・`dk_pke` モジュラス・`H(ek)` 整合性を厳格検証します。
pub(crate) fn validate_decapsulation_key(params: &MlKemParams, dk: &[u8]) -> CryptoResult<Vec<u8>> {
    if dk.len() != params.dk_len {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidKeyLength,
            "ML-KEM 秘密鍵のバイト長が規定サイズと一致しません",
        ));
    }
    let ek_start = params.dk_pke_len;
    let ek_end = ek_start.saturating_add(params.ek_len);
    let h_end = ek_end.saturating_add(32);

    let dk_pke = dk.get(..ek_start).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "ML-KEM 秘密鍵の内部構造が不正です",
        )
    })?;
    let ek = dk.get(ek_start..ek_end).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "ML-KEM 秘密鍵の公開鍵領域が不正です",
        )
    })?;
    let h_stored = dk.get(ek_end..h_end).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "ML-KEM 秘密鍵のハッシュ領域が不正です",
        )
    })?;

    for i in 0..params.k {
        let off = i.saturating_mul(384);
        let slice = dk_pke.get(off..off.saturating_add(384)).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "ML-KEM 秘密鍵多項式境界が不正です",
            )
        })?;
        let mut poly = byte_decode_12_checked(slice, CryptoErrorKind::InvalidPrivateKey)?;
        poly.zeroize();
    }

    validate_encapsulation_key(params, ek).map_err(|_| {
        CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "ML-KEM 秘密鍵に内包された公開鍵が非正規係数を含みます",
        )
    })?;

    let h_computed = Sha3_256::hash(ek);
    if ct_bytes_eq(&h_computed, h_stored) != 1 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "ML-KEM 秘密鍵の公開鍵ハッシュ H(ek) 整合性検証に失敗しました",
        ));
    }

    Ok(ek.to_vec())
}

/// FIPS 203 Algorithm 17: `ML-KEM.Encaps_internal(ek, m)`。
pub(crate) fn mlkem_encaps_internal(
    params: &MlKemParams,
    ek: &[u8],
    m: &[u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    let h_ek = Sha3_256::hash(ek);
    let mut g_in = Zeroizing::new([0u8; 64]);
    if let Some(dst) = g_in.get_mut(..32) {
        dst.copy_from_slice(m);
    }
    if let Some(dst) = g_in.get_mut(32..) {
        dst.copy_from_slice(&h_ek);
    }
    let g_out = Zeroizing::new(Sha3_512::hash(&*g_in));
    let k_shared = split_array_32(&*g_out, 0);
    let r = Zeroizing::new(split_array_32(&*g_out, 32));
    let ct = kpke_encrypt(params, ek, m, &r);
    (ct, k_shared.to_vec())
}

/// FIPS 203 Algorithm 18: `ML-KEM.Decaps_internal(dk, c)`（定数時間暗黙拒否 `implicit_rejection`）。
pub(crate) fn mlkem_decaps_internal(params: &MlKemParams, dk: &[u8], ct: &[u8]) -> Vec<u8> {
    let ek_start = params.dk_pke_len;
    let ek_end = ek_start.saturating_add(params.ek_len);
    let h_end = ek_end.saturating_add(32);

    let dk_pke = dk.get(..ek_start).unwrap_or(&[]);
    let ek_pke = dk.get(ek_start..ek_end).unwrap_or(&[]);
    let h_ek = dk.get(ek_end..h_end).unwrap_or(&[]);
    let z = dk.get(h_end..).unwrap_or(&[]);

    let m_prime = kpke_decrypt(params, dk_pke, ct);

    let mut g_in = Zeroizing::new([0u8; 64]);
    if let Some(dst) = g_in.get_mut(..32) {
        dst.copy_from_slice(&*m_prime);
    }
    if let Some(dst) = g_in.get_mut(32..) {
        dst.copy_from_slice(h_ek);
    }
    let g_out = Zeroizing::new(Sha3_512::hash(&*g_in));
    let k_prime = Zeroizing::new(split_array_32(&*g_out, 0));
    let r_prime = Zeroizing::new(split_array_32(&*g_out, 32));

    let mut j_xof = Shake256::new();
    j_xof.update(z);
    j_xof.update(ct);
    let mut k_bar = Zeroizing::new([0u8; SHARED_SECRET_BYTES]);
    j_xof.squeeze(&mut *k_bar);

    let c_prime = kpke_encrypt(params, ek_pke, &m_prime, &r_prime);
    let eq = ct_bytes_eq(ct, &c_prime);
    // eq == 1 なら k_prime、eq == 0 なら k_bar を定数時間で選択する
    let mut out = vec![0u8; SHARED_SECRET_BYTES];
    ct_select_bytes(&*k_bar, &*k_prime, eq, &mut out);
    out
}
