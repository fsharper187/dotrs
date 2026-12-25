use alloc::vec;
use alloc::vec::Vec;

use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, Shake256, Zeroize, Zeroizing,
};

use crate::ct::ct_bytes_eq;
use crate::mldsa::ntt::{MlDsaPoly, PolyVec, mat_vec_mul_ntt};
use crate::mldsa::packing::{
    pack_eta, pack_t0, pack_w1, pk_decode, pk_encode, sig_decode, sig_encode, unpack_eta_checked,
    unpack_t0,
};
use crate::mldsa::params::{DSA_D, DSA_N, MU_BYTES, MlDsaParams, PRIVATE_SEED_BYTES};
use crate::mldsa::rounding::{
    from_centered, high_bits, low_bits, make_hint, poly_check_norm, power2round, use_hint,
    vec_check_norm,
};
use crate::mldsa::sample::{expand_a_heap, expand_mask_vec, expand_s, sample_in_ball};

pub(crate) struct ExpandedPublicKey {
    pub(crate) rho: [u8; 32],
    pub(crate) tr: [u8; 64],
    pub(crate) t1_hat_shifted: PolyVec,
    pub(crate) a_hat: Vec<MlDsaPoly>,
    pub(crate) raw_pk: Vec<u8>,
}

pub(crate) struct ExpandedSecretKey {
    pub(crate) k_key: Zeroizing<[u8; 32]>,
    pub(crate) s1_hat: PolyVec,
    pub(crate) s2_hat: PolyVec,
    pub(crate) t0_hat: PolyVec,
    pub(crate) raw_sk: Zeroizing<Vec<u8>>,
}

fn build_public_internal(
    rho: [u8; 32],
    t1: PolyVec,
    a_hat: Vec<MlDsaPoly>,
    raw_pk: Vec<u8>,
) -> ExpandedPublicKey {
    let tr = Shake256::hash::<64>(&raw_pk);
    let mut t1_hat_shifted = t1.clone();
    for p in &mut t1_hat_shifted.polys {
        p.shift_left_mod_q(DSA_D);
    }
    t1_hat_shifted.ntt();
    ExpandedPublicKey {
        rho,
        tr,
        t1_hat_shifted,
        a_hat,
        raw_pk,
    }
}

/// 公開鍵バイト列をデコード・展開します。
pub(crate) fn expand_public_key(
    params: &MlDsaParams,
    pk: &[u8],
) -> CryptoResult<ExpandedPublicKey> {
    let (rho, t1) = pk_decode(params, pk)?;
    let a_hat = expand_a_heap(&rho, params.k, params.l);
    Ok(build_public_internal(rho, t1, a_hat, pk.to_vec()))
}

/// FIPS 204 Algorithm 6: `ML-DSA.KeyGen_internal(xi)`。
pub(crate) fn keygen_internal(
    params: &MlDsaParams,
    xi: &[u8; PRIVATE_SEED_BYTES],
) -> (ExpandedPublicKey, ExpandedSecretKey) {
    let mut h_in = Zeroizing::new([0u8; 34]);
    if let Some(dst) = h_in.get_mut(..32) {
        dst.copy_from_slice(xi);
    }
    if let Some(slot) = h_in.get_mut(32) {
        *slot = params.k as u8;
    }
    if let Some(slot) = h_in.get_mut(33) {
        *slot = params.l as u8;
    }
    let mut xof = Shake256::new();
    xof.update(&*h_in);
    let mut expanded = Zeroizing::new([0u8; 128]);
    xof.squeeze(&mut *expanded);

    let mut rho = [0u8; 32];
    let mut rho_prime = Zeroizing::new([0u8; 64]);
    let mut k_key = Zeroizing::new([0u8; 32]);
    if let Some(s) = expanded.get(..32) {
        rho.copy_from_slice(s);
    }
    if let Some(s) = expanded.get(32..96) {
        rho_prime.copy_from_slice(s);
    }
    if let Some(s) = expanded.get(96..128) {
        k_key.copy_from_slice(s);
    }

    let a_hat = expand_a_heap(&rho, params.k, params.l);
    let (s1, s2) = expand_s(&rho_prime, params.k, params.l, params.eta);
    let mut s1_hat = s1.clone();
    s1_hat.ntt();
    let mut s2_hat = s2.clone();
    s2_hat.ntt();

    let mut t = mat_vec_mul_ntt(&a_hat, params.k, params.l, &s1_hat);
    t.ntt_inv();
    t.add_assign(&s2);

    let mut t1 = PolyVec::zeros(params.k);
    let mut t0 = PolyVec::zeros(params.k);
    for ((t_p, t1_p), t0_p) in t
        .polys
        .iter()
        .zip(t1.polys.iter_mut())
        .zip(t0.polys.iter_mut())
    {
        for ((&c, d1), d0) in t_p
            .coeffs
            .iter()
            .zip(t1_p.coeffs.iter_mut())
            .zip(t0_p.coeffs.iter_mut())
        {
            let (r1, r0) = power2round(c);
            *d1 = r1;
            *d0 = from_centered(r0);
        }
    }

    let raw_pk = pk_encode(params, &rho, &t1);
    let pub_key = build_public_internal(rho, t1, a_hat, raw_pk);

    let mut raw_sk = Zeroizing::new(vec![0u8; params.sk_len]);
    if let Some(dst) = raw_sk.get_mut(..32) {
        dst.copy_from_slice(&pub_key.rho);
    }
    if let Some(dst) = raw_sk.get_mut(32..64) {
        dst.copy_from_slice(&*k_key);
    }
    if let Some(dst) = raw_sk.get_mut(64..128) {
        dst.copy_from_slice(&pub_key.tr);
    }
    let mut off: usize = 128;
    for p in &s1.polys {
        let end = off.saturating_add(params.s_poly_bytes);
        if let Some(dst) = raw_sk.get_mut(off..end) {
            pack_eta(p, params.eta, dst);
        }
        off = end;
    }
    for p in &s2.polys {
        let end = off.saturating_add(params.s_poly_bytes);
        if let Some(dst) = raw_sk.get_mut(off..end) {
            pack_eta(p, params.eta, dst);
        }
        off = end;
    }
    for p in &t0.polys {
        let end = off.saturating_add(params.t0_poly_bytes);
        if let Some(dst) = raw_sk.get_mut(off..end) {
            pack_t0(p, dst);
        }
        off = end;
    }

    let mut t0_hat = t0;
    t0_hat.ntt();

    let sec_key = ExpandedSecretKey {
        k_key,
        s1_hat,
        s2_hat,
        t0_hat,
        raw_sk,
    };
    (pub_key, sec_key)
}

/// 拡張秘密鍵を厳格整合検査付きでインポートします。
///
/// 1. `s1`, `s2` 係数が `[-eta, eta]` 範囲内であること
/// 2. `t = A * s1 + s2 -> (t1, t0')` から再導出した `t0'` が `sk` 内 `t0` と定数時間一致すること
/// 3. `Shake256_64(pk)` が `sk` 内 `tr` と定数時間一致すること
pub(crate) fn import_secret_key_checked(
    params: &MlDsaParams,
    sk: &[u8],
) -> CryptoResult<(ExpandedPublicKey, ExpandedSecretKey)> {
    if sk.len() != params.sk_len {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidKeyLength,
            "ML-DSA 秘密鍵のバイト長が規定サイズと一致しません",
        ));
    }
    let mut rho = [0u8; 32];
    let mut k_key = Zeroizing::new([0u8; 32]);
    let mut tr_stored = [0u8; 64];
    if let Some(s) = sk.get(..32) {
        rho.copy_from_slice(s);
    }
    if let Some(s) = sk.get(32..64) {
        k_key.copy_from_slice(s);
    }
    if let Some(s) = sk.get(64..128) {
        tr_stored.copy_from_slice(s);
    }

    let mut off: usize = 128;
    let mut s1 = PolyVec::zeros(params.l);
    for p in &mut s1.polys {
        let end = off.saturating_add(params.s_poly_bytes);
        let slice = sk.get(off..end).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "ML-DSA 秘密鍵の s1 領域境界が不正です",
            )
        })?;
        *p = unpack_eta_checked(slice, params.eta)?;
        off = end;
    }
    let mut s2 = PolyVec::zeros(params.k);
    for p in &mut s2.polys {
        let end = off.saturating_add(params.s_poly_bytes);
        let slice = sk.get(off..end).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "ML-DSA 秘密鍵の s2 領域境界が不正です",
            )
        })?;
        *p = unpack_eta_checked(slice, params.eta)?;
        off = end;
    }
    let t0_start = off;
    let t0_stored_bytes = sk.get(t0_start..).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "ML-DSA 秘密鍵の t0 領域境界が不正です",
        )
    })?;
    let mut t0 = PolyVec::zeros(params.k);
    for (i, p) in t0.polys.iter_mut().enumerate() {
        let s_off = i.saturating_mul(params.t0_poly_bytes);
        let s_end = s_off.saturating_add(params.t0_poly_bytes);
        let slice = t0_stored_bytes.get(s_off..s_end).ok_or_else(|| {
            CryptoError::new(
                CryptoErrorKind::InvalidPrivateKey,
                "ML-DSA 秘密鍵の t0 多項式境界が不正です",
            )
        })?;
        *p = unpack_t0(slice);
    }

    let a_hat = expand_a_heap(&rho, params.k, params.l);
    let mut s1_hat = s1.clone();
    s1_hat.ntt();
    let mut s2_hat = s2.clone();
    s2_hat.ntt();

    let mut t = mat_vec_mul_ntt(&a_hat, params.k, params.l, &s1_hat);
    t.ntt_inv();
    t.add_assign(&s2);

    let mut t1_derived = PolyVec::zeros(params.k);
    let mut t0_derived_bytes = Zeroizing::new(vec![0u8; t0_stored_bytes.len()]);
    let mut t0_poly = MlDsaPoly::zero();
    for (i, (t_p, t1_p)) in t.polys.iter().zip(t1_derived.polys.iter_mut()).enumerate() {
        for ((&c, d1), d0) in t_p
            .coeffs
            .iter()
            .zip(t1_p.coeffs.iter_mut())
            .zip(t0_poly.coeffs.iter_mut())
        {
            let (r1, r0) = power2round(c);
            *d1 = r1;
            *d0 = from_centered(r0);
        }
        let p_off = i.saturating_mul(params.t0_poly_bytes);
        if let Some(dst) =
            t0_derived_bytes.get_mut(p_off..p_off.saturating_add(params.t0_poly_bytes))
        {
            pack_t0(&t0_poly, dst);
        }
    }
    t0_poly.zeroize();

    if ct_bytes_eq(&t0_derived_bytes, t0_stored_bytes) != 1 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "ML-DSA 秘密鍵の t0 整合性検証に失敗しました",
        ));
    }

    let raw_pk = pk_encode(params, &rho, &t1_derived);
    let pub_key = build_public_internal(rho, t1_derived, a_hat, raw_pk);
    if ct_bytes_eq(&pub_key.tr, &tr_stored) != 1 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidPrivateKey,
            "ML-DSA 秘密鍵の公開鍵ハッシュ tr 整合性検証に失敗しました",
        ));
    }

    let mut t0_hat = t0;
    t0_hat.ntt();

    let sec_key = ExpandedSecretKey {
        k_key,
        s1_hat,
        s2_hat,
        t0_hat,
        raw_sk: Zeroizing::new(sk.to_vec()),
    };
    Ok((pub_key, sec_key))
}

/// FIPS 204 外部 `mu` に対する署名生成（`fiat_shamir_with_aborts`）。
pub(crate) fn sign_mu_internal(
    params: &MlDsaParams,
    pk: &ExpandedPublicKey,
    sk: &ExpandedSecretKey,
    mu: &[u8; MU_BYTES],
    rnd: &[u8; 32],
) -> Vec<u8> {
    let mut rho_pp = Zeroizing::new([0u8; 64]);
    let mut xof_r = Shake256::new();
    xof_r.update(&*sk.k_key);
    xof_r.update(rnd);
    xof_r.update(mu);
    xof_r.squeeze(&mut *rho_pp);

    let z_bound = params.gamma1.wrapping_sub(params.beta);
    let r0_bound = params.gamma2.wrapping_sub(params.beta);
    let mut kappa: u16 = 0;

    let mut c_tilde = vec![0u8; params.c_tilde_bytes];
    let mut w1 = PolyVec::zeros(params.k);
    let mut h = vec![vec![0u8; DSA_N]; params.k];

    loop {
        let y = expand_mask_vec(&rho_pp, kappa, params.l, params.gamma1);
        kappa = kappa.wrapping_add(params.l as u16);

        let mut y_hat = y.clone();
        y_hat.ntt();
        let mut w = mat_vec_mul_ntt(&pk.a_hat, params.k, params.l, &y_hat);
        w.ntt_inv();

        for (w_p, w1_p) in w.polys.iter().zip(w1.polys.iter_mut()) {
            for (&c, dst) in w_p.coeffs.iter().zip(w1_p.coeffs.iter_mut()) {
                *dst = high_bits(c, params.gamma2);
            }
        }
        let w1_packed = pack_w1(&w1, params);
        let mut xof_c = Shake256::new();
        xof_c.update(mu);
        xof_c.update(&w1_packed);
        xof_c.squeeze(&mut c_tilde);

        let mut c_hat = sample_in_ball(&c_tilde, params.tau);
        c_hat.ntt();

        let mut z = PolyVec::zeros(params.l);
        for (z_p, (y_p, s1_p)) in z
            .polys
            .iter_mut()
            .zip(y.polys.iter().zip(sk.s1_hat.polys.iter()))
        {
            let mut cs1 = c_hat.pointwise_mul(s1_p);
            cs1.ntt_inv();
            *z_p = y_p.clone();
            z_p.add_assign(&cs1);
            cs1.zeroize();
        }
        if !vec_check_norm(&z, z_bound) {
            continue;
        }

        let mut r0_bad: u32 = 0;
        let mut r_check = PolyVec::zeros(params.k);
        for (rc_p, (w_p, s2_p)) in r_check
            .polys
            .iter_mut()
            .zip(w.polys.iter().zip(sk.s2_hat.polys.iter()))
        {
            let mut cs2 = c_hat.pointwise_mul(s2_p);
            cs2.ntt_inv();
            *rc_p = w_p.clone();
            rc_p.sub_assign(&cs2);
            cs2.zeroize();
            for &coeff in &rc_p.coeffs {
                let low = low_bits(coeff, params.gamma2);
                let abs_low = low.unsigned_abs();
                r0_bad |= 1u32 ^ crate::ct::ct_lt_u32(abs_low, r0_bound);
            }
        }
        if r0_bad != 0 {
            continue;
        }

        let mut ct0_ok = true;
        let mut hint_ones: usize = 0;
        for (i, ((rc_p, t0_p), h_i)) in r_check
            .polys
            .iter()
            .zip(sk.t0_hat.polys.iter())
            .zip(h.iter_mut())
            .enumerate()
        {
            let _ = i;
            let mut ct0 = c_hat.pointwise_mul(t0_p);
            ct0.ntt_inv();
            if !poly_check_norm(&ct0, params.gamma2) {
                ct0_ok = false;
            }
            for ((&rc_coeff, &ct0_coeff), h_bit) in rc_p
                .coeffs
                .iter()
                .zip(ct0.coeffs.iter())
                .zip(h_i.iter_mut())
            {
                let mut sum_val = rc_coeff;
                sum_val = crate::mldsa::ntt::add_q(sum_val, ct0_coeff);
                let neg_ct0 = crate::mldsa::ntt::sub_q(0, ct0_coeff);
                let bit = make_hint(neg_ct0, sum_val, params.gamma2);
                *h_bit = bit;
                hint_ones = hint_ones.saturating_add(usize::from(bit));
            }
            ct0.zeroize();
        }
        if !ct0_ok || hint_ones > params.omega {
            continue;
        }

        return sig_encode(params, &c_tilde, &z, &h);
    }
}

/// FIPS 204 外部 `mu` に対する署名検証（§7.2 厳格 `sigDecode` 検査込み）。
pub(crate) fn verify_mu_internal(
    params: &MlDsaParams,
    pk: &ExpandedPublicKey,
    mu: &[u8; MU_BYTES],
    sig: &[u8],
) -> bool {
    let Some((c_tilde, z, h)) = sig_decode(params, sig) else {
        return false;
    };
    let z_bound = params.gamma1.wrapping_sub(params.beta);
    if !vec_check_norm(&z, z_bound) {
        return false;
    }

    let mut c_hat = sample_in_ball(&c_tilde, params.tau);
    c_hat.ntt();

    let mut z_hat = z;
    z_hat.ntt();
    let mut w_approx = mat_vec_mul_ntt(&pk.a_hat, params.k, params.l, &z_hat);
    for (w_p, t1_p) in w_approx
        .polys
        .iter_mut()
        .zip(pk.t1_hat_shifted.polys.iter())
    {
        let ct1 = c_hat.pointwise_mul(t1_p);
        w_p.sub_assign(&ct1);
    }
    w_approx.ntt_inv();

    let mut w1_prime = PolyVec::zeros(params.k);
    for ((w1_p, w_p), h_i) in w1_prime
        .polys
        .iter_mut()
        .zip(w_approx.polys.iter())
        .zip(h.iter())
    {
        for ((dst, &r), &h_bit) in w1_p
            .coeffs
            .iter_mut()
            .zip(w_p.coeffs.iter())
            .zip(h_i.iter())
        {
            *dst = use_hint(h_bit, r, params.gamma2);
        }
    }
    let w1_packed = pack_w1(&w1_prime, params);

    let mut c_tilde_prime = vec![0u8; params.c_tilde_bytes];
    let mut xof = Shake256::new();
    xof.update(mu);
    xof.update(&w1_packed);
    xof.squeeze(&mut c_tilde_prime);

    ct_bytes_eq(&c_tilde, &c_tilde_prime) == 1
}

/// `mu = Shake256_64(tr || M')` を算出します。
pub(crate) fn compute_mu(tr: &[u8; 64], msg_prime: &[u8]) -> [u8; MU_BYTES] {
    let mut xof = Shake256::new();
    xof.update(tr);
    xof.update(msg_prime);
    let mut mu = [0u8; MU_BYTES];
    xof.squeeze(&mut mu);
    mu
}
