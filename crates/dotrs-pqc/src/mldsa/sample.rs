use alloc::vec::Vec;

use dotrs_crypto::System::Security::Cryptography::{Shake128, Shake256, Zeroize};

use crate::mldsa::ntt::{MlDsaPoly, PolyVec};
use crate::mldsa::params::{DSA_N, DSA_Q};
use crate::mldsa::rounding::from_centered;

/// FIPS 204 Algorithm 30: `RejNTTPoly(rho || [s, r])`。
pub(crate) fn rej_ntt_poly(rho: &[u8; 32], s: u8, r: u8) -> MlDsaPoly {
    let mut xof = Shake128::new();
    xof.update(rho);
    xof.update(&[s, r]);

    let mut poly = MlDsaPoly::zero();
    let mut buf = [0u8; 168];
    let mut j: usize = 0;
    while j < DSA_N {
        xof.squeeze(&mut buf);
        for chunk in buf.chunks_exact(3) {
            if j >= DSA_N {
                break;
            }
            let b0 = u32::from(chunk.first().copied().unwrap_or(0));
            let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
            let b2 = u32::from(chunk.get(2).copied().unwrap_or(0)) & 0x7F;
            let cand = b0 | (b1 << 8) | (b2 << 16);
            if cand < DSA_Q {
                if let Some(slot) = poly.coeffs.get_mut(j) {
                    *slot = cand;
                }
                j = j.saturating_add(1);
            }
        }
    }
    poly
}

/// 行列 `A_hat`（`k * l` 多項式）をヒープ `Vec<MlDsaPoly>` として展開します。
pub(crate) fn expand_a_heap(rho: &[u8; 32], k: usize, l: usize) -> Vec<MlDsaPoly> {
    let mut mat = Vec::with_capacity(k.saturating_mul(l));
    for r in 0..k {
        for s in 0..l {
            mat.push(rej_ntt_poly(rho, s as u8, r as u8));
        }
    }
    mat
}

fn nibble_to_bounded(z: u8, eta: u32) -> Option<u32> {
    if eta == 2 {
        if z >= 15 {
            return None;
        }
        let z_mod = match z.checked_rem(5) {
            Some(v) => v,
            None => 0,
        };
        Some(from_centered(2i32.wrapping_sub(i32::from(z_mod))))
    } else {
        if z >= 9 {
            return None;
        }
        Some(from_centered(4i32.wrapping_sub(i32::from(z))))
    }
}

/// FIPS 204 Algorithm 31: `RejBoundedPoly(rho_prime || nonce)`（`eta = 2` または `4`）。
pub(crate) fn rej_bounded_poly(rho_prime: &[u8; 64], eta: u32, nonce: u16) -> MlDsaPoly {
    let mut xof = Shake256::new();
    xof.update(rho_prime);
    xof.update(&nonce.to_le_bytes());

    let mut poly = MlDsaPoly::zero();
    let mut buf = [0u8; 136];
    let mut j: usize = 0;

    while j < DSA_N {
        xof.squeeze(&mut buf);
        for &byte in &buf {
            if j >= DSA_N {
                break;
            }
            if let Some(coeff) = nibble_to_bounded(byte & 0x0F, eta) {
                if let Some(slot) = poly.coeffs.get_mut(j) {
                    *slot = coeff;
                }
                j = j.saturating_add(1);
            }
            if j < DSA_N
                && let Some(coeff) = nibble_to_bounded(byte >> 4, eta)
            {
                if let Some(slot) = poly.coeffs.get_mut(j) {
                    *slot = coeff;
                }
                j = j.saturating_add(1);
            }
        }
    }
    buf.zeroize();
    poly
}

/// FIPS 204 Algorithm 33: `ExpandS(rho_prime)`。
pub(crate) fn expand_s(rho_prime: &[u8; 64], k: usize, l: usize, eta: u32) -> (PolyVec, PolyVec) {
    let mut s1 = PolyVec::zeros(l);
    for (i, p) in s1.polys.iter_mut().enumerate() {
        *p = rej_bounded_poly(rho_prime, eta, i as u16);
    }
    let mut s2 = PolyVec::zeros(k);
    for (i, p) in s2.polys.iter_mut().enumerate() {
        *p = rej_bounded_poly(rho_prime, eta, l.saturating_add(i) as u16);
    }
    (s1, s2)
}

/// FIPS 204 Algorithm 34: `ExpandMask(rho_pp, mu)`。
pub(crate) fn expand_mask_vec(rho_pp: &[u8; 64], mu_nonce: u16, l: usize, gamma1: u32) -> PolyVec {
    let mut y = PolyVec::zeros(l);
    let (bits, byte_len) = if gamma1 == (1 << 17) {
        (18usize, 576usize)
    } else {
        (20usize, 640usize)
    };
    let mut buf = [0u8; 640];
    for (r, p) in y.polys.iter_mut().enumerate() {
        let mut xof = Shake256::new();
        xof.update(rho_pp);
        xof.update(&(mu_nonce.wrapping_add(r as u16)).to_le_bytes());
        if let Some(slice) = buf.get_mut(..byte_len) {
            xof.squeeze(slice);
        }
        unpack_gamma1_poly(buf.get(..byte_len).unwrap_or(&[]), bits, gamma1, p);
    }
    buf.zeroize();
    y
}

pub(crate) fn unpack_gamma1_poly(bytes: &[u8], bits: usize, gamma1: u32, out: &mut MlDsaPoly) {
    let g1 = gamma1 as i32;
    if bits == 18 {
        // 9 バイト = 4 係数 (72 bit)
        for (idx, chunk) in bytes.chunks_exact(9).enumerate() {
            let b0 = u32::from(chunk.first().copied().unwrap_or(0));
            let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
            let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
            let b3 = u32::from(chunk.get(3).copied().unwrap_or(0));
            let b4 = u32::from(chunk.get(4).copied().unwrap_or(0));
            let b5 = u32::from(chunk.get(5).copied().unwrap_or(0));
            let b6 = u32::from(chunk.get(6).copied().unwrap_or(0));
            let b7 = u32::from(chunk.get(7).copied().unwrap_or(0));
            let b8 = u32::from(chunk.get(8).copied().unwrap_or(0));

            let c0 = b0 | (b1 << 8) | ((b2 & 0x03) << 16);
            let c1 = (b2 >> 2) | (b3 << 6) | ((b4 & 0x0F) << 14);
            let c2 = (b4 >> 4) | (b5 << 4) | ((b6 & 0x3F) << 12);
            let c3 = (b6 >> 6) | (b7 << 2) | (b8 << 10);

            let base = idx.saturating_mul(4);
            for (off, val) in [c0, c1, c2, c3].into_iter().enumerate() {
                if let Some(slot) = out.coeffs.get_mut(base.saturating_add(off)) {
                    *slot = from_centered(g1.wrapping_sub(val as i32));
                }
            }
        }
    } else {
        // 5 バイト = 2 係数 (40 bit)
        for (idx, chunk) in bytes.chunks_exact(5).enumerate() {
            let b0 = u32::from(chunk.first().copied().unwrap_or(0));
            let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
            let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
            let b3 = u32::from(chunk.get(3).copied().unwrap_or(0));
            let b4 = u32::from(chunk.get(4).copied().unwrap_or(0));

            let c0 = b0 | (b1 << 8) | ((b2 & 0x0F) << 16);
            let c1 = (b2 >> 4) | (b3 << 4) | (b4 << 12);

            let base = idx.saturating_mul(2);
            if let Some(slot) = out.coeffs.get_mut(base) {
                *slot = from_centered(g1.wrapping_sub(c0 as i32));
            }
            if let Some(slot) = out.coeffs.get_mut(base.saturating_add(1)) {
                *slot = from_centered(g1.wrapping_sub(c1 as i32));
            }
        }
    }
}

/// FIPS 204 Algorithm 29: `SampleInBall(c_tilde)`。
pub(crate) fn sample_in_ball(c_tilde: &[u8], tau: usize) -> MlDsaPoly {
    let mut xof = Shake256::new();
    xof.update(c_tilde);

    let mut sign_bytes = [0u8; 8];
    xof.squeeze(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);

    let mut poly = MlDsaPoly::zero();
    let start = DSA_N.saturating_sub(tau);
    let mut buf = [0u8; 136];
    let mut pos = buf.len();

    for i in start..DSA_N {
        let j = loop {
            if pos >= buf.len() {
                xof.squeeze(&mut buf);
                pos = 0;
            }
            let cand = usize::from(buf.get(pos).copied().unwrap_or(255));
            pos = pos.saturating_add(1);
            if cand <= i {
                break cand;
            }
        };
        let prev = poly.coeffs.get(j).copied().unwrap_or(0);
        if let Some(slot) = poly.coeffs.get_mut(i) {
            *slot = prev;
        }
        let s_bit = signs & 1;
        signs >>= 1;
        let val = if s_bit == 0 { 1 } else { DSA_Q - 1 };
        if let Some(slot) = poly.coeffs.get_mut(j) {
            *slot = val;
        }
    }
    poly
}
