use alloc::vec;
use alloc::vec::Vec;

use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, Shake128, Shake256, Zeroize,
};

use crate::ct::{ct_lt_u32, zeroize_u16s};
use crate::mlkem::params::{KYBER_N, KYBER_Q};

/// FIPS 203 NTT 用原始 256 乗根テーブル `17^BitRev7(k) mod 3329`（128 要素）。
pub(crate) const ZETAS: [u16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296,
    2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331,
    3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435,
    807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583,
    2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789,
    1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037,
    3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403,
    1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

/// FIPS 203 BaseCaseMultiply 用定数 `17^(2 * BitRev7(i) + 1) mod 3329`（128 要素）。
pub(crate) const GAMMAS: [u16; 128] = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229, 1409,
    1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279, 1703, 1626,
    1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642, 939, 2390,
    2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688, 1584, 1745, 2298,
    1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684, 1063, 2266, 319,
    3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735, 2804, 525, 1092, 2237,
    403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443, 1722, 1607, 1212, 2117,
    1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
];

/// `a + b mod 3329`（入力は `0..3329`）。
#[inline]
pub(crate) fn add_q(a: u16, b: u16) -> u16 {
    let s = u32::from(a).wrapping_add(u32::from(b));
    let sub = s.wrapping_sub(KYBER_Q);
    let mask = 0u32.wrapping_sub(sub >> 31);
    (sub.wrapping_add(mask & KYBER_Q)) as u16
}

/// `a - b mod 3329`（入力は `0..3329`）。
#[inline]
pub(crate) fn sub_q(a: u16, b: u16) -> u16 {
    let d = u32::from(a).wrapping_sub(u32::from(b));
    let mask = 0u32.wrapping_sub(d >> 31);
    (d.wrapping_add(mask & KYBER_Q)) as u16
}

/// `a * b mod 3329`（Barrett 近似除算・除算命令ゼロ）。
#[inline]
pub(crate) fn mul_q(a: u16, b: u16) -> u16 {
    let p = u32::from(a).wrapping_mul(u32::from(b));
    let q_est = ((u64::from(p).wrapping_mul(41_285_357)) >> 37) as u32;
    let r = p.wrapping_sub(q_est.wrapping_mul(KYBER_Q));
    let r1 = r.wrapping_sub(KYBER_Q);
    let mask = 0u32.wrapping_sub(r1 >> 31);
    (r1.wrapping_add(mask & KYBER_Q)) as u16
}

/// FIPS 203 `Compress_d(x) = round((2^d / q) * x) mod 2^d`（定数時間）。
#[inline]
pub(crate) fn compress_d(x: u16, d: u32) -> u16 {
    let num = (u64::from(x) << d).wrapping_add(1664);
    let q_est = (num.wrapping_mul(20_642_678)) >> 36;
    let rem = num.wrapping_sub(q_est.wrapping_mul(u64::from(KYBER_Q)));
    let bump = ct_lt_u32(KYBER_Q - 1, rem as u32);
    let rounded = q_est.wrapping_add(u64::from(bump));
    let mask = (1u64 << d).wrapping_sub(1);
    (rounded & mask) as u16
}

/// FIPS 203 `Decompress_d(y) = round((q / 2^d) * y)`（定数時間）。
#[inline]
pub(crate) fn decompress_d(y: u16, d: u32) -> u16 {
    let half = 1u32 << d.saturating_sub(1);
    let num = u32::from(y).wrapping_mul(KYBER_Q).wrapping_add(half);
    (num >> d) as u16
}

/// 環 `Z_3329[X] / (X^256 + 1)` 上の多項式（係数は常時 `0..3329`）。
#[derive(Clone)]
pub(crate) struct MlKemPoly {
    pub(crate) coeffs: [u16; KYBER_N],
}

impl Zeroize for MlKemPoly {
    fn zeroize(&mut self) {
        zeroize_u16s(&mut self.coeffs);
    }
}

impl MlKemPoly {
    pub(crate) const fn zero() -> Self {
        Self {
            coeffs: [0u16; KYBER_N],
        }
    }

    pub(crate) fn add_assign(&mut self, rhs: &Self) {
        for (dst, &src) in self.coeffs.iter_mut().zip(rhs.coeffs.iter()) {
            *dst = add_q(*dst, src);
        }
    }

    pub(crate) fn sub_assign(&mut self, rhs: &Self) {
        for (dst, &src) in self.coeffs.iter_mut().zip(rhs.coeffs.iter()) {
            *dst = sub_q(*dst, src);
        }
    }

    /// FIPS 203 Algorithm 9: NTT 変換。
    pub(crate) fn ntt(&mut self) {
        let mut i: usize = 1;
        let mut len: usize = 128;
        while len >= 2 {
            let mut start: usize = 0;
            while start < KYBER_N {
                let zeta = ZETAS.get(i).copied().unwrap_or(0);
                i = i.saturating_add(1);
                let mut j = start;
                let end = start.saturating_add(len);
                while j < end {
                    let cj = self.coeffs.get(j).copied().unwrap_or(0);
                    let j_len = j.saturating_add(len);
                    let cjl = self.coeffs.get(j_len).copied().unwrap_or(0);
                    let t = mul_q(zeta, cjl);
                    if let Some(slot) = self.coeffs.get_mut(j_len) {
                        *slot = sub_q(cj, t);
                    }
                    if let Some(slot) = self.coeffs.get_mut(j) {
                        *slot = add_q(cj, t);
                    }
                    j = j.saturating_add(1);
                }
                start = start.saturating_add(len.saturating_mul(2));
            }
            len >>= 1;
        }
    }

    /// FIPS 203 Algorithm 10: 逆 NTT 変換。
    pub(crate) fn ntt_inv(&mut self) {
        let mut i: usize = 127;
        let mut len: usize = 2;
        while len <= 128 {
            let mut start: usize = 0;
            while start < KYBER_N {
                let zeta = ZETAS.get(i).copied().unwrap_or(0);
                i = i.saturating_sub(1);
                let mut j = start;
                let end = start.saturating_add(len);
                while j < end {
                    let t = self.coeffs.get(j).copied().unwrap_or(0);
                    let j_len = j.saturating_add(len);
                    let cjl = self.coeffs.get(j_len).copied().unwrap_or(0);
                    if let Some(slot) = self.coeffs.get_mut(j) {
                        *slot = add_q(t, cjl);
                    }
                    if let Some(slot) = self.coeffs.get_mut(j_len) {
                        *slot = mul_q(zeta, sub_q(cjl, t));
                    }
                    j = j.saturating_add(1);
                }
                start = start.saturating_add(len.saturating_mul(2));
            }
            len <<= 1;
        }
        // 128^(-1) mod 3329 = 3303
        for c in &mut self.coeffs {
            *c = mul_q(*c, 3303);
        }
    }
}

/// FIPS 203 Algorithm 11 & 12: NTT 表現の 2 多項式を乗算し `acc` に加算します。
pub(crate) fn multiply_ntts_add(a: &MlKemPoly, b: &MlKemPoly, acc: &mut MlKemPoly) {
    let mut i: usize = 0;
    while i < 128 {
        let idx0 = i.saturating_mul(2);
        let idx1 = idx0.saturating_add(1);
        let a0 = a.coeffs.get(idx0).copied().unwrap_or(0);
        let a1 = a.coeffs.get(idx1).copied().unwrap_or(0);
        let b0 = b.coeffs.get(idx0).copied().unwrap_or(0);
        let b1 = b.coeffs.get(idx1).copied().unwrap_or(0);
        let gamma = GAMMAS.get(i).copied().unwrap_or(0);

        let c0 = add_q(mul_q(a0, b0), mul_q(mul_q(a1, b1), gamma));
        let c1 = add_q(mul_q(a0, b1), mul_q(a1, b0));

        if let Some(slot) = acc.coeffs.get_mut(idx0) {
            *slot = add_q(*slot, c0);
        }
        if let Some(slot) = acc.coeffs.get_mut(idx1) {
            *slot = add_q(*slot, c1);
        }
        i = i.saturating_add(1);
    }
}

/// ドロップ時に全係数をゼロ消去するヒープ確保多項式ベクタです。
pub(crate) struct MlKemVec {
    pub(crate) polys: Vec<MlKemPoly>,
}

impl MlKemVec {
    pub(crate) fn zeros(k: usize) -> Self {
        Self {
            polys: vec![MlKemPoly::zero(); k],
        }
    }

    pub(crate) fn ntt(&mut self) {
        for p in &mut self.polys {
            p.ntt();
        }
    }

    pub(crate) fn ntt_inv(&mut self) {
        for p in &mut self.polys {
            p.ntt_inv();
        }
    }
}

impl Drop for MlKemVec {
    fn drop(&mut self) {
        for p in &mut self.polys {
            p.zeroize();
        }
    }
}

/// FIPS 203 Algorithm 7: `SampleNTT(XOF(rho, j, i))`。
pub(crate) fn sample_ntt(rho: &[u8; 32], b0: u8, b1: u8) -> MlKemPoly {
    let mut xof = Shake128::new();
    xof.update(rho);
    xof.update(&[b0, b1]);

    let mut poly = MlKemPoly::zero();
    let mut buf = [0u8; 168];
    let mut j: usize = 0;
    while j < KYBER_N {
        xof.squeeze(&mut buf);
        for chunk in buf.chunks_exact(3) {
            if j >= KYBER_N {
                break;
            }
            let x0 = u16::from(chunk.first().copied().unwrap_or(0));
            let x1 = u16::from(chunk.get(1).copied().unwrap_or(0));
            let x2 = u16::from(chunk.get(2).copied().unwrap_or(0));
            let d1 = x0 | ((x1 & 0x0F) << 8);
            let d2 = (x1 >> 4) | (x2 << 4);
            if u32::from(d1) < KYBER_Q {
                if let Some(slot) = poly.coeffs.get_mut(j) {
                    *slot = d1;
                }
                j = j.saturating_add(1);
            }
            if j < KYBER_N && u32::from(d2) < KYBER_Q {
                if let Some(slot) = poly.coeffs.get_mut(j) {
                    *slot = d2;
                }
                j = j.saturating_add(1);
            }
        }
    }
    poly
}

/// FIPS 203 Algorithm 8: `SamplePolyCBD_eta(PRF_eta(seed, nonce))`。
pub(crate) fn sample_poly_cbd(seed: &[u8; 32], nonce: u8, eta: usize) -> MlKemPoly {
    let mut xof = Shake256::new();
    xof.update(seed);
    xof.update(&[nonce]);
    let mut buf = [0u8; 192];
    let byte_len = eta.saturating_mul(64);
    if let Some(slice) = buf.get_mut(..byte_len) {
        xof.squeeze(slice);
    }

    let mut poly = MlKemPoly::zero();
    if eta == 2 {
        for (idx, &b) in buf.get(..128).unwrap_or(&[]).iter().enumerate() {
            let x0 = u16::from((b & 1) + ((b >> 1) & 1));
            let y0 = u16::from(((b >> 2) & 1) + ((b >> 3) & 1));
            let x1 = u16::from(((b >> 4) & 1) + ((b >> 5) & 1));
            let y1 = u16::from(((b >> 6) & 1) + ((b >> 7) & 1));
            let p0 = idx.saturating_mul(2);
            if let Some(slot) = poly.coeffs.get_mut(p0) {
                *slot = sub_q(x0, y0);
            }
            if let Some(slot) = poly.coeffs.get_mut(p0.saturating_add(1)) {
                *slot = sub_q(x1, y1);
            }
        }
    } else {
        // eta == 3: 3 バイト（24 bit）で 4 係数を生成
        for (idx, chunk) in buf.get(..192).unwrap_or(&[]).chunks_exact(3).enumerate() {
            let c0 = u32::from(chunk.first().copied().unwrap_or(0));
            let c1 = u32::from(chunk.get(1).copied().unwrap_or(0));
            let c2 = u32::from(chunk.get(2).copied().unwrap_or(0));
            let w = c0 | (c1 << 8) | (c2 << 16);
            for t in 0usize..4 {
                let base = t.saturating_mul(6);
                let x =
                    (((w >> base) & 1) + ((w >> (base + 1)) & 1) + ((w >> (base + 2)) & 1)) as u16;
                let y = (((w >> (base + 3)) & 1)
                    + ((w >> (base + 4)) & 1)
                    + ((w >> (base + 5)) & 1)) as u16;
                if let Some(slot) = poly.coeffs.get_mut(idx.saturating_mul(4).saturating_add(t)) {
                    *slot = sub_q(x, y);
                }
            }
        }
    }
    buf.zeroize();
    poly
}

/// FIPS 203 Algorithm 5: `ByteEncode_d`（LSB-first ビットパック）。
pub(crate) fn byte_encode_d(poly: &MlKemPoly, d: u32, out: &mut [u8]) {
    out.fill(0);
    let mut bit_pos: usize = 0;
    let d_usize = d as usize;
    let mask = (1u32 << d).wrapping_sub(1);
    for &coeff in &poly.coeffs {
        let mut val = u32::from(coeff) & mask;
        for _ in 0..d_usize {
            let byte_idx = bit_pos >> 3;
            let bit_idx = (bit_pos & 7) as u32;
            if let Some(dst) = out.get_mut(byte_idx) {
                *dst |= ((val & 1) as u8) << bit_idx;
            }
            val >>= 1;
            bit_pos = bit_pos.saturating_add(1);
        }
    }
}

/// FIPS 203 Algorithm 6: `ByteDecode_d`（`d < 12` 時は `mod 2^d`、`d == 12` 時は `mod q`）。
pub(crate) fn byte_decode_d(bytes: &[u8], d: u32) -> MlKemPoly {
    let mut poly = MlKemPoly::zero();
    let d_usize = d as usize;
    let mut bit_pos: usize = 0;
    for slot in &mut poly.coeffs {
        let mut val: u32 = 0;
        for k in 0..d_usize {
            let byte_idx = bit_pos >> 3;
            let bit_idx = (bit_pos & 7) as u32;
            let b = bytes.get(byte_idx).copied().unwrap_or(0);
            let bit = u32::from((b >> bit_idx) & 1);
            val |= bit << (k as u32);
            bit_pos = bit_pos.saturating_add(1);
        }
        if d == 12 {
            let sub = val.wrapping_sub(KYBER_Q);
            let m = 0u32.wrapping_sub(sub >> 31);
            val = sub.wrapping_add(m & KYBER_Q);
        }
        *slot = val as u16;
    }
    poly
}

/// FIPS 203 §7.2 厳格モジュラス検査付きの `ByteDecode_12` です。
///
/// 12-bit 符号化値のいずれかが `3329` 以上であれば即座に `Err` を返します。
pub(crate) fn byte_decode_12_checked(
    bytes: &[u8],
    err_kind: CryptoErrorKind,
) -> CryptoResult<MlKemPoly> {
    if bytes.len() != 384 {
        return Err(CryptoError::new(
            err_kind,
            "ML-KEM 多項式バイト長が 384 バイトではありません",
        ));
    }
    let mut poly = MlKemPoly::zero();
    for (pair_idx, chunk) in bytes.chunks_exact(3).enumerate() {
        let b0 = u16::from(chunk.first().copied().unwrap_or(0));
        let b1 = u16::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u16::from(chunk.get(2).copied().unwrap_or(0));
        let c0 = b0 | ((b1 & 0x0F) << 8);
        let c1 = (b1 >> 4) | (b2 << 4);
        if u32::from(c0) >= KYBER_Q || u32::from(c1) >= KYBER_Q {
            poly.zeroize();
            return Err(CryptoError::new(
                err_kind,
                "ML-KEM 鍵に非正規係数（>= 3329）が含まれています",
            ));
        }
        let dst = pair_idx.saturating_mul(2);
        if let Some(s) = poly.coeffs.get_mut(dst) {
            *s = c0;
        }
        if let Some(s) = poly.coeffs.get_mut(dst.saturating_add(1)) {
            *s = c1;
        }
    }
    Ok(poly)
}

/// 圧縮エンコード：`ByteEncode_d(Compress_d(poly))`。
pub(crate) fn poly_compress_encode(poly: &MlKemPoly, d: u32, out: &mut [u8]) {
    let mut tmp = MlKemPoly::zero();
    for (dst, &src) in tmp.coeffs.iter_mut().zip(poly.coeffs.iter()) {
        *dst = compress_d(src, d);
    }
    byte_encode_d(&tmp, d, out);
    tmp.zeroize();
}

/// デコード＆伸長：`Decompress_d(ByteDecode_d(bytes))`。
pub(crate) fn poly_decode_decompress(bytes: &[u8], d: u32) -> MlKemPoly {
    let mut poly = byte_decode_d(bytes, d);
    for c in &mut poly.coeffs {
        *c = decompress_d(*c, d);
    }
    poly
}
