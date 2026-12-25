use alloc::vec;
use alloc::vec::Vec;

use dotrs_crypto::System::Security::Cryptography::Zeroize;

use crate::ct::zeroize_u32s;
use crate::mldsa::params::{DSA_N, DSA_Q};

const BARRETT_M: u128 = (1u128 << 64) / (DSA_Q as u128);
const INV_256_MOD_Q: u32 = 8_347_681;

/// `a + b mod q`（入力は `0..DSA_Q`）。
#[inline]
pub(crate) const fn add_q(a: u32, b: u32) -> u32 {
    let s = a.wrapping_add(b);
    let sub = s.wrapping_sub(DSA_Q);
    let mask = 0u32.wrapping_sub(sub >> 31);
    sub.wrapping_add(mask & DSA_Q)
}

/// `a - b mod q`（入力は `0..DSA_Q`）。
#[inline]
pub(crate) const fn sub_q(a: u32, b: u32) -> u32 {
    let d = a.wrapping_sub(b);
    let mask = 0u32.wrapping_sub(d >> 31);
    d.wrapping_add(mask & DSA_Q)
}

/// `a * b mod q`（Barrett 近似除算・除算命令ゼロ）。
#[inline]
pub(crate) const fn mul_q(a: u32, b: u32) -> u32 {
    let p = (a as u64).wrapping_mul(b as u64);
    let q_est = ((p as u128).wrapping_mul(BARRETT_M) >> 64) as u64;
    let r = p.wrapping_sub(q_est.wrapping_mul(DSA_Q as u64)) as u32;
    let r1 = r.wrapping_sub(DSA_Q);
    let mask = 0u32.wrapping_sub(r1 >> 31);
    r1.wrapping_add(mask & DSA_Q)
}

/// FIPS 204 NTT 用原始 512 乗根テーブル `1753^BitRev8(m) mod 8380417`（256 要素）。
pub(crate) const ZETAS: [u32; DSA_N] = [
    1, 4808194, 3765607, 3761513, 5178923, 5496691, 5234739, 5178987, 7778734, 3542485, 2682288,
    2129892, 3764867, 7375178, 557458, 7159240, 5010068, 4317364, 2663378, 6705802, 4855975,
    7946292, 676590, 7044481, 5152541, 1714295, 2453983, 1460718, 7737789, 4795319, 2815639,
    2283733, 3602218, 3182878, 2740543, 4793971, 5269599, 2101410, 3704823, 1159875, 394148,
    928749, 1095468, 4874037, 2071829, 4361428, 3241972, 2156050, 3415069, 1759347, 7562881,
    4805951, 3756790, 6444618, 6663429, 4430364, 5483103, 3192354, 556856, 3870317, 2917338,
    1853806, 3345963, 1858416, 3073009, 1277625, 5744944, 3852015, 4183372, 5157610, 5258977,
    8106357, 2508980, 2028118, 1937570, 4564692, 2811291, 5396636, 7270901, 4158088, 1528066,
    482649, 1148858, 5418153, 7814814, 169688, 2462444, 5046034, 4213992, 4892034, 1987814,
    5183169, 1736313, 235407, 5130263, 3258457, 5801164, 1787943, 5989328, 6125690, 3482206,
    4197502, 7080401, 6018354, 7062739, 2461387, 3035980, 621164, 3901472, 7153756, 2925816,
    3374250, 1356448, 5604662, 2683270, 5601629, 4912752, 2312838, 7727142, 7921254, 348812,
    8052569, 1011223, 6026202, 4561790, 6458164, 6143691, 1744507, 1753, 6444997, 5720892, 6924527,
    2660408, 6600190, 8321269, 2772600, 1182243, 87208, 636927, 4415111, 4423672, 6084020, 5095502,
    4663471, 8352605, 822541, 1009365, 5926272, 6400920, 1596822, 4423473, 4620952, 6695264,
    4969849, 2678278, 4611469, 4829411, 635956, 8129971, 5925040, 4234153, 6607829, 2192938,
    6653329, 2387513, 4768667, 8111961, 5199961, 3747250, 2296099, 1239911, 4541938, 3195676,
    2642980, 1254190, 8368000, 2998219, 141835, 8291116, 2513018, 7025525, 613238, 7070156,
    6161950, 7921677, 6458423, 4040196, 4908348, 2039144, 6500539, 7561656, 6201452, 6757063,
    2105286, 6006015, 6346610, 586241, 7200804, 527981, 5637006, 6903432, 1994046, 2491325,
    6987258, 507927, 7192532, 7655613, 6545891, 5346675, 8041997, 2647994, 3009748, 5767564,
    4148469, 749577, 4357667, 3980599, 2569011, 6764887, 1723229, 1665318, 2028038, 1163598,
    5011144, 3994671, 8368538, 7009900, 3020393, 3363542, 214880, 545376, 7609976, 3105558,
    7277073, 508145, 7826699, 860144, 3430436, 140244, 6866265, 6195333, 3123762, 2358373, 6187330,
    5365997, 6663603, 2926054, 7987710, 8077412, 3531229, 4405932, 4606686, 1900052, 7598542,
    1054478, 7648983,
];

/// 環 `Z_8380417[X] / (X^256 + 1)` 上の多項式（係数は常時 `0..8380417`）。
#[derive(Clone)]
pub(crate) struct MlDsaPoly {
    pub(crate) coeffs: [u32; DSA_N],
}

impl Zeroize for MlDsaPoly {
    fn zeroize(&mut self) {
        zeroize_u32s(&mut self.coeffs);
    }
}

impl MlDsaPoly {
    pub(crate) const fn zero() -> Self {
        Self {
            coeffs: [0u32; DSA_N],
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

    /// FIPS 204 Algorithm 41: NTT 変換。
    pub(crate) fn ntt(&mut self) {
        let mut m: usize = 0;
        let mut len: usize = 128;
        while len >= 1 {
            let mut start: usize = 0;
            while start < DSA_N {
                m = m.saturating_add(1);
                let z = ZETAS.get(m).copied().unwrap_or(0);
                let mut j = start;
                let end = start.saturating_add(len);
                while j < end {
                    let j_len = j.saturating_add(len);
                    let cj = self.coeffs.get(j).copied().unwrap_or(0);
                    let cjl = self.coeffs.get(j_len).copied().unwrap_or(0);
                    let t = mul_q(z, cjl);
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

    /// FIPS 204 Algorithm 42: 逆 NTT 変換。
    pub(crate) fn ntt_inv(&mut self) {
        let mut m: usize = 256;
        let mut len: usize = 1;
        while len < DSA_N {
            let mut start: usize = 0;
            while start < DSA_N {
                m = m.saturating_sub(1);
                let z = sub_q(0, ZETAS.get(m).copied().unwrap_or(0));
                let mut j = start;
                let end = start.saturating_add(len);
                while j < end {
                    let j_len = j.saturating_add(len);
                    let t = self.coeffs.get(j).copied().unwrap_or(0);
                    let cjl = self.coeffs.get(j_len).copied().unwrap_or(0);
                    if let Some(slot) = self.coeffs.get_mut(j) {
                        *slot = add_q(t, cjl);
                    }
                    if let Some(slot) = self.coeffs.get_mut(j_len) {
                        *slot = mul_q(z, sub_q(t, cjl));
                    }
                    j = j.saturating_add(1);
                }
                start = start.saturating_add(len.saturating_mul(2));
            }
            len <<= 1;
        }
        for c in &mut self.coeffs {
            *c = mul_q(*c, INV_256_MOD_Q);
        }
    }

    /// NTT 領域での点ごと乗算結果を `acc` に加算します。
    pub(crate) fn pointwise_mul_add(&self, rhs: &Self, acc: &mut Self) {
        for ((d, &a), &b) in acc
            .coeffs
            .iter_mut()
            .zip(self.coeffs.iter())
            .zip(rhs.coeffs.iter())
        {
            *d = add_q(*d, mul_q(a, b));
        }
    }

    /// NTT 領域での点ごと乗算結果を返します。
    pub(crate) fn pointwise_mul(&self, rhs: &Self) -> Self {
        let mut out = Self::zero();
        for ((d, &a), &b) in out
            .coeffs
            .iter_mut()
            .zip(self.coeffs.iter())
            .zip(rhs.coeffs.iter())
        {
            *d = mul_q(a, b);
        }
        out
    }

    /// 全係数を `2^d` 倍します（`t1 * 2^13` 検証用）。
    pub(crate) fn shift_left_mod_q(&mut self, shift: u32) {
        for c in &mut self.coeffs {
            *c = (*c) << shift;
        }
    }
}

/// ドロップ時に全係数をゼロ消去するヒープ確保多項式ベクタです。
#[derive(Clone)]
pub(crate) struct PolyVec {
    pub(crate) polys: Vec<MlDsaPoly>,
}

impl PolyVec {
    pub(crate) fn zeros(len: usize) -> Self {
        Self {
            polys: vec![MlDsaPoly::zero(); len],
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

    pub(crate) fn add_assign(&mut self, rhs: &Self) {
        for (a, b) in self.polys.iter_mut().zip(rhs.polys.iter()) {
            a.add_assign(b);
        }
    }
}

impl Drop for PolyVec {
    fn drop(&mut self) {
        for p in &mut self.polys {
            p.zeroize();
        }
    }
}

/// 行列 `A`（サイズ `k x l`、行優先ヒープ配置）と NTT 領域ベクトル `v`（長さ `l`）の積を計算します。
pub(crate) fn mat_vec_mul_ntt(a_hat: &[MlDsaPoly], k: usize, l: usize, v_hat: &PolyVec) -> PolyVec {
    let mut out = PolyVec::zeros(k);
    for (r, out_r) in out.polys.iter_mut().enumerate() {
        let row_start = r.saturating_mul(l);
        for (c, v_c) in v_hat.polys.iter().enumerate() {
            if let Some(a_rc) = a_hat.get(row_start.saturating_add(c)) {
                a_rc.pointwise_mul_add(v_c, out_r);
            }
        }
    }
    out
}
