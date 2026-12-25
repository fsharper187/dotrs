use alloc::vec;

use crate::bigint::{
    CtUint, ct_eq_u64, ct_mask_u64, ct_select_slice, mod_add, sub_slices, zeroize_limbs,
};

/// 奇数モジュラス用の定数時間モンゴメリ演算コンテキストです。
///
/// 内部バッファはすべてヒープに確保され、`Drop` 時にゼロ消去されます。
#[derive(Clone)]
pub(crate) struct MontCtx {
    m: CtUint,
    m0_inv: u64,
    one_mont: CtUint,
    r2_mont: CtUint,
}

impl MontCtx {
    /// 奇数モジュラス `m`（非ゼロ）からモンゴメリコンテキストを構築します。
    pub(crate) fn from_odd_modulus(m: &CtUint) -> Option<Self> {
        let n = m.len();
        if n == 0 || m.is_even() || m.is_zero() {
            return None;
        }
        let m0 = m.limb_at(0);
        let m0_inv = compute_neg_m0_inv(m0);

        // 2 * 64 * n 回のモジュラダブリングで R mod m と R^2 mod m を構築する
        let mut cur = CtUint::from_u64(1, n);
        let mut one_mont = CtUint::zeros(n);
        let r_bits = n.saturating_mul(64);
        let total_bits = r_bits.saturating_mul(2);
        for step in 1..=total_bits {
            cur = mod_add(&cur, &cur, m);
            if step == r_bits {
                one_mont = cur.clone();
            }
        }
        Some(Self {
            m: m.clone(),
            m0_inv,
            one_mont,
            r2_mont: cur,
        })
    }

    /// モジュラスのリム数を返します。
    pub(crate) fn limbs_len(&self) -> usize {
        self.m.len()
    }

    /// 通常表現 `a < m` をモンゴメリ領域へ変換します（`a * R mod m`）。
    pub(crate) fn to_mont(&self, a: &CtUint) -> CtUint {
        let n = self.m.len();
        let mut t = vec![0u64; n.saturating_add(2)];
        let mut out = CtUint::zeros(n);
        self.mul_mont_into(
            a.as_limbs(),
            self.r2_mont.as_limbs(),
            out.as_limbs_mut(),
            &mut t,
        );
        zeroize_limbs(&mut t);
        out
    }

    /// モンゴメリ領域の値を通常表現へ戻します（`a_mont * R^-1 mod m`）。
    pub(crate) fn from_mont(&self, a_mont: &CtUint) -> CtUint {
        let n = self.m.len();
        let one = CtUint::from_u64(1, n);
        let mut t = vec![0u64; n.saturating_add(2)];
        let mut out = CtUint::zeros(n);
        self.mul_mont_into(
            a_mont.as_limbs(),
            one.as_limbs(),
            out.as_limbs_mut(),
            &mut t,
        );
        zeroize_limbs(&mut t);
        out
    }

    /// モンゴメリ領域での乗算 `a_mont * b_mont * R^-1 mod m` を返します。
    pub(crate) fn mul_mont(&self, a_mont: &CtUint, b_mont: &CtUint) -> CtUint {
        let n = self.m.len();
        let mut t = vec![0u64; n.saturating_add(2)];
        let mut out = CtUint::zeros(n);
        self.mul_mont_into(
            a_mont.as_limbs(),
            b_mont.as_limbs(),
            out.as_limbs_mut(),
            &mut t,
        );
        zeroize_limbs(&mut t);
        out
    }

    /// CIOS モンゴメリ乗算（`L + 2` ワード作業領域使用）を実行します。
    ///
    /// 中間和は `m` の最上位ビットが立っていても `L + 2` ワード内に必ず収まります。
    pub(crate) fn mul_mont_into(&self, a: &[u64], b: &[u64], out: &mut [u64], t: &mut [u64]) {
        let n = self.m.len();
        t.fill(0);
        let m_limbs = self.m.as_limbs();

        for i in 0..n {
            let ai = a.get(i).copied().unwrap_or(0) as u128;

            // T += a[i] * b
            let mut carry = 0u128;
            for j in 0..n {
                let bj = b.get(j).copied().unwrap_or(0) as u128;
                let tj = t.get(j).copied().unwrap_or(0) as u128;
                let prod = ai.wrapping_mul(bj).wrapping_add(tj).wrapping_add(carry);
                if let Some(slot) = t.get_mut(j) {
                    *slot = prod as u64;
                }
                carry = prod >> 64;
            }
            let tn = (t.get(n).copied().unwrap_or(0) as u128).wrapping_add(carry);
            if let Some(slot) = t.get_mut(n) {
                *slot = tn as u64;
            }
            if let Some(slot) = t.get_mut(n.saturating_add(1)) {
                *slot = (tn >> 64) as u64;
            }

            // q = t0 * (-m0^-1) mod 2^64, T = (T + q * m) >> 64
            let q = t.first().copied().unwrap_or(0).wrapping_mul(self.m0_inv) as u128;
            let t0 = t.first().copied().unwrap_or(0) as u128;
            let m0 = m_limbs.first().copied().unwrap_or(0) as u128;
            let mut r_carry = q.wrapping_mul(m0).wrapping_add(t0) >> 64;

            for j in 1..n {
                let mj = m_limbs.get(j).copied().unwrap_or(0) as u128;
                let tj = t.get(j).copied().unwrap_or(0) as u128;
                let prod = q.wrapping_mul(mj).wrapping_add(tj).wrapping_add(r_carry);
                if let Some(slot) = t.get_mut(j.saturating_sub(1)) {
                    *slot = prod as u64;
                }
                r_carry = prod >> 64;
            }
            let end_val = (t.get(n).copied().unwrap_or(0) as u128).wrapping_add(r_carry);
            if let Some(slot) = t.get_mut(n.saturating_sub(1)) {
                *slot = end_val as u64;
            }
            let top_val = (t.get(n.saturating_add(1)).copied().unwrap_or(0) as u128)
                .wrapping_add(end_val >> 64);
            if let Some(slot) = t.get_mut(n) {
                *slot = top_val as u64;
            }
            if let Some(slot) = t.get_mut(n.saturating_add(1)) {
                *slot = 0;
            }
        }

        // 最終条件減算（定数時間）
        let t_low = t.get(..n).unwrap_or(&[]);
        let t_high = t.get(n).copied().unwrap_or(0);
        let borrow = sub_slices(t_low, m_limbs, out);
        let need_sub = t_high | (1u64 ^ borrow);
        // borrow == 1 かつ t_high == 0 の場合のみ元の t_low を採用
        let keep_t = 1u64 ^ (need_sub & 1);
        ct_select_slice(out, t_low, keep_t);
    }

    /// 4-bit 固定窓＋全エントリ定数時間走査による秘密指数べき乗剰余 `base^exp mod m` です。
    ///
    /// 窓テーブル（16 エントリ）と作業領域はすべてヒープ上に確保し、終了時にゼロ消去します。
    pub(crate) fn mod_pow_ct(&self, base: &CtUint, exp: &CtUint) -> CtUint {
        let n = self.m.len();
        let mut t = vec![0u64; n.saturating_add(2)];
        let mut table = vec![0u64; n.saturating_mul(16)];
        let base_mont = self.to_mont(base);

        // 窓エントリ 0 = 1_mont, 1 = base_mont, k = (k-1) * base_mont
        if let Some(slot0) = table.get_mut(..n) {
            slot0.copy_from_slice(self.one_mont.as_limbs());
        }
        if let Some(slot1) = table.get_mut(n..n.saturating_mul(2)) {
            slot1.copy_from_slice(base_mont.as_limbs());
        }
        for k in 2usize..16 {
            let prev_start = k.saturating_sub(1).saturating_mul(n);
            let cur_start = k.saturating_mul(n);
            let mut prev = vec![0u64; n];
            if let Some(src) = table.get(prev_start..cur_start) {
                prev.copy_from_slice(src);
            }
            if let Some(dst) = table.get_mut(cur_start..cur_start.saturating_add(n)) {
                self.mul_mont_into(&prev, base_mont.as_limbs(), dst, &mut t);
            }
            zeroize_limbs(&mut prev);
        }

        let mut acc = self.one_mont.as_limbs().to_vec();
        let mut next = vec![0u64; n];
        let mut selected = vec![0u64; n];

        for limb_idx in (0..exp.len()).rev() {
            let word = exp.limb_at(limb_idx);
            for nib_idx in (0..16usize).rev() {
                let nib = (word >> nib_idx.saturating_mul(4)) & 0x0F;

                for _ in 0..4 {
                    self.mul_mont_into(&acc, &acc, &mut next, &mut t);
                    core::mem::swap(&mut acc, &mut next);
                }

                selected.fill(0);
                for (k, entry) in table.chunks_exact(n).enumerate() {
                    let mask = ct_mask_u64(ct_eq_u64(k as u64, nib));
                    for (dst, &src) in selected.iter_mut().zip(entry.iter()) {
                        *dst |= mask & src;
                    }
                }
                self.mul_mont_into(&acc, &selected, &mut next, &mut t);
                core::mem::swap(&mut acc, &mut next);
            }
        }

        let res_mont = CtUint::from_limbs(acc);
        let res = self.from_mont(&res_mont);

        zeroize_limbs(&mut t);
        zeroize_limbs(&mut table);
        zeroize_limbs(&mut next);
        zeroize_limbs(&mut selected);
        res
    }

    /// 公開指数 `exp_be`（ビッグエンディアン）に対するべき乗剰余 `base^exp_be mod m` です。
    pub(crate) fn mod_pow_public(&self, base: &CtUint, exp_be: &[u8]) -> CtUint {
        let n = self.m.len();
        let mut t = vec![0u64; n.saturating_add(2)];
        let base_mont = self.to_mont(base);
        let mut acc = self.one_mont.as_limbs().to_vec();
        let mut next = vec![0u64; n];
        let mut started = false;

        for &byte in exp_be {
            for bit_pos in (0..8).rev() {
                let bit = (byte >> bit_pos) & 1;
                if started {
                    self.mul_mont_into(&acc, &acc, &mut next, &mut t);
                    core::mem::swap(&mut acc, &mut next);
                }
                if bit == 1 {
                    if !started {
                        acc.copy_from_slice(base_mont.as_limbs());
                        started = true;
                    } else {
                        self.mul_mont_into(&acc, base_mont.as_limbs(), &mut next, &mut t);
                        core::mem::swap(&mut acc, &mut next);
                    }
                }
            }
        }

        let res_mont = CtUint::from_limbs(acc);
        let res = self.from_mont(&res_mont);
        zeroize_limbs(&mut t);
        zeroize_limbs(&mut next);
        res
    }
}

/// 奇数 `m0` に対する `-m0^-1 mod 2^64` を Newton 法 5 反復で求めます。
const fn compute_neg_m0_inv(m0: u64) -> u64 {
    let mut inv = 1u64;
    let mut i = 0;
    while i < 6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
        i += 1;
    }
    inv.wrapping_neg()
}
