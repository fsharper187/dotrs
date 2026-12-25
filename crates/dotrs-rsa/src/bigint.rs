use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;
use core::sync::atomic::{Ordering, compiler_fence};

/// ヒープ確保された固定リム長の符号なし多倍長整数です（リトルエンディアンリム順）。
///
/// WSL Alpine `musl` などの小さいスレッドスタックでも 4096-bit 演算が安全に動作するよう、
/// リム列は常にヒープ上に保持し、`Drop` 時に最適化抑止付きでゼロ消去します。
#[derive(Clone)]
pub(crate) struct CtUint {
    limbs: Vec<u64>,
}

impl CtUint {
    /// 指定リム数のゼロ値を生成します。
    pub(crate) fn zeros(n_limbs: usize) -> Self {
        Self {
            limbs: vec![0u64; n_limbs],
        }
    }

    /// 既存のリム配列から `CtUint` を生成します。
    pub(crate) fn from_limbs(limbs: Vec<u64>) -> Self {
        Self { limbs }
    }

    /// `u64` 値から指定リム長の `CtUint` を生成します（`n_limbs == 0` の場合は 0 リム）。
    pub(crate) fn from_u64(val: u64, n_limbs: usize) -> Self {
        let mut out = Self::zeros(n_limbs);
        if let Some(slot) = out.limbs.first_mut() {
            *slot = val;
        }
        out
    }

    /// リム数（`u64` 単位）を返します。
    pub(crate) fn len(&self) -> usize {
        self.limbs.len()
    }

    /// 内部リム列の不変スライスを返します。
    pub(crate) fn as_limbs(&self) -> &[u64] {
        self.limbs.as_slice()
    }

    /// 内部リム列の可変スライスを返します。
    pub(crate) fn as_limbs_mut(&mut self) -> &mut [u64] {
        self.limbs.as_mut_slice()
    }

    /// 指定リムを定数なしで読み取ります（範囲外は 0）。
    pub(crate) fn limb_at(&self, idx: usize) -> u64 {
        self.limbs.get(idx).copied().unwrap_or(0)
    }

    /// リム配列を指定長へリサイズしたコピーを返します（上位超過リムは非ゼロなら `None`）。
    pub(crate) fn resize_exact(&self, target_limbs: usize) -> Option<Self> {
        if self.limbs.len() > target_limbs {
            if let Some(extra) = self.limbs.get(target_limbs..)
                && extra.iter().any(|&w| w != 0)
            {
                return None;
            }
        }
        let mut out = Self::zeros(target_limbs);
        let copy_len = self.limbs.len().min(target_limbs);
        if let (Some(dst), Some(src)) = (out.limbs.get_mut(..copy_len), self.limbs.get(..copy_len))
        {
            dst.copy_from_slice(src);
        }
        Some(out)
    }

    /// ビッグエンディアンバイト列から固定リム長の `CtUint` を構築します。
    ///
    /// 上位側が `n_limbs` を超える位置に非ゼロバイトが存在する場合は `None` を返します。
    pub(crate) fn from_be_bytes_padded(bytes: &[u8], n_limbs: usize) -> Option<Self> {
        let mut limbs = vec![0u64; n_limbs];
        for (idx, chunk) in bytes.rchunks(8).enumerate() {
            let mut buf = [0u8; 8];
            let offset = 8usize.saturating_sub(chunk.len());
            if let Some(dst) = buf.get_mut(offset..) {
                dst.copy_from_slice(chunk);
            }
            let word = u64::from_be_bytes(buf);
            if let Some(slot) = limbs.get_mut(idx) {
                *slot = word;
            } else if word != 0 {
                zeroize_limbs(&mut limbs);
                return None;
            }
        }
        Some(Self { limbs })
    }

    /// 固定バイト長のビッグエンディアン表現へ変換します（上位ゼロ埋め維持）。
    pub(crate) fn to_be_bytes_fixed(&self, byte_len: usize) -> Vec<u8> {
        let mut out = vec![0u8; byte_len];
        for (idx, chunk) in out.rchunks_mut(8).enumerate() {
            let word = self.limb_at(idx);
            let be = word.to_be_bytes();
            let offset = 8usize.saturating_sub(chunk.len());
            if let Some(src) = be.get(offset..) {
                chunk.copy_from_slice(src);
            }
        }
        out
    }

    /// 先頭ゼロバイトを除いた最小ビッグエンディアン表現へ変換します（ゼロは `[0]`）。
    #[allow(dead_code)]
    pub(crate) fn to_be_bytes_minimal(&self) -> Vec<u8> {
        let fixed = self.to_be_bytes_fixed(self.limbs.len().saturating_mul(8));
        let skip = fixed.iter().take_while(|&&b| b == 0).count();
        match fixed.get(skip..) {
            Some(tail) if !tail.is_empty() => tail.to_vec(),
            _ => vec![0u8],
        }
    }

    /// 値が偶数であるかを返します（LSB == 0）。
    pub(crate) fn is_even(&self) -> bool {
        (self.limb_at(0) & 1) == 0
    }

    /// 全リムが 0 であるかを定数時間で判定します（ゼロなら `1`、非ゼロなら `0`）。
    pub(crate) fn ct_is_zero_bit(&self) -> u64 {
        let mut acc = 0u64;
        for &w in &self.limbs {
            acc |= w;
        }
        ct_eq_u64(acc, 0)
    }

    /// 全リムが 0 であるかを返します。
    pub(crate) fn is_zero(&self) -> bool {
        self.ct_is_zero_bit() == 1
    }

    /// 値が `1` と等しいかを定数時間で判定します。
    pub(crate) fn ct_is_one_bit(&self) -> u64 {
        let mut diff = self.limb_at(0) ^ 1;
        for &w in self.limbs.iter().skip(1) {
            diff |= w;
        }
        ct_eq_u64(diff, 0)
    }

    /// 有効ビット長を返します（公開値用：モジュラス長チェックなど）。
    pub(crate) fn bit_len(&self) -> usize {
        for (rev_idx, &w) in self.limbs.iter().rev().enumerate() {
            if w != 0 {
                let idx = self.limbs.len().saturating_sub(1).saturating_sub(rev_idx);
                let top = 64u32.saturating_sub(w.leading_zeros()) as usize;
                return idx.saturating_mul(64).saturating_add(top);
            }
        }
        0
    }

    /// 1 ビット右シフトします（インプレース）。
    pub(crate) fn shr1_in_place(&mut self) {
        let mut carry = 0u64;
        for w in self.limbs.iter_mut().rev() {
            let next_carry = *w & 1;
            *w = (*w >> 1) | (carry << 63);
            carry = next_carry;
        }
    }

    /// `choice == 1` のときに限り 1 ビット右シフトします（定数時間）。
    pub(crate) fn ct_shr1_cond(&mut self, choice: u64) {
        let mask = ct_mask_u64(choice);
        let mut carry = 0u64;
        for w in self.limbs.iter_mut().rev() {
            let next_carry = *w & 1;
            let shifted = (*w >> 1) | (carry << 63);
            *w ^= mask & (*w ^ shifted);
            carry = next_carry;
        }
    }

    /// 1 ビット左シフトし、MSB からはみ出たビットを返します。
    pub(crate) fn shl1_in_place(&mut self) -> u64 {
        let mut carry = 0u64;
        for w in &mut self.limbs {
            let next_carry = *w >> 63;
            *w = (*w << 1) | carry;
            carry = next_carry;
        }
        carry
    }

    /// 上位から `divisor`（非ゼロ）で割り、`self` を商に置き換えて余りを返します。
    pub(crate) fn div_rem_u64_in_place(&mut self, divisor: u64) -> u64 {
        if divisor == 0 {
            return 0;
        }
        let d = divisor as u128;
        let mut rem = 0u128;
        for w in self.limbs.iter_mut().rev() {
            let cur = (rem << 64) | (*w as u128);
            let q = cur.checked_div(d).unwrap_or(0);
            rem = cur.checked_rem(d).unwrap_or(0);
            *w = q as u64;
        }
        rem as u64
    }

    /// `self` を `divisor`（非ゼロ）で割った余りを返します。
    pub(crate) fn rem_u64(&self, divisor: u64) -> u64 {
        if divisor == 0 {
            return 0;
        }
        let d = divisor as u128;
        let mut rem = 0u128;
        for &w in self.limbs.iter().rev() {
            let cur = (rem << 64) | (w as u128);
            rem = cur.checked_rem(d).unwrap_or(0);
        }
        rem as u64
    }

    /// 自身に `val: u64` を加算し、キャリーを返します。
    pub(crate) fn add_u64_in_place(&mut self, val: u64) -> u64 {
        let mut carry = val as u128;
        for w in &mut self.limbs {
            let sum = (*w as u128).wrapping_add(carry);
            *w = sum as u64;
            carry = sum >> 64;
        }
        carry as u64
    }

    /// 自身から `val: u64` を減算し、ボローを返します。
    pub(crate) fn sub_u64_in_place(&mut self, val: u64) -> u64 {
        let mut borrow = val as u128;
        for w in &mut self.limbs {
            let diff = (*w as u128).wrapping_sub(borrow);
            *w = diff as u64;
            borrow = (diff >> 127) & 1;
        }
        borrow as u64
    }

    /// 自身に定数時間 `val` を `mask` 付きで加算します（返り値: キャリー 0/1）。
    pub(crate) fn ct_add_cond_assign(&mut self, rhs: &Self, choice: u64) -> u64 {
        let mask = ct_mask_u64(choice);
        let mut carry = 0u128;
        for i in 0..self.limbs.len() {
            let a = self.limb_at(i) as u128;
            let b = (rhs.limb_at(i) & mask) as u128;
            let sum = a.wrapping_add(b).wrapping_add(carry);
            if let Some(slot) = self.limbs.get_mut(i) {
                *slot = sum as u64;
            }
            carry = sum >> 64;
        }
        carry as u64
    }
}

impl Drop for CtUint {
    fn drop(&mut self) {
        zeroize_limbs(&mut self.limbs);
    }
}

/// 最適化による消去を抑止しつつ `u64` スライスをゼロクリアします。
#[inline(never)]
pub(crate) fn zeroize_limbs(buf: &mut [u64]) {
    buf.fill(0);
    black_box(buf);
    compiler_fence(Ordering::SeqCst);
}

/// `a == b` を定数時間で判定します（一致時 `1`、不一致時 `0`）。
#[inline(always)]
pub(crate) fn ct_eq_u64(a: u64, b: u64) -> u64 {
    let d = a ^ b;
    let nz = (d | d.wrapping_neg()) >> 63;
    black_box(1u64 ^ nz)
}

/// 1 ビット選択値（`0` / `1`）を全ビットマスク（`0` / `u64::MAX`）へ展開します。
#[inline(always)]
pub(crate) fn ct_mask_u64(bit: u64) -> u64 {
    0u64.wrapping_sub(black_box(bit & 1))
}

/// `choice == 1` のときに `dst = src` を定数時間で実行します。
#[inline]
pub(crate) fn ct_select_slice(dst: &mut [u64], src: &[u64], choice: u64) {
    let mask = ct_mask_u64(choice);
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= mask & (*d ^ s);
    }
}

/// 2 つの多倍長整数が等しいかを定数時間で判定します（一致時 `1`）。
pub(crate) fn ct_eq(a: &CtUint, b: &CtUint) -> u64 {
    let n = a.len().max(b.len());
    let mut diff = 0u64;
    for i in 0..n {
        diff |= a.limb_at(i) ^ b.limb_at(i);
    }
    ct_eq_u64(diff, 0)
}

/// `a < b` を定数時間で判定します（`a < b` なら `1`）。
pub(crate) fn ct_lt(a: &CtUint, b: &CtUint) -> u64 {
    let n = a.len().max(b.len());
    let mut borrow = 0u128;
    for i in 0..n {
        let diff = (a.limb_at(i) as u128)
            .wrapping_sub(b.limb_at(i) as u128)
            .wrapping_sub(borrow);
        borrow = (diff >> 127) & 1;
    }
    black_box(borrow as u64)
}

/// `dst = a + b` を実行し、最終キャリー（`0` / `1`）を返します。
pub(crate) fn add_slices(a: &[u64], b: &[u64], dst: &mut [u64]) -> u64 {
    let mut carry = 0u128;
    for (i, d) in dst.iter_mut().enumerate() {
        let aw = a.get(i).copied().unwrap_or(0) as u128;
        let bw = b.get(i).copied().unwrap_or(0) as u128;
        let sum = aw.wrapping_add(bw).wrapping_add(carry);
        *d = sum as u64;
        carry = sum >> 64;
    }
    carry as u64
}

/// `dst = a - b` を実行し、最終ボロー（`0` / `1`）を返します。
pub(crate) fn sub_slices(a: &[u64], b: &[u64], dst: &mut [u64]) -> u64 {
    let mut borrow = 0u128;
    for (i, d) in dst.iter_mut().enumerate() {
        let aw = a.get(i).copied().unwrap_or(0) as u128;
        let bw = b.get(i).copied().unwrap_or(0) as u128;
        let diff = aw.wrapping_sub(bw).wrapping_sub(borrow);
        *d = diff as u64;
        borrow = (diff >> 127) & 1;
    }
    borrow as u64
}

/// `(a + b) mod m` を定数時間で計算します（前提: `a < m`, `b < m`）。
pub(crate) fn mod_add(a: &CtUint, b: &CtUint, m: &CtUint) -> CtUint {
    let n = m.len();
    let mut sum = CtUint::zeros(n);
    let carry = add_slices(a.as_limbs(), b.as_limbs(), sum.as_limbs_mut());
    let mut reduced = CtUint::zeros(n);
    let borrow = sub_slices(sum.as_limbs(), m.as_limbs(), reduced.as_limbs_mut());
    let need_sub = carry | (1u64 ^ borrow);
    ct_select_slice(sum.as_limbs_mut(), reduced.as_limbs(), need_sub);
    sum
}

/// `(a - b) mod m` を定数時間で計算します（前提: `a < m`, `b < m`）。
pub(crate) fn mod_sub(a: &CtUint, b: &CtUint, m: &CtUint) -> CtUint {
    let n = m.len();
    let mut diff = CtUint::zeros(n);
    let borrow = sub_slices(a.as_limbs(), b.as_limbs(), diff.as_limbs_mut());
    let mut wrapped = CtUint::zeros(n);
    let _ = add_slices(diff.as_limbs(), m.as_limbs(), wrapped.as_limbs_mut());
    ct_select_slice(diff.as_limbs_mut(), wrapped.as_limbs(), borrow);
    diff
}

/// 2 つの多倍長整数の完全積 `a * b`（`a.len() + b.len()` リム）を計算します。
pub(crate) fn mul_full(a: &CtUint, b: &CtUint) -> CtUint {
    let na = a.len();
    let nb = b.len();
    let mut out = CtUint::zeros(na.saturating_add(nb));
    for i in 0..na {
        let ai = a.limb_at(i) as u128;
        let mut carry = 0u128;
        for j in 0..nb {
            let k = i.saturating_add(j);
            let bj = b.limb_at(j) as u128;
            let cur = out.limb_at(k) as u128;
            let prod = ai.wrapping_mul(bj).wrapping_add(cur).wrapping_add(carry);
            if let Some(slot) = out.limbs.get_mut(k) {
                *slot = prod as u64;
            }
            carry = prod >> 64;
        }
        let end = i.saturating_add(nb);
        if let Some(slot) = out.limbs.get_mut(end) {
            *slot = slot.wrapping_add(carry as u64);
        }
    }
    out
}

/// 除算命令を使わずに `num mod den` を定数時間で計算します（返り値は `den.len()` リム）。
///
/// `den` が 0 の場合はゼロ値を返します。奇数・偶数のいずれの `den` でも動作します。
pub(crate) fn ct_rem(num: &CtUint, den: &CtUint) -> CtUint {
    let nd = den.len();
    if nd == 0 || den.is_zero() {
        return CtUint::zeros(nd);
    }
    let mut rem = CtUint::zeros(nd);
    let mut trial = CtUint::zeros(nd);
    let num_limbs = num.len();

    for limb_idx in (0..num_limbs).rev() {
        let word = num.limb_at(limb_idx);
        for bit_idx in (0..64).rev() {
            let bit = (word >> bit_idx) & 1;
            let carry = rem.shl1_in_place();
            if let Some(lsb) = rem.limbs.first_mut() {
                *lsb |= bit;
            }
            let borrow = sub_slices(rem.as_limbs(), den.as_limbs(), trial.as_limbs_mut());
            let ge = carry | (1u64 ^ borrow);
            ct_select_slice(rem.as_limbs_mut(), trial.as_limbs(), ge);
        }
    }
    rem
}

/// 奇数モジュラス `modulus` に対する `a^-1 mod modulus` を定数時間 2 進拡張 GCD で計算します。
///
/// `gcd(a, modulus) != 1` または `modulus` が偶数の場合は `None` を返します。
pub(crate) fn ct_mod_inv_odd(a: &CtUint, modulus: &CtUint) -> Option<CtUint> {
    let n = modulus.len();
    if n == 0 || modulus.is_even() || modulus.is_zero() {
        return None;
    }

    let mut u = ct_rem(a, modulus);
    if u.is_zero() {
        return None;
    }
    let mut v = modulus.clone();
    let mut x1 = CtUint::from_u64(1, n);
    let mut x2 = CtUint::zeros(n);

    // 奇数 modulus に対する定数時間 2 進拡張 GCD
    // Step C でも (u - v) >> 1 を行うため、毎ステップで bit_len(u) + bit_len(v) が最低 1 減少し
    // 2 * bits (= n * 128) ステップ以内で数学的に必ず収束する。
    let mut tmp = CtUint::zeros(n);
    let total_steps = n.saturating_mul(128).saturating_add(4);

    for _ in 0..total_steps {
        let u_even = ct_eq_u64(u.limb_at(0) & 1, 0);
        let v_even = ct_eq_u64(v.limb_at(0) & 1, 0);
        let not_done = (1u64 ^ u.ct_is_one_bit()) & (1u64 ^ v.ct_is_one_bit());

        // Step A: u が偶数なら u >>= 1, x1 /= 2 mod m
        let do_u = not_done & u_even;
        u.ct_shr1_cond(do_u);
        ct_div2_mod_odd(&mut x1, modulus, do_u);

        // Step B: u が奇数かつ v が偶数なら v >>= 1, x2 /= 2 mod m
        let do_v = not_done & (1u64 ^ u_even) & v_even;
        v.ct_shr1_cond(do_v);
        ct_div2_mod_odd(&mut x2, modulus, do_v);

        // Step C: 両方奇数なら大きい方から小さい方を引いて 1 ビット右シフト（差は必ず偶数）
        let do_both = not_done & (1u64 ^ u_even) & (1u64 ^ v_even);
        let u_lt_v = ct_lt(&u, &v);
        let do_u_ge_v = do_both & (1u64 ^ u_lt_v);
        let do_v_gt_u = do_both & u_lt_v;

        let _ = sub_slices(u.as_limbs(), v.as_limbs(), tmp.as_limbs_mut());
        tmp.shr1_in_place();
        ct_select_slice(u.as_limbs_mut(), tmp.as_limbs(), do_u_ge_v);
        let mut next_x1 = mod_sub(&x1, &x2, modulus);
        ct_div2_mod_odd(&mut next_x1, modulus, 1);
        ct_select_slice(x1.as_limbs_mut(), next_x1.as_limbs(), do_u_ge_v);

        let _ = sub_slices(v.as_limbs(), u.as_limbs(), tmp.as_limbs_mut());
        tmp.shr1_in_place();
        ct_select_slice(v.as_limbs_mut(), tmp.as_limbs(), do_v_gt_u);
        let mut next_x2 = mod_sub(&x2, &x1, modulus);
        ct_div2_mod_odd(&mut next_x2, modulus, 1);
        ct_select_slice(x2.as_limbs_mut(), next_x2.as_limbs(), do_v_gt_u);
    }

    let u_is_one = u.ct_is_one_bit();
    let v_is_one = v.ct_is_one_bit();
    ct_select_slice(
        x1.as_limbs_mut(),
        x2.as_limbs(),
        v_is_one & (1u64 ^ u_is_one),
    );

    if (u_is_one | v_is_one) == 1 {
        Some(x1)
    } else {
        None
    }
}

/// `choice == 1` のときに `target = target / 2 mod modulus` を定数時間で実行します。
fn ct_div2_mod_odd(target: &mut CtUint, modulus: &CtUint, choice: u64) {
    let is_odd = target.limb_at(0) & 1;
    let top_carry = target.ct_add_cond_assign(modulus, choice & is_odd);
    ct_shr1_with_carry(target, top_carry, choice);
}

fn ct_shr1_with_carry(target: &mut CtUint, top_carry: u64, choice: u64) {
    let mask = ct_mask_u64(choice);
    let mut carry = top_carry & 1;
    for w in target.as_limbs_mut().iter_mut().rev() {
        let next_carry = *w & 1;
        let shifted = (*w >> 1) | (carry << 63);
        *w ^= mask & (*w ^ shifted);
        carry = next_carry;
    }
}

/// 2 つの偶/奇任意多倍長整数の GCD を返します（鍵生成時の `lcm(p-1, q-1)` 用）。
pub(crate) fn gcd_public(mut a: CtUint, mut b: CtUint) -> CtUint {
    let n = a.len().max(b.len());
    let mut a_buf = a.resize_exact(n).unwrap_or_else(|| CtUint::zeros(n));
    let mut b_buf = b.resize_exact(n).unwrap_or_else(|| CtUint::zeros(n));
    a.as_limbs_mut().fill(0);
    b.as_limbs_mut().fill(0);

    if a_buf.is_zero() {
        return b_buf;
    }
    if b_buf.is_zero() {
        return a_buf;
    }

    let mut shift = 0usize;
    while a_buf.is_even() && b_buf.is_even() {
        a_buf.shr1_in_place();
        b_buf.shr1_in_place();
        shift = shift.saturating_add(1);
    }
    while a_buf.is_even() {
        a_buf.shr1_in_place();
    }
    loop {
        while b_buf.is_even() {
            b_buf.shr1_in_place();
        }
        if ct_lt(&b_buf, &a_buf) == 1 {
            core::mem::swap(&mut a_buf, &mut b_buf);
        }
        let mut diff = CtUint::zeros(n);
        let _ = sub_slices(b_buf.as_limbs(), a_buf.as_limbs(), diff.as_limbs_mut());
        b_buf = diff;
        if b_buf.is_zero() {
            break;
        }
    }
    for _ in 0..shift {
        let _ = a_buf.shl1_in_place();
    }
    a_buf
}

/// `num` を `den`（非ゼロ）で割り切れる場合の商を返します（公開鍵生成専用）。
pub(crate) fn div_exact_public(num: &CtUint, den: &CtUint) -> Option<CtUint> {
    if den.is_zero() {
        return None;
    }
    let n_len = num.len();
    let d_len = den.len();
    let mut rem = CtUint::zeros(d_len.max(n_len));
    let mut quot = CtUint::zeros(n_len);
    let mut trial = CtUint::zeros(rem.len());

    for limb_idx in (0..n_len).rev() {
        let word = num.limb_at(limb_idx);
        let mut q_word = 0u64;
        for bit_idx in (0..64).rev() {
            let bit = (word >> bit_idx) & 1;
            let carry = rem.shl1_in_place();
            if let Some(lsb) = rem.limbs.first_mut() {
                *lsb |= bit;
            }
            let borrow = sub_slices(rem.as_limbs(), den.as_limbs(), trial.as_limbs_mut());
            let ge = carry | (1u64 ^ borrow);
            if ge == 1 {
                rem.as_limbs_mut().copy_from_slice(trial.as_limbs());
                q_word |= 1u64 << bit_idx;
            }
        }
        if let Some(slot) = quot.limbs.get_mut(limb_idx) {
            *slot = q_word;
        }
    }
    if rem.is_zero() { Some(quot) } else { None }
}
