use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, RandomNumberGenerator, zeroize_bytes,
};

use crate::bigint::{CtUint, ct_eq, ct_lt, sub_slices};
use crate::montgomery::MontCtx;

/// 公開指数 `e = 65537` です。
pub(crate) const PUBLIC_EXPONENT_U64: u64 = 65_537;
/// FIPS 186-5 Appendix A.1.3 の下限 `ceil(sqrt(2) * 2^63)` です。
const MIN_TOP_LIMB: u64 = 0xB504_F333_F9DE_6485;
const SIEVE_COUNT: usize = 512;
const ODD_PRIMES: [u16; SIEVE_COUNT] = build_odd_primes();

const fn is_small_prime(n: u32) -> bool {
    let mut d = 3u32;
    while d.saturating_mul(d) <= n {
        if n % d == 0 {
            return false;
        }
        d += 2;
    }
    true
}

const fn build_odd_primes() -> [u16; SIEVE_COUNT] {
    let mut primes = [0u16; SIEVE_COUNT];
    let mut cur: &mut [u16] = &mut primes;
    let mut candidate = 3u32;
    while let Some((slot, rest)) = { cur }.split_first_mut() {
        while !is_small_prime(candidate) {
            candidate += 2;
        }
        *slot = candidate as u16;
        cur = rest;
        candidate += 2;
    }
    primes
}

/// FIPS 186-5 準拠の RSA 素数ペア `(p, q)`（`p > q`）を生成します。
pub(crate) fn generate_prime_pair(key_size_bits: usize) -> CryptoResult<(CtUint, CtUint)> {
    let prime_bits = key_size_bits / 2;
    let rounds = if prime_bits <= 1024 { 8 } else { 6 };

    let p = generate_prime(prime_bits, rounds)?;
    loop {
        let q = generate_prime(prime_bits, rounds)?;
        if is_far_apart(&p, &q, prime_bits) {
            if ct_lt(&p, &q) == 1 {
                return Ok((q, p));
            }
            return Ok((p, q));
        }
    }
}

/// `|p - q| > 2^(prime_bits - 100)` を満たすかを判定します。
fn is_far_apart(p: &CtUint, q: &CtUint, prime_bits: usize) -> bool {
    let n = p.len().max(q.len());
    let mut diff = CtUint::zeros(n);
    if ct_lt(p, q) == 1 {
        let _ = sub_slices(q.as_limbs(), p.as_limbs(), diff.as_limbs_mut());
    } else {
        let _ = sub_slices(p.as_limbs(), q.as_limbs(), diff.as_limbs_mut());
    }
    let min_bits = prime_bits.saturating_sub(100);
    diff.bit_len() > min_bits
}

fn sample_prime_candidate(prime_bits: usize) -> CryptoResult<CtUint> {
    let byte_len = prime_bits / 8;
    let limb_len = byte_len / 8;
    let mut raw = alloc::vec![0u8; byte_len];
    RandomNumberGenerator::fill_bytes(&mut raw)?;

    // 最上位リムが ceil(sqrt(2) * 2^63) 以上になるまで上位 8B のみ再抽選する
    loop {
        let mut top_bytes = [0u8; 8];
        if let Some(src) = raw.get(..8) {
            top_bytes.copy_from_slice(src);
        }
        let top = u64::from_be_bytes(top_bytes);
        if top >= MIN_TOP_LIMB {
            break;
        }
        if let Some(dst) = raw.get_mut(..8) {
            RandomNumberGenerator::fill_bytes(dst)?;
        }
    }

    if let Some(last) = raw.last_mut() {
        *last |= 0x01;
    }

    let candidate = CtUint::from_be_bytes_padded(&raw, limb_len).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::RandomGenerationFailed,
            "RSA 素数候補の生成に失敗しました",
        )
    })?;
    zeroize_bytes(&mut raw);
    Ok(candidate)
}

fn generate_prime(prime_bits: usize, mr_rounds: usize) -> CryptoResult<CtUint> {
    let mut rems = [0u16; SIEVE_COUNT];

    loop {
        let mut candidate = sample_prime_candidate(prime_bits)?;
        let mut rem_e = candidate.rem_u64(PUBLIC_EXPONENT_U64);
        for (slot, &prime) in rems.iter_mut().zip(ODD_PRIMES.iter()) {
            *slot = candidate.rem_u64(prime as u64) as u16;
        }

        // 小奇素数篩で O(1) 剰余更新しながら候補を進める
        for _ in 0..4096usize {
            let e_ok = rem_e != 1;
            let small_ok = rems.iter().all(|&r| r != 0);
            if e_ok && small_ok && is_probable_prime_miller_rabin(&candidate, mr_rounds)? {
                return Ok(candidate);
            }

            let carry = candidate.add_u64_in_place(2);
            if carry != 0 {
                break;
            }
            rem_e = rem_e
                .wrapping_add(2)
                .checked_rem(PUBLIC_EXPONENT_U64)
                .unwrap_or(0);
            for (slot, &prime) in rems.iter_mut().zip(ODD_PRIMES.iter()) {
                let p = prime as u32;
                let next = (*slot as u32).wrapping_add(2);
                *slot = if next >= p {
                    next.wrapping_sub(p) as u16
                } else {
                    next as u16
                };
            }
        }
    }
}

/// モンゴメリ領域での Miller-Rabin 確率的素数判定（底 2 フィルタ＋CSPRNG ランダム底）です。
fn is_probable_prime_miller_rabin(w: &CtUint, rounds: usize) -> CryptoResult<bool> {
    let n = w.len();
    if w.is_even() {
        return Ok(false);
    }
    let one = CtUint::from_u64(1, n);
    let mut w_minus_1 = w.clone();
    let _ = w_minus_1.sub_u64_in_place(1);
    if w_minus_1.is_zero() {
        return Ok(false);
    }

    // w - 1 = 2^s * d (d 奇数)
    let mut d = w_minus_1.clone();
    let mut s = 0usize;
    while d.is_even() {
        d.shr1_in_place();
        s = s.saturating_add(1);
    }

    let Some(mont) = MontCtx::from_odd_modulus(w) else {
        return Ok(false);
    };

    // まず底 2 で高速に合成数を除外する
    let base2 = CtUint::from_u64(2, n);
    if !miller_rabin_witness(&mont, &base2, &d, s, &one, &w_minus_1) {
        return Ok(false);
    }

    let byte_len = n.saturating_mul(8);
    let mut rand_buf = alloc::vec![0u8; byte_len];
    for _ in 0..rounds {
        let base = loop {
            RandomNumberGenerator::fill_bytes(&mut rand_buf)?;
            let Some(cand) = CtUint::from_be_bytes_padded(&rand_buf, n) else {
                continue;
            };
            if ct_lt(&one, &cand) == 1 && ct_lt(&cand, &w_minus_1) == 1 {
                break cand;
            }
        };
        if !miller_rabin_witness(&mont, &base, &d, s, &one, &w_minus_1) {
            zeroize_bytes(&mut rand_buf);
            return Ok(false);
        }
    }
    zeroize_bytes(&mut rand_buf);
    Ok(true)
}

fn miller_rabin_witness(
    mont: &MontCtx,
    base: &CtUint,
    d: &CtUint,
    s: usize,
    one: &CtUint,
    w_minus_1: &CtUint,
) -> bool {
    let mut x = mont.mod_pow_ct(base, d);
    if ct_eq(&x, one) == 1 || ct_eq(&x, w_minus_1) == 1 {
        return true;
    }
    if s <= 1 {
        return false;
    }
    let mut x_mont = mont.to_mont(&x);
    for _ in 1..s {
        x_mont = mont.mul_mont(&x_mont, &x_mont);
        x = mont.from_mont(&x_mont);
        if ct_eq(&x, w_minus_1) == 1 {
            return true;
        }
        if ct_eq(&x, one) == 1 {
            return false;
        }
    }
    false
}
