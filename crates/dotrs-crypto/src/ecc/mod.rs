pub(crate) mod secp256k1;

pub use self::secp256k1::{
    Secp256k1Signature, Secp256k1SigningKey, Secp256k1VerifyingKey, secp256k1_ecdh,
};

use alloc::vec::Vec;

use crate::ct::{Zeroizing, ct_eq_u8, ct_select_u64, zeroize_bytes, zeroize_u64s};
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::mac::HmacSha256;

/// 64 ビット加算（キャリー付き）: `(a + b + carry) -> (sum, carry_out)`。
#[inline(always)]
pub(crate) const fn adc64(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let sum = (a as u128) + (b as u128) + (carry as u128);
    (sum as u64, (sum >> 64) as u64)
}

/// 64 ビット減算（ボロー付き）: `(a - b - borrow) -> (diff, borrow_out)`。
#[inline(always)]
pub(crate) const fn sbb64(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let diff = (a as u128).wrapping_sub((b as u128) + (borrow as u128));
    (diff as u64, ((diff >> 127) & 1) as u64)
}

/// 64 ビット積和（キャリー付き）: `(a + b * c + carry) -> (lo, hi)`。
#[inline(always)]
pub(crate) const fn mac64(a: u64, b: u64, c: u64, carry: u64) -> (u64, u64) {
    let prod = (a as u128) + (b as u128) * (c as u128) + (carry as u128);
    (prod as u64, (prod >> 64) as u64)
}

/// 32 バイトのビッグエンディアン表現をリトルエンディアン `[u64; 4]` リムへ変換します。
#[inline(always)]
pub(crate) fn be_bytes_to_limbs_256(bytes: &[u8; 32]) -> [u64; 4] {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
        b16,
        b17,
        b18,
        b19,
        b20,
        b21,
        b22,
        b23,
        b24,
        b25,
        b26,
        b27,
        b28,
        b29,
        b30,
        b31,
    ] = *bytes;
    let l3 = u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    let l2 = u64::from_be_bytes([b8, b9, b10, b11, b12, b13, b14, b15]);
    let l1 = u64::from_be_bytes([b16, b17, b18, b19, b20, b21, b22, b23]);
    let l0 = u64::from_be_bytes([b24, b25, b26, b27, b28, b29, b30, b31]);
    [l0, l1, l2, l3]
}

/// リトルエンディアン `[u64; 4]` リムを 32 バイトのビッグエンディアン表現へ変換します。
#[inline(always)]
pub(crate) fn limbs_to_be_bytes_256(limbs: &[u64; 4]) -> [u8; 32] {
    let [l0, l1, l2, l3] = *limbs;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = l3.to_be_bytes();
    let [b8, b9, b10, b11, b12, b13, b14, b15] = l2.to_be_bytes();
    let [b16, b17, b18, b19, b20, b21, b22, b23] = l1.to_be_bytes();
    let [b24, b25, b26, b27, b28, b29, b30, b31] = l0.to_be_bytes();
    [
        b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17, b18, b19,
        b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31,
    ]
}

/// 4 リム整数の加算 `(a + b) -> (sum, carry_out)`。
#[inline(always)]
pub(crate) fn add_limbs_256(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let [a0, a1, a2, a3] = *a;
    let [b0, b1, b2, b3] = *b;
    let (s0, c) = adc64(a0, b0, 0);
    let (s1, c) = adc64(a1, b1, c);
    let (s2, c) = adc64(a2, b2, c);
    let (s3, c) = adc64(a3, b3, c);
    ([s0, s1, s2, s3], c)
}

/// 4 リム整数の減算 `(a - b) -> (diff, borrow_out)`。
#[inline(always)]
pub(crate) fn sub_limbs_256(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let [a0, a1, a2, a3] = *a;
    let [b0, b1, b2, b3] = *b;
    let (d0, borrow) = sbb64(a0, b0, 0);
    let (d1, borrow) = sbb64(a1, b1, borrow);
    let (d2, borrow) = sbb64(a2, b2, borrow);
    let (d3, borrow) = sbb64(a3, b3, borrow);
    ([d0, d1, d2, d3], borrow)
}

/// `choice == 0` なら `a`、`choice != 0` なら `b` を定数時間で選択します。
#[inline(always)]
pub(crate) fn ct_select_limbs_256(a: &[u64; 4], b: &[u64; 4], choice: u8) -> [u64; 4] {
    let [a0, a1, a2, a3] = *a;
    let [b0, b1, b2, b3] = *b;
    [
        ct_select_u64(a0, b0, choice),
        ct_select_u64(a1, b1, choice),
        ct_select_u64(a2, b2, choice),
        ct_select_u64(a3, b3, choice),
    ]
}

/// 4 リム整数がすべてゼロかを定数時間で判定します（ゼロなら `1`、非ゼロなら `0`）。
#[inline(always)]
pub(crate) fn ct_is_zero_limbs_256(a: &[u64; 4]) -> u8 {
    let [a0, a1, a2, a3] = *a;
    let or_all = a0 | a1 | a2 | a3;
    let nonzero = ((or_all | or_all.wrapping_neg()) >> 63) as u8;
    nonzero ^ 1
}

/// 2 つの 4 リム整数が等しいかを定数時間で判定します（等しければ `1`、異なれば `0`）。
#[inline(always)]
pub(crate) fn ct_eq_limbs_256(a: &[u64; 4], b: &[u64; 4]) -> u8 {
    let [a0, a1, a2, a3] = *a;
    let [b0, b1, b2, b3] = *b;
    let diff = (a0 ^ b0) | (a1 ^ b1) | (a2 ^ b2) | (a3 ^ b3);
    let nonzero = ((diff | diff.wrapping_neg()) >> 63) as u8;
    nonzero ^ 1
}

/// RFC 6979 §2.3.4 `bits2octets(h1)`（256-bit ダイジェストと位数 `n` 用）。
///
/// 対象曲線（`secp256k1` / `P-256`）は $2^{255} < n < 2^{256}$ を満たすため、
/// 1 回の定数時間条件減算で `z mod n` に厳密一致します。
fn bits2octets_256(digest_32b: &[u8; 32], order_n: &[u64; 4]) -> [u8; 32] {
    let mut z = be_bytes_to_limbs_256(digest_32b);
    let (mut diff, borrow) = sub_limbs_256(&z, order_n);
    let mut reduced = ct_select_limbs_256(&diff, &z, borrow as u8);
    let out = limbs_to_be_bytes_256(&reduced);
    zeroize_u64s(&mut z);
    zeroize_u64s(&mut diff);
    zeroize_u64s(&mut reduced);
    out
}

/// RFC 6979 §3.2 準拠の決定論的ノンス生成用 HMAC-SHA-256 DRBG です。
pub(crate) struct Rfc6979HmacDrbg {
    k_key: [u8; 32],
    v: [u8; 32],
    order_n: [u64; 4],
    need_reseed_h3: bool,
}

impl Rfc6979HmacDrbg {
    /// RFC 6979 §3.2 Steps a〜g に従って DRBG を初期化します。
    pub(crate) fn new(
        private_key_32b: &[u8; 32],
        digest_32b: &[u8; 32],
        order_n_be: &[u8; 32],
    ) -> Self {
        let order_n = be_bytes_to_limbs_256(order_n_be);
        let mut x = *private_key_32b;
        let mut bh = bits2octets_256(digest_32b, &order_n);

        let mut bx = [0u8; 64];
        if let Some(dst) = bx.get_mut(..32) {
            dst.copy_from_slice(&x);
        }
        if let Some(dst) = bx.get_mut(32..64) {
            dst.copy_from_slice(&bh);
        }
        zeroize_bytes(&mut x);
        zeroize_bytes(&mut bh);

        // Step b, c
        let mut v = [0x01u8; 32];
        let mut k_key = [0x00u8; 32];

        // Step d: K = HMAC_K(V || 0x00 || int2octets(x) || bits2octets(h1))
        let mut mac = HmacSha256::new(&k_key);
        mac.update(&v);
        mac.update(&[0x00]);
        mac.update(&bx);
        k_key = mac.finalize();

        // Step e: V = HMAC_K(V)
        v = HmacSha256::mac(&k_key, &v);

        // Step f: K = HMAC_K(V || 0x01 || int2octets(x) || bits2octets(h1))
        let mut mac = HmacSha256::new(&k_key);
        mac.update(&v);
        mac.update(&[0x01]);
        mac.update(&bx);
        k_key = mac.finalize();
        zeroize_bytes(&mut bx);

        // Step g: V = HMAC_K(V)
        v = HmacSha256::mac(&k_key, &v);

        Self {
            k_key,
            v,
            order_n,
            need_reseed_h3: false,
        }
    }

    /// RFC 6979 §3.2 Step h に従って `1 <= k < n` を満たす次の候補 `k`（32B ビッグエンディアン）を返します。
    ///
    /// 候補が範囲外だった場合、および署名計算で `r == 0` / `s == 0` となり再呼び出しされた場合は、
    /// Step h.3 の鍵・状態更新を経て次候補を安全に再生成します。
    pub(crate) fn next_k(&mut self) -> Zeroizing<[u8; 32]> {
        loop {
            if self.need_reseed_h3 {
                let mut mac = HmacSha256::new(&self.k_key);
                mac.update(&self.v);
                mac.update(&[0x00]);
                self.k_key = mac.finalize();
                self.v = HmacSha256::mac(&self.k_key, &self.v);
            }

            // qlen == hlen == 256 のため 1 ブロックで T を取得
            self.v = HmacSha256::mac(&self.k_key, &self.v);
            self.need_reseed_h3 = true;

            let mut cand = be_bytes_to_limbs_256(&self.v);
            let (mut diff, borrow) = sub_limbs_256(&cand, &self.order_n);
            let is_nonzero = ct_is_zero_limbs_256(&cand) ^ 1;
            let is_lt_n = ct_eq_u8(borrow as u8, 1);
            zeroize_u64s(&mut cand);
            zeroize_u64s(&mut diff);

            if (is_nonzero & is_lt_n) == 1 {
                return Zeroizing::new(self.v);
            }
        }
    }
}

impl Drop for Rfc6979HmacDrbg {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.k_key);
        zeroize_bytes(&mut self.v);
        zeroize_u64s(&mut self.order_n);
        self.need_reseed_h3 = false;
    }
}

fn push_der_integer_256(val: &[u8; 32], out: &mut Vec<u8>) {
    let skip = val.iter().take(31).take_while(|&&b| b == 0).count();
    let trimmed = val.get(skip..).unwrap_or(val.as_slice());
    let first = trimmed.first().copied().unwrap_or(0);
    let need_pad = (first & 0x80) != 0;
    let int_len = trimmed.len().saturating_add(usize::from(need_pad));
    out.push(0x02);
    out.push(int_len as u8);
    if need_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

/// 32 バイトのビッグエンディアン `(r, s)` を厳格な ASN.1 DER `Ecdsa-Sig-Value` 形式へ変換します。
pub(crate) fn encode_ecdsa_der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let mut body = Vec::with_capacity(70);
    push_der_integer_256(r, &mut body);
    push_der_integer_256(s, &mut body);

    let mut out = Vec::with_capacity(body.len().saturating_add(2));
    out.push(0x30);
    out.push(body.len() as u8);
    out.extend_from_slice(&body);
    out
}

fn parse_der_integer_256(input: &[u8]) -> CryptoResult<([u8; 32], &[u8])> {
    let (&tag, rest) = input.split_first().ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名の INTEGER 要素が途中で途切れています",
        )
    })?;
    if tag != 0x02 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名の INTEGER タグ (0x02) が不正です",
        ));
    }

    let (&len_byte, rest) = rest.split_first().ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名の INTEGER 長さが途中で途切れています",
        )
    })?;
    if len_byte == 0 || (len_byte & 0x80) != 0 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名の INTEGER 長さ表現が不正です",
        ));
    }

    let len = usize::from(len_byte);
    let int_bytes = rest.get(..len).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名の INTEGER 値が指定長より短いです",
        )
    })?;
    let remainder = rest.get(len..).ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名の INTEGER 終端境界が不正です",
        )
    })?;

    let (&first, tail) = int_bytes.split_first().ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名の INTEGER が空です",
        )
    })?;

    if (first & 0x80) != 0 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名の INTEGER に負数が含まれています",
        ));
    }

    let val_bytes = if first == 0x00 {
        if let Some(&second) = tail.first() {
            if (second & 0x80) == 0 {
                return Err(CryptoError::new(
                    CryptoErrorKind::InvalidSignature,
                    "DER 署名の INTEGER に冗長な先頭ゼロバイトが含まれています",
                ));
            }
        }
        tail
    } else {
        int_bytes
    };

    if val_bytes.len() > 32 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名の INTEGER 値が 32 バイトを超過しています",
        ));
    }

    let mut out = [0u8; 32];
    let offset = 32usize.saturating_sub(val_bytes.len());
    if let Some(dst) = out.get_mut(offset..) {
        dst.copy_from_slice(val_bytes);
    }
    Ok((out, remainder))
}

/// BIP-66 / ITU-T X.690 厳格規則に従って ASN.1 DER 署名を `(r, s)` へデコードします。
pub(crate) fn decode_ecdsa_der(der: &[u8]) -> CryptoResult<([u8; 32], [u8; 32])> {
    let (&seq_tag, rest) = der.split_first().ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名データが空です",
        )
    })?;
    if seq_tag != 0x30 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名の先頭 SEQUENCE タグ (0x30) が不正です",
        ));
    }

    let (&seq_len_byte, seq_body) = rest.split_first().ok_or_else(|| {
        CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名の SEQUENCE 長さが途中で途切れています",
        )
    })?;
    if (seq_len_byte & 0x80) != 0 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名の SEQUENCE 長さ表現が不正です（不定長・非最短長は禁止）",
        ));
    }
    if seq_body.len() != usize::from(seq_len_byte) {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名の SEQUENCE 長さが実バイト長と一致しません",
        ));
    }

    let (r, after_r) = parse_der_integer_256(seq_body)?;
    let (s, after_s) = parse_der_integer_256(after_r)?;
    if !after_s.is_empty() {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidSignature,
            "DER 署名 SEQUENCE 内に余剰データが含まれています",
        ));
    }

    Ok((r, s))
}
