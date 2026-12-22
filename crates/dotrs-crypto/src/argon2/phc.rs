use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::argon2::{ARGON2_VERSION, Argon2Params, Argon2Quota, Argon2id};
use crate::ct::fixed_time_eq;
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::rng::RandomNumberGenerator;

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_b64_unpadded(input: &[u8]) -> String {
    let cap = input.len().saturating_mul(4).saturating_add(2) / 3;
    let mut out = String::with_capacity(cap);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        if let &[b0, b1, b2] = chunk {
            let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
            push_b64_char(&mut out, (n >> 18) & 0x3F);
            push_b64_char(&mut out, (n >> 12) & 0x3F);
            push_b64_char(&mut out, (n >> 6) & 0x3F);
            push_b64_char(&mut out, n & 0x3F);
        }
    }
    match chunks.remainder() {
        &[b0] => {
            let n = (b0 as u32) << 16;
            push_b64_char(&mut out, (n >> 18) & 0x3F);
            push_b64_char(&mut out, (n >> 12) & 0x3F);
        }
        &[b0, b1] => {
            let n = ((b0 as u32) << 16) | ((b1 as u32) << 8);
            push_b64_char(&mut out, (n >> 18) & 0x3F);
            push_b64_char(&mut out, (n >> 12) & 0x3F);
            push_b64_char(&mut out, (n >> 6) & 0x3F);
        }
        _ => {}
    }
    out
}

fn push_b64_char(out: &mut String, idx: u32) {
    if let Some(&ch) = B64_TABLE.get(idx as usize) {
        out.push(ch as char);
    }
}

const fn decode_b64_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// PHC 仕様準拠の厳格なパディング `=` なし標準 Base64 デコーダです。
///
/// 末尾 `=`・空白・`len % 4 == 1`・非正規の余剰パディングビットはすべて拒否します。
fn decode_b64_unpadded_strict(text: &str) -> CryptoResult<Vec<u8>> {
    let raw = text.as_bytes();
    if raw.is_empty() {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "PHC Base64 文字列が空です",
        ));
    }
    let rem_len = raw.len().checked_rem(4).unwrap_or(0);
    if rem_len == 1 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "PHC Base64 文字列の長さが不正です",
        ));
    }

    let mut out = Vec::with_capacity(raw.len().saturating_mul(3) / 4);
    let mut chunks = raw.chunks_exact(4);
    for chunk in &mut chunks {
        if let &[c0, c1, c2, c3] = chunk {
            let v0 = decode_b64_val(c0).ok_or_else(invalid_b64_err)?;
            let v1 = decode_b64_val(c1).ok_or_else(invalid_b64_err)?;
            let v2 = decode_b64_val(c2).ok_or_else(invalid_b64_err)?;
            let v3 = decode_b64_val(c3).ok_or_else(invalid_b64_err)?;
            let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
            out.push((n >> 16) as u8);
            out.push(((n >> 8) & 0xFF) as u8);
            out.push((n & 0xFF) as u8);
        }
    }

    match chunks.remainder() {
        &[c0, c1] => {
            let v0 = decode_b64_val(c0).ok_or_else(invalid_b64_err)?;
            let v1 = decode_b64_val(c1).ok_or_else(invalid_b64_err)?;
            // 1 バイト出力時は 2 文字目の下位 4 ビットが必ず 0 である必要がある
            if (v1 & 0x0F) != 0 {
                return Err(CryptoError::new(
                    CryptoErrorKind::InvalidParameter,
                    "PHC Base64 の非正規パディングビットを検出しました",
                ));
            }
            let n = (v0 << 18) | (v1 << 12);
            out.push((n >> 16) as u8);
        }
        &[c0, c1, c2] => {
            let v0 = decode_b64_val(c0).ok_or_else(invalid_b64_err)?;
            let v1 = decode_b64_val(c1).ok_or_else(invalid_b64_err)?;
            let v2 = decode_b64_val(c2).ok_or_else(invalid_b64_err)?;
            // 2 バイト出力時は 3 文字目の下位 2 ビットが必ず 0 である必要がある
            if (v2 & 0x03) != 0 {
                return Err(CryptoError::new(
                    CryptoErrorKind::InvalidParameter,
                    "PHC Base64 の非正規パディングビットを検出しました",
                ));
            }
            let n = (v0 << 18) | (v1 << 12) | (v2 << 6);
            out.push((n >> 16) as u8);
            out.push(((n >> 8) & 0xFF) as u8);
        }
        &[] => {}
        _ => return Err(invalid_b64_err()),
    }

    Ok(out)
}

const fn invalid_b64_err() -> CryptoError {
    CryptoError::new(
        CryptoErrorKind::InvalidParameter,
        "PHC Base64 に不正文字またはパディング '=' が含まれています",
    )
}

fn parse_canonical_u32(s: &str) -> CryptoResult<u32> {
    if s.is_empty() {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "PHC パラメータ値が空です",
        ));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "PHC パラメータ値に先頭ゼロは許可されません",
        ));
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "PHC パラメータ値が 10 進数値ではありません",
        ));
    }
    s.parse::<u32>().map_err(|_| {
        CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "PHC パラメータ値が u32 範囲外です",
        )
    })
}

fn parse_phc_fields(phc: &str) -> CryptoResult<(u32, u32, u32, Vec<u8>, Vec<u8>)> {
    let mut parts = phc.split('$');
    let leading = parts.next().ok_or_else(invalid_phc_err)?;
    if !leading.is_empty() {
        return Err(invalid_phc_err());
    }
    let alg = parts.next().ok_or_else(invalid_phc_err)?;
    if alg != "argon2id" {
        return Err(CryptoError::new(
            CryptoErrorKind::UnsupportedAlgorithm,
            "未対応の Argon2 アルゴリズム識別子です（argon2id のみ対応）",
        ));
    }
    let ver = parts.next().ok_or_else(invalid_phc_err)?;
    let ver_num_str = ver.strip_prefix("v=").ok_or_else(invalid_phc_err)?;
    let ver_num = parse_canonical_u32(ver_num_str)?;
    if ver_num != ARGON2_VERSION {
        return Err(CryptoError::new(
            CryptoErrorKind::UnsupportedAlgorithm,
            "未対応の Argon2 バージョンです（v=19 のみ対応）",
        ));
    }

    let param_str = parts.next().ok_or_else(invalid_phc_err)?;
    let salt_b64 = parts.next().ok_or_else(invalid_phc_err)?;
    let hash_b64 = parts.next().ok_or_else(invalid_phc_err)?;
    if parts.next().is_some() {
        return Err(invalid_phc_err());
    }

    let mut kv_parts = param_str.split(',');
    let m_part = kv_parts.next().ok_or_else(invalid_phc_err)?;
    let t_part = kv_parts.next().ok_or_else(invalid_phc_err)?;
    let p_part = kv_parts.next().ok_or_else(invalid_phc_err)?;
    if kv_parts.next().is_some() {
        return Err(invalid_phc_err());
    }

    let m_cost = parse_canonical_u32(m_part.strip_prefix("m=").ok_or_else(invalid_phc_err)?)?;
    let t_cost = parse_canonical_u32(t_part.strip_prefix("t=").ok_or_else(invalid_phc_err)?)?;
    let p_cost = parse_canonical_u32(p_part.strip_prefix("p=").ok_or_else(invalid_phc_err)?)?;

    let salt = decode_b64_unpadded_strict(salt_b64)?;
    let hash = decode_b64_unpadded_strict(hash_b64)?;
    if salt.len() < 8 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidParameter,
            "PHC ソルト長は 8 バイト以上である必要があります",
        ));
    }
    if hash.len() < 4 {
        return Err(CryptoError::new(
            CryptoErrorKind::InvalidOutputLength,
            "PHC ハッシュ長は 4 バイト以上である必要があります",
        ));
    }
    Ok((m_cost, t_cost, p_cost, salt, hash))
}

const fn invalid_phc_err() -> CryptoError {
    CryptoError::new(
        CryptoErrorKind::InvalidParameter,
        "Argon2id PHC 文字列の構文が不正です",
    )
}

impl Argon2id {
    /// CSPRNG で 16 バイトのソルトを自動生成し、PHC 文字列形式の Argon2id ハッシュを返します。
    pub fn hash_password_phc(password: &[u8], params: &Argon2Params) -> CryptoResult<String> {
        let salt = RandomNumberGenerator::get_array::<16>()?;
        Self::hash_password_phc_with_salt(password, &salt, params)
    }

    /// 明示ソルトと既定 `Argon2Quota` を用いて PHC 文字列形式の Argon2id ハッシュを返します。
    pub fn hash_password_phc_with_salt(
        password: &[u8],
        salt: &[u8],
        params: &Argon2Params,
    ) -> CryptoResult<String> {
        Self::hash_password_phc_with_salt_and_quota(password, salt, params, &Argon2Quota::default())
    }

    /// 明示ソルトおよびカスタム `Argon2Quota` を用いて PHC 文字列形式の Argon2id ハッシュを返します。
    pub fn hash_password_phc_with_salt_and_quota(
        password: &[u8],
        salt: &[u8],
        params: &Argon2Params,
        quota: &Argon2Quota,
    ) -> CryptoResult<String> {
        let tag = Self::derive_key_with_quota(password, salt, params, quota)?;
        let salt_b64 = encode_b64_unpadded(salt);
        let hash_b64 = encode_b64_unpadded(tag.as_slice());
        Ok(format!(
            "$argon2id$v={ARGON2_VERSION}$m={},t={},p={}${salt_b64}${hash_b64}",
            params.m_cost_kib(),
            params.t_cost(),
            params.p_cost(),
        ))
    }

    /// 既定 `Argon2Quota` を適用して PHC 文字列とパスワードを定数時間で照合します。
    ///
    /// 不正な PHC 構文・未対応アルゴリズム/バージョン・クォータ超過は `Err` を返し、
    /// 正規 PHC 文字列に対するパスワード一致／不一致のみ `Ok(true)` / `Ok(false)` を返します。
    pub fn verify_phc(password: &[u8], phc: &str) -> CryptoResult<bool> {
        Self::verify_phc_with_quota(password, phc, &Argon2Quota::default())
    }

    /// 指定した `Argon2Quota` を適用して PHC 文字列とパスワードを定数時間で照合します。
    pub fn verify_phc_with_quota(
        password: &[u8],
        phc: &str,
        quota: &Argon2Quota,
    ) -> CryptoResult<bool> {
        let (m_cost, t_cost, p_cost, salt, expected_hash) = parse_phc_fields(phc)?;
        let params = Argon2Params::create(m_cost, t_cost, p_cost, expected_hash.len())?;
        // ヒープ確保前に必ずクォータを検証
        quota.check(&params, expected_hash.len())?;
        let actual = Self::derive_key_with_quota(password, &salt, &params, quota)?;
        Ok(fixed_time_eq(actual.as_slice(), &expected_hash))
    }
}
