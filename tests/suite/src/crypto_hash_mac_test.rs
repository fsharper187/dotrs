use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_core::System::Console;
use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, RandomNumberGenerator, Zeroize, Zeroizing,
    fixed_time_eq, zeroize_bytes,
};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

fn as_core_error(err: &dyn core::error::Error) -> &dyn core::error::Error {
    err
}

fn test_crypto_error() {
    let err = CryptoError::new(CryptoErrorKind::InvalidParameter, "テスト用静的エラー");
    let res: CryptoResult<u32> = Err(err.clone());
    let displayed = format!("{err}");
    let _dyn_err = as_core_error(&err);

    let all_kinds = [
        CryptoErrorKind::AuthenticationFailed,
        CryptoErrorKind::SignatureVerificationFailed,
        CryptoErrorKind::InvalidKeyLength,
        CryptoErrorKind::InvalidNonceLength,
        CryptoErrorKind::InvalidTagLength,
        CryptoErrorKind::InvalidOutputLength,
        CryptoErrorKind::InvalidParameter,
        CryptoErrorKind::InvalidPrivateKey,
        CryptoErrorKind::InvalidPublicKey,
        CryptoErrorKind::InvalidSignature,
        CryptoErrorKind::InvalidPem,
        CryptoErrorKind::InvalidAsn1Der,
        CryptoErrorKind::UnsupportedAlgorithm,
        CryptoErrorKind::RandomGenerationFailed,
    ];

    check(
        res.is_err()
            && err.kind() == CryptoErrorKind::InvalidParameter
            && err.message() == "テスト用静的エラー"
            && displayed == "暗号処理エラー: テスト用静的エラー"
            && all_kinds.len() == 14,
        "System::Security::Cryptography::CryptoError (静的エラー・Display・core::error::Error)",
    );
}

fn test_fixed_time_eq() {
    let empty_a: [u8; 0] = [];
    let empty_b: [u8; 0] = [];
    let base = [0xA5u8; 32];
    let same = [0xA5u8; 32];

    let mut diff_head = base;
    diff_head[0] ^= 0x01;

    let mut diff_mid = base;
    diff_mid[16] ^= 0x80;

    let mut diff_tail = base;
    diff_tail[31] ^= 0x01;

    let shorter = [0xA5u8; 31];
    let longer = [0xA5u8; 33];
    let one_byte = [0xA5u8; 1];

    check(
        fixed_time_eq(&empty_a, &empty_b)
            && fixed_time_eq(&base, &same)
            && !fixed_time_eq(&base, &diff_head)
            && !fixed_time_eq(&base, &diff_mid)
            && !fixed_time_eq(&base, &diff_tail)
            && !fixed_time_eq(&empty_a, &one_byte)
            && !fixed_time_eq(&base, &shorter)
            && !fixed_time_eq(&base, &longer),
        "System::Security::Cryptography::fixed_time_eq (空・一致・先頭/中間/末尾1bit差・長さ不一致)",
    );
}

fn test_zeroize_and_zeroizing() {
    // 1. zeroize_bytes によるスライスゼロ化
    let mut raw = [0x5Au8; 32];
    zeroize_bytes(&mut raw);
    let raw_cleared = raw.iter().all(|&b| b == 0);

    // 2. 配列および Box の Zeroize 実装
    let mut arr_u8 = [0xFFu8; 16];
    let mut arr_u32 = [0xDEAD_BEEFu32; 8];
    let mut arr_u64 = [0x0123_4567_89AB_CDEFu64; 4];
    let mut boxed_slice: Box<[u8]> = vec![0x77u8; 24].into_boxed_slice();
    let mut boxed_arr: Box<[u8; 16]> = Box::new([0x33u8; 16]);
    arr_u8.zeroize();
    arr_u32.zeroize();
    arr_u64.zeroize();
    boxed_slice.zeroize();
    boxed_arr.zeroize();

    let arrays_cleared = arr_u8.iter().all(|&b| b == 0)
        && arr_u32.iter().all(|&v| v == 0)
        && arr_u64.iter().all(|&v| v == 0)
        && boxed_slice.iter().all(|&b| b == 0)
        && boxed_arr.iter().all(|&b| b == 0);

    // 3. reserve 済み Vec<u8> の再確保なし全容量ゼロ化
    let mut vec_buf = Vec::with_capacity(64);
    vec_buf.extend_from_slice(&[0xABu8; 16]);
    vec_buf.reserve(48);
    let ptr_before = vec_buf.as_ptr();
    let cap_before = vec_buf.capacity();
    vec_buf.zeroize();
    let vec_cleared =
        vec_buf.is_empty() && vec_buf.capacity() == cap_before && vec_buf.as_ptr() == ptr_before;

    // 4. Zeroizing<[u8; 32]>, Zeroizing<Vec<u8>>, Zeroizing<String> および Debug REDACTED
    let mut sec_arr = Zeroizing::new([0x11u8; 32]);
    sec_arr[0] = 0x22;
    let sec_arr_clone = sec_arr.clone();
    let sec_arr_default = Zeroizing::<[u8; 32]>::default();
    let dbg_arr = format!("{sec_arr:?}");

    let mut sec_vec = Zeroizing::from(Vec::with_capacity(64));
    sec_vec.extend_from_slice(b"secret-token-bytes");
    sec_vec.reserve(32);
    let dbg_vec = format!("{sec_vec:?}");
    sec_vec.zeroize();

    let mut sec_str = Zeroizing::new(String::from("super-secret-password"));
    sec_str.push_str("-123");
    let dbg_str = format!("{sec_str:?}");
    sec_str.zeroize();

    let mut plain_str = String::from("plain-secret");
    plain_str.zeroize();

    check(
        raw_cleared
            && arrays_cleared
            && vec_cleared
            && sec_arr[0] == 0x22
            && sec_arr_clone[0] == 0x22
            && sec_arr_default.as_ref().iter().all(|&b| b == 0)
            && sec_vec.is_empty()
            && sec_str.is_empty()
            && plain_str.is_empty()
            && dbg_arr == "Zeroizing([REDACTED])"
            && dbg_vec == "Zeroizing([REDACTED])"
            && dbg_str == "Zeroizing([REDACTED])",
        "System::Security::Cryptography::Zeroize / Zeroizing (配列・reserve済Vec・String・Debug REDACTED)",
    );
}

fn test_random_number_generator() {
    let mut empty = [];
    let empty_ok = RandomNumberGenerator::fill_bytes(&mut empty).is_ok();

    let mut buf = [0u8; 16];
    let fill_ok = RandomNumberGenerator::fill_bytes(&mut buf).is_ok();

    let arr0_ok = RandomNumberGenerator::get_array::<0>() == Ok([]);
    let r1 = RandomNumberGenerator::get_array::<32>();
    let r2 = RandomNumberGenerator::get_array::<32>();
    let arrays_ok = match (r1, r2) {
        (Ok(a), Ok(b)) => a != b && a != [0u8; 32] && b != [0u8; 32],
        _ => false,
    };

    let bytes0 = RandomNumberGenerator::get_bytes(0);
    let bytes64 = RandomNumberGenerator::get_bytes(64);
    let bytes_ok = match (bytes0, bytes64) {
        (Ok(b0), Ok(b64)) => b0.is_empty() && b64.len() == 64 && b64.iter().any(|&x| x != 0),
        _ => false,
    };

    let zero_bound_err = RandomNumberGenerator::get_u32_below(0)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidParameter);
    let one_bound_ok = RandomNumberGenerator::get_u32_below(1) == Ok(0);

    let mut below_100_ok = true;
    for _ in 0..32 {
        match RandomNumberGenerator::get_u32_below(100) {
            Ok(v) if v < 100 => {}
            _ => {
                below_100_ok = false;
                break;
            }
        }
    }

    let below_max_ok = match RandomNumberGenerator::get_u32_below(u32::MAX) {
        Ok(v) => v < u32::MAX,
        Err(_) => false,
    };

    check(
        empty_ok
            && fill_ok
            && arr0_ok
            && arrays_ok
            && bytes_ok
            && zero_bound_err
            && one_bound_ok
            && below_100_ok
            && below_max_ok,
        "System::Security::Cryptography::RandomNumberGenerator (fill_bytes・get_bytes・get_array・get_u32_below)",
    );
}

pub fn run() {
    test_crypto_error();
    test_fixed_time_eq();
    test_zeroize_and_zeroizing();
    test_random_number_generator();
}
