use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_core::System::{Console, Convert};
use dotrs_crypto::System::Security::Cryptography::{
    CryptoError, CryptoErrorKind, CryptoResult, RandomNumberGenerator, Ripemd160, Sha1, Sha256,
    Sha384, Sha512, Zeroize, Zeroizing, fixed_time_eq, zeroize_bytes,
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

fn feed_chunked<F>(data: &[u8], mut update_fn: F)
where
    F: FnMut(&[u8]),
{
    const CHUNK_PATTERN: [usize; 4] = [1, 7, 19, 64];
    let mut offset = 0usize;
    let mut step = 0usize;
    while offset < data.len() {
        let chunk_len = CHUNK_PATTERN[step % CHUNK_PATTERN.len()];
        let end = (offset + chunk_len).min(data.len());
        update_fn(&data[offset..end]);
        offset = end;
        step += 1;
    }
}

fn test_sha2_vectors() {
    let one_million_chunk = [b'a'; 1000];
    let two_block_512 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

    // SHA-256 (FIPS 180-4)
    let s256_empty = Convert::to_hex_string_lower(&Sha256::hash(b""));
    let s256_abc = Convert::to_hex_string_lower(&Sha256::hash(b"abc"));
    let s256_2blk = Convert::to_hex_string_lower(&Sha256::hash(
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
    ));
    let mut h256 = Sha256::new();
    for _ in 0..1000 {
        h256.update(&one_million_chunk);
    }
    let s256_1m = Convert::to_hex_string_lower(&h256.finalize());

    check(
        s256_empty == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            && s256_abc == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            && s256_2blk == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
            && s256_1m == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
        "System::Security::Cryptography::Sha256 (FIPS 180-4 公式ベクタ・100万文字)",
    );

    // SHA-384 (FIPS 180-4)
    let s384_empty = Convert::to_hex_string_lower(&Sha384::hash(b""));
    let s384_abc = Convert::to_hex_string_lower(&Sha384::hash(b"abc"));
    let s384_2blk = Convert::to_hex_string_lower(&Sha384::hash(two_block_512));
    let mut h384 = Sha384::new();
    for _ in 0..1000 {
        h384.update(&one_million_chunk);
    }
    let s384_1m = Convert::to_hex_string_lower(&h384.finalize());

    check(
        s384_empty
            == "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
            && s384_abc
                == "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
            && s384_2blk
                == "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
            && s384_1m
                == "9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985",
        "System::Security::Cryptography::Sha384 (FIPS 180-4 公式ベクタ・896bit・100万文字)",
    );

    // SHA-512 (FIPS 180-4)
    let s512_empty = Convert::to_hex_string_lower(&Sha512::hash(b""));
    let s512_abc = Convert::to_hex_string_lower(&Sha512::hash(b"abc"));
    let s512_2blk = Convert::to_hex_string_lower(&Sha512::hash(two_block_512));
    let mut h512 = Sha512::new();
    for _ in 0..1000 {
        h512.update(&one_million_chunk);
    }
    let s512_1m = Convert::to_hex_string_lower(&h512.finalize());

    check(
        s512_empty
            == "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
            && s512_abc
                == "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            && s512_2blk
                == "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
            && s512_1m
                == "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
        "System::Security::Cryptography::Sha512 (FIPS 180-4 公式ベクタ・896bit・100万文字)",
    );
}

fn test_sha1_and_ripemd160_vectors() {
    let one_million_chunk = [b'a'; 1000];

    // SHA-1 (FIPS 180-4, 互換限定)
    let s1_empty = Convert::to_hex_string_lower(&Sha1::hash(b""));
    let s1_abc = Convert::to_hex_string_lower(&Sha1::hash(b"abc"));
    let s1_2blk = Convert::to_hex_string_lower(&Sha1::hash(
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
    ));
    let mut h1 = Sha1::new();
    for _ in 0..1000 {
        h1.update(&one_million_chunk);
    }
    let s1_1m = Convert::to_hex_string_lower(&h1.finalize());

    check(
        s1_empty == "da39a3ee5e6b4b0d3255bfef95601890afd80709"
            && s1_abc == "a9993e364706816aba3e25717850c26c9cd0d89d"
            && s1_2blk == "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
            && s1_1m == "34aa973cd4c4daa4f61eeb2bdbad27316534016f",
        "System::Security::Cryptography::Sha1 (FIPS 180-4 公式ベクタ・互換限定)",
    );

    // RIPEMD-160 (ISO/IEC 10118-3)
    let r_empty = Convert::to_hex_string_lower(&Ripemd160::hash(b""));
    let r_a = Convert::to_hex_string_lower(&Ripemd160::hash(b"a"));
    let r_abc = Convert::to_hex_string_lower(&Ripemd160::hash(b"abc"));
    let r_msg = Convert::to_hex_string_lower(&Ripemd160::hash(b"message digest"));
    let r_az = Convert::to_hex_string_lower(&Ripemd160::hash(b"abcdefghijklmnopqrstuvwxyz"));
    let mut digits80 = Vec::with_capacity(80);
    for _ in 0..8 {
        digits80.extend_from_slice(b"1234567890");
    }
    let r_digits = Convert::to_hex_string_lower(&Ripemd160::hash(&digits80));
    let mut hr = Ripemd160::new();
    for _ in 0..1000 {
        hr.update(&one_million_chunk);
    }
    let r_1m = Convert::to_hex_string_lower(&hr.finalize());

    check(
        r_empty == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
            && r_a == "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"
            && r_abc == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
            && r_msg == "5d0689ef49d2fae572b881b123a85ffa21595f36"
            && r_az == "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"
            && r_digits == "9b752e45573d4b39f4dbd3323cab82bf63326bfb"
            && r_1m == "52783243c1697bdbe16d37f97f68f08325dc1528",
        "System::Security::Cryptography::Ripemd160 (ISO/IEC 10118-3 公式ベクタ)",
    );

    // HASH160 = Ripemd160(Sha256(pubkey))
    let compressed_pub =
        Convert::from_hex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap();
    let compressed_h160 =
        Convert::to_hex_string_lower(&Ripemd160::hash(&Sha256::hash(&compressed_pub)));

    let genesis_pub = Convert::from_hex(
        "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f",
    )
    .unwrap();
    let genesis_h160 = Convert::to_hex_string_lower(&Ripemd160::hash(&Sha256::hash(&genesis_pub)));

    let dummy_uncompressed = [0x04u8; 65];
    let dummy_oneshot = Ripemd160::hash(&Sha256::hash(&dummy_uncompressed));
    let mut sha_stream = Sha256::new();
    feed_chunked(&dummy_uncompressed, |c| sha_stream.update(c));
    let sha_out = sha_stream.finalize();
    let mut ripemd_stream = Ripemd160::new();
    feed_chunked(&sha_out, |c| ripemd_stream.update(c));
    let dummy_streamed = ripemd_stream.finalize();

    check(
        compressed_h160 == "751e76e8199196d454941c45d1b3a323f1433bd6"
            && genesis_h160 == "62e907b15cbf27d5425399ebf6f0fb50ebb88f18"
            && dummy_oneshot == dummy_streamed
            && dummy_oneshot.len() == 20,
        "System::Security::Cryptography::HASH160 (Ripemd160(Sha256(pubkey)))",
    );
}

fn test_hash_streaming_boundaries_and_traits() {
    const BOUNDARY_LENGTHS: [usize; 17] = [
        0, 1, 55, 56, 57, 63, 64, 65, 111, 112, 113, 127, 128, 129, 255, 256, 257,
    ];

    let mut reusable_256 = Sha256::default();
    let mut reusable_384 = Sha384::default();
    let mut reusable_512 = Sha512::default();
    let mut reusable_1 = Sha1::default();
    let mut reusable_r160 = Ripemd160::default();

    let mut boundaries_ok = true;
    for &len in &BOUNDARY_LENGTHS {
        let mut data = Vec::with_capacity(len);
        for i in 0..len {
            data.push(((i * 37 + 13) & 0xFF) as u8);
        }

        // Sha256
        let exp256 = Sha256::hash(&data);
        let mut h256 = Sha256::new();
        feed_chunked(&data, |c| h256.update(c));
        let got256 = h256.finalize();
        feed_chunked(&data, |c| reusable_256.update(c));
        let reset256 = reusable_256.finalize_reset();
        if exp256 != got256 || exp256 != reset256 {
            boundaries_ok = false;
        }

        // Sha384
        let exp384 = Sha384::hash(&data);
        let mut h384 = Sha384::new();
        feed_chunked(&data, |c| h384.update(c));
        let got384 = h384.finalize();
        feed_chunked(&data, |c| reusable_384.update(c));
        let reset384 = reusable_384.finalize_reset();
        if exp384 != got384 || exp384 != reset384 {
            boundaries_ok = false;
        }

        // Sha512
        let exp512 = Sha512::hash(&data);
        let mut h512 = Sha512::new();
        feed_chunked(&data, |c| h512.update(c));
        let got512 = h512.finalize();
        feed_chunked(&data, |c| reusable_512.update(c));
        let reset512 = reusable_512.finalize_reset();
        if exp512 != got512 || exp512 != reset512 {
            boundaries_ok = false;
        }

        // Sha1
        let exp1 = Sha1::hash(&data);
        let mut h1 = Sha1::new();
        feed_chunked(&data, |c| h1.update(c));
        let got1 = h1.finalize();
        feed_chunked(&data, |c| reusable_1.update(c));
        let reset1 = reusable_1.finalize_reset();
        if exp1 != got1 || exp1 != reset1 {
            boundaries_ok = false;
        }

        // Ripemd160
        let expr = Ripemd160::hash(&data);
        let mut hr = Ripemd160::new();
        feed_chunked(&data, |c| hr.update(c));
        let gotr = hr.finalize();
        feed_chunked(&data, |c| reusable_r160.update(c));
        let resetr = reusable_r160.finalize_reset();
        if expr != gotr || expr != resetr {
            boundaries_ok = false;
        }
    }

    // 途中 reset() および clone() 分岐の整合性
    reusable_256.update(b"dirty-prefix-that-should-be-cleared");
    reusable_256.reset();
    reusable_256.update(b"abc");
    let after_reset_256 = reusable_256.finalize_reset();

    reusable_512.update(b"dirty-prefix-that-should-be-cleared");
    reusable_512.reset();
    reusable_512.update(b"abc");
    let after_reset_512 = reusable_512.finalize_reset();

    let mut base_clone = Sha256::new();
    base_clone.update(b"ab");
    let mut branch = base_clone.clone();
    base_clone.update(b"c");
    branch.update(b"d");
    let clone_ok =
        base_clone.finalize() == Sha256::hash(b"abc") && branch.finalize() == Sha256::hash(b"abd");

    // 定数と Debug REDACTED 表記
    let meta_ok = Sha256::BLOCK_SIZE == 64
        && Sha256::OUTPUT_SIZE == 32
        && Sha384::BLOCK_SIZE == 128
        && Sha384::OUTPUT_SIZE == 48
        && Sha512::BLOCK_SIZE == 128
        && Sha512::OUTPUT_SIZE == 64
        && Sha1::BLOCK_SIZE == 64
        && Sha1::OUTPUT_SIZE == 20
        && Ripemd160::BLOCK_SIZE == 64
        && Ripemd160::OUTPUT_SIZE == 20
        && format!("{:?}", Sha256::new()) == "Sha256([REDACTED])"
        && format!("{:?}", Sha384::new()) == "Sha384([REDACTED])"
        && format!("{:?}", Sha512::new()) == "Sha512([REDACTED])"
        && format!("{:?}", Sha1::new()) == "Sha1([REDACTED])"
        && format!("{:?}", Ripemd160::new()) == "Ripemd160([REDACTED])";

    check(
        boundaries_ok
            && after_reset_256 == Sha256::hash(b"abc")
            && after_reset_512 == Sha512::hash(b"abc")
            && clone_ok
            && meta_ok,
        "System::Security::Cryptography::Hash (パディング境界・分割update・finalize_reset・clone・Debug)",
    );
}

pub fn run() {
    test_crypto_error();
    test_fixed_time_eq();
    test_zeroize_and_zeroizing();
    test_random_number_generator();
    test_sha2_vectors();
    test_sha1_and_ripemd160_vectors();
    test_hash_streaming_boundaries_and_traits();
}
