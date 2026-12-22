use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Console;
use dotrs::System::Convert;
use dotrs::System::Security::Cryptography::{
    Blake2b, CryptoErrorKind, HmacSha3_256, HmacSha3_384, HmacSha3_512, Keccak256, Sha3_256,
    Sha3_384, Sha3_512, Shake128, Shake256,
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

fn hex_lower(bytes: &[u8]) -> alloc::string::String {
    Convert::to_hex_string_lower(bytes)
}

fn feed_chunked<F>(data: &[u8], pattern: &[usize], mut update_fn: F)
where
    F: FnMut(&[u8]),
{
    let mut offset = 0usize;
    let mut step = 0usize;
    while offset < data.len() {
        let pat_idx = step.checked_rem(pattern.len()).unwrap_or(0);
        let chunk_len = pattern.get(pat_idx).copied().unwrap_or(1);
        let end = offset.saturating_add(chunk_len).min(data.len());
        if let Some(slice) = data.get(offset..end) {
            update_fn(slice);
        }
        offset = end;
        step = step.saturating_add(1);
    }
}

fn make_seq_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i & 0xFF) as u8).collect()
}

fn make_pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let v = i
                .wrapping_mul(37)
                .wrapping_add((seed as usize).wrapping_mul(13));
            (v & 0xFF) as u8
        })
        .collect()
}

fn test_sha3_and_keccak256_vectors() {
    // FIPS 202 公式ベクタ（空文字列・"abc"）
    let s256_empty = hex_lower(&Sha3_256::hash(b""));
    let s256_abc = hex_lower(&Sha3_256::hash(b"abc"));
    let s384_empty = hex_lower(&Sha3_384::hash(b""));
    let s384_abc = hex_lower(&Sha3_384::hash(b"abc"));
    let s512_empty = hex_lower(&Sha3_512::hash(b""));
    let s512_abc = hex_lower(&Sha3_512::hash(b"abc"));

    // Ethereum Keccak-256 公式ベクタ（サフィックス 0x01）
    let k256_empty = hex_lower(&Keccak256::hash(b""));
    let k256_abc = hex_lower(&Keccak256::hash(b"abc"));

    let vectors_ok = s256_empty
        == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        && s256_abc == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        && s384_empty
            == "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004"
        && s384_abc
            == "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"
        && s512_empty
            == "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        && s512_abc
            == "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        && k256_empty == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        && k256_abc == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        && k256_empty != s256_empty
        && k256_abc != s256_abc;

    // rate 境界（71/72/73, 103/104/105, 135/136/137, 272）と分割 update / reset / Clone
    let lengths = [
        0usize, 1, 71, 72, 73, 103, 104, 105, 135, 136, 137, 144, 208, 272, 300,
    ];
    let pat = [1usize, 7, 19, 72, 104];
    let mut b_ok = true;
    let mut reuse256 = Sha3_256::default();
    let mut reuse384 = Sha3_384::default();
    let mut reuse512 = Sha3_512::default();
    let mut reusek = Keccak256::default();

    for &len in &lengths {
        let data = make_pattern_bytes(len, len as u8);
        let e256 = Sha3_256::hash(&data);
        feed_chunked(&data, &pat, |c| reuse256.update(c));
        b_ok &= reuse256.finalize_reset() == e256;

        let e384 = Sha3_384::hash(&data);
        feed_chunked(&data, &pat, |c| reuse384.update(c));
        b_ok &= reuse384.finalize_reset() == e384;

        let e512 = Sha3_512::hash(&data);
        feed_chunked(&data, &pat, |c| reuse512.update(c));
        b_ok &= reuse512.finalize_reset() == e512;

        let ek = Keccak256::hash(&data);
        feed_chunked(&data, &pat, |c| reusek.update(c));
        b_ok &= reusek.finalize_reset() == ek;
    }

    let mut base = Sha3_256::new();
    base.update(b"dirty");
    base.reset();
    base.update(b"ab");
    let mut branch = base.clone();
    base.update(b"c");
    branch.update(b"d");
    let clone_ok =
        base.finalize() == Sha3_256::hash(b"abc") && branch.finalize() == Sha3_256::hash(b"abd");

    let meta_ok = Sha3_256::BLOCK_SIZE == 136
        && Sha3_256::OUTPUT_SIZE == 32
        && Sha3_384::BLOCK_SIZE == 104
        && Sha3_384::OUTPUT_SIZE == 48
        && Sha3_512::BLOCK_SIZE == 72
        && Sha3_512::OUTPUT_SIZE == 64
        && Keccak256::BLOCK_SIZE == 136
        && Keccak256::OUTPUT_SIZE == 32
        && format!("{:?}", Sha3_256::new()) == "Sha3_256([REDACTED])"
        && format!("{:?}", Sha3_384::new()) == "Sha3_384([REDACTED])"
        && format!("{:?}", Sha3_512::new()) == "Sha3_512([REDACTED])"
        && format!("{:?}", Keccak256::new()) == "Keccak256([REDACTED])";

    check(
        vectors_ok && b_ok && clone_ok && meta_ok,
        "System::Security::Cryptography::Sha3_256/384/512 & Keccak256 (FIPS 202・rate境界・分離)",
    );
}

fn test_shake_xof_and_split_squeeze() {
    // FIPS 202 公式ベクタ
    let s128_empty: [u8; 32] = Shake128::hash(b"");
    let s128_abc: [u8; 32] = Shake128::hash(b"abc");
    let s256_empty: [u8; 64] = Shake256::hash(b"");
    let s256_abc: [u8; 64] = Shake256::hash(b"abc");

    let kat_ok = hex_lower(&s128_empty)
        == "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        && hex_lower(&s128_abc)
            == "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
        && hex_lower(&s256_empty)
            == "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
        && hex_lower(&s256_abc)
            == "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4";

    // PQC 棄却サンプリング想定の多段分割 squeeze とワンショット一致
    let input = make_pattern_bytes(350, 0x5A);
    let oneshot_128 = Shake128::hash_to_vec(&input, 600);
    let oneshot_256 = Shake256::hash_to_vec(&input, 600);

    let mut x128 = Shake128::new();
    feed_chunked(&input, &[3, 17, 168], |c| x128.update(c));
    let mut split_128 = Vec::with_capacity(600);
    for &step_len in &[0usize, 1, 3, 37, 127, 168, 169, 95] {
        let mut part = vec![0u8; step_len];
        x128.squeeze(&mut part);
        split_128.extend_from_slice(&part);
    }
    let post_err_128 =
        x128.try_update(b"late").err().map(|e| e.kind()) == Some(CryptoErrorKind::InvalidParameter);
    let squeezing_flag_128 = x128.is_squeezing();

    let mut x256 = Shake256::new();
    feed_chunked(&input, &[5, 13, 136], |c| x256.update(c));
    let mut split_256 = Vec::with_capacity(600);
    for &step_len in &[0usize, 1, 2, 33, 135, 136, 137, 156] {
        split_256.extend_from_slice(&x256.squeeze_to_vec(step_len));
    }
    let post_err_256 =
        x256.try_update(b"late").err().map(|e| e.kind()) == Some(CryptoErrorKind::InvalidParameter);

    // squeeze 後の update() 無視による状態保護確認
    let mut guard_xof = Shake128::new();
    guard_xof.update(b"seed");
    let mut head = [0u8; 20];
    guard_xof.squeeze(&mut head);
    guard_xof.update(b"must-be-ignored");
    let mut tail = [0u8; 20];
    guard_xof.squeeze(&mut tail);
    let mut full = [0u8; 40];
    Shake128::hash_into(b"seed", &mut full);
    let mut joined = Vec::with_capacity(40);
    joined.extend_from_slice(&head);
    joined.extend_from_slice(&tail);

    let meta_ok = Shake128::RATE == 168
        && Shake128::BLOCK_SIZE == 168
        && Shake256::RATE == 136
        && Shake256::BLOCK_SIZE == 136
        && format!("{:?}", Shake128::new()) == "Shake128([REDACTED])"
        && format!("{:?}", Shake256::new()) == "Shake256([REDACTED])";

    check(
        kat_ok
            && split_128 == oneshot_128
            && split_256 == oneshot_256
            && post_err_128
            && post_err_256
            && squeezing_flag_128
            && joined == full.as_slice()
            && meta_ok,
        "System::Security::Cryptography::Shake128/256 (FIPS 202・分割squeeze・squeeze後保護)",
    );
}

fn test_hmac_sha3_vectors_and_verify() {
    let k32 = make_seq_bytes(32);
    let k104 = make_seq_bytes(104);
    let k136 = make_seq_bytes(136);

    let t256 = hex_lower(&HmacSha3_256::mac(
        &k32,
        b"Sample message for keylen<blocklen",
    ));
    let t384 = hex_lower(&HmacSha3_384::mac(
        &k104,
        b"Sample message for keylen=blocklen",
    ));
    let t512 = hex_lower(&HmacSha3_512::mac(
        &k136,
        b"Sample message for keylen>blocklen",
    ));

    let kat_ok = t256 == "4fe8e202c4f058e8dddc23d8c34e467343e23555e24fc2f025d598f558f67205"
        && t384
            == "a27d24b592e8c8cbf6d4ce6fc5bf62d8fc98bf2d486640d9eb8099e24047837f5f3bffbe92dcce90b4ed5b1e7e44fa90"
        && t512
            == "5f464f5e5b7848e3885e49b2c385f0694985d0e38966242dc4a5fe3fea4b37d46b65ceced5dcf59438dd840bab22269f0ba7febdb9fcf74602a35666b2a32915";

    // rate 境界鍵 (135/136/137, 103/104/105, 71/72/73) と分割更新・verify_tag
    let mut ctx256 = HmacSha3_256::new(&make_seq_bytes(137));
    feed_chunked(b"hmac-sha3-256-over-rate", &[1, 13, 136], |c| {
        ctx256.update(c)
    });
    let tag256 = ctx256.finalize_reset();
    let mut bad_tag = tag256;
    if let Some(first) = bad_tag.get_mut(0) {
        *first ^= 0x01;
    }

    let verify_ok =
        HmacSha3_256::verify_tag(&make_seq_bytes(137), b"hmac-sha3-256-over-rate", &tag256).is_ok()
            && HmacSha3_256::verify_tag(&make_seq_bytes(137), b"hmac-sha3-256-over-rate", &bad_tag)
                .err()
                .map(|e| e.kind())
                == Some(CryptoErrorKind::AuthenticationFailed)
            && HmacSha3_384::verify_tag(
                &make_seq_bytes(105),
                b"msg",
                &HmacSha3_384::mac(&make_seq_bytes(105), b"msg"),
            )
            .is_ok()
            && HmacSha3_512::verify_tag(
                &make_seq_bytes(73),
                b"msg",
                &HmacSha3_512::mac(&make_seq_bytes(73), b"msg"),
            )
            .is_ok();

    let meta_ok = HmacSha3_256::BLOCK_SIZE == 136
        && HmacSha3_256::TAG_SIZE == 32
        && HmacSha3_384::BLOCK_SIZE == 104
        && HmacSha3_384::TAG_SIZE == 48
        && HmacSha3_512::BLOCK_SIZE == 72
        && HmacSha3_512::TAG_SIZE == 64
        && format!("{:?}", HmacSha3_256::new(b"k")) == "HmacSha3_256([REDACTED])"
        && format!("{:?}", HmacSha3_384::new(b"k")) == "HmacSha3_384([REDACTED])"
        && format!("{:?}", HmacSha3_512::new(b"k")) == "HmacSha3_512([REDACTED])";

    check(
        kat_ok && verify_ok && meta_ok,
        "System::Security::Cryptography::HmacSha3_256/384/512 (NISTベクタ・rate長鍵・verify_tag)",
    );
}

fn test_blake2b_vectors_and_keyed_mac() {
    let b512_empty = hex_lower(&Blake2b::hash(b""));
    let b512_abc = hex_lower(&Blake2b::hash(b"abc"));
    let b256_empty = hex_lower(&Blake2b::hash_256(b""));

    let kat_ok = b512_empty
        == "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        && b512_abc
            == "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        && b256_empty == "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8";

    // 128B 境界遅延圧縮・ストリーミング分割・reset 再利用
    let mut b_ok = true;
    for &len in &[0usize, 1, 127, 128, 129, 255, 256, 257] {
        let data = make_pattern_bytes(len, 0x22u8.wrapping_add(len as u8));
        let expected = Blake2b::hash(&data);
        let mut h = Blake2b::new();
        feed_chunked(&data, &[1, 17, 128], |c| h.update(c));
        let got = h.finalize_reset();
        b_ok &= got.as_slice() == expected.as_slice();
    }

    // Keyed MAC（空鍵 = 非鍵一致, 64B 鍵, verify_tag 改ざん検出）
    let key64 = make_seq_bytes(64);
    let empty_key_mac = Blake2b::mac(&[], b"abc", 64).ok();
    let keyed_tag = Blake2b::mac(&key64, b"blake2b-keyed-msg", 32).ok();
    let mut keyed_ctx = Blake2b::create_keyed(&key64, 32).ok();
    let mut keyed_stream_ok = false;
    if let (Some(tag), Some(ctx)) = (keyed_tag.as_ref(), keyed_ctx.as_mut()) {
        feed_chunked(b"blake2b-keyed-msg", &[2, 5, 11], |c| ctx.update(c));
        let s1 = ctx.finalize_reset();
        ctx.update(b"blake2b-keyed-msg");
        let s2 = ctx.finalize_reset();
        let mut bad = tag.clone();
        if let Some(last) = bad.last_mut() {
            *last ^= 0x80;
        }
        keyed_stream_ok = s1 == *tag
            && s2 == *tag
            && Blake2b::verify_tag(&key64, b"blake2b-keyed-msg", tag).is_ok()
            && Blake2b::verify_tag(&key64, b"blake2b-keyed-msg", &bad)
                .err()
                .map(|e| e.kind())
                == Some(CryptoErrorKind::AuthenticationFailed);
    }

    // 異常系: output_len=0, 65 / key_len=65 / finalize_into 長不一致
    let err_ok = Blake2b::create_with_output_len(0).err().map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidOutputLength)
        && Blake2b::create_with_output_len(65).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidOutputLength)
        && Blake2b::create_keyed(&[0u8; 65], 32)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength)
        && Blake2b::hash_with_output_len(b"x", 1)
            .ok()
            .is_some_and(|v| v.len() == 1)
        && Blake2b::new()
            .finalize_into(&mut [0u8; 32])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidOutputLength);

    let meta_ok = Blake2b::BLOCK_SIZE == 128
        && Blake2b::OUTPUT_SIZE == 64
        && Blake2b::MAX_KEY_SIZE == 64
        && Blake2b::MAX_OUTPUT_SIZE == 64
        && empty_key_mac.as_deref() == Some(Blake2b::hash(b"abc").as_slice())
        && format!("{:?}", Blake2b::new()) == "Blake2b([REDACTED])";

    check(
        kat_ok && b_ok && keyed_stream_ok && err_ok && meta_ok,
        "System::Security::Cryptography::Blake2b (RFC 7693・遅延128B境界・Keyed MAC・異常系)",
    );
}

pub fn run() {
    test_sha3_and_keccak256_vectors();
    test_shake_xof_and_split_squeeze();
    test_hmac_sha3_vectors_and_verify();
    test_blake2b_vectors_and_keyed_mac();
}
