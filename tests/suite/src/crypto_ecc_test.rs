use alloc::format;
use alloc::vec::Vec;
use dotrs_core::System::{Console, Convert};
use dotrs_crypto::System::Security::Cryptography::{
    CryptoErrorKind, P256Signature, P256SigningKey, P256VerifyingKey, Secp256k1Signature,
    Secp256k1SigningKey, Secp256k1VerifyingKey, Sha256, p256_ecdh, secp256k1_ecdh,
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

fn hex32(hex: &str) -> [u8; 32] {
    let bytes = Convert::from_hex(hex).unwrap();
    <[u8; 32]>::try_from(bytes.as_slice()).unwrap()
}

fn sub_be_32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow: i16 = 0;
    for i in (0..32).rev() {
        let diff = (a[i] as i16) - (b[i] as i16) - borrow;
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    out
}

const SECP256K1_N_HEX: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
const P256_N_HEX: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P256_P_HEX: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";

fn test_secp256k1_known_keys_and_sec1() {
    // d = 1 -> SEC 2 ベースポイント G
    let mut d1 = [0u8; 32];
    d1[31] = 1;
    let sk1 = Secp256k1SigningKey::from_bytes(&d1).unwrap();
    let vk1 = sk1.verifying_key();

    let expected_g_compressed =
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let expected_g_uncompressed = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

    let c1 = vk1.to_compressed_bytes();
    let u1 = vk1.to_uncompressed_bytes();

    // d = 2 -> [2]G
    let mut d2 = [0u8; 32];
    d2[31] = 2;
    let sk2 = Secp256k1SigningKey::from_slice(&d2).unwrap();
    let vk2 = sk2.verifying_key();
    let expected_2g_compressed =
        "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    let expected_2g_uncompressed = "04c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee51ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a";

    // d = n - 1 -> -G
    let d_n_minus_1 = hex32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140");
    let sk_last = Secp256k1SigningKey::from_bytes(&d_n_minus_1).unwrap();
    let vk_last = sk_last.verifying_key();
    let expected_neg_g_compressed =
        "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    // SEC1 圧縮/非圧縮ラウンドトリップ
    let vk1_from_c = Secp256k1VerifyingKey::from_sec1_bytes(&c1).unwrap();
    let vk1_from_u = Secp256k1VerifyingKey::from_sec1_bytes(&u1).unwrap();
    let vk2_from_c = Secp256k1VerifyingKey::from_sec1_bytes(&vk2.to_sec1_bytes(true)).unwrap();
    let vk2_from_u = Secp256k1VerifyingKey::from_sec1_bytes(&vk2.to_sec1_bytes(false)).unwrap();

    check(
        Convert::to_hex_string_lower(&c1) == expected_g_compressed
            && Convert::to_hex_string_lower(&u1) == expected_g_uncompressed
            && Convert::to_hex_string_lower(&vk2.to_compressed_bytes()) == expected_2g_compressed
            && Convert::to_hex_string_lower(&vk2.to_uncompressed_bytes())
                == expected_2g_uncompressed
            && Convert::to_hex_string_lower(&vk_last.to_compressed_bytes())
                == expected_neg_g_compressed
            && *sk1.to_bytes() == d1
            && vk1_from_c == vk1
            && vk1_from_u == vk1
            && vk2_from_c == vk2
            && vk2_from_u == vk2,
        "Secp256k1 既知ベースポイント G・2G・(n-1)G と SEC1 圧縮/非圧縮往復",
    );
}

fn test_secp256k1_ecdsa_rfc6979_low_s_and_der() {
    let key1_bytes = hex32("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    let key2_bytes = hex32("0000000000000000000000000000000000000000000000000000000000000001");
    let key_max_bytes = hex32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140");

    let sk1 = Secp256k1SigningKey::from_bytes(&key1_bytes).unwrap();
    let vk1 = sk1.verifying_key();
    let sk2 = Secp256k1SigningKey::from_bytes(&key2_bytes).unwrap();
    let vk2 = sk2.verifying_key();
    let sk_max = Secp256k1SigningKey::from_bytes(&key_max_bytes).unwrap();
    let vk_max = sk_max.verifying_key();

    let msg = b"dotrs secp256k1 RFC 6979 deterministic ECDSA test message";
    let digest = Sha256::hash(msg);

    // RFC 6979 決定論的署名の一貫性と Low-S
    let sig_a = sk1.sign(msg);
    let sig_b = sk1.sign(msg);
    let sig_pre = sk1.sign_prehashed(&digest);
    let sig_max = sk_max.sign(msg);

    let deterministic_ok = sig_a == sig_b
        && sig_a == sig_pre
        && sig_a.is_low_s()
        && sig_max.is_low_s()
        && sig_a.normalize_s() == sig_a;

    // 署名検証成功 & 改ざん・別鍵失敗
    let verify_ok = vk1.verify(msg, &sig_a).is_ok()
        && vk1.verify_prehashed(&digest, &sig_a).is_ok()
        && vk_max.verify(msg, &sig_max).is_ok();

    let mut tampered_msg = msg.to_vec();
    tampered_msg[0] ^= 0x01;
    let mut tampered_sig_bytes = sig_a.to_bytes();
    tampered_sig_bytes[63] ^= 0x01;
    let tampered_sig = Secp256k1Signature::from_bytes(&tampered_sig_bytes).unwrap();
    let mut tampered_r_bytes = sig_a.to_bytes();
    tampered_r_bytes[31] ^= 0x01;
    let tampered_r_sig = Secp256k1Signature::from_bytes(&tampered_r_bytes).unwrap();

    let reject_ok = vk1.verify(&tampered_msg, &sig_a).err().map(|e| e.kind())
        == Some(CryptoErrorKind::SignatureVerificationFailed)
        && vk1.verify(msg, &tampered_sig).err().map(|e| e.kind())
            == Some(CryptoErrorKind::SignatureVerificationFailed)
        && vk1.verify(msg, &tampered_r_sig).err().map(|e| e.kind())
            == Some(CryptoErrorKind::SignatureVerificationFailed)
        && vk2.verify(msg, &sig_a).err().map(|e| e.kind())
            == Some(CryptoErrorKind::SignatureVerificationFailed);

    // to_bytes / from_slice / to_der / from_der 往復
    let raw64 = sig_a.to_bytes();
    let from_slice_sig = Secp256k1Signature::from_slice(&raw64).unwrap();
    let der = sig_a.to_der();
    let from_der_sig = Secp256k1Signature::from_der(&der).unwrap();

    // High-S (s' = n - s) はデコード受理されるが verify では拒否され、normalize_s() 後に通過する
    let n_bytes = hex32(SECP256K1_N_HEX);
    let high_s = sub_be_32(&n_bytes, &sig_a.s_bytes());
    let mut high_raw = [0u8; 64];
    high_raw[..32].copy_from_slice(&sig_a.r_bytes());
    high_raw[32..64].copy_from_slice(&high_s);
    let high_sig = Secp256k1Signature::from_bytes(&high_raw).unwrap();
    let high_der = high_sig.to_der();
    let high_from_der = Secp256k1Signature::from_der(&high_der).unwrap();

    let high_s_ok = !high_sig.is_low_s()
        && high_from_der == high_sig
        && vk1.verify(msg, &high_sig).err().map(|e| e.kind())
            == Some(CryptoErrorKind::SignatureVerificationFailed)
        && high_sig.normalize_s() == sig_a
        && vk1.verify(msg, &high_sig.normalize_s()).is_ok();

    check(
        deterministic_ok
            && verify_ok
            && reject_ok
            && from_slice_sig == sig_a
            && from_der_sig == sig_a
            && high_s_ok,
        "Secp256k1 RFC 6979 ECDSA・BIP-62 Low-S 厳格検証・DER 往復",
    );
}

fn test_secp256k1_ecdh() {
    let alice_sk = Secp256k1SigningKey::from_bytes(&hex32(
        "0000000000000000000000000000000000000000000000000000000000000001",
    ))
    .unwrap();
    let bob_sk = Secp256k1SigningKey::from_bytes(&hex32(
        "0000000000000000000000000000000000000000000000000000000000000002",
    ))
    .unwrap();
    let expected_2g_x = hex32("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");

    let shared_12 = secp256k1_ecdh(&alice_sk, &bob_sk.verifying_key()).unwrap();
    let shared_21 = secp256k1_ecdh(&bob_sk, &alice_sk.verifying_key()).unwrap();

    // ランダム生成鍵ペアでの双方向 ECDH 一致
    let r_alice = Secp256k1SigningKey::create_random().unwrap();
    let r_bob = Secp256k1SigningKey::create_random().unwrap();
    let r_ab = r_alice.diffie_hellman(&r_bob.verifying_key()).unwrap();
    let r_ba = secp256k1_ecdh(&r_bob, &r_alice.verifying_key()).unwrap();

    check(
        *shared_12 == expected_2g_x
            && *shared_21 == expected_2g_x
            && *r_ab == *r_ba
            && r_ab.iter().any(|&b| b != 0),
        "Secp256k1 ECDH 鍵共有の既知ベクタ一致と双方向対称性",
    );
}

fn test_secp256k1_invalid_inputs_and_debug() {
    let zero32 = [0u8; 32];
    let n32 = hex32(SECP256K1_N_HEX);
    let over_n32 = [0xffu8; 32];

    let priv_reject = Secp256k1SigningKey::from_bytes(&zero32)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidPrivateKey)
        && Secp256k1SigningKey::from_bytes(&n32)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey)
        && Secp256k1SigningKey::from_bytes(&over_n32)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey)
        && Secp256k1SigningKey::from_slice(&[1u8; 31])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey);

    // 公開鍵不正入力: 空, 無限遠点 0x00, x = p, 非曲線点, 非平方残余圧縮点 (x = 0), 不正プレフィックス
    let p_bytes = hex32("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    let mut x_eq_p_compressed = [0u8; 33];
    x_eq_p_compressed[0] = 0x02;
    x_eq_p_compressed[1..33].copy_from_slice(&p_bytes);

    let mut non_qr_compressed = [0u8; 33];
    non_qr_compressed[0] = 0x02; // x = 0 -> x^3 + 7 = 7 は F_p 上の非平方残余

    let mut d1 = [0u8; 32];
    d1[31] = 1;
    let mut off_curve_uncompressed = Secp256k1SigningKey::from_bytes(&d1)
        .unwrap()
        .verifying_key()
        .to_uncompressed_bytes();
    off_curve_uncompressed[64] ^= 0x01;

    let mut bad_prefix = [0u8; 33];
    bad_prefix[0] = 0x05;

    let pub_reject = Secp256k1VerifyingKey::from_sec1_bytes(&[])
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidPublicKey)
        && Secp256k1VerifyingKey::from_sec1_bytes(&[0x00])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && Secp256k1VerifyingKey::from_sec1_bytes(&x_eq_p_compressed)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && Secp256k1VerifyingKey::from_sec1_bytes(&non_qr_compressed)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && Secp256k1VerifyingKey::from_sec1_bytes(&off_curve_uncompressed)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && Secp256k1VerifyingKey::from_sec1_bytes(&bad_prefix)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey);

    // 署名・DER 不正入力
    let mut zero_r = [0u8; 64];
    zero_r[63] = 1;
    let mut r_eq_n = [0u8; 64];
    r_eq_n[..32].copy_from_slice(&n32);
    r_eq_n[63] = 1;

    let sk = Secp256k1SigningKey::from_bytes(&d1).unwrap();
    let valid_der = sk.sign(b"der-bad").to_der();
    let mut trailing_der = valid_der.clone();
    trailing_der.push(0x00);
    let mut truncated_der = valid_der.clone();
    truncated_der.pop();

    let redundant_zero_der: [u8; 9] = [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01];
    let negative_int_der: [u8; 8] = [0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01];
    let non_canonical_len_der: [u8; 9] = [0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
    let mut oversize_int_der: Vec<u8> = Vec::from([0x30, 0x26, 0x02, 0x21, 0x01]);
    oversize_int_der.extend_from_slice(&[0u8; 32]);
    oversize_int_der.extend_from_slice(&[0x02, 0x01, 0x01]);

    let sig_reject = Secp256k1Signature::from_bytes(&zero_r)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidSignature)
        && Secp256k1Signature::from_bytes(&r_eq_n)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && Secp256k1Signature::from_slice(&[1u8; 63])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && Secp256k1Signature::from_der(&[]).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && Secp256k1Signature::from_der(&trailing_der)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && Secp256k1Signature::from_der(&truncated_der)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && Secp256k1Signature::from_der(&redundant_zero_der)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && Secp256k1Signature::from_der(&negative_int_der)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && Secp256k1Signature::from_der(&non_canonical_len_der)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && Secp256k1Signature::from_der(&oversize_int_der)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature);

    let dbg_str = format!("{:?}", sk);
    let dbg_ok = dbg_str.contains("REDACTED");

    check(
        priv_reject && pub_reject && sig_reject && dbg_ok,
        "Secp256k1 不正入力全拒否（鍵/SEC1/DER/範囲外）と Debug REDACTED",
    );
}

fn test_p256_known_keys_and_sec1() {
    let mut d1 = [0u8; 32];
    if let Some(last) = d1.get_mut(31) {
        *last = 1;
    }
    let sk1 = P256SigningKey::from_bytes(&d1).unwrap();
    let vk1 = sk1.verifying_key();

    let expected_g_compressed =
        "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
    let expected_g_uncompressed = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    let c1 = vk1.to_compressed_bytes();
    let u1 = vk1.to_uncompressed_bytes();

    // d = n - 1 -> -G
    let d_n_minus_1 = hex32("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550");
    let sk_last = P256SigningKey::from_bytes(&d_n_minus_1).unwrap();
    let vk_last = sk_last.verifying_key();
    let expected_neg_g_compressed =
        "026b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";

    // d = 2 -> [2]G の SEC1 圧縮/非圧縮往復
    let mut d2 = [0u8; 32];
    if let Some(last) = d2.get_mut(31) {
        *last = 2;
    }
    let sk2 = P256SigningKey::from_slice(&d2).unwrap();
    let vk2 = sk2.verifying_key();

    let vk1_from_c = P256VerifyingKey::from_sec1_bytes(&c1).unwrap();
    let vk1_from_u = P256VerifyingKey::from_sec1_bytes(&u1).unwrap();
    let vk2_from_c = P256VerifyingKey::from_sec1_bytes(&vk2.to_sec1_bytes(true)).unwrap();
    let vk2_from_u = P256VerifyingKey::from_sec1_bytes(&vk2.to_sec1_bytes(false)).unwrap();

    check(
        Convert::to_hex_string_lower(&c1) == expected_g_compressed
            && Convert::to_hex_string_lower(&u1) == expected_g_uncompressed
            && Convert::to_hex_string_lower(&vk_last.to_compressed_bytes())
                == expected_neg_g_compressed
            && *sk1.to_bytes() == d1
            && vk1_from_c == vk1
            && vk1_from_u == vk1
            && vk2_from_c == vk2
            && vk2_from_u == vk2
            && vk2 != vk1,
        "P256 既知ベースポイント G・(n-1)G と SEC1 圧縮/非圧縮往復",
    );
}

fn test_p256_ecdsa_rfc6979_and_high_s_interop() {
    // RFC 6979 Appendix A.2.5 (NIST P-256 + SHA-256)
    let x_bytes = hex32("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    let sk = P256SigningKey::from_bytes(&x_bytes).unwrap();
    let vk = sk.verifying_key();

    let expected_pub_uncompressed = "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
    let pub_match =
        Convert::to_hex_string_lower(&vk.to_uncompressed_bytes()) == expected_pub_uncompressed;

    let n_bytes = hex32(P256_N_HEX);

    // 1. message = "sample" (RFC 記載値は High-S)
    let sample_msg = b"sample";
    let sample_digest = Sha256::hash(sample_msg);
    let sample_r_rfc = hex32("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
    let sample_s_rfc = hex32("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
    let sample_s_low_expected = sub_be_32(&n_bytes, &sample_s_rfc);

    let sig_sample = sk.sign(sample_msg);
    let sig_sample_pre = sk.sign_prehashed(&sample_digest);
    let sample_der = sig_sample.to_der();
    let sample_from_der = P256Signature::from_der(&sample_der).unwrap();

    let mut sample_high_raw = [0u8; 64];
    if let Some(dst) = sample_high_raw.get_mut(..32) {
        dst.copy_from_slice(&sample_r_rfc);
    }
    if let Some(dst) = sample_high_raw.get_mut(32..64) {
        dst.copy_from_slice(&sample_s_rfc);
    }
    let sample_high_sig = P256Signature::from_bytes(&sample_high_raw).unwrap();
    let sample_high_der = sample_high_sig.to_der();

    let sample_ok = pub_match
        && sig_sample == sig_sample_pre
        && sig_sample.r_bytes() == sample_r_rfc
        && sig_sample.s_bytes() == sample_s_low_expected
        && sig_sample.is_low_s()
        && sig_sample.normalize_s() == sig_sample
        && sample_from_der == sig_sample
        && !sample_high_sig.is_low_s()
        && sample_high_sig.normalize_s() == sig_sample
        && vk.verify(sample_msg, &sig_sample).is_ok()
        && vk.verify_prehashed(&sample_digest, &sig_sample).is_ok()
        && vk.verify_der(sample_msg, &sample_der).is_ok()
        && vk.verify_prehashed_der(&sample_digest, &sample_der).is_ok()
        && vk.verify(sample_msg, &sample_high_sig).is_ok()
        && vk
            .verify_prehashed(&sample_digest, &sample_high_sig)
            .is_ok()
        && vk.verify_der(sample_msg, &sample_high_der).is_ok()
        && vk
            .verify_prehashed_der(&sample_digest, &sample_high_der)
            .is_ok();

    // 2. message = "test" (RFC 記載値は Low-S)
    let test_msg = b"test";
    let test_digest = Sha256::hash(test_msg);
    let test_r_rfc = hex32("f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367");
    let test_s_rfc = hex32("019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083");
    let sig_test = sk.sign(test_msg);

    let mut test_high_raw = [0u8; 64];
    if let Some(dst) = test_high_raw.get_mut(..32) {
        dst.copy_from_slice(&test_r_rfc);
    }
    if let Some(dst) = test_high_raw.get_mut(32..64) {
        dst.copy_from_slice(&sub_be_32(&n_bytes, &test_s_rfc));
    }
    let test_high_sig = P256Signature::from_slice(&test_high_raw).unwrap();

    let test_ok = sig_test.r_bytes() == test_r_rfc
        && sig_test.s_bytes() == test_s_rfc
        && sig_test.is_low_s()
        && !test_high_sig.is_low_s()
        && vk.verify(test_msg, &sig_test).is_ok()
        && vk.verify_der(test_msg, &sig_test.to_der()).is_ok()
        && vk.verify(test_msg, &test_high_sig).is_ok()
        && vk.verify_der(test_msg, &test_high_sig.to_der()).is_ok();

    // 改ざん・別鍵拒否
    let mut tampered_sig_raw = sig_sample.to_bytes();
    if let Some(b) = tampered_sig_raw.get_mut(63) {
        *b ^= 0x01;
    }
    let tampered_sig = P256Signature::from_bytes(&tampered_sig_raw).unwrap();
    let other_vk = P256SigningKey::from_bytes(&hex32(
        "0000000000000000000000000000000000000000000000000000000000000001",
    ))
    .unwrap()
    .verifying_key();

    let reject_ok = vk.verify(b"sample!", &sig_sample).err().map(|e| e.kind())
        == Some(CryptoErrorKind::SignatureVerificationFailed)
        && vk.verify(sample_msg, &tampered_sig).err().map(|e| e.kind())
            == Some(CryptoErrorKind::SignatureVerificationFailed)
        && vk
            .verify_prehashed(&test_digest, &sig_sample)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::SignatureVerificationFailed)
        && other_vk
            .verify(sample_msg, &sig_sample)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::SignatureVerificationFailed);

    check(
        sample_ok && test_ok && reject_ok,
        "P256 RFC 6979 (sample/test)・Low-S 署名生成・High-S 相互運用 verify/verify_der",
    );
}

fn test_p256_ecdh_cavp_and_symmetry() {
    // 1. NIST CAVP SP 800-56A ECC CDH (P-256) 公式テストベクタ
    let d_iut = hex32("7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534");
    let sk_iut = P256SigningKey::from_bytes(&d_iut).unwrap();
    let expected_q_iut = "04ead218590119e8876b29146ff89ca61770c4edbbf97d38ce385ed281d8a6b23028af61281fd35e2fa7002523acc85a429cb06ee6648325389f59edfce1405141";

    let q_cavs_bytes = Convert::from_hex(
        "04700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac",
    )
    .unwrap();
    let vk_cavs = P256VerifyingKey::from_sec1_bytes(&q_cavs_bytes).unwrap();
    let expected_z_cavp = hex32("46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b");
    let z_cavp = p256_ecdh(&sk_iut, &vk_cavs).unwrap();

    // 2. RFC 5903 Section 8.1 双方向公式テストベクタ
    let d_a = hex32("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433");
    let d_b = hex32("c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53");
    let sk_a = P256SigningKey::from_bytes(&d_a).unwrap();
    let sk_b = P256SigningKey::from_bytes(&d_b).unwrap();
    let vk_a = sk_a.verifying_key();
    let vk_b = sk_b.verifying_key();

    let expected_qa = "04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c37725811805271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3";
    let expected_qb = "04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf6356fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab";
    let expected_z_5903 = hex32("d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de");

    let z_ab = p256_ecdh(&sk_a, &vk_b).unwrap();
    let z_ba = sk_b.diffie_hellman(&vk_a).unwrap();

    // 3. ランダム鍵ペアでの双方向対称性
    let r_a = P256SigningKey::create_random().unwrap();
    let r_b = P256SigningKey::create_random().unwrap();
    let r_ab = r_a.diffie_hellman(&r_b.verifying_key()).unwrap();
    let r_ba = p256_ecdh(&r_b, &r_a.verifying_key()).unwrap();

    check(
        Convert::to_hex_string_lower(&sk_iut.verifying_key().to_uncompressed_bytes())
            == expected_q_iut
            && *z_cavp == expected_z_cavp
            && Convert::to_hex_string_lower(&vk_a.to_uncompressed_bytes()) == expected_qa
            && Convert::to_hex_string_lower(&vk_b.to_uncompressed_bytes()) == expected_qb
            && *z_ab == expected_z_5903
            && *z_ba == expected_z_5903
            && *r_ab == *r_ba
            && r_ab.iter().any(|&b| b != 0),
        "P256 ECDH NIST CAVP / RFC 5903 公式ベクタ一致と双方向対称性",
    );
}

fn test_p256_invalid_curve_and_bad_inputs() {
    let zero32 = [0u8; 32];
    let n32 = hex32(P256_N_HEX);
    let p32 = hex32(P256_P_HEX);
    let over32 = [0xffu8; 32];

    let priv_reject = P256SigningKey::from_bytes(&zero32).err().map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidPrivateKey)
        && P256SigningKey::from_bytes(&n32).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey)
        && P256SigningKey::from_bytes(&over32).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey)
        && P256SigningKey::from_slice(&[1u8; 31])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey);

    // Invalid-Curve: Secp256k1 公開鍵 (65B 非圧縮) を P256VerifyingKey へ入力して拒否されること
    let mut d1 = [0u8; 32];
    if let Some(last) = d1.get_mut(31) {
        *last = 1;
    }
    let k1_pub_g = Secp256k1SigningKey::from_bytes(&d1)
        .unwrap()
        .verifying_key()
        .to_uncompressed_bytes();

    // P-256 正常点からの y ビット反転（非曲線点）、x = p、y = p、無限遠点 0x00、不正プレフィックス 0x05、非平方残余
    let sk1 = P256SigningKey::from_bytes(&d1).unwrap();
    let mut off_curve = sk1.verifying_key().to_uncompressed_bytes();
    if let Some(last) = off_curve.get_mut(64) {
        *last ^= 0x01;
    }

    let mut x_eq_p_compressed = [0u8; 33];
    if let Some(tag) = x_eq_p_compressed.get_mut(0) {
        *tag = 0x02;
    }
    if let Some(dst) = x_eq_p_compressed.get_mut(1..33) {
        dst.copy_from_slice(&p32);
    }

    let mut y_eq_p_uncompressed = sk1.verifying_key().to_uncompressed_bytes();
    if let Some(dst) = y_eq_p_uncompressed.get_mut(33..65) {
        dst.copy_from_slice(&p32);
    }

    let mut bad_prefix = [0u8; 33];
    if let Some(tag) = bad_prefix.get_mut(0) {
        *tag = 0x05;
    }

    // 圧縮点 x=0..16 の範囲で非平方残余が少なくとも 1 件以上 InvalidPublicKey で拒否されることを確認
    let mut non_qr_rejected = false;
    let mut non_qr_unexpected_err = false;
    for candidate_x in 0u8..16 {
        let mut comp = [0u8; 33];
        if let Some(tag) = comp.get_mut(0) {
            *tag = 0x02;
        }
        if let Some(last) = comp.get_mut(32) {
            *last = candidate_x;
        }
        if let Err(err) = P256VerifyingKey::from_sec1_bytes(&comp) {
            if err.kind() == CryptoErrorKind::InvalidPublicKey {
                non_qr_rejected = true;
            } else {
                non_qr_unexpected_err = true;
            }
        }
    }

    let pub_reject = P256VerifyingKey::from_sec1_bytes(&k1_pub_g)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidPublicKey)
        && P256VerifyingKey::from_sec1_bytes(&off_curve)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && P256VerifyingKey::from_sec1_bytes(&[])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && P256VerifyingKey::from_sec1_bytes(&[0x00])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && P256VerifyingKey::from_sec1_bytes(&x_eq_p_compressed)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && P256VerifyingKey::from_sec1_bytes(&y_eq_p_uncompressed)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && P256VerifyingKey::from_sec1_bytes(&bad_prefix)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && P256VerifyingKey::from_sec1_bytes(&[0x04; 64])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && non_qr_rejected
        && !non_qr_unexpected_err;

    // 署名・DER 不正入力
    let mut zero_r = [0u8; 64];
    if let Some(last) = zero_r.get_mut(63) {
        *last = 1;
    }
    let mut zero_s = [0u8; 64];
    if let Some(b) = zero_s.get_mut(31) {
        *b = 1;
    }
    let mut r_eq_n = [0u8; 64];
    if let Some(dst) = r_eq_n.get_mut(..32) {
        dst.copy_from_slice(&n32);
    }
    if let Some(last) = r_eq_n.get_mut(63) {
        *last = 1;
    }
    let mut s_eq_n = [0u8; 64];
    if let Some(b) = s_eq_n.get_mut(31) {
        *b = 1;
    }
    if let Some(dst) = s_eq_n.get_mut(32..64) {
        dst.copy_from_slice(&n32);
    }

    let vk1 = sk1.verifying_key();
    let valid_der = sk1.sign(b"p256-der").to_der();
    let mut trailing_der = valid_der.clone();
    trailing_der.push(0x00);
    let mut truncated_der = valid_der.clone();
    truncated_der.pop();
    let redundant_zero_der: [u8; 9] = [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01];
    let negative_int_der: [u8; 8] = [0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01];

    let sig_reject = P256Signature::from_bytes(&zero_r).err().map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidSignature)
        && P256Signature::from_bytes(&zero_s).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && P256Signature::from_bytes(&r_eq_n).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && P256Signature::from_bytes(&s_eq_n).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && P256Signature::from_slice(&[1u8; 63])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && vk1.verify_der(b"p256-der", &[]).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && vk1
            .verify_der(b"p256-der", &trailing_der)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && vk1
            .verify_der(b"p256-der", &truncated_der)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && vk1
            .verify_der(b"p256-der", &redundant_zero_der)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && vk1
            .verify_prehashed_der(&[0u8; 32], &negative_int_der)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature);

    let dbg_str = format!("{:?}", sk1);
    let dbg_ok = dbg_str.contains("REDACTED");

    check(
        priv_reject && pub_reject && sig_reject && dbg_ok,
        "P256 Invalid-Curve・不正入力全拒否（鍵/SEC1/DER/範囲外）と Debug REDACTED",
    );
}

pub fn run() {
    test_secp256k1_known_keys_and_sec1();
    test_secp256k1_ecdsa_rfc6979_low_s_and_der();
    test_secp256k1_ecdh();
    test_secp256k1_invalid_inputs_and_debug();
    test_p256_known_keys_and_sec1();
    test_p256_ecdsa_rfc6979_and_high_s_interop();
    test_p256_ecdh_cavp_and_symmetry();
    test_p256_invalid_curve_and_bad_inputs();
}
