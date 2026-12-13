use alloc::format;
use alloc::vec::Vec;
use dotrs_core::System::{Console, Convert};
use dotrs_crypto::System::Security::Cryptography::{
    CryptoErrorKind, Secp256k1Signature, Secp256k1SigningKey, Secp256k1VerifyingKey, Sha256,
    secp256k1_ecdh,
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
    let vk2_from_c =
        Secp256k1VerifyingKey::from_sec1_bytes(&vk2.to_sec1_bytes(true)).unwrap();
    let vk2_from_u =
        Secp256k1VerifyingKey::from_sec1_bytes(&vk2.to_sec1_bytes(false)).unwrap();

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
    let alice_sk =
        Secp256k1SigningKey::from_bytes(&hex32("0000000000000000000000000000000000000000000000000000000000000001"))
            .unwrap();
    let bob_sk =
        Secp256k1SigningKey::from_bytes(&hex32("0000000000000000000000000000000000000000000000000000000000000002"))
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

    let priv_reject = Secp256k1SigningKey::from_bytes(&zero32).err().map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidPrivateKey)
        && Secp256k1SigningKey::from_bytes(&n32).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey)
        && Secp256k1SigningKey::from_bytes(&over_n32).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey)
        && Secp256k1SigningKey::from_slice(&[1u8; 31]).err().map(|e| e.kind())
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

    let pub_reject = Secp256k1VerifyingKey::from_sec1_bytes(&[]).err().map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidPublicKey)
        && Secp256k1VerifyingKey::from_sec1_bytes(&[0x00]).err().map(|e| e.kind())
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

    let sig_reject = Secp256k1Signature::from_bytes(&zero_r).err().map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidSignature)
        && Secp256k1Signature::from_bytes(&r_eq_n).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && Secp256k1Signature::from_slice(&[1u8; 63]).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && Secp256k1Signature::from_der(&[]).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && Secp256k1Signature::from_der(&trailing_der).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && Secp256k1Signature::from_der(&truncated_der).err().map(|e| e.kind())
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

pub fn run() {
    test_secp256k1_known_keys_and_sec1();
    test_secp256k1_ecdsa_rfc6979_low_s_and_der();
    test_secp256k1_ecdh();
    test_secp256k1_invalid_inputs_and_debug();
}
