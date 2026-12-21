use alloc::format;
use alloc::vec::Vec;
use dotrs_core::System::{Console, Convert};
use dotrs_crypto::System::Security::Cryptography::{
    CryptoErrorKind, Ed25519SigningKey, Ed25519VerifyingKey, KeyAlgorithm, P256SigningKey,
    P256VerifyingKey, PrivateKey, PublicKey, Secp256k1SigningKey, Secp256k1VerifyingKey,
    X25519PublicKey, X25519SecretKey, decode_pem, decode_pem_secret, encode_pem, encode_pem_secret,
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

fn hex_vec(hex: &str) -> Vec<u8> {
    match Convert::from_hex(hex) {
        Ok(v) => v,
        Err(_) => {
            check(false, "テスト用 Hex 文字列のデコードに失敗しました");
            Vec::new()
        }
    }
}

fn hex32(hex: &str) -> [u8; 32] {
    let bytes = hex_vec(hex);
    match <[u8; 32]>::try_from(bytes.as_slice()) {
        Ok(arr) => arr,
        Err(_) => {
            check(false, "テスト用 32 バイト Hex の長さが不正です");
            [0u8; 32]
        }
    }
}

fn err_kind<T>(
    res: Result<T, dotrs_crypto::System::Security::Cryptography::CryptoError>,
) -> Option<CryptoErrorKind> {
    res.err().map(|e| e.kind())
}

fn test_rfc8410_ed25519_vectors() {
    let spki_pem = "-----BEGIN PUBLIC KEY-----\n\
        MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n\
        -----END PUBLIC KEY-----\n";
    let pkcs8_v1_pem = "-----BEGIN PRIVATE KEY-----\n\
        MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n\
        -----END PRIVATE KEY-----\n";
    let pkcs8_v2_pem = "-----BEGIN PRIVATE KEY-----\n\
        MHICAQEwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n\
        oB8wHQYKKoZIhvcNAQkJFDEPDA1DdXJkbGUgQ2hhaXJzgSEAGb9ECWmEzf6FQbrB\n\
        Z9w7lshQhqowtrbLDFw4rXAxZuE=\n\
        -----END PRIVATE KEY-----\n";

    let expected_seed = hex32("d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842");
    let expected_pub = hex32("19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1");

    let pub_unified = PublicKey::from_spki_pem(spki_pem);
    let vk = Ed25519VerifyingKey::from_spki_pem(spki_pem);
    let priv_v1 = PrivateKey::from_pkcs8_pem(pkcs8_v1_pem);
    let priv_auto = PrivateKey::from_pem(pkcs8_v1_pem);
    let sk_v1 = Ed25519SigningKey::from_pkcs8_pem(pkcs8_v1_pem);
    let priv_v2 = PrivateKey::from_pkcs8_pem(pkcs8_v2_pem);

    let (Ok(pub_u), Ok(vk), Ok(priv_v1), Ok(priv_auto), Ok(sk_v1), Ok(priv_v2)) =
        (pub_unified, vk, priv_v1, priv_auto, sk_v1, priv_v2)
    else {
        check(false, "RFC 8410 Ed25519 公式ベクタのインポート");
        return;
    };

    let msg = b"RFC 8410 Ed25519 PEM/DER sign verify";
    let sig = sk_v1.sign(msg);
    let verify_ok = vk.verify(msg, &sig).is_ok();

    let v2_match = match &priv_v2 {
        PrivateKey::Ed25519(sk2) => *sk2.to_bytes() == expected_seed,
        _ => false,
    };

    // v2 の公開鍵 1 バイト改ざん時は InvalidPrivateKey で拒否
    let mut v2_der = decode_pem(pkcs8_v2_pem).map(|(_, d)| d).unwrap_or_default();
    if let Some(last) = v2_der.last_mut() {
        *last ^= 0x01;
    }
    let tampered_v2_err = err_kind(PrivateKey::from_pkcs8_der(&v2_der));

    let roundtrip_ok = pub_u.algorithm() == KeyAlgorithm::Ed25519
        && priv_v1.algorithm() == KeyAlgorithm::Ed25519
        && priv_auto.algorithm() == KeyAlgorithm::Ed25519
        && pub_u == priv_v1.public_key()
        && vk.to_bytes() == expected_pub
        && *sk_v1.to_bytes() == expected_seed
        && sk_v1.verifying_key() == vk
        && vk.to_spki_pem() == spki_pem
        && pub_u.to_spki_pem() == spki_pem
        && *sk_v1.to_pkcs8_pem() == pkcs8_v1_pem
        && *priv_v1.to_pkcs8_pem() == pkcs8_v1_pem
        && *sk_v1.to_pkcs8_der() == *priv_v1.to_pkcs8_der()
        && v2_match
        && verify_ok
        && tampered_v2_err == Some(CryptoErrorKind::InvalidPrivateKey);

    check(
        roundtrip_ok,
        "RFC 8410 §10.1/§10.3 Ed25519 SPKI・PKCS#8(v1/v2) インポート・再エクスポート・署名検証",
    );
}

fn test_rfc8410_x25519_vectors() {
    let x_pkcs8_pem = "-----BEGIN PRIVATE KEY-----\n\
        MC4CAQAwBQYDK2VuBCIEIHcHbQpzGKV9PBbBclGyZkXfTC+H68CZKrF3+6UduSwq\n\
        -----END PRIVATE KEY-----\n";
    let x_spki_pem = "-----BEGIN PUBLIC KEY-----\n\
        MCowBQYDK2VuAyEAhSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n\
        -----END PUBLIC KEY-----\n";

    let expected_alice_sk =
        hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let expected_alice_pk =
        hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob_sk = X25519SecretKey::from_bytes(hex32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    let expected_shared = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    let Ok(priv_u) = PrivateKey::from_pkcs8_pem(x_pkcs8_pem) else {
        check(false, "RFC 8410 X25519 PKCS#8 PEM インポート");
        return;
    };
    let Ok(sk) = X25519SecretKey::from_pkcs8_pem(x_pkcs8_pem) else {
        check(false, "RFC 8410 X25519SecretKey PKCS#8 PEM インポート");
        return;
    };
    let Ok(pub_u) = PublicKey::from_spki_pem(x_spki_pem) else {
        check(false, "RFC 8410 X25519 SPKI PEM インポート");
        return;
    };
    let Ok(pk) = X25519PublicKey::from_spki_pem(x_spki_pem) else {
        check(false, "RFC 8410 X25519PublicKey SPKI PEM インポート");
        return;
    };

    let shared_ab = sk.diffie_hellman(&bob_sk.public_key());
    let shared_ba = bob_sk.diffie_hellman(&pk);

    let ok = priv_u.algorithm() == KeyAlgorithm::X25519
        && pub_u.algorithm() == KeyAlgorithm::X25519
        && priv_u.public_key() == pub_u
        && *sk.to_bytes() == expected_alice_sk
        && pk.to_bytes() == expected_alice_pk
        && sk.public_key() == pk
        && *sk.to_pkcs8_pem() == x_pkcs8_pem
        && *priv_u.to_pkcs8_pem() == x_pkcs8_pem
        && pk.to_spki_pem() == x_spki_pem
        && pub_u.to_spki_pem() == x_spki_pem
        && shared_ab.as_ref().map(|z| **z == expected_shared) == Ok(true)
        && shared_ba.as_ref().map(|z| **z == expected_shared) == Ok(true);

    check(
        ok,
        "RFC 8410 §7/§10.2 X25519 PKCS#8・SPKI インポート・再エクスポート・ECDH 共有秘密一致",
    );
}

fn test_ec_roundtrips_p256_and_secp256k1() {
    // 1. P-256 全形式往復（PKCS#8・SEC1・SPKI・圧縮 SPKI・[0] 省略 SEC1・CRLF）
    let p256_sk = P256SigningKey::from_bytes(&hex32(
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    ))
    .unwrap();
    let p256_vk = p256_sk.verifying_key();
    let p256_peer = P256SigningKey::from_bytes(&hex32(
        "70a12c2d168fe81d60a94209545dd13b197ed83897b8b3e8245d36d1c6564f10",
    ))
    .unwrap();

    let p256_pkcs8_der = p256_sk.to_pkcs8_der();
    let p256_pkcs8_pem = p256_sk.to_pkcs8_pem();
    let p256_sec1_der = p256_sk.to_sec1_der();
    let p256_sec1_pem = p256_sk.to_sec1_pem();
    let p256_spki_der = p256_vk.to_spki_der();
    let p256_spki_pem = p256_vk.to_spki_pem();

    let p256_crlf_pem = p256_pkcs8_pem.replace('\n', "\r\n");

    let p_from_pkcs8 = P256SigningKey::from_pkcs8_pem(&p256_pkcs8_pem).unwrap();
    let p_from_crlf = PrivateKey::from_pem(&p256_crlf_pem).unwrap();
    let p_from_sec1 = P256SigningKey::from_sec1_pem(&p256_sec1_pem).unwrap();
    let p_from_sec1_u = PrivateKey::from_pem(&p256_sec1_pem).unwrap();
    let p_vk_from_spki = P256VerifyingKey::from_spki_pem(&p256_spki_pem).unwrap();
    let p_vk_from_u = PublicKey::from_spki_der(&p256_spki_der).unwrap();

    // 圧縮 33B SPKI DER を構築して受理・非圧縮 65B エクスポートを確認
    let mut comp_spki = Vec::from(hex_vec(
        "3039301306072a8648ce3d020106082a8648ce3d030107032200",
    ));
    comp_spki.extend_from_slice(&p256_vk.to_compressed_bytes());
    let p_vk_comp = P256VerifyingKey::from_spki_der(&comp_spki).unwrap();

    // [0] parameters 省略 SEC1 DER
    let mut sec1_no_param = Vec::from(hex_vec("30250201010420"));
    sec1_no_param.extend_from_slice(&*p256_sk.to_bytes());
    let p_sec1_omitted_concrete = P256SigningKey::from_sec1_der(&sec1_no_param).unwrap();
    let p_sec1_omitted_generic = err_kind(PrivateKey::from_sec1_der(&sec1_no_param));

    let msg = b"P-256 PEM/DER sign verify and ECDH";
    let p_sig = p_from_sec1.sign(msg);
    let p_ecdh_a = p_from_pkcs8
        .diffie_hellman(&p256_peer.verifying_key())
        .unwrap();
    let p_ecdh_b = p256_peer.diffie_hellman(&p_vk_comp).unwrap();

    let p256_ok = p256_pkcs8_der.len() >= 128
        && *p_from_pkcs8.to_bytes() == *p256_sk.to_bytes()
        && *p_from_sec1.to_bytes() == *p256_sk.to_bytes()
        && *p_sec1_omitted_concrete.to_bytes() == *p256_sk.to_bytes()
        && p_sec1_omitted_generic == Some(CryptoErrorKind::InvalidAsn1Der)
        && p_from_crlf.algorithm() == KeyAlgorithm::P256
        && p_from_sec1_u.algorithm() == KeyAlgorithm::P256
        && *PrivateKey::from_sec1_der(&p256_sec1_der)
            .unwrap()
            .to_pkcs8_der()
            == *p256_pkcs8_der
        && p_vk_from_spki == p256_vk
        && p_vk_from_u == PublicKey::P256(p256_vk)
        && p_vk_comp == p256_vk
        && p_vk_comp.to_spki_der() == p256_spki_der
        && p_vk_from_spki.verify(msg, &p_sig).is_ok()
        && *p_ecdh_a == *p_ecdh_b;

    check(
        p256_ok,
        "NIST P-256 PKCS#8/SEC1/SPKI 往復・圧縮SPKI受理・[0]省略SEC1・CRLF・署名/ECDH",
    );

    // 2. Secp256k1 全形式往復（PKCS#8・SEC1・SPKI・圧縮 SPKI）
    let k1_sk = Secp256k1SigningKey::from_bytes(&hex32(
        "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35",
    ))
    .unwrap();
    let k1_vk = k1_sk.verifying_key();
    let k1_peer = Secp256k1SigningKey::from_bytes(&hex32(
        "111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0001",
    ))
    .unwrap();

    let k1_pkcs8_pem = k1_sk.to_pkcs8_pem();
    let k1_sec1_pem = k1_sk.to_sec1_pem();
    let k1_spki_pem = k1_vk.to_spki_pem();

    let k1_from_pkcs8 = Secp256k1SigningKey::from_pkcs8_pem(&k1_pkcs8_pem).unwrap();
    let k1_from_sec1 = Secp256k1SigningKey::from_sec1_pem(&k1_sec1_pem).unwrap();
    let k1_vk_from_spki = Secp256k1VerifyingKey::from_spki_pem(&k1_spki_pem).unwrap();

    let mut k1_comp_spki = Vec::from(hex_vec("3036301006072a8648ce3d020106052b8104000a032200"));
    k1_comp_spki.extend_from_slice(&k1_vk.to_compressed_bytes());
    let k1_vk_comp = Secp256k1VerifyingKey::from_spki_der(&k1_comp_spki).unwrap();

    let k1_sig = k1_from_sec1.sign(msg);
    let k1_ecdh_a = k1_from_pkcs8
        .diffie_hellman(&k1_peer.verifying_key())
        .unwrap();
    let k1_ecdh_b = k1_peer.diffie_hellman(&k1_vk_comp).unwrap();

    let k1_dbg = format!("{:?}", PrivateKey::Secp256k1(k1_sk.clone()));
    let (dec_lbl, dec_sec) = decode_pem_secret(&k1_pkcs8_pem).unwrap();
    let re_pem = encode_pem_secret(&dec_lbl, &dec_sec);
    let pub_pem = encode_pem("PUBLIC KEY", &k1_vk.to_spki_der());

    let k1_ok = *k1_from_pkcs8.to_bytes() == *k1_sk.to_bytes()
        && *k1_from_sec1.to_bytes() == *k1_sk.to_bytes()
        && *PrivateKey::from_pem(&k1_sec1_pem).unwrap().to_pkcs8_der() == *k1_sk.to_pkcs8_der()
        && k1_vk_from_spki == k1_vk
        && k1_vk_comp == k1_vk
        && k1_vk_comp.to_spki_der() == k1_vk.to_spki_der()
        && k1_vk_from_spki.verify(msg, &k1_sig).is_ok()
        && *k1_ecdh_a == *k1_ecdh_b
        && k1_dbg == "PrivateKey([REDACTED])"
        && *re_pem == *k1_pkcs8_pem
        && pub_pem == k1_spki_pem;

    check(
        k1_ok,
        "Secp256k1 PKCS#8/SEC1/SPKI 往復・圧縮SPKI受理・Debug REDACTED・PEMヘルパー",
    );
}

fn test_pem_and_der_rejection_cases() {
    // 1. PEM 境界不正 (InvalidPem)
    let pem_bad_cases = [
        "",
        "-----BEGIN -----\nAAAA\n-----END -----\n",
        "-----BEGIN  PUBLIC KEY -----\nAAAA\n-----END  PUBLIC KEY -----\n",
        "-----BEGIN PUBLIC KEY-----\nMCow\n-----END PRIVATE KEY-----\n",
        "extra\n-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\ntrailing",
        "-----BEGIN PUBLIC KEY-----\n\n-----END PUBLIC KEY-----\n",
        "-----BEGIN PUBLIC KEY-----\nAAA@\n-----END PUBLIC KEY-----\n",
        "-----BEGIN PUBLIC KEY-----\nAAA\n-----END PUBLIC KEY-----\n",
        "-----BEGIN PUBLIC KEY-----\n====\n-----END PUBLIC KEY-----\n",
        "-----BEGIN PUBLIC KEY-----\nAA=A\n-----END PUBLIC KEY-----\n",
        "-----BEGIN PUBLIC KEY-----\nAAB=\n-----END PUBLIC KEY-----\n", // 非ゼロ余りビット
        "-----BEGIN PUBLIC KEY-----\nAA==\nAAAA\n-----END PUBLIC KEY-----\n",
    ];
    let pem_err_ok = pem_bad_cases
        .iter()
        .all(|case| err_kind(decode_pem(case)) == Some(CryptoErrorKind::InvalidPem));
    check(
        pem_err_ok,
        "PEM 境界異常系（空・ラベル不一致・不正Base64・余剰データ）拒否",
    );

    // 2. DER 不正エンコーディング (InvalidAsn1Der)
    let ed_spki_der = hex_vec(
        "302a300506032b657003210019bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1",
    );
    let mut ed_spki_trailing = ed_spki_der.clone();
    ed_spki_trailing.push(0x00);

    // Ed25519 SPKI への NULL パラメータ付与 (06 03 2b 65 70 05 00)
    let ed_spki_null_param = hex_vec(
        "302c300706032b6570050003210019bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1",
    );
    // unused_bits = 1
    let ed_spki_unused1 = hex_vec(
        "302a300506032b657003210119bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1",
    );
    // Ed25519 PKCS#8 で内側 OCTET STRING を省略し生 32B 直格納
    let ed_pkcs8_no_inner_oct = hex_vec(
        "302c020100300506032b65700420d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842",
    );

    let der_spki_bad = [
        hex_vec("30800201000000"),               // 不定長 0x80
        hex_vec("30ff020100"),                   // 予約長 0xFF
        hex_vec("3084ffffffff020100"),           // オーバーフロー長
        hex_vec("308901000000000000000000"),     // usize 幅超過長
        hex_vec("3081050500"),                   // 非最短長 (0x81 0x05)
        hex_vec("3082002a300506032b6570032100"), // 長形式先頭冗長ゼロ
        hex_vec("3005300306012a"),               // 切り詰め入力
        ed_spki_trailing,                        // 末尾 1B ゴミ
        ed_spki_null_param,                      // Ed25519 NULL パラメータ
        ed_spki_unused1,                         // unused_bits = 1
    ];
    let der_spki_err_ok = der_spki_bad.iter().all(|der| {
        err_kind(PublicKey::from_spki_der(der)) == Some(CryptoErrorKind::InvalidAsn1Der)
    });

    let pkcs8_bad_cases = [
        hex_vec("300a0200300306012a0400"),     // 空 INTEGER
        hex_vec("300b0201ff300306012a0400"),   // 負 INTEGER
        hex_vec("300c02020000300306012a0400"), // 冗長先頭ゼロ INTEGER
        ed_pkcs8_no_inner_oct,                 // Curve25519 内側 OCTET STRING 欠落
    ];
    let pkcs8_err_ok = pkcs8_bad_cases.iter().all(|der| {
        err_kind(PrivateKey::from_pkcs8_der(der)) == Some(CryptoErrorKind::InvalidAsn1Der)
    });

    check(
        der_spki_err_ok && pkcs8_err_ok,
        "ASN.1 DER 異常系（不定長・オーバーフロー・非最短長・unused_bits・末尾ゴミ・NULL付与）拒否",
    );

    // 3. 曲線矛盾・型不一致・未対応アルゴリズム (UnsupportedAlgorithm)
    let p256_sk = P256SigningKey::from_bytes(&hex32(
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    ))
    .unwrap();
    let k1_sk = Secp256k1SigningKey::from_bytes(&hex32(
        "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35",
    ))
    .unwrap();

    // EC PKCS#8 外側 P-256 / 内側 [0] secp256k1 OID 矛盾
    // 内側 ECPrivateKey = 30 2e 02 01 01 04 20 <32B> a0 07 06 05 2b 81 04 00 0a (計 48B = 0x30)
    // 外側 OCTET STRING = 04 30 <48B> (計 50B)
    // 外側 SEQUENCE = 020100 (3B) + AlgId (21B) + OctetString (50B) = 74B = 0x4a
    let mut ec_mismatch_pkcs8 = Vec::from(hex_vec(
        "304a020100301306072a8648ce3d020106082a8648ce3d0301070430302e0201010420",
    ));
    ec_mismatch_pkcs8.extend_from_slice(&*p256_sk.to_bytes());
    ec_mismatch_pkcs8.extend_from_slice(&hex_vec("a00706052b8104000a"));

    let mismatch_err = err_kind(PrivateKey::from_pkcs8_der(&ec_mismatch_pkcs8));
    let type_mismatch_ok = err_kind(P256SigningKey::from_pkcs8_pem(&k1_sk.to_pkcs8_pem()))
        == Some(CryptoErrorKind::InvalidPrivateKey)
        && err_kind(P256VerifyingKey::from_spki_pem(
            &k1_sk.verifying_key().to_spki_pem(),
        )) == Some(CryptoErrorKind::InvalidPublicKey)
        && err_kind(Ed25519SigningKey::from_pkcs8_pem(&p256_sk.to_pkcs8_pem()))
            == Some(CryptoErrorKind::InvalidPrivateKey)
        && err_kind(X25519PublicKey::from_spki_pem(
            &p256_sk.verifying_key().to_spki_pem(),
        )) == Some(CryptoErrorKind::InvalidPublicKey);

    // RSA OID (1.2.840.113549.1.1.1) SPKI / PKCS#8 & P-384 OID (1.3.132.0.34) & ENCRYPTED PRIVATE KEY
    let rsa_spki_der = hex_vec("3017300d06092a864886f70d01010105000306003003020100");
    let rsa_pkcs8_der = hex_vec("3017020100300d06092a864886f70d01010105000403010203");
    let p384_spki_der = hex_vec("3018301006072a8648ce3d020106052b81040022030400040102");
    let encrypted_pem =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";

    let unsupported_ok = err_kind(PublicKey::from_spki_der(&rsa_spki_der))
        == Some(CryptoErrorKind::UnsupportedAlgorithm)
        && err_kind(PrivateKey::from_pkcs8_der(&rsa_pkcs8_der))
            == Some(CryptoErrorKind::UnsupportedAlgorithm)
        && err_kind(PublicKey::from_spki_der(&p384_spki_der))
            == Some(CryptoErrorKind::UnsupportedAlgorithm)
        && err_kind(PrivateKey::from_pem(encrypted_pem))
            == Some(CryptoErrorKind::UnsupportedAlgorithm)
        && err_kind(P256SigningKey::from_pkcs8_pem(encrypted_pem))
            == Some(CryptoErrorKind::UnsupportedAlgorithm);

    check(
        mismatch_err == Some(CryptoErrorKind::InvalidPrivateKey)
            && type_mismatch_ok
            && unsupported_ok,
        "EC内外曲線矛盾・具象型不一致・RSA/P-384/ENCRYPTED PRIVATE KEY の UnsupportedAlgorithm 拒否",
    );
}

pub fn run() {
    test_rfc8410_ed25519_vectors();
    test_rfc8410_x25519_vectors();
    test_ec_roundtrips_p256_and_secp256k1();
    test_pem_and_der_rejection_cases();
}
