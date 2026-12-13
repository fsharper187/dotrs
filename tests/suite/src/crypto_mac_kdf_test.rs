use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_core::System::{Console, Convert};
use dotrs_crypto::System::Security::Cryptography::{
    CryptoErrorKind, HkdfSha256, HkdfSha384, HkdfSha512, HmacSha1, HmacSha256, HmacSha384,
    HmacSha512, Pbkdf2,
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

fn test_hmac_vectors_and_verify() {
    let k1 = [0x0bu8; 20];
    let k3 = [0xaau8; 20];
    let d3 = [0xddu8; 50];
    let k4: Vec<u8> = (0x01u8..=0x19u8).collect();
    let d4 = [0xcdu8; 50];
    let k5 = [0x0cu8; 20];
    let k6 = [0xaau8; 131];
    let d7 = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";

    // RFC 4231 Test Case 1〜7: (key, data, trunc_16, exp256, exp384, exp512)
    let rfc4231: [(&[u8], &[u8], bool, &str, &str, &str); 7] = [
        (
            &k1,
            b"Hi There",
            false,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            false,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        ),
        (
            &k3,
            &d3,
            false,
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27",
            "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
        ),
        (
            &k4,
            &d4,
            false,
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb",
            "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
        ),
        (
            &k5,
            b"Test With Truncation",
            true,
            "a3b6167473100ee06e0c796c2955552b",
            "3abf34c3503b2a23a46efc619baef897",
            "415fad6271580a531d4179bc891d87a6",
        ),
        (
            &k6,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            false,
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
        ),
        (
            &k6,
            d7,
            false,
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5a678cc31e799176d3860e6110c46523e",
            "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
        ),
    ];

    let mut rfc4231_ok = true;
    for &(key, data, trunc, e256, e384, e512) in &rfc4231 {
        let t256 = HmacSha256::mac(key, data);
        let t384 = HmacSha384::mac(key, data);
        let t512 = HmacSha512::mac(key, data);
        let (mut s256, mut s384, mut s512) = (
            HmacSha256::new(key),
            HmacSha384::new(key),
            HmacSha512::new(key),
        );
        feed_chunked(data, |c| {
            s256.update(c);
            s384.update(c);
            s512.update(c);
        });
        let (st256, st384, st512) = (s256.finalize(), s384.finalize(), s512.finalize());
        if t256 != st256 || t384 != st384 || t512 != st512 {
            rfc4231_ok = false;
        }
        let (h256, h384, h512) = (
            Convert::to_hex_string_lower(&t256),
            Convert::to_hex_string_lower(&t384),
            Convert::to_hex_string_lower(&t512),
        );
        if trunc {
            if !h256.starts_with(e256) || !h384.starts_with(e384) || !h512.starts_with(e512) {
                rfc4231_ok = false;
            }
        } else if h256 != e256 || h384 != e384 || h512 != e512 {
            rfc4231_ok = false;
        }
    }

    // RFC 2202 Test Case 1〜3 (HmacSha1)
    let rfc2202: [(&[u8], &[u8], &str); 3] = [
        (&k1, b"Hi There", "b617318655057264e28bc0b6fb378c8ef146be00"),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
        ),
        (&k3, &d3, "125d7342b9ac11cd91a39af48aa17b4f63f175d3"),
    ];
    let mut rfc2202_ok = true;
    for &(key, data, exp) in &rfc2202 {
        let tag = HmacSha1::mac(key, data);
        let mut s1 = HmacSha1::new(key);
        feed_chunked(data, |c| s1.update(c));
        if tag != s1.finalize() || Convert::to_hex_string_lower(&tag) != exp {
            rfc2202_ok = false;
        }
    }
    let long_k1 = [0xaau8; 80];
    let mut long_s1 = HmacSha1::new(&long_k1);
    feed_chunked(b"hmac-sha1-long-key", |c| long_s1.update(c));
    rfc2202_ok &= HmacSha1::mac(&long_k1, b"hmac-sha1-long-key") == long_s1.finalize();

    // finalize_reset / reset / Clone / 定数時間 verify_tag / Debug REDACTED
    let mut reuse = HmacSha256::new(b"secret-key");
    reuse.update(b"dirty");
    reuse.reset();
    reuse.update(b"msg-1");
    let r1 = reuse.finalize_reset();
    reuse.update(b"msg-2");
    let r2 = reuse.finalize_reset();
    let cloned = reuse.clone();
    reuse.update(b"msg-1");
    let mut bad_head = r1;
    bad_head[0] ^= 0x01;
    let mut bad_tail = r1;
    bad_tail[31] ^= 0x80;
    let verify_ok = HmacSha256::verify_tag(b"secret-key", b"msg-1", &r1).is_ok()
        && reuse.verify(&r1).is_ok()
        && HmacSha256::verify_tag(b"secret-key", b"msg-1", &bad_head)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::AuthenticationFailed)
        && HmacSha256::verify_tag(b"secret-key", b"msg-1", &bad_tail)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::AuthenticationFailed)
        && HmacSha256::verify_tag(b"secret-key", b"msg-1", &r1[..31])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::AuthenticationFailed)
        && HmacSha256::verify_tag(b"secret-key", b"msg-1", &[0u8; 33])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::AuthenticationFailed)
        && HmacSha384::verify_tag(b"k", b"d", &HmacSha384::mac(b"k", b"d")).is_ok()
        && HmacSha384::verify_tag(b"k", b"d", &[0u8; 47])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::AuthenticationFailed)
        && HmacSha512::verify_tag(b"k", b"d", &HmacSha512::mac(b"k", b"d")).is_ok()
        && HmacSha512::verify_tag(b"k", b"d", &[0u8; 63])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::AuthenticationFailed)
        && HmacSha1::verify_tag(b"k", b"d", &HmacSha1::mac(b"k", b"d")).is_ok()
        && HmacSha1::verify_tag(b"k", b"d", &[0u8; 19])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::AuthenticationFailed);

    let meta_ok = r1 == HmacSha256::mac(b"secret-key", b"msg-1")
        && r2 == HmacSha256::mac(b"secret-key", b"msg-2")
        && cloned.verify(&HmacSha256::mac(b"secret-key", b"")).is_ok()
        && HmacSha256::BLOCK_SIZE == 64
        && HmacSha256::TAG_SIZE == 32
        && HmacSha384::BLOCK_SIZE == 128
        && HmacSha384::TAG_SIZE == 48
        && HmacSha512::BLOCK_SIZE == 128
        && HmacSha512::TAG_SIZE == 64
        && HmacSha1::BLOCK_SIZE == 64
        && HmacSha1::TAG_SIZE == 20
        && format!("{:?}", HmacSha256::new(b"k")) == "HmacSha256([REDACTED])"
        && format!("{:?}", HmacSha384::new(b"k")) == "HmacSha384([REDACTED])"
        && format!("{:?}", HmacSha512::new(b"k")) == "HmacSha512([REDACTED])"
        && format!("{:?}", HmacSha1::new(b"k")) == "HmacSha1([REDACTED])";

    check(
        rfc4231_ok && rfc2202_ok && verify_ok && meta_ok,
        "System::Security::Cryptography::HMAC (RFC 4231/2202・分割update・定数時間verify_tag・Debug)",
    );
}

fn test_hkdf_vectors_and_limits() {
    // RFC 5869 Appendix A Test Case 1〜3 (HkdfSha256)
    let ikm1 = [0x0bu8; 22];
    let salt1: Vec<u8> = (0x00u8..=0x0cu8).collect();
    let info1: Vec<u8> = (0xf0u8..=0xf9u8).collect();
    let prk1 = HkdfSha256::extract(Some(&salt1), &ikm1);
    let okm1 = HkdfSha256::derive_array::<42>(Some(&salt1), &ikm1, &info1).unwrap();
    let mut okm1_exp = [0u8; 42];
    HkdfSha256::expand(prk1.as_ref(), &info1, &mut okm1_exp).unwrap();

    let ikm2: Vec<u8> = (0x00u8..=0x4fu8).collect();
    let salt2: Vec<u8> = (0x60u8..=0xafu8).collect();
    let info2: Vec<u8> = (0xb0u8..=0xffu8).collect();
    let prk2 = HkdfSha256::extract(Some(&salt2), &ikm2);
    let okm2 = HkdfSha256::derive_array::<82>(Some(&salt2), &ikm2, &info2).unwrap();

    let prk3 = HkdfSha256::extract(None, &ikm1);
    let prk3_empty = HkdfSha256::extract(Some(&[]), &ikm1);
    let okm3 = HkdfSha256::derive_array::<42>(None, &ikm1, b"").unwrap();

    let rfc5869_ok = Convert::to_hex_string_lower(prk1.as_ref())
        == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        && okm1.as_ref() == &okm1_exp
        && Convert::to_hex_string_lower(okm1.as_ref())
            == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        && Convert::to_hex_string_lower(prk2.as_ref())
            == "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
        && Convert::to_hex_string_lower(okm2.as_ref())
            == "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"
        && prk3.as_ref() == prk3_empty.as_ref()
        && Convert::to_hex_string_lower(prk3.as_ref())
            == "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
        && Convert::to_hex_string_lower(okm3.as_ref())
            == "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8";

    // HkdfSha384 / HkdfSha512 の定義式一致検証
    let prk384 = HkdfSha384::extract(Some(b"salt-384"), b"ikm-384");
    let okm384 =
        HkdfSha384::derive_array::<100>(Some(b"salt-384"), b"ikm-384", b"info-384").unwrap();
    let mut m384 = HmacSha384::new(prk384.as_ref());
    m384.update(b"info-384");
    m384.update(&[1]);
    let t1_384 = m384.finalize();
    let mut m384_2 = HmacSha384::new(prk384.as_ref());
    m384_2.update(&t1_384);
    m384_2.update(b"info-384");
    m384_2.update(&[2]);
    let t2_384 = m384_2.finalize();

    let prk512 = HkdfSha512::extract(None, b"ikm-512");
    let okm512 = HkdfSha512::derive_array::<140>(None, b"ikm-512", b"info-512").unwrap();
    let mut m512 = HmacSha512::new(prk512.as_ref());
    m512.update(b"info-512");
    m512.update(&[1]);
    let t1_512 = m512.finalize();

    // 境界検証: 空出力, 最大長ちょうど 255*32, 超過 255*32+1, PRK 不足
    let empty_ok = HkdfSha256::expand(prk1.as_ref(), b"info", &mut []).is_ok();
    let mut max_okm = vec![0u8; HkdfSha256::MAX_OUTPUT_SIZE];
    let max_ok = HkdfSha256::derive_key(Some(b"s"), b"i", b"c", &mut max_okm).is_ok()
        && max_okm[HkdfSha256::MAX_OUTPUT_SIZE - 32..]
            .iter()
            .any(|&b| b != 0);
    let mut over_okm = vec![0xAAu8; HkdfSha256::MAX_OUTPUT_SIZE + 1];
    let over_err = HkdfSha256::expand(prk1.as_ref(), b"c", &mut over_okm)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidOutputLength)
        && over_okm.iter().all(|&b| b == 0);
    let mut short_out = [0xAAu8; 32];
    let short_err = HkdfSha256::expand(&[0u8; 31], b"c", &mut short_out)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidKeyLength)
        && short_out.iter().all(|&b| b == 0)
        && HkdfSha384::expand(&[0u8; 47], b"c", &mut short_out)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength)
        && HkdfSha512::expand(&[0u8; 63], b"c", &mut short_out)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength);

    check(
        rfc5869_ok
            && okm384.as_ref()[..48] == t1_384
            && okm384.as_ref()[48..96] == t2_384
            && okm512.as_ref()[..64] == t1_512
            && empty_ok
            && max_ok
            && over_err
            && short_err,
        "System::Security::Cryptography::HKDF (RFC 5869・Sha384/512・255ブロック境界・異常系ゼロ化)",
    );
}

fn test_pbkdf2_vectors_and_errors() {
    // RFC 6070 (PBKDF2-HMAC-SHA1)
    let sha1_cases: [(&[u8], &[u8], u32, usize, &str); 4] = [
        (
            b"password",
            b"salt",
            1,
            20,
            "0c60c80f961f0e71f3a9b524af6012062fe037a6",
        ),
        (
            b"password",
            b"salt",
            2,
            20,
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957",
        ),
        (
            b"password",
            b"salt",
            4096,
            20,
            "4b007901b765489abead49d926f721d065a429c1",
        ),
        (
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            25,
            "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038",
        ),
    ];
    let mut sha1_ok = true;
    for &(pw, salt, iter, len, exp) in &sha1_cases {
        let mut out = vec![0u8; len];
        sha1_ok &= Pbkdf2::pbkdf2_hmac_sha1(pw, salt, iter, &mut out).is_ok()
            && Convert::to_hex_string_lower(&out) == exp;
    }

    // RFC 7914 §11 ＆ 標準 PBKDF2-HMAC-SHA256
    let sha256_cases: [(&[u8], &[u8], u32, usize, &str); 5] = [
        (
            b"password",
            b"salt",
            1,
            32,
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
        ),
        (
            b"password",
            b"salt",
            2,
            32,
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
        ),
        (
            b"password",
            b"salt",
            4096,
            32,
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
        ),
        (
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            40,
            "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9",
        ),
        (
            b"passwd",
            b"salt",
            1,
            64,
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
        ),
    ];
    let mut sha256_ok = true;
    for &(pw, salt, iter, len, exp) in &sha256_cases {
        let mut out = vec![0u8; len];
        sha256_ok &= Pbkdf2::pbkdf2_hmac_sha256(pw, salt, iter, &mut out).is_ok()
            && Convert::to_hex_string_lower(&out) == exp;
    }

    // PBKDF2-HMAC-SHA512 / SHA384
    let mut out512_1 = [0u8; 64];
    let mut out512_4096 = [0u8; 20];
    let sha512_ok = Pbkdf2::pbkdf2_hmac_sha512(b"password", b"salt", 1, &mut out512_1).is_ok()
        && Convert::to_hex_string_lower(&out512_1)
            == "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"
        && Pbkdf2::pbkdf2_hmac_sha512(b"password", b"salt", 4096, &mut out512_4096).is_ok()
        && Convert::to_hex_string_lower(&out512_4096) == "d197b1b33db0143e018b12f3d1d1479e6cdebdcc";

    let mut out384 = [0u8; 60];
    let sha384_ok = Pbkdf2::pbkdf2_hmac_sha384(b"pw", b"sa", 2, &mut out384).is_ok();
    let u1_384 = HmacSha384::mac(b"pw", b"sa\x00\x00\x00\x01");
    let u2_384 = HmacSha384::mac(b"pw", &u1_384);
    let expected_b1: Vec<u8> = u1_384
        .iter()
        .zip(u2_384.iter())
        .map(|(&a, &b)| a ^ b)
        .collect();

    // 異常系: iterations == 0 (ゼロ化), 空出力
    let mut zero_buf = [0xAAu8; 32];
    let err_iter = Pbkdf2::pbkdf2_hmac_sha256(b"p", b"s", 0, &mut zero_buf)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidParameter)
        && zero_buf.iter().all(|&b| b == 0);
    let err_empty = Pbkdf2::pbkdf2_hmac_sha256(b"p", b"s", 1, &mut [])
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidOutputLength);

    check(
        sha1_ok
            && sha256_ok
            && sha512_ok
            && sha384_ok
            && out384[..48] == expected_b1[..]
            && err_iter
            && err_empty,
        "System::Security::Cryptography::Pbkdf2 (RFC 6070/7914・SHA512/384・異常系)",
    );
}

pub fn run() {
    test_hmac_vectors_and_verify();
    test_hkdf_vectors_and_limits();
    test_pbkdf2_vectors_and_errors();
}
