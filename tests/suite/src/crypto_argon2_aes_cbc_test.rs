use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Console;
use dotrs::System::Convert;
use dotrs::System::Security::Cryptography::{
    AesCbc, Argon2Params, Argon2Quota, Argon2id, CryptoErrorKind,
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

fn decode_hex_arr<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let v = Convert::from_hex(hex).ok()?;
    <[u8; N]>::try_from(v.as_slice()).ok()
}

fn make_pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let v = i
                .wrapping_mul(31)
                .wrapping_add((seed as usize).wrapping_mul(17));
            (v & 0xFF) as u8
        })
        .collect()
}

fn test_argon2id_rfc9106_and_edge_cases() {
    // RFC 9106 §5.3 Argon2id 公式テストベクタ
    let password = [0x01u8; 32];
    let salt = [0x02u8; 16];
    let secret = [0x03u8; 8];
    let ad = [0x04u8; 12];

    let params = match Argon2Params::create(32, 3, 4, 32) {
        Ok(p) => p.with_secret(&secret).with_associated_data(&ad),
        Err(_) => {
            check(false, "Argon2Params::create RFC 9106");
            return;
        }
    };
    let tag_ok = match Argon2id::derive_key(&password, &salt, &params) {
        Ok(tag) => {
            hex_lower(tag.as_slice())
                == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        }
        Err(_) => false,
    };

    // 32B ソルトでの導出成功と決定論一致確認
    let salt32 = [0x02u8; 32];
    let salt32_ok = match (
        Argon2id::derive_key(&password, &salt32, &params),
        Argon2id::derive_key(&password, &salt32, &params),
    ) {
        (Ok(t1), Ok(t2)) => t1.len() == 32 && t1.as_slice() == t2.as_slice(),
        _ => false,
    };

    // 4p 非倍数メモリ（m=35, p=4 -> m'=32）と 64B 超タグ（H'^X 複数段）
    let mut long_tag = [0u8; 96];
    let long_ok = Argon2Params::create(35, 1, 4, 96).is_ok_and(|p| {
        Argon2id::derive_key_into(b"pw-long", b"salt-1234", &p, &mut long_tag).is_ok()
            && long_tag.iter().any(|&b| b != 0)
    });

    // パラメータ異常系・Debug REDACTED・OWASP プリセット
    let invalid_params = Argon2Params::create(0, 1, 1, 32).is_err()
        && Argon2Params::create(7, 1, 1, 32).is_err()
        && Argon2Params::create(16, 0, 1, 32).is_err()
        && Argon2Params::create(16, 1, 0, 32).is_err()
        && Argon2Params::create(16, 1, 1, 3).is_err()
        && Argon2Params::owasp_recommended().m_cost_kib() == 19_456
        && Argon2Params::owasp_recommended().t_cost() == 2
        && Argon2Params::owasp_recommended().p_cost() == 1
        && Argon2Params::rfc9106_second_recommended().m_cost_kib() == 65_536
        && format!("{params:?}").contains("[REDACTED]");

    // ソルト 8B 未満拒否 & Argon2Quota ヒープ確保前遮断
    let short_salt_err = Argon2id::derive_key(b"pw", b"1234567", &params)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidParameter);
    let huge_params = Argon2Params::create(1_048_576, 1, 1, 32);
    let quota_mem_err = huge_params.is_ok_and(|p| {
        Argon2id::derive_key(b"pw", b"12345678", &p)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidParameter)
    });
    let tight_quota = Argon2Quota::new()
        .with_max_memory_kib(16)
        .with_max_time_cost(2)
        .with_max_parallelism(2)
        .with_max_output_len(16);
    let quota_custom_err = Argon2id::derive_key_with_quota(&password, &salt, &params, &tight_quota)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidParameter);
    let quota_out_err = Argon2Params::create(16, 1, 1, 64).is_ok_and(|p| {
        Argon2id::derive_key_with_quota(b"pw", b"12345678", &p, &tight_quota)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidOutputLength)
    });

    let all_ok = tag_ok
        && salt32_ok
        && long_ok
        && invalid_params
        && short_salt_err
        && quota_mem_err
        && quota_custom_err
        && quota_out_err;
    check(
        all_ok,
        "System::Security::Cryptography::Argon2id (RFC 9106 §5.3・H'長出力・Argon2Quota事前遮断)",
    );
}

fn test_argon2id_phc_roundtrip_and_strict_reject() {
    let params = match Argon2Params::create(32, 2, 1, 32) {
        Ok(p) => p,
        Err(_) => {
            check(false, "Argon2Params::create PHC");
            return;
        }
    };
    let salt = b"0123456789abcdef";
    let phc_explicit = match Argon2id::hash_password_phc_with_salt(b"correct-horse", salt, &params)
    {
        Ok(s) => s,
        Err(_) => {
            check(false, "hash_password_phc_with_salt");
            return;
        }
    };

    let prefix_ok = phc_explicit.starts_with("$argon2id$v=19$m=32,t=2,p=1$");
    let no_pad_ok = phc_explicit.split('$').count() == 6
        && phc_explicit
            .split('$')
            .skip(4)
            .all(|part| !part.is_empty() && !part.contains('='));
    let match_ok = Argon2id::verify_phc(b"correct-horse", &phc_explicit) == Ok(true);
    let mismatch_ok = Argon2id::verify_phc(b"wrong-horse", &phc_explicit) == Ok(false);

    // CSPRNG 16B 自動ソルト往復
    let phc_rand = Argon2id::hash_password_phc(b"dotrs-v1.3", &params).ok();
    let rand_ok = phc_rand.as_deref().is_some_and(|p| {
        p.starts_with("$argon2id$v=19$m=32,t=2,p=1$")
            && Argon2id::verify_phc(b"dotrs-v1.3", p) == Ok(true)
            && Argon2id::verify_phc(b"other", p) == Ok(false)
    });

    // 厳格拒否: パディング '=' 付き、非正規 Base64 パディングビット、未対応アルゴリズム/バージョン、クォータ超過
    let padded_salt_phc = "$argon2id$v=19$m=32,t=1,p=1$MDEyMzQ1Njc4OWFiY2Rl==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let non_canon_b64_phc = "$argon2id$v=19$m=32,t=1,p=1$MDEyMzQ1Njc4OUFCQ0RF$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB";
    let wrong_alg_phc = "$argon2i$v=19$m=32,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let wrong_ver_phc = "$argon2id$v=16$m=32,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let leading_zero_phc = "$argon2id$v=19$m=032,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let over_quota_phc = "$argon2id$v=19$m=524288,t=1,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let bad_len_b64_phc = "$argon2id$v=19$m=32,t=1,p=1$MDEyMzQ1Njc4OQ$AAAAA";

    let strict_reject_ok = Argon2id::verify_phc(b"pw", padded_salt_phc).is_err()
        && Argon2id::verify_phc(b"pw", non_canon_b64_phc).is_err()
        && Argon2id::verify_phc(b"pw", wrong_alg_phc)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::UnsupportedAlgorithm)
        && Argon2id::verify_phc(b"pw", wrong_ver_phc)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::UnsupportedAlgorithm)
        && Argon2id::verify_phc(b"pw", leading_zero_phc).is_err()
        && Argon2id::verify_phc(b"pw", over_quota_phc).is_err()
        && Argon2id::verify_phc(b"pw", bad_len_b64_phc).is_err()
        && Argon2id::verify_phc(b"pw", "invalid-phc").is_err();

    check(
        prefix_ok && no_pad_ok && match_ok && mismatch_ok && rand_ok && strict_reject_ok,
        "System::Security::Cryptography::Argon2id PHC (往復・不一致Ok(false)・非正規Base64/Quota拒否)",
    );
}

fn test_aes_cbc_fips197_and_sp800_38a() {
    // FIPS 197 Appendix C.2 AES-192 単一ブロック順逆
    let Some(k192_c2) = decode_hex_arr::<24>("000102030405060708090a0b0c0d0e0f1011121314151617")
    else {
        check(false, "FIPS 197 C.2 key decode");
        return;
    };
    let Some(pt_c2) = decode_hex_arr::<16>("00112233445566778899aabbccddeeff") else {
        check(false, "FIPS 197 C.2 pt decode");
        return;
    };
    let c192 = AesCbc::new_192(&k192_c2);
    let mut block_c2 = pt_c2;
    c192.encrypt_block(&mut block_c2);
    let enc_c2_ok = hex_lower(&block_c2) == "dda97ca4864cdfe06eaf70a0ec0d7191";
    c192.decrypt_block(&mut block_c2);
    let dec_c2_ok = block_c2 == pt_c2;

    // NIST SP 800-38A Appendix F.2.1 / F.2.3 / F.2.5
    let Some(iv) = decode_hex_arr::<16>("000102030405060708090a0b0c0d0e0f") else {
        check(false, "SP 800-38A IV decode");
        return;
    };
    let Ok(pt64) = Convert::from_hex(
        "6bc1bee22e409f96e93d7e117393172a\
         ae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52ef\
         f69f2445df4f9b17ad2b417be66c3710",
    ) else {
        check(false, "SP 800-38A pt decode");
        return;
    };

    let Some(k128) = decode_hex_arr::<16>("2b7e151628aed2a6abf7158809cf4f3c") else {
        check(false, "AES-128 key decode");
        return;
    };
    let Some(k192) = decode_hex_arr::<24>("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b")
    else {
        check(false, "AES-192 key decode");
        return;
    };
    let Some(k256) =
        decode_hex_arr::<32>("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    else {
        check(false, "AES-256 key decode");
        return;
    };

    let exp128 = "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7";
    let exp192 = "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd";
    let exp256 = "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b";

    let ct128 = AesCbc::encrypt_cbc_no_padding(&k128, &iv, &pt64).ok();
    let ct192 = AesCbc::encrypt_cbc_no_padding(&k192, &iv, &pt64).ok();
    let ct256 = AesCbc::encrypt_cbc_no_padding(&k256, &iv, &pt64).ok();

    let v128_ok = ct128.as_deref().is_some_and(|c| hex_lower(c) == exp128)
        && ct128.as_deref().is_some_and(|c| {
            AesCbc::decrypt_cbc_no_padding(&k128, &iv, c)
                .ok()
                .as_deref()
                == Some(pt64.as_slice())
        });
    let v192_ok = ct192.as_deref().is_some_and(|c| hex_lower(c) == exp192)
        && ct192.as_deref().is_some_and(|c| {
            AesCbc::decrypt_cbc_no_padding(&k192, &iv, c)
                .ok()
                .as_deref()
                == Some(pt64.as_slice())
        });
    let v256_ok = ct256.as_deref().is_some_and(|c| hex_lower(c) == exp256)
        && ct256.as_deref().is_some_and(|c| {
            AesCbc::decrypt_cbc_no_padding(&k256, &iv, c)
                .ok()
                .as_deref()
                == Some(pt64.as_slice())
        });

    check(
        enc_c2_ok && dec_c2_ok && v128_ok && v192_ok && v256_ok,
        "System::Security::Cryptography::AesCbc (FIPS 197 AES-192 & SP 800-38A F.2 128/192/256)",
    );
}

fn test_aes_cbc_padding_and_errors() {
    let key128 = [0x11u8; 16];
    let key192 = [0x22u8; 24];
    let key256 = [0x33u8; 32];
    let iv = [0x44u8; 16];

    let mut roundtrip_ok = true;
    for &(key, expected_ks) in &[
        (key128.as_slice(), 16usize),
        (key192.as_slice(), 24usize),
        (key256.as_slice(), 32usize),
    ] {
        let Ok(cbc) = AesCbc::create(key) else {
            check(false, "AesCbc::create");
            return;
        };
        roundtrip_ok &= cbc.key_size() == expected_ks;
        for &len in &[0usize, 1, 15, 16, 17, 31, 32, 48, 257] {
            let pt = make_pattern(len, len as u8);
            let ct = cbc.encrypt(&iv, &pt).ok();
            let dec = ct.as_deref().and_then(|c| cbc.decrypt(&iv, c).ok());
            roundtrip_ok &= dec.as_deref() == Some(pt.as_slice());
        }
        for &len in &[0usize, 16, 32, 64] {
            let pt = make_pattern(len, 0x90u8.wrapping_add(len as u8));
            let ct = cbc.encrypt_no_padding(&iv, &pt).ok();
            let dec = ct
                .as_deref()
                .and_then(|c| cbc.decrypt_no_padding(&iv, c).ok());
            roundtrip_ok &= dec.as_deref() == Some(pt.as_slice());
        }
    }

    // 破損 PKCS#7 パディング全パターン拒否（constant_time_unpad）
    let cbc = AesCbc::new_256(&key256);
    let mut pad_reject_ok = true;
    let bad_blocks: [&[u8]; 6] = [
        &[0x00u8; 16],
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11],
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF],
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x02],
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03, 0x04, 0x04, 0x04],
        &[
            0, 0, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F,
            0x0F,
        ],
    ];
    for &raw_block in &bad_blocks {
        if let Ok(forged_ct) = cbc.encrypt_no_padding(&iv, raw_block) {
            pad_reject_ok &= cbc.decrypt_pkcs7(&iv, &forged_ct).is_err();
        } else {
            pad_reject_ok = false;
        }
    }

    // 異常系: 不正鍵長・不正 IV 長・非 16B 倍数・空 PKCS#7 暗号文・generate_iv・Debug REDACTED
    let err_ok = AesCbc::from_key_slice(&[]).err().map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidKeyLength)
        && AesCbc::from_key_slice(&[0u8; 15]).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength)
        && AesCbc::from_key_slice(&[0u8; 20]).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength)
        && AesCbc::from_key_slice(&[0u8; 33]).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength)
        && cbc.encrypt(&[0u8; 15], b"a").err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidNonceLength)
        && cbc.decrypt(&[0u8; 17], &[0u8; 16]).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidNonceLength)
        && cbc.decrypt_pkcs7(&iv, &[]).is_err()
        && cbc.decrypt_pkcs7(&iv, &[0u8; 15]).is_err()
        && cbc.encrypt_no_padding(&iv, b"1").is_err()
        && cbc.decrypt_no_padding(&iv, &[0u8; 17]).is_err()
        && AesCbc::generate_iv().is_ok_and(|g| g.len() == 16)
        && format!("{cbc:?}") == "AesCbc([REDACTED])";

    let mut scratch = vec![0u8; 32];
    let in_place_ok = cbc.encrypt_no_padding_in_place(&iv, &mut scratch).is_ok()
        && cbc.decrypt_no_padding_in_place(&iv, &mut scratch).is_ok()
        && scratch.iter().all(|&b| b == 0);

    check(
        roundtrip_ok && pad_reject_ok && err_ok && in_place_ok,
        "System::Security::Cryptography::AesCbc (PKCS#7定数時間解除・NoPadding・境界/異常系)",
    );
}

pub fn run() {
    test_argon2id_rfc9106_and_edge_cases();
    test_argon2id_phc_roundtrip_and_strict_reject();
    test_aes_cbc_fips197_and_sp800_38a();
    test_aes_cbc_padding_and_errors();
}
