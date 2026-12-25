use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use dotrs::System::Convert;
use dotrs::System::Security::Cryptography::{
    CryptoErrorKind, PqcPreHashAlgorithm, SlhDsa, SlhDsaAlgorithm,
};

fn hex_bytes(hex: &str) -> Vec<u8> {
    match Convert::from_hex(hex) {
        Ok(v) => v,
        Err(_) => Vec::new(),
    }
}

fn concat_hex3(a: &str, b: &str, c: &str) -> Vec<u8> {
    let mut out = hex_bytes(a);
    out.extend_from_slice(&hex_bytes(b));
    out.extend_from_slice(&hex_bytes(c));
    out
}

fn test_slhdsa_all_12_metadata_and_spki() {
    let expected: [(SlhDsaAlgorithm, &str, &str, usize, usize, usize); 12] = [
        (
            SlhDsaAlgorithm::SlhDsaSha2_128s,
            "SLH-DSA-SHA2-128s",
            "2.16.840.1.101.3.4.3.20",
            32,
            64,
            7856,
        ),
        (
            SlhDsaAlgorithm::SlhDsaSha2_128f,
            "SLH-DSA-SHA2-128f",
            "2.16.840.1.101.3.4.3.21",
            32,
            64,
            17088,
        ),
        (
            SlhDsaAlgorithm::SlhDsaSha2_192s,
            "SLH-DSA-SHA2-192s",
            "2.16.840.1.101.3.4.3.22",
            48,
            96,
            16224,
        ),
        (
            SlhDsaAlgorithm::SlhDsaSha2_192f,
            "SLH-DSA-SHA2-192f",
            "2.16.840.1.101.3.4.3.23",
            48,
            96,
            35664,
        ),
        (
            SlhDsaAlgorithm::SlhDsaSha2_256s,
            "SLH-DSA-SHA2-256s",
            "2.16.840.1.101.3.4.3.24",
            64,
            128,
            29792,
        ),
        (
            SlhDsaAlgorithm::SlhDsaSha2_256f,
            "SLH-DSA-SHA2-256f",
            "2.16.840.1.101.3.4.3.25",
            64,
            128,
            49856,
        ),
        (
            SlhDsaAlgorithm::SlhDsaShake128s,
            "SLH-DSA-SHAKE-128s",
            "2.16.840.1.101.3.4.3.26",
            32,
            64,
            7856,
        ),
        (
            SlhDsaAlgorithm::SlhDsaShake128f,
            "SLH-DSA-SHAKE-128f",
            "2.16.840.1.101.3.4.3.27",
            32,
            64,
            17088,
        ),
        (
            SlhDsaAlgorithm::SlhDsaShake192s,
            "SLH-DSA-SHAKE-192s",
            "2.16.840.1.101.3.4.3.28",
            48,
            96,
            16224,
        ),
        (
            SlhDsaAlgorithm::SlhDsaShake192f,
            "SLH-DSA-SHAKE-192f",
            "2.16.840.1.101.3.4.3.29",
            48,
            96,
            35664,
        ),
        (
            SlhDsaAlgorithm::SlhDsaShake256s,
            "SLH-DSA-SHAKE-256s",
            "2.16.840.1.101.3.4.3.30",
            64,
            128,
            29792,
        ),
        (
            SlhDsaAlgorithm::SlhDsaShake256f,
            "SLH-DSA-SHAKE-256f",
            "2.16.840.1.101.3.4.3.31",
            64,
            128,
            49856,
        ),
    ];

    let mut all_ok = true;
    for (alg, name, oid, pk_len, sk_len, sig_len) in expected {
        if alg.name() != name
            || alg.oid_str() != oid
            || alg.public_key_size_in_bytes() != pk_len
            || alg.secret_key_size_in_bytes() != sk_len
            || alg.signature_size_in_bytes() != sig_len
        {
            all_ok = false;
            continue;
        }
        let dummy_pk = vec![0x5Au8; pk_len];
        let Ok(key) = SlhDsa::import_public_key(alg, &dummy_pk) else {
            all_ok = false;
            continue;
        };
        let spki_der = key.to_spki_der();
        let spki_pem = key.to_spki_pem();
        let re_ok = SlhDsa::from_spki_der(&spki_der)
            .is_ok_and(|k| k.algorithm() == alg && k.export_public_key() == dummy_pk)
            && SlhDsa::from_spki_pem(&spki_pem).is_ok_and(|k| k.algorithm() == alg);
        if !re_ok {
            all_ok = false;
        }
    }
    crate::assert_true(
        all_ok,
        "SlhDsa 全 12 セット名称・OID・サイズ・SPKI DER/PEM 往復",
    );
}

fn test_slhdsa_acvp_and_rfc9909_kats() {
    // NIST ACVP tcId 21: SLH-DSA-SHA2-128f (Cat 1)
    let seed_128f = concat_hex3(
        "E5A7E79DC46B94BDE6CBFFC93ECAD53C",
        "2598A43798E5E2B37CE6554EE2E0B94A",
        "0FE9F62E3BFE273BA8E205BF8B4D8E24",
    );
    let pk_128f_exp = hex_bytes("0FE9F62E3BFE273BA8E205BF8B4D8E2487BDF348EE063567C9E4F05FBD7BD7A6");
    let ok_128f = SlhDsa::import_private_seed(SlhDsaAlgorithm::SlhDsaSha2_128f, &seed_128f)
        .is_ok_and(|k| k.export_public_key() == pk_128f_exp);
    crate::assert_true(ok_128f, "SlhDsaSha2_128f NIST ACVP KeyGen KAT (tcId 21)");

    // NIST ACVP tcId 61: SLH-DSA-SHA2-192f (Cat 3 SHA-256/SHA-512 混在)
    let seed_192f = concat_hex3(
        "B27AE7A63B7A295414C67ED07A71DE294CA8B787AB3E7296",
        "FAEF2A73B959DDD85927461B7D55139CDB371FB2392BED80",
        "0DF84829BDDE95A709996F8C9A2A8CF7AF25B8380426CF4A",
    );
    let pk_192f_exp = hex_bytes(
        "0DF84829BDDE95A709996F8C9A2A8CF7AF25B8380426CF4A292B3C5F632B9AF915571CBB3C53CC0CE904336242234715",
    );
    let ok_192f = SlhDsa::import_private_seed(SlhDsaAlgorithm::SlhDsaSha2_192f, &seed_192f)
        .is_ok_and(|k| k.export_public_key() == pk_192f_exp);
    crate::assert_true(ok_192f, "SlhDsaSha2_192f NIST ACVP KeyGen KAT (tcId 61)");

    // NIST ACVP tcId 101: SLH-DSA-SHA2-256f (Cat 5 + h-h' = 64)
    let seed_256f = concat_hex3(
        "C4711BDE138615EA3FB84B813EEF63B512F375956FAC116688F9533128232564",
        "4BA9E6CD1B3EE36C195B76BD61BFAEE3A40D9FCE630ADB99A08306984C59B3F9",
        "B3D367C8B4DF405782060F5B302FE1074A715540A5A44EE0AF79A71CE176E7A0",
    );
    let pk_256f_exp = hex_bytes(
        "B3D367C8B4DF405782060F5B302FE1074A715540A5A44EE0AF79A71CE176E7A0768D3AE1DA73026E447A987DE208FF5561EB27100F23D72C9826D1BC8F33E971",
    );
    let ok_256f = SlhDsa::import_private_seed(SlhDsaAlgorithm::SlhDsaSha2_256f, &seed_256f)
        .is_ok_and(|k| k.export_public_key() == pk_256f_exp);
    crate::assert_true(ok_256f, "SlhDsaSha2_256f NIST ACVP KeyGen KAT (tcId 101)");

    // NIST ACVP tcId 31: SLH-DSA-SHAKE-128f
    let seed_shake_128f = concat_hex3(
        "F90D489F34B126B49FA16C118464C33A",
        "59BB92C38104A17EC8A779A284F1C881",
        "4DA13165D75C1AB54DE5EF827CD52E57",
    );
    let pk_shake_128f_exp =
        hex_bytes("4DA13165D75C1AB54DE5EF827CD52E57E638B304AFE165140D9FD0934B110563");
    let ok_shake_128f =
        SlhDsa::import_private_seed(SlhDsaAlgorithm::SlhDsaShake128f, &seed_shake_128f)
            .is_ok_and(|k| k.export_public_key() == pk_shake_128f_exp);
    crate::assert_true(
        ok_shake_128f,
        "SlhDsaShake128f NIST ACVP KeyGen KAT (tcId 31)",
    );

    // NIST ACVP tcId 1: SLH-DSA-SHA2-128s
    let seed_sha2_128s = concat_hex3(
        "1010A04FBDBBE331EF54E52B4E58BCB0",
        "0A7334AC5998AF386CD155D989D6246C",
        "50DB57E8F03F02B7C670E4611F07C8CF",
    );
    let pk_sha2_128s_exp =
        hex_bytes("50DB57E8F03F02B7C670E4611F07C8CF3C91E93CD3E8586312337465D64B2056");
    let ok_sha2_128s =
        SlhDsa::import_private_seed(SlhDsaAlgorithm::SlhDsaSha2_128s, &seed_sha2_128s)
            .is_ok_and(|k| k.export_public_key() == pk_sha2_128s_exp);
    crate::assert_true(
        ok_sha2_128s,
        "SlhDsaSha2_128s NIST ACVP KeyGen KAT (tcId 1)",
    );

    // IETF RFC 9909 公式 PKCS#8 PEM ベクタ (SLH-DSA-SHA2-128s, small 系決定論検証込み)
    let rfc9909_pem = "-----BEGIN PRIVATE KEY-----\n\
MFICAQAwCwYJYIZIAWUDBAMUBECiJjvKRYYINlIxYASVI9YhZ3+tkNUetgZ6Mn4N\n\
HmSlASuBCex3fKpOHwJMz8+Ul9mRgFCSgPQlavKwevgCibSU\n\
-----END PRIVATE KEY-----\n";
    let Ok(key_128s) = SlhDsa::from_pkcs8_pem(rfc9909_pem) else {
        crate::assert_true(false, "SlhDsaSha2_128s RFC 9909 PKCS#8 PEM インポート");
        return;
    };
    let re_pem_ok = key_128s
        .to_pkcs8_pem()
        .is_ok_and(|p| p.as_str() == rfc9909_pem);
    let msg = b"rfc9909-128s-smoke";
    let sig_ok = key_128s
        .sign_deterministic(msg, b"ctx", None)
        .is_ok_and(|s| {
            s.len() == 7856 && key_128s.verify_data_with_context(msg, &s, b"ctx") == Ok(true)
        });
    crate::assert_true(
        key_128s.algorithm() == SlhDsaAlgorithm::SlhDsaSha2_128s && re_pem_ok && sig_ok,
        "SlhDsaSha2_128s RFC 9909 PKCS#8 PEM 往復・512 葉ルート一致・決定論署名検証",
    );
}

fn test_slhdsa_fast_variants_sign_verify() {
    let fast_algs = [
        SlhDsaAlgorithm::SlhDsaSha2_128f,
        SlhDsaAlgorithm::SlhDsaSha2_192f,
        SlhDsaAlgorithm::SlhDsaSha2_256f,
        SlhDsaAlgorithm::SlhDsaShake128f,
        SlhDsaAlgorithm::SlhDsaShake192f,
        SlhDsaAlgorithm::SlhDsaShake256f,
    ];
    let msg = b"dotrs-slhdsa-fast-payload";
    let ctx = b"slh-ctx";
    let ctx256 = vec![0x11u8; 256];

    for alg in fast_algs {
        let Ok(key) = SlhDsa::generate_key(alg) else {
            crate::assert_true(false, "SlhDsa fast 鍵生成");
            return;
        };
        let Ok(sk) = key.export_secret_key() else {
            crate::assert_true(false, "SlhDsa fast sk エクスポート");
            return;
        };
        let Ok(seed) = key.export_private_seed() else {
            crate::assert_true(false, "SlhDsa fast seed エクスポート");
            return;
        };

        // 破損 PK.root 秘密鍵拒否
        let mut bad_sk = sk.to_vec();
        let last = bad_sk.len().saturating_sub(1);
        if let Some(s) = bad_sk.get_mut(last) {
            *s ^= 0x01;
        }
        let bad_sk_err = SlhDsa::import_secret_key(alg, &bad_sk)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey);

        // 決定論署名 (opt_rand = None -> PK.seed) / Hedged / PreHash
        let Ok(sig_det1) = key.sign_deterministic(msg, ctx, None) else {
            crate::assert_true(false, "SlhDsa fast 決定論署名 1");
            return;
        };
        let Ok(sig_det2) = key.sign_deterministic(msg, ctx, None) else {
            crate::assert_true(false, "SlhDsa fast 決定論署名 2");
            return;
        };
        let Ok(sig_hedged) = key.sign_data(msg) else {
            crate::assert_true(false, "SlhDsa fast Hedged 署名");
            return;
        };
        let digest = PqcPreHashAlgorithm::Sha256.hash_message(msg);
        let ph_ok = key
            .sign_pre_hash(&digest, PqcPreHashAlgorithm::Sha256, ctx)
            .is_ok_and(|s| {
                key.verify_pre_hash(&digest, &s, PqcPreHashAlgorithm::Sha256, ctx) == Ok(true)
            });

        let mut tampered = sig_det1.clone();
        if let Some(s) = tampered.get_mut(0) {
            *s ^= 0x01;
        }
        let p8_ok = key
            .to_pkcs8_pem()
            .is_ok_and(|p| SlhDsa::from_pem(&p).is_ok_and(|k| k.has_private_key()));
        let ctx_err = key
            .sign_data_with_context(msg, &ctx256)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidParameter);

        let name = format!("SlhDsa ({alg}) 決定論・Hedged・PreHash・改ざん/破損鍵拒否・PKCS#8");
        crate::assert_true(
            seed.len() == alg.private_seed_size_in_bytes()
                && sig_det1 == sig_det2
                && key.verify_data_with_context(msg, &sig_det1, ctx) == Ok(true)
                && key.verify_data_with_context(msg, &sig_det1, b"wrong") == Ok(false)
                && key.verify_data(msg, &sig_hedged) == Ok(true)
                && key.verify_data_with_context(msg, &tampered, ctx) == Ok(false)
                && bad_sk_err
                && ph_ok
                && p8_ok
                && ctx_err,
            &name,
        );
    }
}

pub(crate) fn run() {
    test_slhdsa_all_12_metadata_and_spki();
    test_slhdsa_acvp_and_rfc9909_kats();
    test_slhdsa_fast_variants_sign_verify();
}
