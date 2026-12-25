use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Console;
use dotrs::System::Convert;
use dotrs::System::Numerics::BigInteger;
use dotrs::System::Security::Cryptography::{
    CryptoErrorKind, Rsa, RsaEncryptionPadding, RsaHashAlgorithm, RsaParameters,
    RsaSignaturePadding,
};

use crate::crypto_rsa_vectors::{
    RSA_2048_PKCS8_HEX, RSA_2048_SPKI_HEX, RSA_3072_PKCS8_HEX, RSA_3072_SPKI_HEX,
    RSA_4096_PKCS8_HEX, RSA_4096_SPKI_HEX, SIG_2048_PKCS1_SHA256_HEX,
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

fn hex_bytes(hex: &str) -> Vec<u8> {
    match Convert::from_hex(hex) {
        Ok(v) => v,
        Err(_) => Vec::new(),
    }
}

fn raw_mod_pow_fixed(
    base_be: &[u8],
    exp_be: &[u8],
    mod_be: &[u8],
    out_len: usize,
) -> Option<Vec<u8>> {
    let b = BigInteger::from_bytes_be(base_be, true);
    let e = BigInteger::from_bytes_be(exp_be, true);
    let n = BigInteger::from_bytes_be(mod_be, true);
    let res = BigInteger::mod_pow(&b, &e, &n).ok()?;
    let raw = res.to_bytes_be(true);
    if raw.len() > out_len {
        return None;
    }
    let mut out = vec![0u8; out_len];
    let offset = out_len.saturating_sub(raw.len());
    if let Some(dst) = out.get_mut(offset..) {
        dst.copy_from_slice(&raw);
    }
    Some(out)
}

fn raw_private_sign_em(rsa: &Rsa, em: &[u8]) -> Option<Vec<u8>> {
    let p = rsa.export_parameters(true).ok()?;
    let d = p.d.as_deref()?;
    raw_mod_pow_fixed(em, d, &p.modulus, rsa.modulus_byte_len())
}

fn raw_public_encrypt_em(rsa: &Rsa, em: &[u8]) -> Option<Vec<u8>> {
    let p = rsa.export_parameters(false).ok()?;
    raw_mod_pow_fixed(em, &p.exponent, &p.modulus, rsa.modulus_byte_len())
}

fn mgf1_sha256_xor(seed: &[u8], target: &mut [u8]) {
    let mut ctr: u32 = 0;
    for chunk in target.chunks_mut(32) {
        let mut buf = Vec::with_capacity(seed.len().saturating_add(4));
        buf.extend_from_slice(seed);
        buf.extend_from_slice(&ctr.to_be_bytes());
        let mask = RsaHashAlgorithm::Sha256.hash(&buf);
        for (d, &m) in chunk.iter_mut().zip(mask.iter()) {
            *d ^= m;
        }
        ctr = ctr.wrapping_add(1);
    }
}

fn test_live_generate_2048() {
    let Ok(rsa) = Rsa::generate(2048) else {
        check(false, "Rsa::generate(2048) ライブ鍵生成");
        return;
    };

    let msg = b"dotrs-rsa-live-generate-message";
    let sig_p1 = rsa.sign_data(msg, RsaHashAlgorithm::Sha256, RsaSignaturePadding::pkcs1());
    let sig_pss = rsa.sign_data(msg, RsaHashAlgorithm::Sha256, RsaSignaturePadding::pss());
    let ct_oaep = rsa.encrypt(msg, RsaEncryptionPadding::oaep_sha256());
    let ct_p1 = rsa.encrypt(msg, RsaEncryptionPadding::pkcs1());

    let p1_ok = sig_p1.as_ref().is_ok_and(|s| {
        rsa.verify_data(
            msg,
            s,
            RsaHashAlgorithm::Sha256,
            RsaSignaturePadding::pkcs1(),
        ) == Ok(true)
    });
    let pss_ok = sig_pss.as_ref().is_ok_and(|s| {
        rsa.verify_data(msg, s, RsaHashAlgorithm::Sha256, RsaSignaturePadding::pss()) == Ok(true)
    });
    let oaep_ok = ct_oaep.as_ref().is_ok_and(|c| {
        rsa.decrypt(c, RsaEncryptionPadding::oaep_sha256())
            .as_deref()
            == Ok(msg)
    });
    let enc_p1_ok = ct_p1
        .as_ref()
        .is_ok_and(|c| rsa.decrypt(c, RsaEncryptionPadding::pkcs1()).as_deref() == Ok(msg));

    let pkcs8_pem_ok = rsa.to_pkcs8_pem().is_ok_and(|pem| {
        Rsa::from_pem(&pem).is_ok_and(|re| re.key_size_bits() == 2048 && re.has_private_key())
    });
    let invalid_gen = Rsa::generate(1024).err().map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidKeyLength)
        && Rsa::generate(2052).err().map(|e| e.kind()) == Some(CryptoErrorKind::InvalidKeyLength);

    check(
        rsa.key_size_bits() == 2048
            && rsa.modulus_byte_len() == 256
            && rsa.has_private_key()
            && p1_ok
            && pss_ok
            && oaep_ok
            && enc_p1_ok
            && pkcs8_pem_ok
            && invalid_gen
            && format!("{rsa:?}").contains("2048"),
        "System::Security::Cryptography::Rsa::generate(2048) ライブ生成・署名検証・暗号化復号・PEM往復",
    );
}

fn test_key_formats_all_sizes() {
    let cases = [
        (2048usize, RSA_2048_PKCS8_HEX, RSA_2048_SPKI_HEX),
        (3072usize, RSA_3072_PKCS8_HEX, RSA_3072_SPKI_HEX),
        (4096usize, RSA_4096_PKCS8_HEX, RSA_4096_SPKI_HEX),
    ];
    let mut all_ok = true;
    for &(bits, pkcs8_hex, spki_hex) in &cases {
        let pkcs8_der = hex_bytes(pkcs8_hex);
        let spki_der = hex_bytes(spki_hex);
        let Ok(rsa) = Rsa::from_pkcs8_der(&pkcs8_der) else {
            all_ok = false;
            continue;
        };
        if rsa.key_size_bits() != bits || rsa.to_spki_der() != spki_der {
            all_ok = false;
            continue;
        }
        let Ok(re_pkcs8) = rsa.to_pkcs8_der() else {
            all_ok = false;
            continue;
        };
        if re_pkcs8.as_slice() != pkcs8_der.as_slice() {
            all_ok = false;
            continue;
        }
        let p1_pub_der = rsa.to_pkcs1_public_der();
        let p1_pub_pem = rsa.to_pkcs1_public_pem();
        let spki_pem = rsa.to_spki_pem();
        let (Ok(p1_priv_der), Ok(p1_priv_pem), Ok(p8_pem)) = (
            rsa.to_pkcs1_private_der(),
            rsa.to_pkcs1_private_pem(),
            rsa.to_pkcs8_pem(),
        ) else {
            all_ok = false;
            continue;
        };

        let round_ok = Rsa::from_pkcs1_public_der(&p1_pub_der).is_ok()
            && Rsa::from_pkcs1_public_pem(&p1_pub_pem).is_ok()
            && Rsa::from_spki_der(&spki_der).is_ok()
            && Rsa::from_spki_pem(&spki_pem).is_ok()
            && Rsa::from_pkcs1_private_der(&p1_priv_der).is_ok()
            && Rsa::from_pkcs1_private_pem(&p1_priv_pem).is_ok()
            && Rsa::from_pkcs8_pem(&p8_pem).is_ok()
            && Rsa::from_pem(&p1_pub_pem).is_ok_and(|k| !k.has_private_key())
            && Rsa::from_pem(&spki_pem).is_ok_and(|k| !k.has_private_key())
            && Rsa::from_pem(&p1_priv_pem).is_ok_and(|k| k.has_private_key())
            && Rsa::from_pem(&p8_pem).is_ok_and(|k| k.has_private_key());
        all_ok &= round_ok;
    }

    // 非正規 DER（末尾余剰バイト・短すぎるデータ・不正 PEM ラベル）拒否
    let mut trailing = hex_bytes(RSA_2048_SPKI_HEX);
    trailing.push(0x00);
    let bad_der_ok = Rsa::from_spki_der(&trailing).is_err()
        && Rsa::from_pkcs1_public_der(&[0x30, 0x00]).is_err()
        && Rsa::from_pem("-----BEGIN UNKNOWN KEY-----\nAAAA\n-----END UNKNOWN KEY-----\n").is_err()
        && Rsa::from_spki_pem(
            "-----BEGIN RSA PUBLIC KEY-----\nAAAA\n-----END RSA PUBLIC KEY-----\n",
        )
        .is_err()
        && Rsa::from_pem(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
        )
        .err()
        .map(|e| e.kind())
            == Some(CryptoErrorKind::UnsupportedAlgorithm);

    check(
        all_ok && bad_der_ok,
        "Rsa PKCS#1 / SPKI / PKCS#8 DER・PEM 4 形式往復と非正規入力拒否 (2048 / 3072 / 4096-bit)",
    );
}

fn test_signatures_and_dotnet_interop() {
    let Ok(rsa) = Rsa::from_pkcs8_der(&hex_bytes(RSA_2048_PKCS8_HEX)) else {
        check(false, "Rsa 2048 鍵読込");
        return;
    };
    let dotnet_sig = hex_bytes(SIG_2048_PKCS1_SHA256_HEX);
    let probe = b"dotrs-rsa-probe";
    let ours = rsa.sign_data(
        probe,
        RsaHashAlgorithm::Sha256,
        RsaSignaturePadding::pkcs1(),
    );
    let interop_ok = ours.as_deref() == Ok(dotnet_sig.as_slice())
        && rsa.verify_data(
            probe,
            &dotnet_sig,
            RsaHashAlgorithm::Sha256,
            RsaSignaturePadding::pkcs1(),
        ) == Ok(true);

    let mut tampered = dotnet_sig.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x01;
    }
    let tamper_rejected = rsa.verify_data(
        probe,
        &tampered,
        RsaHashAlgorithm::Sha256,
        RsaSignaturePadding::pkcs1(),
    ) == Ok(false);

    // 決定論 PSS（sign_pss_with_salt）一致確認
    let salt = [0xA7u8; 32];
    let pss_det1 = rsa.sign_pss_with_salt(probe, RsaHashAlgorithm::Sha256, &salt);
    let pss_det2 = rsa.sign_pss_with_salt(probe, RsaHashAlgorithm::Sha256, &salt);
    let pss_det_ok = pss_det1.is_ok()
        && pss_det1 == pss_det2
        && pss_det1.as_ref().is_ok_and(|s| {
            rsa.verify_data(
                probe,
                s,
                RsaHashAlgorithm::Sha256,
                RsaSignaturePadding::pss(),
            ) == Ok(true)
        });

    let algs = [
        RsaHashAlgorithm::Sha1,
        RsaHashAlgorithm::Sha256,
        RsaHashAlgorithm::Sha384,
        RsaHashAlgorithm::Sha512,
        RsaHashAlgorithm::Sha3_256,
        RsaHashAlgorithm::Sha3_384,
        RsaHashAlgorithm::Sha3_512,
    ];
    let mut algs_ok = true;
    for alg in algs {
        let p1 = rsa.sign_data(probe, alg, RsaSignaturePadding::pkcs1());
        let pss = rsa.sign_data(probe, alg, RsaSignaturePadding::pss());
        let pss_custom = rsa.sign_data(probe, alg, RsaSignaturePadding::pss_with_salt_len(16));
        let digest = alg.hash(probe);
        let p1_h = rsa.sign_hash(&digest, alg, RsaSignaturePadding::pkcs1());

        algs_ok &= p1.as_ref().is_ok_and(|s| {
            rsa.verify_data(probe, s, alg, RsaSignaturePadding::pkcs1()) == Ok(true)
        });
        algs_ok &= p1_h.as_ref().is_ok_and(|s| {
            rsa.verify_hash(&digest, s, alg, RsaSignaturePadding::pkcs1()) == Ok(true)
        });
        algs_ok &= pss
            .as_ref()
            .is_ok_and(|s| rsa.verify_data(probe, s, alg, RsaSignaturePadding::pss()) == Ok(true));
        algs_ok &= pss_custom.as_ref().is_ok_and(|s| {
            rsa.verify_data(probe, s, alg, RsaSignaturePadding::pss_with_salt_len(16)) == Ok(true)
                && rsa.verify_data(probe, s, alg, RsaSignaturePadding::pss()) == Ok(false)
        });
    }

    let bad_hash_len = rsa
        .verify_hash(
            &[0u8; 31],
            &dotnet_sig,
            RsaHashAlgorithm::Sha256,
            RsaSignaturePadding::pkcs1(),
        )
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidParameter);
    let sig_ge_n = rsa.verify_data(
        probe,
        &vec![0xFFu8; 256],
        RsaHashAlgorithm::Sha256,
        RsaSignaturePadding::pkcs1(),
    ) == Ok(false);

    check(
        interop_ok && tamper_rejected && pss_det_ok && algs_ok && bad_hash_len && sig_ge_n,
        "Rsa 署名・検証 (.NET 11 相互一致・決定論PSS・全7ハッシュ・異常系)",
    );
}

fn test_raw_block_security_checks() {
    let Ok(rsa) = Rsa::from_pkcs8_der(&hex_bytes(RSA_2048_PKCS8_HEX)) else {
        check(false, "Rsa 2048 鍵読込");
        return;
    };
    let probe = b"dotrs-rsa-probe";
    let d256 = RsaHashAlgorithm::Sha256.hash(probe);
    let d_sha3 = RsaHashAlgorithm::Sha3_256.hash(probe);

    // 1. PKCS#1 v1.5 署名の末尾ゴミ付加偽造拒否
    let sha256_prefix: &[u8] = &[
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    let mut bad_sig_em = vec![0xFFu8; 256];
    if let Some(b0) = bad_sig_em.get_mut(0) {
        *b0 = 0x00;
    }
    if let Some(b1) = bad_sig_em.get_mut(1) {
        *b1 = 0x01;
    }
    let t_len = sha256_prefix
        .len()
        .saturating_add(d256.len())
        .saturating_add(1);
    let t_start = 256usize.saturating_sub(t_len);
    if let Some(sep) = bad_sig_em.get_mut(t_start.saturating_sub(1)) {
        *sep = 0x00;
    }
    if let Some(dst) = bad_sig_em.get_mut(t_start..t_start.saturating_add(sha256_prefix.len())) {
        dst.copy_from_slice(sha256_prefix);
    }
    if let Some(dst) = bad_sig_em.get_mut(t_start.saturating_add(sha256_prefix.len())..255) {
        dst.copy_from_slice(&d256);
    }
    if let Some(last) = bad_sig_em.last_mut() {
        *last = 0xAA;
    }
    let trailing_garbage_rejected = raw_private_sign_em(&rsa, &bad_sig_em).is_some_and(|sig| {
        rsa.verify_data(
            probe,
            &sig,
            RsaHashAlgorithm::Sha256,
            RsaSignaturePadding::pkcs1(),
        ) == Ok(false)
    });

    // 2. SHA3-256 PKCS#1 v1.5 の明示 NULL (05 00) 付き相互運用検証受理
    let sha3_null_prefix: &[u8] = &[
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08,
        0x05, 0x00, 0x04, 0x20,
    ];
    let mut sha3_em = vec![0xFFu8; 256];
    if let Some(b0) = sha3_em.get_mut(0) {
        *b0 = 0x00;
    }
    if let Some(b1) = sha3_em.get_mut(1) {
        *b1 = 0x01;
    }
    let s3_len = sha3_null_prefix.len().saturating_add(d_sha3.len());
    let s3_start = 256usize.saturating_sub(s3_len);
    if let Some(sep) = sha3_em.get_mut(s3_start.saturating_sub(1)) {
        *sep = 0x00;
    }
    if let Some(dst) = sha3_em.get_mut(s3_start..s3_start.saturating_add(sha3_null_prefix.len())) {
        dst.copy_from_slice(sha3_null_prefix);
    }
    if let Some(dst) = sha3_em.get_mut(256usize.saturating_sub(d_sha3.len())..256) {
        dst.copy_from_slice(&d_sha3);
    }
    let sha3_null_accepted = raw_private_sign_em(&rsa, &sha3_em).is_some_and(|sig| {
        rsa.verify_data(
            probe,
            &sig,
            RsaHashAlgorithm::Sha3_256,
            RsaSignaturePadding::pkcs1(),
        ) == Ok(true)
    });

    // 3. PSS maskedDB[0] 最上位ビット非ゼロ拒否
    let mut bad_pss_em = vec![0x00u8; 256];
    if let Some(b0) = bad_pss_em.get_mut(0) {
        *b0 = 0x80;
    }
    if let Some(last) = bad_pss_em.last_mut() {
        *last = 0xBC;
    }
    let pss_msb_rejected = raw_private_sign_em(&rsa, &bad_pss_em).is_some_and(|sig| {
        rsa.verify_data(
            probe,
            &sig,
            RsaHashAlgorithm::Sha256,
            RsaSignaturePadding::pss(),
        ) == Ok(false)
    });

    // 4. OAEP 定数時間アンパッド異常系全種（Y != 0, lHash不一致, 0x01欠落, PS非ゼロ）
    let l_hash = RsaHashAlgorithm::Sha256.hash(b"");
    let make_oaep_em = |y: u8, lh_xor: u8, ps_byte: u8, sep: u8| -> Vec<u8> {
        let seed = [0x33u8; 32];
        let mut db = vec![0u8; 256 - 32 - 1];
        if let Some(dst) = db.get_mut(..32) {
            dst.copy_from_slice(&l_hash);
            if let Some(b) = dst.first_mut() {
                *b ^= lh_xor;
            }
        }
        if let Some(b) = db.get_mut(40) {
            *b = ps_byte;
        }
        if let Some(b) = db.get_mut(200) {
            *b = sep;
        }
        mgf1_sha256_xor(&seed, &mut db);
        let mut m_seed = seed.to_vec();
        mgf1_sha256_xor(&db, &mut m_seed);
        let mut em = vec![0u8; 256];
        if let Some(b0) = em.get_mut(0) {
            *b0 = y;
        }
        if let Some(dst) = em.get_mut(1..33) {
            dst.copy_from_slice(&m_seed);
        }
        if let Some(dst) = em.get_mut(33..256) {
            dst.copy_from_slice(&db);
        }
        em
    };
    let oaep_bad_all = [
        make_oaep_em(0x01, 0x00, 0x00, 0x01),
        make_oaep_em(0x00, 0x01, 0x00, 0x01),
        make_oaep_em(0x00, 0x00, 0x00, 0x00),
        make_oaep_em(0x00, 0x00, 0x02, 0x01),
    ]
    .iter()
    .all(|em| {
        raw_public_encrypt_em(&rsa, em).is_some_and(|ct| {
            rsa.decrypt(&ct, RsaEncryptionPadding::oaep_sha256())
                .err()
                .map(|e| e.kind())
                == Some(CryptoErrorKind::AuthenticationFailed)
        })
    });

    // 5. PKCS#1 v1.5 定数時間アンパッド異常系全種（先頭不正・種別0x01・PS<8B・0x00欠落）
    let mut p1_bad_b0 = vec![0x11u8; 256];
    if let Some(b) = p1_bad_b0.get_mut(0) {
        *b = 0x01;
    }
    if let Some(b) = p1_bad_b0.get_mut(1) {
        *b = 0x02;
    }
    if let Some(b) = p1_bad_b0.get_mut(12) {
        *b = 0x00;
    }

    let mut p1_bad_type = vec![0x11u8; 256];
    if let Some(b) = p1_bad_type.get_mut(0) {
        *b = 0x00;
    }
    if let Some(b) = p1_bad_type.get_mut(1) {
        *b = 0x01;
    }
    if let Some(b) = p1_bad_type.get_mut(12) {
        *b = 0x00;
    }

    let mut p1_short_ps = vec![0x11u8; 256];
    if let Some(b) = p1_short_ps.get_mut(0) {
        *b = 0x00;
    }
    if let Some(b) = p1_short_ps.get_mut(1) {
        *b = 0x02;
    }
    if let Some(b) = p1_short_ps.get_mut(9) {
        *b = 0x00;
    }

    let mut p1_no_sep = vec![0x11u8; 256];
    if let Some(b) = p1_no_sep.get_mut(0) {
        *b = 0x00;
    }
    if let Some(b) = p1_no_sep.get_mut(1) {
        *b = 0x02;
    }

    let pkcs1_bad_all = [p1_bad_b0, p1_bad_type, p1_short_ps, p1_no_sep]
        .iter()
        .all(|em| {
            raw_public_encrypt_em(&rsa, em).is_some_and(|ct| {
                rsa.decrypt(&ct, RsaEncryptionPadding::pkcs1())
                    .err()
                    .map(|e| e.kind())
                    == Some(CryptoErrorKind::AuthenticationFailed)
            })
        });

    check(
        trailing_garbage_rejected
            && sha3_null_accepted
            && pss_msb_rejected
            && oaep_bad_all
            && pkcs1_bad_all,
        "Rsa 生ブロック防御検証 (PKCS#1末尾ゴミ拒否・SHA3 NULL互換・PSS MSB・OAEP/PKCS#1異常系)",
    );
}

fn test_encryption_and_boundaries() {
    let Ok(rsa2048) = Rsa::from_pkcs8_der(&hex_bytes(RSA_2048_PKCS8_HEX)) else {
        check(false, "Rsa 2048 鍵読込");
        return;
    };
    let Ok(rsa4096) = Rsa::from_pkcs8_der(&hex_bytes(RSA_4096_PKCS8_HEX)) else {
        check(false, "Rsa 4096 鍵読込");
        return;
    };

    // 決定論 OAEP シード指定の一致確認
    let seed = [0x5Au8; 32];
    let det1 = rsa2048.encrypt_oaep_with_seed(b"det-msg", RsaHashAlgorithm::Sha256, b"lbl", &seed);
    let det2 = rsa2048.encrypt_oaep_with_seed(b"det-msg", RsaHashAlgorithm::Sha256, b"lbl", &seed);
    let det_ok = det1.is_ok()
        && det1 == det2
        && det1.as_ref().is_ok_and(|ct| {
            rsa2048
                .decrypt(
                    ct,
                    RsaEncryptionPadding::oaep_with_label(
                        RsaHashAlgorithm::Sha256,
                        b"lbl".to_vec(),
                    ),
                )
                .as_deref()
                == Ok(b"det-msg".as_slice())
        });

    let oaep_algs = [
        RsaHashAlgorithm::Sha1,
        RsaHashAlgorithm::Sha256,
        RsaHashAlgorithm::Sha384,
        RsaHashAlgorithm::Sha512,
        RsaHashAlgorithm::Sha3_256,
        RsaHashAlgorithm::Sha3_384,
        RsaHashAlgorithm::Sha3_512,
    ];
    let mut enc_ok = true;
    for alg in oaep_algs {
        let max_len = 256usize
            .saturating_sub(alg.output_size().saturating_mul(2))
            .saturating_sub(2);
        let max_pt = vec![0x42u8; max_len];
        let pad = RsaEncryptionPadding::oaep(alg);
        enc_ok &= rsa2048
            .encrypt(b"", pad.clone())
            .and_then(|ct| rsa2048.decrypt(&ct, pad.clone()))
            .as_deref()
            == Ok(b"".as_slice());
        enc_ok &= rsa2048
            .encrypt(&max_pt, pad.clone())
            .and_then(|ct| rsa2048.decrypt(&ct, pad.clone()))
            .as_deref()
            == Ok(max_pt.as_slice());
        enc_ok &= rsa2048
            .encrypt(&vec![0x42u8; max_len.saturating_add(1)], pad)
            .is_err();
    }

    let labeled =
        RsaEncryptionPadding::oaep_with_label(RsaHashAlgorithm::Sha256, b"ctx-a".to_vec());
    let wrong_label =
        RsaEncryptionPadding::oaep_with_label(RsaHashAlgorithm::Sha256, b"ctx-b".to_vec());
    let label_ok = rsa2048.encrypt(b"secret", labeled.clone()).is_ok_and(|ct| {
        rsa2048.decrypt(&ct, labeled).as_deref() == Ok(b"secret".as_slice())
            && rsa2048.decrypt(&ct, wrong_label).err().map(|e| e.kind())
                == Some(CryptoErrorKind::AuthenticationFailed)
    });

    let p1_max = vec![0x55u8; 256 - 11];
    let p1_ok = rsa2048
        .encrypt(&p1_max, RsaEncryptionPadding::pkcs1())
        .and_then(|ct| rsa2048.decrypt(&ct, RsaEncryptionPadding::pkcs1()))
        .as_deref()
        == Ok(p1_max.as_slice())
        && rsa2048
            .encrypt(&vec![0x55u8; 256 - 10], RsaEncryptionPadding::pkcs1())
            .is_err();

    let ct4096_ok = rsa4096
        .encrypt(b"rsa-4096-oaep-sha512", RsaEncryptionPadding::oaep_sha512())
        .and_then(|ct| rsa4096.decrypt(&ct, RsaEncryptionPadding::oaep_sha512()))
        .as_deref()
        == Ok(b"rsa-4096-oaep-sha512".as_slice());
    let bad_ct_ok = rsa2048
        .decrypt(&vec![0xFFu8; 256], RsaEncryptionPadding::oaep_sha256())
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::AuthenticationFailed)
        && rsa2048
            .decrypt(&[0u8; 10], RsaEncryptionPadding::pkcs1())
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::AuthenticationFailed);

    check(
        det_ok && enc_ok && label_ok && p1_ok && ct4096_ok && bad_ct_ok,
        "Rsa 暗号化・復号 (決定論OAEP・全7ハッシュ・ラベル・PKCS#1 v1.5・最大境界・4096-bit)",
    );
}

fn test_parameter_validation_and_d_only() {
    let Ok(rsa) = Rsa::from_pkcs8_der(&hex_bytes(RSA_2048_PKCS8_HEX)) else {
        check(false, "Rsa 2048 鍵読込");
        return;
    };
    let Ok(params) = rsa.export_parameters(true) else {
        check(false, "Rsa export_parameters");
        return;
    };

    let d_only = RsaParameters {
        modulus: params.modulus.clone(),
        exponent: params.exponent.clone(),
        d: params.d.clone(),
        p: None,
        q: None,
        dp: None,
        dq: None,
        inverse_q: None,
    };
    let d_only_ok = Rsa::from_parameters(&d_only).is_ok_and(|k| {
        k.encrypt(b"d-only", RsaEncryptionPadding::oaep_sha256())
            .and_then(|ct| k.decrypt(&ct, RsaEncryptionPadding::oaep_sha256()))
            .as_deref()
            == Ok(b"d-only".as_slice())
    });

    let mut bad_dp = params.clone();
    if let Some(ref mut v) = bad_dp.dp
        && let Some(b) = v.last_mut()
    {
        *b ^= 0x01;
    }
    let mut partial_crt = params.clone();
    partial_crt.inverse_q = None;

    let mut even_n = params.clone();
    even_n.d = None;
    even_n.p = None;
    even_n.q = None;
    even_n.dp = None;
    even_n.dq = None;
    even_n.inverse_q = None;
    if let Some(b) = even_n.modulus.last_mut() {
        *b &= !1;
    }

    let mut leading_zero_n = vec![0x00u8];
    leading_zero_n.extend_from_slice(&params.modulus);
    let lz_n_params = RsaParameters::from_public(leading_zero_n, params.exponent.clone());
    let lz_e_params =
        RsaParameters::from_public(params.modulus.clone(), vec![0x00, 0x01, 0x00, 0x01]);
    let bad_e = RsaParameters::from_public(params.modulus.clone(), vec![2]);
    let too_short = RsaParameters::from_public(vec![0xFFu8; 128], vec![1, 0, 1]);
    let too_long = RsaParameters::from_public(vec![0xFFu8; 513], vec![1, 0, 1]);

    let Ok(pub_only) = Rsa::from_spki_der(&hex_bytes(RSA_2048_SPKI_HEX)) else {
        check(false, "Rsa pub_only 読込");
        return;
    };
    let pub_reject = !pub_only.has_private_key()
        && pub_only.export_parameters(true).is_err()
        && pub_only
            .sign_data(b"x", RsaHashAlgorithm::Sha256, RsaSignaturePadding::pkcs1())
            .is_err()
        && pub_only
            .decrypt(&vec![0u8; 256], RsaEncryptionPadding::oaep_sha256())
            .is_err();

    check(
        d_only_ok
            && Rsa::from_parameters(&bad_dp).is_err()
            && Rsa::from_parameters(&partial_crt).is_err()
            && Rsa::from_parameters(&even_n).is_err()
            && Rsa::from_parameters(&lz_n_params).is_err()
            && Rsa::from_parameters(&lz_e_params).is_err()
            && Rsa::from_parameters(&bad_e).is_err()
            && Rsa::from_parameters(&too_short).is_err()
            && Rsa::from_parameters(&too_long).is_err()
            && pub_reject
            && format!("{params:?}").contains("modulus_len"),
        "Rsa パラメータ厳格検証 (d単独・CRT不整合・部分欠落・先頭ゼロ・偶数n・不正e・鍵長境界)",
    );
}

pub fn run() {
    test_live_generate_2048();
    test_key_formats_all_sizes();
    test_signatures_and_dotnet_interop();
    test_raw_block_security_checks();
    test_encryption_and_boundaries();
    test_parameter_validation_and_d_only();
}
