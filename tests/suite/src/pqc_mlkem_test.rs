use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use dotrs::System::Convert;
use dotrs::System::Security::Cryptography::{
    CryptoErrorKind, MLKem, MLKemAlgorithm, Sha3_256, fixed_time_eq,
};

fn hex_bytes(hex: &str) -> Vec<u8> {
    match Convert::from_hex(hex) {
        Ok(v) => v,
        Err(_) => Vec::new(),
    }
}

fn seq_bytes(start: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(start.wrapping_add(i as u8));
    }
    out
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
        return;
    }
    let be = len.to_be_bytes();
    let skip = be.iter().take_while(|&&b| b == 0).count();
    if let Some(minimal) = be.get(skip..) {
        out.push(0x80 | (minimal.len() as u8));
        out.extend_from_slice(minimal);
    }
}

fn build_spki_with_null_param(oid_body: &[u8], raw_pk: &[u8]) -> Vec<u8> {
    let mut alg = Vec::new();
    alg.push(0x06);
    push_der_len(&mut alg, oid_body.len());
    alg.extend_from_slice(oid_body);
    alg.push(0x05);
    alg.push(0x00);

    let mut body = Vec::new();
    body.push(0x30);
    push_der_len(&mut body, alg.len());
    body.extend_from_slice(&alg);
    body.push(0x03);
    push_der_len(&mut body, raw_pk.len().saturating_add(1));
    body.push(0x00);
    body.extend_from_slice(raw_pk);

    let mut top = Vec::new();
    top.push(0x30);
    push_der_len(&mut top, body.len());
    top.extend_from_slice(&body);
    top
}

fn test_mlkem_sizes_and_dotnet_kat() {
    let size_ok = MLKemAlgorithm::MLKem512.name() == "ML-KEM-512"
        && MLKemAlgorithm::MLKem512.encapsulation_key_size_in_bytes() == 800
        && MLKemAlgorithm::MLKem512.decapsulation_key_size_in_bytes() == 1632
        && MLKemAlgorithm::MLKem512.ciphertext_size_in_bytes() == 768
        && MLKemAlgorithm::MLKem512.shared_secret_size_in_bytes() == 32
        && MLKemAlgorithm::MLKem512.private_seed_size_in_bytes() == 64
        && MLKemAlgorithm::MLKem768.encapsulation_key_size_in_bytes() == 1184
        && MLKemAlgorithm::MLKem768.decapsulation_key_size_in_bytes() == 2400
        && MLKemAlgorithm::MLKem768.ciphertext_size_in_bytes() == 1088
        && MLKemAlgorithm::MLKem1024.encapsulation_key_size_in_bytes() == 1568
        && MLKemAlgorithm::MLKem1024.decapsulation_key_size_in_bytes() == 3168
        && MLKemAlgorithm::MLKem1024.ciphertext_size_in_bytes() == 1568;
    crate::assert_true(size_ok, "MLKemAlgorithm 全 3 セット名称・サイズ定数");

    // .NET 11.0.1 実測 KAT: ML-KEM-512, seed = [1..=64]
    let seed64 = seq_bytes(1, 64);
    let expected_ek_head =
        hex_bytes("91AB1051A3CB98E66D481B6A48603A9266694846BFF31B283111860278AFA9DB");
    let expected_ek_tail = hex_bytes("A009D8D2A84E02BC566A363EFF4A4475");
    let expected_h_ek =
        hex_bytes("3329395D74E475730F9D0B434E66847A599C5EACF3414D87829D531DC0557F57");
    let expected_p8_seed_head = hex_bytes(
        "3054020100300B0609608648016503040401044280400102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F40",
    );
    let expected_p8_exp_head =
        hex_bytes("30820678020100300B06096086480165030404010482066404820660");
    let expected_spki_head = hex_bytes("30820332300B0609608648016503040401038203210091AB1051A3CB");

    let Ok(kem) = MLKem::import_private_seed(MLKemAlgorithm::MLKem512, &seed64) else {
        crate::assert_true(false, "MLKem512 .NET 11 KAT import_private_seed");
        return;
    };
    let ek = kem.export_encapsulation_key();
    let h_ek = Sha3_256::hash(&ek);
    let Ok(dk) = kem.export_decapsulation_key() else {
        crate::assert_true(false, "MLKem512 export_decapsulation_key");
        return;
    };
    let Ok(kem_exp) = MLKem::import_decapsulation_key(MLKemAlgorithm::MLKem512, &dk) else {
        crate::assert_true(false, "MLKem512 import_decapsulation_key");
        return;
    };
    let Ok(p8_seed) = kem.to_pkcs8_der() else {
        crate::assert_true(false, "MLKem512 to_pkcs8_der(seed)");
        return;
    };
    let Ok(p8_exp) = kem_exp.to_pkcs8_der() else {
        crate::assert_true(false, "MLKem512 to_pkcs8_der(expanded)");
        return;
    };
    let spki = kem.to_spki_der();

    let kat_ok = ek.get(..32) == Some(expected_ek_head.as_slice())
        && ek.get(ek.len().saturating_sub(16)..) == Some(expected_ek_tail.as_slice())
        && h_ek.as_slice() == expected_h_ek.as_slice()
        && p8_seed.as_slice() == expected_p8_seed_head.as_slice()
        && p8_exp.len() == 1660
        && p8_exp.get(..28) == Some(expected_p8_exp_head.as_slice())
        && spki.len() == 822
        && spki.get(..28) == Some(expected_spki_head.as_slice())
        && kem_exp.export_private_seed().err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey);
    crate::assert_true(
        kat_ok,
        "MLKem512 .NET 11 実機一致 KAT (ek / H(ek) / PKCS#8 seed・exp / SPKI)",
    );

    // .NET 11.0.1 実機 Encapsulate 出力暗号文の相互復号検証
    let dn_ct = hex_bytes(
        "DC6F0AF20EF240822FFAD9B47FA982FF174E2F8454B9931BD02DB091572D460FA110E19341AADDF53F42D9B20DA0C74451E7988F4565F7F4CDA3F4CB26A97105AAA8A0CB69A4474BAB54EF187532E3DD4D2D0ADA45B1B408F537211E994D439ADB18C484CDBF8AF319FFF9EE43949CB1FBBFA347CC4167681F6A944C2357B79A8D935341F9010E80171AC150F8A42E071132B298BCAF4E39FB0944326AB6EED2A1A954244E664F23D1E04B029678F562188A8B301DD594F857EBC93D3E371027F05FA059C35DF71E7CE927E0817E431A0C71918B1E99FFEEEA1F147B3353F3751F555C3D1D079DE96AFC62173F0D3A3E31E35B07D1C1A53CF25D01795CF1976DD011B46394245141FCED6BC415989524FCA650574BDE7B26CD619C1538D75BAA85FA708F22A1EBF6EBD517392C6E1AED86D988EA3FFD8326F3C1D94CF050162C2AA05C0525BEF29451068CD0F6EC806069ACD85CB4DD99EE25BFEEC386B94DB91C9DA505655792FB0E387915B82E052A05C3B4BC3DA3F7A1D887DCC367C2860C60AD0BB5129DD2A2502D1BDA1EB322F327A3276AAB135E3FDB483C05A36F25D1591DBE75B079476947E1A4C9E0854338FCF1C79E0530B029007205AE56F87014BE0CDB339C6696ED7CB6F4A77E9B75A900472B0C5D8FCA2DF7AFC599A7B47BEB9EE1AA4F0B89D8B6AD58A923172DFF29528F098F9BCDECDF58EA8B337FE58D1D5CF797ECF6FE2083837D64F4072CE26834A7898B267204A65A7E244B42F19F664B315B81BC28898F2207B9DB1E6F3785A6EEC939B8B79E31775A0A0264474B728AE7FC4DBBC70AFE7B72245E63C8E45C09A9FA0CC5C77B924A19081E79E39D11C8C6DBA1588226B57B98B1D29AEB63DB8D8496831E17F6A6E305AB48A0606F1C740E190EBE67D65FC18A7EF528056BFCCDFE39D523C709E2292229AA4A2C698824890EF8F6E7688150037537B8226669A262D25ADED0B8DA76D9010A5DDED283A8D6E7220646AF070A51D8A75E64EF208BBC76937ADC74A6407D5E4AE2A29A157769EF5BF5857EBFB5A1B8043A905EC192D8A360A4A15D0A027221B1CB232FCB",
    );
    let dn_ss = hex_bytes("8AA03389268E209F283F4DBE57602595CC639FFBDEFE24152E343B436CE1D00D");
    let cross_ok = kem
        .decapsulate(&dn_ct)
        .is_ok_and(|ss| fixed_time_eq(&ss, &dn_ss));
    crate::assert_true(
        cross_ok,
        "MLKem512 .NET 11 実機 Encapsulate 暗号文クロス復号一致",
    );
}

fn test_mlkem_all_variants_and_implicit_rejection() {
    let seed64 = seq_bytes(11, 64);
    let m32 = seq_bytes(0x5A, 32);

    for alg in MLKemAlgorithm::ALL {
        let Ok(det_priv) = MLKem::import_private_seed(alg, &seed64) else {
            crate::assert_true(false, "MLKem 決定論鍵導出");
            return;
        };
        let ek = det_priv.export_encapsulation_key();
        let Ok(det_pub) = MLKem::import_encapsulation_key(alg, &ek) else {
            crate::assert_true(false, "MLKem 公開鍵インポート");
            return;
        };
        let Ok((ct, ss_enc)) = det_pub.encapsulate_deterministic(&m32) else {
            crate::assert_true(false, "MLKem 決定論カプセル化");
            return;
        };
        let Ok(ss_dec) = det_priv.decapsulate(&ct) else {
            crate::assert_true(false, "MLKem デカプセル化");
            return;
        };

        // 暗号文 1 ビット改ざん -> 暗黙拒否 (Err ではなく決定論的擬似共有秘密を返す)
        let mut tampered = ct.clone();
        if let Some(first) = tampered.get_mut(0) {
            *first ^= 0x01;
        }
        let Ok(k_bar_1) = det_priv.decapsulate(&tampered) else {
            crate::assert_true(false, "MLKem 暗黙拒否 (1回目)");
            return;
        };
        let Ok(k_bar_2) = det_priv.decapsulate(&tampered) else {
            crate::assert_true(false, "MLKem 暗黙拒否 (2回目)");
            return;
        };

        let mut bad_len_ct = ct.clone();
        bad_len_ct.push(0);
        let bad_len_ok = det_priv.decapsulate(&bad_len_ct).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidParameter);
        let pub_dec_err = det_pub.decapsulate(&ct).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey);
        let pub_exp_err = det_pub.export_decapsulation_key().err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey);

        // ライブ生成往復
        let live_ok = MLKem::generate_key(alg).is_ok_and(|k| {
            k.encapsulate()
                .is_ok_and(|(c, s1)| k.decapsulate(&c).is_ok_and(|s2| fixed_time_eq(&s1, &s2)))
        });

        let name = format!("MLKem ({alg}) 決定論・ライブ往復・定数時間暗黙拒否・境界検証");
        crate::assert_true(
            fixed_time_eq(&ss_enc, &ss_dec)
                && k_bar_1.len() == 32
                && !fixed_time_eq(&ss_enc, &k_bar_1)
                && fixed_time_eq(&k_bar_1, &k_bar_2)
                && bad_len_ok
                && pub_dec_err
                && pub_exp_err
                && live_ok,
            &name,
        );
    }
}

fn test_mlkem_validation_and_pkcs8_formats() {
    let seed64 = seq_bytes(0x33, 64);
    let Ok(kem) = MLKem::import_private_seed(MLKemAlgorithm::MLKem768, &seed64) else {
        crate::assert_true(false, "MLKem768 検証用鍵生成");
        return;
    };
    let ek = kem.export_encapsulation_key();
    let Ok(dk) = kem.export_decapsulation_key() else {
        crate::assert_true(false, "MLKem768 dk エクスポート");
        return;
    };

    // §7.2 非正規公開鍵係数 (>= 3329 = 0xD01) 拒否
    let mut bad_ek = ek.clone();
    if let Some(b0) = bad_ek.get_mut(0) {
        *b0 = 0x01;
    }
    if let Some(b1) = bad_ek.get_mut(1) {
        *b1 = (*b1 & 0xF0) | 0x0D;
    }
    let bad_ek_err = MLKem::import_encapsulation_key(MLKemAlgorithm::MLKem768, &bad_ek)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidPublicKey);

    // §7.3 秘密鍵内 H(ek) 1 ビット破損拒否
    let mut bad_dk = dk.to_vec();
    let h_pos = bad_dk.len().saturating_sub(40);
    if let Some(slot) = bad_dk.get_mut(h_pos) {
        *slot ^= 0x80;
    }
    let bad_dk_err = MLKem::import_decapsulation_key(MLKemAlgorithm::MLKem768, &bad_dk)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidPrivateKey);

    // PKCS#8 3 形式 (seed / expandedKey / both) および both 不整合拒否・NULL パラメータ拒否
    let Ok(p8_seed) = kem.to_pkcs8_der() else {
        crate::assert_true(false, "MLKem768 PKCS#8 seed 出力");
        return;
    };
    let Ok(p8_both) = kem.to_pkcs8_both_der() else {
        crate::assert_true(false, "MLKem768 PKCS#8 both 出力");
        return;
    };
    let Ok(p8_pem) = kem.to_pkcs8_pem() else {
        crate::assert_true(false, "MLKem768 PKCS#8 PEM 出力");
        return;
    };
    let spki_pem = kem.to_spki_pem();

    let re_seed_ok = MLKem::from_pkcs8_der(&p8_seed).is_ok_and(|k| {
        k.export_private_seed()
            .is_ok_and(|s| s.as_slice() == seed64.as_slice())
    });
    let re_both_ok = MLKem::from_pkcs8_der(&p8_both).is_ok_and(|k| {
        k.export_private_seed()
            .is_ok_and(|s| s.as_slice() == seed64.as_slice())
    });
    let mut bad_both = p8_both.to_vec();
    let last_idx = bad_both.len().saturating_sub(1);
    if let Some(slot) = bad_both.get_mut(last_idx) {
        *slot ^= 0x01;
    }
    let bad_both_err = MLKem::from_pkcs8_der(&bad_both).err().map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidPrivateKey);

    let re_pem_ok = MLKem::from_pem(&p8_pem).is_ok_and(|k| k.has_private_key())
        && MLKem::from_pem(&spki_pem).is_ok_and(|k| !k.has_private_key());

    let oid_768 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02];
    let spki_with_null = build_spki_with_null_param(&oid_768, &ek);
    let null_param_err = MLKem::from_spki_der(&spki_with_null)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidAsn1Der);

    // 公開鍵長不正
    let short_ek = vec![0u8; 10];
    let short_err = MLKem::import_encapsulation_key(MLKemAlgorithm::MLKem512, &short_ek)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidKeyLength);

    crate::assert_true(
        bad_ek_err
            && bad_dk_err
            && re_seed_ok
            && re_both_ok
            && bad_both_err
            && re_pem_ok
            && null_param_err
            && short_err
            && format!("{kem:?}").contains("MLKem768"),
        "MLKem §7.2 非正規係数拒否・§7.3 H(ek) 破損拒否・PKCS#8 3形式・NULL パラメータ拒否",
    );
}

pub(crate) fn run() {
    test_mlkem_sizes_and_dotnet_kat();
    test_mlkem_all_variants_and_implicit_rejection();
    test_mlkem_validation_and_pkcs8_formats();
}
