use alloc::format;
use alloc::vec::Vec;
use dotrs_core::System::{Console, Convert};
use dotrs_crypto::System::Security::Cryptography::{
    CryptoErrorKind, Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey, X25519PublicKey,
    X25519SecretKey, x25519_diffie_hellman,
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

fn hex64(hex: &str) -> [u8; 64] {
    let bytes = hex_vec(hex);
    match <[u8; 64]>::try_from(bytes.as_slice()) {
        Ok(arr) => arr,
        Err(_) => {
            check(false, "テスト用 64 バイト Hex の長さが不正です");
            [0u8; 64]
        }
    }
}

fn add_le_32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry: u16 = 0;
    for ((&x, &y), dst) in a.iter().zip(b.iter()).zip(out.iter_mut()) {
        let sum = (x as u16) + (y as u16) + carry;
        *dst = (sum & 0xFF) as u8;
        carry = sum >> 8;
    }
    out
}

fn verify_ed25519_vector(sk_hex: &str, pk_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    let seed = hex32(sk_hex);
    let expected_pk = hex32(pk_hex);
    let expected_sig = hex64(sig_hex);

    let sk = Ed25519SigningKey::from_bytes(&seed);
    let Ok(sk_slice) = Ed25519SigningKey::from_slice(&seed) else {
        return false;
    };
    let vk = sk.verifying_key();
    let Ok(vk_parsed) = Ed25519VerifyingKey::from_bytes(&expected_pk) else {
        return false;
    };
    let Ok(vk_slice) = Ed25519VerifyingKey::from_slice(&expected_pk) else {
        return false;
    };

    let sig = sk.sign(msg);
    let sig_slice = sk_slice.sign(msg);
    let Ok(sig_parsed) = Ed25519Signature::from_slice(&expected_sig) else {
        return false;
    };

    *sk.to_bytes() == seed
        && vk.to_bytes() == expected_pk
        && vk == vk_parsed
        && vk == vk_slice
        && sig.to_bytes() == expected_sig
        && sig_slice == sig
        && Ed25519Signature::from_bytes(&expected_sig) == sig
        && sig_parsed == sig
        && vk.verify(msg, &sig).is_ok()
        && vk_parsed.verify(msg, &sig_parsed).is_ok()
}

fn test_ed25519_rfc8032_vectors() {
    // Test 1: 空メッセージ
    let t1 = verify_ed25519_vector(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        b"",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );

    // Test 2: 1 バイト (0x72)
    let t2 = verify_ed25519_vector(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        &[0x72],
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );

    // Test 3: 2 バイト (0xaf 0x82)
    let t3 = verify_ed25519_vector(
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        &[0xaf, 0x82],
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    );

    // Test 1024: 1023 バイトメッセージ
    let msg_1024 = hex_vec(concat!(
        "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98",
        "fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d8",
        "79de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d",
        "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc",
        "1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4fe",
        "ba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e",
        "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbef",
        "efd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7",
        "aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1",
        "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2",
        "d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24",
        "554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270",
        "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc",
        "2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b07",
        "07e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba",
        "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51a",
        "ddd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429e",
        "c96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7",
        "51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c",
        "42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8",
        "ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df",
        "f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08",
        "d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649",
        "de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4",
        "88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a3",
        "2ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e",
        "6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f",
        "b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b5",
        "0d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1",
        "369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d",
        "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c",
        "0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0"
    ));
    let t1024 = msg_1024.len() == 1023
        && verify_ed25519_vector(
            "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
            "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
            &msg_1024,
            "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03",
        );

    // Test SHA(abc): 64 バイトメッセージ
    let msg_sha_abc = hex64(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    );
    let t_sha_abc = verify_ed25519_vector(
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        &msg_sha_abc,
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
    );

    // ランダム生成鍵ペアでの署名・検証往復
    let rand_ok = match Ed25519SigningKey::create_random() {
        Ok(rsk) => {
            let rvk = rsk.verifying_key();
            let rmsg = b"dotrs Ed25519 CSPRNG keypair roundtrip";
            let rsig = rsk.sign(rmsg);
            rvk.verify(rmsg, &rsig).is_ok()
        }
        Err(_) => false,
    };

    check(
        t1 && t2 && t3 && t1024 && t_sha_abc && rand_ok,
        "Ed25519 RFC 8032 §7.1 全 5 公式ベクタ（Test 1/2/3/1024/SHA(abc)）と CSPRNG 署名往復",
    );
}

fn test_ed25519_canonical_validation_and_rejects() {
    let seed = hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let sk = Ed25519SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    let msg = b"ed25519 canonical test";
    let valid_sig = sk.sign(msg);
    let valid_raw = valid_sig.to_bytes();

    // 1. S >= L (S = L および S + L) による署名展性攻撃の拒否
    let order_l_le = hex32("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut s_eq_l_raw = valid_raw;
    if let Some(dst) = s_eq_l_raw.get_mut(32..64) {
        dst.copy_from_slice(&order_l_le);
    }
    let s_eq_l_sig = Ed25519Signature::from_bytes(&s_eq_l_raw);

    let s_orig = match valid_raw
        .get(32..64)
        .and_then(|s| <[u8; 32]>::try_from(s).ok())
    {
        Some(arr) => arr,
        None => [0u8; 32],
    };
    let s_plus_l = add_le_32(&s_orig, &order_l_le);
    let mut s_plus_l_raw = valid_raw;
    if let Some(dst) = s_plus_l_raw.get_mut(32..64) {
        dst.copy_from_slice(&s_plus_l);
    }
    let s_plus_l_sig = Ed25519Signature::from_bytes(&s_plus_l_raw);

    // 2. 署名内 R 点の非カノニカル y >= p および -0 の拒否
    let y_eq_p = hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    let y_max = hex32("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    let neg_zero_1 = hex32("0100000000000000000000000000000000000000000000000000000000000080");
    let neg_zero_2 = hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

    let mut bad_r_y_p_raw = valid_raw;
    if let Some(dst) = bad_r_y_p_raw.get_mut(..32) {
        dst.copy_from_slice(&y_eq_p);
    }
    let mut bad_r_neg_zero_raw = valid_raw;
    if let Some(dst) = bad_r_neg_zero_raw.get_mut(..32) {
        dst.copy_from_slice(&neg_zero_1);
    }

    // 3. 1bit 改ざん・別鍵拒否
    let mut flipped_r_raw = valid_raw;
    if let Some(b) = flipped_r_raw.get_mut(0) {
        *b ^= 0x01;
    }
    let mut flipped_s_raw = valid_raw;
    if let Some(b) = flipped_s_raw.get_mut(32) {
        *b ^= 0x01;
    }
    let other_vk = Ed25519SigningKey::from_bytes(&[0x11u8; 32]).verifying_key();

    let sig_reject_ok = vk.verify(msg, &s_eq_l_sig).err().map(|e| e.kind())
        == Some(CryptoErrorKind::SignatureVerificationFailed)
        && vk.verify(msg, &s_plus_l_sig).err().map(|e| e.kind())
            == Some(CryptoErrorKind::SignatureVerificationFailed)
        && vk
            .verify(msg, &Ed25519Signature::from_bytes(&bad_r_y_p_raw))
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::SignatureVerificationFailed)
        && vk
            .verify(msg, &Ed25519Signature::from_bytes(&bad_r_neg_zero_raw))
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::SignatureVerificationFailed)
        && vk
            .verify(b"ed25519 canonical test!", &valid_sig)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::SignatureVerificationFailed)
        && vk
            .verify(msg, &Ed25519Signature::from_bytes(&flipped_r_raw))
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::SignatureVerificationFailed)
        && vk
            .verify(msg, &Ed25519Signature::from_bytes(&flipped_s_raw))
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::SignatureVerificationFailed)
        && other_vk.verify(msg, &valid_sig).err().map(|e| e.kind())
            == Some(CryptoErrorKind::SignatureVerificationFailed);

    // 4. 公開鍵の非カノニカル y >= p・-0・低位数点・非曲線点・スライス長不正拒否
    let mut identity_pt = [0u8; 32];
    if let Some(first) = identity_pt.get_mut(0) {
        *first = 1;
    }
    let order2_pt = hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    let order4_pt = [0u8; 32];

    let mut off_curve_rejected = false;
    let mut off_curve_unexpected = false;
    for y0 in 2u8..16 {
        let mut cand = [0u8; 32];
        if let Some(first) = cand.get_mut(0) {
            *first = y0;
        }
        if let Err(e) = Ed25519VerifyingKey::from_bytes(&cand) {
            if e.kind() == CryptoErrorKind::InvalidPublicKey {
                off_curve_rejected = true;
            } else {
                off_curve_unexpected = true;
            }
        }
    }

    let pub_reject_ok = Ed25519VerifyingKey::from_bytes(&y_eq_p)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidPublicKey)
        && Ed25519VerifyingKey::from_bytes(&y_max)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && Ed25519VerifyingKey::from_bytes(&neg_zero_1)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && Ed25519VerifyingKey::from_bytes(&neg_zero_2)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && Ed25519VerifyingKey::from_bytes(&identity_pt)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && Ed25519VerifyingKey::from_bytes(&order2_pt)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && Ed25519VerifyingKey::from_bytes(&order4_pt)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && Ed25519VerifyingKey::from_slice(&[0u8; 31])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && Ed25519SigningKey::from_slice(&[0u8; 33])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey)
        && Ed25519Signature::from_slice(&[0u8; 63])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidSignature)
        && off_curve_rejected
        && !off_curve_unexpected;

    let dbg_str = format!("{:?}", sk);
    let dbg_ok = dbg_str.contains("REDACTED") && !dbg_str.contains("9d61b19d");

    check(
        sig_reject_ok && pub_reject_ok && dbg_ok,
        "Ed25519 厳格検証（S>=L・非正規y・-0・低位数点拒否・改ざん拒否・Debug REDACTED）",
    );
}

fn test_x25519_rfc7748_vectors_and_low_order_reject() {
    // 1. RFC 7748 §5.2 単発スカラー倍算ベクタ 2 件
    let sk_v1 = X25519SecretKey::from_bytes(hex32(
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
    ));
    let u_v1 = X25519PublicKey::from_bytes(hex32(
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
    ));
    let expected_v1 = hex32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    let out_v1 = x25519_diffie_hellman(&sk_v1, &u_v1);

    let sk_v2 = X25519SecretKey::from_bytes(hex32(
        "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
    ));
    let u_v2 = X25519PublicKey::from_bytes(hex32(
        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
    ));
    let expected_v2 = hex32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
    let out_v2 = sk_v2.diffie_hellman(&u_v2);

    let v52_ok = out_v1.as_ref().map(|z| **z == expected_v1) == Ok(true)
        && out_v2.as_ref().map(|z| **z == expected_v2) == Ok(true);

    // 2. RFC 7748 §5.2 反復ベクタ（1 回後および 1,000 回後）
    let mut u_init = [0u8; 32];
    if let Some(first) = u_init.get_mut(0) {
        *first = 9;
    }
    let mut k_iter = u_init;
    let mut u_iter = u_init;
    let mut iter_1 = [0u8; 32];
    let mut iter_1000_ok = true;

    for step in 1usize..=1000 {
        let sk_step = X25519SecretKey::from_bytes(k_iter);
        let pk_step = X25519PublicKey::from_bytes(u_iter);
        match sk_step.diffie_hellman(&pk_step) {
            Ok(next_val) => {
                u_iter = k_iter;
                k_iter = *next_val;
                if step == 1 {
                    iter_1 = k_iter;
                }
            }
            Err(_) => {
                iter_1000_ok = false;
                break;
            }
        }
    }

    let expected_iter_1 = hex32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
    let expected_iter_1000 =
        hex32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
    let iter_ok = iter_1000_ok && iter_1 == expected_iter_1 && k_iter == expected_iter_1000;

    // 3. RFC 7748 §6.1 Alice / Bob 鍵ペア公開鍵導出・双方向共有秘密一致
    let alice_sk_bytes = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let bob_sk_bytes = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let alice_sk = X25519SecretKey::from_bytes(alice_sk_bytes);
    let bob_sk = X25519SecretKey::from_bytes(bob_sk_bytes);

    let alice_pk = alice_sk.public_key();
    let bob_pk = bob_sk.public_key();
    let expected_alice_pk =
        hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let expected_bob_pk = hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let expected_shared = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    let shared_ab = alice_sk.diffie_hellman(&bob_pk);
    let shared_ba = x25519_diffie_hellman(&bob_sk, &alice_pk);

    let dh_61_ok = *alice_sk.to_bytes() == alice_sk_bytes
        && alice_pk.to_bytes() == expected_alice_pk
        && bob_pk.to_bytes() == expected_bob_pk
        && shared_ab.as_ref().map(|z| **z == expected_shared) == Ok(true)
        && shared_ba.as_ref().map(|z| **z == expected_shared) == Ok(true);

    // ランダム生成鍵ペアでの双方向一致
    let rand_ok = match (
        X25519SecretKey::create_random(),
        X25519SecretKey::create_random(),
    ) {
        (Ok(ra), Ok(rb)) => {
            let sa = ra.diffie_hellman(&rb.public_key());
            let sb = rb.diffie_hellman(&ra.public_key());
            match (sa, sb) {
                (Ok(za), Ok(zb)) => *za == *zb,
                _ => false,
            }
        }
        _ => false,
    };

    // 4. 低位数点（オールゼロ共有秘密）拒否・長さ不正・Debug REDACTED
    let low_zero = X25519PublicKey::from_bytes([0u8; 32]);
    let mut low_one_bytes = [0u8; 32];
    if let Some(first) = low_one_bytes.get_mut(0) {
        *first = 1;
    }
    let low_one = X25519PublicKey::from_bytes(low_one_bytes);
    let low_order8 = X25519PublicKey::from_bytes(hex32(
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    ));
    let low_p = X25519PublicKey::from_bytes(hex32(
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ));

    let low_reject_ok = alice_sk.diffie_hellman(&low_zero).err().map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidPublicKey)
        && alice_sk.diffie_hellman(&low_one).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && x25519_diffie_hellman(&alice_sk, &low_order8)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && alice_sk.diffie_hellman(&low_p).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey)
        && X25519SecretKey::from_slice(&[0u8; 31])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey)
        && X25519PublicKey::from_slice(&[0u8; 33])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPublicKey);

    let dbg_str = format!("{:?}", alice_sk);
    let dbg_ok = dbg_str.contains("REDACTED") && !dbg_str.contains("77076d0a");

    check(
        v52_ok && iter_ok && dh_61_ok && rand_ok && low_reject_ok && dbg_ok,
        "X25519 RFC 7748 §5.2/§6.1 公式ベクタ（1000回反復含む）と低位数点拒否",
    );
}

pub fn run() {
    test_ed25519_rfc8032_vectors();
    test_ed25519_canonical_validation_and_rejects();
    test_x25519_rfc7748_vectors_and_low_order_reject();
}
