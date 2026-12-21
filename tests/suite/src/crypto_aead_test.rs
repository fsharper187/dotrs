use alloc::format;
use alloc::vec::Vec;
use dotrs_core::System::{Console, Convert};
use dotrs_crypto::System::Security::Cryptography::{
    Aes128Gcm, Aes256Gcm, ChaCha20Poly1305, CryptoErrorKind,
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

fn fill_pattern(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(((i.wrapping_mul(31) ^ (seed as usize).wrapping_mul(17)) & 0xff) as u8);
    }
    out
}

fn test_rfc8439_vector() {
    // RFC 8439 §2.8.2 公式 AEAD テストベクタ (114B 平文)
    let mut key = [0u8; 32];
    for (i, slot) in key.iter_mut().enumerate() {
        *slot = 0x80u8.wrapping_add(i as u8);
    }
    let nonce: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    let aad: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct_hex = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116";
    let expected_tag_hex = "1ae10b594f09e26a7e902ecbd0600691";

    let cipher = ChaCha20Poly1305::new(&key);
    let cipher_slice = ChaCha20Poly1305::from_key_slice(&key).unwrap();
    let cipher_clone = cipher.clone();

    let mut in_place_buf = plaintext.to_vec();
    let detached_tag = cipher
        .encrypt_in_place_detached(&nonce, &aad, &mut in_place_buf)
        .unwrap();
    let ct_hex = Convert::to_hex_string_lower(&in_place_buf);
    let tag_hex = Convert::to_hex_string_lower(&detached_tag);

    let combined = cipher_slice.encrypt(&nonce, &aad, plaintext).unwrap();
    let mut expected_combined = in_place_buf.clone();
    expected_combined.extend_from_slice(&detached_tag);

    let mut decrypted_in_place = in_place_buf.clone();
    cipher_clone
        .decrypt_in_place_detached(&nonce, &aad, &mut decrypted_in_place, &detached_tag)
        .unwrap();
    let decrypted_alloc = cipher.decrypt(&nonce, &aad, &combined).unwrap();

    check(
        plaintext.len() == 114
            && ct_hex == expected_ct_hex
            && tag_hex == expected_tag_hex
            && combined == expected_combined
            && decrypted_in_place == plaintext
            && decrypted_alloc == plaintext,
        "System::Security::Cryptography::ChaCha20Poly1305 RFC 8439 §2.8.2 公式ベクタ一致",
    );
}

fn test_boundaries_and_empty_inputs() {
    let key: [u8; 32] = [
        0x1c, 0x92, 0x40, 0xa5, 0xeb, 0x55, 0xd3, 0x8a, 0xf3, 0x33, 0x88, 0x86, 0x04, 0xf6, 0xb5,
        0xf0, 0x47, 0x39, 0x17, 0xc1, 0x40, 0x2b, 0x80, 0x09, 0x9d, 0xca, 0x5c, 0xbc, 0x20, 0x70,
        0x75, 0xc0,
    ];
    let nonce: [u8; 12] = [
        0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    ];
    let cipher = ChaCha20Poly1305::new(&key);

    // 1. 空平文 + 空 AAD / 空平文 + 非空 AAD
    let empty_sealed = cipher.encrypt(&nonce, &[], &[]).unwrap();
    let empty_opened = cipher.decrypt(&nonce, &[], &empty_sealed).unwrap();
    let mut empty_buf = Vec::new();
    let empty_tag = cipher
        .encrypt_in_place_detached(&nonce, &[], &mut empty_buf)
        .unwrap();
    cipher
        .decrypt_in_place_detached(&nonce, &[], &mut empty_buf, &empty_tag)
        .unwrap();

    let aad_only = b"authenticated-associated-data";
    let aad_sealed = cipher.encrypt(&nonce, aad_only, &[]).unwrap();
    let aad_opened = cipher.decrypt(&nonce, aad_only, &aad_sealed).unwrap();
    let empty_ok = empty_sealed.len() == ChaCha20Poly1305::TAG_SIZE
        && empty_sealed == empty_tag
        && empty_opened.is_empty()
        && aad_sealed.len() == ChaCha20Poly1305::TAG_SIZE
        && aad_opened.is_empty();

    // 2. Poly1305 (16B) / ChaCha20 (64B) 全ブロック境界往復検証
    let pt_lens = [0usize, 1, 15, 16, 17, 63, 64, 65, 191, 192, 193];
    let aad_lens = [0usize, 1, 15, 16, 17, 35];
    let mut boundaries_ok = true;

    for &pt_len in &pt_lens {
        for &aad_len in &aad_lens {
            let pt = fill_pattern(pt_len, 0x3au8.wrapping_add(pt_len as u8));
            let aad = fill_pattern(aad_len, 0x71u8.wrapping_add(aad_len as u8));

            let sealed = cipher.encrypt(&nonce, &aad, &pt).unwrap();
            let opened = cipher.decrypt(&nonce, &aad, &sealed).unwrap();

            let mut buf = pt.clone();
            let tag = cipher
                .encrypt_in_place_detached(&nonce, &aad, &mut buf)
                .unwrap();
            if sealed.len() != pt_len + ChaCha20Poly1305::TAG_SIZE
                || sealed[..pt_len] != buf[..]
                || sealed[pt_len..] != tag[..]
                || opened != pt
            {
                boundaries_ok = false;
            }

            cipher
                .decrypt_in_place_detached(&nonce, &aad, &mut buf, &tag)
                .unwrap();
            if buf != pt {
                boundaries_ok = false;
            }
        }
    }

    check(
        empty_ok && boundaries_ok,
        "System::Security::Cryptography::ChaCha20Poly1305 空入力・16B/64B ブロック境界往復",
    );
}

fn verify_tamper_zeroizes(
    cipher: &ChaCha20Poly1305,
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
    tag: &[u8; 16],
) -> bool {
    let mut buf = ct.to_vec();
    let res_detached = cipher.decrypt_in_place_detached(nonce, aad, &mut buf, tag);
    let zeroed = buf.iter().all(|&b| b == 0);

    let mut combined = ct.to_vec();
    combined.extend_from_slice(tag);
    let res_alloc = cipher.decrypt(nonce, aad, &combined);

    res_detached.err().map(|e| e.kind()) == Some(CryptoErrorKind::AuthenticationFailed)
        && zeroed
        && res_alloc.err().map(|e| e.kind()) == Some(CryptoErrorKind::AuthenticationFailed)
}

fn test_tamper_zeroize_and_errors() {
    let key = [0x42u8; 32];
    let wrong_key = [0x43u8; 32];
    let nonce = [0x24u8; 12];
    let aad = b"dotrs-aead-aad-header";
    let plaintext = fill_pattern(80, 0x55);

    let cipher = ChaCha20Poly1305::new(&key);
    let wrong_cipher = ChaCha20Poly1305::new(&wrong_key);
    let mut ct = plaintext.clone();
    let tag = cipher
        .encrypt_in_place_detached(&nonce, aad, &mut ct)
        .unwrap();

    // 1. 暗号文先頭・中間・末尾 1bit 改ざん
    let mut ct_head = ct.clone();
    ct_head[0] ^= 0x01;
    let mut ct_mid = ct.clone();
    ct_mid[40] ^= 0x80;
    let mut ct_tail = ct.clone();
    ct_tail[79] ^= 0x04;

    // 2. AAD 1bit 改ざん
    let mut bad_aad = aad.to_vec();
    bad_aad[5] ^= 0x02;

    // 3. Nonce 1bit 改ざん
    let mut bad_nonce = nonce;
    bad_nonce[11] ^= 0x01;

    // 4. Tag 先頭・末尾 1bit 改ざん
    let mut bad_tag_head = tag;
    bad_tag_head[0] ^= 0x01;
    let mut bad_tag_tail = tag;
    bad_tag_tail[15] ^= 0x80;

    let tamper_ok = verify_tamper_zeroizes(&cipher, &nonce, aad, &ct_head, &tag)
        && verify_tamper_zeroizes(&cipher, &nonce, aad, &ct_mid, &tag)
        && verify_tamper_zeroizes(&cipher, &nonce, aad, &ct_tail, &tag)
        && verify_tamper_zeroizes(&cipher, &nonce, &bad_aad, &ct, &tag)
        && verify_tamper_zeroizes(&cipher, &bad_nonce, aad, &ct, &tag)
        && verify_tamper_zeroizes(&cipher, &nonce, aad, &ct, &bad_tag_head)
        && verify_tamper_zeroizes(&cipher, &nonce, aad, &ct, &bad_tag_tail)
        && verify_tamper_zeroizes(&wrong_cipher, &nonce, aad, &ct, &tag);

    // 5. 不正鍵長・短タグ入力・定数・CSPRNG・Debug REDACTED
    let invalid_key_ok = ChaCha20Poly1305::from_key_slice(&[])
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidKeyLength)
        && ChaCha20Poly1305::from_key_slice(&[0u8; 31])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength)
        && ChaCha20Poly1305::from_key_slice(&[0u8; 33])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength);

    let invalid_tag_ok = cipher.decrypt(&nonce, aad, &[]).err().map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidTagLength)
        && cipher
            .decrypt(&nonce, aad, &[0u8; 1])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidTagLength)
        && cipher
            .decrypt(&nonce, aad, &[0u8; 15])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidTagLength);

    let gen_key = ChaCha20Poly1305::generate_key().unwrap();
    let gen_nonce = ChaCha20Poly1305::generate_nonce().unwrap();
    let random_cipher = ChaCha20Poly1305::create_random().unwrap();
    let sealed_rand = random_cipher.encrypt(&gen_nonce, aad, &plaintext).unwrap();
    let opened_rand = random_cipher
        .decrypt(&gen_nonce, aad, &sealed_rand)
        .unwrap();
    let gen_cipher = ChaCha20Poly1305::new(&gen_key);
    let sealed_gen = gen_cipher.encrypt(&gen_nonce, aad, &plaintext).unwrap();
    let opened_gen = gen_cipher.decrypt(&gen_nonce, aad, &sealed_gen).unwrap();

    let meta_ok = ChaCha20Poly1305::KEY_SIZE == 32
        && ChaCha20Poly1305::NONCE_SIZE == 12
        && ChaCha20Poly1305::TAG_SIZE == 16
        && opened_rand == plaintext
        && opened_gen == plaintext
        && format!("{cipher:?}") == "ChaCha20Poly1305([REDACTED])";

    check(
        tamper_ok && invalid_key_ok && invalid_tag_ok && meta_ok,
        "System::Security::Cryptography::ChaCha20Poly1305 1bit改ざんゼロクリア・異常系・Debug",
    );
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    Convert::from_hex(hex).unwrap()
}

fn test_fips197_aes_block_vectors() {
    // AES-128 Appendix B
    let k128_b: [u8; 16] = hex_bytes("2b7e151628aed2a6abf7158809cf4f3c")
        .try_into()
        .unwrap();
    let mut b128_b: [u8; 16] = hex_bytes("3243f6a8885a308d313198a2e0370734")
        .try_into()
        .unwrap();
    Aes128Gcm::new(&k128_b).encrypt_block(&mut b128_b);

    // AES-128 Appendix C.1
    let k128_c1: [u8; 16] = hex_bytes("000102030405060708090a0b0c0d0e0f")
        .try_into()
        .unwrap();
    let mut b128_c1: [u8; 16] = hex_bytes("00112233445566778899aabbccddeeff")
        .try_into()
        .unwrap();
    Aes128Gcm::new(&k128_c1).encrypt_block(&mut b128_c1);

    // AES-256 Appendix C.3
    let k256_c3: [u8; 32] =
        hex_bytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .try_into()
            .unwrap();
    let mut b256_c3: [u8; 16] = hex_bytes("00112233445566778899aabbccddeeff")
        .try_into()
        .unwrap();
    Aes256Gcm::new(&k256_c3).encrypt_block(&mut b256_c3);

    check(
        Convert::to_hex_string_lower(&b128_b) == "3925841d02dc09fbdc118597196a0b32"
            && Convert::to_hex_string_lower(&b128_c1) == "69c4e0d86a7b0430d8cdb78070b4c55a"
            && Convert::to_hex_string_lower(&b256_c3) == "8ea2b7ca516745bfeafc49904b496089",
        "System::Security::Cryptography::Aes128/256 FIPS 197 単一ブロック公式ベクタ一致",
    );
}

fn verify_gcm128_case(
    key_hex: &str,
    iv_hex: &str,
    pt_hex: &str,
    aad_hex: &str,
    ct_hex: &str,
    tag_hex: &str,
) -> bool {
    let key: [u8; 16] = hex_bytes(key_hex).try_into().unwrap();
    let iv: [u8; 12] = hex_bytes(iv_hex).try_into().unwrap();
    let pt = hex_bytes(pt_hex);
    let aad = hex_bytes(aad_hex);

    let cipher = Aes128Gcm::new(&key);
    let mut buf = pt.clone();
    let tag = cipher
        .encrypt_in_place_detached(&iv, &aad, &mut buf)
        .unwrap();
    let sealed = cipher.encrypt(&iv, &aad, &pt).unwrap();

    let mut dec_buf = buf.clone();
    let dec_detached_ok = cipher
        .decrypt_in_place_detached(&iv, &aad, &mut dec_buf, &tag)
        .is_ok()
        && dec_buf == pt;
    let dec_alloc_ok = cipher.decrypt(&iv, &aad, &sealed).unwrap() == pt;

    let mut expected_sealed = buf.clone();
    expected_sealed.extend_from_slice(&tag);

    Convert::to_hex_string_lower(&buf) == ct_hex
        && Convert::to_hex_string_lower(&tag) == tag_hex
        && sealed == expected_sealed
        && dec_detached_ok
        && dec_alloc_ok
}

fn verify_gcm256_case(
    key_hex: &str,
    iv_hex: &str,
    pt_hex: &str,
    aad_hex: &str,
    ct_hex: &str,
    tag_hex: &str,
) -> bool {
    let key: [u8; 32] = hex_bytes(key_hex).try_into().unwrap();
    let iv: [u8; 12] = hex_bytes(iv_hex).try_into().unwrap();
    let pt = hex_bytes(pt_hex);
    let aad = hex_bytes(aad_hex);

    let cipher = Aes256Gcm::new(&key);
    let mut buf = pt.clone();
    let tag = cipher
        .encrypt_in_place_detached(&iv, &aad, &mut buf)
        .unwrap();
    let sealed = cipher.encrypt(&iv, &aad, &pt).unwrap();

    let mut dec_buf = buf.clone();
    let dec_detached_ok = cipher
        .decrypt_in_place_detached(&iv, &aad, &mut dec_buf, &tag)
        .is_ok()
        && dec_buf == pt;
    let dec_alloc_ok = cipher.decrypt(&iv, &aad, &sealed).unwrap() == pt;

    let mut expected_sealed = buf.clone();
    expected_sealed.extend_from_slice(&tag);

    Convert::to_hex_string_lower(&buf) == ct_hex
        && Convert::to_hex_string_lower(&tag) == tag_hex
        && sealed == expected_sealed
        && dec_detached_ok
        && dec_alloc_ok
}

fn test_aes_gcm_nist_vectors() {
    let pt_64 = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255";
    let pt_60 = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39";
    let aad_20 = "feedfacedeadbeeffeedfacedeadbeefabaddad2";

    // NIST SP 800-38D / CAVP AES-128-GCM Test Case 1〜4
    let aes128_ok = verify_gcm128_case(
        "00000000000000000000000000000000",
        "000000000000000000000000",
        "",
        "",
        "",
        "58e2fccefa7e3061367f1d57a4e7455a",
    ) && verify_gcm128_case(
        "00000000000000000000000000000000",
        "000000000000000000000000",
        "00000000000000000000000000000000",
        "",
        "0388dace60b6a392f328c2b971b2fe78",
        "ab6e47d42cec13bdf53a67b21257bddf",
    ) && verify_gcm128_case(
        "feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        pt_64,
        "",
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
        "4d5c2af327cd64a62cf35abd2ba6fab4",
    ) && verify_gcm128_case(
        "feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        pt_60,
        aad_20,
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        "5bc94fbc3221a5db94fae95ae7121a47",
    );

    // NIST SP 800-38D / CAVP AES-256-GCM Test Case 13〜16
    let aes256_ok = verify_gcm256_case(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000",
        "",
        "",
        "",
        "530f8afbc74536b9a963b4f1c4cb738b",
    ) && verify_gcm256_case(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000",
        "00000000000000000000000000000000",
        "",
        "cea7403d4d606b6e074ec5d3baf39d18",
        "d0d1c8a799996bf0265b98b5d48ab919",
    ) && verify_gcm256_case(
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        pt_64,
        "",
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
        "b094dac5d93471bdec1a502270e3cc6c",
    ) && verify_gcm256_case(
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        pt_60,
        aad_20,
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        "76fc6ece0f4e1768cddf8853bb2d551b",
    );

    check(
        aes128_ok && aes256_ok,
        "System::Security::Cryptography::Aes128Gcm / Aes256Gcm NIST SP 800-38D 公式ベクタ一致",
    );
}

fn test_aes_gcm_boundaries() {
    let c128 = Aes128Gcm::new(&[0x11u8; 16]);
    let c256 = Aes256Gcm::new(&[0x22u8; 32]);
    let nonce: [u8; 12] = [0x99u8; 12];
    let pt_lens = [0usize, 1, 15, 16, 17, 31, 32, 33, 100];
    let aad_lens = [0usize, 1, 15, 16, 17, 35];
    let mut ok = true;

    for &pt_len in &pt_lens {
        for &aad_len in &aad_lens {
            let pt = fill_pattern(pt_len, 0x41u8.wrapping_add(pt_len as u8));
            let aad = fill_pattern(aad_len, 0x63u8.wrapping_add(aad_len as u8));

            let sealed128 = c128.encrypt(&nonce, &aad, &pt).unwrap();
            let opened128 = c128.decrypt(&nonce, &aad, &sealed128).unwrap();
            let mut buf128 = pt.clone();
            let tag128 = c128
                .encrypt_in_place_detached(&nonce, &aad, &mut buf128)
                .unwrap();
            if sealed128.len() != pt_len + Aes128Gcm::TAG_SIZE
                || sealed128[..pt_len] != buf128[..]
                || sealed128[pt_len..] != tag128[..]
                || opened128 != pt
            {
                ok = false;
            }
            c128.decrypt_in_place_detached(&nonce, &aad, &mut buf128, &tag128)
                .unwrap();
            if buf128 != pt {
                ok = false;
            }

            let sealed256 = c256.encrypt(&nonce, &aad, &pt).unwrap();
            let opened256 = c256.decrypt(&nonce, &aad, &sealed256).unwrap();
            let mut buf256 = pt.clone();
            let tag256 = c256
                .encrypt_in_place_detached(&nonce, &aad, &mut buf256)
                .unwrap();
            if sealed256.len() != pt_len + Aes256Gcm::TAG_SIZE
                || sealed256[..pt_len] != buf256[..]
                || sealed256[pt_len..] != tag256[..]
                || opened256 != pt
            {
                ok = false;
            }
            c256.decrypt_in_place_detached(&nonce, &aad, &mut buf256, &tag256)
                .unwrap();
            if buf256 != pt {
                ok = false;
            }
        }
    }

    check(
        ok,
        "System::Security::Cryptography::Aes128Gcm / Aes256Gcm 2ブロック並列・境界端数往復",
    );
}

fn verify_gcm128_tamper_zeroizes(
    cipher: &Aes128Gcm,
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
    tag: &[u8; 16],
) -> bool {
    let mut buf = ct.to_vec();
    let res_detached = cipher.decrypt_in_place_detached(nonce, aad, &mut buf, tag);
    let zeroed = buf.iter().all(|&b| b == 0);
    let mut combined = ct.to_vec();
    combined.extend_from_slice(tag);
    let res_alloc = cipher.decrypt(nonce, aad, &combined);
    res_detached.err().map(|e| e.kind()) == Some(CryptoErrorKind::AuthenticationFailed)
        && zeroed
        && res_alloc.err().map(|e| e.kind()) == Some(CryptoErrorKind::AuthenticationFailed)
}

fn verify_gcm256_tamper_zeroizes(
    cipher: &Aes256Gcm,
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
    tag: &[u8; 16],
) -> bool {
    let mut buf = ct.to_vec();
    let res_detached = cipher.decrypt_in_place_detached(nonce, aad, &mut buf, tag);
    let zeroed = buf.iter().all(|&b| b == 0);
    let mut combined = ct.to_vec();
    combined.extend_from_slice(tag);
    let res_alloc = cipher.decrypt(nonce, aad, &combined);
    res_detached.err().map(|e| e.kind()) == Some(CryptoErrorKind::AuthenticationFailed)
        && zeroed
        && res_alloc.err().map(|e| e.kind()) == Some(CryptoErrorKind::AuthenticationFailed)
}

fn test_aes_gcm_tamper_zeroize_and_errors() {
    let nonce = [0x5Au8; 12];
    let aad = b"dotrs-aes-gcm-aad";
    let pt = fill_pattern(77, 0x2B);

    let c128 = Aes128Gcm::new(&[0x31u8; 16]);
    let wrong128 = Aes128Gcm::new(&[0x32u8; 16]);
    let mut ct128 = pt.clone();
    let tag128 = c128
        .encrypt_in_place_detached(&nonce, aad, &mut ct128)
        .unwrap();

    let mut ct128_h = ct128.clone();
    ct128_h[0] ^= 0x01;
    let mut ct128_m = ct128.clone();
    ct128_m[38] ^= 0x80;
    let mut ct128_t = ct128.clone();
    ct128_t[76] ^= 0x04;
    let mut aad_bad = aad.to_vec();
    aad_bad[4] ^= 0x10;
    let mut nonce_bad = nonce;
    nonce_bad[11] ^= 0x01;
    let mut tag128_h = tag128;
    tag128_h[0] ^= 0x01;
    let mut tag128_t = tag128;
    tag128_t[15] ^= 0x80;

    let tamper128_ok = verify_gcm128_tamper_zeroizes(&c128, &nonce, aad, &ct128_h, &tag128)
        && verify_gcm128_tamper_zeroizes(&c128, &nonce, aad, &ct128_m, &tag128)
        && verify_gcm128_tamper_zeroizes(&c128, &nonce, aad, &ct128_t, &tag128)
        && verify_gcm128_tamper_zeroizes(&c128, &nonce, &aad_bad, &ct128, &tag128)
        && verify_gcm128_tamper_zeroizes(&c128, &nonce_bad, aad, &ct128, &tag128)
        && verify_gcm128_tamper_zeroizes(&c128, &nonce, aad, &ct128, &tag128_h)
        && verify_gcm128_tamper_zeroizes(&c128, &nonce, aad, &ct128, &tag128_t)
        && verify_gcm128_tamper_zeroizes(&wrong128, &nonce, aad, &ct128, &tag128);

    let c256 = Aes256Gcm::new(&[0x41u8; 32]);
    let wrong256 = Aes256Gcm::new(&[0x42u8; 32]);
    let mut ct256 = pt.clone();
    let tag256 = c256
        .encrypt_in_place_detached(&nonce, aad, &mut ct256)
        .unwrap();

    let mut ct256_h = ct256.clone();
    ct256_h[0] ^= 0x01;
    let mut ct256_m = ct256.clone();
    ct256_m[38] ^= 0x80;
    let mut ct256_t = ct256.clone();
    ct256_t[76] ^= 0x04;
    let mut tag256_h = tag256;
    tag256_h[0] ^= 0x01;
    let mut tag256_t = tag256;
    tag256_t[15] ^= 0x80;

    let tamper256_ok = verify_gcm256_tamper_zeroizes(&c256, &nonce, aad, &ct256_h, &tag256)
        && verify_gcm256_tamper_zeroizes(&c256, &nonce, aad, &ct256_m, &tag256)
        && verify_gcm256_tamper_zeroizes(&c256, &nonce, aad, &ct256_t, &tag256)
        && verify_gcm256_tamper_zeroizes(&c256, &nonce, &aad_bad, &ct256, &tag256)
        && verify_gcm256_tamper_zeroizes(&c256, &nonce_bad, aad, &ct256, &tag256)
        && verify_gcm256_tamper_zeroizes(&c256, &nonce, aad, &ct256, &tag256_h)
        && verify_gcm256_tamper_zeroizes(&c256, &nonce, aad, &ct256, &tag256_t)
        && verify_gcm256_tamper_zeroizes(&wrong256, &nonce, aad, &ct256, &tag256);

    let key_err_ok = Aes128Gcm::from_key_slice(&[]).err().map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidKeyLength)
        && Aes128Gcm::from_key_slice(&[0u8; 15])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength)
        && Aes128Gcm::from_key_slice(&[0u8; 17])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength)
        && Aes128Gcm::from_key_slice(&[0u8; 32])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength)
        && Aes256Gcm::from_key_slice(&[]).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength)
        && Aes256Gcm::from_key_slice(&[0u8; 16])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength)
        && Aes256Gcm::from_key_slice(&[0u8; 31])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength)
        && Aes256Gcm::from_key_slice(&[0u8; 33])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidKeyLength);

    let tag_err_ok = c128.decrypt(&nonce, aad, &[]).err().map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidTagLength)
        && c128.decrypt(&nonce, aad, &[0u8; 1]).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidTagLength)
        && c128
            .decrypt(&nonce, aad, &[0u8; 15])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidTagLength)
        && c256.decrypt(&nonce, aad, &[]).err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidTagLength)
        && c256
            .decrypt(&nonce, aad, &[0u8; 15])
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidTagLength);

    let r128 = Aes128Gcm::create_random().unwrap().clone();
    let k128 = Aes128Gcm::generate_key().unwrap();
    let n128 = Aes128Gcm::generate_nonce().unwrap();
    let s128 = r128.encrypt(&n128, aad, &pt).unwrap();
    let o128 = r128.decrypt(&n128, aad, &s128).unwrap();
    let s128_k = Aes128Gcm::from_key_slice(k128.as_ref())
        .unwrap()
        .encrypt(&n128, aad, &pt)
        .unwrap();
    let o128_k = Aes128Gcm::new(&k128).decrypt(&n128, aad, &s128_k).unwrap();

    let r256 = Aes256Gcm::create_random().unwrap().clone();
    let k256 = Aes256Gcm::generate_key().unwrap();
    let n256 = Aes256Gcm::generate_nonce().unwrap();
    let s256 = r256.encrypt(&n256, aad, &pt).unwrap();
    let o256 = r256.decrypt(&n256, aad, &s256).unwrap();
    let s256_k = Aes256Gcm::from_key_slice(k256.as_ref())
        .unwrap()
        .encrypt(&n256, aad, &pt)
        .unwrap();
    let o256_k = Aes256Gcm::new(&k256).decrypt(&n256, aad, &s256_k).unwrap();

    let meta_ok = Aes128Gcm::KEY_SIZE == 16
        && Aes128Gcm::NONCE_SIZE == 12
        && Aes128Gcm::TAG_SIZE == 16
        && Aes256Gcm::KEY_SIZE == 32
        && Aes256Gcm::NONCE_SIZE == 12
        && Aes256Gcm::TAG_SIZE == 16
        && o128 == pt
        && o128_k == pt
        && o256 == pt
        && o256_k == pt
        && format!("{c128:?}") == "Aes128Gcm([REDACTED])"
        && format!("{c256:?}") == "Aes256Gcm([REDACTED])";

    check(
        tamper128_ok && tamper256_ok && key_err_ok && tag_err_ok && meta_ok,
        "System::Security::Cryptography::Aes128Gcm / Aes256Gcm 1bit改ざんゼロクリア・異常系・Debug",
    );
}

pub fn run() {
    test_rfc8439_vector();
    test_boundaries_and_empty_inputs();
    test_tamper_zeroize_and_errors();
    test_fips197_aes_block_vectors();
    test_aes_gcm_nist_vectors();
    test_aes_gcm_boundaries();
    test_aes_gcm_tamper_zeroize_and_errors();
}
