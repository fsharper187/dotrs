use alloc::format;
use alloc::vec::Vec;
use dotrs_core::System::{Console, Convert};
use dotrs_crypto::System::Security::Cryptography::{ChaCha20Poly1305, CryptoErrorKind};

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

pub fn run() {
    test_rfc8439_vector();
    test_boundaries_and_empty_inputs();
    test_tamper_zeroize_and_errors();
}
