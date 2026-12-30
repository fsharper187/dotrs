use alloc::vec;

use dotrs::System::Security::Cryptography::{
    AesCbc, Blake2b, MLDsa, MLDsaAlgorithm, MLKem, MLKemAlgorithm, Rsa, RsaEncryptionPadding,
    Sha3_256, Sha256,
};
use dotrs::System::Threading::{Channel, Task, block_on};

use crate::Stats;

fn seq_bytes(start: u8, len: usize) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec::Vec::with_capacity(len);
    for i in 0..len {
        out.push(start.wrapping_add(i as u8));
    }
    out
}

pub fn run_all(stats: &mut Stats) {
    // 暗号プリミティブ (SHA-256 / SHA3-256 / BLAKE2b / AES-CBC)
    let sha = Sha256::hash(b"dotrs-uefi");
    let sha3 = Sha3_256::hash(b"dotrs-uefi");
    let b2b = Blake2b::hash_256(b"dotrs-uefi");
    let key = [0x11u8; 16];
    let iv = [0x22u8; 16];
    let cbc_ok = match AesCbc::encrypt_cbc_pkcs7(&key, &iv, b"hello-uefi-cbc") {
        Ok(ct) => {
            AesCbc::decrypt_cbc_pkcs7(&key, &iv, &ct).ok().as_deref() == Some(b"hello-uefi-cbc")
        }
        Err(_) => false,
    };
    stats.record(
        sha.len() == 32 && sha3.len() == 32 && b2b.len() == 32 && cbc_ok,
        "Cryptography (SHA-256 / SHA3-256 / BLAKE2b / AES-CBC)",
    );

    // RSA API 検証（鍵長定数・不正 DER の Panic-Free Err）
    let rsa_ok = Rsa::from_pkcs1_public_der(b"invalid-der").is_err()
        && RsaEncryptionPadding::oaep_sha256() == RsaEncryptionPadding::oaep_sha256();
    stats.record(rsa_ok, "Cryptography::Rsa (OAEP 定数・不正入力 Err)");

    // PQC (ML-KEM-768 / ML-DSA-65)
    let seed64 = seq_bytes(1, 64);
    let mlkem_ok = match MLKem::import_private_seed(MLKemAlgorithm::MLKem768, &seed64) {
        Ok(kem) => match kem.encapsulate() {
            Ok((ct, ss_enc)) => match kem.decapsulate(&ct) {
                Ok(ss_dec) => ss_enc == ss_dec && ss_enc.len() == 32,
                Err(_) => false,
            },
            Err(_) => false,
        },
        Err(_) => false,
    };
    let seed32 = seq_bytes(5, 32);
    let msg = b"uefi-mldsa65-msg";
    let mldsa_ok = match MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa65, &seed32) {
        Ok(dsa) => match dsa.sign_data(msg) {
            Ok(sig) => dsa.verify_data(msg, &sig) == Ok(true),
            Err(_) => false,
        },
        Err(_) => false,
    };
    stats.record(
        mlkem_ok && mldsa_ok,
        "Cryptography::Pqc (ML-KEM-768 / ML-DSA-65)",
    );

    // block_on カレントスレッド縮退 + Channel + Task::yield_now
    let async_val = block_on(async {
        let (tx, rx) = Channel::create_bounded::<i32>(4);
        let _ = tx.try_send(42);
        let _ = Task::yield_now().await;
        let received = rx.recv_async().await.unwrap_or(0);
        let extra = vec![1i32, 2, 3].into_iter().sum::<i32>();
        received.saturating_add(extra)
    });
    stats.record(
        async_val == 48,
        "Threading::block_on (カレントスレッド縮退・Channel・yield)",
    );
}
