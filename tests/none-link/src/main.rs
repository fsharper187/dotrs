#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

mod drivers;

use alloc::string::String;
use alloc::vec;
use core::hint::black_box;
use dotrs::System::Collections::{Dictionary, HashSet, List};
use dotrs::System::IO::Compression::{
    CompressionLevel, gzip_compress, gzip_decompress, zstd_compress, zstd_decompress,
};
use dotrs::System::Math;
use dotrs::System::Numerics::{BitOperations, Vector3};
use dotrs::System::Security::Cryptography::{
    AesCbc, Blake2b, MLDsa, MLDsaAlgorithm, MLKem, MLKemAlgorithm, Rsa, Sha3_256, Sha256,
};
use dotrs::System::Text::Json::JsonValue;
use dotrs::System::Text::{Toml, Yaml};
use dotrs::System::Threading::{Channel, Task, block_on};
use dotrs::System::Xml::XDocument;
use dotrs::runtime::{
    BareMetalConfig, exit_process, try_enter_bare_metal_mode, try_init_bare_metal,
    try_register_fs_driver, try_register_net_driver,
};

fn none_main() -> i32 {
    let mut score: usize = 0;

    // ランタイム初期化・ドライバ登録（DCE で後続が消えないよう結果を合算のみ行う）
    let cfg = BareMetalConfig::new()
        .with_heap(black_box(drivers::static_heap()))
        .with_console_write(drivers::console_write)
        .with_monotonic_micros(drivers::monotonic_micros);
    if try_init_bare_metal(cfg).is_ok() {
        score = score.saturating_add(1);
    }
    if try_register_fs_driver(drivers::fs_driver()).is_ok() {
        score = score.saturating_add(1);
    }
    if try_register_net_driver(drivers::net_driver()).is_ok() {
        score = score.saturating_add(1);
    }
    if try_enter_bare_metal_mode().is_ok() {
        score = score.saturating_add(1);
    }

    // 数学・Numerics（f32/f64 ソフトウェア演算の +soft-float 検証対象）
    let s = Math::sin(black_box(0.5));
    let c = Math::cos(black_box(0.5));
    let l = Math::log(black_box(2.0));
    let v = Vector3::new(black_box(3.0), black_box(4.0), black_box(0.0));
    if s.is_finite() && c.is_finite() && l.is_finite() && v.length() > 0.0 {
        score = score.saturating_add(1);
    }
    if BitOperations::pop_count_u32(black_box(0x1234_5678)) > 0 {
        score = score.saturating_add(1);
    }

    // コレクション
    let mut list: List<i32> = List::new();
    list.push(black_box(1));
    let mut dict: Dictionary<String, i32> = Dictionary::new();
    dict.insert(String::from("k"), black_box(2));
    let mut set: HashSet<String> = HashSet::new();
    set.insert(String::from("s"));
    score = score
        .saturating_add(list.len())
        .saturating_add(dict.len())
        .saturating_add(set.count());

    // データ形式
    if JsonValue::parse(black_box(r#"{"ok":true}"#)).is_ok() {
        score = score.saturating_add(1);
    }
    if Toml::parse(black_box("k = 1\n")).is_ok() {
        score = score.saturating_add(1);
    }
    if Yaml::parse(black_box("k: 1\n")).is_ok() {
        score = score.saturating_add(1);
    }
    if XDocument::parse(black_box("<r>1</r>")).is_ok() {
        score = score.saturating_add(1);
    }

    // 圧縮
    let sample = black_box(b"none-link-compression-sample");
    if let Ok(gz) = gzip_compress(sample, CompressionLevel::Fastest)
        && gzip_decompress(&gz).is_ok()
    {
        score = score.saturating_add(1);
    }
    if let Ok(zs) = zstd_compress(sample, CompressionLevel::Fastest)
        && zstd_decompress(&zs).is_ok()
    {
        score = score.saturating_add(1);
    }

    // 暗号・RSA・PQC
    let d1 = Sha256::hash(sample);
    let d2 = Sha3_256::hash(sample);
    let d3 = Blake2b::hash_256(sample);
    score = score
        .saturating_add(d1.len())
        .saturating_add(d2.len())
        .saturating_add(d3.len());
    if let Ok(ct) = AesCbc::encrypt_cbc_pkcs7(&[0x11; 16], &[0x22; 16], sample)
        && AesCbc::decrypt_cbc_pkcs7(&[0x11; 16], &[0x22; 16], &ct).is_ok()
    {
        score = score.saturating_add(1);
    }
    if Rsa::from_pkcs1_public_der(black_box(b"bad")).is_err() {
        score = score.saturating_add(1);
    }
    let seed64 = vec![black_box(7u8); 64];
    if let Ok(kem) = MLKem::import_private_seed(MLKemAlgorithm::MLKem768, &seed64)
        && let Ok((ct, _ss)) = kem.encapsulate()
        && kem.decapsulate(&ct).is_ok()
    {
        score = score.saturating_add(1);
    }
    let seed32 = vec![black_box(9u8); 32];
    if let Ok(dsa) = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa65, &seed32)
        && let Ok(sig) = dsa.sign_data(sample)
        && dsa.verify_data(sample, &sig).is_ok()
    {
        score = score.saturating_add(1);
    }

    // 非同期縮退
    let async_val = block_on(async {
        let (tx, rx) = Channel::create_bounded::<i32>(2);
        let _ = tx.try_send(black_box(9));
        let _ = Task::yield_now().await;
        rx.recv_async().await.unwrap_or(0)
    });
    if async_val == 9 {
        score = score.saturating_add(1);
    }

    exit_process(if black_box(score) > 0 { 0 } else { 1 })
}

dotrs::entry!(none_main);
