use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use dotrs::System::Collections::{Dictionary, HashSet, List};
use dotrs::System::IO::Compression::{
    CompressionLevel, gzip_compress, gzip_decompress, zstd_compress, zstd_decompress,
};
use dotrs::System::Math;
use dotrs::System::Numerics::{BitOperations, Vector3};
use dotrs::System::Text::Encoding;
use dotrs::System::Text::Json::JsonValue;
use dotrs::System::Text::{Toml, Yaml};
use dotrs::System::Xml::XDocument;

use crate::Stats;

pub fn run_all(stats: &mut Stats) {
    // コレクション (List / Dictionary / HashSet)
    let mut list: List<i32> = List::new();
    list.push(10);
    list.push(20);
    list.push(30);
    let mut dict: Dictionary<String, i32> = Dictionary::new();
    dict.insert(String::from("alpha"), 1);
    dict.insert(String::from("beta"), 2);
    let mut set: HashSet<String> = HashSet::new();
    set.insert(String::from("uefi"));
    set.insert(String::from("bare"));
    let col_ok = list.len() == 3
        && list.get(1) == Some(&20)
        && dict.get("beta") == Some(&2)
        && set.contains("uefi")
        && !set.contains("missing");
    stats.record(col_ok, "Collections (List / Dictionary / HashSet)");

    // 文字列・Encoding (UTF-8 / Shift_JIS)
    let sample = "日本語UEFIテスト";
    let enc_ok = match Encoding::ShiftJis.encode(sample) {
        Ok(bytes) => Encoding::ShiftJis.decode(&bytes).ok().as_deref() == Some(sample),
        Err(_) => false,
    };
    stats.record(enc_ok, "Text::Encoding (Shift_JIS 往復変換)");

    // 0 ULP Math / Numerics
    let sin_half = Math::sin(core::f64::consts::FRAC_PI_6);
    let cos_zero = Math::cos(0.0);
    let v = Vector3::new(3.0, 4.0, 0.0);
    let math_ok = (sin_half - 0.5).abs() < 1e-12
        && (cos_zero - 1.0).abs() < 1e-15
        && (v.length() - 5.0).abs() < 1e-6
        && BitOperations::pop_count_u32(0b1011_0101u32) == 5;
    stats.record(math_ok, "Math / Numerics (sin/cos/Vector3/BitOperations)");

    // JSON / TOML / YAML / XML
    let json_ok = match JsonValue::parse(r#"{"name":"dotrs","ver":14}"#) {
        Ok(val) => {
            val.get("name").and_then(JsonValue::as_str) == Some("dotrs")
                && val.get("ver").and_then(JsonValue::as_i64) == Some(14)
        }
        Err(_) => false,
    };
    let toml_ok = Toml::parse("title = \"uefi\"\nport = 80\n").is_ok();
    let yaml_ok = Yaml::parse("mode: bare\nflag: true\n").is_ok();
    let xml_ok = match XDocument::parse("<root><item>ok</item></root>") {
        Ok(doc) => doc.root().is_some_and(|r| r.name().local_name() == "root"),
        Err(_) => false,
    };
    stats.record(
        json_ok && toml_ok && yaml_ok && xml_ok,
        "Formats (JSON / TOML / YAML / XML)",
    );

    // 圧縮 (GZip/Deflate ＆ Zstandard)
    let payload: Vec<u8> = vec![b'A'; 256];
    let gz_ok = match gzip_compress(&payload, CompressionLevel::Fastest) {
        Ok(c) => gzip_decompress(&c).ok().as_deref() == Some(payload.as_slice()),
        Err(_) => false,
    };
    let zstd_ok = match zstd_compress(&payload, CompressionLevel::Fastest) {
        Ok(c) => zstd_decompress(&c).ok().as_deref() == Some(payload.as_slice()),
        Err(_) => false,
    };
    stats.record(gz_ok && zstd_ok, "Compression (GZip / Zstandard 往復)");
}
