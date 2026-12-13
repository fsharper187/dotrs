use alloc::vec::Vec;
use dotrs::System::IO::Hashing::{Crc32, XxHash64};

use super::check;

fn build_sample_data(len: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(len);
    for i in 0..len {
        buf.push(((i.wrapping_mul(37)).wrapping_add(13) ^ (i >> 3)) as u8);
    }
    buf
}

fn test_crc32() {
    let empty = Crc32::hash_to_u32(b"");
    let ieee = Crc32::hash_to_u32(b"123456789");
    let le = Crc32::hash_le_bytes(b"123456789");
    let be = Crc32::hash_be_bytes(b"123456789");

    let mut stream = Crc32::default();
    stream.update(b"1234");
    let mid = stream.current_hash_u32();
    stream.update(b"56789");
    let streamed = stream.finalize();

    let mut chained = Crc32::with_initial(mid);
    chained.update(b"56789");
    let chained_val = chained.finalize();

    let mut resetter = Crc32::new();
    resetter.update(b"discarded");
    resetter.reset();
    resetter.update(b"123456789");
    let after_reset_le = resetter.finalize_le_bytes();
    let after_reset_be = resetter.finalize_be_bytes();

    check(
        empty == 0x0000_0000
            && ieee == 0xCBF4_3926
            && le == [0x26, 0x39, 0xF4, 0xCB]
            && be == [0xCB, 0xF4, 0x39, 0x26]
            && streamed == 0xCBF4_3926
            && chained_val == 0xCBF4_3926
            && after_reset_le == le
            && after_reset_be == be,
        "System::IO::Hashing::Crc32 (IEEEベクタ・分割update・with_initialチェイン・LE/BE・reset)",
    );
}

fn test_xxhash64() {
    let empty_0 = XxHash64::hash_to_u64(b"");
    let empty_prime = XxHash64::hash_with_seed_to_u64(b"", 0x9E37_79B1);
    let abc = XxHash64::hash_to_u64(b"abc");
    let hello = XxHash64::hash_to_u64(b"hello world");
    let fox = XxHash64::hash_to_u64(b"The quick brown fox jumps over the lazy dog");

    let vectors_ok = empty_0 == 0xEF46_DB37_51D8_E999
        && empty_prime == 0xAC75_FDA2_929B_17EF
        && abc == 0x44BC_2CF5_AD77_0999
        && hello == 0x45AB_6734_B21E_6968
        && fox == 0x0B24_2D36_1FDA_71BC;

    let mut streaming_ok = true;
    let lengths = [0usize, 1, 3, 4, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 256];
    for &len in &lengths {
        let data = build_sample_data(len);
        for &seed in &[0u64, 0x1234_5678_9ABC_DEF0] {
            let expected = XxHash64::hash_with_seed_to_u64(&data, seed);
            let mut h = XxHash64::with_seed(seed);
            let mut pos = 0usize;
            let mut step = 1usize;
            while pos < data.len() {
                let end = pos.saturating_add(step).min(data.len());
                if let Some(chunk) = data.get(pos..end) {
                    h.update(chunk);
                }
                pos = end;
                step = (step % 7) + 1;
            }
            if h.current_hash_u64() != expected || h.finalize() != expected {
                streaming_ok = false;
            }
        }
    }

    let mut r = XxHash64::with_seed(0xCAFE_BABE);
    r.update(b"first-pass");
    r.reset();
    r.update(b"payload-32-bytes-boundary-check!!");
    let seeded_ok = r.current_hash_u64()
        == XxHash64::hash_with_seed_to_u64(b"payload-32-bytes-boundary-check!!", 0xCAFE_BABE);

    r.reset_with_seed(0);
    r.update(b"abc");
    let le = r.clone().finalize_le_bytes();
    let be = r.finalize_be_bytes();
    let bytes_ok = le == abc.to_le_bytes() && be == abc.to_be_bytes();

    let def = XxHash64::default();
    let default_ok = def.finalize() == empty_0;

    check(
        vectors_ok && streaming_ok && seeded_ok && bytes_ok && default_ok,
        "System::IO::Hashing::XxHash64 (公式ベクタ・任意シード・1〜7B不均一分割・32B境界・LE/BE)",
    );
}

pub(super) fn run() {
    test_crc32();
    test_xxhash64();
}
