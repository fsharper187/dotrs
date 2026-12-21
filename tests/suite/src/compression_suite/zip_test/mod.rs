use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::Compression::{
    CompressionError, CompressionErrorKind, CompressionLevel, CompressionResult, ZipArchive,
    ZipArchiveMode, ZipCompressionMethod, ZipEntryOptions, ZipOpenOptions, deflate_compress,
    zstd_compress,
};
use dotrs::System::IO::Hashing::Crc32;
use dotrs::System::IO::{Cursor, IoErrorKind, Read};
use dotrs::System::Text::{Encoding, GlyphStyle};
use dotrs::System::UtcDateTime;

mod write_file_test;

pub(super) struct TestZipItem<'a> {
    raw_name: &'a [u8],
    method: u16,
    gp_flag: u16,
    host_os: u8,
    ext_attr: u32,
    dos_time: u16,
    dos_date: u16,
    crc32: u32,
    uncomp_size: u64,
    comp_data: &'a [u8],
    lfh_extra: &'a [u8],
    cd_extra: &'a [u8],
}

fn item_meta<'a>(
    raw_name: &'a [u8],
    gp_flag: u16,
    host_os: u8,
    cd_extra: &'a [u8],
) -> TestZipItem<'a> {
    TestZipItem {
        raw_name,
        method: 0,
        gp_flag,
        host_os,
        ext_attr: 0,
        dos_time: 0,
        dos_date: 0,
        crc32: 0,
        uncomp_size: 0,
        comp_data: &[],
        lfh_extra: &[],
        cd_extra,
    }
}

pub(super) fn item_file<'a>(
    raw_name: &'a [u8],
    method: u16,
    host_os: u8,
    ext_attr: u32,
    dos: (u16, u16),
    plain: &[u8],
    comp_data: &'a [u8],
    lfh_extra: &'a [u8],
    cd_extra: &'a [u8],
) -> TestZipItem<'a> {
    TestZipItem {
        raw_name,
        method,
        gp_flag: 0x0800,
        host_os,
        ext_attr,
        dos_time: dos.0,
        dos_date: dos.1,
        crc32: Crc32::hash_to_u32(plain),
        uncomp_size: plain.len() as u64,
        comp_data,
        lfh_extra,
        cd_extra,
    }
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_common_fields(out: &mut Vec<u8>, ver: u16, it: &TestZipItem<'_>, zip64: bool) {
    push_u16(out, ver);
    push_u16(out, it.gp_flag);
    push_u16(out, it.method);
    push_u16(out, it.dos_time);
    push_u16(out, it.dos_date);
    push_u32(out, it.crc32);
    push_u32(
        out,
        if zip64 {
            0xFFFF_FFFF
        } else {
            it.comp_data.len() as u32
        },
    );
    push_u32(
        out,
        if zip64 {
            0xFFFF_FFFF
        } else {
            it.uncomp_size as u32
        },
    );
}

pub(super) fn build_test_zip(items: &[TestZipItem<'_>], zip64: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offsets = Vec::with_capacity(items.len());
    let ver = if zip64 { 45u16 } else { 20u16 };
    for it in items {
        offsets.push(out.len() as u64);
        push_u32(&mut out, 0x0403_4B50);
        write_common_fields(&mut out, ver, it, zip64);
        push_u16(&mut out, it.raw_name.len() as u16);
        push_u16(&mut out, it.lfh_extra.len() as u16);
        out.extend_from_slice(it.raw_name);
        out.extend_from_slice(it.lfh_extra);
        out.extend_from_slice(it.comp_data);
    }

    let cd_offset = out.len() as u64;
    for (idx, it) in items.iter().enumerate() {
        let off = offsets.get(idx).copied().unwrap_or(0);
        let mut cd_extra = it.cd_extra.to_vec();
        if zip64 {
            push_u16(&mut cd_extra, 0x0001);
            push_u16(&mut cd_extra, 24);
            push_u64(&mut cd_extra, it.uncomp_size);
            push_u64(&mut cd_extra, it.comp_data.len() as u64);
            push_u64(&mut cd_extra, off);
        }
        push_u32(&mut out, 0x0201_4B50);
        push_u16(&mut out, (u16::from(it.host_os) << 8) | ver);
        write_common_fields(&mut out, ver, it, zip64);
        push_u16(&mut out, it.raw_name.len() as u16);
        push_u16(&mut out, cd_extra.len() as u16);
        push_u32(&mut out, 0);
        push_u16(&mut out, 0);
        push_u32(&mut out, it.ext_attr);
        push_u32(&mut out, if zip64 { 0xFFFF_FFFF } else { off as u32 });
        out.extend_from_slice(it.raw_name);
        out.extend_from_slice(&cd_extra);
    }

    let cd_size = (out.len() as u64).saturating_sub(cd_offset);
    if zip64 {
        let z64_off = out.len() as u64;
        push_u32(&mut out, 0x0606_4B50);
        push_u64(&mut out, 44);
        push_u32(&mut out, 0x002D_002D);
        push_u64(&mut out, 0);
        push_u64(&mut out, items.len() as u64);
        push_u64(&mut out, items.len() as u64);
        push_u64(&mut out, cd_size);
        push_u64(&mut out, cd_offset);
        push_u32(&mut out, 0x0706_4B50);
        push_u32(&mut out, 0);
        push_u64(&mut out, z64_off);
        push_u32(&mut out, 1);
    }

    push_u32(&mut out, 0x0605_4B50);
    push_u32(&mut out, 0);
    let cnt16 = if zip64 { 0xFFFF } else { items.len() as u16 };
    push_u16(&mut out, cnt16);
    push_u16(&mut out, cnt16);
    push_u32(&mut out, if zip64 { 0xFFFF_FFFF } else { cd_size as u32 });
    push_u32(&mut out, if zip64 { 0xFFFF_FFFF } else { cd_offset as u32 });
    push_u16(&mut out, 0);
    out
}

pub(super) fn read_entry_bytes<S: dotrs::System::IO::Read + dotrs::System::IO::Seek>(
    archive: &mut ZipArchive<S>,
    index: usize,
) -> CompressionResult<Vec<u8>> {
    let mut reader = archive.open_entry(index)?;
    let mut out = Vec::new();
    reader
        .read_to_end(&mut out)
        .map_err(CompressionError::from)?;
    Ok(out)
}

fn test_zip_methods_and_metadata() {
    let p_stored = b"Stored method payload 0123456789!";
    let p_deflate = b"Deflate method payload repeated repeated repeated XYZ!";
    let p_zstd = b"Zstandard method 93 payload repeated repeated repeated ABCDEF!";
    let (Ok(comp_def), Ok(comp_zstd), Ok(comp_empty_def)) = (
        deflate_compress(p_deflate, CompressionLevel::Optimal),
        zstd_compress(p_zstd, CompressionLevel::Optimal),
        deflate_compress(&[], CompressionLevel::Fastest),
    ) else {
        crate::assert_true(false, "テスト用圧縮データ生成");
        return;
    };

    let mut ext_ts = vec![0x55, 0x54, 0x05, 0x00, 0x01];
    ext_ts.extend_from_slice(&1_742_049_021i32.to_le_bytes());
    let mut ntfs_ts = vec![0x0A, 0x00, 32, 0, 0, 0, 0, 0, 0x01, 0x00, 24, 0];
    push_u64(
        &mut ntfs_ts,
        ((1_750_000_000i128 * 10_000_000) + 116_444_736_000_000_000) as u64,
    );
    push_u64(&mut ntfs_ts, 0);
    push_u64(&mut ntfs_ts, 0);

    let dos = (
        (14u16 << 11) | (30u16 << 5) | 10u16,
        (46u16 << 9) | (3u16 << 5) | 15u16,
    );
    let items = [
        item_file(
            b"stored.txt",
            ZipCompressionMethod::Stored.as_u16(),
            0,
            0x21,
            dos,
            p_stored,
            p_stored,
            b"LFHEXTRA",
            &[],
        ),
        item_file(
            b"sub/deflate.bin",
            ZipCompressionMethod::Deflate.as_u16(),
            3,
            (0o100644u32) << 16,
            dos,
            p_deflate,
            &comp_def,
            &[],
            &ext_ts,
        ),
        item_file(
            b"zstd.dat",
            ZipCompressionMethod::Zstandard.as_u16(),
            0,
            0x20,
            dos,
            p_zstd,
            &comp_zstd,
            &[],
            &ntfs_ts,
        ),
        item_file(
            b"empty.txt",
            8,
            0,
            0,
            (0, 0),
            &[],
            &comp_empty_def,
            &[],
            &[],
        ),
    ];

    let zip_bytes = build_test_zip(&items, false);
    let entry_opt = ZipEntryOptions::new().with_method(ZipCompressionMethod::Zstandard);
    let Ok(mut archive) = ZipArchive::open(Cursor::new(zip_bytes)) else {
        crate::assert_true(false, "ZipArchive::open");
        return;
    };

    let meta_ok = archive.mode() == ZipArchiveMode::Read
        && archive.entry_count() == 4
        && !archive.is_macos_origin()
        && entry_opt.method == ZipCompressionMethod::Zstandard
        && archive
            .get_entry("stored.txt")
            .map(|e| e.external_attributes())
            == Some(0x21)
        && archive
            .get_entry("stored.txt")
            .and_then(|e| e.last_write_time())
            == UtcDateTime::from_ymd_hms(2026, 3, 15, 14, 30, 20)
        && archive
            .get_entry("sub/deflate.bin")
            .and_then(|e| e.last_write_time())
            == Some(UtcDateTime::from_unix_secs(1_742_049_021))
        && archive
            .get_entry("zstd.dat")
            .and_then(|e| e.last_write_time())
            == Some(UtcDateTime::from_unix_secs(1_750_000_000))
        && archive.get_entry("empty.txt").map(|e| e.is_directory()) == Some(false);

    let d0 = read_entry_bytes(&mut archive, 0);
    let d1 = archive
        .open_entry_by_name("sub/deflate.bin")
        .and_then(|mut r| {
            let mut v = Vec::new();
            r.read_to_end(&mut v).map_err(CompressionError::from)?;
            Ok(v)
        });
    let d2 = read_entry_bytes(&mut archive, 2);
    let d3 = read_entry_bytes(&mut archive, 3);

    crate::assert_true(
        meta_ok
            && d0.as_deref() == Ok(p_stored.as_slice())
            && d1.as_deref() == Ok(p_deflate.as_slice())
            && d2.as_deref() == Ok(p_zstd.as_slice())
            && d3.as_deref() == Ok(&[])
            && !archive.into_inner().into_inner().is_empty(),
        "ZIP Method 0/8/93 展開・空ファイル・LFH extra スキップ・DOS/0x5455/0x000A 時刻・属性検証",
    );
}

fn make_7075(crc: u32, utf8: &[u8]) -> Vec<u8> {
    let mut v = vec![0x75, 0x70];
    push_u16(&mut v, (5 + utf8.len()) as u16);
    v.push(1);
    push_u32(&mut v, crc);
    v.extend_from_slice(utf8);
    v
}

fn test_zip_five_stage_encoding_and_nfd() {
    let (Ok(sjis_wave), Ok(euc_name)) = (
        Encoding::ShiftJis.encode("日本語〜波.txt"),
        Encoding::EucJp.encode("EUC日本語.txt"),
    ) else {
        crate::assert_true(false, "Shift_JIS / EUC-JP テストバイト生成");
        return;
    };
    let extra_hit = make_7075(Crc32::hash_to_u32(&sjis_wave), "拡張UTF8名.txt".as_bytes());
    let extra_bad = make_7075(0xDEAD_BEEF, "採用されない.txt".as_bytes());
    let cp437_raw = [0x80u8, 0xF8, 0xFB];
    let nfd_raw = "か\u{3099}_は\u{309A}_゛_ﾞ.txt".as_bytes();
    let items = [
        item_meta(&sjis_wave, 0, 0, &extra_hit),
        item_meta("フォールバック.txt".as_bytes(), 0x0800, 0, &extra_bad),
        item_meta(&sjis_wave, 0x0800, 0, &[]),
        item_meta(&euc_name, 0, 3, &[]),
        item_meta(&cp437_raw, 0, 0, &[]),
        item_meta(nfd_raw, 0x0800, 19, &[]),
    ];

    let zip_bytes = build_test_zip(&items, false);
    let Ok(arch_std) = ZipArchive::open(Cursor::new(zip_bytes.clone())) else {
        crate::assert_true(false, "5段階エンコーディング ZIP オープン");
        return;
    };
    let jis_opts = ZipOpenOptions::new().with_glyph_style(GlyphStyle::PreferJisStandard);
    let Ok(arch_jis) = ZipArchive::open_with_options(Cursor::new(zip_bytes), jis_opts) else {
        crate::assert_true(false, "GlyphStyle::PreferJisStandard ZIP オープン");
        return;
    };

    let e = arch_std.entries();
    let names_ok = e.first().map(|x| x.name()) == Some("拡張UTF8名.txt")
        && e.get(1).map(|x| x.name()) == Some("フォールバック.txt")
        && e.get(2).map(|x| x.name()) == Some("日本語～波.txt")
        && arch_jis.entries().get(2).map(|x| x.name()) == Some("日本語〜波.txt")
        && e.get(3).map(|x| x.name()) == Some("EUC日本語.txt")
        && e.get(4).map(|x| x.name()) == Some("Ç°√")
        && e.get(5).map(|x| x.name()) == Some("か\u{3099}_は\u{309A}_゛_ﾞ.txt")
        && e.get(5).map(|x| x.composed_name()).as_deref() == Some("が_ぱ_゛_ﾞ.txt")
        && e.get(5).map(|x| x.host_os()) == Some(19)
        && arch_std.is_macos_origin();

    crate::assert_true(
        names_ok,
        "ZIP 5段階文字化け防止(0x7075/Bit11不正救済/CP932波ダッシュ/EUC-JP/CP437)・NFD/macOS判定",
    );
}

fn test_zip_zip64_and_security_errors() {
    let payload = b"ZIP64 payload verification data";
    let z64_item = item_file(b"z64.txt", 0, 0, 0, (0, 0), payload, payload, &[], &[]);
    let z64_ok = match ZipArchive::open(Cursor::new(build_test_zip(&[z64_item], true))) {
        Ok(mut arch) => read_entry_bytes(&mut arch, 0).as_deref() == Ok(payload.as_slice()),
        Err(_) => false,
    };

    let mut bad_crc = item_file(b"badcrc.txt", 0, 0, 0, (0, 0), b"abc", b"abc", &[], &[]);
    bad_crc.crc32 ^= 1;
    let bad_crc_ok = match ZipArchive::open(Cursor::new(build_test_zip(&[bad_crc], false))) {
        Ok(mut arch) => match arch.open_entry(0) {
            Ok(mut r) => {
                matches!(r.read_to_end(&mut Vec::new()), Err(ref e) if e.kind() == IoErrorKind::InvalidData)
            }
            Err(_) => false,
        },
        Err(_) => false,
    };

    let enc_item = item_meta(b"enc.txt", 0x0001, 0, &[]);
    let mut unsup_item = item_meta(b"bzip2.bin", 0, 0, &[]);
    unsup_item.method = 12;
    let reject_ok =
        match ZipArchive::open(Cursor::new(build_test_zip(&[enc_item, unsup_item], false))) {
            Ok(mut arch) => {
                let enc_flag = arch.entries().first().map(|e| e.is_encrypted()) == Some(true);
                let e0_ok = matches!(
                    arch.open_entry(0),
                    Err(ref e) if e.kind() == CompressionErrorKind::UnsupportedFeature
                );
                let e1_ok = matches!(
                    arch.open_entry(1),
                    Err(ref e) if e.kind() == CompressionErrorKind::UnsupportedMethod
                );
                enc_flag && e0_ok && e1_ok
            }
            Err(_) => false,
        };

    let corrupt_eocd = matches!(
        ZipArchive::open(Cursor::new(vec![0x50u8; 32])),
        Err(ref e) if e.kind() == CompressionErrorKind::CorruptData
    );

    crate::assert_true(
        z64_ok && bad_crc_ok && reject_ok && corrupt_eocd,
        "ZIP64(0x0001/EOCD64) 読取・CRC32 改ざん検出・暗号化(Bit0)/未対応メソッド/破損EOCD 拒否",
    );
}

pub fn run() {
    test_zip_methods_and_metadata();
    test_zip_five_stage_encoding_and_nfd();
    test_zip_zip64_and_security_errors();
    write_file_test::run();
}
