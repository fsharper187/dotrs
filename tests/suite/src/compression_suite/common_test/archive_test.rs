use alloc::format;
use alloc::vec::Vec;
use dotrs::System::Console;
use dotrs::System::Environment;
use dotrs::System::IO::Compression::{
    ArchiveQuota, CompressionErrorKind, FilenameEncoding, UnicodeNameNormalization,
};
use dotrs::System::IO::{Directory, File, TempDirectory};
use dotrs::System::Text::{Encoding, GlyphStyle};
use dotrs_compression::__internal::{
    CP437_TABLE, DecodedBy, NameDecodeInput, QuotaTracker, SafeRelativePath,
    compose_japanese_voiced_marks, decode_archive_name, decode_cp437, encode_cp437_strict,
    encode_zip_cp932_bytes, ensure_no_symlink_ancestors, is_apple_double_or_macos_meta,
    normalize_name_for_extract, should_compose_for_extract,
};

fn test_cp437_and_five_stage_encoding() {
    let cp437_table_ok = CP437_TABLE.first().copied() == Some('\0')
        && CP437_TABLE.get(0x41).copied() == Some('A')
        && CP437_TABLE.get(0x80).copied() == Some('Ç')
        && CP437_TABLE.get(0x9D).copied() == Some('¥')
        && CP437_TABLE.get(0xFF).copied() == Some('\u{00A0}');
    let cp437_dec = decode_cp437(&[0x41, 0x80, 0x9D, 0xFF]);
    let cp437_enc_ok = encode_cp437_strict("AÇ¥") == Some(Vec::from([0x41, 0x80, 0x9D]))
        && encode_cp437_strict("あ").is_none();

    let Ok(sjis_bytes) = Encoding::ShiftJis.encode("日本語_テスト.txt") else {
        crate::assert_true(false, "Shift_JIS テストバイト生成");
        return;
    };
    let Ok(euc_bytes) = Encoding::EucJp.encode("日本語ファイル名.txt") else {
        crate::assert_true(false, "EUC-JP テストバイト生成");
        return;
    };

    let raw_crc = dotrs::System::IO::Hashing::Crc32::hash_to_u32(&sjis_bytes);
    let stage1_hit = decode_archive_name(NameDecodeInput {
        raw_bytes: &sjis_bytes,
        unicode_extra_utf8: Some((raw_crc, "優先UTF8名.txt".as_bytes())),
        has_utf8_flag: false,
        mode: FilenameEncoding::Auto,
        glyph_style: GlyphStyle::Standard,
    });
    let stage1_bad_crc = decode_archive_name(NameDecodeInput {
        raw_bytes: "UTF8フラグ名.txt".as_bytes(),
        unicode_extra_utf8: Some((raw_crc ^ 1, "無視される名前".as_bytes())),
        has_utf8_flag: true,
        mode: FilenameEncoding::Auto,
        glyph_style: GlyphStyle::Standard,
    });
    let stage2_bit11_broken_sjis = decode_archive_name(NameDecodeInput {
        raw_bytes: &sjis_bytes,
        unicode_extra_utf8: None,
        has_utf8_flag: true,
        mode: FilenameEncoding::Auto,
        glyph_style: GlyphStyle::Standard,
    });
    let stage3_euc = decode_archive_name(NameDecodeInput {
        raw_bytes: &euc_bytes,
        unicode_extra_utf8: None,
        has_utf8_flag: false,
        mode: FilenameEncoding::Auto,
        glyph_style: GlyphStyle::Standard,
    });
    let stage3_cp437 = decode_archive_name(NameDecodeInput {
        raw_bytes: &[0x80, 0xF8, 0xFB],
        unicode_extra_utf8: None,
        has_utf8_flag: false,
        mode: FilenameEncoding::Auto,
        glyph_style: GlyphStyle::Standard,
    });
    let fixed_utf8_err = decode_archive_name(NameDecodeInput {
        raw_bytes: &sjis_bytes,
        unicode_extra_utf8: None,
        has_utf8_flag: false,
        mode: FilenameEncoding::Utf8,
        glyph_style: GlyphStyle::Standard,
    });
    let encode_cp932_ok = encode_zip_cp932_bytes("日本語_テスト.txt") == Ok(sjis_bytes.clone());
    let encode_cp932_err = matches!(
        encode_zip_cp932_bytes("😀"),
        Err(ref e) if e.kind() == CompressionErrorKind::EncodingFailed
    );

    let ok = cp437_table_ok
        && cp437_dec == "AÇ¥\u{00A0}"
        && cp437_enc_ok
        && stage1_hit
            == Ok((
                alloc::string::String::from("優先UTF8名.txt"),
                DecodedBy::InfoZipUnicodeExtra,
            ))
        && stage1_bad_crc
            == Ok((
                alloc::string::String::from("UTF8フラグ名.txt"),
                DecodedBy::Utf8Flag,
            ))
        && stage2_bit11_broken_sjis
            == Ok((
                alloc::string::String::from("日本語_テスト.txt"),
                DecodedBy::ShiftJis,
            ))
        && stage3_euc
            == Ok((
                alloc::string::String::from("日本語ファイル名.txt"),
                DecodedBy::EucJp,
            ))
        && stage3_cp437 == Ok((alloc::string::String::from("Ç°√"), DecodedBy::Cp437))
        && matches!(fixed_utf8_err, Err(ref e) if e.kind() == CompressionErrorKind::EncodingFailed)
        && encode_cp932_ok
        && encode_cp932_err;

    crate::assert_true(
        ok,
        "CP437 変換表・5段階ファイル名デコード(0x7075/Bit11不正非破壊/CP932/EUC-JP/CP437)・CP932符号化",
    );
}

fn test_nfd_voiced_marks_normalization() {
    let nfd_src =
        "か\u{3099}き\u{3099}う\u{3099}は\u{309A}ハ\u{309A}ワ\u{3099}ゝ\u{3099}ヽ\u{3099}";
    let composed = compose_japanese_voiced_marks(nfd_src);
    let standalone_src = "か\u{309B}ハ\u{309C}ｶ\u{FF9E}ﾊ\u{FF9F}";
    let standalone_kept = compose_japanese_voiced_marks(standalone_src);

    let auto_non_mac = should_compose_for_extract(UnicodeNameNormalization::Auto, false);
    let auto_mac = should_compose_for_extract(UnicodeNameNormalization::Auto, true);
    let preserve =
        normalize_name_for_extract("か\u{3099}", UnicodeNameNormalization::Preserve, true);
    let force_compose = normalize_name_for_extract(
        "ハ\u{309A}",
        UnicodeNameNormalization::ComposeVoicedMarks,
        false,
    );
    let auto_non_mac_name =
        normalize_name_for_extract("か\u{3099}", UnicodeNameNormalization::Auto, false);
    let expected_non_mac = if Environment::is_windows() {
        "が"
    } else {
        "か\u{3099}"
    };

    let meta_ok = is_apple_double_or_macos_meta("__MACOSX/._foo.txt")
        && is_apple_double_or_macos_meta("sub/._bar")
        && is_apple_double_or_macos_meta(".DS_Store")
        && !is_apple_double_or_macos_meta("sub/normal.txt")
        && !is_apple_double_or_macos_meta(".gitignore");

    crate::assert_true(
        composed == "がぎゔぱパヷゞヾ"
            && standalone_kept == standalone_src
            && auto_non_mac == Environment::is_windows()
            && auto_mac
            && preserve == "か\u{3099}"
            && force_compose == "パ"
            && auto_non_mac_name == expected_non_mac
            && meta_ok,
        "NFD 結合濁点/半濁点 3 モード正規化・単独濁点/半角カナ無変換保護・macOS メタ判定",
    );
}

fn test_safe_relative_path_and_quota() {
    let rejected_cases = [
        "../evil",
        "/etc/passwd",
        "C:\\Windows\\a",
        "\\\\srv\\share\\a",
        "foo\\..\\..\\bar",
        "sub/CON.txt",
        "aux",
        "LPT9.log",
        "",
        ".",
        "a\0b",
    ];
    let all_rejected = rejected_cases.iter().all(|raw| {
        matches!(
            SafeRelativePath::parse(raw),
            Err(ref e) if e.kind() == CompressionErrorKind::UnsafePath
        )
    });

    let valid_ok = match SafeRelativePath::parse("./sub\\dir/file.txt") {
        Ok(p) => {
            p.as_str() == "sub/dir/file.txt"
                && p.segments().len() == 3
                && SafeRelativePath::parse(".gitignore").is_ok()
        }
        Err(_) => false,
    };

    let quota = ArchiveQuota::new()
        .with_max_entries(Some(1))
        .with_max_entry_size(Some(70 * 1024))
        .with_max_total_size(Some(70 * 1024))
        .with_max_compression_ratio(Some(10));
    let mut tracker = QuotaTracker::new(quota);
    let q_entry1 = tracker.begin_entry(Some(1024)).is_ok();
    let q_below_thresh = tracker.record_written(64 * 1024, 10).is_ok();
    let q_ratio_exceed = matches!(
        tracker.record_written(1, 10),
        Err(ref e) if e.kind() == CompressionErrorKind::QuotaExceeded
    );
    let q_entries_exceed = matches!(
        tracker.begin_entry(Some(1)),
        Err(ref e) if e.kind() == CompressionErrorKind::QuotaExceeded
    );

    let mut tracker2 = QuotaTracker::new(ArchiveQuota::new().with_max_entry_size(Some(100)));
    let q_decl_exceed = matches!(
        tracker2.begin_entry(Some(101)),
        Err(ref e) if e.kind() == CompressionErrorKind::QuotaExceeded
    );

    crate::assert_true(
        all_rejected
            && valid_ok
            && q_entry1
            && q_below_thresh
            && q_ratio_exceed
            && q_entries_exceed
            && q_decl_exceed,
        "SafeRelativePath (Zip Slip / 予約名 / 制御文字遮断) および QuotaTracker 展開爆弾防御",
    );
}

fn test_symlink_ancestor_guard() {
    let Ok(temp) = TempDirectory::create() else {
        crate::assert_true(false, "一時ディレクトリ作成");
        return;
    };
    let dest = temp.path().join("dest");
    let outside = temp.path().join("outside");
    let create_dirs_ok =
        Directory::create_all(&dest).is_ok() && Directory::create_all(&outside).is_ok();

    let Ok(safe_rel) = SafeRelativePath::parse("a/b/ok.txt") else {
        crate::assert_true(false, "SafeRelativePath::parse");
        return;
    };
    let normal_res = ensure_no_symlink_ancestors(dest.as_path(), &safe_rel, true);
    let normal_ok = normal_res.is_ok() && dest.join("a").join("b").is_dir();

    let link_dir = dest.join("escape");
    let mut symlink_ok = true;
    match Directory::create_symlink(&outside, &link_dir) {
        Ok(()) => {
            if let Ok(evil_rel) = SafeRelativePath::parse("escape/evil.txt") {
                let blocked = ensure_no_symlink_ancestors(dest.as_path(), &evil_rel, true);
                if !matches!(blocked, Err(ref e) if e.kind() == CompressionErrorKind::UnsafePath) {
                    symlink_ok = false;
                }
            }
            let target_file = outside.join("secret.txt");
            let leaf_link = dest.join("leaf_link.txt");
            if File::write_all_bytes(&target_file, b"secret").is_ok()
                && File::create_symlink(&target_file, &leaf_link).is_ok()
                && let Ok(leaf_rel) = SafeRelativePath::parse("leaf_link.txt")
            {
                let blocked_leaf = ensure_no_symlink_ancestors(dest.as_path(), &leaf_rel, false);
                if !matches!(blocked_leaf, Err(ref e) if e.kind() == CompressionErrorKind::UnsafePath)
                {
                    symlink_ok = false;
                }
            }
        }
        Err(err) => {
            let note = format!(
                "注意: シンボリックリンク作成権限がないため踏台テストの一部をスキップしました ({err})"
            );
            Console::write_line(&note);
        }
    }

    crate::assert_true(
        create_dirs_ok && normal_ok && symlink_ok,
        "ensure_no_symlink_ancestors 通常経路作成およびシンボリックリンク踏台阻止",
    );
}

pub(super) fn run() {
    test_cp437_and_five_stage_encoding();
    test_nfd_voiced_marks_normalization();
    test_safe_relative_path_and_quota();
    test_symlink_ancestor_guard();
}
