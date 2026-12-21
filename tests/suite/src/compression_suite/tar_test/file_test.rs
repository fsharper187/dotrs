use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Console;
use dotrs::System::Formats::Tar::{
    TarCompression, TarCreateOptions, TarEntry, TarEntryType, TarFile, TarWriter,
};
use dotrs::System::IO::Compression::{
    ArchiveQuota, CompressionErrorKind, CompressionLevel, CompressionMode, ExtractOptions,
    GZipStream, SymlinkPolicy, UnicodeNameNormalization,
};
use dotrs::System::IO::{Cursor, Directory, File, TempDirectory};
use dotrs::System::Threading::{CancellationTokenSource, block_on};
use dotrs::System::UtcDateTime;

fn verify_extracted_tar_dir(
    out_dir: &dotrs::System::IO::PathBuf,
    fixed_time: UtcDateTime,
    with_base: bool,
) -> bool {
    let base = if with_base {
        out_dir.join("src_root")
    } else {
        out_dir.clone()
    };
    let ro_dst = base.join("階層").join("読み取り専用.txt");
    let rw_dst = base.join("通常ファイル.txt");
    let ok = matches!(
        (File::read_all_text(&ro_dst), File::read_all_text(&rw_dst), File::metadata(&ro_dst)),
        (Ok(t1), Ok(t2), Ok(m1)) if t1 == "readonly tar content" && t2 == "normal tar content"
            && m1.is_readonly() && m1.modified().map(|t| t.unix_secs()) == Some(fixed_time.unix_secs())
    );
    let _ = File::set_readonly(&ro_dst, false);
    ok
}

fn test_tar_file_formats_and_magic_roundtrip() {
    let Ok(temp) = TempDirectory::create() else {
        crate::assert_true(false, "TempDirectory");
        return;
    };
    let src_dir = temp.path().join("src_root");
    let sub_dir = src_dir.join("階層");
    let (ro_src, rw_src) = (
        sub_dir.join("読み取り専用.txt"),
        src_dir.join("通常ファイル.txt"),
    );
    let fixed_time =
        UtcDateTime::from_ymd_hms(2026, 4, 1, 12, 34, 56).unwrap_or(UtcDateTime::UNIX_EPOCH);

    let setup_ok = Directory::create_all(&sub_dir).is_ok()
        && File::write_all_text(&ro_src, "readonly tar content").is_ok()
        && File::write_all_text(&rw_src, "normal tar content").is_ok()
        && File::set_modified(&ro_src, fixed_time).is_ok()
        && File::set_readonly(&ro_src, true).is_ok();

    let (p_tar, p_tgz_long, p_tgz, p_zst_long, p_tzst) = (
        temp.path().join("out.tar"),
        temp.path().join("out.tar.gz"),
        temp.path().join("out.tgz"),
        temp.path().join("out.tar.zst"),
        temp.path().join("out.tzst"),
    );
    let opts_base = TarCreateOptions::new()
        .with_level(CompressionLevel::Fastest)
        .with_include_base_dir(true);
    let create_ok = TarFile::create_from_directory_with_options(&src_dir, &p_tar, opts_base)
        .is_ok()
        && TarFile::create_from_directory(&src_dir, &p_tgz_long).is_ok()
        && TarFile::create_from_directory_with_options(&src_dir, &p_tgz, opts_base).is_ok()
        && TarFile::create_from_directory(&src_dir, &p_zst_long).is_ok()
        && TarFile::create_from_directory_with_options(
            &src_dir,
            &p_tzst,
            TarCreateOptions::new().with_compression(TarCompression::Zstandard),
        )
        .is_ok();

    let magic_ok = matches!(File::read_all_bytes(&p_tgz), Ok(b) if b.get(..2) == Some([0x1F, 0x8B].as_slice()))
        && matches!(File::read_all_bytes(&p_tzst), Ok(b) if b.get(..4) == Some([0x28, 0xB5, 0x2F, 0xFD].as_slice()));

    let (dat_gz, dat_zst) = (
        temp.path().join("mystery_gz.dat"),
        temp.path().join("mystery_zst.dat"),
    );
    let copy_ok = File::copy(&p_tgz_long, &dat_gz, true).is_ok()
        && File::copy(&p_zst_long, &dat_zst, true).is_ok();

    let ext_opts = ExtractOptions::new()
        .with_preserve_modified_time(true)
        .with_preserve_readonly(true);
    let mut extract_ok = true;
    for (idx, (arch, with_base)) in [
        (&p_tar, true),
        (&p_tgz_long, false),
        (&p_tgz, true),
        (&p_zst_long, false),
        (&p_tzst, false),
        (&dat_gz, false),
        (&dat_zst, false),
    ]
    .iter()
    .enumerate()
    {
        let out_dir = temp.path().join(format!("ext_{idx}"));
        if TarFile::extract_to_directory_with_options(*arch, &out_dir, ext_opts).is_err()
            || !verify_extracted_tar_dir(&out_dir, fixed_time, *with_base)
        {
            extract_ok = false;
            break;
        }
    }

    let _ = File::set_readonly(&ro_src, false);
    crate::assert_true(
        setup_ok && create_ok && magic_ok && copy_ok && extract_ok,
        "TarFile .tar/.tar.gz/.tgz/.tar.zst/.tzst 往復・マジック自動判別(.dat)・readonly/mtime保持",
    );
}

fn test_tar_file_nfd_retroactive_and_modes() {
    let Ok(temp) = TempDirectory::create() else {
        crate::assert_true(false, "TempDirectory");
        return;
    };
    let (Ok(mut d_nfd), Ok(mut f_before), Ok(mut f_plain), Ok(mut f_apple), Ok(mut f_after)) = (
        TarEntry::new(TarEntryType::Directory, "フォルダ_か\u{3099}/"),
        TarEntry::new(
            TarEntryType::RegularFile,
            "フォルダ_か\u{3099}/か\u{3099}.txt",
        ),
        TarEntry::new(TarEntryType::RegularFile, "フォルダ_か\u{3099}/plain.txt"),
        TarEntry::new(
            TarEntryType::RegularFile,
            "フォルダ_か\u{3099}/._か\u{3099}.txt",
        ),
        TarEntry::new(
            TarEntryType::RegularFile,
            "フォルダ_か\u{3099}/は\u{309A}.txt",
        ),
    ) else {
        crate::assert_true(false, "TarEntry::new NFD");
        return;
    };
    d_nfd.set_mode(0o755);
    f_before.set_mode(0o444);
    f_before.set_data(b"first_nfd".to_vec());
    f_plain.set_data(b"plain_child".to_vec());
    f_apple.set_data(b"appledouble".to_vec());
    f_after.set_data(b"after_macos".to_vec());

    let mut w = TarWriter::new(Cursor::new(Vec::new()));
    let w_ok = w.write_entry(&d_nfd).is_ok()
        && w.write_entry(&f_before).is_ok()
        && w.write_entry(&f_plain).is_ok()
        && w.write_entry(&f_apple).is_ok()
        && w.write_entry(&f_after).is_ok();
    let Ok(cur) = w.finish() else {
        return;
    };

    let (nfd_tar, nfd_out) = (
        temp.path().join("macos_retro.tar"),
        temp.path().join("nfd_out"),
    );
    let auto_ok = w_ok
        && File::write_all_bytes(&nfd_tar, cur.get_ref()).is_ok()
        && TarFile::extract_to_directory_with_options(
            &nfd_tar,
            &nfd_out,
            ExtractOptions::new().with_preserve_readonly(true),
        )
        .is_ok();

    let composed_dir = nfd_out.join("フォルダ_が");
    let composed_first = composed_dir.join("が.txt");
    let composed_plain = composed_dir.join("plain.txt");
    let composed_after = composed_dir.join("ぱ.txt");
    let verify_retro_ok = File::read_all_text(&composed_first).as_deref() == Ok("first_nfd")
        && File::metadata(&composed_first).is_ok_and(|m| m.is_readonly())
        && File::read_all_text(&composed_plain).as_deref() == Ok("plain_child")
        && File::read_all_text(&composed_after).as_deref() == Ok("after_macos")
        && !nfd_out.join("フォルダ_か\u{3099}").exists();
    let _ = File::set_readonly(&composed_first, false);

    let Ok(mut f_force) = TarEntry::new(TarEntryType::RegularFile, "強制_か\u{3099}.txt") else {
        return;
    };
    f_force.set_data(b"forced".to_vec());
    let mut w2 = TarWriter::new(Cursor::new(Vec::new()));
    let _ = w2.write_entry(&f_force);
    let Ok(cur2) = w2.finish() else {
        return;
    };
    let (force_tar, force_out) = (temp.path().join("force.tar"), temp.path().join("force_out"));
    let force_ok = File::write_all_bytes(&force_tar, cur2.get_ref()).is_ok()
        && TarFile::extract_to_directory_with_options(
            &force_tar,
            &force_out,
            ExtractOptions::new()
                .with_unicode_normalization(UnicodeNameNormalization::ComposeVoicedMarks),
        )
        .is_ok()
        && File::read_all_text(force_out.join("強制_が.txt")).as_deref() == Ok("forced");

    crate::assert_true(
        auto_ok && verify_retro_ok && force_ok,
        "TarFile 単一パス macOS ._ 後発出現時の遡及 NFD 合成 (ディレクトリ/ファイル/readonly)＆強制合成",
    );
}

fn test_tar_file_async_security_quota_and_cancel() {
    let Ok(temp) = TempDirectory::create() else {
        crate::assert_true(false, "TempDirectory");
        return;
    };

    let (src_async, tgz_async, out_async) = (
        temp.path().join("async_src"),
        temp.path().join("async.tar.gz"),
        temp.path().join("async_out"),
    );
    let async_ok = Directory::create_all(&src_async).is_ok()
        && File::write_all_text(src_async.join("item.txt"), "async tar file").is_ok()
        && block_on(TarFile::create_from_directory_async(&src_async, &tgz_async)).is_ok()
        && block_on(TarFile::extract_to_directory_async(&tgz_async, &out_async)).is_ok()
        && File::read_all_text(out_async.join("item.txt")).as_deref() == Ok("async tar file");

    let cts = CancellationTokenSource::new();
    let token = cts.token();
    cts.cancel();
    let (cancel_tar, cancel_out) = (
        temp.path().join("canceled.tar"),
        temp.path().join("canceled_out"),
    );
    let cancel_ok = matches!(
        block_on(TarFile::create_from_directory_with_token_async(&src_async, &cancel_tar, TarCreateOptions::new(), &token)),
        Err(ref e) if e.kind() == CompressionErrorKind::Io
    ) && !cancel_tar.exists()
        && matches!(
            block_on(TarFile::extract_to_directory_with_token_async(&tgz_async, &cancel_out, ExtractOptions::new(), &token)),
            Err(ref e) if e.kind() == CompressionErrorKind::Io
        )
        && !cancel_out.join("item.txt").exists();

    let (Ok(mut e_first), Ok(mut e_sym)) = (
        TarEntry::new(TarEntryType::RegularFile, "first.txt"),
        TarEntry::new(TarEntryType::SymbolicLink, "bad_link.txt"),
    ) else {
        return;
    };
    e_first.set_data(b"hello".to_vec());
    let _ = e_sym.set_link_name(Some(String::from("first.txt")));
    let mut w_sym = TarWriter::new(Cursor::new(Vec::new()));
    let _ = w_sym.write_entry(&e_first);
    let _ = w_sym.write_entry(&e_sym);
    let Ok(sym_cur) = w_sym.finish() else {
        return;
    };
    let sym_arch = temp.path().join("sym_entry.tar");
    let (sym_rej_out, sym_ign_out) = (temp.path().join("sym_rej"), temp.path().join("sym_ign"));
    let sym_policy_ok = File::write_all_bytes(&sym_arch, sym_cur.get_ref()).is_ok()
        && matches!(
            TarFile::extract_to_directory(&sym_arch, &sym_rej_out),
            Err(ref e) if e.kind() == CompressionErrorKind::UnsafePath
        )
        && !sym_rej_out.join("first.txt").exists()
        && TarFile::extract_to_directory_with_options(
            &sym_arch,
            &sym_ign_out,
            ExtractOptions::new().with_symlink_policy(SymlinkPolicy::Ignore),
        )
        .is_ok()
        && File::read_all_text(sym_ign_out.join("first.txt")).as_deref() == Ok("hello")
        && !sym_ign_out.join("bad_link.txt").exists();

    let bomb_gz = temp.path().join("bomb.tar.gz");
    let bomb_out = temp.path().join("bomb_out");
    let quota_ok = (|| -> bool {
        let Ok(file) = File::create(&bomb_gz) else {
            return false;
        };
        let gz = GZipStream::new(file, CompressionMode::Compress);
        let mut tw = TarWriter::new(gz);
        let Ok(mut b1) = TarEntry::new(TarEntryType::RegularFile, "zeros.bin") else {
            return false;
        };
        b1.set_data(vec![0u8; 100 * 1024]);
        let Ok(mut b2) = TarEntry::new(TarEntryType::RegularFile, "second.txt") else {
            return false;
        };
        b2.set_data(b"2".to_vec());
        if tw.write_entry(&b1).is_err() || tw.write_entry(&b2).is_err() {
            return false;
        }
        let Ok(gz_fin) = tw.finish() else {
            return false;
        };
        gz_fin.finish().is_ok()
    })() && matches!(
        TarFile::extract_to_directory_with_options(
            &bomb_gz,
            &bomb_out,
            ExtractOptions::new().with_quota(ArchiveQuota::new().with_max_compression_ratio(Some(10))),
        ),
        Err(ref e) if e.kind() == CompressionErrorKind::QuotaExceeded
    ) && !bomb_out.join("zeros.bin").exists();

    let (sym_dest, sym_outside, escape_tar) = (
        temp.path().join("sym_dest"),
        temp.path().join("sym_outside"),
        temp.path().join("escape_parent.tar"),
    );
    let mut parent_sym_ok =
        Directory::create_all(&sym_dest).is_ok() && Directory::create_all(&sym_outside).is_ok();
    if parent_sym_ok {
        let Ok(mut ep) = TarEntry::new(TarEntryType::RegularFile, "sub/pwn.txt") else {
            return;
        };
        ep.set_data(b"pwn".to_vec());
        let mut tw = TarWriter::new(Cursor::new(Vec::new()));
        let _ = tw.write_entry(&ep);
        let Ok(ec) = tw.finish() else {
            return;
        };
        parent_sym_ok = File::write_all_bytes(&escape_tar, ec.get_ref()).is_ok();
        if parent_sym_ok {
            match Directory::create_symlink(&sym_outside, sym_dest.join("sub")) {
                Ok(()) => {
                    parent_sym_ok = matches!(
                        TarFile::extract_to_directory(&escape_tar, &sym_dest),
                        Err(ref e) if e.kind() == CompressionErrorKind::UnsafePath
                    ) && !sym_outside.join("pwn.txt").exists();
                }
                Err(err) => {
                    let note = format!(
                        "注意: シンボリックリンク作成権限がないため TAR 踏台テストをスキップ ({err})"
                    );
                    Console::write_line(&note);
                }
            }
        }
    }

    crate::assert_true(
        async_ok && cancel_ok && sym_policy_ok && quota_ok && parent_sym_ok,
        "TarFile 非同期往復・キャンセル・SymlinkPolicy::Reject/Ignore・圧縮率爆弾・親Symlink踏台遮断",
    );
}

pub(super) fn run() {
    test_tar_file_formats_and_magic_roundtrip();
    test_tar_file_nfd_retroactive_and_modes();
    test_tar_file_async_security_quota_and_cancel();
}
