use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Console;
use dotrs::System::IO::{
    Directory, File, FileType, IoErrorKind, IoResult, Path, Read, Seek, SeekFrom, TempDir,
    TempDirectory, TempFile, WalkOptions, Write,
};
use dotrs::System::Threading::{block_on, sleep_ms, spawn_thread};
use dotrs::System::UtcDateTime;

use super::{check, make_test_root};

fn test_file_lines_append_and_set_len() {
    let root = make_test_root("lines");
    let lines_path = root.join("lines.txt");

    // 1. &[&str] と &[String] での write_all_lines / read_all_lines / read_lines 往復
    File::write_all_lines(&lines_path, &["1行目", "", "3行目:日本語"]).unwrap();
    let read_back = File::read_all_lines(&lines_path).unwrap();
    let iter_back: Vec<String> = File::read_lines(&lines_path)
        .unwrap()
        .collect::<IoResult<Vec<_>>>()
        .unwrap();
    let owned_lines = vec![String::from("alpha"), String::from("beta")];
    File::write_all_lines(&lines_path, &owned_lines).unwrap();
    let owned_back = File::read_all_lines(&lines_path).unwrap();

    // 2. 非同期 write_all_lines_async / read_all_lines_async
    let async_lines_path = root.join("async_lines.txt");
    let async_lines_ok = block_on(async {
        File::write_all_lines_async(&async_lines_path, &["async1", "async2"])
            .await
            .unwrap();
        let got = File::read_all_lines_async(&async_lines_path).await.unwrap();
        got == ["async1", "async2"]
    });

    // 3. append_all_bytes / append_all_bytes_async
    let bin_path = root.join("append.bin");
    File::write_all_bytes(&bin_path, b"AB").unwrap();
    File::append_all_bytes(&bin_path, b"CD").unwrap();
    block_on(async {
        File::append_all_bytes_async(&bin_path, b"EF")
            .await
            .unwrap();
    });
    let appended = File::read_all_bytes(&bin_path).unwrap();

    // 4. File::set_len（縮小およびゼロ拡張、ファイルポインタ非移動）
    let len_path = root.join("resize.bin");
    File::write_all_bytes(&len_path, b"0123456789").unwrap();
    let f = File::open_rw(&len_path).unwrap();
    f.set_len(4).unwrap();
    let len_after_shrink = f.len().unwrap();
    f.set_len(8).unwrap();
    let len_after_expand = f.len().unwrap();
    drop(f);
    let resized_bytes = File::read_all_bytes(&len_path).unwrap();

    let _ = Directory::delete_all(&root);
    check(
        read_back == ["1行目", "", "3行目:日本語"]
            && iter_back == ["1行目", "", "3行目:日本語"]
            && owned_back == ["alpha", "beta"]
            && async_lines_ok
            && appended == b"ABCDEF"
            && len_after_shrink == 4
            && len_after_expand == 8
            && resized_bytes == b"0123\0\0\0\0",
        "File::write_all_lines/read_all_lines/read_lines・append_all_bytes・set_len",
    );
}

fn test_metadata_and_attributes() {
    let root = make_test_root("meta");
    let file_path = root.join("sample.dat");
    let empty_path = root.join("empty.dat");
    File::write_all_bytes(&file_path, b"HELLO!").unwrap();
    File::write_all_bytes(&empty_path, b"").unwrap();

    let file_meta = File::metadata(&file_path).unwrap();
    let empty_meta = File::metadata(&empty_path).unwrap();
    let dir_meta = File::metadata(&root).unwrap();

    let target_utc = UtcDateTime::from_ymd_hms(2025, 1, 2, 3, 4, 5).unwrap();
    File::set_modified(&file_path, target_utc).unwrap();
    let updated_meta = File::metadata(&file_path).unwrap();
    let mod_utc = updated_meta.modified();
    let mod_jst = updated_meta.modified_jst();

    File::set_readonly(&file_path, true).unwrap();
    let ro_on = File::metadata(&file_path).unwrap().is_readonly();
    File::set_readonly(&file_path, false).unwrap();
    let ro_off = File::metadata(&file_path).unwrap().is_readonly();

    let _ = Directory::delete_all(&root);
    check(
        file_meta.file_type() == FileType::File
            && file_meta.is_file()
            && !file_meta.is_dir()
            && !file_meta.is_symlink()
            && file_meta.len() == 6
            && !file_meta.is_empty()
            && empty_meta.is_empty()
            && dir_meta.file_type() == FileType::Directory
            && dir_meta.is_dir()
            && mod_utc.map(|t| t.unix_secs()) == Some(target_utc.unix_secs())
            && mod_jst.map(|t| t.to_ymd_hms()) == Some((2025, 1, 2, 12, 4, 5))
            && ro_on
            && !ro_off,
        "FileMetadata (種別・サイズ・set_modified/modified_jst・set_readonly 復元)",
    );
}

fn test_directory_walk_copy_delete_and_canonicalize() {
    let root = make_test_root("walk");
    let src = root.join("src");
    let sub = src.join("a").join("b");
    Directory::create_all(&sub).unwrap();
    File::write_all_text(src.join("root.txt"), "root").unwrap();
    File::write_all_text(src.join("a").join("mid.txt"), "mid").unwrap();
    File::write_all_text(sub.join("leaf.txt"), "leaf").unwrap();

    // read_dir / walk_dir / walk_dir_with_options(max_depth)
    let direct = Directory::read_dir(&src).unwrap();
    let walked_all = Directory::walk_dir(&src).unwrap();
    let walked_d1 = Directory::walk_dir_with_options(
        &src,
        WalkOptions {
            follow_symlinks: false,
            max_depth: Some(1),
        },
    )
    .unwrap();
    let walked_d2 = Directory::walk_dir_with_options(
        &src,
        WalkOptions {
            follow_symlinks: false,
            max_depth: Some(2),
        },
    )
    .unwrap();

    // canonicalize（`.` / `..` 解決と不在パスの NotFound）
    let canon_direct = src.canonicalize().unwrap();
    let canon_dots = src.join("a/.././a/b").canonicalize().unwrap();
    let canon_sub = sub.canonicalize().unwrap();
    let canon_missing = root
        .join("no_such_entry")
        .canonicalize()
        .err()
        .map(|e| e.kind());

    // copy_all（自己・未作成サブディレクトリ拒否 + 全階層コピー + overwrite）
    let self_err = Directory::copy_all(&src, &src, false)
        .err()
        .map(|e| e.kind());
    let sub_err = Directory::copy_all(&src, src.join("a").join("new_sub"), false)
        .err()
        .map(|e| e.kind());
    let dst = root.join("dst");
    Directory::copy_all(&src, &dst, false).unwrap();
    let dup_err = Directory::copy_all(&src, &dst, false)
        .err()
        .map(|e| e.kind());
    File::write_all_text(src.join("root.txt"), "updated").unwrap();
    Directory::copy_all(&src, &dst, true).unwrap();
    let copied_leaf = File::read_all_text(dst.join("a").join("b").join("leaf.txt")).unwrap();
    let overwritten_root = File::read_all_text(dst.join("root.txt")).unwrap();

    // delete_all（非空削除 + 不在パス NotFound）
    Directory::delete_all(&dst).unwrap();
    let missing_del = Directory::delete_all(&dst).err().map(|e| e.kind());
    let _ = Directory::delete_all(&root);

    check(
        direct.len() == 2
            && walked_all.len() == 5
            && walked_d1.len() == 2
            && walked_d2.len() == 4
            && canon_sub.starts_with(&canon_direct)
            && canon_dots == canon_sub
            && canon_missing == Some(IoErrorKind::NotFound)
            && self_err == Some(IoErrorKind::InvalidInput)
            && sub_err == Some(IoErrorKind::InvalidInput)
            && dup_err == Some(IoErrorKind::AlreadyExists)
            && copied_leaf == "leaf"
            && overwritten_root == "updated"
            && !Directory::exists(&dst)
            && missing_del == Some(IoErrorKind::NotFound),
        "Directory::{read_dir, walk_dir, copy_all, delete_all} & Path::canonicalize",
    );
}

fn test_hard_links_and_symlinks() {
    let root = make_test_root("links");

    // 1. ハードリンク検証
    let orig = root.join("orig.txt");
    let hard = root.join("hard.txt");
    File::write_all_text(&orig, "HARD_DATA").unwrap();
    File::create_hard_link(&orig, &hard).unwrap();
    File::delete(&orig).unwrap();
    let hard_ok = !File::exists(&orig)
        && File::exists(&hard)
        && File::read_all_text(&hard).unwrap_or_default() == "HARD_DATA";

    // 2. シンボリックリンク検証
    let target_file = root.join("target.txt");
    File::write_all_text(&target_file, "SYM_TARGET").unwrap();
    let file_link = root.join("file_link.txt");
    let sym_res = File::create_symlink(&target_file, &file_link);
    let sym_ok = match sym_res {
        Err(err) if err.kind() == IoErrorKind::PermissionDenied => {
            Console::write_line(
                "INFO: シンボリックリンク作成権限がないため権限エラー分類のみ検証しました",
            );
            true
        }
        Err(_) => false,
        Ok(()) => {
            let link_target = File::read_link(&file_link).unwrap();
            let sym_meta = File::symlink_metadata(&file_link).unwrap();
            let follow_meta = File::metadata(&file_link).unwrap();

            // 壊れたシンボリックリンク（追従 metadata は NotFound、非追従は Symlink）
            let broken_link = root.join("broken_link");
            File::create_symlink(root.join("missing_target"), &broken_link).unwrap();
            let broken_sym = File::symlink_metadata(&broken_link).unwrap();
            let broken_follow = File::metadata(&broken_link).err().map(|e| e.kind());

            // 循環ディレクトリリンクでの walk_dir 停止と delete_all でのリンク先非破壊
            let outside = root.join("outside_real");
            Directory::create_all(&outside).unwrap();
            let keep_file = outside.join("keep.txt");
            File::write_all_text(&keep_file, "KEEP_ME").unwrap();

            let container = root.join("container");
            let inner = container.join("sub");
            Directory::create_all(&inner).unwrap();
            Directory::create_symlink(&container, inner.join("loop_back")).unwrap();
            Directory::create_symlink(&outside, container.join("link_to_outside")).unwrap();

            let walked_cycle = Directory::walk_dir_with_options(
                &container,
                WalkOptions {
                    follow_symlinks: true,
                    max_depth: Some(32),
                },
            )
            .unwrap();
            Directory::delete_all(&container).unwrap();

            !link_target.as_str().is_empty()
                && sym_meta.is_symlink()
                && sym_meta.file_type() == FileType::Symlink
                && !follow_meta.is_symlink()
                && follow_meta.is_file()
                && broken_sym.is_symlink()
                && broken_sym.file_type() == FileType::Symlink
                && broken_follow == Some(IoErrorKind::NotFound)
                && walked_cycle
                    .iter()
                    .any(|w| w.entry.file_name() == "keep.txt")
                && !Directory::exists(&container)
                && Directory::exists(&outside)
                && File::read_all_text(&keep_file).unwrap_or_default() == "KEEP_ME"
        }
    };

    let _ = Directory::delete_all(&root);
    check(
        hard_ok && sym_ok,
        "File::create_hard_link ＆ シンボリックリンク (read_link・循環停止・delete_all本体保護)",
    );
}

fn test_temp_file_and_temp_directory() {
    let root = make_test_root("temp");

    // 1. TempFile::create() での読み書き往復＋Drop 自動削除
    let auto_path;
    {
        let mut tf = TempFile::create().unwrap();
        auto_path = tf.path().to_path_buf();
        tf.write_all(b"TEMP_RW_OK").unwrap();
        tf.flush().unwrap();
        tf.seek(SeekFrom::Start(0)).unwrap();
        let mut read_back = String::new();
        tf.read_to_string(&mut read_back).unwrap();
        check(
            File::exists(&auto_path) && read_back == "TEMP_RW_OK",
            "TempFile::create (読み書き往復・存在確認)",
        );
    }
    let auto_deleted_ok = !File::exists(&auto_path);

    // 2. TempFile::with_prefix_suffix + persist（既存ファイルへの原子的上書き置換）
    let target = root.join("persisted.txt");
    File::write_all_text(&target, "OLD_CONTENT").unwrap();
    let tf_persist = TempFile::with_prefix_suffix(&root, "pre_", ".dat").unwrap();
    let tmp_name_ok = tf_persist
        .path()
        .file_name()
        .is_some_and(|n| n.starts_with("pre_") && n.ends_with(".dat"));
    let src_tmp_path = tf_persist.path().to_path_buf();
    let mut tf_persist = tf_persist;
    tf_persist.write_all(b"NEW_PERSISTED").unwrap();
    let persisted_path = tf_persist.persist(&target).unwrap();
    let persist_ok = tmp_name_ok
        && persisted_path == target
        && !File::exists(&src_tmp_path)
        && File::read_all_text(&target).unwrap_or_default() == "NEW_PERSISTED";

    // 3. persist 失敗時は一時ファイルが自動削除されること
    let mut tf_fail = TempFile::create_in(&root).unwrap();
    let fail_tmp_path = tf_fail.path().to_path_buf();
    tf_fail.write_all(b"WILL_DISAPPEAR").unwrap();
    let persist_err = tf_fail.persist(root.join("missing_dir").join("out.txt"));
    let persist_fail_cleaned = persist_err.is_err() && !File::exists(&fail_tmp_path);

    // 4. TempFile::keep で残存確認（後始末削除含む）
    let mut tf_keep = TempFile::create_in(&root).unwrap();
    tf_keep.write_all(b"KEPT_DATA").unwrap();
    let kept_file_path = tf_keep.keep();
    let keep_file_ok = File::exists(&kept_file_path)
        && File::read_all_text(&kept_file_path).unwrap_or_default() == "KEPT_DATA";
    let _ = File::delete(&kept_file_path);

    // 5. TempDirectory / TempDir（ネスト配下ごとの Drop 自動全削除と keep）
    let nested_dir_path;
    {
        let td: TempDir = TempDirectory::create().unwrap();
        nested_dir_path = td.path().to_path_buf();
        let sub = td.path().join("sub_a").join("sub_b");
        Directory::create_all(&sub).unwrap();
        File::write_all_text(td.path().join("top.txt"), "top").unwrap();
        File::write_all_text(sub.join("deep.txt"), "deep").unwrap();
        check(
            Directory::exists(&sub) && File::exists(sub.join("deep.txt")),
            "TempDirectory (ネスト階層作成確認)",
        );
    }
    let temp_dir_auto_deleted = !Directory::exists(&nested_dir_path);

    let td_keep = TempDir::with_prefix(&root, "kept_dir_").unwrap();
    let kept_dir_path = td_keep.keep();
    let keep_dir_ok = Directory::exists(&kept_dir_path);
    let _ = Directory::delete_all(&kept_dir_path);

    let _ = Directory::delete_all(&root);
    check(
        auto_deleted_ok
            && persist_ok
            && persist_fail_cleaned
            && keep_file_ok
            && temp_dir_auto_deleted
            && keep_dir_ok,
        "TempFile (自動削除・persist・失敗時回収・keep) & TempDirectory (自動全削除・keep)",
    );
}

fn test_file_write_atomic() {
    let root = make_test_root("atomic");
    let target = root.join("config.json");
    File::write_all_text(&target, "{\"v\":1,\"old\":true}").unwrap();

    // 1. 既存ファイルへの同期原子的置換
    File::write_atomic(&target, b"{\"v\":2}").unwrap();
    let after_bytes = File::read_all_text(&target).unwrap();
    File::write_atomic_text(&target, "{\"v\":3,\"text\":true}").unwrap();
    let after_text = File::read_all_text(&target).unwrap();

    // 2. 非同期 write_atomic_async / write_atomic_text_async による置換
    let (async_bytes_ok, async_text_ok) = block_on(async {
        File::write_atomic_async(&target, b"ASYNC_BIN_4")
            .await
            .unwrap();
        let b_ok = File::read_all_text(&target).unwrap_or_default() == "ASYNC_BIN_4";
        File::write_atomic_text_async(&target, "日本語アトミック書込_5")
            .await
            .unwrap();
        let t_ok = File::read_all_text(&target).unwrap_or_default() == "日本語アトミック書込_5";
        (b_ok, t_ok)
    });

    // 3. 置換先が既存ディレクトリの場合に失敗し、一時ゴミファイルが同一フォルダに残らないこと
    let dir_target = root.join("sub_dir_target");
    Directory::create_all(&dir_target).unwrap();
    let fail_on_dir = File::write_atomic(&dir_target, b"SHOULD_FAIL").is_err();
    let fail_missing_parent =
        File::write_atomic(root.join("missing_parent").join("x.txt"), b"FAIL").is_err();

    let entries = Directory::read_dir(&root).unwrap();
    let no_leftover_tmp = entries.len() == 2
        && !entries
            .iter()
            .any(|e| e.file_name().starts_with(".tmp_") || e.file_name().ends_with(".atomic"));

    let _ = Directory::delete_all(&root);
    check(
        after_bytes == "{\"v\":2}"
            && after_text == "{\"v\":3,\"text\":true}"
            && async_bytes_ok
            && async_text_ok
            && fail_on_dir
            && fail_missing_parent
            && no_leftover_tmp,
        "File::write_atomic / write_atomic_text_async (既存置換・失敗時保護・一時ゴミ非残存)",
    );
}

fn test_file_locks_same_process() {
    let root = make_test_root("locks");
    let lock_path = root.join("shared.lock");
    File::write_all_text(&lock_path, "lock-target").unwrap();

    let f1 = File::open_rw(&lock_path).unwrap();
    let f2 = File::open_rw(&lock_path).unwrap();
    let f3 = Arc::new(File::open_rw(&lock_path).unwrap());

    // 1. 共有ロック 2 本同時取得 Some → 排他試行 Ok(None) → 共有全 Drop 後 Ok(Some)
    let s1 = f1.try_lock_shared().unwrap();
    let s2 = f2.try_lock_shared().unwrap();
    let both_shared_ok = s1.is_some() && s2.is_some();
    let ex_while_shared = f3.try_lock_exclusive().unwrap().is_none();
    drop(s1);
    let ex_while_one_shared = f3.try_lock_exclusive().unwrap().is_none();
    drop(s2);

    let ex_after_drop = f2.try_lock_exclusive().unwrap();
    let ex_acquired_ok = ex_after_drop.is_some();

    // 2. 排他ロック保持中に別ハンドルの try_lock_shared / try_lock_exclusive が Ok(None)
    let sh_while_ex = f1.try_lock_shared().unwrap().is_none();
    let ex_while_ex = f3.try_lock_exclusive().unwrap().is_none();
    if let Some(g) = ex_after_drop {
        g.unlock().unwrap();
    }

    // 3. ブロッキング lock_exclusive 待機中に別スレッドの解放と衝突しないこと（デッドロック非発生）
    let held = f1.lock_exclusive().unwrap();
    let f3_bg = Arc::clone(&f3);
    let waiter = spawn_thread(move || {
        let g = f3_bg.lock_exclusive().unwrap();
        g.unlock().unwrap();
    });
    sleep_ms(30);
    held.unlock().unwrap();
    let waiter_joined = waiter.is_some_and(|h| h.join());

    drop(f1);
    drop(f2);
    drop(f3);
    let _ = Directory::delete_all(&root);
    check(
        both_shared_ok
            && ex_while_shared
            && ex_while_one_shared
            && ex_acquired_ok
            && sh_while_ex
            && ex_while_ex
            && waiter_joined,
        "File ロック (同一プロセス複数ハンドル共有/排他競合・解放・ブロッキング待機)",
    );
}

fn test_directory_space_info() {
    let temp = Path::temp_dir().unwrap();
    let dir_info = Directory::space_info(&temp).unwrap();

    let root = make_test_root("space");
    let existing_file = root.join("existing.bin");
    File::write_all_bytes(&existing_file, b"space-check").unwrap();
    let file_info = Directory::space_info(&existing_file).unwrap();
    let uncreated_file_info = Directory::space_info(root.join("not_yet_created.bin")).unwrap();
    let missing_err = Directory::space_info(root.join("no_such_dir").join("a.bin"))
        .err()
        .map(|e| e.kind());
    let _ = Directory::delete_all(&root);

    let valid_info = |info: dotrs::System::IO::DiskSpaceInfo| {
        info.total_bytes > 0
            && info.available_bytes <= info.free_bytes
            && info.free_bytes <= info.total_bytes
    };

    check(
        valid_info(dir_info)
            && valid_info(file_info)
            && valid_info(uncreated_file_info)
            && missing_err == Some(IoErrorKind::NotFound),
        "Directory::space_info (ディレクトリ・既存ファイル・未作成ファイル親解決・NotFound)",
    );
}

pub(super) fn run() {
    test_file_lines_append_and_set_len();
    test_metadata_and_attributes();
    test_directory_walk_copy_delete_and_canonicalize();
    test_hard_links_and_symlinks();
    test_temp_file_and_temp_directory();
    test_file_write_atomic();
    test_file_locks_same_process();
    test_directory_space_info();
}
