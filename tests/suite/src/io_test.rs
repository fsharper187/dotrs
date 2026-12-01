use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_core::System::Console;
use dotrs_core::System::IO::{
    AsyncRead, AsyncWrite, Cursor, Directory, File, IoErrorKind, IoResult, Path, PathBuf, Read,
    Seek, SeekFrom, Write,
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

// MemoryStream（Vec<u8>）にも File にも全く同じコードで書き込めることを確認する共通関数
fn write_sample_record(out: &mut impl Write) -> IoResult<()> {
    out.write_all(b"HEADER:")?;
    out.write_all("日本語データ".as_bytes())?;
    out.flush()
}

pub fn run() {
    // 1. Vec<u8> / &[u8] によるラッパー不要の MemoryStream 動作検証
    let mut mem_buf: Vec<u8> = Vec::new();
    check(
        write_sample_record(&mut mem_buf).is_ok(),
        "System::IO::Write (Vec<u8> MemoryStream)",
    );
    let mut reader: &[u8] = mem_buf.as_slice();
    let mut decoded = String::new();
    let read_ok = reader.read_to_string(&mut decoded).is_ok();
    check(
        read_ok && decoded == "HEADER:日本語データ",
        "System::IO::Read (&[u8] ゼロコピー読み取り)",
    );

    // 2. Cursor<Vec<u8>> によるインメモリ Seek + 部分書き換え検証
    let mut cursor = Cursor::new(Vec::new());
    let _ = cursor.write_all(b"HELLO____WORLD");
    let _ = cursor.seek(SeekFrom::Start(5));
    let _ = cursor.write_all(b"_RS_");
    let _ = cursor.rewind();
    let mut cursor_text = String::new();
    let _ = cursor.read_to_string(&mut cursor_text);
    check(
        cursor_text == "HELLO_RS_WORLD",
        "System::IO::Cursor (インメモリ Read / Write / Seek)",
    );

    // 3. Path / PathBuf の解析・結合・拡張子変更
    let joined: PathBuf = Path::combine("C:\\dev\\dotrs\\", "sub/report.xlsx");
    let renamed_ext = joined.with_extension(".csv");
    let dotfile = Path::new(".gitignore");
    check(
        joined.as_str() == "C:\\dev\\dotrs\\sub/report.xlsx"
            && joined.file_name() == Some("report.xlsx")
            && joined.file_stem() == Some("report")
            && joined.extension() == Some("xlsx")
            && renamed_ext.file_name() == Some("report.csv")
            && dotfile.file_stem() == Some(".gitignore")
            && dotfile.extension().is_none(),
        "System::IO::Path / PathBuf (結合・拡張子・親パス解析)",
    );

    // 4. 一時ディレクトリ作成と同期 File 読み書き・シーク・エラー種別検証（日本語ファイル名含む）
    let temp_base = Path::temp_dir().expect("一時ディレクトリの取得に失敗しました");
    let test_root = temp_base.join(format!("dotrs_io_test_{}", dotrs_pal::now_micros()));
    let nested_dir = test_root.join("nested");
    check(
        Directory::create_all(&nested_dir).is_ok() && Directory::exists(&nested_dir),
        "System::IO::Directory::create_all (再帰フォルダ作成)",
    );

    let sync_file_path = nested_dir.join("テスト出力.txt");
    let write_ok = File::write_all_text(&sync_file_path, "1行目\r\n").is_ok()
        && File::append_all_text(&sync_file_path, "2行目").is_ok();
    let content = File::read_all_text(&sync_file_path).unwrap_or_default();
    let dup_err = File::create_new(&sync_file_path).err().map(|e| e.kind());
    let missing_err = File::open(nested_dir.join("存在しない.txt"))
        .err()
        .map(|e| e.kind());
    check(
        write_ok
            && File::exists(&sync_file_path)
            && content == "1行目\r\n2行目"
            && dup_err == Some(IoErrorKind::AlreadyExists)
            && missing_err == Some(IoErrorKind::NotFound),
        "System::IO::File (同期読み書き・追記・エラー判定)",
    );

    // 同じ write_sample_record 関数に File を直接渡してストリーミング＋シーク検証
    let stream_path = nested_dir.join("stream.bin");
    {
        let mut f = File::open_rw(&stream_path).expect("stream.bin の作成に失敗しました");
        let _ = write_sample_record(&mut f);
        let _ = f.seek(SeekFrom::Start(7));
        let mut tail = String::new();
        let _ = f.read_to_string(&mut tail);
        check(
            tail == "日本語データ",
            "System::IO::File (Read / Write / Seek ストリーミング)",
        );
    }

    // 5. Task::run を活用した非同期 File 操作と AsyncRead / AsyncWrite 検証
    let async_path = nested_dir.join("async_data.txt");
    let async_stream_path = nested_dir.join("async_stream.bin");
    dotrs_async::block_on(async {
        let w = File::write_all_text_async(&async_path, "非同期ファイルI/O成功").await;
        let r = File::read_all_text_async(&async_path)
            .await
            .unwrap_or_default();
        check(
            w.is_ok() && r == "非同期ファイルI/O成功",
            "System::IO::File (Task::run 非同期一括読み書き)",
        );

        let mut af_write = File::create_async(&async_stream_path)
            .await
            .expect("非同期ファイル作成失敗");
        let _ = af_write.write_all_async(b"ASYNC_STREAM_OK").await;
        let _ = af_write.flush_async().await;
        drop(af_write);

        let mut af_read = File::open_async(&async_stream_path)
            .await
            .expect("非同期ファイルオープン失敗");
        let mut out = String::new();
        let _ = af_read.read_to_string_async(&mut out).await;
        check(
            out == "ASYNC_STREAM_OK",
            "System::IO::AsyncRead / AsyncWrite (File 非同期ストリーム)",
        );
    });

    // 6. 後片付け（作成した一時ファイル・ディレクトリの削除検証）
    let cleanup_ok = File::delete(&sync_file_path).is_ok()
        && File::delete(&stream_path).is_ok()
        && File::delete(&async_path).is_ok()
        && File::delete(&async_stream_path).is_ok()
        && Directory::delete(&nested_dir).is_ok()
        && Directory::delete(&test_root).is_ok()
        && !Directory::exists(&test_root);
    check(cleanup_ok, "System::IO 一時ファイル・ディレクトリ削除");
}
