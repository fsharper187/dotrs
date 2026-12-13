use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Console;
use dotrs::System::IO::{
    self, AsyncRead, AsyncWrite, BufRead, BufReader, BufWriter, Cursor, DirEntry, Directory, File,
    FileMetadata, FileType, IoError, IoErrorKind, IoResult, Lines, MAIN_SEPARATOR, Path, PathBuf,
    PathComponent, PathComponents, Read, Seek, SeekFrom, SliceCursor, Take, WalkEntry, WalkOptions,
    Write,
};
use dotrs::System::Threading::{Mutex, block_on};
use dotrs::System::UtcDateTime;

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs::runtime::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

/// 1 回の読み取りで最大 `max_chunk` バイトしか返さず、`seek` 呼び出し回数を記録するモックストリーム
struct ChunkedMockReader {
    data: Vec<u8>,
    pos: usize,
    max_chunk: usize,
    seek_calls: usize,
}

impl ChunkedMockReader {
    fn new(data: Vec<u8>, max_chunk: usize) -> Self {
        Self {
            data,
            pos: 0,
            max_chunk: max_chunk.max(1),
            seek_calls: 0,
        }
    }
}

impl Read for ChunkedMockReader {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        let Some(rem) = self.data.get(self.pos..) else {
            return Ok(0);
        };
        if rem.is_empty() || buf.is_empty() {
            return Ok(0);
        }
        let n = rem.len().min(buf.len()).min(self.max_chunk);
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), rem.get(..n)) {
            dst.copy_from_slice(src);
            self.pos += n;
            Ok(n)
        } else {
            Ok(0)
        }
    }
}

impl AsyncRead for ChunkedMockReader {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.read(buf)
    }
}

impl Seek for ChunkedMockReader {
    fn seek(&mut self, pos: SeekFrom) -> IoResult<u64> {
        self.seek_calls += 1;
        let next: Option<i128> = match pos {
            SeekFrom::Start(n) => Some(n as i128),
            SeekFrom::Current(d) => Some((self.pos as i128) + (d as i128)),
            SeekFrom::End(d) => Some((self.data.len() as i128) + (d as i128)),
        };
        let Some(target) = next.and_then(|v| usize::try_from(v).ok()) else {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "不正なシーク位置です",
            ));
        };
        self.pos = target.min(self.data.len());
        Ok(self.pos as u64)
    }
}

struct SharedSinkWriter {
    log: Arc<Mutex<Vec<u8>>>,
    write_calls: usize,
    flushes: usize,
    max_per_write: Option<usize>,
    return_zero: bool,
}

impl SharedSinkWriter {
    fn new(log: Arc<Mutex<Vec<u8>>>) -> Self {
        Self {
            log,
            write_calls: 0,
            flushes: 0,
            max_per_write: None,
            return_zero: false,
        }
    }
}

impl Write for SharedSinkWriter {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.write_calls += 1;
        if self.return_zero {
            return Ok(0);
        }
        let n = match self.max_per_write {
            Some(limit) => buf.len().min(limit),
            None => buf.len(),
        };
        if let Some(chunk) = buf.get(..n) {
            self.log.lock().extend_from_slice(chunk);
        }
        Ok(n)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.flushes += 1;
        Ok(())
    }
}

impl AsyncWrite for SharedSinkWriter {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.write(buf)
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        self.flush()
    }
}

impl Seek for SharedSinkWriter {
    fn seek(&mut self, _pos: SeekFrom) -> IoResult<u64> {
        Ok(self.log.lock().len() as u64)
    }
}

fn test_namespace_alignment() {
    let _: fn(Cursor<Vec<u8>>) -> BufReader<Cursor<Vec<u8>>> = dotrs::System::IO::BufReader::new;
    let _: fn(Cursor<Vec<u8>>) -> dotrs_core::System::IO::BufReader<Cursor<Vec<u8>>> =
        dotrs_core::System::IO::BufReader::new;
    let _: fn(Vec<u8>) -> BufWriter<Vec<u8>> = dotrs::System::IO::BufWriter::new;
    let _: fn(Vec<u8>) -> dotrs_core::System::IO::BufWriter<Vec<u8>> =
        dotrs_core::System::IO::BufWriter::new;
    let _: fn(&mut Cursor<Vec<u8>>, &mut Vec<u8>) -> IoResult<u64> = IO::copy;
    let _: fn(&mut Cursor<Vec<u8>>, &mut Vec<u8>) -> IoResult<u64> = dotrs_core::System::IO::copy;
    let _: Option<PathComponent<'_>> = None;
    let _: Option<PathComponents<'_>> = None;
    let _: Option<Lines<&[u8]>> = None;
    let _: Option<Take<&[u8]>> = None;
    let _: Option<FileType> = None;
    let _: Option<FileMetadata> = None;
    let _: Option<DirEntry> = None;
    let _: Option<WalkOptions> = None;
    let _: Option<WalkEntry> = None;
    let _: fn(Path<'static>) -> IoResult<PathBuf> = dotrs::System::IO::Path::canonicalize;
    let _: fn(Path<'static>) -> IoResult<PathBuf> = dotrs_core::System::IO::Path::canonicalize;

    check(true, "System::IO 新規型・関数群の二重名前空間整列");
}

fn test_buf_reader_and_buf_read() {
    // 容量 0 クランプ
    let zero_cap = BufReader::with_capacity(0, b"abc".as_slice());
    let cap_clamped_ok = zero_cap.capacity() == 1 && zero_cap.get_ref().len() == 3;

    // 3 バイトずつしか返さない細切れモックでの read_until / read_line（UTF-8境界跨ぎ含む）
    let text_bytes = "1行目:日本語\r\n2行目:dotrs\n3行目:終端なし"
        .as_bytes()
        .to_vec();
    let mut br = BufReader::with_capacity(6, ChunkedMockReader::new(text_bytes, 3));
    let mut raw_until = Vec::new();
    let u_len = br.read_until(b':', &mut raw_until).unwrap();
    let mut line1 = String::new();
    let l1_len = br.read_line(&mut line1).unwrap();
    let mut line2 = String::new();
    let l2_len = br.read_line(&mut line2).unwrap();
    let mut line3 = String::new();
    let l3_len = br.read_line(&mut line3).unwrap();
    let l4_len = br.read_line(&mut line3).unwrap();

    let mut br2 = BufReader::with_capacity(
        5,
        ChunkedMockReader::new(
            "1行目:日本語\r\n2行目:dotrs\n3行目:EOF".as_bytes().to_vec(),
            3,
        ),
    );
    let mut full_line1 = String::new();
    let n1 = br2.read_line(&mut full_line1).unwrap();
    let mut collected_lines = Vec::new();
    for item in br2.lines() {
        collected_lines.push(item.unwrap());
    }
    let lines_ok = u_len == "1行目:".len()
        && raw_until == "1行目:".as_bytes()
        && n1 == "1行目:日本語\r\n".len()
        && full_line1 == "1行目:日本語\r\n"
        && collected_lines == ["2行目:dotrs", "3行目:EOF"]
        && l1_len + u_len == "1行目:日本語\r\n".len()
        && line1 == "日本語\r\n"
        && l2_len == "2行目:dotrs\n".len()
        && line2 == "2行目:dotrs\n"
        && l3_len == "3行目:終端なし".len()
        && line3 == "3行目:終端なし"
        && l4_len == 0;

    // 不正 UTF-8 遭遇時に既存の String を汚さず InvalidUtf8 を返すこと
    let mut bad_reader =
        BufReader::with_capacity(4, ChunkedMockReader::new(vec![0xFF, 0xFE, b'\n'], 2));
    let mut keep = String::from("既存テキスト:");
    let bad_err = bad_reader.read_line(&mut keep).err().map(|e| e.kind());
    let utf8_guard_ok = bad_err == Some(IoErrorKind::InvalidUtf8) && keep == "既存テキスト:";

    // &[u8] / Cursor / SliceCursor / &mut dyn BufRead への BufRead 実装
    let mut slice_src: &[u8] = b"alpha\nbeta\r\ngamma";
    let dyn_ref: &mut dyn BufRead = &mut slice_src;
    let mut s_line = String::new();
    let _ = dyn_ref.read_line(&mut s_line).unwrap();
    let cur_lines: Vec<String> = Cursor::new(b"x\r\ny\n")
        .lines()
        .collect::<IoResult<Vec<_>>>()
        .unwrap();
    let sc_lines: Vec<String> = SliceCursor::new(b"p\nq")
        .lines()
        .collect::<IoResult<Vec<_>>>()
        .unwrap();
    let mem_bufread_ok = s_line == "alpha\n" && cur_lines == ["x", "y"] && sc_lines == ["p", "q"];

    // バッファ内 SeekFrom::Current 最適化（下位 Seek を発行しないこと）＋範囲外補正＋大バッファバイパス
    let mut seek_br =
        BufReader::with_capacity(16, ChunkedMockReader::new(b"0123456789ABCDEF".to_vec(), 3));
    let mut first2 = [0u8; 2];
    seek_br.read_exact(&mut first2).unwrap(); // 内部バッファには 3 バイト(0,1,2)が読まれている
    let p_cur = seek_br.stream_position().unwrap();
    let p_back = seek_br.seek(SeekFrom::Current(-1)).unwrap();
    let mut one = [0u8; 1];
    seek_br.read_exact(&mut one).unwrap();
    let in_buf_seek_ok =
        p_cur == 2 && p_back == 1 && one == *b"1" && seek_br.get_ref().seek_calls == 0;

    // バッファ範囲外 Seek と Start シーク
    let p_jump = seek_br.seek(SeekFrom::Current(8)).unwrap();
    let mut after_jump = [0u8; 2];
    seek_br.read_exact(&mut after_jump).unwrap();
    let p_start = seek_br.seek(SeekFrom::Start(4)).unwrap();
    let mut from_start = [0u8; 3];
    seek_br.read_exact(&mut from_start).unwrap();
    let out_buf_seek_ok = p_jump == 10
        && after_jump == *b"AB"
        && p_start == 4
        && from_start == *b"456"
        && seek_br.get_ref().seek_calls == 2;

    // 大バッファバイパス（capacity=4 で buf.len()=8 の場合）
    let mut bypass_br =
        BufReader::with_capacity(4, ChunkedMockReader::new(b"ABCDEFGH".to_vec(), 8));
    let mut big_out = [0u8; 8];
    let big_n = bypass_br.read(&mut big_out).unwrap();
    let bypass_ok = big_n == 8 && big_out == *b"ABCDEFGH" && bypass_br.buffer().is_empty();

    // AsyncRead 検証
    let async_ok = block_on(async {
        let mut async_br =
            BufReader::with_capacity(4, ChunkedMockReader::new(b"ASYNC_BUF_READ".to_vec(), 3));
        let mut out = String::new();
        let n = async_br.read_to_string_async(&mut out).await.unwrap();
        n == "ASYNC_BUF_READ".len() && out == "ASYNC_BUF_READ"
    });

    check(
        cap_clamped_ok
            && lines_ok
            && utf8_guard_ok
            && mem_bufread_ok
            && in_buf_seek_ok
            && out_buf_seek_ok
            && bypass_ok
            && async_ok,
        "System::IO::BufReader & BufRead (細切れ入力・UTF-8安全・バッファ内Seek・AsyncRead)",
    );
}

fn test_buf_writer() {
    // 容量 0 クランプ
    let zero_bw = BufWriter::with_capacity(0, Vec::new());
    let cap_ok = zero_bw.capacity() == 1;

    // 4 バイト容量でのフラッシュ境界 + 大データバイパス
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut bw = BufWriter::with_capacity(4, SharedSinkWriter::new(Arc::clone(&log)));
    bw.write_all(b"AB").unwrap();
    let step1_ok = bw.buffer() == b"AB" && log.lock().is_empty() && bw.get_ref().write_calls == 0;
    bw.write_all(b"CD").unwrap();
    let step2_ok = bw.buffer() == b"ABCD" && log.lock().is_empty();
    // 次の 1 バイトで容量超過のため 4 バイトがフラッシュされ、"E" がバッファに残る
    bw.write_all(b"E").unwrap();
    let step3_ok = *log.lock() == b"ABCD" && bw.buffer() == b"E" && bw.get_ref().write_calls == 1;
    // 容量(4)以上の 6 バイト書き込みで、先に "E" をフラッシュしてから直接書き出す
    bw.write_all(b"123456").unwrap();
    let step4_ok =
        *log.lock() == b"ABCDE123456" && bw.buffer().is_empty() && bw.get_ref().write_calls == 3;
    // into_inner で残余フラッシュ
    bw.write_all(b"XYZ").unwrap();
    let inner = bw.into_inner().unwrap();
    let into_ok = *log.lock() == b"ABCDE123456XYZ" && inner.write_calls == 4;

    // Drop 時自動フラッシュ
    let drop_log = Arc::new(Mutex::new(Vec::new()));
    {
        let mut drop_bw = BufWriter::with_capacity(8, SharedSinkWriter::new(Arc::clone(&drop_log)));
        drop_bw.write_all(b"DROP_FLUSH").unwrap();
    }
    let drop_ok = *drop_log.lock() == b"DROP_FLUSH";

    // Seek 前自動フラッシュ
    let seek_log = Arc::new(Mutex::new(Vec::new()));
    let mut seek_bw = BufWriter::with_capacity(8, SharedSinkWriter::new(Arc::clone(&seek_log)));
    seek_bw.write_all(b"PRE").unwrap();
    let pos_after_seek = seek_bw.seek(SeekFrom::Start(0)).unwrap();
    let seek_flush_ok =
        pos_after_seek == 3 && *seek_log.lock() == b"PRE" && seek_bw.buffer().is_empty();

    // AsyncWrite 検証
    let async_log = Arc::new(Mutex::new(Vec::new()));
    let async_ok = block_on(async {
        let mut abw = BufWriter::with_capacity(4, SharedSinkWriter::new(Arc::clone(&async_log)));
        abw.write_all_async(b"hi").await.unwrap();
        let buffered_before = abw.buffer() == b"hi" && async_log.lock().is_empty();
        abw.write_all_async(b"!ASYNC_BIG").await.unwrap();
        abw.write_all_async(b"end").await.unwrap();
        abw.flush_async().await.unwrap();
        buffered_before && *async_log.lock() == b"hi!ASYNC_BIGend" && abw.get_ref().flushes == 1
    });

    check(
        cap_ok
            && step1_ok
            && step2_ok
            && step3_ok
            && step4_ok
            && into_ok
            && drop_ok
            && seek_flush_ok
            && async_ok,
        "System::IO::BufWriter (フラッシュ境界・バイパス・into_inner・Drop・AsyncWrite)",
    );
}

fn test_take_and_copy() {
    // Read::take 上限停止と set_limit / BufRead 併用
    let mut take_reader = b"HELLO_WORLD".take(5);
    let mut buf = Vec::new();
    let n = take_reader.read_to_end(&mut buf).unwrap();
    let take_basic_ok = n == 5 && buf == b"HELLO" && take_reader.limit() == 0;
    take_reader.set_limit(3);
    let mut rest_part = [0u8; 8];
    let n2 = take_reader.read(&mut rest_part).unwrap();
    let take_reset_ok = n2 == 3
        && rest_part.get(..3) == Some(b"_WO".as_slice())
        && take_reader.into_inner() == b"RLD";

    // BufRead + Take（BufRead 側を過剰消費しないこと）
    let mut br_take = BufReader::with_capacity(8, b"1234567890".as_slice()).take(4);
    let mut s = String::new();
    br_take.read_line(&mut s).unwrap();
    let inner_br = br_take.into_inner();
    let mut rem_s = String::new();
    let mut inner_mut = inner_br;
    inner_mut.read_to_string(&mut rem_s).unwrap();
    let take_bufread_ok = s == "1234" && rem_s == "567890";

    // io::copy（16 KiB 超 = 20,000 バイト細切れコピー）
    let payload: Vec<u8> = (0..20_000usize).map(|i| (i % 251) as u8).collect();
    let mut src = ChunkedMockReader::new(payload.clone(), 3);
    let mut dst = Vec::new();
    let copied = IO::copy(&mut src, &mut dst).unwrap();
    let copy_sync_ok = copied == 20_000 && dst == payload;

    // io::copy の WriteZero 検出
    let zero_log = Arc::new(Mutex::new(Vec::new()));
    let mut zero_sink = SharedSinkWriter::new(zero_log);
    zero_sink.return_zero = true;
    let mut one_byte = b"X".as_slice();
    let write_zero_err = IO::copy(&mut one_byte, &mut zero_sink)
        .err()
        .map(|e| e.kind());

    // io::copy_async（16 KiB 超コピー + AsyncRead Take）
    let async_ok = block_on(async {
        let mut asrc = ChunkedMockReader::new(payload.clone(), 5);
        let mut adst = Vec::new();
        let acopied = IO::copy_async(&mut asrc, &mut adst).await.unwrap();

        let mut atake = ChunkedMockReader::new(b"ABCDEF".to_vec(), 2).take(4);
        let mut tdst = Vec::new();
        let tcopied = IO::copy_async(&mut atake, &mut tdst).await.unwrap();
        acopied == 20_000 && adst == payload && tcopied == 4 && tdst == b"ABCD"
    });

    check(
        take_basic_ok
            && take_reset_ok
            && take_bufread_ok
            && copy_sync_ok
            && write_zero_err == Some(IoErrorKind::WriteZero)
            && async_ok,
        "System::IO::Take & io::copy / io::copy_async (16KiB超転送・WriteZero)",
    );
}

fn test_path_advanced_operations() {
    // 1. components() の走査確認
    let comps: Vec<PathComponent<'_>> =
        Path::new("C:\\a//./b\\..\\file.txt").components().collect();
    let comps_ok = comps
        == [
            PathComponent::Prefix("C:"),
            PathComponent::RootDir,
            PathComponent::Normal("a"),
            PathComponent::Normal("b"),
            PathComponent::ParentDir,
            PathComponent::Normal("file.txt"),
        ];

    let rel_comps: Vec<PathComponent<'_>> = Path::new("./x/./y/").components().collect();
    let rel_comps_ok = rel_comps
        == [
            PathComponent::CurDir,
            PathComponent::Normal("x"),
            PathComponent::Normal("y"),
        ];

    let unc_comps: Vec<PathComponent<'_>> = Path::new("\\\\srv\\share\\dir").components().collect();
    let unc_comps_ok = unc_comps
        == [
            PathComponent::Prefix("\\\\srv\\share"),
            PathComponent::RootDir,
            PathComponent::Normal("dir"),
        ];

    // 2. starts_with / ends_with / strip_prefix 境界安全比較
    let boundary_ok = !Path::new("/var/app2").starts_with("/var/app")
        && Path::new("/var/app/sub").starts_with("/var/app")
        && Path::new("C:\\Dev\\App\\main.rs").starts_with("c:/Dev/App")
        && !Path::new("C:a").starts_with("C:/")
        && Path::new("/a/b/c.txt").ends_with("b/c.txt")
        && !Path::new("/a/b/xc.txt").ends_with("c.txt");

    let strip_ok = Path::new("/var/app/sub/file.txt")
        .strip_prefix("/var/app")
        .map(|p| p.as_str())
        == Some("sub/file.txt")
        && Path::new("C:\\Work\\Proj\\src")
            .strip_prefix("c:/Work")
            .map(|p| p.as_str())
            == Some("Proj\\src")
        && Path::new("/var/app2").strip_prefix("/var/app").is_none();

    // 3. normalize()
    let sep = MAIN_SEPARATOR;
    let norm_win = Path::new("C:\\a\\b\\..\\c\\.\\file.txt").normalize();
    let norm_unix = Path::new("/a/./b/../c").normalize();
    let norm_root_overflow = Path::new("/../../x/./y/").normalize();
    let norm_rel = Path::new("./a/../../b/.").normalize();
    let norm_dot = Path::new("a/..").normalize();
    let norm_empty = Path::new("").normalize();

    let norm_ok = norm_win.as_str() == format!("C:{sep}a{sep}c{sep}file.txt")
        && norm_unix.as_str() == format!("{sep}a{sep}c")
        && norm_root_overflow.as_str() == format!("{sep}x{sep}y")
        && norm_rel.as_str() == format!("..{sep}b")
        && norm_dot.as_str() == "."
        && norm_empty == PathBuf::new();

    // 4. relative_to()
    let rel_up = Path::new("/a/b/c.txt").relative_to("/a/d/e");
    let rel_same = Path::new("/a/./b/..").relative_to("/a");
    let rel_win_case = Path::new("c:\\work\\out\\app.exe").relative_to("C:/work/src");
    let rel_child = Path::new("sub/file.txt").relative_to(".");
    let rel_diff_drive = Path::new("D:\\a").relative_to("C:\\a");
    let rel_abs_vs_rel = Path::new("/a/b").relative_to("a");
    let rel_unreachable = Path::new("b").relative_to("../a");

    let rel_ok = rel_up.as_ref().map(|p| p.as_str())
        == Some(format!("..{sep}..{sep}b{sep}c.txt").as_str())
        && rel_same.as_ref().map(|p| p.as_str()) == Some(".")
        && rel_win_case.as_ref().map(|p| p.as_str())
            == Some(format!("..{sep}out{sep}app.exe").as_str())
        && rel_child.as_ref().map(|p| p.as_str()) == Some(format!("sub{sep}file.txt").as_str())
        && rel_diff_drive.is_none()
        && rel_abs_vs_rel.is_none()
        && rel_unreachable.is_none();

    check(
        comps_ok && rel_comps_ok && unc_comps_ok && boundary_ok && strip_ok && norm_ok && rel_ok,
        "System::IO::Path (components・境界安全 starts_with/ends_with/strip_prefix・normalize・relative_to)",
    );
}

fn make_test_root(tag: &str) -> PathBuf {
    let base = Path::temp_dir().expect("一時ディレクトリの取得に失敗しました");
    let root = base.join(format!("dotrs_io_ext_{tag}_{}", dotrs_pal::now_micros()));
    let _ = Directory::delete_all(&root);
    Directory::create_all(&root).expect("テスト用ルートディレクトリの作成に失敗しました");
    root
}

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

pub fn run() {
    test_namespace_alignment();
    test_buf_reader_and_buf_read();
    test_buf_writer();
    test_take_and_copy();
    test_path_advanced_operations();
    test_file_lines_append_and_set_len();
    test_metadata_and_attributes();
    test_directory_walk_copy_delete_and_canonicalize();
    test_hard_links_and_symlinks();
}
