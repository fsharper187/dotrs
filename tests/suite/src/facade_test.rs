fn check(condition: bool, name: &str) {
    if !condition {
        dotrs::System::Console::write("FAIL: ");
        dotrs::System::Console::write_line(name);
        dotrs::runtime::exit_process(1);
    }
    dotrs::System::Console::write("PASS: ");
    dotrs::System::Console::write_line(name);
}

mod unified_scope {
    use alloc::format;
    use alloc::string::String;
    use alloc::sync::Arc;
    use dotrs::System::*;

    pub fn run() {
        let mut dict: Collections::Dictionary<String, i32> = Collections::Dictionary::new();
        dict.insert(String::from("core"), 1);
        dict.insert(String::from("net"), 2);

        let shared = Arc::new(Threading::Mutex::new(0i32));
        let shared_worker = Arc::clone(&shared);
        let handle = Threading::spawn_thread(move || {
            let mut guard = shared_worker.lock();
            *guard = 40;
        });
        let joined = match handle {
            Some(h) => h.join(),
            None => false,
        };

        let mut headers = Net::Http::HttpHeaders::new();
        headers.try_add("X-Dotrs-Facade", "ok").unwrap();
        let form =
            Net::Http::HttpContent::form_url_encoded(&[("lang", "rust"), ("mode", "no_std")]);
        let tls_cfg = Net::Security::TlsClientConfig::new().danger_accept_invalid_certs(true);
        let client = Net::Http::HttpClient::builder().keep_alive(false).build();
        client.clear_idle_connections();

        let _tls_debug = format!("{:?}", tls_cfg);
        let base_ref: Option<&Uri> = client.base_address();

        let v_root = dotrs::json!({
            "crate": "dotrs",
            "items": [1, 2, 3],
            "active": true
        });
        let v_ns = Text::Json::json!({
            "crate": "dotrs",
            "items": [1, 2, 3],
            "active": true
        });

        // Step 9 横断統合: Encoding / RegularExpressions / glob_match / width・仮名変換
        let sjis_bytes = Text::Encoding::ShiftJis.encode("日本語テスト①").unwrap();
        let sjis_decoded = Text::Encoding::ShiftJis.decode(&sjis_bytes).unwrap();

        let re = Text::RegularExpressions::Regex::create_with_options(
            r"^(?<k>[a-z]+)=(?<v>[0-9]+)$",
            Text::RegularExpressions::RegexOptions::IGNORE_CASE
                | Text::RegularExpressions::RegexOptions::MULTILINE,
        )
        .unwrap();
        let re_matched = re.match_first("ID=42").is_some_and(|m| {
            m.named_group("k").map(|g| g.value()) == Some("ID")
                && m.named_group("v").map(|g| g.value()) == Some("42")
        });
        let re_replaced = re.replace("ID=42", "${k}:${v}");

        let glob_ok = Text::glob_match("[あ-ん]*", "あいう")
            && Text::glob_match_ignore_ascii_case("*.TXT", "note.txt")
            && Text::path_glob_match("src/**/*.rs", "src\\text\\glob.rs")
            && Text::path_glob_match_ignore_ascii_case("DOCS/*.MD", "docs/readme.md");

        let width_ok = Text::display_width("○あ") == 3
            && Text::display_width_with("○あ", Text::AmbiguousWidth::Wide) == 4
            && Text::display_width_cjk("○あ") == 4
            && Text::to_fullwidth("A1$") == "Ａ１＄"
            && Text::to_halfwidth("Ａ１＄") == "A1$"
            && Text::to_fullwidth_with("a1$", Text::WidthTargets::CURRENCY_SYMBOLS) == "a1＄"
            && Text::to_halfwidth_with("Ａ１＄", Text::WidthTargets::ALPHANUMERIC) == "A1＄"
            && Text::halfwidth_katakana_to_fullwidth("ｶﾞｷﾞ") == "ガギ"
            && Text::fullwidth_katakana_to_halfwidth("ガギ") == "ｶﾞｷﾞ"
            && Text::hiragana_to_katakana("あいう") == "アイウ"
            && Text::katakana_to_hiragana("アイウ") == "あいう";

        // Step 10 横断統合: ConsoleColor/KeyEvent・Threading/Channels・Diagnostics/Logging・IO/Hashing/Watcher
        let _color: ConsoleColor = ConsoleColor::BrightCyan;
        let _key = KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE);
        let rw = Threading::RwLock::new(10u32);
        let once = Threading::OnceLock::new();
        let _ = once.set(7u32);
        let lazy = Threading::LazyLock::new(|| 5u32);
        let amutex = Threading::AsyncMutex::new(1u32);
        let asem = Threading::AsyncSemaphore::new(1);
        let mut ptimer = Threading::PeriodicTimer::from_millis(1).unwrap();
        let (tx, rx) = Threading::Channels::Channel::create_bounded::<u32>(2);
        let step10_async_ok = Threading::block_on(async {
            let mut g = amutex.lock_async().await;
            *g += 1;
            let _permit = asem.acquire_async().await;
            let ticked = ptimer.wait_for_next_tick_async().await;
            let _ = tx.try_send(*g + *lazy);
            ticked && rx.try_recv() == Ok(7)
        });

        let mut log_sink = alloc::vec::Vec::new();
        let mut bw = IO::BufWriter::new(&mut log_sink);
        let _ = IO::Write::write_all(&mut bw, b"buf\n");
        let _ = IO::Write::flush(&mut bw);
        drop(bw);
        let mut br = IO::BufReader::new(log_sink.as_slice());
        let mut line = String::new();
        let _ = IO::BufRead::read_line(&mut br, &mut line);

        let crc_ok = IO::Hashing::Crc32::hash_to_u32(b"123456789") == 0xCBF4_3926;
        let xxh_ok = IO::Hashing::XxHash64::hash_to_u64(b"") == 0xEF46_DB37_51D8_E999;

        let _sig_state = Diagnostics::ShutdownSignal::is_requested();
        let _log_level = Logging::LogLevel::Information;
        let _diag_log_level = Diagnostics::Logging::LogLevel::Warning;
        let proc_usage: Diagnostics::ProcessResourceUsage =
            Diagnostics::Process::current_resource_usage().unwrap();
        let proc_alive = Diagnostics::Process::is_running(proc_usage.pid);
        let disk_space: IO::DiskSpaceInfo = IO::Directory::space_info(".").unwrap();
        let _poll_watcher: Option<IO::PollingWatcher> = None;
        let _fs_watcher: Option<IO::FileSystemWatcher> = None;

        let step10_ok = *rw.read() == 10
            && once.get() == Some(&7)
            && step10_async_ok
            && line == "buf\n"
            && crc_ok
            && xxh_ok
            && proc_alive
            && disk_space.total_bytes > 0;

        super::check(
            joined
                && *shared.lock() + *dict.try_get("core").unwrap() + *dict.get_or("net", &0) == 43
                && headers.get("x-dotrs-facade") == Some("ok")
                && form.as_str().unwrap() == "lang=rust&mode=no_std"
                && base_ref.is_none()
                && v_root == v_ns
                && sjis_decoded == "日本語テスト①"
                && re_matched
                && re_replaced == "ID:42"
                && glob_ok
                && width_ok
                && step10_ok,
            "dotrs::System 統合名前空間 (core / net / Threading / Json / Step 9-10 全機能横断)",
        );
    }
}

mod prelude_scope {
    use dotrs::prelude::*;

    pub fn run() {
        let result = block_on(async {
            let mut cursor = Cursor::new(Vec::new());
            cursor.write_all_async(b"hello-prelude").await?;
            cursor.rewind()?;
            let mut mem_text = String::new();
            cursor.read_to_string_async(&mut mem_text).await?;

            let dir =
                Path::temp_dir()?.join(format!("dotrs_facade_{}", dotrs::runtime::now_micros()));
            Directory::create_all(&dir)?;
            let file_path = dir.join("check.txt");

            let payload = format!("{mem_text}:{}", vec![10, 20, 30].len());
            File::write_all_text_async(&file_path, &payload).await?;

            let (loaded, computed) =
                Task::when_all(File::read_all_text_async(&file_path), Task::run(|| 21 * 2)).await;
            let loaded = loaded?;

            let _ = File::delete(&file_path);
            let _ = Directory::delete(&dir);

            Ok::<_, IoError>((loaded == "hello-prelude:3") && (computed == 42))
        });

        let payload_json: JsonValue = json!({ "prelude": true, "code": 200 });
        let exit_unit = dotrs::runtime::IntoExitCode::into_exit_code(());
        let exit_u32 = dotrs::runtime::IntoExitCode::into_exit_code(7u32);
        let exit_ok = dotrs::runtime::IntoExitCode::into_exit_code(Ok::<(), IoError>(()));

        // Step 9 prelude 横断検証: AmbiguousWidth / WidthTargets / Encoding* / Regex*
        let amb = AmbiguousWidth::Wide;
        let targets = WidthTargets::KATAKANA | WidthTargets::ASCII;
        let enc_err: Result<Vec<u8>, EncodingError> = Encoding::Ascii.encode("あ");
        let mut enc_writer = EncodingWriter::new(Vec::new(), Encoding::ShiftJis);
        let _ = enc_writer.write_str("prelude変換");
        let sjis_written = enc_writer.finish().unwrap();
        let mut enc_reader = EncodingReader::new(Cursor::new(sjis_written), Encoding::ShiftJis);
        let mut sjis_restored = String::new();
        let _ = enc_reader.read_to_string(&mut sjis_restored);

        let re_err: Result<Regex, RegexError> = Regex::create("(");
        let re = Regex::create_with_options("item=([0-9]+)", RegexOptions::NONE).unwrap();
        let m: Option<RegexMatch<'_>> = re.match_first("item=777");
        let regex_ok = re_err.is_err()
            && m.as_ref().and_then(|x| x.group(1)).map(|g| g.value()) == Some("777");

        // Step 10 prelude 横断検証（全 22 追加項目）
        let _p_color: ConsoleColor = ConsoleColor::Cyan;
        let _p_level: LogLevel = LogLevel::Debug;
        let _p_logger: Option<&dyn Logger> = None;
        let _p_sig = ShutdownSignal::is_requested();
        let p_mtx = Mutex::new(1u32);
        let p_rw = RwLock::new(2u32);
        let p_once = OnceLock::new();
        let _ = p_once.set(3u32);
        let p_lazy = LazyLock::new(|| 4u32);
        let p_amtx = AsyncMutex::new(5u32);
        let p_asem = AsyncSemaphore::new(1);
        let mut p_pt = PeriodicTimer::from_millis(1).unwrap();
        let (ptx, prx) = Channel::create_unbounded::<u32>();
        let _ = ptx.try_send(*p_mtx.lock() + *p_rw.read() + *p_once.get().unwrap() + *p_lazy);
        let p_chan_val = block_on(async {
            let g = p_amtx.lock_async().await;
            let _perm = p_asem.acquire_async().await;
            let _ = p_pt.wait_for_next_tick_async().await;
            prx.recv_async().await.unwrap() + *g
        });

        let mut p_bw = BufWriter::new(Vec::new());
        let _ = p_bw.write_all(b"line1\n");
        let p_raw = p_bw.into_inner().unwrap();
        let mut p_br = BufReader::new(p_raw.as_slice());
        let mut p_line = String::new();
        let _ = p_br.read_line(&mut p_line);

        let p_tdir: TempDirectory = TempDir::create().unwrap();
        let p_tf = TempFile::with_prefix_suffix(p_tdir.path(), "pre_", ".txt").unwrap();
        let p_meta: FileMetadata = File::metadata(p_tf.path()).unwrap();
        let _p_pw: Option<PollingWatcher> = None;
        let _p_fsw: Option<FileSystemWatcher> = None;
        let p_usage: ProcessResourceUsage = Process::current_resource_usage().unwrap();
        let p_step10_ok = p_chan_val == 15
            && p_line == "line1\n"
            && p_meta.is_file()
            && Process::is_running(p_usage.pid);
        drop(p_tf);
        drop(p_tdir);

        super::check(
            result == Ok(true)
                && payload_json == json!({ "prelude": true, "code": 200 })
                && exit_unit == 0
                && exit_u32 == 7
                && exit_ok == 0
                && amb == AmbiguousWidth::Wide
                && targets.contains(WidthTargets::KATAKANA)
                && enc_err.is_err()
                && sjis_restored == "prelude変換"
                && regex_ok
                && p_step10_ok,
            "dotrs::prelude / runtime (単一インポートでの非同期IO・Task・Json・Step 9-10全機能完結)",
        );
    }
}

pub fn run() {
    unified_scope::run();
    prelude_scope::run();
}
