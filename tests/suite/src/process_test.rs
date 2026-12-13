use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Diagnostics::{ExitStatus, ProcessOutput};
use dotrs::System::IO::MAIN_SEPARATOR;
use dotrs::System::Text::Encoding;
use dotrs::prelude::*;

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

/// テストバイナリ自身が子プロセスとして起動された際の動作モード
pub fn run_child_mode(args: &[String]) -> u32 {
    let mode = args.first().map(String::as_str).unwrap_or("");
    match mode {
        "inspect" => {
            let cwd = Environment::current_dir()
                .map(|p| p.into_string())
                .unwrap_or_default();
            let custom =
                Environment::get_var("DOTRS_CHILD_CUSTOM").unwrap_or_else(|| String::from("NONE"));
            let removed =
                Environment::get_var("DOTRS_RUNNER_ENV").unwrap_or_else(|| String::from("NONE"));

            let mut out = Console::stdout();
            let _ = out.write_str(&format!("cwd={cwd}\n"));
            let _ = out.write_str(&format!("custom={custom}\n"));
            let _ = out.write_str(&format!("removed={removed}\n"));
            for (idx, a) in args[1..].iter().enumerate() {
                let _ = out.write_str(&format!("arg[{idx}]={a}\n"));
            }
            let _ = out.flush();

            let mut err = Console::stderr();
            let _ = err.write_str("inspect-stderr-ok");
            let _ = err.flush();
            42
        }
        "pipe-echo" => {
            let mut input = Vec::new();
            let mut stdin = Console::stdin();
            if stdin.read_to_end(&mut input).is_err() {
                return 2;
            }
            for b in &mut input {
                if b.is_ascii_lowercase() {
                    *b = b.to_ascii_uppercase();
                }
            }
            let mut out = Console::stdout();
            let _ = out.write_all(&input);
            let _ = out.flush();

            let mut err = Console::stderr();
            let _ = err.write_str(&format!("len={}", input.len()));
            let _ = err.flush();
            0
        }
        "heavy-io" => {
            // パイプバッファ（4KB〜64KB）を超える 128KB ずつを stdout / stderr へ交互出力
            let out_chunk = [b'O'; 4096];
            let err_chunk = [b'E'; 4096];
            let mut out = Console::stdout();
            let mut err = Console::stderr();
            for _ in 0..32 {
                if out.write_all(&out_chunk).is_err() || err.write_all(&err_chunk).is_err() {
                    return 3;
                }
            }
            let _ = out.flush();
            let _ = err.flush();
            0
        }
        "utf16le-out" => {
            // wsl.exe --status / --list と同じ BOM なし UTF-16LE バイト列を出力
            let sample = "WSL バージョン: 2.4.0\r\n既定のディストリビューション: Ubuntu-24.04\r\n";
            let mut raw = Vec::with_capacity(sample.len() * 2);
            for unit in sample.encode_utf16() {
                raw.extend_from_slice(&unit.to_le_bytes());
            }
            let mut out = Console::stdout();
            let _ = out.write_all(&raw);
            let _ = out.flush();
            0
        }
        "sjis-out" => {
            // Shift-JIS (CP932) の「日本語_SJIS」生バイト列を出力
            let sjis_bytes: &[u8] = &[
                0x93, 0xFA, 0x96, 0x7B, 0x8C, 0xEA, b'_', b'S', b'J', b'I', b'S',
            ];
            let mut out = Console::stdout();
            let _ = out.write_all(sjis_bytes);
            let _ = out.flush();
            0
        }
        "sleep-ms" => {
            let millis = args
                .get(1)
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(1_000);
            dotrs_pal::sleep_ms(millis);
            0
        }
        "read-password" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("normal");
            match sub {
                "eof" => match Console::read_password(None) {
                    Err(e) if e.kind() == IoErrorKind::UnexpectedEof => 0,
                    _ => 10,
                },
                "invalid-utf8" => match Console::read_password(None) {
                    Err(e) if e.kind() == IoErrorKind::InvalidUtf8 => 0,
                    _ => 11,
                },
                "ansi-out" => {
                    Console::set_foreground_color(dotrs::System::ConsoleColor::BrightCyan);
                    Console::set_background_color(dotrs::System::ConsoleColor::Rgb(12, 34, 56));
                    Console::reset_color();
                    Console::set_cursor_position(4, 2);
                    Console::move_cursor_up(2);
                    Console::move_cursor_down(3);
                    Console::move_cursor_right(4);
                    Console::move_cursor_left(1);
                    Console::move_cursor_up(0);
                    Console::set_cursor_visible(false);
                    Console::set_cursor_visible(true);
                    Console::clear_line();
                    Console::clear_screen();
                    Console::enter_alternate_screen();
                    Console::leave_alternate_screen();
                    let _ = Console::flush();
                    0
                }
                _ => {
                    let pipe_checks_ok = !Console::is_stdin_terminal()
                        && !Console::is_stdout_terminal()
                        && !Console::is_stderr_terminal()
                        && !Console::is_terminal()
                        && Console::enable_raw_mode().err().map(|e| e.kind())
                            == Some(IoErrorKind::InvalidInput)
                        && Console::enable_virtual_terminal() == Ok(false);
                    if !pipe_checks_ok {
                        return 12;
                    }
                    match Console::read_password(Some("PW: ")) {
                        Ok(pw) => {
                            let mut out = Console::stdout();
                            let _ = out.write_str(&format!("\nOK:{pw}"));
                            let _ = out.flush();
                            0
                        }
                        Err(_) => 13,
                    }
                }
            }
        }
        "shutdown-trigger" => {
            if ShutdownSignal::is_requested() {
                return 20;
            }
            if ShutdownSignal::install().is_err() {
                return 21;
            }
            let Ok(tok) = ShutdownSignal::cancellation_token() else {
                return 22;
            };
            let linked = CancellationTokenSource::create_linked(&[tok.clone()]);
            let linked_tok = linked.token();

            let Some(trigger_thread) = dotrs_pal::spawn_thread(move || {
                dotrs_pal::sleep_ms(20);
                ShutdownSignal::trigger();
            }) else {
                return 23;
            };

            let wait_res = block_on(Task::with_timeout_ms(
                3_000,
                Task::when_all(ShutdownSignal::wait_async(), linked_tok.cancelled()),
            ));
            let _ = trigger_thread.join();

            match wait_res {
                Ok((Ok(()), ())) => {}
                _ => return 24,
            }
            if !ShutdownSignal::is_requested()
                || !tok.is_cancellation_requested()
                || !linked_tok.is_cancellation_requested()
                || ShutdownSignal::wait_timeout(TimeSpan::ZERO) != Ok(true)
            {
                return 25;
            }
            let mut out = Console::stdout();
            let _ = out.write_str("SHUTDOWN_TRIGGER_OK");
            let _ = out.flush();
            0
        }
        "shutdown-sigterm" => {
            if ShutdownSignal::is_requested() {
                return 30;
            }
            if ShutdownSignal::install().is_err() {
                return 31;
            }
            let Ok(tok) = ShutdownSignal::cancellation_token() else {
                return 32;
            };
            let mut out = Console::stdout();
            if out.write_str("READY\n").is_err() || out.flush().is_err() {
                return 33;
            }

            let wait_res = block_on(Task::with_timeout_ms(
                5_000,
                Task::when_all(ShutdownSignal::wait_async(), tok.cancelled()),
            ));
            match wait_res {
                Ok((Ok(()), ())) => {}
                _ => return 34,
            }
            if !ShutdownSignal::is_requested() || !tok.is_cancellation_requested() {
                return 35;
            }
            let _ = out.write_str("GRACEFUL_SIGTERM_OK");
            let _ = out.flush();
            0
        }
        "try-lock-file" => {
            let Some(path) = args.get(1) else {
                return 40;
            };
            let Ok(file) = File::open_rw(path) else {
                return 41;
            };
            let shared = args.get(2).map(String::as_str) == Some("shared");
            let lock_res = if shared {
                file.try_lock_shared()
            } else {
                file.try_lock_exclusive()
            };
            match lock_res {
                Ok(Some(guard)) => {
                    let _ = guard.unlock();
                    0
                }
                Ok(None) => 2,
                Err(_) => 42,
            }
        }
        _ => 99,
    }
}

pub fn run() {
    let self_exe = Environment::current_exe().expect("実行中バイナリパスの取得に失敗しました");

    // 1. 引数エスケープ・環境変数追加/削除・作業ディレクトリ・終了コード検証
    let folder_name = format!("dotrs_proc_cwd_{}", dotrs_pal::now_micros());
    let work_dir = Path::temp_dir()
        .expect("一時ディレクトリの取得に失敗しました")
        .join(&folder_name);
    Directory::create_all(&work_dir).expect("作業ディレクトリの作成に失敗しました");

    let inspect_out: ProcessOutput = ProcessStartInfo::new(self_exe.as_str())
        .args([
            "--dotrs-child-mode",
            "inspect",
            "空白 入り 引数",
            "日本語テスト",
            "quote\"inside\\tail\\",
            "",
        ])
        .working_dir(&work_dir)
        .env("DOTRS_CHILD_CUSTOM", "custom_value_123")
        .env_remove("DOTRS_RUNNER_ENV")
        .output()
        .expect("inspect 子プロセスの起動に失敗しました");

    let _ = Directory::delete(&work_dir);

    let stdout_utf8 = inspect_out.stdout_str().unwrap_or("");
    let stderr_utf8 = inspect_out.stderr_str().unwrap_or("");
    check(
        !inspect_out.success()
            && inspect_out.exit_code() == 42
            && stdout_utf8.contains(&folder_name)
            && stdout_utf8.contains("custom=custom_value_123\n")
            && stdout_utf8.contains("removed=NONE\n")
            && stdout_utf8.contains("arg[0]=空白 入り 引数\n")
            && stdout_utf8.contains("arg[1]=日本語テスト\n")
            && stdout_utf8.contains("arg[2]=quote\"inside\\tail\\\n")
            && stdout_utf8.contains("arg[3]=\n")
            && stderr_utf8 == "inspect-stderr-ok",
        "System::Diagnostics::Process (引数エスケープ・環境変数・作業フォルダ・終了コード)",
    );

    // 2. 双方向パイプ通信 (ChildStdin Write -> EOF -> ChildStdout / ChildStderr Read)
    let mut echo_proc = ProcessStartInfo::new(self_exe.as_str())
        .args(["--dotrs-child-mode", "pipe-echo"])
        .stdin(Stdio::Piped)
        .stdout(Stdio::Piped)
        .stderr(Stdio::Piped)
        .start()
        .expect("pipe-echo 子プロセスの起動に失敗しました");

    let has_valid_pid = echo_proc.id() > 0;
    {
        let mut child_in = echo_proc.stdin.take().expect("ChildStdin 取得失敗");
        child_in
            .write_all(b"hello dotrs ")
            .expect("stdin 書き込み1失敗");
        child_in
            .write_all("process パイプ".as_bytes())
            .expect("stdin 書き込み2失敗");
        child_in.flush().expect("stdin flush 失敗");
        // スコープを抜けて ChildStdin をドロップし、子プロセスへ EOF を通知
    }
    let echo_output = echo_proc
        .wait_with_output()
        .expect("pipe-echo の出力回収に失敗しました");
    check(
        has_valid_pid
            && echo_output.success()
            && echo_output.stdout_str().ok() == Some("HELLO DOTRS PROCESS パイプ")
            && echo_output.stderr_str().ok() == Some("len=29"),
        "System::Diagnostics::Process (双方向パイプ ChildStdin / ChildStdout / ChildStderr)",
    );

    // 3. 大容量 stdout / stderr 同時出力時のパイプデッドロック防止検証 (各 128KB)
    let heavy = ProcessStartInfo::new(self_exe.as_str())
        .args(["--dotrs-child-mode", "heavy-io"])
        .output()
        .expect("heavy-io の実行に失敗しました");
    check(
        heavy.success()
            && heavy.stdout.len() == 131_072
            && heavy.stderr.len() == 131_072
            && heavy.stdout.iter().all(|&b| b == b'O')
            && heavy.stderr.iter().all(|&b| b == b'E'),
        "System::Diagnostics::Process (大容量 stdout/stderr 並行読み取り・デッドロック防止)",
    );

    // 4. 明示的エンコーディング指定デコード (wsl.exe 向け UTF-16LE / Shift-JIS CP932)
    let utf16_out = ProcessStartInfo::new(self_exe.as_str())
        .args(["--dotrs-child-mode", "utf16le-out"])
        .output()
        .expect("utf16le-out の実行に失敗しました");
    let decoded_utf16 = utf16_out
        .stdout_string(ProcessEncoding::Utf16Le)
        .unwrap_or_default();

    let sjis_out = ProcessStartInfo::new(self_exe.as_str())
        .args(["--dotrs-child-mode", "sjis-out"])
        .output()
        .expect("sjis-out の実行に失敗しました");
    let decoded_sjis = sjis_out
        .stdout_string(ProcessEncoding::SHIFT_JIS)
        .unwrap_or_default();
    let invalid_sjis_rejected = ProcessEncoding::SHIFT_JIS
        .decode(&[0x81])
        .err()
        .map(|e| e.kind())
        == Some(IoErrorKind::InvalidData);

    check(
        decoded_utf16 == "WSL バージョン: 2.4.0\r\n既定のディストリビューション: Ubuntu-24.04\r\n"
            && decoded_sjis == "日本語_SJIS"
            && invalid_sjis_rejected,
        "System::Diagnostics::ProcessEncoding (BOMなし UTF-16LE / Shift-JIS 明示変換)",
    );

    // 4b. ProcessEncoding 双方向 encode / encode_lossy と System::Text::Encoding 統合
    let bi_cases: &[(ProcessEncoding, &str)] = &[
        (ProcessEncoding::Utf8, "UTF8_日本語😀"),
        (ProcessEncoding::Utf16Le, "UTF16LE_日本語😀"),
        (ProcessEncoding::Utf16Be, "UTF16BE_日本語😀"),
        (ProcessEncoding::ASCII, "ASCII-123!"),
        (ProcessEncoding::LATIN1, "café_123"),
        (ProcessEncoding::SHIFT_JIS, "日本語①髙～_SJIS"),
        (ProcessEncoding::EUC_JP, "日本語EUCテスト"),
        (ProcessEncoding::ISO_2022_JP, "日本語JIS_ABC"),
        (ProcessEncoding::CP930, "ABC123ｱｲｳ日本語"),
        (ProcessEncoding::CP939, "ABCabc123ｱｲｳ日本語"),
    ];
    let bi_ok = bi_cases.iter().all(|&(pe, sample)| {
        pe.encode(sample).and_then(|b| pe.decode(&b)).as_deref() == Ok(sample)
    });
    let lossy_ok = ProcessEncoding::ASCII.encode_lossy("AあB") == b"A?B"
        && ProcessEncoding::CodePage(850)
            .encode("A")
            .err()
            .map(|e| e.kind())
            == Some(IoErrorKind::InvalidInput)
        && ProcessEncoding::CodePage(850).encode_lossy("Aあ") == b"A?";
    let conv_ok = ProcessEncoding::from_encoding(Encoding::EucJp) == ProcessEncoding::EUC_JP
        && ProcessEncoding::from(Encoding::Iso2022Jp) == ProcessEncoding::ISO_2022_JP
        && ProcessEncoding::SHIFT_JIS.to_encoding() == Some(Encoding::ShiftJis)
        && ProcessEncoding::CodePage(50930).to_encoding() == Some(Encoding::Cp930)
        && ProcessEncoding::CodePage(50939).to_encoding() == Some(Encoding::Cp939)
        && Encoding::try_from(ProcessEncoding::CP939) == Ok(Encoding::Cp939)
        && Encoding::try_from(ProcessEncoding::CodePage(850))
            .err()
            .map(|e| e.kind())
            == Some(IoErrorKind::InvalidInput);

    let mut euc_proc = ProcessStartInfo::new(self_exe.as_str())
        .args(["--dotrs-child-mode", "pipe-echo"])
        .stdin(Stdio::Piped)
        .stdout(Stdio::Piped)
        .stderr(Stdio::Piped)
        .start()
        .expect("euc pipe-echo 子プロセスの起動に失敗しました");
    if let Some(mut stdin) = euc_proc.stdin.take() {
        let euc_in = ProcessEncoding::EUC_JP.encode("こんにちは_euc").unwrap();
        let _ = stdin.write_all(&euc_in);
    }
    let euc_out = euc_proc.wait_with_output().expect("euc pipe-echo 回収失敗");
    let euc_pipe_ok = euc_out.success()
        && euc_out.stdout_string(ProcessEncoding::EUC_JP).as_deref() == Ok("こんにちは_EUC");

    check(
        bi_ok && lossy_ok && conv_ok && euc_pipe_ok,
        "System::Diagnostics::ProcessEncoding 双方向 encode/decode & Encoding 統合 (3環境一致)",
    );

    // 5. OS PATH 解決・Stdio::Null・バックグラウンド起動・存在しないコマンドのエラー判定
    let shell_info = if MAIN_SEPARATOR == '\\' {
        ProcessStartInfo::new("cmd.exe")
            .raw_args("/c echo discarded & exit /b 7")
            .create_no_window(true)
    } else {
        ProcessStartInfo::new("sh").args(["-c", "echo discarded && exit 7"])
    };
    let shell_status: ExitStatus = shell_info
        .stdin(Stdio::Null)
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .run()
        .expect("シェルコマンドの起動に失敗しました");

    let not_found_kind = ProcessStartInfo::new("dotrs_missing_executable_99999")
        .run()
        .err()
        .map(|e| e.kind());

    check(
        shell_status.code() == 7 && not_found_kind == Some(IoErrorKind::NotFound),
        "System::Diagnostics::Process (PATH 解決・Stdio::Null・NotFound 判定)",
    );

    // 6. 非同期並行実行・タイムアウト監視・CancellationToken 強制終了・Job Object 設定
    block_on(async {
        let info_a = ProcessStartInfo::new(self_exe.as_str())
            .args(["--dotrs-child-mode", "utf16le-out"])
            .kill_on_parent_exit(true);
        let info_b = ProcessStartInfo::new(self_exe.as_str())
            .args(["--dotrs-child-mode", "sjis-out"])
            .kill_on_parent_exit(true);

        let (res_a, res_b) = Task::when_all(info_a.output_async(), info_b.output_async()).await;
        let parallel_ok = res_a.is_ok_and(|o| o.success()) && res_b.is_ok_and(|o| o.success());
        check(
            parallel_ok,
            "System::Diagnostics::Process (async 並列起動・厳密ハンドル継承・JobObject)",
        );

        let mut sleeper = ProcessStartInfo::new(self_exe.as_str())
            .args(["--dotrs-child-mode", "sleep-ms", "5000"])
            .stdin(Stdio::Null)
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .kill_on_parent_exit(true)
            .start()
            .expect("sleep-ms 子プロセスの起動に失敗しました");

        let still_running_1 = sleeper.try_wait().ok().flatten().is_none();
        let still_running_2 = sleeper
            .wait_timeout(TimeSpan::from_millis(15))
            .ok()
            .flatten()
            .is_none();

        // 待機のみ中断する wait_with_token_async（子プロセスは生かしたまま待機を抜ける）
        let cts_detach = CancellationTokenSource::new();
        let tok_detach = cts_detach.token();
        cts_detach.cancel_after_ms(15);
        let detach_err = sleeper
            .wait_with_token_async(&tok_detach)
            .await
            .err()
            .map(|e| e.kind());
        let alive_after_detach = sleeper.try_wait().ok().flatten().is_none();

        // 自動強制終了付きの wait_or_kill_async（キャンセル発火と同時に子プロセスを Kill）
        let kill_start = Stopwatch::start_new();
        let cts_kill = CancellationTokenSource::new();
        let tok_kill = cts_kill.token();
        cts_kill.cancel_after_ms(20);
        let kill_err = sleeper
            .wait_or_kill_async(&tok_kill)
            .await
            .err()
            .map(|e| e.kind());
        let exited_after_kill = sleeper.try_wait().ok().flatten().is_some();

        check(
            still_running_1
                && still_running_2
                && detach_err == Some(IoErrorKind::OperationCanceled)
                && alive_after_detach
                && kill_err == Some(IoErrorKind::OperationCanceled)
                && exited_after_kill
                && kill_start.elapsed_millis() < 2_000,
            "System::Diagnostics::Process (try_wait / wait_timeout / 非同期キャンセル Kill)",
        );
    });

    // 7. 別プロセス間での File アドバイザリロック競合・解放検証 (--dotrs-child-mode try-lock-file)
    let lock_dir =
        TempDirectory::create().expect("ロック試験用一時ディレクトリの作成に失敗しました");
    let lock_file_path = lock_dir.path().join("cross_proc.lock");
    File::write_all_text(&lock_file_path, "lock").expect("ロック対象ファイルの作成に失敗しました");

    let parent_file = File::open_rw(&lock_file_path).expect("親側ロックファイルオープン失敗");
    let ex_guard = parent_file
        .lock_exclusive()
        .expect("親側排他ロック取得失敗");
    let child_ex_while_ex = ProcessStartInfo::new(self_exe.as_str())
        .args([
            "--dotrs-child-mode",
            "try-lock-file",
            lock_file_path.as_str(),
        ])
        .run()
        .expect("try-lock-file 子プロセス起動失敗");
    let child_sh_while_ex = ProcessStartInfo::new(self_exe.as_str())
        .args([
            "--dotrs-child-mode",
            "try-lock-file",
            lock_file_path.as_str(),
            "shared",
        ])
        .run()
        .expect("try-lock-file (shared) 子プロセス起動失敗");
    ex_guard.unlock().expect("親側排他ロック解放失敗");

    let sh_guard = parent_file.lock_shared().expect("親側共有ロック取得失敗");
    let child_ex_while_sh = ProcessStartInfo::new(self_exe.as_str())
        .args([
            "--dotrs-child-mode",
            "try-lock-file",
            lock_file_path.as_str(),
        ])
        .run()
        .expect("try-lock-file (shared中) 子プロセス起動失敗");
    let child_sh_while_sh = ProcessStartInfo::new(self_exe.as_str())
        .args([
            "--dotrs-child-mode",
            "try-lock-file",
            lock_file_path.as_str(),
            "shared",
        ])
        .run()
        .expect("try-lock-file (shared同時) 子プロセス起動失敗");
    drop(sh_guard);

    let child_ex_after_unlock = ProcessStartInfo::new(self_exe.as_str())
        .args([
            "--dotrs-child-mode",
            "try-lock-file",
            lock_file_path.as_str(),
        ])
        .run()
        .expect("try-lock-file (解放後) 子プロセス起動失敗");

    drop(parent_file);
    drop(lock_dir);

    check(
        child_ex_while_ex.code() == 2
            && child_sh_while_ex.code() == 2
            && child_ex_while_sh.code() == 2
            && child_sh_while_sh.code() == 0
            && child_ex_after_unlock.code() == 0,
        "System::IO::File ロック (別プロセス間排他競合・共有共存・解放後取得)",
    );

    // 8. 自プロセスリソース使用量 (Process::current_resource_usage) 検証
    let usage_before: ProcessResourceUsage =
        Process::current_resource_usage().expect("自プロセスリソース取得(1回目)失敗");
    let mut cpu_spin: u64 = 1;
    for i in 1..200_000u64 {
        cpu_spin = cpu_spin.wrapping_mul(6364136223846793005).wrapping_add(i);
    }
    let _ = core::hint::black_box(cpu_spin);
    let usage_after = Process::current_resource_usage().expect("自プロセスリソース取得(2回目)失敗");

    let usage_ok = usage_before.pid == Environment::process_id()
        && usage_after.pid == Environment::process_id()
        && usage_before.working_set_bytes > 0
        && usage_before.peak_working_set_bytes >= usage_before.working_set_bytes
        && usage_after.working_set_bytes > 0
        && usage_after.peak_working_set_bytes >= usage_after.working_set_bytes
        && usage_after.user_cpu_time >= TimeSpan::ZERO
        && usage_after.system_cpu_time >= TimeSpan::ZERO
        && usage_after.total_cpu_time()
            == (usage_after.user_cpu_time + usage_after.system_cpu_time)
        && usage_after.total_cpu_time() >= usage_before.total_cpu_time();

    check(
        usage_ok,
        "System::Diagnostics::Process::current_resource_usage (RSS / Peak / CPU時間)",
    );

    // 9. 指定 PID 生存確認 (Process::is_running) 検証
    let mut alive_child = ProcessStartInfo::new(self_exe.as_str())
        .args(["--dotrs-child-mode", "sleep-ms", "5000"])
        .stdin(Stdio::Null)
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .kill_on_parent_exit(true)
        .start()
        .expect("is_running 検証用子プロセスの起動に失敗しました");
    let child_pid = alive_child.id();
    let child_alive_before = Process::is_running(child_pid);
    alive_child
        .kill()
        .expect("is_running 検証用子プロセスの kill に失敗");
    let _ = alive_child
        .wait()
        .expect("is_running 検証用子プロセスの wait に失敗");
    let child_alive_after = Process::is_running(child_pid);

    check(
        Process::is_running(Environment::process_id())
            && !Process::is_running(0)
            && !Process::is_running(u32::MAX)
            && child_alive_before
            && !child_alive_after,
        "System::Diagnostics::Process::is_running (自PID・0/u32::MAX・子プロセス起動/回収後)",
    );
}
