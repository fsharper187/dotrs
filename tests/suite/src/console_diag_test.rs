use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use dotrs::System::Diagnostics::Logging as DiagLogging;
use dotrs::System::Diagnostics::{ProcessStartInfo, ShutdownSignal, Stdio, Stopwatch};
use dotrs::System::IO::{IoErrorKind, IoResult, Read, Write};
use dotrs::System::Logging::{
    self, ColorChoice, ConsoleLogger, LogLevel, LogRecord, Logger, NULL_LOGGER, NullLogger,
};
use dotrs::System::Threading::{CancellationToken, CancellationTokenSource, Mutex, Task, block_on};
use dotrs::System::{
    Console, ConsoleColor, Environment, KeyCode, KeyEvent, KeyModifiers, RawModeGuard, TimeSpan,
    UtcDateTime,
};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs::runtime::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

fn test_terminal_pipe_safety() {
    // ファサード再公開と dotrs_core 型の一致を確認
    let _: fn() -> IoResult<RawModeGuard> = Console::enable_raw_mode;
    let _: fn() -> IoResult<dotrs_core::System::RawModeGuard> =
        dotrs_core::System::Console::enable_raw_mode;

    // 端末サイズ取得はパイプ環境でもパニックしない
    let size = Console::terminal_size();
    let size_valid = match size {
        Some((cols, rows)) => cols > 0 && rows > 0,
        None => true,
    };

    let runner_mode = Environment::get_var("DOTRS_RUNNER_ENV").as_deref() == Some("from_runner_OK");
    let pipe_ok = if runner_mode {
        !Console::is_stdin_terminal()
            && !Console::is_stdout_terminal()
            && !Console::is_stderr_terminal()
            && !Console::is_terminal()
            && Console::enable_raw_mode().err().map(|e| e.kind()) == Some(IoErrorKind::InvalidInput)
            && Console::enable_virtual_terminal() == Ok(false)
    } else {
        true
    };

    check(
        size_valid && pipe_ok,
        "System::Console (非対話パイプ環境での TTY判定・VT・RawMode 安全失敗・サイズ取得)",
    );
}

fn test_console_color_and_ansi_controls() {
    let fg_cases: &[(ConsoleColor, &str)] = &[
        (ConsoleColor::Default, "\x1b[39m"),
        (ConsoleColor::Black, "\x1b[30m"),
        (ConsoleColor::Red, "\x1b[31m"),
        (ConsoleColor::Green, "\x1b[32m"),
        (ConsoleColor::Yellow, "\x1b[33m"),
        (ConsoleColor::Blue, "\x1b[34m"),
        (ConsoleColor::Magenta, "\x1b[35m"),
        (ConsoleColor::Cyan, "\x1b[36m"),
        (ConsoleColor::White, "\x1b[37m"),
        (ConsoleColor::BrightBlack, "\x1b[90m"),
        (ConsoleColor::BrightRed, "\x1b[91m"),
        (ConsoleColor::BrightGreen, "\x1b[92m"),
        (ConsoleColor::BrightYellow, "\x1b[93m"),
        (ConsoleColor::BrightBlue, "\x1b[94m"),
        (ConsoleColor::BrightMagenta, "\x1b[95m"),
        (ConsoleColor::BrightCyan, "\x1b[96m"),
        (ConsoleColor::BrightWhite, "\x1b[97m"),
        (ConsoleColor::Ansi256(208), "\x1b[38;5;208m"),
        (ConsoleColor::Rgb(12, 34, 56), "\x1b[38;2;12;34;56m"),
    ];
    let bg_cases: &[(ConsoleColor, &str)] = &[
        (ConsoleColor::Default, "\x1b[49m"),
        (ConsoleColor::Black, "\x1b[40m"),
        (ConsoleColor::Red, "\x1b[41m"),
        (ConsoleColor::Green, "\x1b[42m"),
        (ConsoleColor::Yellow, "\x1b[43m"),
        (ConsoleColor::Blue, "\x1b[44m"),
        (ConsoleColor::Magenta, "\x1b[45m"),
        (ConsoleColor::Cyan, "\x1b[46m"),
        (ConsoleColor::White, "\x1b[47m"),
        (ConsoleColor::BrightBlack, "\x1b[100m"),
        (ConsoleColor::BrightRed, "\x1b[101m"),
        (ConsoleColor::BrightGreen, "\x1b[102m"),
        (ConsoleColor::BrightYellow, "\x1b[103m"),
        (ConsoleColor::BrightBlue, "\x1b[104m"),
        (ConsoleColor::BrightMagenta, "\x1b[105m"),
        (ConsoleColor::BrightCyan, "\x1b[106m"),
        (ConsoleColor::BrightWhite, "\x1b[107m"),
        (ConsoleColor::Ansi256(208), "\x1b[48;5;208m"),
        (ConsoleColor::Rgb(12, 34, 56), "\x1b[48;2;12;34;56m"),
    ];

    let fg_ok = fg_cases.iter().all(|&(c, expected)| {
        let mut s = String::new();
        c.write_fg_ansi(&mut s);
        s == expected
    });
    let bg_ok = bg_cases.iter().all(|&(c, expected)| {
        let mut s = String::new();
        c.write_bg_ansi(&mut s);
        s == expected
    });

    let self_exe = Environment::current_exe().expect("実行中バイナリパスの取得失敗");
    let ansi_out = ProcessStartInfo::new(self_exe.as_str())
        .args(["--dotrs-child-mode", "read-password", "ansi-out"])
        .stdin(Stdio::Null)
        .output()
        .expect("ansi-out 子プロセスの起動失敗");
    let expected_ctrl = concat!(
        "\x1b[96m",
        "\x1b[48;2;12;34;56m",
        "\x1b[0m",
        "\x1b[3;5H",
        "\x1b[2A",
        "\x1b[3B",
        "\x1b[4C",
        "\x1b[1D",
        "\x1b[?25l",
        "\x1b[?25h",
        "\x1b[2K",
        "\x1b[2J\x1b[H",
        "\x1b[?1049h",
        "\x1b[?1049l",
    );
    let ctrl_ok = ansi_out.success() && ansi_out.stdout_str() == Ok(expected_ctrl);

    check(
        fg_ok && bg_ok && ctrl_ok,
        "System::ConsoleColor (19色 ANSI) & カーソル/画面制御シーケンス出力",
    );
}

fn test_key_event_ansi_parser() {
    let mut mod_combo = KeyModifiers::SHIFT | KeyModifiers::CONTROL;
    let mod_assign_ok = mod_combo.contains(KeyModifiers::SHIFT)
        && mod_combo.contains(KeyModifiers::CONTROL)
        && !mod_combo.contains(KeyModifiers::ALT)
        && (mod_combo & KeyModifiers::SHIFT) == KeyModifiers::SHIFT;
    mod_combo |= KeyModifiers::ALT;
    let mod_all = KeyModifiers::SHIFT | KeyModifiers::ALT | KeyModifiers::CONTROL;
    let mod_shift_ctrl = KeyModifiers::SHIFT | KeyModifiers::CONTROL;
    let mod_ctrl_alt = KeyModifiers::CONTROL | KeyModifiers::ALT;
    let mod_ok = KeyModifiers::NONE.is_empty() && mod_assign_ok && mod_combo == mod_all;

    let cases: [(&[u8], KeyCode, KeyModifiers, usize); 53] = [
        // 基本制御・単独 Esc・Shift+Tab
        (b"\x1b", KeyCode::Escape, KeyModifiers::NONE, 1),
        (b"\r", KeyCode::Enter, KeyModifiers::NONE, 1),
        (b"\n", KeyCode::Enter, KeyModifiers::NONE, 1),
        (b"\t", KeyCode::Tab, KeyModifiers::NONE, 1),
        (b"\x1b[Z", KeyCode::BackTab, KeyModifiers::SHIFT, 3),
        (b"\x7f", KeyCode::Backspace, KeyModifiers::NONE, 1),
        (b"\x08", KeyCode::Backspace, KeyModifiers::NONE, 1),
        // 矢印 (CSI / SS3)
        (b"\x1b[A", KeyCode::Up, KeyModifiers::NONE, 3),
        (b"\x1b[B", KeyCode::Down, KeyModifiers::NONE, 3),
        (b"\x1b[C", KeyCode::Right, KeyModifiers::NONE, 3),
        (b"\x1b[D", KeyCode::Left, KeyModifiers::NONE, 3),
        (b"\x1bOA", KeyCode::Up, KeyModifiers::NONE, 3),
        (b"\x1bOB", KeyCode::Down, KeyModifiers::NONE, 3),
        (b"\x1bOC", KeyCode::Right, KeyModifiers::NONE, 3),
        (b"\x1bOD", KeyCode::Left, KeyModifiers::NONE, 3),
        // Home / End / Insert / Delete / PageUp / PageDown
        (b"\x1b[H", KeyCode::Home, KeyModifiers::NONE, 3),
        (b"\x1b[F", KeyCode::End, KeyModifiers::NONE, 3),
        (b"\x1bOH", KeyCode::Home, KeyModifiers::NONE, 3),
        (b"\x1bOF", KeyCode::End, KeyModifiers::NONE, 3),
        (b"\x1b[1~", KeyCode::Home, KeyModifiers::NONE, 4),
        (b"\x1b[4~", KeyCode::End, KeyModifiers::NONE, 4),
        (b"\x1b[7~", KeyCode::Home, KeyModifiers::NONE, 4),
        (b"\x1b[8~", KeyCode::End, KeyModifiers::NONE, 4),
        (b"\x1b[2~", KeyCode::Insert, KeyModifiers::NONE, 4),
        (b"\x1b[3~", KeyCode::Delete, KeyModifiers::NONE, 4),
        (b"\x1b[5~", KeyCode::PageUp, KeyModifiers::NONE, 4),
        (b"\x1b[6~", KeyCode::PageDown, KeyModifiers::NONE, 4),
        // F1..F12 (SS3 / CSI / Linux console)
        (b"\x1bOP", KeyCode::F(1), KeyModifiers::NONE, 3),
        (b"\x1bOQ", KeyCode::F(2), KeyModifiers::NONE, 3),
        (b"\x1bOR", KeyCode::F(3), KeyModifiers::NONE, 3),
        (b"\x1bOS", KeyCode::F(4), KeyModifiers::NONE, 3),
        (b"\x1b[[A", KeyCode::F(1), KeyModifiers::NONE, 4),
        (b"\x1b[[E", KeyCode::F(5), KeyModifiers::NONE, 4),
        (b"\x1b[15~", KeyCode::F(5), KeyModifiers::NONE, 5),
        (b"\x1b[17~", KeyCode::F(6), KeyModifiers::NONE, 5),
        (b"\x1b[18~", KeyCode::F(7), KeyModifiers::NONE, 5),
        (b"\x1b[19~", KeyCode::F(8), KeyModifiers::NONE, 5),
        (b"\x1b[20~", KeyCode::F(9), KeyModifiers::NONE, 5),
        (b"\x1b[21~", KeyCode::F(10), KeyModifiers::NONE, 5),
        (b"\x1b[23~", KeyCode::F(11), KeyModifiers::NONE, 5),
        (b"\x1b[24~", KeyCode::F(12), KeyModifiers::NONE, 5),
        // 修飾子付き CSI
        (b"\x1b[1;2A", KeyCode::Up, KeyModifiers::SHIFT, 6),
        (b"\x1b[1;3B", KeyCode::Down, KeyModifiers::ALT, 6),
        (b"\x1b[1;5C", KeyCode::Right, KeyModifiers::CONTROL, 6),
        (b"\x1b[1;6D", KeyCode::Left, mod_shift_ctrl, 6),
        (b"\x1b[1;8D", KeyCode::Left, mod_all, 6),
        (b"\x1b[15;5~", KeyCode::F(5), KeyModifiers::CONTROL, 7),
        // Ctrl / Alt / ASCII / UTF-8 マルチバイト
        (b"\x01", KeyCode::Char('a'), KeyModifiers::CONTROL, 1),
        (b"\x03", KeyCode::Char('c'), KeyModifiers::CONTROL, 1),
        (b"\x1a", KeyCode::Char('z'), KeyModifiers::CONTROL, 1),
        (b"\x1bx", KeyCode::Char('x'), KeyModifiers::ALT, 2),
        (b"\x1b\x03", KeyCode::Char('c'), mod_ctrl_alt, 2),
        (
            "あいう".as_bytes(),
            KeyCode::Char('あ'),
            KeyModifiers::NONE,
            3,
        ),
    ];

    let cases_ok = cases.iter().all(|&(raw, code, mods, len)| {
        KeyEvent::parse_ansi_sequence(raw) == Some((KeyEvent::new(code, mods), len))
    });

    let emoji_ok = KeyEvent::parse_ansi_sequence("🦀".as_bytes())
        == Some((KeyEvent::new(KeyCode::Char('🦀'), KeyModifiers::NONE), 4));
    let invalid_ok = KeyEvent::parse_ansi_sequence(b"").is_none()
        && KeyEvent::parse_ansi_sequence(&[0xE3, 0x81]).is_none()
        && KeyEvent::parse_ansi_sequence(b"\x1b[1;").is_none();

    check(
        mod_ok && cases_ok && emoji_ok && invalid_ok,
        "System::KeyEvent::parse_ansi_sequence (全キー種別・修飾子・UTF-8・境界不正拒否)",
    );
}

fn test_read_password_subprocess() {
    let self_exe = Environment::current_exe().expect("実行中バイナリパスの取得失敗");

    // 1. LF 終端パイプ経由での読み取りとプロンプト出力確認
    let mut pw_proc = ProcessStartInfo::new(self_exe.as_str())
        .args(["--dotrs-child-mode", "read-password", "normal"])
        .stdin(Stdio::Piped)
        .stdout(Stdio::Piped)
        .stderr(Stdio::Piped)
        .start()
        .expect("read-password 子プロセスの起動失敗");
    if let Some(mut stdin) = pw_proc.stdin.take() {
        stdin
            .write_all(b"secret-pass-123\n")
            .expect("パスワードパイプ書き込み失敗");
        stdin.flush().expect("パスワードパイプ flush 失敗");
    }
    let pw_out = pw_proc
        .wait_with_output()
        .expect("read-password 子プロセス回収失敗");

    // 2. CRLF 終端パイプ経由での読み取り（末尾 \r 除去確認）
    let mut crlf_proc = ProcessStartInfo::new(self_exe.as_str())
        .args(["--dotrs-child-mode", "read-password", "normal"])
        .stdin(Stdio::Piped)
        .stdout(Stdio::Piped)
        .stderr(Stdio::Piped)
        .start()
        .expect("read-password CRLF 子プロセスの起動失敗");
    if let Some(mut stdin) = crlf_proc.stdin.take() {
        stdin
            .write_all(b"crlf-pass!\r\n")
            .expect("CRLF パイプ書き込み失敗");
        stdin.flush().expect("CRLF パイプ flush 失敗");
    }
    let crlf_out = crlf_proc
        .wait_with_output()
        .expect("read-password CRLF 回収失敗");

    // 3. 空パイプ (EOF) → UnexpectedEof 検証
    let eof_out = ProcessStartInfo::new(self_exe.as_str())
        .args(["--dotrs-child-mode", "read-password", "eof"])
        .stdin(Stdio::Null)
        .output()
        .expect("read-password EOF 子プロセスの起動失敗");

    // 4. 不正 UTF-8 バイト列 → InvalidUtf8 検証
    let mut bad_utf8_proc = ProcessStartInfo::new(self_exe.as_str())
        .args(["--dotrs-child-mode", "read-password", "invalid-utf8"])
        .stdin(Stdio::Piped)
        .stdout(Stdio::Piped)
        .stderr(Stdio::Piped)
        .start()
        .expect("read-password invalid-utf8 子プロセスの起動失敗");
    if let Some(mut stdin) = bad_utf8_proc.stdin.take() {
        stdin
            .write_all(b"\xff\xfe\n")
            .expect("invalid-utf8 パイプ書き込み失敗");
        stdin.flush().expect("invalid-utf8 パイプ flush 失敗");
    }
    let bad_utf8_out = bad_utf8_proc
        .wait_with_output()
        .expect("read-password invalid-utf8 回収失敗");

    check(
        pw_out.success()
            && pw_out.stdout_str() == Ok("PW: \nOK:secret-pass-123")
            && crlf_out.success()
            && crlf_out.stdout_str() == Ok("PW: \nOK:crlf-pass!")
            && eof_out.success()
            && bad_utf8_out.success(),
        "System::Console::read_password (--dotrs-child-mode 専用パイプ検証・EOF/InvalidUtf8)",
    );
}

fn test_stopwatch_timestamps() {
    let freq_ok = Stopwatch::FREQUENCY == 1_000_000_000;
    let t1 = Stopwatch::get_timestamp();
    dotrs_pal::sleep_ms(12);
    let t2 = Stopwatch::get_timestamp();
    let elapsed = Stopwatch::get_elapsed_time(t1);
    let between = Stopwatch::get_elapsed_time_between(t1, t2);
    let same = Stopwatch::get_elapsed_time_between(t2, t2);
    let rev = Stopwatch::get_elapsed_time_between(t2, t1);

    check(
        freq_ok
            && t2 > t1
            && between.total_millis() >= 5
            && elapsed >= between
            && same == TimeSpan::ZERO
            && rev.is_negative(),
        "System::Diagnostics::Stopwatch (FREQUENCY / get_timestamp / get_elapsed_time)",
    );
}

fn test_shutdown_signal() {
    // 親テストプロセスでは trigger() や自プロセスシグナル送信を絶対に呼ばないこと
    let initial_ok = !ShutdownSignal::is_requested()
        && ShutdownSignal::install().is_ok()
        && ShutdownSignal::install().is_ok();
    let neg_err_ok = ShutdownSignal::wait_timeout(TimeSpan::from_millis(-1))
        .err()
        .map(|e| e.kind())
        == Some(IoErrorKind::InvalidInput);
    let timeout_ok = ShutdownSignal::wait_timeout(TimeSpan::ZERO) == Ok(false)
        && ShutdownSignal::wait_timeout(TimeSpan::from_millis(10)) == Ok(false);

    let async_cancel_ok = block_on(async {
        let pre_cts = CancellationTokenSource::new();
        pre_cts.cancel();
        let pre_err = ShutdownSignal::wait_with_token_async(&pre_cts.token())
            .await
            .err()
            .map(|e| e.kind());

        let start = Stopwatch::get_timestamp();
        let cts1 = CancellationTokenSource::new();
        cts1.cancel_after_ms(15);
        let err1 = ShutdownSignal::wait_with_token_async(&cts1.token())
            .await
            .err()
            .map(|e| e.kind());

        let cts2 = CancellationTokenSource::new();
        cts2.cancel_after_ms(15);
        let err2 = ShutdownSignal::wait_with_token_async(&cts2.token())
            .await
            .err()
            .map(|e| e.kind());

        let drop_res = Task::with_timeout_ms(15, ShutdownSignal::wait_async()).await;
        let _ = CancellationToken::none();
        let elapsed_ms = Stopwatch::get_elapsed_time(start).total_millis();

        pre_err == Some(IoErrorKind::OperationCanceled)
            && err1 == Some(IoErrorKind::OperationCanceled)
            && err2 == Some(IoErrorKind::OperationCanceled)
            && drop_res.is_err()
            && elapsed_ms < 2_000
            && !ShutdownSignal::is_requested()
    });

    let self_exe = Environment::current_exe().expect("実行中バイナリパスの取得失敗");
    let trigger_out = ProcessStartInfo::new(self_exe.as_str())
        .args(["--dotrs-child-mode", "shutdown-trigger"])
        .stdin(Stdio::Null)
        .output()
        .expect("shutdown-trigger 子プロセスの起動失敗");
    let trigger_ok = trigger_out.success() && trigger_out.stdout_str() == Ok("SHUTDOWN_TRIGGER_OK");

    let sigterm_ok = if Environment::is_linux() {
        let mut child = ProcessStartInfo::new(self_exe.as_str())
            .args(["--dotrs-child-mode", "shutdown-sigterm"])
            .stdin(Stdio::Null)
            .stdout(Stdio::Piped)
            .stderr(Stdio::Piped)
            .kill_on_parent_exit(true)
            .start()
            .expect("shutdown-sigterm 子プロセスの起動失敗");
        let mut child_out = child.stdout.take().expect("子プロセス stdout 取得失敗");
        let mut ready_buf = [0u8; 6];
        let ready_ok = child_out.read_exact(&mut ready_buf).is_ok() && &ready_buf == b"READY\n";
        let kill_cmd = format!("kill -TERM {}", child.id());
        let kill_status = ProcessStartInfo::new("sh")
            .args(["-c", &kill_cmd])
            .stdin(Stdio::Null)
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .run()
            .expect("SIGTERM 送信コマンドの起動失敗");
        let mut rest = Vec::new();
        let read_rest_ok = child_out.read_to_end(&mut rest).is_ok();
        let exit_status = child.wait().expect("shutdown-sigterm 子プロセス待機失敗");
        ready_ok
            && kill_status.success()
            && read_rest_ok
            && exit_status.success()
            && rest == b"GRACEFUL_SIGTERM_OK"
    } else {
        true
    };

    check(
        initial_ok && neg_err_ok && timeout_ok && async_cancel_ok && trigger_ok && sigterm_ok,
        "System::Diagnostics::ShutdownSignal (べき等登録・非同期キャンセル・trigger・Linux SIGTERM 優雅停止)",
    );
}

struct CapturedEntry {
    level: LogLevel,
    target: String,
    message: String,
    key_values: Vec<(String, String)>,
}

struct MemoryLogger {
    min_level: LogLevel,
    entries: Mutex<Vec<CapturedEntry>>,
}

impl MemoryLogger {
    const fn new(min_level: LogLevel) -> Self {
        Self {
            min_level,
            entries: Mutex::new(Vec::new()),
        }
    }

    fn take_all(&self) -> Vec<CapturedEntry> {
        core::mem::take(&mut *self.entries.lock())
    }
}

impl Logger for MemoryLogger {
    fn is_enabled(&self, level: LogLevel) -> bool {
        level != LogLevel::None && level >= self.min_level
    }

    fn log(&self, record: &LogRecord<'_>) {
        if !self.is_enabled(record.level) {
            return;
        }
        let message = format!("{}", record.message);
        let mut kvs = Vec::with_capacity(record.key_values.len());
        for &(k, v) in record.key_values {
            kvs.push((k.to_string(), v.to_string()));
        }
        self.entries.lock().push(CapturedEntry {
            level: record.level,
            target: record.target.to_string(),
            message,
            key_values: kvs,
        });
    }
}

fn log_via_dyn_trait(logger: &dyn Logger, level: LogLevel, target: &str, text: &str) {
    let kvs = [("req_id", "42"), ("note", "ok item")];
    if logger.is_enabled(level) {
        logger.log(&LogRecord::new(level, target, format_args!("{text}")).with_key_values(&kvs));
    }
}

fn test_logger_infrastructure() {
    // 4 経路の名前空間整列確認 (dotrs / dotrs_core × System::Logging / System::Diagnostics::Logging)
    let _: fn(LogLevel) -> ConsoleLogger = Logging::ConsoleLogger::new;
    let _: fn(LogLevel) -> DiagLogging::ConsoleLogger = DiagLogging::ConsoleLogger::new;
    let _: fn(LogLevel) -> dotrs_core::System::Logging::ConsoleLogger =
        dotrs_core::System::Logging::ConsoleLogger::new;
    let _: fn(LogLevel) -> dotrs_core::System::Diagnostics::Logging::ConsoleLogger =
        dotrs_core::System::Diagnostics::Logging::ConsoleLogger::new;

    let levels_ok = LogLevel::Trace < LogLevel::Debug
        && LogLevel::Debug < LogLevel::Information
        && LogLevel::Information < LogLevel::Warning
        && LogLevel::Warning < LogLevel::Error
        && LogLevel::Error < LogLevel::Critical
        && LogLevel::Critical < LogLevel::None
        && LogLevel::Trace.as_str() == "Trace"
        && LogLevel::Trace.short_label() == "TRC"
        && LogLevel::Debug.short_label() == "DBG"
        && LogLevel::Information.short_label() == "INF"
        && LogLevel::Warning.short_label() == "WRN"
        && LogLevel::Error.short_label() == "ERR"
        && LogLevel::Critical.short_label() == "CRT"
        && LogLevel::None.short_label() == "NON";

    let null_ref: &dyn Logger = &NULL_LOGGER;
    null_ref.log(&LogRecord::new(
        LogLevel::Critical,
        "null",
        format_args!("ignored"),
    ));
    let null_ok = !NULL_LOGGER.is_enabled(LogLevel::Trace)
        && !NULL_LOGGER.is_enabled(LogLevel::Critical)
        && !NULL_LOGGER.is_enabled(LogLevel::None);

    let mem = Arc::new(MemoryLogger::new(LogLevel::Information));
    log_via_dyn_trait(&*mem, LogLevel::Debug, "app.boot", "skip");
    log_via_dyn_trait(&*mem, LogLevel::Information, "app.boot", "started");
    log_via_dyn_trait(&*mem, LogLevel::None, "app.boot", "skip-none");
    let mem_entries = mem.take_all();
    let dyn_ok = mem_entries.len() == 1
        && mem_entries.first().is_some_and(|e| {
            e.level == LogLevel::Information
                && e.target == "app.boot"
                && e.message == "started"
                && e.key_values
                    == [
                        (String::from("req_id"), String::from("42")),
                        (String::from("note"), String::from("ok item")),
                    ]
        });

    let fixed_ts = UtcDateTime::from_ymd_hms_nano(2026, 12, 13, 1, 2, 3, 45_000_000)
        .expect("固定日時の生成失敗");
    let kvs = [("retry", "3"), ("msg", "hello world")];
    let rec_utc = LogRecord::new(
        LogLevel::Warning,
        "http.server",
        format_args!("接続タイムアウト"),
    )
    .with_timestamp(fixed_ts)
    .with_key_values(&kvs);
    let plain_logger = ConsoleLogger::new(LogLevel::Information).with_color(ColorChoice::Never);
    let formatted_utc = plain_logger.format_record(&rec_utc);

    let jst_color_logger = ConsoleLogger::new(LogLevel::Error)
        .with_stderr(true)
        .with_color(ColorChoice::Always)
        .with_jst(true);
    let rec_jst =
        LogRecord::new(LogLevel::Error, "db", format_args!("障害発生")).with_timestamp(fixed_ts);
    let formatted_jst_color = jst_color_logger.format_record(&rec_jst);
    // 非出力レベル呼び出しおよび安全な 1 行出力（"FAIL:" 始まりを避ける）
    jst_color_logger.log(&rec_utc);
    let console_fmt_ok = formatted_utc
        == "2026-12-13T01:02:03.045Z [WRN] [http.server] 接続タイムアウト retry=3 msg=\"hello world\""
        && formatted_jst_color
            == "2026-12-13T10:02:03.045+09:00 [\x1b[31mERR\x1b[0m] [db] 障害発生"
        && plain_logger.is_enabled(LogLevel::Warning)
        && !plain_logger.is_enabled(LogLevel::Debug)
        && !plain_logger.is_enabled(LogLevel::None);

    // グローバルロガー設定・レベルフィルタ・各ヘルパ関数検証
    let g_first = Arc::new(MemoryLogger::new(LogLevel::Trace));
    let g_second = Arc::new(MemoryLogger::new(LogLevel::Debug));
    let try_first_ok =
        Logging::try_set_global_logger(Arc::clone(&g_first) as Arc<dyn Logger>).is_ok();
    let try_second_err =
        Logging::try_set_global_logger(Arc::clone(&g_second) as Arc<dyn Logger>).is_err();
    let sync_level_ok = Logging::max_log_level() == LogLevel::Trace;

    Logging::log_trace("g", format_args!("t1"));
    Logging::set_max_log_level(LogLevel::Warning);
    Logging::log_debug("g", format_args!("d-skip"));
    Logging::log_info("g", format_args!("i-skip"));
    Logging::log_warn("g", format_args!("w1"));
    Logging::log_error("g", format_args!("e1"));
    Logging::log_critical("g", format_args!("c1"));
    Logging::log(LogLevel::None, "g", format_args!("n-skip"));

    let g1_entries = g_first.take_all();
    let global_1_ok = g1_entries.len() == 4
        && g1_entries
            .first()
            .is_some_and(|e| e.level == LogLevel::Trace && e.message == "t1")
        && g1_entries
            .get(1)
            .is_some_and(|e| e.level == LogLevel::Warning && e.message == "w1")
        && g1_entries
            .get(2)
            .is_some_and(|e| e.level == LogLevel::Error && e.message == "e1")
        && g1_entries
            .get(3)
            .is_some_and(|e| e.level == LogLevel::Critical && e.message == "c1");

    DiagLogging::set_global_logger(Arc::clone(&g_second) as Arc<dyn Logger>);
    let replaced_level_ok = Logging::max_log_level() == LogLevel::Debug;
    DiagLogging::log_info("g2", format_args!("info-ok"));
    let _holder = Logging::global_logger();
    let g2_entries = g_second.take_all();
    let global_2_ok = g2_entries.len() == 1
        && g2_entries
            .first()
            .is_some_and(|e| e.level == LogLevel::Information && e.message == "info-ok");

    Logging::set_global_logger(Arc::new(NullLogger));

    check(
        levels_ok
            && null_ok
            && dyn_ok
            && console_fmt_ok
            && try_first_ok
            && try_second_err
            && sync_level_ok
            && global_1_ok
            && replaced_level_ok
            && global_2_ok,
        "System::Logging (LogLevel / &dyn Logger / ConsoleLogger / グローバルロガー・二重名前空間)",
    );
}

pub fn run() {
    test_terminal_pipe_safety();
    test_console_color_and_ansi_controls();
    test_key_event_ansi_parser();
    test_read_password_subprocess();
    test_stopwatch_timestamps();
    test_shutdown_signal();
    test_logger_infrastructure();
}
