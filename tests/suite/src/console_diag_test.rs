use alloc::string::String;
use dotrs::System::Diagnostics::{ProcessStartInfo, Stdio};
use dotrs::System::IO::{IoErrorKind, IoResult, Write};
use dotrs::System::{
    Console, ConsoleColor, Environment, KeyCode, KeyEvent, KeyModifiers, RawModeGuard,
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
            && Console::enable_raw_mode().err().map(|e| e.kind())
                == Some(IoErrorKind::InvalidInput)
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
        ("あいう".as_bytes(), KeyCode::Char('あ'), KeyModifiers::NONE, 3),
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

pub fn run() {
    test_terminal_pipe_safety();
    test_console_color_and_ansi_controls();
    test_key_event_ansi_parser();
    test_read_password_subprocess();
}
