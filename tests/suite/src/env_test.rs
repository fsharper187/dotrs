use alloc::format;
use alloc::string::String;
use dotrs_core::System::IO::{Directory, File, IoErrorKind, MAIN_SEPARATOR, Path, Read, Write};
use dotrs_core::System::{Console, Environment, TimeSpan};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

pub fn run() {
    // 1. コマンドライン引数解析と実引数検証
    let parsed = Environment::parse_args(
        "\"C:\\Program Files\\dotrs\\app.exe\" --flag \"日本語 引数\" \"a\\\"b\" \"C:\\dir\\\\\"",
    );
    let parse_ok = parsed.len() == 5
        && parsed[0] == "C:\\Program Files\\dotrs\\app.exe"
        && parsed[1] == "--flag"
        && parsed[2] == "日本語 引数"
        && parsed[3] == "a\"b"
        && parsed[4] == "C:\\dir\\";

    let actual_args = Environment::args();
    let runner_mode = Environment::get_var("DOTRS_RUNNER_ENV").as_deref() == Some("from_runner_OK");
    let args_ok = !Environment::command_line().is_empty()
        && !actual_args.is_empty()
        && (!runner_mode
            || (actual_args.len() == 3
                && actual_args[1] == "--mode=test"
                && actual_args[2] == "日本語引数 空白入り"));
    check(
        parse_ok && args_ok,
        "System::Environment::args / parse_args (コマンドライン引数解析)",
    );

    // 2. 環境変数の設定・取得（空文字含む）・一覧・削除・バリデーション検証
    let var_key = "DOTRS_STEP3D_VAR";
    let set_ok = Environment::set_var(var_key, "環境変数テスト_OK").is_ok();
    let got_val = Environment::get_var(var_key);
    let in_list = Environment::vars()
        .iter()
        .any(|(k, v)| k == var_key && v == "環境変数テスト_OK");

    let empty_ok = Environment::set_var(var_key, "").is_ok()
        && Environment::get_var(var_key).as_deref() == Some("");

    let rem_ok =
        Environment::remove_var(var_key).is_ok() && Environment::get_var(var_key).is_none();
    let invalid_err = Environment::set_var("BAD=KEY", "x").err().map(|e| e.kind());
    check(
        set_ok
            && got_val.as_deref() == Some("環境変数テスト_OK")
            && in_list
            && empty_ok
            && rem_ok
            && invalid_err == Some(IoErrorKind::InvalidInput),
        "System::Environment::get_var / set_var / remove_var / vars (環境変数操作)",
    );

    // 3. カレントディレクトリ変更・復元とシステム情報検証
    let orig_dir = Environment::current_dir().expect("カレントディレクトリの取得失敗");
    let temp_dir = Path::temp_dir()
        .expect("一時ディレクトリの取得失敗")
        .join(format!("dotrs_env_test_{}", dotrs_pal::now_micros()));
    let _ = Directory::create_all(&temp_dir);

    let cd_ok = Environment::set_current_dir(&temp_dir).is_ok();
    let marker_ok = File::write_all_text("cwd_marker.txt", "CWD_OK").is_ok()
        && File::exists(temp_dir.join("cwd_marker.txt"));
    let _ = File::delete(temp_dir.join("cwd_marker.txt"));

    let restore_ok = Environment::set_current_dir(&orig_dir).is_ok()
        && Environment::current_dir().as_ref() == Ok(&orig_dir);
    let _ = Directory::delete(&temp_dir);
    let missing_cd = Environment::set_current_dir(&temp_dir)
        .err()
        .map(|e| e.kind());

    let exe_ok = Environment::current_exe()
        .map(|p| File::exists(&p))
        .unwrap_or(false);
    let expected_new_line = if MAIN_SEPARATOR == '\\' { "\r\n" } else { "\n" };
    let new_line_ok = Environment::new_line() == Environment::NEW_LINE
        && matches!(Environment::NEW_LINE, "\r\n" | "\n")
        && Environment::NEW_LINE == expected_new_line;
    let sys_ok = Environment::process_id() > 0
        && Environment::processor_count() >= 1
        && Environment::machine_name()
            .map(|n| !n.is_empty())
            .unwrap_or(false)
        && new_line_ok;

    check(
        cd_ok && marker_ok && restore_ok && missing_cd == Some(IoErrorKind::NotFound),
        "System::Environment::current_dir / set_current_dir (カレントディレクトリ操作)",
    );
    check(
        exe_ok && sys_ok,
        "System::Environment (current_exe / process_id / processor_count / machine_name)",
    );

    // 4. Console 標準エラー出力・ストリーム Write・標準入力 ReadLine（同期＆非同期）検証
    Console::write_error("[STDERR_CHECK:");
    Console::write_error_line("エラー出力テストOK]");
    let mut stderr_stream = Console::stderr();
    let stderr_write_ok = stderr_stream.write_all(b"[STDERR_STREAM_OK]\r\n").is_ok()
        && Console::flush_error().is_ok()
        && Console::flush().is_ok();
    check(
        stderr_write_ok,
        "System::Console::write_error_line / Stderr (標準エラー出力)",
    );

    if runner_mode {
        let line1 = Console::read_line().expect("1行目の読み取り失敗");
        let line2 = dotrs_async::block_on(async {
            Console::read_line_async()
                .await
                .expect("2行目の非同期読み取り失敗")
        });
        let mut rest = String::new();
        let read_rest_ok = Console::stdin().read_to_string(&mut rest).is_ok();
        let eof_none = Console::read_line().expect("EOF判定失敗").is_none();

        check(
            line1.as_deref() == Some("1行目:標準入力テスト")
                && line2.as_deref() == Some("2行目:非同期読み取り")
                && read_rest_ok
                && rest == "3行目:Readトレイト経由"
                && eof_none,
            "System::Console::read_line / read_line_async / Stdin (標準入力読み取り)",
        );
    }

    // 5. Environment 拡充（OS・アーキテクチャ・特権・uptime・標準ディレクトリ・expand_vars）検証
    let _priv_flag = Environment::is_privileged_process();
    let env_info_ok = matches!(Environment::os_name(), "windows" | "linux")
        && (Environment::is_windows() ^ Environment::is_linux())
        && !Environment::arch_name().is_empty()
        && Environment::tick_count64() > 0
        && Environment::uptime() > TimeSpan::ZERO;

    let dirs_ok = Environment::home_dir().is_some()
        && Environment::config_dir().is_some()
        && Environment::data_dir().is_some()
        && Environment::cache_dir().is_some();

    let _ = Environment::set_var("DOTRS_STEP805_VAR", "val805");
    let _ = Environment::remove_var("DOTRS_STEP805_MISSING");
    let expand_ok = Environment::expand_vars("%DOTRS_STEP805_VAR%") == "val805"
        && Environment::expand_vars("${DOTRS_STEP805_VAR}") == "val805"
        && Environment::expand_vars("$DOTRS_STEP805_VAR/sub") == "val805/sub"
        && Environment::expand_vars("${DOTRS_STEP805_MISSING:-fallback}") == "fallback"
        && Environment::expand_vars("${DOTRS_STEP805_MISSING}") == "${DOTRS_STEP805_MISSING}"
        && Environment::expand_vars("%DOTRS_STEP805_MISSING%") == "%DOTRS_STEP805_MISSING%"
        && Environment::expand_vars("$100 and 50% off %DOTRS_STEP805_VAR%")
            == "$100 and 50% off val805";
    let _ = Environment::remove_var("DOTRS_STEP805_VAR");

    check(
        env_info_ok && dirs_ok && expand_ok,
        "System::Environment 拡充 (OS/Arch/Uptime/標準ディレクトリ/expand_vars)",
    );
}
