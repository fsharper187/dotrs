#![forbid(unsafe_code)]

#[cfg(target_os = "windows")]
mod fat16;
mod link_audit;
#[cfg(target_os = "windows")]
mod none_phase;
#[cfg(target_os = "windows")]
mod setup_qemu;
#[cfg(target_os = "windows")]
mod uefi_phase;

use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

const MAX_LIB_BUILD_DURATION: Duration = Duration::from_secs(5);
const SUITE_WARN_DURATION: Duration = Duration::from_secs(10);
const LIB_PACKAGES: &[&str] = &[
    "dotrs-math",
    "dotrs-pal",
    "dotrs-async",
    "dotrs-core",
    "dotrs-crypto",
    "dotrs-pqc",
    "dotrs-rsa",
    "dotrs-toml",
    "dotrs-yaml",
    "dotrs-xml",
    "dotrs-compression",
    "dotrs-net",
    "dotrs",
];
const TEST_ARG_0: &str = "--mode=test";
const TEST_ARG_1: &str = "日本語引数 空白入り";
const TEST_ARGS: [&str; 2] = [TEST_ARG_0, TEST_ARG_1];
const RUNNER_ENV_KEY: &str = "DOTRS_RUNNER_ENV";
const RUNNER_ENV_VAL: &str = "from_runner_OK";
const STDIN_PAYLOAD: &[u8] =
    "1行目:標準入力テスト\r\n2行目:非同期読み取り\n3行目:Readトレイト経由".as_bytes();

struct BuildMetrics {
    lib_elapsed: Duration,
    suite_elapsed: Duration,
    pass_count: usize,
}

fn local_suite_binary_path(bin_name: &str) -> PathBuf {
    let base = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => PathBuf::from("target"),
    };
    base.join("debug").join(bin_name)
}

fn measure_build_step(
    label: &str,
    phase: &str,
    cmd: &mut Command,
    hard_limit: Option<Duration>,
    warn_limit: Option<Duration>,
) -> Result<Duration, String> {
    let start = Instant::now();
    let status = cmd
        .status()
        .map_err(|e| format!("[{label}] ({phase}) cargo build の起動に失敗しました: {e}"))?;
    let elapsed = start.elapsed();

    if !status.success() {
        return Err(format!(
            "[{label}] ({phase}) ビルドに失敗しました (code: {:?})",
            status.code()
        ));
    }

    match (hard_limit, warn_limit) {
        (Some(limit), _) => {
            println!(
                "[{phase}] ビルド完了: {:.3} 秒 (許容上限: {:.1} 秒)",
                elapsed.as_secs_f64(),
                limit.as_secs_f64()
            );
        }
        (None, Some(warn)) => {
            println!(
                "[{phase}] ビルド完了: {:.3} 秒 (参考上限: {:.1} 秒)",
                elapsed.as_secs_f64(),
                warn.as_secs_f64()
            );
        }
        (None, None) => {
            println!("[{phase}] ビルド完了: {:.3} 秒", elapsed.as_secs_f64());
        }
    }

    if let Some(limit) = hard_limit
        && elapsed > limit
    {
        return Err(format!(
            "[{label}] ({phase}) ビルド時間が許容上限 ({:.1}秒) を超過しました: {:.3}秒（初回コールドキャッシュの場合は再実行して通常イテレーション時間を確認してください）",
            limit.as_secs_f64(),
            elapsed.as_secs_f64()
        ));
    }

    if let Some(warn) = warn_limit
        && elapsed > warn
    {
        println!(
            "WARN: [{label}] ({phase}) テストスイートのビルドが参考上限 ({:.1}秒) を超過しました: {:.3}秒",
            warn.as_secs_f64(),
            elapsed.as_secs_f64()
        );
    }

    Ok(elapsed)
}

fn measure_local_build(label: &str) -> Result<(Duration, Duration), String> {
    println!("--- [{label}] Phase 1/2: ライブラリ本体 (.rlib) ビルド計測 ---");
    let mut lib_cmd = Command::new("cargo");
    lib_cmd.args(["build", "--lib"]);
    for pkg in LIB_PACKAGES {
        lib_cmd.args(["-p", pkg]);
    }
    let lib_elapsed = measure_build_step(
        label,
        "Phase 1: lib",
        &mut lib_cmd,
        Some(MAX_LIB_BUILD_DURATION),
        None,
    )?;

    println!("--- [{label}] Phase 2/2: テストスイート (dotrs-test-suite) ビルド計測 ---");
    let mut suite_cmd = Command::new("cargo");
    suite_cmd.args([
        "build",
        "--bin",
        "dotrs-test-suite",
        "-p",
        "dotrs-test-suite",
    ]);
    let suite_elapsed = measure_build_step(
        label,
        "Phase 2: suite",
        &mut suite_cmd,
        None,
        Some(SUITE_WARN_DURATION),
    )?;

    Ok((lib_elapsed, suite_elapsed))
}

fn execute_and_verify_suite(label: &str, cmd: &mut Command) -> Result<usize, String> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("[{label}] テストバイナリの起動に失敗しました: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(STDIN_PAYLOAD)
            && e.kind() != ErrorKind::BrokenPipe
        {
            return Err(format!("[{label}] 標準入力への書き込みに失敗しました: {e}"));
        }
        if let Err(e) = stdin.flush()
            && e.kind() != ErrorKind::BrokenPipe
        {
            return Err(format!("[{label}] 標準入力のフラッシュに失敗しました: {e}"));
        }
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("[{label}] テストバイナリの完了待機に失敗しました: {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    print!("{stdout}");

    if !output.status.success() {
        return Err(format!(
            "[{label}] テストバイナリが異常終了しました (code: {:?})\nstderr: {stderr}",
            output.status.code()
        ));
    }
    if stdout.lines().any(|line| line.starts_with("FAIL:")) {
        return Err(format!("[{label}] 失敗したテスト項目が検出されました"));
    }
    if !stdout.contains("PASS: System::Console::write_line") {
        return Err(format!(
            "[{label}] 期待されるコンソール出力が得られませんでした"
        ));
    }
    if !stdout
        .contains("PASS: System::Console::read_line / read_line_async / Stdin (標準入力読み取り)")
    {
        return Err(format!(
            "[{label}] 標準入力・環境変数・引数連携の PASS 出力が得られませんでした"
        ));
    }
    if !stderr.contains("[STDERR_CHECK:エラー出力テストOK]")
        || !stderr.contains("[STDERR_STREAM_OK]")
    {
        return Err(format!(
            "[{label}] 期待される標準エラー出力が得られませんでした: {stderr}"
        ));
    }

    let pass_count = stdout
        .lines()
        .filter(|line| line.starts_with("PASS:"))
        .count();
    Ok(pass_count)
}

#[cfg(target_os = "windows")]
mod host {
    use super::{
        BuildMetrics, LIB_PACKAGES, MAX_LIB_BUILD_DURATION, RUNNER_ENV_KEY, RUNNER_ENV_VAL,
        SUITE_WARN_DURATION, TEST_ARG_0, TEST_ARG_1, TEST_ARGS, execute_and_verify_suite,
        link_audit, local_suite_binary_path, measure_build_step, measure_local_build,
    };
    use std::process::{Command, Stdio};

    const DEFAULT_DEBIAN_DISTRO: &str = "dotrs-debian";
    const DEFAULT_ALPINE_DISTRO: &str = "dotrs-alpine";
    const DEFAULT_WSL_TARGET_DIR: &str = "/home/dotrs/.cache/dotrs-target";

    struct WslEnvConfig {
        has_env_file: bool,
        wsl_workspace_dir: String,
        primary_distro: String,
        musl_distro: String,
        debian_target_dir: String,
        alpine_target_dir: String,
    }

    fn windows_path_to_wsl(win_path: &str) -> String {
        let clean = win_path.strip_prefix(r"\\?\").unwrap_or(win_path);
        let mut chars = clean.chars();
        if let (Some(drive), Some(':')) = (chars.next(), chars.next())
            && drive.is_ascii_alphabetic()
        {
            let rest = chars
                .as_str()
                .trim_start_matches(['\\', '/'])
                .replace('\\', "/");
            let lower = drive.to_ascii_lowercase();
            if rest.is_empty() {
                return format!("/mnt/{lower}");
            }
            return format!("/mnt/{lower}/{rest}");
        }
        clean.replace('\\', "/")
    }

    fn skip_ws(bytes: &[u8], mut idx: usize) -> usize {
        while let Some(&b) = bytes.get(idx) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                idx += 1;
            } else {
                break;
            }
        }
        idx
    }

    fn parse_json_string(src: &str, start_quote: usize) -> Option<(String, usize)> {
        let rest = src.get(start_quote..)?;
        let mut chars = rest.char_indices();
        if chars.next()?.1 != '"' {
            return None;
        }
        let mut out = String::new();
        while let Some((off, ch)) = chars.next() {
            match ch {
                '"' => return Some((out, start_quote + off + 1)),
                '\\' => {
                    let (_, esc) = chars.next()?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                }
                c => out.push(c),
            }
        }
        None
    }

    fn find_field_value_start(obj: &str, key: &str) -> Option<usize> {
        let bytes = obj.as_bytes();
        let mut idx = skip_ws(bytes, 0);
        if bytes.get(idx) != Some(&b'{') {
            return None;
        }
        idx += 1;
        let mut depth: usize = 1;
        let mut expect_key = true;

        while let Some(&b) = bytes.get(idx) {
            if depth == 1 && expect_key {
                idx = skip_ws(bytes, idx);
                match bytes.get(idx) {
                    Some(&b'}') => return None,
                    Some(&b'"') => {
                        let (parsed_key, after_key) = parse_json_string(obj, idx)?;
                        let colon = skip_ws(bytes, after_key);
                        if bytes.get(colon) != Some(&b':') {
                            return None;
                        }
                        let val_start = skip_ws(bytes, colon + 1);
                        if parsed_key == key {
                            return Some(val_start);
                        }
                        idx = val_start;
                        expect_key = false;
                        continue;
                    }
                    _ => return None,
                }
            }

            match b {
                b'"' => {
                    let (_, after_str) = parse_json_string(obj, idx)?;
                    idx = after_str;
                }
                b'{' | b'[' => {
                    depth += 1;
                    idx += 1;
                }
                b'}' | b']' => {
                    depth -= 1;
                    idx += 1;
                    if depth == 0 {
                        return None;
                    }
                }
                b',' if depth == 1 => {
                    expect_key = true;
                    idx += 1;
                }
                _ => {
                    idx += 1;
                }
            }
        }
        None
    }

    fn extract_object_slice<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
        let start = find_field_value_start(obj, key)?;
        let bytes = obj.as_bytes();
        if bytes.get(start) != Some(&b'{') {
            return None;
        }
        let mut idx = start + 1;
        let mut depth: usize = 1;
        while let Some(&b) = bytes.get(idx) {
            match b {
                b'"' => {
                    let (_, after_str) = parse_json_string(obj, idx)?;
                    idx = after_str;
                }
                b'{' => {
                    depth += 1;
                    idx += 1;
                }
                b'}' => {
                    depth -= 1;
                    idx += 1;
                    if depth == 0 {
                        return obj.get(start..idx);
                    }
                }
                _ => idx += 1,
            }
        }
        None
    }

    fn extract_string_field(obj: &str, key: &str) -> Option<String> {
        let start = find_field_value_start(obj, key)?;
        parse_json_string(obj, start).map(|(val, _)| val)
    }

    fn load_wsl_config() -> Result<WslEnvConfig, String> {
        let default_ws = std::env::current_dir()
            .map(|p| windows_path_to_wsl(&p.to_string_lossy()))
            .map_err(|e| format!("カレントディレクトリの取得に失敗しました: {e}"))?;

        let mut cfg = WslEnvConfig {
            has_env_file: false,
            wsl_workspace_dir: default_ws,
            primary_distro: String::from(DEFAULT_DEBIAN_DISTRO),
            musl_distro: String::from(DEFAULT_ALPINE_DISTRO),
            debian_target_dir: String::from(DEFAULT_WSL_TARGET_DIR),
            alpine_target_dir: String::from(DEFAULT_WSL_TARGET_DIR),
        };

        if let Ok(raw) = std::fs::read_to_string("target/wsl-env.json") {
            cfg.has_env_file = true;
            if let Some(ws) = extract_string_field(&raw, "wsl_workspace_dir")
                && !ws.is_empty()
            {
                cfg.wsl_workspace_dir = ws;
            }
            if let Some(p) = extract_string_field(&raw, "primary_distro")
                && !p.is_empty()
            {
                cfg.primary_distro = p;
            }
            if let Some(m) = extract_string_field(&raw, "musl_distro")
                && !m.is_empty()
            {
                cfg.musl_distro = m;
            }
            if let Some(envs) = extract_object_slice(&raw, "environments") {
                if let Some(deb) = extract_object_slice(envs, &cfg.primary_distro)
                    && let Some(dir) = extract_string_field(deb, "target_dir")
                    && !dir.is_empty()
                {
                    cfg.debian_target_dir = dir;
                }
                if let Some(alp) = extract_object_slice(envs, &cfg.musl_distro)
                    && let Some(dir) = extract_string_field(alp, "target_dir")
                    && !dir.is_empty()
                {
                    cfg.alpine_target_dir = dir;
                }
            }
        } else {
            println!(
                "INFO: target/wsl-env.json が未生成のため既定の WSL 構成値を使用します（未構築の場合は `cargo setup-wsl` を実行してください）。"
            );
        }

        Ok(cfg)
    }

    fn shell_single_quote(s: &str) -> String {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }

    fn lib_package_flags() -> String {
        let mut args = String::from("--lib");
        for pkg in LIB_PACKAGES {
            args.push_str(" -p ");
            args.push_str(pkg);
        }
        args
    }

    fn wsl_cargo_build_script(workspace_dir: &str, target_dir: &str, cargo_args: &str) -> String {
        format!(
            "export PATH=\"$HOME/.cargo/bin:/usr/local/bin:$PATH\" && cd {} && CARGO_TARGET_DIR={} cargo build {}",
            shell_single_quote(workspace_dir),
            shell_single_quote(target_dir),
            cargo_args
        )
    }

    fn run_wsl_stage(
        distro: &str,
        stage_title: &str,
        label: &str,
        workspace_dir: &str,
        target_dir: &str,
        has_env_file: bool,
    ) -> Result<BuildMetrics, String> {
        println!("\n=== {stage_title} ===");

        // WSL VM のコールド起動遅延をビルド計測から除外するための事前ウォームアップ
        let warmup = Command::new("wsl.exe")
            .env("WSL_UTF8", "1")
            .args(["-d", distro, "--", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();
        match warmup {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let err_detail = String::from_utf8_lossy(&out.stderr);
                if !has_env_file {
                    return Err(format!(
                        "target/wsl-env.json が未生成であり、WSL 環境 '{distro}' を起動できませんでした。先に `cargo setup-wsl` を実行して Linux 検証環境を構築してください。\n{err_detail}"
                    ));
                }
                return Err(format!(
                    "WSL 環境 '{distro}' の起動に失敗しました。`cargo setup-wsl --check` または `cargo setup-wsl` を実行して環境を確認してください。\n{err_detail}"
                ));
            }
            Err(e) => {
                if !has_env_file {
                    return Err(format!(
                        "target/wsl-env.json が未生成であり、WSL 環境 '{distro}' を起動できませんでした ({e})。先に `cargo setup-wsl` を実行してください。"
                    ));
                }
                return Err(format!("wsl.exe による '{distro}' 起動に失敗しました: {e}"));
            }
        }

        println!("--- [{label}] Phase 1/2: ライブラリ本体 (.rlib) ビルド計測 ---");
        let lib_script = wsl_cargo_build_script(workspace_dir, target_dir, &lib_package_flags());
        let mut lib_cmd = Command::new("wsl.exe");
        lib_cmd
            .env("WSL_UTF8", "1")
            .args(["-d", distro, "--", "sh", "-lc", &lib_script]);
        let lib_elapsed = measure_build_step(
            label,
            "Phase 1: lib",
            &mut lib_cmd,
            Some(MAX_LIB_BUILD_DURATION),
            None,
        )?;

        println!("--- [{label}] Phase 2/2: テストスイート (dotrs-test-suite) ビルド計測 ---");
        let suite_script = wsl_cargo_build_script(
            workspace_dir,
            target_dir,
            "--bin dotrs-test-suite -p dotrs-test-suite",
        );
        let mut suite_cmd = Command::new("wsl.exe");
        suite_cmd
            .env("WSL_UTF8", "1")
            .args(["-d", distro, "--", "sh", "-lc", &suite_script]);
        let suite_elapsed = measure_build_step(
            label,
            "Phase 2: suite",
            &mut suite_cmd,
            None,
            Some(SUITE_WARN_DURATION),
        )?;

        let suite_bin = format!(
            "{}/debug/dotrs-test-suite",
            target_dir.trim_end_matches('/')
        );
        let run_script = format!(
            "{}={} exec {} {} {}",
            RUNNER_ENV_KEY,
            shell_single_quote(RUNNER_ENV_VAL),
            shell_single_quote(&suite_bin),
            shell_single_quote(TEST_ARG_0),
            shell_single_quote(TEST_ARG_1)
        );
        let mut run_cmd = Command::new("wsl.exe");
        run_cmd
            .env("WSL_UTF8", "1")
            .args(["-d", distro, "--", "sh", "-lc", &run_script]);
        let pass_count = execute_and_verify_suite(label, &mut run_cmd)?;
        link_audit::audit_wsl_cdylibs(distro, label, workspace_dir, target_dir)?;

        Ok(BuildMetrics {
            lib_elapsed,
            suite_elapsed,
            pass_count,
        })
    }

    pub fn run_all() -> Result<(), String> {
        let ws_root = std::env::current_dir()
            .map_err(|e| format!("カレントディレクトリの取得に失敗しました: {e}"))?;

        let args: Vec<String> = std::env::args().skip(1).collect();
        if let Some(first) = args.first() {
            match first.as_str() {
                "--setup-qemu" => return super::setup_qemu::run_setup_qemu(),
                "--phase-d" => {
                    let _ = super::uefi_phase::run_phase_d(&ws_root)?;
                    return Ok(());
                }
                "--phase-e" => {
                    let _ = super::none_phase::run_phase_e(&ws_root)?;
                    return Ok(());
                }
                other => {
                    return Err(format!(
                        "未知の引数です: {other} (利用可能: --setup-qemu / --phase-d / --phase-e)"
                    ));
                }
            }
        }

        let cfg = load_wsl_config()?;

        println!("=== [Phase A / 1/5] Windows (x86_64-pc-windows-msvc) ビルド＆実機テスト ===");
        let (win_lib, win_suite) = measure_local_build("Windows MSVC")?;

        let mut win_run_cmd = Command::new(local_suite_binary_path("dotrs-test-suite.exe"));
        win_run_cmd
            .args(TEST_ARGS)
            .env(RUNNER_ENV_KEY, RUNNER_ENV_VAL);
        let win_pass = execute_and_verify_suite("Windows MSVC", &mut win_run_cmd)?;
        link_audit::audit_windows_cdylibs(&ws_root)?;
        let win_metrics = BuildMetrics {
            lib_elapsed: win_lib,
            suite_elapsed: win_suite,
            pass_count: win_pass,
        };

        let deb_label = format!("WSL Debian glibc ({})", cfg.primary_distro);
        let deb_metrics = run_wsl_stage(
            &cfg.primary_distro,
            &format!("[Phase B / 2/5] {deb_label} ビルド＆実機テスト"),
            &deb_label,
            &cfg.wsl_workspace_dir,
            &cfg.debian_target_dir,
            cfg.has_env_file,
        )?;

        let alp_label = format!("WSL Alpine musl ({})", cfg.musl_distro);
        let alp_metrics = run_wsl_stage(
            &cfg.musl_distro,
            &format!("[Phase C / 3/5] {alp_label} ビルド＆実機テスト"),
            &alp_label,
            &cfg.wsl_workspace_dir,
            &cfg.alpine_target_dir,
            cfg.has_env_file,
        )?;

        let uefi_metrics = super::uefi_phase::run_phase_d(&ws_root)?;
        let none_metrics = super::none_phase::run_phase_e(&ws_root)?;

        println!(
            "\n=== 全 5 フェーズ検証サマリー (ホスト 3 環境ライブラリ上限: {:.1} 秒) ===",
            MAX_LIB_BUILD_DURATION.as_secs_f64()
        );
        println!(
            "  [PASS] Phase A {:<30} ({:>4} 件) : lib {:.3} 秒 | suite {:.3} 秒 | 非リンク監査 PASS",
            "Windows (x86_64-pc-windows-msvc)",
            win_metrics.pass_count,
            win_metrics.lib_elapsed.as_secs_f64(),
            win_metrics.suite_elapsed.as_secs_f64()
        );
        println!(
            "  [PASS] Phase B {:<30} ({:>4} 件) : lib {:.3} 秒 | suite {:.3} 秒 | 非リンク監査 PASS",
            deb_label,
            deb_metrics.pass_count,
            deb_metrics.lib_elapsed.as_secs_f64(),
            deb_metrics.suite_elapsed.as_secs_f64()
        );
        println!(
            "  [PASS] Phase C {:<30} ({:>4} 件) : lib {:.3} 秒 | suite {:.3} 秒 | 非リンク監査 PASS",
            alp_label,
            alp_metrics.pass_count,
            alp_metrics.lib_elapsed.as_secs_f64(),
            alp_metrics.suite_elapsed.as_secs_f64()
        );
        println!(
            "  [PASS] Phase D {:<30} ({:>4} 件) : min {:.3}s | off {:.3}s | full {:.3}s | qemu {:.3}s | DLL import {} 件",
            "UEFI (x86_64-unknown-uefi)",
            uefi_metrics.e2e_pass_count,
            uefi_metrics.minimal_elapsed.as_secs_f64(),
            uefi_metrics.offline_elapsed.as_secs_f64(),
            uefi_metrics.default_elapsed.as_secs_f64(),
            uefi_metrics.qemu_elapsed.as_secs_f64(),
            uefi_metrics.dll_imports
        );
        println!(
            "  [PASS] Phase E {:<30}          : min {:.3}s | off {:.3}s | full {:.3}s | link {:.3}s | NEEDED {} 件 | SIMD {} 件",
            "none (x86_64-unknown-none)",
            none_metrics.minimal_elapsed.as_secs_f64(),
            none_metrics.offline_elapsed.as_secs_f64(),
            none_metrics.default_elapsed.as_secs_f64(),
            none_metrics.link_elapsed.as_secs_f64(),
            none_metrics.needed_libs,
            none_metrics.simd_hits
        );
        println!(
            "\n全 5 フェーズ（Phase A〜E）のビルド・実機テスト・機械監査が正常に完了しました！"
        );
        Ok(())
    }
}

#[cfg(not(target_os = "windows"))]
mod host {
    use super::{
        MAX_LIB_BUILD_DURATION, RUNNER_ENV_KEY, RUNNER_ENV_VAL, TEST_ARGS,
        execute_and_verify_suite, link_audit, local_suite_binary_path, measure_local_build,
    };
    use std::process::Command;

    pub fn run_all() -> Result<(), String> {
        let ws_root = std::env::current_dir()
            .map_err(|e| format!("カレントディレクトリの取得に失敗しました: {e}"))?;
        println!("=== [1/2] Linux 2段階ビルド＆所要時間計測 ===");
        let (lib_elapsed, suite_elapsed) = measure_local_build("Linux")?;

        println!("\n=== [2/2] Linux 実機バイナリ (#![no_std]) テスト実行 ===");
        let mut run_cmd = Command::new(local_suite_binary_path("dotrs-test-suite"));
        run_cmd.args(TEST_ARGS).env(RUNNER_ENV_KEY, RUNNER_ENV_VAL);
        let pass_count = execute_and_verify_suite("Linux", &mut run_cmd)?;
        link_audit::audit_linux_native_cdylibs(&ws_root)?;

        println!(
            "\nすべての Linux 検証が正常に完了しました！（{pass_count} 件 PASS | lib: {:.3} 秒 / 上限 {:.1} 秒 | suite: {:.3} 秒 | 非リンク監査 PASS）",
            lib_elapsed.as_secs_f64(),
            MAX_LIB_BUILD_DURATION.as_secs_f64(),
            suite_elapsed.as_secs_f64()
        );
        Ok(())
    }
}

fn main() -> ExitCode {
    match host::run_all() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            ExitCode::FAILURE
        }
    }
}
