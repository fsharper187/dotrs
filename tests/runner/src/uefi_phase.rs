use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::fat16;
use crate::setup_qemu;

const TARGET_UEFI: &str = "x86_64-unknown-uefi";
const QEMU_TIMEOUT: Duration = Duration::from_secs(30);
const HELLO_TXT: &[u8] = b"DOTRS-UEFI-FAT16-OK";
const SUB_DATA_TXT: &[u8] = b"SUBDIR-FILE-CONTENT-12345";

pub struct UefiMetrics {
    pub minimal_elapsed: Duration,
    pub offline_elapsed: Duration,
    pub default_elapsed: Duration,
    pub e2e_pass_count: usize,
    pub dll_imports: usize,
    pub qemu_elapsed: Duration,
}

struct TempFileGuard(PathBuf);

impl TempFileGuard {
    fn new(prefix: &str, ext: &str) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{nanos}.{ext}"));
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn build_dotrs_profile(
    ws_root: &Path,
    label: &str,
    extra_args: &[&str],
) -> Result<Duration, String> {
    let target_dir = ws_root.join("target").join("uefi-check");
    let mut cmd = Command::new("cargo");
    cmd.current_dir(ws_root)
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("RUSTFLAGS", "-D warnings")
        .args(["build", "--lib", "-p", "dotrs", "--target", TARGET_UEFI]);
    for arg in extra_args {
        cmd.arg(arg);
    }
    let start = Instant::now();
    let out = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("[Phase D / {label}] cargo build 起動に失敗しました: {e}"))?;
    let elapsed = start.elapsed();
    if !out.status.success() {
        return Err(format!(
            "[Phase D / {label}] ビルド失敗:\n{}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    println!(
        "  [PASS] dotrs ({label}) x86_64-unknown-uefi ビルド完了: {:.3} 秒 (-D warnings 警告ゼロ)",
        elapsed.as_secs_f64()
    );
    Ok(elapsed)
}

fn build_uefi_e2e(ws_root: &Path) -> Result<(PathBuf, Duration), String> {
    let manifest = ws_root.join("tests").join("uefi-e2e").join("Cargo.toml");
    let target_dir = ws_root.join("target").join("uefi-e2e");
    let start = Instant::now();
    let out = Command::new("cargo")
        .current_dir(ws_root)
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("RUSTFLAGS", "-D warnings")
        .args([
            "build",
            "--manifest-path",
            &manifest.to_string_lossy(),
            "--release",
            "--target",
            TARGET_UEFI,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("[Phase D / uefi-e2e] cargo build 起動に失敗しました: {e}"))?;
    let elapsed = start.elapsed();
    if !out.status.success() {
        return Err(format!(
            "[Phase D / uefi-e2e] ビルド失敗:\n{}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let efi_path = target_dir
        .join(TARGET_UEFI)
        .join("release")
        .join("dotrs-uefi-e2e.efi");
    if !efi_path.is_file() {
        return Err(format!(
            "[Phase D / uefi-e2e] 生成 .efi が見つかりません: {}",
            efi_path.display()
        ));
    }
    println!(
        "  [PASS] dotrs-uefi-e2e.efi ビルド完了: {:.3} 秒",
        elapsed.as_secs_f64()
    );
    Ok((efi_path, elapsed))
}

fn parse_coff_imports(output: &str) -> Vec<String> {
    let mut libs: Vec<String> = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        let extracted = line
            .strip_prefix("Name:")
            .or_else(|| line.strip_prefix("DLL Name:"))
            .map(str::trim);
        if let Some(name) = extracted
            && !name.is_empty()
            && !libs
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(name))
        {
            libs.push(String::from(name));
        }
    }
    libs
}

fn audit_efi_imports(llvm_readobj: &Path, efi_path: &Path) -> Result<usize, String> {
    let out = Command::new(llvm_readobj)
        .args(["--coff-imports", &efi_path.to_string_lossy()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("[Phase D] llvm-readobj 起動に失敗しました: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "[Phase D] llvm-readobj --coff-imports が失敗しました:\n{}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let imports = parse_coff_imports(&String::from_utf8_lossy(&out.stdout));
    if !imports.is_empty() {
        return Err(format!(
            "[Phase D] 生成 .efi に外部 DLL インポートが存在します: {}",
            imports.join(", ")
        ));
    }
    println!("  PASS: [Phase D] PE32+ (.efi) 外部 DLL インポート監査: 0 件");
    Ok(0)
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else if ch != '\r' {
            out.push(ch);
        }
    }
    out
}

fn run_qemu_with_timeout(
    qemu_exe: &Path,
    ovmf_code: &Path,
    esp_img: &Path,
) -> Result<(String, String, Option<i32>, Duration), String> {
    let ovmf_drive = format!(
        "if=pflash,format=raw,readonly=on,file={}",
        ovmf_code.display()
    );
    let esp_drive = format!("format=raw,file={}", esp_img.display());

    let mut child = Command::new(qemu_exe)
        .args([
            "-nodefaults",
            "-nographic",
            "-no-reboot",
            "-machine",
            "q35",
            "-cpu",
            "max",
            "-m",
            "256M",
            "-drive",
            &ovmf_drive,
            "-drive",
            &esp_drive,
            "-serial",
            "stdio",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("[Phase D] QEMU の起動に失敗しました: {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let mut exit_code: Option<i32> = None;
    let mut timed_out = false;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if start.elapsed() >= QEMU_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("[Phase D] QEMU 終了待機に失敗しました: {e}"));
            }
        }
    }

    let elapsed = start.elapsed();
    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();
    let stdout = strip_ansi(&String::from_utf8_lossy(&stdout_bytes));
    let stderr = strip_ansi(&String::from_utf8_lossy(&stderr_bytes));

    if timed_out {
        return Err(format!(
            "[Phase D] QEMU が {} 秒でタイムアウトしました。\n--- serial stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
            QEMU_TIMEOUT.as_secs()
        ));
    }
    Ok((stdout, stderr, exit_code, elapsed))
}

fn parse_e2e_summary(stdout: &str) -> Result<(usize, usize), String> {
    for raw in stdout.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("[DOTRS-UEFI-E2E]") {
            let mut pass: Option<usize> = None;
            let mut fail: Option<usize> = None;
            for tok in rest.split_whitespace() {
                if let Some(v) = tok.strip_prefix("PASS=") {
                    pass = v.parse::<usize>().ok();
                } else if let Some(v) = tok.strip_prefix("FAIL=") {
                    fail = v.parse::<usize>().ok();
                }
            }
            if let (Some(p), Some(f)) = (pass, fail) {
                return Ok((p, f));
            }
        }
    }
    Err(String::from(
        "[Phase D] シリアル出力に `[DOTRS-UEFI-E2E] PASS=<N> FAIL=0` が見つかりませんでした。",
    ))
}

/// Phase D（`x86_64-unknown-uefi`）の 3 プロファイルビルド・DLL 監査・QEMU+OVMF E2E 検証を実行します。
pub fn run_phase_d(ws_root: &Path) -> Result<UefiMetrics, String> {
    println!("\n=== [Phase D] UEFI (x86_64-unknown-uefi) ビルド・監査・QEMU+OVMF E2E ===");
    let tools = setup_qemu::resolve_full_toolchain()?;

    let minimal_elapsed = build_dotrs_profile(ws_root, "minimal", &["--no-default-features"])?;
    let offline_elapsed = build_dotrs_profile(
        ws_root,
        "offline",
        &["--no-default-features", "--features", "offline"],
    )?;
    let default_elapsed = build_dotrs_profile(ws_root, "default / 19 features", &[])?;

    let (efi_path, _e2e_build_elapsed) = build_uefi_e2e(ws_root)?;
    let dll_imports = audit_efi_imports(&tools.llvm_readobj, &efi_path)?;

    let efi_bytes =
        fs::read(&efi_path).map_err(|e| format!("[Phase D] .efi 読込に失敗しました: {e}"))?;
    let esp_bytes = fat16::build_uefi_esp_image(&efi_bytes, HELLO_TXT, SUB_DATA_TXT)?;
    let esp_guard = TempFileGuard::new("dotrs-uefi-esp", "img")?;
    fs::write(esp_guard.path(), &esp_bytes)
        .map_err(|e| format!("[Phase D] 一時 FAT16 イメージ作成に失敗しました: {e}"))?;

    println!("--- [Phase D] QEMU + OVMF ヘッドレス E2E 実行 (上限 30 秒) ---");
    let (stdout, stderr, exit_code, qemu_elapsed) =
        run_qemu_with_timeout(&tools.qemu_exe, &tools.ovmf_code, esp_guard.path())?;

    print!("{stdout}");
    if !stderr.trim().is_empty() {
        println!("--- [Phase D] QEMU stderr ---\n{stderr}");
    }

    if exit_code != Some(0) {
        return Err(format!(
            "[Phase D] QEMU が非ゼロ終了コードで終了しました: {exit_code:?}"
        ));
    }
    if stdout.lines().any(|l| l.trim().starts_with("FAIL:")) {
        return Err(String::from(
            "[Phase D] UEFI E2E に FAIL 項目が検出されました",
        ));
    }
    let (pass_count, fail_count) = parse_e2e_summary(&stdout)?;
    if fail_count != 0 || pass_count == 0 {
        return Err(format!(
            "[Phase D] UEFI E2E サマリ異常: PASS={pass_count} FAIL={fail_count}"
        ));
    }
    if !stdout.contains("[DOTRS-UEFI-E2E] BM_STAGE_BEGIN") {
        return Err(String::from(
            "[Phase D] ExitBootServices 離脱遷移ステージの開始マーカーが検出されませんでした",
        ));
    }

    println!(
        "  PASS: [Phase D] QEMU+OVMF E2E 完了: {pass_count} 件 PASS / 0 件 FAIL | 実行時間 {:.3} 秒",
        qemu_elapsed.as_secs_f64()
    );

    Ok(UefiMetrics {
        minimal_elapsed,
        offline_elapsed,
        default_elapsed,
        e2e_pass_count: pass_count,
        dll_imports,
        qemu_elapsed,
    })
}
