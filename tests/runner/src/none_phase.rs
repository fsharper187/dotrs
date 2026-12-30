use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::setup_qemu;

const TARGET_NONE: &str = "x86_64-unknown-none";

pub struct NoneMetrics {
    pub minimal_elapsed: Duration,
    pub offline_elapsed: Duration,
    pub default_elapsed: Duration,
    pub link_elapsed: Duration,
    pub needed_libs: usize,
    pub simd_hits: usize,
}

fn build_dotrs_profile(
    ws_root: &Path,
    label: &str,
    extra_args: &[&str],
) -> Result<Duration, String> {
    let target_dir = ws_root.join("target").join("none-check");
    let mut cmd = Command::new("cargo");
    cmd.current_dir(ws_root)
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("RUSTFLAGS", "-D warnings")
        .args(["build", "--lib", "-p", "dotrs", "--target", TARGET_NONE]);
    for arg in extra_args {
        cmd.arg(arg);
    }
    let start = Instant::now();
    let out = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("[Phase E / {label}] cargo build 起動に失敗しました: {e}"))?;
    let elapsed = start.elapsed();
    if !out.status.success() {
        return Err(format!(
            "[Phase E / {label}] ビルド失敗:\n{}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    println!(
        "  [PASS] dotrs ({label}) x86_64-unknown-none ビルド完了: {:.3} 秒 (-D warnings 警告ゼロ)",
        elapsed.as_secs_f64()
    );
    Ok(elapsed)
}

fn build_none_link_elf(ws_root: &Path) -> Result<(PathBuf, Duration), String> {
    let manifest = ws_root.join("tests").join("none-link").join("Cargo.toml");
    let target_dir = ws_root.join("target").join("none-link");
    let start = Instant::now();
    let out = Command::new("cargo")
        .current_dir(ws_root)
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("RUSTFLAGS", "-D warnings -C relocation-model=static")
        .args([
            "build",
            "--manifest-path",
            &manifest.to_string_lossy(),
            "--release",
            "--target",
            TARGET_NONE,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("[Phase E / none-link] cargo build 起動に失敗しました: {e}"))?;
    let elapsed = start.elapsed();
    if !out.status.success() {
        return Err(format!(
            "[Phase E / none-link] リンク検証ビルド失敗:\n{}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let elf_path = target_dir
        .join(TARGET_NONE)
        .join("release")
        .join("dotrs-none-link");
    if !elf_path.is_file() {
        return Err(format!(
            "[Phase E / none-link] 生成 ELF が見つかりません: {}",
            elf_path.display()
        ));
    }
    println!(
        "  [PASS] dotrs-none-link ELF リンク完了: {:.3} 秒 (未解決・重複シンボル 0 件)",
        elapsed.as_secs_f64()
    );
    Ok((elf_path, elapsed))
}

fn audit_elf_needed_and_dynamic(llvm_readobj: &Path, elf_path: &Path) -> Result<usize, String> {
    let out = Command::new(llvm_readobj)
        .args([
            "--needed-libs",
            "--program-headers",
            "--dynamic-table",
            &elf_path.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("[Phase E] llvm-readobj 起動に失敗しました: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "[Phase E] llvm-readobj 監査失敗:\n{}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut needed: Vec<String> = Vec::new();
    let mut in_needed_block = false;
    let mut has_pt_dynamic = false;

    for raw in text.lines() {
        let line = raw.trim();
        if line == "NeededLibraries [" {
            in_needed_block = true;
            continue;
        }
        if in_needed_block {
            if line == "]" {
                in_needed_block = false;
            } else if !line.is_empty() {
                needed.push(String::from(line));
            }
            continue;
        }
        if line.contains("(NEEDED)") {
            needed.push(String::from(line));
        }
        if line.contains("PT_DYNAMIC") {
            has_pt_dynamic = true;
        }
    }

    if !needed.is_empty() {
        return Err(format!(
            "[Phase E] ELF に動的ライブラリ依存 (NEEDED) が存在します: {}",
            needed.join(", ")
        ));
    }
    if has_pt_dynamic {
        return Err(String::from(
            "[Phase E] ELF に PT_DYNAMIC プログラムヘッダが存在します",
        ));
    }
    println!("  PASS: [Phase E] ELF 動的依存監査: NEEDED 0 件 / PT_DYNAMIC 不在");
    Ok(0)
}

fn token_is_simd_reg(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    let after_prefix = lower
        .strip_prefix("xmm")
        .or_else(|| lower.strip_prefix("ymm"))
        .or_else(|| lower.strip_prefix("zmm"));
    let Some(digits) = after_prefix else {
        return false;
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(digits.parse::<u32>(), Ok(n) if n <= 31)
}

fn line_has_simd_operand(line: &str) -> bool {
    let mut cur = String::new();
    for ch in line.chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch);
        } else {
            if token_is_simd_reg(&cur) {
                return true;
            }
            cur.clear();
        }
    }
    if !cur.is_empty() && token_is_simd_reg(&cur) {
        return true;
    }
    false
}

fn is_instruction_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    if let Some((addr_part, _rest)) = trimmed.split_once(':') {
        let addr = addr_part.trim();
        !addr.is_empty() && addr.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        false
    }
}

fn audit_soft_float(llvm_objdump: &Path, elf_path: &Path) -> Result<usize, String> {
    let out = Command::new(llvm_objdump)
        .args(["-d", "-C", &elf_path.to_string_lossy()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("[Phase E] llvm-objdump 起動に失敗しました: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "[Phase E] llvm-objdump -d が失敗しました:\n{}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }

    let text = String::from_utf8_lossy(&out.stdout);
    let mut current_fn = String::from("<unknown>");
    let mut hits: Vec<String> = Vec::new();
    let mut insn_count: usize = 0;

    for raw in text.lines() {
        let line = raw.trim();
        if line.ends_with(">:") {
            current_fn = String::from(line);
            continue;
        }
        if !is_instruction_line(line) {
            continue;
        }
        insn_count = insn_count.saturating_add(1);
        let operands = match line.split('\t').nth(2) {
            Some(op) => op,
            None => line,
        };
        if line_has_simd_operand(operands) && hits.len() < 20 {
            hits.push(format!("{current_fn} => {line}"));
        }
    }

    if insn_count == 0 {
        return Err(String::from(
            "[Phase E] 逆アセンブル結果の命令数が 0 件でした",
        ));
    }
    if !hits.is_empty() {
        return Err(format!(
            "[Phase E] +soft-float 監査違反: xmm/ymm/zmm オペランド命令が検出されました ({} 件表示):\n{}",
            hits.len(),
            hits.join("\n")
        ));
    }

    println!(
        "  PASS: [Phase E] +soft-float 機械監査: 全 {insn_count} 命令走査 / xmm・ymm・zmm 0 件"
    );
    Ok(0)
}

/// Phase E（`x86_64-unknown-none`）の 3 プロファイルビルド・ELF リンク検証・`+soft-float` 機械監査を実行します。
pub fn run_phase_e(ws_root: &Path) -> Result<NoneMetrics, String> {
    println!(
        "\n=== [Phase E] Bare-Metal (x86_64-unknown-none) ビルド・リンク・+soft-float 監査 ==="
    );
    let (llvm_readobj, llvm_objdump) = setup_qemu::resolve_llvm_tools()?;

    let minimal_elapsed = build_dotrs_profile(ws_root, "minimal", &["--no-default-features"])?;
    let offline_elapsed = build_dotrs_profile(
        ws_root,
        "offline",
        &["--no-default-features", "--features", "offline"],
    )?;
    let default_elapsed = build_dotrs_profile(ws_root, "default / 19 features", &[])?;

    let (elf_path, link_elapsed) = build_none_link_elf(ws_root)?;
    let needed_libs = audit_elf_needed_and_dynamic(&llvm_readobj, &elf_path)?;
    let simd_hits = audit_soft_float(&llvm_objdump, &elf_path)?;

    Ok(NoneMetrics {
        minimal_elapsed,
        offline_elapsed,
        default_elapsed,
        link_elapsed,
        needed_libs,
        simd_hits,
    })
}
