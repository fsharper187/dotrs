use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub struct ToolchainPaths {
    pub llvm_readobj: PathBuf,
    pub qemu_exe: PathBuf,
    pub ovmf_code: PathBuf,
}

fn mask_user_profile(path_str: &str) -> String {
    if let Ok(profile) = std::env::var("USERPROFILE")
        && !profile.is_empty()
        && let Some(rest) = path_str.strip_prefix(&profile)
    {
        return format!("%USERPROFILE%{rest}");
    }
    if let Ok(profile) = std::env::var("USERPROFILE")
        && !profile.is_empty()
    {
        let p_lower = profile.to_ascii_lowercase();
        let s_lower = path_str.to_ascii_lowercase();
        if s_lower.starts_with(&p_lower)
            && let Some(rest) = path_str.get(profile.len()..)
        {
            return format!("%USERPROFILE%{rest}");
        }
    }
    String::from(path_str)
}

fn print_path_status(label: &str, path: Option<&Path>) {
    match path {
        Some(p) => println!(
            "  [OK]      {label}: {}",
            mask_user_profile(&p.to_string_lossy())
        ),
        None => println!("  [MISSING] {label}"),
    }
}

fn rustc_sysroot() -> Option<PathBuf> {
    let out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn find_exe_in_path(exe_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn find_llvm_tool(exe_name: &str) -> Option<PathBuf> {
    if let Some(sysroot) = rustc_sysroot() {
        let candidate = sysroot
            .join("lib")
            .join("rustlib")
            .join("x86_64-pc-windows-msvc")
            .join("bin")
            .join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
        let host_dir = sysroot.join("lib").join("rustlib");
        if let Ok(entries) = std::fs::read_dir(host_dir) {
            for entry in entries.flatten() {
                let c = entry.path().join("bin").join(exe_name);
                if c.is_file() {
                    return Some(c);
                }
            }
        }
    }
    find_exe_in_path(exe_name)
}

pub fn find_qemu_exe() -> Option<PathBuf> {
    let fixed_candidates = [
        r"C:\Program Files\qemu\qemu-system-x86_64.exe",
        r"C:\Program Files (x86)\qemu\qemu-system-x86_64.exe",
    ];
    for raw in fixed_candidates {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA")
        && !local.is_empty()
    {
        let p = Path::new(&local)
            .join("Programs")
            .join("qemu")
            .join("qemu-system-x86_64.exe");
        if p.is_file() {
            return Some(p);
        }
    }
    find_exe_in_path("qemu-system-x86_64.exe")
}

pub fn find_ovmf_code(qemu_exe: Option<&Path>) -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("DOTRS_OVMF_CODE")
        && !explicit.is_empty()
    {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(q) = qemu_exe
        && let Some(parent) = q.parent()
    {
        dirs.push(parent.join("share"));
        dirs.push(parent.to_path_buf());
    }
    dirs.push(PathBuf::from(r"C:\Program Files\qemu\share"));
    dirs.push(PathBuf::from(r"C:\Program Files (x86)\qemu\share"));
    if let Ok(local) = std::env::var("LOCALAPPDATA")
        && !local.is_empty()
    {
        dirs.push(
            Path::new(&local)
                .join("Programs")
                .join("qemu")
                .join("share"),
        );
    }
    let file_names = [
        "edk2-x86_64-code.fd",
        "OVMF_CODE.fd",
        "OVMF_CODE_4M.fd",
        "OVMF.fd",
    ];
    for dir in &dirs {
        for name in file_names {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

pub fn resolve_llvm_tools() -> Result<(PathBuf, PathBuf), String> {
    let readobj = find_llvm_tool("llvm-readobj.exe").ok_or_else(|| {
        String::from(
            "llvm-readobj.exe が見つかりません。`cargo setup-qemu` を実行して導入してください。",
        )
    })?;
    let objdump = find_llvm_tool("llvm-objdump.exe").ok_or_else(|| {
        String::from(
            "llvm-objdump.exe が見つかりません。`cargo setup-qemu` を実行して導入してください。",
        )
    })?;
    Ok((readobj, objdump))
}

pub fn resolve_full_toolchain() -> Result<ToolchainPaths, String> {
    let (llvm_readobj, _llvm_objdump) = resolve_llvm_tools()?;
    let qemu_exe = find_qemu_exe().ok_or_else(|| {
        String::from(
            "qemu-system-x86_64.exe が見つかりません。`cargo setup-qemu` を実行して導入してください。",
        )
    })?;
    let ovmf_code = find_ovmf_code(Some(&qemu_exe)).ok_or_else(|| {
        String::from(
            "edk2-x86_64-code.fd (OVMF) が見つかりません。`cargo setup-qemu` を実行して導入してください。",
        )
    })?;
    Ok(ToolchainPaths {
        llvm_readobj,
        qemu_exe,
        ovmf_code,
    })
}

fn rustup_list(kind: &str) -> Result<String, String> {
    let out = Command::new("rustup")
        .args([kind, "list", "--installed"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("rustup {kind} list --installed の実行に失敗しました: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "rustup {kind} list --installed が失敗しました:\n{}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn has_line_prefix(haystack: &str, needle: &str) -> bool {
    haystack
        .lines()
        .map(str::trim)
        .any(|line| line == needle || line.starts_with(&format!("{needle}-")))
}

fn ensure_rustup_targets() -> Result<(), String> {
    let installed = rustup_list("target")?;
    let required = ["x86_64-unknown-uefi", "x86_64-unknown-none"];
    let mut missing: Vec<&str> = Vec::new();
    for target in required {
        if !installed.lines().map(str::trim).any(|l| l == target) {
            missing.push(target);
        }
    }
    if !missing.is_empty() {
        println!(
            "INFO: 未導入の Rust ターゲットを追加します: {}",
            missing.join(", ")
        );
        let mut cmd = Command::new("rustup");
        cmd.args(["target", "add"]);
        for target in &missing {
            cmd.arg(target);
        }
        let status = cmd
            .status()
            .map_err(|e| format!("rustup target add の起動に失敗しました: {e}"))?;
        if !status.success() {
            return Err(format!(
                "rustup target add が失敗しました (code: {:?})",
                status.code()
            ));
        }
    }
    Ok(())
}

fn ensure_llvm_tools() -> Result<(), String> {
    let installed = rustup_list("component")?;
    let has_llvm = has_line_prefix(&installed, "llvm-tools")
        || has_line_prefix(&installed, "llvm-tools-preview");
    if !has_llvm {
        println!("INFO: 未導入の rustup component `llvm-tools` を追加します...");
        let status = Command::new("rustup")
            .args(["component", "add", "llvm-tools"])
            .status()
            .map_err(|e| format!("rustup component add llvm-tools の起動に失敗しました: {e}"))?;
        if !status.success() {
            return Err(format!(
                "rustup component add llvm-tools が失敗しました (code: {:?})",
                status.code()
            ));
        }
    }
    Ok(())
}

fn try_install_qemu_with_winget() -> Result<(), String> {
    println!("INFO: winget で QEMU (SoftwareFreedomConservancy.QEMU) を導入します...");
    let status = Command::new("winget")
        .args([
            "install",
            "--id",
            "SoftwareFreedomConservancy.QEMU",
            "-e",
            "--accept-package-agreements",
            "--accept-source-agreements",
        ])
        .status()
        .map_err(|e| format!("winget の起動に失敗しました: {e}"))?;
    if !status.success() {
        return Err(format!(
            "winget install SoftwareFreedomConservancy.QEMU が失敗しました (code: {:?})。手動で QEMU を導入してください。",
            status.code()
        ));
    }
    Ok(())
}

/// Windows ホストの UEFI / ベアメタル検証環境を冪等に検査・自動構築します。
pub fn run_setup_qemu() -> Result<(), String> {
    println!("=== dotrs UEFI / Bare-Metal 検証環境セットアップ (cargo setup-qemu) ===");

    let mut errors: Vec<String> = Vec::new();
    if let Err(e) = ensure_rustup_targets() {
        errors.push(e);
    }
    if let Err(e) = ensure_llvm_tools() {
        errors.push(e);
    }

    let mut qemu_exe = find_qemu_exe();
    if qemu_exe.is_none() {
        match try_install_qemu_with_winget() {
            Ok(()) => {
                qemu_exe = find_qemu_exe();
            }
            Err(e) => {
                errors.push(e);
            }
        }
    }

    let targets_after = rustup_list("target").unwrap_or_default();
    let comps_after = rustup_list("component").unwrap_or_default();
    let uefi_ok = targets_after
        .lines()
        .map(str::trim)
        .any(|l| l == "x86_64-unknown-uefi");
    let none_ok = targets_after
        .lines()
        .map(str::trim)
        .any(|l| l == "x86_64-unknown-none");
    let llvm_comp_ok = has_line_prefix(&comps_after, "llvm-tools")
        || has_line_prefix(&comps_after, "llvm-tools-preview");
    let readobj = find_llvm_tool("llvm-readobj.exe");
    let objdump = find_llvm_tool("llvm-objdump.exe");
    let ovmf_code = find_ovmf_code(qemu_exe.as_deref());

    println!("\n--- ヘルスチェック結果 ---");
    println!(
        "  {} rustup target x86_64-unknown-uefi",
        if uefi_ok { "[OK]     " } else { "[MISSING]" }
    );
    println!(
        "  {} rustup target x86_64-unknown-none",
        if none_ok { "[OK]     " } else { "[MISSING]" }
    );
    println!(
        "  {} rustup component llvm-tools",
        if llvm_comp_ok {
            "[OK]     "
        } else {
            "[MISSING]"
        }
    );
    print_path_status("llvm-readobj.exe", readobj.as_deref());
    print_path_status("llvm-objdump.exe", objdump.as_deref());
    print_path_status("qemu-system-x86_64.exe", qemu_exe.as_deref());
    print_path_status("edk2-x86_64-code.fd", ovmf_code.as_deref());

    if uefi_ok
        && none_ok
        && llvm_comp_ok
        && readobj.is_some()
        && objdump.is_some()
        && qemu_exe.is_some()
        && ovmf_code.is_some()
        && errors.is_empty()
    {
        println!(
            "\n全項目 [OK] です。`cargo test-uefi` / `cargo test-none` / `cargo test-all` を実行できます。"
        );
        return Ok(());
    }

    if !errors.is_empty() {
        for err in &errors {
            eprintln!("WARN: {err}");
        }
    }
    Err(String::from(
        "一部の検証ツールが [MISSING] です。上記のログを確認してください。",
    ))
}
