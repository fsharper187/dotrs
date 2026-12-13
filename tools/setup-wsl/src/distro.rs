use dotrs::prelude::*;

use crate::setup::{ALPINE_DISTRO, DEBIAN_DISTRO, DistroFlavor, VerifiedEnv, WslDistro};
use crate::wsl::{
    decode_auto_text, run_wsl_interactive, run_wsl_script, windows_path_to_wsl_fallback,
};

const DEBIAN_ROOTFS_URLS: &[&str] = &[
    "https://github.com/debuerreotype/docker-debian-artifacts/raw/dist-amd64/trixie/slim/oci/blobs/rootfs.tar.gz",
    "https://github.com/debuerreotype/docker-debian-artifacts/raw/dist-amd64/bookworm/slim/oci/blobs/rootfs.tar.gz",
];

const ALPINE_RELEASES_YAML_URL: &str =
    "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml";
const ALPINE_FALLBACK_FILE: &str = "alpine-minirootfs-3.24.4-x86_64.tar.gz";

const SMOKE_SCRIPT: &str = r#"set -eu
SMOKE_BASE="$1"
LINUX_HOME="$2"
SMOKE_DIR="$SMOKE_BASE/smoke-check-$$"
mkdir -p "$SMOKE_DIR"
trap 'rm -rf "$SMOKE_DIR"' EXIT

cat > "$SMOKE_DIR/smoke.rs" << 'DOTRS_EOF'
#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".global _start",
    "_start:",
    "xor rbp, rbp",
    "and rsp, -16",
    "call dotrs_smoke_main",
    "ud2",
);

#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn dotrs_smoke_main() -> ! {
    let msg = b"DOTRS_WSL_NO_STD_OK\n";
    let written: isize;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") 1isize => written,
            in("rdi") 1usize,
            in("rsi") msg.as_ptr(),
            in("rdx") msg.len(),
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
        let code: usize = if written == (msg.len() as isize) { 0 } else { 1 };
        core::arch::asm!(
            "syscall",
            in("rax") 231usize,
            in("rdi") code,
            options(noreturn, nostack),
        );
    }
}

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".global _start",
    "_start:",
    "mov x29, #0",
    "bl dotrs_smoke_main",
    "brk #1",
);

#[cfg(target_arch = "aarch64")]
#[unsafe(no_mangle)]
pub extern "C" fn dotrs_smoke_main() -> ! {
    let msg = b"DOTRS_WSL_NO_STD_OK\n";
    let written: isize;
    unsafe {
        core::arch::asm!(
            "svc #0",
            in("x8") 64usize,
            inlateout("x0") 1isize => written,
            in("x1") msg.as_ptr(),
            in("x2") msg.len(),
            options(nostack),
        );
        let code: usize = if written == (msg.len() as isize) { 0 } else { 1 };
        core::arch::asm!(
            "svc #0",
            in("x8") 94usize,
            in("x0") code,
            options(noreturn, nostack),
        );
    }
}
DOTRS_EOF

HOST_TRIPLE="$("$LINUX_HOME/.cargo/bin/rustc" -vV | sed -n 's/^host: //p')"
case "$HOST_TRIPLE" in
    *-musl*)
        "$LINUX_HOME/.cargo/bin/rustc" \
            --edition=2024 \
            -C opt-level=2 \
            -C panic=abort \
            -C relocation-model=static \
            -C link-self-contained=no \
            -C link-arg=-static \
            -C link-arg=-nostartfiles \
            "$SMOKE_DIR/smoke.rs" \
            -o "$SMOKE_DIR/smoke_bin"
        ;;
    *)
        "$LINUX_HOME/.cargo/bin/rustc" \
            --edition=2024 \
            -C opt-level=2 \
            -C panic=abort \
            -C relocation-model=static \
            -C link-arg=-static \
            -C link-arg=-nostartfiles \
            "$SMOKE_DIR/smoke.rs" \
            -o "$SMOKE_DIR/smoke_bin"
        ;;
esac
"$SMOKE_DIR/smoke_bin"
"#;

pub(super) fn process_environment(
    flavor: DistroFlavor,
    check_only: bool,
    distros: &[WslDistro],
    win_cwd: &str,
    wsl_storage_root: &PathBuf,
    cache_dir: &PathBuf,
) -> Result<Option<VerifiedEnv>, String> {
    let step_sw = Stopwatch::start_new();
    let (distro_name, libc_kind) = match flavor {
        DistroFlavor::DebianGlibc => (DEBIAN_DISTRO, "glibc"),
        DistroFlavor::AlpineMusl => (ALPINE_DISTRO, "musl"),
    };

    let existing = distros
        .iter()
        .find(|d| d.name.eq_ignore_ascii_case(distro_name));

    if existing.is_none() {
        if check_only {
            Console::write_line(&format!("  状態           : 未導入 ({distro_name})"));
            return Ok(None);
        }
        import_distro(flavor, distro_name, wsl_storage_root, cache_dir)?;
    } else if let Some(d) = existing {
        if d.version < 2 {
            return Err(format!(
                "'{distro_name}' が WSL 1 になっています。`cargo setup-wsl --reset` で WSL 2 として再作成してください。"
            ));
        }
        Console::write_line(&format!(
            "  インスタンス   : 登録済み ({}, WSL{})",
            d.name, d.version
        ));
    }

    let user_ready = run_wsl_script(
        distro_name,
        Some("root"),
        "id -u dotrs >/dev/null 2>&1",
        &[],
    )
    .map(|o| o.success())
    .unwrap_or(false);

    if !user_ready {
        if check_only {
            Console::write_line("  初期ユーザー   : 未構成 (dotrs)");
            return Ok(None);
        }
        configure_default_user(flavor, distro_name)?;
    }

    let pkg_check = match flavor {
        DistroFlavor::DebianGlibc => {
            "dpkg -s binutils ca-certificates curl gcc libc6-dev libssl-dev >/dev/null 2>&1"
        }
        DistroFlavor::AlpineMusl => {
            "apk info -e binutils ca-certificates curl gcc musl-dev openssl-dev >/dev/null 2>&1"
        }
    };
    let pkg_ok = run_wsl_script(distro_name, Some("root"), pkg_check, &[])
        .map(|o| o.success())
        .unwrap_or(false);

    if pkg_ok {
        Console::write_line("  必須パッケージ : OK");
    } else if check_only {
        Console::write_line("  必須パッケージ : 未導入項目あり");
        return Ok(None);
    } else {
        install_packages(flavor, distro_name)?;
        Console::write_line("  必須パッケージ : 導入完了");
    }

    let probe_script = r#"set -eu
export PATH="$HOME/.cargo/bin:$PATH"
WSL_WS="$(wslpath -u "$1" 2>/dev/null || printf '%s' "$2")"
test -f "$WSL_WS/Cargo.toml"
WAYLAND_OK="no"
if [ -S "/mnt/wslg/runtime-dir/wayland-0" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
    WAYLAND_OK="yes"
fi
printf '%s\n%s\n%s\n' "$(id -un)" "$HOME" "$WAYLAND_OK"
rustc --version
cargo --version
"#;
    let fallback_ws = windows_path_to_wsl_fallback(win_cwd);
    let mut probe_out = run_wsl_script(
        distro_name,
        Some("dotrs"),
        probe_script,
        &[win_cwd, &fallback_ws],
    )
    .map_err(|e| format!("{distro_name} の環境確認に失敗しました: {e}"))?;

    if !probe_out.success() {
        if check_only {
            Console::write_line("  Linux Rust     : 未導入");
            return Ok(None);
        }
        install_rust_toolchain(distro_name)?;
        probe_out = run_wsl_script(
            distro_name,
            Some("dotrs"),
            probe_script,
            &[win_cwd, &fallback_ws],
        )
        .map_err(|e| format!("{distro_name} の Rust 再確認に失敗しました: {e}"))?;
        if !probe_out.success() {
            return Err(format!(
                "{distro_name} への Rust 導入後の確認に失敗しました:\n{}",
                decode_auto_text(&probe_out.stderr)
            ));
        }
    }

    let probe_text = decode_auto_text(&probe_out.stdout);
    let lines: Vec<&str> = probe_text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let (Some(&user_s), Some(&home_s), Some(&wayland_s), Some(&rustc_s), Some(&cargo_s)) = (
        lines.first(),
        lines.get(1),
        lines.get(2),
        lines.get(3),
        lines.get(4),
    ) else {
        return Err(format!(
            "{distro_name} の環境情報出力が不正です: {probe_text}"
        ));
    };

    let linux_user = String::from(user_s);
    let linux_home = String::from(home_s);
    let wslg_wayland = wayland_s == "yes";
    let rustc_version = String::from(rustc_s);
    let cargo_version = String::from(cargo_s);
    let target_dir = format!("{linux_home}/.cache/dotrs-target");

    Console::write_line(&format!("  Linux rustc    : {rustc_version}"));
    Console::write_line(&format!(
        "  WSLg Wayland   : {}",
        if wslg_wayland {
            "検出 (GPU GUI テスト対応)"
        } else {
            "未検出 (CLI / ヘッドレス動作)"
        }
    ));

    if !check_only {
        ensure_usr_local_symlinks(distro_name, &linux_home)?;
        let mkdir_out = run_wsl_script(
            distro_name,
            Some("dotrs"),
            "mkdir -p \"$1\"",
            &[&target_dir],
        )
        .map_err(|e| format!("{distro_name} のキャッシュ領域作成に失敗しました: {e}"))?;
        if !mkdir_out.success() {
            return Err(format!(
                "{distro_name} のキャッシュ領域 '{target_dir}' 作成に失敗しました"
            ));
        }
    } else {
        let cache_exists =
            run_wsl_script(distro_name, Some("dotrs"), "test -d \"$1\"", &[&target_dir])
                .map(|o| o.success())
                .unwrap_or(false);
        if !cache_exists {
            Console::write_line(&format!("  キャッシュ領域 : 未作成 ({target_dir})"));
            return Ok(None);
        }
    }

    let smoke_base = if check_only {
        "/tmp"
    } else {
        target_dir.as_str()
    };
    let smoke_out = run_wsl_script(
        distro_name,
        Some("dotrs"),
        SMOKE_SCRIPT,
        &[smoke_base, &linux_home],
    )
    .map_err(|e| format!("{distro_name} のスモークテスト起動に失敗しました: {e}"))?;

    let smoke_stdout = decode_auto_text(&smoke_out.stdout);
    if !smoke_out.success() || !smoke_stdout.contains("DOTRS_WSL_NO_STD_OK") {
        if check_only {
            Console::write_line(&format!(
                "  no_std 実機検証: FAIL ({})",
                decode_auto_text(&smoke_out.stderr).trim()
            ));
            return Ok(None);
        }
        return Err(format!(
            "{distro_name} での #![no_std] 実機スモークテストに失敗しました:\n{}",
            decode_auto_text(&smoke_out.stderr)
        ));
    }

    Console::write_line(&format!(
        "  no_std 実機検証: PASS ({libc_kind}, {:.3} 秒)",
        step_sw.elapsed().total_secs_f64()
    ));

    Ok(Some(VerifiedEnv {
        name: distro_name,
        libc_kind,
        linux_user,
        rustc_version,
        cargo_version,
        target_dir,
        wslg_wayland,
    }))
}

fn import_distro(
    flavor: DistroFlavor,
    distro_name: &str,
    wsl_storage_root: &PathBuf,
    cache_dir: &PathBuf,
) -> Result<(), String> {
    Directory::create_all(cache_dir)
        .map_err(|e| format!("キャッシュフォルダの作成に失敗しました: {e}"))?;

    let archive_path = match flavor {
        DistroFlavor::DebianGlibc => ensure_debian_rootfs(cache_dir)?,
        DistroFlavor::AlpineMusl => ensure_alpine_rootfs(cache_dir)?,
    };

    let install_dir = Path::combine(wsl_storage_root, distro_name);
    Directory::create_all(&install_dir)
        .map_err(|e| format!("WSL インポート先フォルダの作成に失敗しました: {e}"))?;

    let vhd_path = Path::combine(&install_dir, "ext4.vhdx");
    if File::exists(&vhd_path) {
        let _ = File::delete(&vhd_path);
    }

    Console::write_line(&format!(
        "  WSL インポート : '{distro_name}' を登録しています..."
    ));
    let import_out = ProcessStartInfo::new("wsl.exe")
        .env("WSL_UTF8", "1")
        .args([
            "--import",
            distro_name,
            install_dir.as_str(),
            archive_path.as_str(),
            "--version",
            "2",
        ])
        .kill_on_parent_exit(true)
        .output()
        .map_err(|e| format!("wsl --import の起動に失敗しました: {e}"))?;

    if !import_out.success() {
        return Err(format!(
            "`wsl --import {distro_name}` に失敗しました:\n{}\n{}",
            decode_auto_text(&import_out.stdout),
            decode_auto_text(&import_out.stderr)
        ));
    }

    configure_default_user(flavor, distro_name)
}

fn configure_default_user(flavor: DistroFlavor, distro_name: &str) -> Result<(), String> {
    let setup_user_script = match flavor {
        DistroFlavor::DebianGlibc => {
            r#"set -eu
if ! id -u dotrs >/dev/null 2>&1; then
    useradd -m -u 1000 -s /bin/sh dotrs
fi
cat > /etc/wsl.conf << 'EOF'
[user]
default=dotrs
EOF
"#
        }
        DistroFlavor::AlpineMusl => {
            r#"set -eu
if ! id -u dotrs >/dev/null 2>&1; then
    adduser -D -u 1000 -s /bin/sh dotrs
fi
cat > /etc/wsl.conf << 'EOF'
[user]
default=dotrs
EOF
"#
        }
    };

    let out = run_wsl_script(distro_name, Some("root"), setup_user_script, &[])
        .map_err(|e| format!("{distro_name} の初期ユーザー設定に失敗しました: {e}"))?;
    if !out.success() {
        return Err(format!(
            "{distro_name} の初期ユーザー作成に失敗しました:\n{}",
            decode_auto_text(&out.stderr)
        ));
    }

    let _ = ProcessStartInfo::new("wsl.exe")
        .env("WSL_UTF8", "1")
        .args(["--terminate", distro_name])
        .kill_on_parent_exit(true)
        .output();

    Ok(())
}

fn install_packages(flavor: DistroFlavor, distro_name: &str) -> Result<(), String> {
    match flavor {
        DistroFlavor::DebianGlibc => {
            Console::write_line(
                "  パッケージ導入 : Debian 最小ビルドツール (binutils / gcc / libc6-dev / libssl-dev) を導入中...",
            );
            let script = r#"set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends binutils ca-certificates curl gcc libc6-dev libssl-dev
rm -rf /var/lib/apt/lists/*
"#;
            let status = run_wsl_interactive(distro_name, Some("root"), script, &[])
                .map_err(|e| format!("apt-get の起動に失敗しました: {e}"))?;
            if !status.success() {
                return Err(format!(
                    "Debian パッケージ導入が終了コード {} で失敗しました",
                    status.code()
                ));
            }
        }
        DistroFlavor::AlpineMusl => {
            Console::write_line(
                "  パッケージ導入 : Alpine 最小ビルドツール (binutils / gcc / musl-dev / openssl-dev) を導入中...",
            );
            let script = r#"set -eu
apk add --no-cache binutils ca-certificates curl gcc musl-dev openssl-dev
"#;
            let status = run_wsl_interactive(distro_name, Some("root"), script, &[])
                .map_err(|e| format!("apk の起動に失敗しました: {e}"))?;
            if !status.success() {
                return Err(format!(
                    "Alpine パッケージ導入が終了コード {} で失敗しました",
                    status.code()
                ));
            }
        }
    }
    Ok(())
}

fn install_rust_toolchain(distro_name: &str) -> Result<(), String> {
    Console::write_line(&format!(
        "  Rust 導入      : {distro_name} に rustup (minimal / stable) を導入中..."
    ));
    let script = r#"set -eu
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
"$HOME/.cargo/bin/rustc" --version
"$HOME/.cargo/bin/cargo" --version
"#;
    let status = run_wsl_interactive(distro_name, Some("dotrs"), script, &[])
        .map_err(|e| format!("{distro_name} での rustup 起動に失敗しました: {e}"))?;
    if !status.success() {
        return Err(format!(
            "{distro_name} での rustup 導入が終了コード {} で失敗しました",
            status.code()
        ));
    }
    Ok(())
}

fn ensure_usr_local_symlinks(distro_name: &str, linux_home: &str) -> Result<(), String> {
    let link_script = r#"set -eu
mkdir -p /usr/local/bin
for bin in cargo rustc rustup; do
    if [ -x "$1/.cargo/bin/$bin" ]; then
        ln -sf "$1/.cargo/bin/$bin" "/usr/local/bin/$bin"
    fi
done
"#;
    let out = run_wsl_script(distro_name, Some("root"), link_script, &[linux_home])
        .map_err(|e| format!("{distro_name} のシンボリックリンク設定に失敗しました: {e}"))?;
    if !out.success() {
        return Err(format!(
            "{distro_name} の /usr/local/bin 設定に失敗しました: {}",
            decode_auto_text(&out.stderr)
        ));
    }
    Ok(())
}

fn ensure_debian_rootfs(cache_dir: &PathBuf) -> Result<PathBuf, String> {
    let dest = Path::combine(cache_dir, "debian-slim-amd64.tar.gz");
    if File::exists(&dest) {
        Console::write_line(&format!(
            "  アーカイブ利用 : {} (キャッシュ済み)",
            dest.as_str()
        ));
        return Ok(dest);
    }

    Console::write_line("  ダウンロード   : 公式 Debian slim rootfs (約 28MB) を取得しています...");
    let mut last_err = String::new();
    for &url in DEBIAN_ROOTFS_URLS {
        match download_file_with_curl(url, &dest) {
            Ok(()) => return Ok(dest),
            Err(e) => last_err = e,
        }
    }
    Err(format!("Debian rootfs の取得に失敗しました: {last_err}"))
}

fn ensure_alpine_rootfs(cache_dir: &PathBuf) -> Result<PathBuf, String> {
    let file_name =
        resolve_latest_alpine_filename().unwrap_or_else(|| String::from(ALPINE_FALLBACK_FILE));
    let dest = Path::combine(cache_dir, &file_name);
    if File::exists(&dest) {
        Console::write_line(&format!(
            "  アーカイブ利用 : {} (キャッシュ済み)",
            dest.as_str()
        ));
        return Ok(dest);
    }

    let url =
        format!("https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/{file_name}");
    Console::write_line(&format!(
        "  ダウンロード   : 公式 Alpine minirootfs ({file_name}, 約 4MB) を取得しています..."
    ));
    download_file_with_curl(&url, &dest)?;
    Ok(dest)
}

fn resolve_latest_alpine_filename() -> Option<String> {
    let out = ProcessStartInfo::new("curl.exe")
        .args(["-fsSL", "--max-time", "15", ALPINE_RELEASES_YAML_URL])
        .kill_on_parent_exit(true)
        .output()
        .ok()?;
    if !out.success() {
        return None;
    }
    let yaml = out.stdout_str().ok()?;
    for line in yaml.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("file:") {
            let val = rest.trim().trim_matches('"').trim_matches('\'');
            if val.starts_with("alpine-minirootfs-") && val.ends_with("-x86_64.tar.gz") {
                return Some(String::from(val));
            }
        }
    }
    None
}

fn download_file_with_curl(url: &str, dest: &PathBuf) -> Result<(), String> {
    let part_path = PathBuf::from(format!("{}.part", dest.as_str()));
    if File::exists(&part_path) {
        let _ = File::delete(&part_path);
    }

    let status = ProcessStartInfo::new("curl.exe")
        .args(["-fL", "--retry", "2", "-o", part_path.as_str(), url])
        .kill_on_parent_exit(true)
        .run()
        .map_err(|e| format!("curl.exe の起動に失敗しました: {e}"))?;

    if !status.success() {
        let _ = File::delete(&part_path);
        return Err(format!(
            "URL からのダウンロードに失敗しました (code {}): {url}",
            status.code()
        ));
    }

    if File::exists(dest) {
        let _ = File::delete(dest);
    }
    File::rename(&part_path, dest)
        .map_err(|e| format!("ダウンロード済みファイルのリネームに失敗しました: {e}"))
}

pub(super) fn unregister_if_exists(distros: &[WslDistro], name: &str) -> Result<(), String> {
    if !distros.iter().any(|d| d.name.eq_ignore_ascii_case(name)) {
        return Ok(());
    }
    Console::write_line(&format!(
        "  環境リセット   : `wsl --unregister {name}` を実行しています..."
    ));
    let out = ProcessStartInfo::new("wsl.exe")
        .env("WSL_UTF8", "1")
        .args(["--unregister", name])
        .kill_on_parent_exit(true)
        .output()
        .map_err(|e| format!("wsl --unregister {name} の起動に失敗しました: {e}"))?;
    if !out.success() {
        return Err(format!(
            "wsl --unregister {name} に失敗しました: {}",
            decode_auto_text(&out.stderr)
        ));
    }
    Ok(())
}

pub(super) fn clear_cache_files(cache_dir: &PathBuf) {
    let deb = Path::combine(cache_dir, "debian-slim-amd64.tar.gz");
    if File::exists(&deb) {
        let _ = File::delete(&deb);
    }
    if let Some(alp_latest) = resolve_latest_alpine_filename() {
        let p = Path::combine(cache_dir, &alp_latest);
        if File::exists(&p) {
            let _ = File::delete(&p);
        }
    }
    let alp_fb = Path::combine(cache_dir, ALPINE_FALLBACK_FILE);
    if File::exists(&alp_fb) {
        let _ = File::delete(&alp_fb);
    }
}
