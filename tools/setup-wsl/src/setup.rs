#![forbid(unsafe_code)]

use dotrs::System::Diagnostics::{ExitStatus, ProcessOutput};
use dotrs::prelude::*;

const DEBIAN_DISTRO: &str = "dotrs-debian";
const ALPINE_DISTRO: &str = "dotrs-alpine";

const DEBIAN_ROOTFS_URLS: &[&str] = &[
    "https://github.com/debuerreotype/docker-debian-artifacts/raw/dist-amd64/trixie/slim/oci/blobs/rootfs.tar.gz",
    "https://github.com/debuerreotype/docker-debian-artifacts/raw/dist-amd64/bookworm/slim/oci/blobs/rootfs.tar.gz",
];

const ALPINE_RELEASES_YAML_URL: &str =
    "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml";
const ALPINE_FALLBACK_FILE: &str = "alpine-minirootfs-3.24.4-x86_64.tar.gz";

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetSelection {
    All,
    DebianOnly,
    AlpineOnly,
}

impl TargetSelection {
    const fn includes_debian(self) -> bool {
        matches!(self, Self::All | Self::DebianOnly)
    }

    const fn includes_alpine(self) -> bool {
        matches!(self, Self::All | Self::AlpineOnly)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DistroFlavor {
    DebianGlibc,
    AlpineMusl,
}

struct CliOptions {
    check_only: bool,
    reset: bool,
    purge_cache: bool,
    update_wsl: bool,
    no_update_wsl: bool,
    enable_virtiofs: bool,
    show_help: bool,
    target: TargetSelection,
}

struct WslVersionInfo {
    wsl_version: String,
    kernel_version: String,
    major: u32,
}

struct WslDistro {
    name: String,
    state: String,
    version: u32,
    is_default: bool,
}

struct VerifiedEnv {
    name: &'static str,
    libc_kind: &'static str,
    linux_user: String,
    rustc_version: String,
    cargo_version: String,
    target_dir: String,
    wslg_wayland: bool,
}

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

pub fn run() -> i32 {
    let opts = match parse_cli_args() {
        Ok(o) => o,
        Err(msg) => {
            Console::write_error_line(&format!("引数エラー: {msg}"));
            return 2;
        }
    };

    if opts.show_help {
        print_usage();
        return 0;
    }

    match execute_setup(&opts) {
        Ok(code) => code,
        Err(msg) => {
            Console::write_error_line("");
            Console::write_error_line(&format!("[FAIL] {msg}"));
            1
        }
    }
}

fn print_usage() {
    Console::write_line("dotrs WSL 軽量マルチ環境 (Debian glibc + Alpine musl) 診断・構築ツール");
    Console::write_line("");
    Console::write_line("使い方:");
    Console::write_line(
        "  cargo setup-wsl                    WSL 3.0更新＋Debian/Alpine構築＋実機検証",
    );
    Console::write_line(
        "  cargo setup-wsl --enable-virtiofs  上記に加え .wslconfig に virtiofs=true を設定",
    );
    Console::write_line("  cargo setup-wsl --check            変更を加えず現在の状態のみを診断");
    Console::write_line(
        "  cargo setup-wsl --reset            対象環境を完全消去 (unregister) してクリーン再構築",
    );
    Console::write_line(
        "  cargo setup-wsl --purge-cache      ダウンロード済みアーカイブキャッシュも削除",
    );
    Console::write_line("  cargo setup-wsl --target <TARGET>  対象を選択 (all | debian | alpine)");
    Console::write_line(
        "  cargo setup-wsl --update-wsl       WSL 3.0 以降でも強制的に `wsl --update` を実行",
    );
    Console::write_line(
        "  cargo setup-wsl --no-update-wsl    WSL 本体の自動アップデートをスキップ",
    );
    Console::write_line("  cargo setup-wsl --help             このヘルプを表示");
}

fn parse_target_value(val: &str) -> Result<TargetSelection, String> {
    if val.eq_ignore_ascii_case("all") {
        Ok(TargetSelection::All)
    } else if val.eq_ignore_ascii_case("debian") || val.eq_ignore_ascii_case(DEBIAN_DISTRO) {
        Ok(TargetSelection::DebianOnly)
    } else if val.eq_ignore_ascii_case("alpine") || val.eq_ignore_ascii_case(ALPINE_DISTRO) {
        Ok(TargetSelection::AlpineOnly)
    } else {
        Err(format!(
            "--target には all / debian / alpine のいずれかを指定してください (指定値: '{val}')"
        ))
    }
}

fn parse_cli_args() -> Result<CliOptions, String> {
    let args = Environment::args();
    let mut opts = CliOptions {
        check_only: false,
        reset: false,
        purge_cache: false,
        update_wsl: false,
        no_update_wsl: false,
        enable_virtiofs: false,
        show_help: false,
        target: TargetSelection::All,
    };

    let mut i = 1usize;
    while let Some(arg_str) = args.get(i) {
        let arg = arg_str.as_str();
        match arg {
            "--" => {}
            "--check" => opts.check_only = true,
            "--apply" => opts.check_only = false,
            "--reset" => opts.reset = true,
            "--purge-cache" => opts.purge_cache = true,
            "--update-wsl" => opts.update_wsl = true,
            "--no-update-wsl" => opts.no_update_wsl = true,
            "--enable-virtiofs" => opts.enable_virtiofs = true,
            "--help" | "-h" | "/?" => opts.show_help = true,
            "--target" => {
                i = i.saturating_add(1);
                let Some(val) = args.get(i) else {
                    return Err(String::from(
                        "--target の後に all / debian / alpine を指定してください",
                    ));
                };
                opts.target = parse_target_value(val.trim())?;
            }
            _ if arg.starts_with("--target=") => {
                let val = arg.trim_start_matches("--target=").trim();
                opts.target = parse_target_value(val)?;
            }
            _ => {
                return Err(format!(
                    "不明なオプションです: '{arg}' (`cargo setup-wsl --help` で確認できます)"
                ));
            }
        }
        i = i.saturating_add(1);
    }

    if opts.check_only && (opts.reset || opts.purge_cache || opts.enable_virtiofs) {
        return Err(String::from(
            "--check と変更系オプション (--reset / --purge-cache / --enable-virtiofs) は同時に指定できません",
        ));
    }

    Ok(opts)
}

fn execute_setup(opts: &CliOptions) -> Result<i32, String> {
    let total_sw = Stopwatch::start_new();
    let mode_label = if opts.check_only {
        "診断のみ (--check)"
    } else if opts.reset {
        "完全リセット＆再構築 (--reset)"
    } else {
        "自動診断・構築"
    };

    Console::write_line(&format!(
        "=== dotrs WSL マルチ Linux 開発環境セットアップ [{mode_label}] ==="
    ));

    // ------------------------------------------------------------------------
    // [1/4] Windows ホスト環境と WSL 基盤の確認・WSL 3.0 自動更新
    // ------------------------------------------------------------------------
    Console::write_line("\n--- [1/4] Windows ホスト環境と WSL 基盤の確認 ---");
    let cwd_buf = Environment::current_dir()
        .map_err(|e| format!("カレントディレクトリの取得に失敗しました: {e}"))?;
    let win_cwd = String::from(strip_verbatim_prefix(cwd_buf.as_str()));
    let cpu_threads = Environment::processor_count();
    let win_rustc = query_windows_rustc().unwrap_or_else(|| String::from("(未検出)"));
    let wsl_storage_root = resolve_wsl_storage_root()?;
    let cache_dir = Path::combine("target", "wsl-cache");

    Console::write_line(&format!("  ワークスペース : {win_cwd}"));
    Console::write_line(&format!("  論理スレッド数 : {cpu_threads}"));
    Console::write_line(&format!("  Windows rustc  : {win_rustc}"));
    Console::write_line(&format!("  WSL 保存先     : {}", wsl_storage_root.as_str()));

    if opts.purge_cache && !opts.check_only {
        clear_cache_files(&cache_dir);
        Console::write_line("  キャッシュ削除 : target\\wsl-cache をクリアしました");
    }

    let mut ver_info = query_wsl_version_info()?;
    let mut need_wsl_shutdown = false;

    let should_update_wsl =
        !opts.check_only && !opts.no_update_wsl && (opts.update_wsl || ver_info.major < 3);
    if should_update_wsl {
        Console::write_line(&format!(
            "  WSL 本体更新   : 現在 {} のため最新の WSL 3.0 系へ更新しています (`wsl.exe --update`)...",
            if ver_info.wsl_version.is_empty() {
                "旧版"
            } else {
                &ver_info.wsl_version
            }
        ));
        Console::write_line(
            "                   ※Windows の昇格確認ダイアログが出た場合は「はい」を選択してください",
        );
        let status = ProcessStartInfo::new("wsl.exe")
            .env("WSL_UTF8", "1")
            .arg("--update")
            .kill_on_parent_exit(true)
            .run()
            .map_err(|e| format!("wsl --update の起動に失敗しました: {e}"))?;

        if status.success() {
            need_wsl_shutdown = true;
        } else if opts.update_wsl {
            return Err(format!(
                "wsl --update が終了コード {} で失敗しました（管理者権限のコマンドプロンプトから再実行してください）",
                status.code()
            ));
        } else {
            Console::write_line(&format!(
                "  [注意] wsl --update が完了しませんでした (code: {})。現行バージョンのまま続行します。",
                status.code()
            ));
        }
    }

    if opts.enable_virtiofs && !opts.check_only {
        if ensure_virtiofs_wslconfig()? {
            need_wsl_shutdown = true;
        }
    } else {
        report_wslconfig_status();
    }

    if need_wsl_shutdown {
        Console::write_line(
            "  WSL 再起動     : 新しいカーネル・設定を反映するため `wsl.exe --shutdown` を実行しています...",
        );
        let _ = ProcessStartInfo::new("wsl.exe")
            .env("WSL_UTF8", "1")
            .arg("--shutdown")
            .kill_on_parent_exit(true)
            .output();
        ver_info = query_wsl_version_info()?;
    }

    Console::write_line(&format!(
        "  WSL バージョン : {} (Kernel: {})",
        if ver_info.wsl_version.is_empty() {
            "不明"
        } else {
            &ver_info.wsl_version
        },
        if ver_info.kernel_version.is_empty() {
            "不明"
        } else {
            &ver_info.kernel_version
        }
    ));

    let mut distros = list_wsl_distros()?;
    let original_default = distros
        .iter()
        .find(|d| d.is_default)
        .map(|d| d.name.clone());

    if distros.is_empty() {
        Console::write_line("  既存の WSL 環境: (なし)");
    } else {
        Console::write_line("  既存の WSL 環境:");
        for d in &distros {
            let mark = if d.is_default { "*" } else { " " };
            Console::write_line(&format!(
                "    [{mark}] {} (State: {}, WSL{})",
                d.name, d.state, d.version
            ));
        }
    }

    if opts.reset && !opts.check_only {
        if opts.target.includes_debian() {
            unregister_if_exists(&distros, DEBIAN_DISTRO)?;
        }
        if opts.target.includes_alpine() {
            unregister_if_exists(&distros, ALPINE_DISTRO)?;
        }
        distros = list_wsl_distros()?;
    }

    let mut missing_items = 0usize;
    let mut verified_envs: Vec<VerifiedEnv> = Vec::new();

    // ------------------------------------------------------------------------
    // [2/4] dotrs-debian (Debian trixie-slim: glibc / Ubuntu互換 / WSLg Wayland対応)
    // ------------------------------------------------------------------------
    Console::write_line(
        "\n--- [2/4] dotrs-debian (Debian slim: glibc / Ubuntu互換 / WSLg対応) ---",
    );
    if opts.target.includes_debian() {
        match process_environment(
            DistroFlavor::DebianGlibc,
            opts.check_only,
            &distros,
            &win_cwd,
            &wsl_storage_root,
            &cache_dir,
        )? {
            Some(env_info) => verified_envs.push(env_info),
            None => missing_items += 1,
        }
        distros = list_wsl_distros()?;
    } else {
        Console::write_line("  スキップ (--target 指定により対象外)");
    }

    // ------------------------------------------------------------------------
    // [3/4] dotrs-alpine (Alpine minirootfs: musl / OpenWrt互換 / CLI必須ゲート)
    // ------------------------------------------------------------------------
    Console::write_line(
        "\n--- [3/4] dotrs-alpine (Alpine Linux: musl / OpenWrt互換 / CLI必須検証) ---",
    );
    if opts.target.includes_alpine() {
        match process_environment(
            DistroFlavor::AlpineMusl,
            opts.check_only,
            &distros,
            &win_cwd,
            &wsl_storage_root,
            &cache_dir,
        )? {
            Some(env_info) => verified_envs.push(env_info),
            None => missing_items += 1,
        }
        distros = list_wsl_distros()?;
    } else {
        Console::write_line("  スキップ (--target 指定により対象外)");
    }

    // 既存の既定ディストリビューション (docker-desktop 等) が変わっていれば元に戻す
    if !opts.check_only
        && let Some(orig) = &original_default
        && distros.iter().any(|d| d.name.eq_ignore_ascii_case(orig))
    {
        let still_default = distros
            .iter()
            .any(|d| d.is_default && d.name.eq_ignore_ascii_case(orig));
        if !still_default {
            let _ = ProcessStartInfo::new("wsl.exe")
                .env("WSL_UTF8", "1")
                .args(["--set-default", orig])
                .kill_on_parent_exit(true)
                .output();
            Console::write_line(&format!(
                "\n  [保護] 既定の WSL 環境を元の '{orig}' に維持しました"
            ));
        }
    }

    // ------------------------------------------------------------------------
    // [4/4] サマリー出力と target/wsl-env.json の保存
    // ------------------------------------------------------------------------
    Console::write_line("\n--- [4/4] 結果サマリー ---");
    if opts.check_only {
        if missing_items == 0 {
            Console::write_line(&format!(
                "[診断結果] 対象環境はすべて構築・検証済みです！（総所要時間: {:.3} 秒）",
                total_sw.elapsed().total_secs_f64()
            ));
        } else {
            Console::write_line(&format!(
                "[診断結果] 未構築の環境が {missing_items} 件あります（変更は行っていません。総所要時間: {:.3} 秒）",
                total_sw.elapsed().total_secs_f64()
            ));
            Console::write_line(
                "構築を実行する場合は `--check` を外して `cargo setup-wsl` を実行してください。",
            );
        }
        return Ok(0);
    }

    Directory::create_all("target")
        .map_err(|e| format!("target ディレクトリの準備に失敗しました: {e}"))?;

    let wsl_workspace = query_wsl_workspace_path(
        verified_envs
            .first()
            .map(|e| e.name)
            .unwrap_or(DEBIAN_DISTRO),
        &win_cwd,
    );

    let mut envs_obj = JsonObject::new();
    for env in &verified_envs {
        let mut item = JsonObject::new();
        item.insert("libc", env.libc_kind);
        item.insert("user", env.linux_user.as_str());
        item.insert("rustc", env.rustc_version.as_str());
        item.insert("cargo", env.cargo_version.as_str());
        item.insert("target_dir", env.target_dir.as_str());
        item.insert("wslg_wayland", env.wslg_wayland);
        envs_obj.insert(env.name, JsonValue::Object(item));
    }

    let mut meta = JsonObject::new();
    meta.insert("wsl_version", ver_info.wsl_version.as_str());
    meta.insert("kernel_version", ver_info.kernel_version.as_str());
    meta.insert("windows_rustc", win_rustc.as_str());
    meta.insert("wsl_workspace_dir", wsl_workspace.as_str());
    meta.insert("primary_distro", DEBIAN_DISTRO);
    meta.insert("musl_distro", ALPINE_DISTRO);
    meta.insert("environments", JsonValue::Object(envs_obj));
    meta.insert("verified_at_utc", UtcDateTime::now().to_iso8601());

    let env_file = Path::combine("target", "wsl-env.json");
    File::write_all_text(&env_file, &JsonValue::Object(meta).to_string_pretty())
        .map_err(|e| format!("target/wsl-env.json の保存に失敗しました: {e}"))?;

    Console::write_line(&format!("  構成情報出力先 : {}", env_file.as_str()));
    Console::write_line(&format!(
        "\n軽量マルチ Linux 環境 (Debian + Alpine) の構築と実機スモークテストが完了しました！（総所要時間: {:.3} 秒）",
        total_sw.elapsed().total_secs_f64()
    ));
    Ok(0)
}

fn query_wsl_version_info() -> Result<WslVersionInfo, String> {
    let ver_out = match ProcessStartInfo::new("wsl.exe")
        .env("WSL_UTF8", "1")
        .arg("--version")
        .kill_on_parent_exit(true)
        .output()
    {
        Ok(o) => o,
        Err(e) if e.kind() == IoErrorKind::NotFound => {
            return Err(String::from(
                "wsl.exe が見つかりません。管理者権限の PowerShell で `wsl --install --no-distribution` を実行してください。",
            ));
        }
        Err(e) => return Err(format!("wsl.exe --version の実行に失敗しました: {e}")),
    };

    if !ver_out.success() {
        return Err(String::from(
            "WSL 基盤が有効化されていません。管理者権限で `wsl --install --no-distribution` を実行し、Windows を再起動してください。",
        ));
    }

    Ok(parse_wsl_version(&decode_auto_text(&ver_out.stdout)))
}

fn report_wslconfig_status() {
    let Some(profile) = Environment::get_var("USERPROFILE") else {
        return;
    };
    let path = Path::combine(&profile, ".wslconfig");
    if !File::exists(&path) {
        Console::write_line(
            "  .wslconfig     : なし (`--enable-virtiofs` 指定で virtiofs=true を設定可能)",
        );
        return;
    }
    match File::read_all_text(&path) {
        Ok(content)
            if content
                .lines()
                .any(|l| contains_ignore_ascii_case(l.trim(), "virtiofs")) =>
        {
            Console::write_line("  .wslconfig     : あり (virtiofs 設定済み)");
        }
        _ => {
            Console::write_line("  .wslconfig     : あり (既存設定を維持)");
        }
    }
}

fn ensure_virtiofs_wslconfig() -> Result<bool, String> {
    let profile = Environment::get_var("USERPROFILE")
        .ok_or_else(|| String::from("USERPROFILE 環境変数を取得できませんでした"))?;
    let path = Path::combine(&profile, ".wslconfig");

    if !File::exists(&path) {
        File::write_all_text(&path, "[wsl2]\r\nvirtiofs=true\r\n")
            .map_err(|e| format!(".wslconfig の作成に失敗しました: {e}"))?;
        Console::write_line(&format!(
            "  .wslconfig     : 作成完了 ({} に virtiofs=true を設定)",
            path.as_str()
        ));
        return Ok(true);
    }

    let existing = File::read_all_text(&path)
        .map_err(|e| format!(".wslconfig の読み取りに失敗しました: {e}"))?;
    if existing
        .lines()
        .any(|line| contains_ignore_ascii_case(line.trim(), "virtiofs"))
    {
        Console::write_line("  .wslconfig     : 既に virtiofs が記述されているため維持します");
        return Ok(false);
    }

    let mut out = String::with_capacity(existing.len() + 32);
    let mut inserted = false;
    for line in existing.lines() {
        out.push_str(line);
        out.push_str("\r\n");
        if !inserted && line.trim().eq_ignore_ascii_case("[wsl2]") {
            out.push_str("virtiofs=true\r\n");
            inserted = true;
        }
    }
    if !inserted {
        if !out.is_empty() && !out.ends_with("\r\n\r\n") {
            out.push_str("\r\n");
        }
        out.push_str("[wsl2]\r\nvirtiofs=true\r\n");
    }

    File::write_all_text(&path, &out)
        .map_err(|e| format!(".wslconfig の更新に失敗しました: {e}"))?;
    Console::write_line("  .wslconfig     : [wsl2] に virtiofs=true を追記しました");
    Ok(true)
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if h.len() < n.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn process_environment(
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

fn unregister_if_exists(distros: &[WslDistro], name: &str) -> Result<(), String> {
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

fn clear_cache_files(cache_dir: &PathBuf) {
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

fn resolve_wsl_storage_root() -> Result<PathBuf, String> {
    if let Some(local_app) = Environment::get_var("LOCALAPPDATA") {
        let root = Path::combine(&local_app, r"dotrs\wsl");
        return Ok(root);
    }
    if let Some(profile) = Environment::get_var("USERPROFILE") {
        let root = Path::combine(&profile, r"AppData\Local\dotrs\wsl");
        return Ok(root);
    }
    Err(String::from(
        "環境変数 LOCALAPPDATA / USERPROFILE を取得できませんでした",
    ))
}

fn query_wsl_workspace_path(distro: &str, win_cwd: &str) -> String {
    let fallback = windows_path_to_wsl_fallback(win_cwd);
    match run_wsl_script(distro, Some("dotrs"), "wslpath -u \"$1\"", &[win_cwd]) {
        Ok(out) if out.success() => {
            let text = decode_auto_text(&out.stdout);
            let trimmed = text.trim();
            if trimmed.is_empty() {
                fallback
            } else {
                String::from(trimmed)
            }
        }
        _ => fallback,
    }
}

fn query_windows_rustc() -> Option<String> {
    let out = ProcessStartInfo::new("rustc")
        .arg("--version")
        .kill_on_parent_exit(true)
        .output()
        .ok()?;
    if !out.success() {
        return None;
    }
    let text = decode_auto_text(&out.stdout);
    text.lines().next().map(|s| String::from(s.trim()))
}

fn list_wsl_distros() -> Result<Vec<WslDistro>, String> {
    let out = ProcessStartInfo::new("wsl.exe")
        .env("WSL_UTF8", "1")
        .args(["--list", "--verbose"])
        .kill_on_parent_exit(true)
        .output()
        .map_err(|e| format!("wsl --list --verbose の実行に失敗しました: {e}"))?;
    if !out.success() {
        return Ok(Vec::new());
    }
    Ok(parse_wsl_distros(&decode_auto_text(&out.stdout)))
}

fn parse_wsl_version(text: &str) -> WslVersionInfo {
    let mut wsl_version = String::new();
    let mut kernel_version = String::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(val) = split_colon_value(line) {
            if wsl_version.is_empty() {
                wsl_version = String::from(val);
            } else if kernel_version.is_empty() {
                kernel_version = String::from(val);
                break;
            }
        }
    }

    let major = wsl_version
        .split('.')
        .next()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);

    WslVersionInfo {
        wsl_version,
        kernel_version,
        major,
    }
}

fn split_colon_value(line: &str) -> Option<&str> {
    if let Some((_, rhs)) = line.split_once(':') {
        return Some(rhs.trim());
    }
    if let Some((_, rhs)) = line.split_once('：') {
        return Some(rhs.trim());
    }
    None
}

fn parse_wsl_distros(text: &str) -> Vec<WslDistro> {
    let mut list = Vec::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim_matches(|c: char| c == '\0' || c.is_whitespace());
        if trimmed.is_empty() {
            continue;
        }
        let (is_default, rest) = match trimmed.strip_prefix('*') {
            Some(after_star) => (true, after_star.trim_start()),
            None => (false, trimmed),
        };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }
        let (Some(&name_s), Some(&state_s), Some(&ver_str)) = (
            tokens.first(),
            tokens.get(tokens.len().saturating_sub(2)),
            tokens.last(),
        ) else {
            continue;
        };
        let Ok(version) = ver_str.parse::<u32>() else {
            continue;
        };
        let name = String::from(name_s);
        let state = String::from(state_s);
        list.push(WslDistro {
            name,
            state,
            version,
            is_default,
        });
    }
    list
}

fn decode_auto_text(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if bytes.starts_with(&[0xFF, 0xFE])
        || (bytes.len().is_multiple_of(2) && bytes.iter().skip(1).step_by(2).any(|&b| b == 0))
    {
        return String::from(
            ProcessEncoding::Utf16Le
                .decode_lossy(bytes)
                .trim_matches('\0'),
        );
    }
    if !bytes.contains(&0)
        && let Ok(utf8) = ProcessEncoding::Utf8.decode(bytes)
    {
        return utf8;
    }
    ProcessEncoding::Console.decode_lossy(bytes)
}

fn strip_verbatim_prefix(path: &str) -> &str {
    path.strip_prefix(r"\\?\").unwrap_or(path)
}

fn windows_path_to_wsl_fallback(win_path: &str) -> String {
    let clean = strip_verbatim_prefix(win_path);
    let bytes = clean.as_bytes();
    if let (Some(&drive_b), Some(&b':'), Some(after_colon)) =
        (bytes.first(), bytes.get(1), clean.get(2..))
        && drive_b.is_ascii_alphabetic()
    {
        let drive = (drive_b as char).to_ascii_lowercase();
        let rest = after_colon
            .trim_start_matches(['\\', '/'])
            .replace('\\', "/");
        if rest.is_empty() {
            format!("/mnt/{drive}")
        } else {
            format!("/mnt/{drive}/{rest}")
        }
    } else {
        clean.replace('\\', "/")
    }
}

fn run_wsl_script(
    distro: &str,
    user: Option<&str>,
    script: &str,
    script_args: &[&str],
) -> IoResult<ProcessOutput> {
    let lf_script = script.replace("\r\n", "\n");
    let mut info = ProcessStartInfo::new("wsl.exe")
        .env("WSL_UTF8", "1")
        .args(["-d", distro]);
    if let Some(u) = user {
        info = info.args(["-u", u]);
    }
    info = info.args(["--", "sh", "-s", "--"]);
    for &a in script_args {
        info = info.arg(a);
    }

    let mut child = info
        .stdin(Stdio::Piped)
        .stdout(Stdio::Piped)
        .stderr(Stdio::Piped)
        .kill_on_parent_exit(true)
        .start()?;

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(lf_script.as_bytes())
            && e.kind() != IoErrorKind::BrokenPipe
        {
            return Err(e);
        }
        let _ = stdin.flush();
    }
    child.wait_with_output()
}

fn run_wsl_interactive(
    distro: &str,
    user: Option<&str>,
    script: &str,
    script_args: &[&str],
) -> IoResult<ExitStatus> {
    let lf_script = script.replace("\r\n", "\n");
    let mut info = ProcessStartInfo::new("wsl.exe")
        .env("WSL_UTF8", "1")
        .args(["-d", distro]);
    if let Some(u) = user {
        info = info.args(["-u", u]);
    }
    info = info.args(["--", "sh", "-s", "--"]);
    for &a in script_args {
        info = info.arg(a);
    }

    let mut child = info
        .stdin(Stdio::Piped)
        .stdout(Stdio::Inherit)
        .stderr(Stdio::Inherit)
        .kill_on_parent_exit(true)
        .start()?;

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(lf_script.as_bytes())
            && e.kind() != IoErrorKind::BrokenPipe
        {
            return Err(e);
        }
        let _ = stdin.flush();
    }
    child.wait()
}
