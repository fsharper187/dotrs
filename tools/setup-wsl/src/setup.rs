use dotrs::prelude::*;

use crate::distro::{clear_cache_files, process_environment, unregister_if_exists};
use crate::wsl::{
    list_wsl_distros, query_windows_rustc, query_wsl_version_info, query_wsl_workspace_path,
    resolve_wsl_storage_root, strip_verbatim_prefix,
};

pub(super) const DEBIAN_DISTRO: &str = "dotrs-debian";
pub(super) const ALPINE_DISTRO: &str = "dotrs-alpine";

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
pub(super) enum DistroFlavor {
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

pub(super) struct WslVersionInfo {
    pub(super) wsl_version: String,
    pub(super) kernel_version: String,
    pub(super) major: u32,
}

pub(super) struct WslDistro {
    pub(super) name: String,
    pub(super) state: String,
    pub(super) version: u32,
    pub(super) is_default: bool,
}

pub(super) struct VerifiedEnv {
    pub(super) name: &'static str,
    pub(super) libc_kind: &'static str,
    pub(super) linux_user: String,
    pub(super) rustc_version: String,
    pub(super) cargo_version: String,
    pub(super) target_dir: String,
    pub(super) wslg_wayland: bool,
}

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
