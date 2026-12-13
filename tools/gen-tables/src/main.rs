#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![windows_subsystem = "console"]

extern crate alloc;

mod ebcdic_emit;
mod ebcdic_parse;
mod jis_emit;
mod jis_parse;
mod width_gen;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Net::Http::HttpClient;
use dotrs::prelude::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum GenTarget {
    Jis,
    Ebcdic,
    Width,
    All,
}

struct CliOptions {
    target: GenTarget,
    check_only: bool,
    refresh_cache: bool,
    no_os_check: bool,
    show_help: bool,
    input_dir: Option<PathBuf>,
    output_dir: Option<PathBuf>,
}

const CP932_URLS: &[&str] =
    &["https://www.unicode.org/Public/MAPPINGS/VENDORS/MICSFT/WINDOWS/CP932.TXT"];
const JIS0208_URLS: &[&str] = &[
    "https://encoding.spec.whatwg.org/index-jis0208.txt",
    "https://raw.githubusercontent.com/whatwg/encoding/main/index-jis0208.txt",
];
const JIS0212_URLS: &[&str] = &[
    "https://encoding.spec.whatwg.org/index-jis0212.txt",
    "https://raw.githubusercontent.com/whatwg/encoding/main/index-jis0212.txt",
];
const IBM930_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/unicode-org/icu/main/icu4c/source/data/mappings/ibm-930_P120-1999.ucm",
    "https://raw.githubusercontent.com/unicode-org/icu-data/main/charset/data/ucm/ibm-930_P120-1999.ucm",
];
const IBM939_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/unicode-org/icu/main/icu4c/source/data/mappings/ibm-939_P120-1999.ucm",
    "https://raw.githubusercontent.com/unicode-org/icu-data/main/charset/data/ucm/ibm-939_P120-1999.ucm",
];
const EAST_ASIAN_WIDTH_URLS: &[&str] = &[
    "https://www.unicode.org/Public/16.0.0/ucd/EastAsianWidth.txt",
    "https://www.unicode.org/Public/UCD/latest/ucd/EastAsianWidth.txt",
];
const UNICODE_DATA_URLS: &[&str] = &[
    "https://www.unicode.org/Public/16.0.0/ucd/UnicodeData.txt",
    "https://www.unicode.org/Public/UCD/latest/ucd/UnicodeData.txt",
];

fn print_help() {
    Console::write_line("dotrs-gen-tables - dotrs 標準ライブラリ定数テーブル生成・検証ツール");
    Console::write_line("");
    Console::write_line("使い方:");
    Console::write_line("  cargo gen-tables [jis | ebcdic | width | all] [オプション]");
    Console::write_line("");
    Console::write_line("サブコマンド:");
    Console::write_line(
        "  jis               日本語 2 段定数表 (jis_dec / jis_enc_lo / jis_enc_hi) を生成・検証",
    );
    Console::write_line(
        "  ebcdic            EBCDIC 2 段定数表 (ebcdic_sbcs / ebcdic_dbcs_dec / ebcdic_dbcs_enc) を生成・検証",
    );
    Console::write_line(
        "  width             東アジア文字表示幅定数表 (text/width/tables.rs) を生成・検証",
    );
    Console::write_line(
        "  all               jis / ebcdic / width のすべてを生成・検証（サブコマンド省略時の既定）",
    );
    Console::write_line("");
    Console::write_line("オプション:");
    Console::write_line("  --check           既存ファイルを書換えず一致検証 (--check-only と同義)");
    Console::write_line(
        "  --refresh         キャッシュを無視して HTTPS で再取得 (--refresh-cache / --purge-cache と同義)",
    );
    Console::write_line("  --input-dir DIR   HTTPS 取得を行わず指定フォルダの標準データを使用");
    Console::write_line(
        "  --output-dir DIR  出力先フォルダを上書き指定 (既定: crates/dotrs-core/src/text/encoding/tables)",
    );
    Console::write_line("  --no-os-check     OS ネイティブ変換との突合検証をスキップ");
    Console::write_line("  -h, --help        このヘルプを表示");
}

fn parse_args(args: &[String]) -> Result<CliOptions, String> {
    let mut opts = CliOptions {
        target: GenTarget::All,
        check_only: false,
        refresh_cache: false,
        no_os_check: false,
        show_help: false,
        input_dir: None,
        output_dir: None,
    };

    let mut idx = 1usize;
    if let Some(first) = args.get(idx)
        && !first.starts_with('-')
    {
        opts.target = match first.as_str() {
            "jis" => GenTarget::Jis,
            "ebcdic" => GenTarget::Ebcdic,
            "width" => GenTarget::Width,
            "all" => GenTarget::All,
            _ => {
                return Err(format!(
                    "未知のサブコマンドです: {first}（'jis', 'ebcdic', 'width', 'all' のいずれかを指定してください）"
                ));
            }
        };
        idx = idx.saturating_add(1);
    }

    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
            "-h" | "--help" => {
                opts.show_help = true;
                return Ok(opts);
            }
            "--check" | "--check-only" => opts.check_only = true,
            "--refresh" | "--refresh-cache" | "--purge-cache" => opts.refresh_cache = true,
            "--no-os-check" => opts.no_os_check = true,
            "--input-dir" => {
                idx = idx.saturating_add(1);
                let Some(val) = args.get(idx) else {
                    return Err(String::from(
                        "--input-dir にはディレクトリパスを指定してください",
                    ));
                };
                opts.input_dir = Some(PathBuf::from(val.as_str()));
            }
            "--output-dir" => {
                idx = idx.saturating_add(1);
                let Some(val) = args.get(idx) else {
                    return Err(String::from(
                        "--output-dir にはディレクトリパスを指定してください",
                    ));
                };
                opts.output_dir = Some(PathBuf::from(val.as_str()));
            }
            _ => return Err(format!("不明なオプションです: {arg}")),
        }
        idx = idx.saturating_add(1);
    }

    Ok(opts)
}

fn find_workspace_root() -> Result<PathBuf, String> {
    let mut dir = Environment::current_dir()
        .map_err(|e| format!("カレントディレクトリの取得に失敗しました: {e}"))?;
    for _ in 0..5 {
        let marker = dir.join("crates").join("dotrs-core").join("Cargo.toml");
        if File::exists(&marker) {
            return Ok(dir);
        }
        let Some(parent) = dir.parent() else {
            break;
        };
        let next = parent.to_path_buf();
        if next.as_str().is_empty() || next == dir {
            break;
        }
        dir = next;
    }
    Err(String::from(
        "dotrs ワークスペースルート (crates/dotrs-core/Cargo.toml) が見つかりませんでした",
    ))
}

fn resolve_cache_dir(workspace_root: &PathBuf) -> PathBuf {
    if let Some(target_dir) = Environment::get_var("CARGO_TARGET_DIR")
        && !target_dir.trim().is_empty()
    {
        return PathBuf::from(target_dir).join("gen-tables-cache");
    }
    workspace_root.join("target").join("gen-tables-cache")
}

fn download_with_fallback(
    client: &HttpClient,
    name: &str,
    urls: &[&str],
) -> Result<String, String> {
    let mut last_err = String::from("URL が設定されていません");
    for &url in urls {
        Console::write_line(&format!("  ダウンロード中: {url}"));
        match client.get_string(url) {
            Ok(body) if !body.trim().is_empty() => return Ok(body),
            Ok(_) => {
                last_err = format!("{url} から空のレスポンスが返されました");
            }
            Err(err) => {
                last_err = format!("{url} の取得に失敗しました: {err}");
            }
        }
    }
    Err(format!("{name} の HTTPS 取得に失敗しました ({last_err})"))
}

fn load_or_fetch_file(
    client_opt: &mut Option<HttpClient>,
    cache_dir: &PathBuf,
    input_dir: Option<&PathBuf>,
    refresh: bool,
    file_name: &str,
    urls: &[&str],
) -> Result<String, String> {
    if let Some(dir) = input_dir {
        let path = dir.join(file_name);
        return File::read_all_text(&path)
            .map_err(|e| format!("入力ファイル {} の読込に失敗しました: {e}", path.as_str()));
    }

    let cache_path = cache_dir.join(file_name);
    if !refresh && File::exists(&cache_path) {
        Console::write_line(&format!("キャッシュを使用: {}", cache_path.as_str()));
        return File::read_all_text(&cache_path).map_err(|e| {
            format!(
                "キャッシュファイル {} の読込に失敗しました: {e}",
                cache_path.as_str()
            )
        });
    }

    if client_opt.is_none() {
        let built = HttpClient::builder()
            .user_agent("dotrs-gen-tables/0.1")
            .and_then(|b| b.default_header("Accept-Encoding", "identity"))
            .map_err(|e| format!("HttpClient の初期化に失敗しました: {e}"))?
            .build();
        *client_opt = Some(built);
    }

    let Some(client) = client_opt.as_ref() else {
        return Err(String::from("HttpClient インスタンスの取得に失敗しました"));
    };
    let text = download_with_fallback(client, file_name, urls)?;

    Directory::create_all(cache_dir).map_err(|e| {
        format!(
            "キャッシュディレクトリ {} の作成に失敗しました: {e}",
            cache_dir.as_str()
        )
    })?;
    File::write_all_text(&cache_path, &text).map_err(|e| {
        format!(
            "キャッシュファイル {} の保存に失敗しました: {e}",
            cache_path.as_str()
        )
    })?;
    Ok(text)
}

fn run_jis(
    opts: &CliOptions,
    client_opt: &mut Option<HttpClient>,
    cache_dir: &PathBuf,
    output_dir: &PathBuf,
) -> Result<(), String> {
    let input_ref = opts.input_dir.as_ref();
    let cp932_txt = load_or_fetch_file(
        client_opt,
        cache_dir,
        input_ref,
        opts.refresh_cache,
        "CP932.TXT",
        CP932_URLS,
    )?;
    let jis0208_txt = load_or_fetch_file(
        client_opt,
        cache_dir,
        input_ref,
        opts.refresh_cache,
        "index-jis0208.txt",
        JIS0208_URLS,
    )?;
    let jis0212_txt = load_or_fetch_file(
        client_opt,
        cache_dir,
        input_ref,
        opts.refresh_cache,
        "index-jis0212.txt",
        JIS0212_URLS,
    )?;
    let tables =
        jis_parse::build_and_verify(&cp932_txt, &jis0208_txt, &jis0212_txt, !opts.no_os_check)?;
    jis_emit::emit_or_check(&tables, output_dir, opts.check_only)
}

fn run_ebcdic(
    opts: &CliOptions,
    client_opt: &mut Option<HttpClient>,
    cache_dir: &PathBuf,
    output_dir: &PathBuf,
) -> Result<(), String> {
    let input_ref = opts.input_dir.as_ref();
    let ucm930_txt = load_or_fetch_file(
        client_opt,
        cache_dir,
        input_ref,
        opts.refresh_cache,
        "ibm-930_P120-1999.ucm",
        IBM930_URLS,
    )?;
    let ucm939_txt = load_or_fetch_file(
        client_opt,
        cache_dir,
        input_ref,
        opts.refresh_cache,
        "ibm-939_P120-1999.ucm",
        IBM939_URLS,
    )?;
    let tables = ebcdic_parse::build_and_verify(&ucm930_txt, &ucm939_txt, !opts.no_os_check)?;
    ebcdic_emit::emit_or_check(&tables, output_dir, opts.check_only)
}

fn run_width(
    opts: &CliOptions,
    client_opt: &mut Option<HttpClient>,
    cache_dir: &PathBuf,
    output_dir: &PathBuf,
) -> Result<(), String> {
    let input_ref = opts.input_dir.as_ref();
    let eaw_txt = load_or_fetch_file(
        client_opt,
        cache_dir,
        input_ref,
        opts.refresh_cache,
        "EastAsianWidth.txt",
        EAST_ASIAN_WIDTH_URLS,
    )?;
    let unicode_data_txt = load_or_fetch_file(
        client_opt,
        cache_dir,
        input_ref,
        opts.refresh_cache,
        "UnicodeData.txt",
        UNICODE_DATA_URLS,
    )?;
    let tables = width_gen::build_and_verify(&eaw_txt, &unicode_data_txt)?;
    width_gen::emit_or_check(&tables, output_dir, opts.check_only)
}

fn execute(opts: &CliOptions) -> Result<(), String> {
    let workspace_root = find_workspace_root()?;
    let cache_dir = resolve_cache_dir(&workspace_root);
    let encoding_output_dir = match &opts.output_dir {
        Some(dir) => dir.clone(),
        None => workspace_root
            .join("crates")
            .join("dotrs-core")
            .join("src")
            .join("text")
            .join("encoding")
            .join("tables"),
    };
    let width_output_dir = match &opts.output_dir {
        Some(dir) => dir.clone(),
        None => workspace_root
            .join("crates")
            .join("dotrs-core")
            .join("src")
            .join("text")
            .join("width"),
    };
    let mut client_opt: Option<HttpClient> = None;
    match opts.target {
        GenTarget::Jis => run_jis(opts, &mut client_opt, &cache_dir, &encoding_output_dir),
        GenTarget::Ebcdic => run_ebcdic(opts, &mut client_opt, &cache_dir, &encoding_output_dir),
        GenTarget::Width => run_width(opts, &mut client_opt, &cache_dir, &width_output_dir),
        GenTarget::All => {
            run_jis(opts, &mut client_opt, &cache_dir, &encoding_output_dir)?;
            run_ebcdic(opts, &mut client_opt, &cache_dir, &encoding_output_dir)?;
            run_width(opts, &mut client_opt, &cache_dir, &width_output_dir)
        }
    }
}

fn run() -> u32 {
    let args: Vec<String> = Environment::args();
    let opts = match parse_args(&args) {
        Ok(o) => o,
        Err(msg) => {
            Console::write_error_line(&format!("引数エラー: {msg}"));
            print_help();
            return 2;
        }
    };

    if opts.show_help {
        print_help();
        return 0;
    }

    match execute(&opts) {
        Ok(()) => 0,
        Err(msg) => {
            Console::write_error_line(&format!("エラー: {msg}"));
            1
        }
    }
}

dotrs::entry!(run);
