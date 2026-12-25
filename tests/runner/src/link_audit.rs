use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const FORBIDDEN_LIBS: &[&str] = &[
    "ws2_32.dll",
    "secur32.dll",
    "crypt32.dll",
    "ncrypt.dll",
    "libssl",
    "libcrypto",
];

#[derive(Clone, Copy)]
enum AuditProfile {
    Minimal,
    Offline,
}

impl AuditProfile {
    const fn label(self) -> &'static str {
        match self {
            Self::Minimal => "minimal cdylib",
            Self::Offline => "offline cdylib (toml/yaml/xml/compression/crypto/pqc/rsa/numerics)",
        }
    }

    const fn pkg_name(self) -> &'static str {
        match self {
            Self::Minimal => "dotrs-minimal-cdylib-audit",
            Self::Offline => "dotrs-offline-cdylib-audit",
        }
    }

    const fn lib_stem(self) -> &'static str {
        match self {
            Self::Minimal => "dotrs_minimal_cdylib_audit",
            Self::Offline => "dotrs_offline_cdylib_audit",
        }
    }

    const fn features_toml(self) -> &'static str {
        match self {
            Self::Minimal => "[\"standalone-runtime\"]",
            Self::Offline => "[\"offline\"]",
        }
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("{prefix}-{pid}-{nanos}"));
        fs::create_dir_all(&dir)
            .map_err(|e| format!("監査用一時ディレクトリの作成に失敗しました: {e}"))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn normalize_slashes(s: &str) -> String {
    s.replace('\\', "/")
}

fn strip_verbatim(s: &str) -> &str {
    s.strip_prefix(r"\\?\").unwrap_or(s)
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

fn no_mangle_attr() -> &'static str {
    concat!("#[un", "safe(no_mangle)]")
}

fn generate_audit_cargo_toml(profile: AuditProfile, dotrs_path: &str) -> String {
    let pkg = profile.pkg_name();
    let feats = profile.features_toml();
    format!(
        "[package]\n\
         name = \"{pkg}\"\n\
         version = \"1.3.0\"\n\
         edition = \"2024\"\n\
         \n\
         [lib]\n\
         crate-type = [\"cdylib\"]\n\
         \n\
         [workspace]\n\
         \n\
         [dependencies]\n\
         dotrs = {{ path = \"{dotrs_path}\", default-features = false, features = {feats} }}\n\
         \n\
         [profile.release]\n\
         panic = \"abort\"\n\
         opt-level = \"z\"\n\
         lto = true\n\
         codegen-units = 1\n\
         strip = \"symbols\"\n"
    )
}

fn generate_audit_cargo_config() -> &'static str {
    "[target.x86_64-pc-windows-msvc]\n\
     linker = \"rust-lld.exe\"\n\
     rustflags = [\"-C\", \"link-arg=/NOENTRY\"]\n\
     \n\
     [target.x86_64-unknown-linux-musl]\n\
     rustflags = [\"-C\", \"target-feature=-crt-static\"]\n\
     \n\
     [target.aarch64-unknown-linux-musl]\n\
     rustflags = [\"-C\", \"target-feature=-crt-static\"]\n"
}

fn generate_audit_lib_rs(profile: AuditProfile) -> String {
    let attr = no_mangle_attr();
    match profile {
        AuditProfile::Minimal => format!(
            "#![no_std]\n\
             \n\
             #[panic_handler]\n\
             fn audit_panic(_info: &core::panic::PanicInfo) -> ! {{\n\
                 dotrs::runtime::exit_process(101)\n\
             }}\n\
             \n\
             {attr}\n\
             pub extern \"C\" fn dotrs_minimal_audit_probe(x: f64) -> i32 {{\n\
                 let s = dotrs::System::Math::sin(x);\n\
                 let d = dotrs::System::Decimal::from_i64(42);\n\
                 let g_ok = dotrs::System::Guid::create().is_ok();\n\
                 if s.is_finite() && d.to_i64().is_some() && g_ok {{ 0 }} else {{ 1 }}\n\
             }}\n"
        ),
        AuditProfile::Offline => format!(
            "#![no_std]\n\
             \n\
             extern crate alloc;\n\
             \n\
             #[panic_handler]\n\
             fn audit_panic(_info: &core::panic::PanicInfo) -> ! {{\n\
                 dotrs::runtime::exit_process(101)\n\
             }}\n\
             \n\
             {attr}\n\
             pub extern \"C\" fn dotrs_offline_audit_probe(flag: u32) -> i32 {{\n\
                 let toml_ok = dotrs::System::Text::Toml::parse(\"k = 1\\n\").is_ok();\n\
                 let yaml_ok = dotrs::System::Text::Yaml::parse(\"k: 1\\n\").is_ok();\n\
                 let xml_ok = dotrs::System::Xml::XDocument::parse(\"<r>1</r>\").is_ok();\n\
                 let gz_ok = dotrs::System::IO::Compression::gzip_compress(\n\
                     b\"offline-audit\",\n\
                     dotrs::System::IO::Compression::CompressionLevel::Fastest,\n\
                 ).is_ok();\n\
                 let zstd_ok = dotrs::System::IO::Compression::zstd_compress(\n\
                     b\"offline-audit\",\n\
                     dotrs::System::IO::Compression::CompressionLevel::Fastest,\n\
                 ).is_ok();\n\
                 let tar_ok = dotrs::System::Formats::Tar::TarEntryType::RegularFile\n\
                     == dotrs::System::Formats::Tar::TarEntryType::RegularFile;\n\
                 let hash = dotrs::System::Security::Cryptography::Sha256::hash(b\"offline\");\n\
                 let sha3_hash = dotrs::System::Security::Cryptography::Sha3_256::hash(b\"offline\");\n\
                 let b2b_hash = dotrs::System::Security::Cryptography::Blake2b::hash_256(b\"offline\");\n\
                 let cbc_ok = dotrs::System::Security::Cryptography::AesCbc::encrypt_cbc_pkcs7(&[0u8; 16], &[0u8; 16], b\"offline\").is_ok();\n\
                 let rsa_pad_ok = dotrs::System::Security::Cryptography::RsaEncryptionPadding::oaep_sha256() == dotrs::System::Security::Cryptography::RsaEncryptionPadding::oaep(dotrs::System::Security::Cryptography::RsaHashAlgorithm::Sha256);\n\
                 let rsa_sig_pad_ok = dotrs::System::Security::Cryptography::RsaSignaturePadding::pss() == dotrs::System::Security::Cryptography::RsaSignaturePadding::Pss;\n\
                 let rsa_err_ok = dotrs::System::Security::Cryptography::Rsa::from_pkcs1_public_der(b\"invalid\").is_err();\n\
                 let pqc_kem_ok = dotrs::System::Security::Cryptography::MLKemAlgorithm::MLKem768.encapsulation_key_size_in_bytes() == 1184;\n\
                 let pqc_dsa_ok = dotrs::System::Security::Cryptography::MLDsaAlgorithm::MLDsa65.signature_size_in_bytes() == 3309;\n\
                 let pqc_slh_ok = dotrs::System::Security::Cryptography::SlhDsaAlgorithm::SlhDsaSha2_128f.signature_size_in_bytes() == 17088;\n\
                 let pqc_err_ok = dotrs::System::Security::Cryptography::MLKem::from_spki_der(b\"invalid\").is_err();\n\
                 let vec3 = dotrs::System::Numerics::Vector3::new(1.0, 2.0, 3.0);\n\
                 if flag == 99 {{\n\
                     return if dotrs::System::Text::Toml::read_document_from_file(\"__none__.toml\").is_err() {{ 0 }} else {{ 1 }};\n\
                 }}\n\
                 if toml_ok && yaml_ok && xml_ok && gz_ok && zstd_ok && tar_ok && hash.len() == 32 && sha3_hash.len() == 32 && b2b_hash.len() == 32 && cbc_ok && rsa_pad_ok && rsa_sig_pad_ok && rsa_err_ok && pqc_kem_ok && pqc_dsa_ok && pqc_slh_ok && pqc_err_ok && vec3.length() > 0.0 {{\n\
                     0\n\
                 }} else {{\n\
                     1\n\
                 }}\n\
             }}\n"
        ),
    }
}

fn check_forbidden_libs(
    env_label: &str,
    profile: AuditProfile,
    imports: &[String],
) -> Result<(), String> {
    let tag = format!("{env_label} / {}", profile.label());
    if imports.is_empty() {
        println!("  [{tag}] インポートライブラリ: (動的リンクなし / 0 件)");
    } else {
        println!("  [{tag}] 実測インポートライブラリ ({} 件):", imports.len());
        for lib in imports {
            println!("    - {lib}");
        }
    }
    let mut violations: Vec<String> = Vec::new();
    for lib in imports {
        let lower = lib.to_ascii_lowercase();
        for &banned in FORBIDDEN_LIBS {
            if lower.contains(banned) {
                violations.push(lib.clone());
                break;
            }
        }
    }
    if !violations.is_empty() {
        return Err(format!(
            "[{tag}] 禁止されている通信/TLS ライブラリがリンクされています: {}",
            violations.join(", ")
        ));
    }
    println!(
        "  PASS: [{tag}] Native Link Audit (ws2_32/secur32/crypt32/ncrypt/libssl/libcrypto すべて 0 件)"
    );
    Ok(())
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

fn parse_elf_needed(output: &str) -> Vec<String> {
    let mut libs: Vec<String> = Vec::new();
    for raw_line in output.lines() {
        if !raw_line.contains("(NEEDED)") {
            continue;
        }
        if let Some(start) = raw_line.find('[')
            && let Some(after) = raw_line.get(start.saturating_add(1)..)
            && let Some(end) = after.find(']')
            && let Some(name) = after.get(..end)
        {
            let trimmed = name.trim();
            if !trimmed.is_empty() && !libs.iter().any(|e| e == trimmed) {
                libs.push(String::from(trimmed));
            }
        }
    }
    libs
}

fn find_windows_llvm_readobj() -> Result<String, String> {
    if let Ok(out) = Command::new("llvm-readobj")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        && out.status.success()
    {
        return Ok(String::from("llvm-readobj"));
    }

    let sysroot_out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("rustc --print sysroot の実行に失敗しました: {e}"))?;
    if !sysroot_out.status.success() {
        return Err(String::from("rustc --print sysroot が失敗しました"));
    }
    let sysroot = String::from_utf8_lossy(&sysroot_out.stdout);
    let candidate = Path::new(sysroot.trim())
        .join("lib")
        .join("rustlib")
        .join("x86_64-pc-windows-msvc")
        .join("bin")
        .join("llvm-readobj.exe");
    if candidate.exists() {
        return Ok(candidate.to_string_lossy().into_owned());
    }
    Err(format!(
        "llvm-readobj.exe が見つかりませんでした (確認先: {})",
        candidate.display()
    ))
}

fn audit_local_cdylib_profile(
    workspace_root: &Path,
    env_label: &str,
    profile: AuditProfile,
    is_windows: bool,
) -> Result<(), String> {
    let dotrs_dir_buf = workspace_root.join("crates").join("dotrs");
    let dotrs_dir = normalize_slashes(strip_verbatim(&dotrs_dir_buf.to_string_lossy()));

    let tmp = TempDirGuard::create(profile.pkg_name())?;
    let cfg_dir = tmp.path().join(".cargo");
    let src_dir = tmp.path().join("src");
    fs::create_dir_all(&cfg_dir)
        .map_err(|e| format!(".cargo ディレクトリの作成に失敗しました: {e}"))?;
    fs::create_dir_all(&src_dir)
        .map_err(|e| format!("src ディレクトリの作成に失敗しました: {e}"))?;

    fs::write(
        tmp.path().join("Cargo.toml"),
        generate_audit_cargo_toml(profile, &dotrs_dir),
    )
    .map_err(|e| format!("監査用 Cargo.toml の作成に失敗しました: {e}"))?;
    fs::write(cfg_dir.join("config.toml"), generate_audit_cargo_config())
        .map_err(|e| format!("監査用 config.toml の作成に失敗しました: {e}"))?;
    fs::write(src_dir.join("lib.rs"), generate_audit_lib_rs(profile))
        .map_err(|e| format!("監査用 src/lib.rs の作成に失敗しました: {e}"))?;

    let audit_target = workspace_root.join("target").join("cdylib-audit");
    let build_out = Command::new("cargo")
        .current_dir(tmp.path())
        .env("CARGO_TARGET_DIR", &audit_target)
        .args(["build", "--release", "--lib"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("[{env_label}] cdylib ビルド起動に失敗しました: {e}"))?;
    if !build_out.status.success() {
        return Err(format!(
            "[{env_label} / {}] cdylib ビルドに失敗しました:\n{}",
            profile.label(),
            String::from_utf8_lossy(&build_out.stderr)
        ));
    }

    if is_windows {
        let dll_path = audit_target
            .join("release")
            .join(format!("{}.dll", profile.lib_stem()));
        let readobj = find_windows_llvm_readobj()?;
        let inspect_out = Command::new(&readobj)
            .args(["--coff-imports", &dll_path.to_string_lossy()])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("llvm-readobj の実行に失敗しました: {e}"))?;
        if !inspect_out.status.success() {
            return Err(format!(
                "llvm-readobj --coff-imports が失敗しました:\n{}",
                String::from_utf8_lossy(&inspect_out.stderr)
            ));
        }
        let imports = parse_coff_imports(&String::from_utf8_lossy(&inspect_out.stdout));
        check_forbidden_libs(env_label, profile, &imports)
    } else {
        let so_path = audit_target
            .join("release")
            .join(format!("lib{}.so", profile.lib_stem()));
        let inspect_out = Command::new("readelf")
            .args(["-d", &so_path.to_string_lossy()])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("readelf の実行に失敗しました: {e}"))?;
        if !inspect_out.status.success() {
            return Err(format!(
                "readelf -d が失敗しました:\n{}",
                String::from_utf8_lossy(&inspect_out.stderr)
            ));
        }
        let imports = parse_elf_needed(&String::from_utf8_lossy(&inspect_out.stdout));
        check_forbidden_libs(env_label, profile, &imports)
    }
}

/// Windows ネイティブ環境で `minimal` および `offline` の 2 種の `cdylib` を監査します。
#[allow(dead_code)]
pub(crate) fn audit_windows_cdylibs(workspace_root: &Path) -> Result<(), String> {
    println!("--- [Windows MSVC] Native Link Audit (minimal / offline cdylib 機械監査) ---");
    audit_local_cdylib_profile(workspace_root, "Windows MSVC", AuditProfile::Minimal, true)?;
    audit_local_cdylib_profile(workspace_root, "Windows MSVC", AuditProfile::Offline, true)
}

/// Linux ネイティブ環境で `minimal` および `offline` の 2 種の `cdylib` を監査します。
#[allow(dead_code)]
pub(crate) fn audit_linux_native_cdylibs(workspace_root: &Path) -> Result<(), String> {
    println!("--- [Linux] Native Link Audit (minimal / offline cdylib 機械監査) ---");
    audit_local_cdylib_profile(workspace_root, "Linux", AuditProfile::Minimal, false)?;
    audit_local_cdylib_profile(workspace_root, "Linux", AuditProfile::Offline, false)
}

#[allow(dead_code)]
fn audit_wsl_single_profile(
    distro: &str,
    label: &str,
    wsl_workspace_dir: &str,
    wsl_target_dir: &str,
    profile: AuditProfile,
) -> Result<(), String> {
    let wsl_dotrs = format!("{wsl_workspace_dir}/crates/dotrs");
    let audit_target = format!("{wsl_target_dir}/cdylib-audit");
    let cargo_toml = generate_audit_cargo_toml(profile, &wsl_dotrs);
    let cargo_cfg = generate_audit_cargo_config();
    let lib_rs = generate_audit_lib_rs(profile);
    let pkg = profile.pkg_name();
    let stem = profile.lib_stem();

    let script = format!(
        "set -e\n\
         export PATH=\"$HOME/.cargo/bin:/usr/local/bin:$PATH\"\n\
         TMPDIR_AUDIT=$(mktemp -d /tmp/{pkg}-XXXXXX)\n\
         test -n \"$TMPDIR_AUDIT\"\n\
         trap 'rm -rf \"$TMPDIR_AUDIT\"' EXIT\n\
         mkdir -p \"$TMPDIR_AUDIT/.cargo\" \"$TMPDIR_AUDIT/src\"\n\
         cat <<'DOTRS_TOML_EOF' > \"$TMPDIR_AUDIT/Cargo.toml\"\n\
         {cargo_toml}\
         DOTRS_TOML_EOF\n\
         cat <<'DOTRS_CFG_EOF' > \"$TMPDIR_AUDIT/.cargo/config.toml\"\n\
         {cargo_cfg}\
         DOTRS_CFG_EOF\n\
         cat <<'DOTRS_LIB_EOF' > \"$TMPDIR_AUDIT/src/lib.rs\"\n\
         {lib_rs}\
         DOTRS_LIB_EOF\n\
         cd \"$TMPDIR_AUDIT\"\n\
         CARGO_TARGET_DIR={} cargo build --release --lib\n\
         readelf -d {}/release/lib{stem}.so\n",
        shell_single_quote(&audit_target),
        shell_single_quote(&audit_target),
    );

    let out = Command::new("wsl.exe")
        .env("WSL_UTF8", "1")
        .args(["-d", distro, "--exec", "sh", "-lc", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("[{label}] WSL cdylib 監査の起動に失敗しました: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "[{label} / {}] WSL cdylib ビルドまたは readelf 監査に失敗しました:\n{}",
            profile.label(),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let imports = parse_elf_needed(&String::from_utf8_lossy(&out.stdout));
    check_forbidden_libs(label, profile, &imports)
}

/// WSL Linux 環境（Debian / Alpine）で `minimal` および `offline` の 2 種の `cdylib` を監査します。
#[allow(dead_code)]
pub(crate) fn audit_wsl_cdylibs(
    distro: &str,
    label: &str,
    wsl_workspace_dir: &str,
    wsl_target_dir: &str,
) -> Result<(), String> {
    println!("--- [{label}] Native Link Audit (minimal / offline cdylib 機械監査) ---");
    audit_wsl_single_profile(
        distro,
        label,
        wsl_workspace_dir,
        wsl_target_dir,
        AuditProfile::Minimal,
    )?;
    audit_wsl_single_profile(
        distro,
        label,
        wsl_workspace_dir,
        wsl_target_dir,
        AuditProfile::Offline,
    )
}
