use dotrs::System::Diagnostics::{ExitStatus, ProcessOutput};
use dotrs::prelude::*;

use crate::setup::{WslDistro, WslVersionInfo};

pub(super) fn query_wsl_version_info() -> Result<WslVersionInfo, String> {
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

pub(super) fn resolve_wsl_storage_root() -> Result<PathBuf, String> {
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

pub(super) fn query_wsl_workspace_path(distro: &str, win_cwd: &str) -> String {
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

pub(super) fn query_windows_rustc() -> Option<String> {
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

pub(super) fn list_wsl_distros() -> Result<Vec<WslDistro>, String> {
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

pub(super) fn decode_auto_text(bytes: &[u8]) -> String {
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

pub(super) fn strip_verbatim_prefix(path: &str) -> &str {
    path.strip_prefix(r"\\?\").unwrap_or(path)
}

pub(super) fn windows_path_to_wsl_fallback(win_path: &str) -> String {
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

pub(super) fn run_wsl_script(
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

pub(super) fn run_wsl_interactive(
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
