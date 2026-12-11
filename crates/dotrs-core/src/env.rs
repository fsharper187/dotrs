use crate::System::IO::{
    AsPath, AsyncRead, AsyncWrite, IoError, IoErrorKind, IoResult, PathBuf, Read, Write,
};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// プロセス環境・OS 情報へのアクセスを提供します（.NET の System.Environment に相当）。
pub struct Environment;

impl Environment {
    /// 現在のプラットフォームの標準改行文字列（.NET の Environment.NewLine に相当）。
    pub const NEW_LINE: &'static str = dotrs_pal::env::NEW_LINE;

    pub const fn new_line() -> &'static str {
        Self::NEW_LINE
    }

    /// 生のコマンドライン文字列を取得します（.NET の Environment.CommandLine に相当）。
    pub fn command_line() -> String {
        dotrs_pal::env::command_line()
    }

    /// コマンドライン引数の一覧を取得します（先頭要素は実行ファイルパス）。
    pub fn args() -> Vec<String> {
        dotrs_pal::env::args()
    }

    /// 任意のコマンドライン文字列を Windows 標準規則で引数配列へ分割します。
    pub fn parse_args(command_line: &str) -> Vec<String> {
        let wide: Vec<u16> = command_line.encode_utf16().collect();
        dotrs_pal::env::parse_command_line_utf16(&wide)
    }

    /// 指定した名前の環境変数を取得します（存在しない場合は None）。
    pub fn get_var(name: &str) -> Option<String> {
        dotrs_pal::env::get_var(name)
    }

    /// 現在のプロセスに環境変数を設定します。
    pub fn set_var(name: &str, value: &str) -> IoResult<()> {
        dotrs_pal::env::set_var(name, value).map_err(IoError::from_os_error)
    }

    /// 現在のプロセスから指定した環境変数を削除します。
    pub fn remove_var(name: &str) -> IoResult<()> {
        dotrs_pal::env::remove_var(name).map_err(IoError::from_os_error)
    }

    /// 現在のプロセスの全環境変数（キーと値のペア）を取得します。
    pub fn vars() -> Vec<(String, String)> {
        dotrs_pal::env::vars()
    }

    /// カレントディレクトリのパスを取得します。
    pub fn current_dir() -> IoResult<PathBuf> {
        dotrs_pal::env::current_dir()
            .map(PathBuf::from)
            .map_err(IoError::from_os_error)
    }

    /// カレントディレクトリを変更します。
    pub fn set_current_dir(path: impl AsPath) -> IoResult<()> {
        dotrs_pal::env::set_current_dir(path.as_path().as_str()).map_err(IoError::from_os_error)
    }

    /// 実行中のバイナリ自身のファイルパスを取得します（.NET の Environment.ProcessPath に相当）。
    pub fn current_exe() -> IoResult<PathBuf> {
        dotrs_pal::env::current_exe()
            .map(PathBuf::from)
            .map_err(IoError::from_os_error)
    }

    /// 現在のプロセス ID を取得します（.NET の Environment.ProcessId に相当）。
    pub fn process_id() -> u32 {
        dotrs_pal::env::process_id()
    }

    /// 論理プロセッサ数を取得します（.NET の Environment.ProcessorCount に相当）。
    pub fn processor_count() -> usize {
        dotrs_pal::env::processor_count()
    }

    /// コンピューター名を取得します（.NET の Environment.MachineName に相当）。
    pub fn machine_name() -> IoResult<String> {
        dotrs_pal::env::machine_name().map_err(IoError::from_os_error)
    }

    /// 現在の OS 名を返します（`"windows"` または `"linux"`）。
    pub const fn os_name() -> &'static str {
        dotrs_pal::env::os_name()
    }

    /// 現在の CPU アーキテクチャ名を返します。
    pub const fn arch_name() -> &'static str {
        dotrs_pal::env::arch_name()
    }

    /// 現在の実行環境が Windows であれば `true` を返します。
    pub const fn is_windows() -> bool {
        dotrs_pal::env::is_windows()
    }

    /// 現在の実行環境が Linux であれば `true` を返します。
    pub const fn is_linux() -> bool {
        dotrs_pal::env::is_linux()
    }

    /// 現在のプロセスが特権権限（Windows 昇格トークン / Linux `euid == 0`）で動作しているかを返します。
    pub fn is_privileged_process() -> bool {
        dotrs_pal::env::is_privileged_process()
    }

    /// OS 起動からの経過ミリ秒（.NET `Environment.TickCount64` 相当）を返します。
    pub fn tick_count64() -> u64 {
        dotrs_pal::env::uptime_nanos() / 1_000_000
    }

    /// OS 起動からの経過時間を `TimeSpan` として返します。
    pub fn uptime() -> crate::time::TimeSpan {
        crate::time::TimeSpan::from_nanos(dotrs_pal::env::uptime_nanos() as i128)
    }

    /// ユーザーホームディレクトリ（Win: `USERPROFILE` または `HOMEDRIVE`+`HOMEPATH`, Linux: `HOME`）を返します。
    pub fn home_dir() -> Option<PathBuf> {
        if Self::is_windows() {
            if let Some(profile) = non_empty_var("USERPROFILE") {
                return Some(PathBuf::from(profile));
            }
            let drive = non_empty_var("HOMEDRIVE")?;
            let path = non_empty_var("HOMEPATH")?;
            let mut combined = String::with_capacity(drive.len().saturating_add(path.len()));
            combined.push_str(&drive);
            combined.push_str(&path);
            Some(PathBuf::from(combined))
        } else {
            non_empty_var("HOME").map(PathBuf::from)
        }
    }

    /// 設定ファイル保存ベースディレクトリ（Win: `APPDATA` フォールバック `home_dir`, Linux: `XDG_CONFIG_HOME` フォールバック `$HOME/.config`）を返します。
    pub fn config_dir() -> Option<PathBuf> {
        if Self::is_windows() {
            non_empty_var("APPDATA")
                .map(PathBuf::from)
                .or_else(Self::home_dir)
        } else {
            non_empty_var("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| Self::home_dir().map(|h| h.join(".config")))
        }
    }

    /// アプリデータ保存ベースディレクトリ（Win: `LOCALAPPDATA` フォールバック `APPDATA`, Linux: `XDG_DATA_HOME` フォールバック `$HOME/.local/share`）を返します。
    pub fn data_dir() -> Option<PathBuf> {
        if Self::is_windows() {
            non_empty_var("LOCALAPPDATA")
                .or_else(|| non_empty_var("APPDATA"))
                .map(PathBuf::from)
        } else {
            non_empty_var("XDG_DATA_HOME")
                .map(PathBuf::from)
                .or_else(|| Self::home_dir().map(|h| h.join(".local").join("share")))
        }
    }

    /// キャッシュ保存ベースディレクトリ（Win: `LOCALAPPDATA` フォールバック `temp_dir`, Linux: `XDG_CACHE_HOME` フォールバック `$HOME/.cache`）を返します。
    pub fn cache_dir() -> Option<PathBuf> {
        if Self::is_windows() {
            non_empty_var("LOCALAPPDATA")
                .map(PathBuf::from)
                .or_else(windows_temp_dir_fallback)
        } else {
            non_empty_var("XDG_CACHE_HOME")
                .map(PathBuf::from)
                .or_else(|| Self::home_dir().map(|h| h.join(".cache")))
        }
    }

    /// テンプレート文字列内の環境変数を展開します。
    /// Windows 形式 `%VAR%` およびシェル形式 `$VAR` / `${VAR}` / `${VAR:-default}` に対応します。
    /// 未定義変数は（`:-default` 無しの場合）元の表記のまま保持します。
    pub fn expand_vars(template: &str) -> String {
        let bytes = template.as_bytes();
        let mut out = String::with_capacity(template.len());
        let mut i = 0usize;

        while let Some(&b) = bytes.get(i) {
            if b == b'%' {
                if let Some((name, next_i)) = try_parse_percent_var(template, bytes, i) {
                    if let Some(val) = Self::get_var(name) {
                        out.push_str(&val);
                    } else if let Some(raw) = template.get(i..next_i) {
                        out.push_str(raw);
                    }
                    i = next_i;
                    continue;
                }
                out.push('%');
                i = i.saturating_add(1);
                continue;
            }

            if b == b'$' {
                if bytes.get(i.saturating_add(1)) == Some(&b'{') {
                    if let Some((name, default_val, next_i)) =
                        try_parse_braced_var(template, bytes, i)
                    {
                        match Self::get_var(name) {
                            Some(val) if !val.is_empty() || default_val.is_none() => {
                                out.push_str(&val);
                            }
                            _ => {
                                if let Some(def) = default_val {
                                    out.push_str(def);
                                } else if let Some(raw) = template.get(i..next_i) {
                                    out.push_str(raw);
                                }
                            }
                        }
                        i = next_i;
                        continue;
                    }
                } else if let Some((name, next_i)) = try_parse_bare_dollar_var(template, bytes, i) {
                    if let Some(val) = Self::get_var(name) {
                        out.push_str(&val);
                    } else if let Some(raw) = template.get(i..next_i) {
                        out.push_str(raw);
                    }
                    i = next_i;
                    continue;
                }
                out.push('$');
                i = i.saturating_add(1);
                continue;
            }

            if let Some(rest) = template.get(i..)
                && let Some(ch) = rest.chars().next()
            {
                out.push(ch);
                i = i.saturating_add(ch.len_utf8());
            } else {
                break;
            }
        }

        out
    }

    /// 指定した終了コードでプロセスを即座に終了します（.NET の Environment.Exit に相当）。
    pub fn exit(code: i32) -> ! {
        dotrs_pal::exit_process(code as u32)
    }
}

fn non_empty_var(name: &str) -> Option<String> {
    Environment::get_var(name).filter(|v| !v.is_empty())
}

fn windows_temp_dir_fallback() -> Option<PathBuf> {
    #[cfg(feature = "fs")]
    if let Ok(p) = crate::System::IO::Path::temp_dir() {
        return Some(p);
    }
    non_empty_var("TMP")
        .or_else(|| non_empty_var("TEMP"))
        .map(PathBuf::from)
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn try_parse_percent_var<'a>(
    template: &'a str,
    bytes: &[u8],
    start: usize,
) -> Option<(&'a str, usize)> {
    let name_start = start.saturating_add(1);
    let &first = bytes.get(name_start)?;
    if !is_ident_start(first) {
        return None;
    }
    let mut pos = name_start.saturating_add(1);
    while let Some(&b) = bytes.get(pos) {
        if b == b'%' {
            let name = template.get(name_start..pos)?;
            return Some((name, pos.saturating_add(1)));
        }
        if is_ident_cont(b) || b == b'(' || b == b')' {
            pos = pos.saturating_add(1);
        } else {
            return None;
        }
    }
    None
}

fn try_parse_braced_var<'a>(
    template: &'a str,
    bytes: &[u8],
    start: usize,
) -> Option<(&'a str, Option<&'a str>, usize)> {
    let name_start = start.saturating_add(2);
    let &first = bytes.get(name_start)?;
    if !is_ident_start(first) {
        return None;
    }
    let mut pos = name_start.saturating_add(1);
    while let Some(&b) = bytes.get(pos) {
        if is_ident_cont(b) {
            pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
    let name = template.get(name_start..pos)?;
    match bytes.get(pos) {
        Some(&b'}') => Some((name, None, pos.saturating_add(1))),
        Some(&b':') if bytes.get(pos.saturating_add(1)) == Some(&b'-') => {
            let def_start = pos.saturating_add(2);
            let mut end = def_start;
            while let Some(&b) = bytes.get(end) {
                if b == b'}' {
                    let def = template.get(def_start..end)?;
                    return Some((name, Some(def), end.saturating_add(1)));
                }
                end = end.saturating_add(1);
            }
            None
        }
        _ => None,
    }
}

fn try_parse_bare_dollar_var<'a>(
    template: &'a str,
    bytes: &[u8],
    start: usize,
) -> Option<(&'a str, usize)> {
    let name_start = start.saturating_add(1);
    let &first = bytes.get(name_start)?;
    if !is_ident_start(first) {
        return None;
    }
    let mut pos = name_start.saturating_add(1);
    while let Some(&b) = bytes.get(pos) {
        if is_ident_cont(b) {
            pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
    let name = template.get(name_start..pos)?;
    Some((name, pos))
}

fn decode_utf8(bytes: Vec<u8>) -> IoResult<String> {
    String::from_utf8(bytes).map_err(|_| {
        IoError::new(
            IoErrorKind::InvalidUtf8,
            "標準入力に UTF-8 として不正なバイト列が含まれています",
        )
    })
}

/// 標準入力ストリーム（Read / AsyncRead 実装）
#[derive(Clone, Copy, Debug, Default)]
pub struct Stdin;

impl Stdin {
    pub const fn new() -> Self {
        Self
    }

    /// 1 行読み取ります（末尾の \r\n または \n は除去され、EOF の場合は Ok(None) を返します）。
    pub fn read_line(&mut self) -> IoResult<Option<String>> {
        match dotrs_pal::env::read_stdin_line().map_err(IoError::from_os_error)? {
            Some(bytes) => decode_utf8(bytes).map(Some),
            None => Ok(None),
        }
    }

    /// Task::run を用いて非同期で 1 行読み取ります。
    pub async fn read_line_async(&mut self) -> IoResult<Option<String>> {
        dotrs_async::Task::run(|| {
            let mut s = Stdin;
            s.read_line()
        })
        .await
    }
}

impl Read for Stdin {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        dotrs_pal::env::read_stdin(buf).map_err(IoError::from_os_error)
    }
}

impl AsyncRead for Stdin {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_len = buf.len();
        let chunk = dotrs_async::Task::run(move || -> IoResult<Vec<u8>> {
            let mut temp = vec![0u8; max_len];
            let n = dotrs_pal::env::read_stdin(&mut temp).map_err(IoError::from_os_error)?;
            temp.truncate(n);
            Ok(temp)
        })
        .await?;
        let Some(dst) = buf.get_mut(..chunk.len()) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "標準入力の読み取りサイズがバッファ長を超えました",
            ));
        };
        dst.copy_from_slice(&chunk);
        Ok(chunk.len())
    }
}

/// 標準出力ストリーム（Write / AsyncWrite 実装）
#[derive(Clone, Copy, Debug, Default)]
pub struct Stdout;

impl Stdout {
    pub const fn new() -> Self {
        Self
    }

    pub fn write_str(&mut self, text: &str) -> IoResult<()> {
        dotrs_pal::env::write_stdout_str(text).map_err(IoError::from_os_error)
    }
}

impl Write for Stdout {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        dotrs_pal::env::write_stdout_bytes(buf).map_err(IoError::from_os_error)
    }

    fn flush(&mut self) -> IoResult<()> {
        dotrs_pal::env::flush_stdout().map_err(IoError::from_os_error)
    }
}

impl AsyncWrite for Stdout {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let owned = buf.to_vec();
        dotrs_async::Task::run(move || {
            dotrs_pal::env::write_stdout_bytes(&owned).map_err(IoError::from_os_error)
        })
        .await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        dotrs_async::Task::run(|| dotrs_pal::env::flush_stdout().map_err(IoError::from_os_error))
            .await
    }
}

/// 標準エラー出力ストリーム（Write / AsyncWrite 実装）
#[derive(Clone, Copy, Debug, Default)]
pub struct Stderr;

impl Stderr {
    pub const fn new() -> Self {
        Self
    }

    pub fn write_str(&mut self, text: &str) -> IoResult<()> {
        dotrs_pal::env::write_stderr_str(text).map_err(IoError::from_os_error)
    }
}

impl Write for Stderr {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        dotrs_pal::env::write_stderr_bytes(buf).map_err(IoError::from_os_error)
    }

    fn flush(&mut self) -> IoResult<()> {
        dotrs_pal::env::flush_stderr().map_err(IoError::from_os_error)
    }
}

impl AsyncWrite for Stderr {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let owned = buf.to_vec();
        dotrs_async::Task::run(move || {
            dotrs_pal::env::write_stderr_bytes(&owned).map_err(IoError::from_os_error)
        })
        .await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        dotrs_async::Task::run(|| dotrs_pal::env::flush_stderr().map_err(IoError::from_os_error))
            .await
    }
}

// System::Console の拡張メソッド（既存の write / write_line はそのまま維持）
impl crate::System::Console {
    /// 標準エラー出力へ文字列を出力します（.NET の Console.Error.Write に相当）。
    pub fn write_error(text: &str) {
        let _ = dotrs_pal::env::write_stderr_str(text);
    }

    /// 標準エラー出力へ改行付きで文字列を出力します（.NET の Console.Error.WriteLine に相当）。
    pub fn write_error_line(text: &str) {
        Self::write_error(text);
        Self::write_error(Environment::NEW_LINE);
    }

    /// 標準入力から 1 行読み取ります（EOF の場合は Ok(None)）。
    pub fn read_line() -> IoResult<Option<String>> {
        let mut stdin = Stdin;
        stdin.read_line()
    }

    /// 標準入力から非同期で 1 行読み取ります。
    pub async fn read_line_async() -> IoResult<Option<String>> {
        let mut stdin = Stdin;
        stdin.read_line_async().await
    }

    /// 標準出力をフラッシュします。
    pub fn flush() -> IoResult<()> {
        let mut stdout = Stdout;
        stdout.flush()
    }

    /// 標準エラー出力をフラッシュします。
    pub fn flush_error() -> IoResult<()> {
        let mut stderr = Stderr;
        stderr.flush()
    }

    /// 標準入力ストリームを取得します。
    pub const fn stdin() -> Stdin {
        Stdin
    }

    /// 標準出力ストリームを取得します。
    pub const fn stdout() -> Stdout {
        Stdout
    }

    /// 標準エラー出力ストリームを取得します。
    pub const fn stderr() -> Stderr {
        Stderr
    }
}
