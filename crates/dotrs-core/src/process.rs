use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

use dotrs_async::{CancellationToken, CancelledFuture, RunTask, Task};
use dotrs_pal::Mutex;
use dotrs_pal::process::{
    self, ProcessConfig, RawPipeReader, RawPipeWriter, RawProcess, StdioMode, WaitCancel,
};

use crate::io::{
    AsPath, AsyncRead, AsyncWrite, IoError, IoErrorKind, IoResult, PathBuf, Read, Write,
};
use crate::time::TimeSpan;

/// 子プロセスの標準入出力ストリーム接続方法
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Stdio {
    /// 親プロセスの標準入出力をそのまま共有します（`start` / `run` の既定値）。
    #[default]
    Inherit,
    /// 親プロセスと子プロセスの間を匿名パイプで接続します（`output` の `stdout` / `stderr` 既定値）。
    Piped,
    /// OS の `NUL` デバイスへ接続し、入力を即 EOF・出力を破棄します（`output` の `stdin` 既定値）。
    Null,
}

impl Stdio {
    const fn to_pal(self) -> StdioMode {
        match self {
            Self::Inherit => StdioMode::Inherit,
            Self::Piped => StdioMode::Piped,
            Self::Null => StdioMode::Null,
        }
    }
}

/// プロセス出力バイト列の明示的デコード用エンコーディング
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProcessEncoding {
    /// UTF-8（先頭に UTF-8 BOM がある場合は除去します）。
    #[default]
    Utf8,
    /// UTF-16 リトルエンディアン（`wsl.exe --status` / `--list` 等向け。先頭 BOM があれば除去します）。
    Utf16Le,
    /// UTF-16 ビッグエンディアン（先頭 BOM があれば除去します）。
    Utf16Be,
    /// OS のコンソール出力コードページ（日本語 Windows 環境では既定で CP932 / Shift-JIS）。
    Console,
    /// 明示的なコードページ番号（例: `ProcessEncoding::SHIFT_JIS`）。
    CodePage(u32),
}

impl ProcessEncoding {
    /// 日本語 Shift-JIS（Windows-31J / CP932）
    pub const SHIFT_JIS: Self = Self::CodePage(932);

    /// 指定したエンコーディングでバイト列を厳密にデコードします。
    pub fn decode(self, bytes: &[u8]) -> IoResult<String> {
        match self {
            Self::Utf8 => {
                let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
                core::str::from_utf8(body).map(String::from).map_err(|_| {
                    IoError::new(
                        IoErrorKind::InvalidUtf8,
                        "プロセス出力が有効な UTF-8 ではありません",
                    )
                })
            }
            Self::Utf16Le => decode_utf16(bytes, true, true),
            Self::Utf16Be => decode_utf16(bytes, false, true),
            Self::Console => Self::CodePage(process::console_code_page()).decode(bytes),
            Self::CodePage(65001) => Self::Utf8.decode(bytes),
            Self::CodePage(cp) => {
                process::decode_code_page(cp, bytes, true).map_err(IoError::from_os_error)
            }
        }
    }

    /// 不正なバイト列を置換文字（U+FFFD）へ置き換えてデコードします。
    pub fn decode_lossy(self, bytes: &[u8]) -> String {
        match self {
            Self::Utf8 => {
                let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
                String::from_utf8_lossy(body).into_owned()
            }
            Self::Utf16Le => decode_utf16_lossy(bytes, true),
            Self::Utf16Be => decode_utf16_lossy(bytes, false),
            Self::Console => Self::CodePage(process::console_code_page()).decode_lossy(bytes),
            Self::CodePage(65001) => Self::Utf8.decode_lossy(bytes),
            Self::CodePage(cp) => process::decode_code_page(cp, bytes, false)
                .unwrap_or_else(|_| String::from_utf8_lossy(bytes).into_owned()),
        }
    }
}

fn decode_utf16(bytes: &[u8], little_endian: bool, strict: bool) -> IoResult<String> {
    let body = if little_endian {
        bytes.strip_prefix(&[0xFF, 0xFE]).unwrap_or(bytes)
    } else {
        bytes.strip_prefix(&[0xFE, 0xFF]).unwrap_or(bytes)
    };

    if strict && !body.len().is_multiple_of(2) {
        return Err(IoError::new(
            IoErrorKind::InvalidData,
            "UTF-16 出力のバイト長が奇数です",
        ));
    }

    let units = body.chunks_exact(2).map(|pair| {
        if little_endian {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        }
    });

    let mut out = String::with_capacity(body.len() / 2);
    for decoded in core::char::decode_utf16(units) {
        match decoded {
            Ok(ch) => out.push(ch),
            Err(_) if !strict => out.push('\u{FFFD}'),
            Err(_) => {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "UTF-16 出力に不正なサロゲートが含まれています",
                ));
            }
        }
    }
    if !strict && !body.len().is_multiple_of(2) {
        out.push('\u{FFFD}');
    }
    Ok(out)
}

fn decode_utf16_lossy(bytes: &[u8], little_endian: bool) -> String {
    decode_utf16(bytes, little_endian, false).unwrap_or_default()
}

/// 終了したプロセスの終了ステータス
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitStatus {
    code: u32,
}

impl ExitStatus {
    pub const fn from_raw(code: u32) -> Self {
        Self { code }
    }

    /// 符号付き 32 ビット終了コードを返します（.NET の `ExitCode` に相当）。
    pub const fn code(self) -> i32 {
        self.code as i32
    }

    /// OS 生の 32 ビット符号なし終了コードを返します。
    pub const fn raw_code(self) -> u32 {
        self.code
    }

    /// 終了コードが `0`（正常終了）であるかを返します。
    pub const fn success(self) -> bool {
        self.code == 0
    }
}

impl fmt::Display for ExitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ExitStatus({})", self.code())
    }
}

/// 完了した子プロセスの終了ステータスと標準出力・標準エラー生バイト列
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl ProcessOutput {
    pub const fn success(&self) -> bool {
        self.status.success()
    }

    pub const fn exit_code(&self) -> i32 {
        self.status.code()
    }

    /// 標準出力を UTF-8 文字列スライスとして参照します（先頭 BOM があれば除去、ゼロアロケーション）。
    pub fn stdout_str(&self) -> IoResult<&str> {
        let body = self
            .stdout
            .strip_prefix(&[0xEF, 0xBB, 0xBF])
            .unwrap_or(&self.stdout);
        core::str::from_utf8(body).map_err(|_| {
            IoError::new(
                IoErrorKind::InvalidUtf8,
                "標準出力が有効な UTF-8 ではありません",
            )
        })
    }

    /// 標準エラー出力を UTF-8 文字列スライスとして参照します（先頭 BOM があれば除去、ゼロアロケーション）。
    pub fn stderr_str(&self) -> IoResult<&str> {
        let body = self
            .stderr
            .strip_prefix(&[0xEF, 0xBB, 0xBF])
            .unwrap_or(&self.stderr);
        core::str::from_utf8(body).map_err(|_| {
            IoError::new(
                IoErrorKind::InvalidUtf8,
                "標準エラー出力が有効な UTF-8 ではありません",
            )
        })
    }

    /// 指定したエンコーディングで標準出力を `String` へデコードします。
    pub fn stdout_string(&self, encoding: ProcessEncoding) -> IoResult<String> {
        encoding.decode(&self.stdout)
    }

    /// 指定したエンコーディングで標準エラー出力を `String` へデコードします。
    pub fn stderr_string(&self, encoding: ProcessEncoding) -> IoResult<String> {
        encoding.decode(&self.stderr)
    }

    /// 指定したエンコーディングで標準出力を置換文字付きで `String` へデコードします。
    pub fn stdout_string_lossy(&self, encoding: ProcessEncoding) -> String {
        encoding.decode_lossy(&self.stdout)
    }

    /// 指定したエンコーディングで標準エラー出力を置換文字付きで `String` へデコードします。
    pub fn stderr_string_lossy(&self, encoding: ProcessEncoding) -> String {
        encoding.decode_lossy(&self.stderr)
    }
}

#[derive(Clone, Debug)]
enum EnvChange {
    Set(String, String),
    Remove(String),
}

/// 外部プロセス起動設定ビルダー（クローンして再利用可能）
#[derive(Clone, Debug)]
pub struct ProcessStartInfo {
    program: String,
    args: Vec<String>,
    raw_args: Option<String>,
    working_dir: Option<PathBuf>,
    inherit_env: bool,
    env_changes: Vec<EnvChange>,
    stdin: Option<Stdio>,
    stdout: Option<Stdio>,
    stderr: Option<Stdio>,
    create_no_window: bool,
    kill_on_parent_exit: bool,
}

impl ProcessStartInfo {
    pub fn new(program: impl AsRef<str>) -> Self {
        Self::from_program_str(program.as_ref())
    }

    fn from_program_str(program: &str) -> Self {
        Self {
            program: String::from(program),
            args: Vec::new(),
            raw_args: None,
            working_dir: None,
            inherit_env: true,
            env_changes: Vec::new(),
            stdin: None,
            stdout: None,
            stderr: None,
            create_no_window: false,
            kill_on_parent_exit: false,
        }
    }

    pub fn arg(mut self, arg: impl AsRef<str>) -> Self {
        self.push_arg_str(arg.as_ref());
        self
    }

    fn push_arg_str(&mut self, arg: &str) {
        self.args.push(String::from(arg));
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for item in args {
            self.push_arg_str(item.as_ref());
        }
        self
    }

    /// エスケープを行わずに生のコマンドライン文字列を末尾へ追加します（`cmd.exe /c` 等向け）。
    pub fn raw_args(mut self, raw: impl AsRef<str>) -> Self {
        self.set_raw_args_str(raw.as_ref());
        self
    }

    fn set_raw_args_str(&mut self, raw: &str) {
        self.raw_args = Some(String::from(raw));
    }

    pub fn working_dir(mut self, dir: impl AsPath) -> Self {
        self.set_working_dir_str(dir.as_path().as_str());
        self
    }

    fn set_working_dir_str(&mut self, dir: &str) {
        self.working_dir = Some(PathBuf::from(dir));
    }

    pub fn env(mut self, key: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        self.set_env_str(key.as_ref(), value.as_ref());
        self
    }

    fn set_env_str(&mut self, key: &str, value: &str) {
        self.env_changes
            .push(EnvChange::Set(String::from(key), String::from(value)));
    }

    pub fn envs<I, K, V>(mut self, vars: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        for (k, v) in vars {
            self.set_env_str(k.as_ref(), v.as_ref());
        }
        self
    }

    pub fn env_remove(mut self, key: impl AsRef<str>) -> Self {
        self.remove_env_str(key.as_ref());
        self
    }

    fn remove_env_str(&mut self, key: &str) {
        self.env_changes.push(EnvChange::Remove(String::from(key)));
    }

    /// 親プロセスの環境変数を引き継がず、明示追加した環境変数のみで起動します。
    pub fn env_clear(mut self) -> Self {
        self.inherit_env = false;
        self.env_changes.clear();
        self
    }

    pub const fn stdin(mut self, stdio: Stdio) -> Self {
        self.stdin = Some(stdio);
        self
    }

    pub const fn stdout(mut self, stdio: Stdio) -> Self {
        self.stdout = Some(stdio);
        self
    }

    pub const fn stderr(mut self, stdio: Stdio) -> Self {
        self.stderr = Some(stdio);
        self
    }

    /// 新しいコンソールウィンドウを生成せずにバックグラウンド起動します（`CREATE_NO_WINDOW`）。
    pub const fn create_no_window(mut self, no_window: bool) -> Self {
        self.create_no_window = no_window;
        self
    }

    /// 親プロセスが終了・クラッシュした際、OS の Job Object によって子プロセスも道連れで自動終了させます。
    pub const fn kill_on_parent_exit(mut self, enable: bool) -> Self {
        self.kill_on_parent_exit = enable;
        self
    }

    pub fn program(&self) -> &str {
        &self.program
    }

    pub fn get_args(&self) -> &[String] {
        &self.args
    }

    pub const fn get_working_dir(&self) -> Option<&PathBuf> {
        self.working_dir.as_ref()
    }

    fn build_effective_env(&self) -> Option<Vec<(String, String)>> {
        if self.inherit_env && self.env_changes.is_empty() {
            return None;
        }
        let mut vars = if self.inherit_env {
            dotrs_pal::env::vars()
        } else {
            Vec::new()
        };
        for change in &self.env_changes {
            match change {
                EnvChange::Set(k, v) => {
                    if let Some((_, existing_val)) =
                        vars.iter_mut().find(|(ek, _)| ek.eq_ignore_ascii_case(k))
                    {
                        *existing_val = v.clone();
                    } else {
                        vars.push((k.clone(), v.clone()));
                    }
                }
                EnvChange::Remove(k) => {
                    vars.retain(|(ek, _)| !ek.eq_ignore_ascii_case(k));
                }
            }
        }
        Some(vars)
    }

    /// 子プロセスを起動し、実行中ハンドル（`Process`）を返します。
    pub fn start(&self) -> IoResult<Process> {
        Process::start(self)
    }

    /// 子プロセスを起動して完了まで待機し、終了ステータスを返します。
    pub fn run(&self) -> IoResult<ExitStatus> {
        Process::run(self)
    }

    /// 標準出力・標準エラーをパイプで並行回収しながら完了まで待機し、結果を返します。
    pub fn output(&self) -> IoResult<ProcessOutput> {
        Process::output(self)
    }

    pub async fn run_async(&self) -> IoResult<ExitStatus> {
        Process::run_async(self).await
    }

    pub async fn run_with_token_async(&self, token: &CancellationToken) -> IoResult<ExitStatus> {
        Process::run_with_token_async(self, token).await
    }

    pub async fn output_async(&self) -> IoResult<ProcessOutput> {
        Process::output_async(self).await
    }

    pub async fn output_with_token_async(
        &self,
        token: &CancellationToken,
    ) -> IoResult<ProcessOutput> {
        Process::output_with_token_async(self, token).await
    }
}

// ============================================================================
// 子プロセス標準入出力パイプストリーム (Read / Write / AsyncRead / AsyncWrite)
// ============================================================================

/// 子プロセスの標準入力への書き込みパイプ（ドロップすると子へ EOF が通知されます）
pub struct ChildStdin {
    inner: Arc<Mutex<RawPipeWriter>>,
}

impl fmt::Debug for ChildStdin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildStdin").finish_non_exhaustive()
    }
}

impl Write for ChildStdin {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.inner.lock().write(buf).map_err(IoError::from_os_error)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.inner.lock().flush().map_err(IoError::from_os_error)
    }
}

impl AsyncWrite for ChildStdin {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = Arc::clone(&self.inner);
        let owned = buf.to_vec();
        Task::run(move || inner.lock().write(&owned).map_err(IoError::from_os_error)).await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        Ok(())
    }
}

fn read_pipe_to_end_sync(inner: &Mutex<RawPipeReader>, out: &mut Vec<u8>) -> IoResult<usize> {
    let guard = inner.lock();
    let mut total = 0usize;
    let mut chunk = [0u8; 4096];
    loop {
        let n = guard.read(&mut chunk).map_err(IoError::from_os_error)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
        total += n;
    }
    Ok(total)
}

async fn read_pipe_async(inner: &Arc<Mutex<RawPipeReader>>, buf: &mut [u8]) -> IoResult<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    let shared = Arc::clone(inner);
    let max_len = buf.len();
    let chunk = Task::run(move || -> IoResult<Vec<u8>> {
        let mut temp = vec![0u8; max_len];
        let n = shared
            .lock()
            .read(&mut temp)
            .map_err(IoError::from_os_error)?;
        temp.truncate(n);
        Ok(temp)
    })
    .await?;
    buf[..chunk.len()].copy_from_slice(&chunk);
    Ok(chunk.len())
}

async fn read_pipe_to_end_async(
    inner: &Arc<Mutex<RawPipeReader>>,
    out: &mut Vec<u8>,
) -> IoResult<usize> {
    let shared = Arc::clone(inner);
    let collected = Task::run(move || -> IoResult<Vec<u8>> {
        let mut data = Vec::new();
        read_pipe_to_end_sync(&shared, &mut data)?;
        Ok(data)
    })
    .await?;
    let len = collected.len();
    out.extend_from_slice(&collected);
    Ok(len)
}

/// 子プロセスの標準出力からの読み取りパイプ
pub struct ChildStdout {
    inner: Arc<Mutex<RawPipeReader>>,
}

impl fmt::Debug for ChildStdout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildStdout").finish_non_exhaustive()
    }
}

impl Read for ChildStdout {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.inner.lock().read(buf).map_err(IoError::from_os_error)
    }

    fn read_to_end(&mut self, out: &mut Vec<u8>) -> IoResult<usize> {
        read_pipe_to_end_sync(&self.inner, out)
    }
}

impl AsyncRead for ChildStdout {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        read_pipe_async(&self.inner, buf).await
    }

    async fn read_to_end_async(&mut self, out: &mut Vec<u8>) -> IoResult<usize> {
        read_pipe_to_end_async(&self.inner, out).await
    }
}

/// 子プロセスの標準エラー出力からの読み取りパイプ
pub struct ChildStderr {
    inner: Arc<Mutex<RawPipeReader>>,
}

impl fmt::Debug for ChildStderr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildStderr").finish_non_exhaustive()
    }
}

impl Read for ChildStderr {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.inner.lock().read(buf).map_err(IoError::from_os_error)
    }

    fn read_to_end(&mut self, out: &mut Vec<u8>) -> IoResult<usize> {
        read_pipe_to_end_sync(&self.inner, out)
    }
}

impl AsyncRead for ChildStderr {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        read_pipe_async(&self.inner, buf).await
    }

    async fn read_to_end_async(&mut self, out: &mut Vec<u8>) -> IoResult<usize> {
        read_pipe_to_end_async(&self.inner, out).await
    }
}

// ============================================================================
// 非同期プロセス完了待機 Future（WaitForMultipleObjects 連動・スレッドリーク防止）
// ============================================================================

struct ProcessWaitFuture {
    raw: Arc<RawProcess>,
    wait_cancel: Option<Arc<WaitCancel>>,
    worker: Option<RunTask<Result<Option<u32>, u32>>>,
    cancelled_fut: CancelledFuture,
    token: CancellationToken,
    kill_on_cancel: bool,
    completed: bool,
}

impl ProcessWaitFuture {
    fn new(raw: Arc<RawProcess>, token: &CancellationToken, kill_on_cancel: bool) -> Self {
        Self {
            raw,
            wait_cancel: None,
            worker: None,
            cancelled_fut: token.cancelled(),
            token: token.clone(),
            kill_on_cancel,
            completed: false,
        }
    }

    fn finish_cancelled(&mut self) -> Poll<IoResult<ExitStatus>> {
        self.completed = true;
        if let Some(cancel) = &self.wait_cancel {
            cancel.cancel();
        }
        if self.kill_on_cancel {
            let _ = self.raw.kill();
            let _ = self.raw.wait_infinite();
        }
        Poll::Ready(Err(IoError::new(
            IoErrorKind::OperationCanceled,
            "プロセスの待機がキャンセルされました",
        )))
    }
}

impl Drop for ProcessWaitFuture {
    fn drop(&mut self) {
        if !self.completed {
            if let Some(cancel) = &self.wait_cancel {
                cancel.cancel();
            }
            if self.kill_on_cancel {
                let _ = self.raw.kill();
            }
        }
    }
}

impl Future for ProcessWaitFuture {
    type Output = IoResult<ExitStatus>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        if this.worker.is_none() {
            if this.token.is_cancellation_requested() {
                return this.finish_cancelled();
            }
            match this.raw.try_wait() {
                Ok(Some(code)) => {
                    this.completed = true;
                    return Poll::Ready(Ok(ExitStatus::from_raw(code)));
                }
                Err(os_err) => {
                    this.completed = true;
                    return Poll::Ready(Err(IoError::from_os_error(os_err)));
                }
                Ok(None) => {}
            }

            let cancel = match WaitCancel::new() {
                Ok(c) => Arc::new(c),
                Err(os_err) => {
                    this.completed = true;
                    return Poll::Ready(Err(IoError::from_os_error(os_err)));
                }
            };
            let raw_clone = Arc::clone(&this.raw);
            let cancel_clone = Arc::clone(&cancel);
            this.wait_cancel = Some(cancel);
            this.worker = Some(Task::run(move || raw_clone.wait_cancellable(&cancel_clone)));
        }

        if this.token.can_be_canceled() && Pin::new(&mut this.cancelled_fut).poll(cx).is_ready() {
            return this.finish_cancelled();
        }

        match Pin::new(this.worker.as_mut().expect("worker 初期化済み")).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(code))) => {
                this.completed = true;
                Poll::Ready(Ok(ExitStatus::from_raw(code)))
            }
            Poll::Ready(Ok(None)) => this.finish_cancelled(),
            Poll::Ready(Err(os_err)) => {
                this.completed = true;
                Poll::Ready(Err(IoError::from_os_error(os_err)))
            }
        }
    }
}

// ============================================================================
// 実行中の子プロセスを表す Process 本体
// ============================================================================

/// 起動済みの実行中外部プロセス
pub struct Process {
    raw: Arc<RawProcess>,
    pub stdin: Option<ChildStdin>,
    pub stdout: Option<ChildStdout>,
    pub stderr: Option<ChildStderr>,
}

impl fmt::Debug for Process {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Process")
            .field("id", &self.id())
            .field("has_stdin", &self.stdin.is_some())
            .field("has_stdout", &self.stdout.is_some())
            .field("has_stderr", &self.stderr.is_some())
            .finish()
    }
}

impl Process {
    fn spawn_with_defaults(
        info: &ProcessStartInfo,
        default_stdin: Stdio,
        default_stdout: Stdio,
        default_stderr: Stdio,
    ) -> IoResult<Self> {
        let env_vars = info.build_effective_env();
        let config = ProcessConfig {
            program: &info.program,
            args: &info.args,
            raw_args: info.raw_args.as_deref(),
            working_dir: info.working_dir.as_ref().map(PathBuf::as_str),
            env_vars: env_vars.as_deref(),
            stdin: info.stdin.unwrap_or(default_stdin).to_pal(),
            stdout: info.stdout.unwrap_or(default_stdout).to_pal(),
            stderr: info.stderr.unwrap_or(default_stderr).to_pal(),
            create_no_window: info.create_no_window,
            kill_on_parent_exit: info.kill_on_parent_exit,
        };
        let spawned = process::spawn(&config).map_err(IoError::from_os_error)?;
        Ok(Self {
            raw: Arc::new(spawned.process),
            stdin: spawned.stdin.map(|w| ChildStdin {
                inner: Arc::new(Mutex::new(w)),
            }),
            stdout: spawned.stdout.map(|r| ChildStdout {
                inner: Arc::new(Mutex::new(r)),
            }),
            stderr: spawned.stderr.map(|r| ChildStderr {
                inner: Arc::new(Mutex::new(r)),
            }),
        })
    }

    /// 子プロセスを起動します（未指定の標準入出力は `Stdio::Inherit`）。
    pub fn start(info: &ProcessStartInfo) -> IoResult<Self> {
        Self::spawn_with_defaults(info, Stdio::Inherit, Stdio::Inherit, Stdio::Inherit)
    }

    /// 子プロセスを起動して完了まで同期で待機し、終了ステータスを返します。
    pub fn run(info: &ProcessStartInfo) -> IoResult<ExitStatus> {
        let mut child = Self::start(info)?;
        child.wait()
    }

    /// 子プロセスを起動して完了まで非同期で待機し、終了ステータスを返します。
    pub async fn run_async(info: &ProcessStartInfo) -> IoResult<ExitStatus> {
        let mut child = Self::start(info)?;
        child.wait_async().await
    }

    /// キャンセル監視付きで子プロセスを実行します（キャンセル時は自動で子プロセスを強制終了します）。
    pub async fn run_with_token_async(
        info: &ProcessStartInfo,
        token: &CancellationToken,
    ) -> IoResult<ExitStatus> {
        token.check()?;
        let mut child = Self::start(info)?;
        child.wait_or_kill_async(token).await
    }

    /// 標準出力・標準エラーをパイプで並行収集しながら子プロセスを同期実行します。
    pub fn output(info: &ProcessStartInfo) -> IoResult<ProcessOutput> {
        let child = Self::spawn_with_defaults(info, Stdio::Null, Stdio::Piped, Stdio::Piped)?;
        child.wait_with_output()
    }

    /// 標準出力・標準エラーをパイプで並行収集しながら子プロセスを非同期実行します。
    pub async fn output_async(info: &ProcessStartInfo) -> IoResult<ProcessOutput> {
        let child = Self::spawn_with_defaults(info, Stdio::Null, Stdio::Piped, Stdio::Piped)?;
        child.wait_with_output_async().await
    }

    /// キャンセル監視付きで子プロセスの出力を非同期収集します（キャンセル時は自動で強制終了します）。
    pub async fn output_with_token_async(
        info: &ProcessStartInfo,
        token: &CancellationToken,
    ) -> IoResult<ProcessOutput> {
        token.check()?;
        let child = Self::spawn_with_defaults(info, Stdio::Null, Stdio::Piped, Stdio::Piped)?;
        child.wait_with_output_or_kill_async(token).await
    }

    /// OS が割り当てたプロセス ID (PID) を返します。
    pub fn id(&self) -> u32 {
        self.raw.id()
    }

    /// ブロックせずにプロセスの終了状態を確認します（実行中の場合は `Ok(None)`）。
    pub fn try_wait(&mut self) -> IoResult<Option<ExitStatus>> {
        self.raw
            .try_wait()
            .map(|opt| opt.map(ExitStatus::from_raw))
            .map_err(IoError::from_os_error)
    }

    /// プロセスが完了するまで同期で待機します（未取得の `stdin` はデッドロック防止のため自動で閉じます）。
    pub fn wait(&mut self) -> IoResult<ExitStatus> {
        drop(self.stdin.take());
        self.raw
            .wait_infinite()
            .map(ExitStatus::from_raw)
            .map_err(IoError::from_os_error)
    }

    /// 指定時間だけプロセスの完了を待機します（タイムアウト時はプロセスを殺さず `Ok(None)` を返します）。
    pub fn wait_timeout(&mut self, timeout: TimeSpan) -> IoResult<Option<ExitStatus>> {
        if timeout.is_negative() {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "負のタイムアウト時間は指定できません",
            ));
        }
        let total_nanos = timeout.total_nanos() as u128;
        if total_nanos == 0 {
            return self.try_wait();
        }

        let start = dotrs_pal::now_nanos() as u128;
        let deadline = start.saturating_add(total_nanos);
        loop {
            let now = dotrs_pal::now_nanos() as u128;
            if now >= deadline {
                return self.try_wait();
            }
            let rem_ms = (deadline - now).div_ceil(1_000_000);
            let step_ms = rem_ms.min(0xFFFF_FFFE) as u32;
            match self
                .raw
                .wait_timeout_ms(step_ms)
                .map_err(IoError::from_os_error)?
            {
                Some(code) => return Ok(Some(ExitStatus::from_raw(code))),
                None if step_ms < 0xFFFF_FFFE => return Ok(None),
                None => {}
            }
        }
    }

    /// 指定時間だけ完了を待機し、タイムアウトした場合は自動でプロセスを強制終了して `TimedOut` エラーを返します。
    pub fn wait_or_kill_timeout(&mut self, timeout: TimeSpan) -> IoResult<ExitStatus> {
        drop(self.stdin.take());
        match self.wait_timeout(timeout)? {
            Some(status) => Ok(status),
            None => {
                let _ = self.kill();
                let _ = self.raw.wait_infinite();
                Err(IoError::new(
                    IoErrorKind::TimedOut,
                    "プロセスの完了待機がタイムアウトしたため強制終了しました",
                ))
            }
        }
    }

    /// 子プロセスを即座に強制終了します（既に終了済みの場合も正常完了します）。
    pub fn kill(&mut self) -> IoResult<()> {
        self.raw.kill().map_err(IoError::from_os_error)
    }

    /// `stdout` と `stderr` をデッドロックなしで並行読み取りし、完了結果（`ProcessOutput`）を返します。
    pub fn wait_with_output(mut self) -> IoResult<ProcessOutput> {
        drop(self.stdin.take());
        let stdout = self.stdout.take();
        let stderr = self.stderr.take();

        let (out_res, err_res) = match (stdout, stderr) {
            (Some(mut out), Some(mut err)) => {
                let err_slot: Arc<Mutex<Option<IoResult<Vec<u8>>>>> = Arc::new(Mutex::new(None));
                let err_slot_worker = Arc::clone(&err_slot);
                let handle = dotrs_pal::spawn_thread(move || {
                    let mut buf = Vec::new();
                    let res = err.read_to_end(&mut buf).map(|_| buf);
                    *err_slot_worker.lock() = Some(res);
                })
                .ok_or_else(|| {
                    IoError::new(
                        IoErrorKind::Other,
                        "標準エラー読み取り用スレッドの起動に失敗しました",
                    )
                })?;

                let mut out_buf = Vec::new();
                let out_res = out.read_to_end(&mut out_buf).map(|_| out_buf);
                let _ = handle.join();
                let err_res = err_slot.lock().take().unwrap_or_else(|| Ok(Vec::new()));
                (out_res, err_res)
            }
            (Some(mut out), None) => {
                let mut out_buf = Vec::new();
                (
                    out.read_to_end(&mut out_buf).map(|_| out_buf),
                    Ok(Vec::new()),
                )
            }
            (None, Some(mut err)) => {
                let mut err_buf = Vec::new();
                (
                    Ok(Vec::new()),
                    err.read_to_end(&mut err_buf).map(|_| err_buf),
                )
            }
            (None, None) => (Ok(Vec::new()), Ok(Vec::new())),
        };

        let status = self.wait()?;
        Ok(ProcessOutput {
            status,
            stdout: out_res?,
            stderr: err_res?,
        })
    }

    /// 非同期でプロセスの完了を待機します。
    pub async fn wait_async(&mut self) -> IoResult<ExitStatus> {
        drop(self.stdin.take());
        ProcessWaitFuture::new(Arc::clone(&self.raw), &CancellationToken::none(), false).await
    }

    /// キャンセル監視付きで非同期待機します（キャンセル時はプロセスを殺さず待機のみ中断します）。
    pub async fn wait_with_token_async(
        &mut self,
        token: &CancellationToken,
    ) -> IoResult<ExitStatus> {
        ProcessWaitFuture::new(Arc::clone(&self.raw), token, false).await
    }

    /// キャンセル監視付きで非同期待機し、キャンセル時は自動でプロセスを強制終了します。
    pub async fn wait_or_kill_async(&mut self, token: &CancellationToken) -> IoResult<ExitStatus> {
        drop(self.stdin.take());
        ProcessWaitFuture::new(Arc::clone(&self.raw), token, true).await
    }

    /// 非同期で `stdout` / `stderr` を並行読み取りして完了結果を返します。
    pub async fn wait_with_output_async(self) -> IoResult<ProcessOutput> {
        self.wait_with_output_internal_async(&CancellationToken::none(), false)
            .await
    }

    /// キャンセル監視付きで非同期出力収集を行い、キャンセル時は自動でプロセスを強制終了します。
    pub async fn wait_with_output_or_kill_async(
        self,
        token: &CancellationToken,
    ) -> IoResult<ProcessOutput> {
        self.wait_with_output_internal_async(token, true).await
    }

    async fn wait_with_output_internal_async(
        mut self,
        token: &CancellationToken,
        kill_on_cancel: bool,
    ) -> IoResult<ProcessOutput> {
        if token.is_cancellation_requested() {
            if kill_on_cancel {
                let _ = self.kill();
                let _ = self.raw.wait_infinite();
            }
            return Err(IoError::new(
                IoErrorKind::OperationCanceled,
                "プロセスの実行がキャンセルされました",
            ));
        }

        drop(self.stdin.take());
        let stdout = self.stdout.take();
        let stderr = self.stderr.take();
        let wait_fut = ProcessWaitFuture::new(Arc::clone(&self.raw), token, kill_on_cancel);

        let read_out = async move {
            let mut buf = Vec::new();
            if let Some(mut out) = stdout {
                out.read_to_end_async(&mut buf).await?;
            }
            Ok::<Vec<u8>, IoError>(buf)
        };
        let read_err = async move {
            let mut buf = Vec::new();
            if let Some(mut err) = stderr {
                err.read_to_end_async(&mut buf).await?;
            }
            Ok::<Vec<u8>, IoError>(buf)
        };

        let ((out_res, err_res), status_res) =
            Task::when_all(Task::when_all(read_out, read_err), wait_fut).await;

        let status = status_res?;
        Ok(ProcessOutput {
            status,
            stdout: out_res?,
            stderr: err_res?,
        })
    }
}
