use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

use dotrs_async::{CancellationToken, CancelledFuture, RunTask, Task};
use dotrs_pal::Mutex;
use dotrs_pal::process::{self, ProcessConfig, RawProcess, WaitCancel};

use crate::io::{AsyncRead, IoError, IoErrorKind, IoResult, PathBuf, Read};
use crate::time::TimeSpan;

use super::encoding::{ExitStatus, ProcessOutput, Stdio};
use super::start_info::ProcessStartInfo;
use super::stdio::{ChildStderr, ChildStdin, ChildStdout};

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

        let Some(worker) = this.worker.as_mut() else {
            return Poll::Pending;
        };
        match Pin::new(worker).poll(cx) {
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
// プロセスリソース使用量・生存確認 (D-33, D-34)
// ============================================================================

/// プロセスのメモリ・CPU リソース使用量
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessResourceUsage {
    pub pid: u32,
    pub working_set_bytes: u64,
    pub peak_working_set_bytes: u64,
    pub user_cpu_time: TimeSpan,
    pub system_cpu_time: TimeSpan,
}

impl ProcessResourceUsage {
    /// ユーザー CPU 時間とカーネル（システム）CPU 時間の合計を返します。
    pub fn total_cpu_time(&self) -> TimeSpan {
        self.user_cpu_time + self.system_cpu_time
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
            stdin: spawned.stdin.map(ChildStdin::new),
            stdout: spawned.stdout.map(ChildStdout::new),
            stderr: spawned.stderr.map(ChildStderr::new),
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

    /// 現在の自プロセスのメモリ・CPU リソース使用量を取得します。
    pub fn current_resource_usage() -> IoResult<ProcessResourceUsage> {
        let usage = process::current_resource_usage().map_err(IoError::from_os_error)?;
        Ok(ProcessResourceUsage {
            pid: usage.pid,
            working_set_bytes: usage.working_set_bytes,
            peak_working_set_bytes: usage.peak_working_set_bytes,
            user_cpu_time: TimeSpan::from_nanos(usage.user_cpu_nanos as i128),
            system_cpu_time: TimeSpan::from_nanos(usage.system_cpu_nanos as i128),
        })
    }

    /// 指定されたプロセス ID (PID) のプロセスが生存中かどうかを確認します。
    pub fn is_running(pid: u32) -> bool {
        process::is_running(pid)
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
            let rem_ms = deadline.saturating_sub(now).div_ceil(1_000_000);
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
