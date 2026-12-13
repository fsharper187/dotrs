use crate::io::{IoError, IoErrorKind, IoResult};
use crate::time::TimeSpan;
use alloc::sync::Arc;
use dotrs_async::{CancellationToken, CancellationTokenSource, Either2, Task};
use dotrs_pal::OnceLock;
use dotrs_pal::signal::{self, SignalWaitCancel};

/// 高精度経過時間計測タイマー（.NET の System.Diagnostics.Stopwatch 相当）
#[derive(Clone, Debug, Default)]
pub struct Stopwatch {
    accumulated_nanos: u64,
    start_nanos: Option<u64>,
}

impl Stopwatch {
    /// `get_timestamp` が返すタイムスタンプの 1 秒あたりのティック数（ナノ秒単位）です。
    pub const FREQUENCY: i64 = 1_000_000_000;

    pub const fn new() -> Self {
        Self {
            accumulated_nanos: 0,
            start_nanos: None,
        }
    }

    /// 現在のモノトニックタイムスタンプ（ナノ秒）をゼロ確保で返します。
    pub fn get_timestamp() -> u64 {
        dotrs_pal::now_nanos()
    }

    /// `starting_timestamp` から現在までの経過時間を返します。
    pub fn get_elapsed_time(starting_timestamp: u64) -> TimeSpan {
        Self::get_elapsed_time_between(starting_timestamp, Self::get_timestamp())
    }

    /// 2 つのタイムスタンプ間の経過時間を返します。
    pub const fn get_elapsed_time_between(
        starting_timestamp: u64,
        ending_timestamp: u64,
    ) -> TimeSpan {
        let delta = (ending_timestamp as i128).saturating_sub(starting_timestamp as i128);
        TimeSpan::from_nanos(delta)
    }

    /// インスタンスを作成して即座に計測を開始します（Stopwatch.StartNew 相当）。
    pub fn start_new() -> Self {
        Self {
            accumulated_nanos: 0,
            start_nanos: Some(dotrs_pal::now_nanos()),
        }
    }

    pub fn start(&mut self) {
        if self.start_nanos.is_none() {
            self.start_nanos = Some(dotrs_pal::now_nanos());
        }
    }

    pub fn stop(&mut self) {
        if let Some(started) = self.start_nanos.take() {
            let now = dotrs_pal::now_nanos();
            self.accumulated_nanos = self
                .accumulated_nanos
                .saturating_add(now.saturating_sub(started));
        }
    }

    pub fn reset(&mut self) {
        self.accumulated_nanos = 0;
        self.start_nanos = None;
    }

    pub fn restart(&mut self) {
        self.accumulated_nanos = 0;
        self.start_nanos = Some(dotrs_pal::now_nanos());
    }

    pub const fn is_running(&self) -> bool {
        self.start_nanos.is_some()
    }

    pub fn elapsed_nanos(&self) -> u64 {
        match self.start_nanos {
            Some(started) => {
                let now = dotrs_pal::now_nanos();
                self.accumulated_nanos
                    .saturating_add(now.saturating_sub(started))
            }
            None => self.accumulated_nanos,
        }
    }

    pub fn elapsed_micros(&self) -> i64 {
        (self.elapsed_nanos() / 1_000) as i64
    }

    pub fn elapsed_millis(&self) -> i64 {
        (self.elapsed_nanos() / 1_000_000) as i64
    }

    pub fn elapsed(&self) -> TimeSpan {
        TimeSpan::from_nanos(self.elapsed_nanos() as i128)
    }
}

struct SignalCancelGuard {
    cancel: Arc<SignalWaitCancel>,
    armed: bool,
}

impl SignalCancelGuard {
    const fn new(cancel: Arc<SignalWaitCancel>) -> Self {
        Self {
            cancel,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn cancel_and_disarm(&mut self) {
        self.cancel.cancel();
        self.armed = false;
    }
}

impl Drop for SignalCancelGuard {
    fn drop(&mut self) {
        if self.armed {
            self.cancel.cancel();
        }
    }
}

static SHUTDOWN_CTS: OnceLock<Arc<CancellationTokenSource>> = OnceLock::new();

/// OS の終了シグナル（Windows `Ctrl+C` 等・Linux `SIGINT`/`SIGTERM`）を統合捕捉・待機する制御型です。
pub struct ShutdownSignal;

impl ShutdownSignal {
    /// OS の終了シグナルハンドラをべき等に登録します。
    pub fn install() -> IoResult<()> {
        signal::install_shutdown_handler().map_err(IoError::from_os_error)
    }

    /// 終了シグナル（または `trigger()`）が既に発火済みかを返します。
    pub fn is_requested() -> bool {
        signal::is_shutdown_requested()
    }

    /// プロセス内から手動で終了シグナルを発火させ、待機中のタスク・トークンを起床させます。
    pub fn trigger() {
        signal::trigger_shutdown();
    }

    /// 終了シグナルが発火するまで現在のスレッドを同期ブロック待機します。
    pub fn wait() -> IoResult<()> {
        Self::install()?;
        while !signal::wait_shutdown_cancellable(None, None).map_err(IoError::from_os_error)? {}
        Ok(())
    }

    /// 指定時間だけ終了シグナルの発火を同期待機します（発火で `Ok(true)`、タイムアウトで `Ok(false)`）。
    pub fn wait_timeout(timeout: TimeSpan) -> IoResult<bool> {
        Self::install()?;
        if timeout.is_negative() {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "負のタイムアウト時間は指定できません",
            ));
        }
        let total_nanos = timeout.total_nanos() as u128;
        if total_nanos == 0 {
            return signal::wait_shutdown_cancellable(Some(0), None)
                .map_err(IoError::from_os_error);
        }

        const MAX_STEP_MS: u128 = 0xFFFF_FFFE;
        let start = dotrs_pal::now_nanos() as u128;
        let deadline = start.saturating_add(total_nanos);

        loop {
            if Self::is_requested() {
                return Ok(true);
            }
            let now = dotrs_pal::now_nanos() as u128;
            if now >= deadline {
                return Ok(Self::is_requested());
            }
            let rem_ms = deadline.saturating_sub(now).div_ceil(1_000_000);
            let step_ms = rem_ms.min(MAX_STEP_MS) as u32;
            if signal::wait_shutdown_cancellable(Some(step_ms), None)
                .map_err(IoError::from_os_error)?
            {
                return Ok(true);
            }
            if (step_ms as u128) < MAX_STEP_MS {
                return Ok(Self::is_requested());
            }
        }
    }

    /// 終了シグナルが発火するまで非同期で待機します。
    pub async fn wait_async() -> IoResult<()> {
        Self::wait_with_token_async(&CancellationToken::none()).await
    }

    /// キャンセルトークン監視付きで終了シグナルを非同期待機します。
    /// `token` が先にキャンセルされた場合は OS 待機を即座に解除し、`IoErrorKind::OperationCanceled` を返します。
    pub async fn wait_with_token_async(token: &CancellationToken) -> IoResult<()> {
        token.check()?;
        Self::install()?;
        if Self::is_requested() {
            return Ok(());
        }

        let cancel = Arc::new(SignalWaitCancel::new().map_err(IoError::from_os_error)?);
        let mut guard = SignalCancelGuard::new(Arc::clone(&cancel));
        let worker_cancel = Arc::clone(&cancel);
        let wait_task =
            Task::run(move || signal::wait_shutdown_cancellable(None, Some(&worker_cancel)));

        if token.can_be_canceled() {
            match Task::when_any(wait_task, token.cancelled()).await {
                Either2::First(res) => {
                    guard.disarm();
                    if res.map_err(IoError::from_os_error)? || Self::is_requested() {
                        Ok(())
                    } else {
                        Err(IoError::new(
                            IoErrorKind::OperationCanceled,
                            "終了シグナルの待機がキャンセルされました",
                        ))
                    }
                }
                Either2::Second(()) => {
                    guard.cancel_and_disarm();
                    Err(IoError::new(
                        IoErrorKind::OperationCanceled,
                        "終了シグナルの待機がキャンセルされました",
                    ))
                }
            }
        } else {
            let res = wait_task.await;
            guard.disarm();
            if res.map_err(IoError::from_os_error)? || Self::is_requested() {
                Ok(())
            } else {
                Self::wait()
            }
        }
    }

    /// 終了シグナルと連動するプロセス共有の `CancellationToken` を取得します。
    pub fn cancellation_token() -> IoResult<CancellationToken> {
        let cts = SHUTDOWN_CTS.get_or_try_init(|| -> IoResult<Arc<CancellationTokenSource>> {
            Self::install()?;
            let source = Arc::new(CancellationTokenSource::new());
            if Self::is_requested() {
                source.cancel();
                return Ok(source);
            }

            let bg_source = Arc::clone(&source);
            let Some(handle) = dotrs_pal::spawn_thread(move || {
                let _ = signal::wait_shutdown_cancellable(None, None);
                bg_source.cancel();
            }) else {
                return Err(IoError::new(
                    IoErrorKind::Other,
                    "終了シグナル監視スレッドの起動に失敗しました",
                ));
            };
            // シグナル未発火のまま通常終了するプロセスをハングさせないよう監視スレッドをデタッチする
            drop(handle);
            Ok(source)
        })?;

        if Self::is_requested() {
            cts.cancel();
        }
        Ok(cts.token())
    }
}
