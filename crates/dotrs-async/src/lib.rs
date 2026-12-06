#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod timer;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::task::Wake;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use dotrs_pal::{Condvar, Mutex};

/// `block_on` がルートタスクの起床通知を受け取るための内部シグナル
struct Signal {
    notified: Mutex<bool>,
    condvar: Condvar,
}

impl Signal {
    fn new() -> Self {
        Self {
            notified: Mutex::new(false),
            condvar: Condvar::new(),
        }
    }

    fn wait(&self) {
        let mut notified = self.notified.lock();
        while !*notified {
            notified = self.condvar.wait(notified);
        }
        *notified = false;
    }

    fn notify(&self) {
        let mut notified = self.notified.lock();
        *notified = true;
        self.condvar.notify_one();
    }
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.notify();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.notify();
    }
}

/// ルートの非同期処理（`Future`）を完了するまで現在のスレッドで駆動します。
/// （C# の `task.GetAwaiter().GetResult()` に相当）
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut pinned = Box::pin(future);
    let signal = Arc::new(Signal::new());
    let waker = Waker::from(Arc::clone(&signal));
    let mut cx = Context::from_waker(&waker);

    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => signal.wait(),
        }
    }
}

/// 非同期処理がキャンセルされたことを表すエラー型
/// （C# の `OperationCanceledException` に相当）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationCanceledError;

impl fmt::Display for OperationCanceledError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("操作はキャンセルされました")
    }
}

impl Error for OperationCanceledError {}

pub(crate) struct CancellationState {
    pub(crate) cancelled: bool,
    wakers: Vec<Waker>,
}

pub(crate) fn cancel_state(state: &Mutex<CancellationState>) {
    let wakers = {
        let mut guard = state.lock();
        if guard.cancelled {
            return;
        }
        guard.cancelled = true;
        core::mem::take(&mut guard.wakers)
    };
    for waker in wakers {
        waker.wake();
    }
}

/// キャンセル通知を発行する側の制御オブジェクト
/// （C# の `CancellationTokenSource` に相当）
pub struct CancellationTokenSource {
    state: Arc<Mutex<CancellationState>>,
}

impl Default for CancellationTokenSource {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationTokenSource {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(CancellationState {
                cancelled: false,
                wakers: Vec::new(),
            })),
        }
    }

    /// 監視側に渡す `CancellationToken` を取得します。
    pub fn token(&self) -> CancellationToken {
        CancellationToken {
            inner: Some(Arc::clone(&self.state)),
        }
    }

    /// すでにキャンセル要求が出されているかを返します。
    pub fn is_cancellation_requested(&self) -> bool {
        self.state.lock().cancelled
    }

    /// 即座にキャンセルを要求し、待機中のすべての非同期タスクを起こします。
    pub fn cancel(&self) {
        cancel_state(&self.state);
    }

    /// 指定ミリ秒後に自動でキャンセルを発行します（タイムアウト制御用）。
    pub fn cancel_after_ms(&self, millis: u32) {
        if millis == 0 {
            self.cancel();
            return;
        }

        let deadline_micros = dotrs_pal::now_micros().saturating_add((millis as u64) * 1_000);
        timer::schedule_cancel(deadline_micros, &self.state);
    }
}

/// 非同期処理へ渡してキャンセル状態を監視するためのトークン
/// （C# の `CancellationToken` に相当）
#[derive(Clone)]
pub struct CancellationToken {
    inner: Option<Arc<Mutex<CancellationState>>>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::none()
    }
}

impl CancellationToken {
    /// 決してキャンセルされない空のトークンを返します（C# の `CancellationToken.None` に相当）。
    pub fn none() -> Self {
        Self { inner: None }
    }

    /// このトークンがキャンセルされ得るかを返します。
    pub fn can_be_canceled(&self) -> bool {
        self.inner.is_some()
    }

    /// キャンセルが要求されているかを返します。
    pub fn is_cancellation_requested(&self) -> bool {
        match &self.inner {
            Some(state) => state.lock().cancelled,
            None => false,
        }
    }

    /// キャンセル済みの場合は `Err(OperationCanceledError)` を返します。
    /// `?` 演算子と組み合わせることで C# の `ThrowIfCancellationRequested()` 相当として使えます。
    pub fn check(&self) -> Result<(), OperationCanceledError> {
        if self.is_cancellation_requested() {
            Err(OperationCanceledError)
        } else {
            Ok(())
        }
    }

    /// キャンセルされるまで非同期で待機する `Future` を返します。
    pub fn cancelled(&self) -> CancelledFuture {
        CancelledFuture {
            token: self.clone(),
        }
    }

    fn register_waker(&self, waker: &Waker) -> bool {
        let Some(state) = &self.inner else {
            return false;
        };
        let mut guard = state.lock();
        if guard.cancelled {
            return true;
        }
        if !guard.wakers.iter().any(|w| w.will_wake(waker)) {
            guard.wakers.push(waker.clone());
        }
        false
    }
}

/// `CancellationToken::cancelled()` が返す待機用 `Future`
pub struct CancelledFuture {
    token: CancellationToken,
}

impl Future for CancelledFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.token.register_waker(cx.waker()) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

struct RunState<T> {
    result: Option<T>,
    waker: Option<Waker>,
}

/// `Task::run` によって別スレッドで実行中の処理を表す `Future`
pub struct RunTask<T> {
    state: Arc<Mutex<RunState<T>>>,
}

impl<T> Future for RunTask<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = self.state.lock();
        if let Some(value) = guard.result.take() {
            drop(guard);
            return Poll::Ready(value);
        }

        let should_update = match &guard.waker {
            Some(existing) => !existing.will_wake(cx.waker()),
            None => true,
        };
        if should_update {
            guard.waker = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

pub(crate) struct DelayState {
    pub(crate) completed: bool,
    pub(crate) aborted: bool,
    pub(crate) started: bool,
    pub(crate) waker: Option<Waker>,
}

fn poll_delay_state(
    state: &Arc<Mutex<DelayState>>,
    deadline_micros: u64,
    cx: &mut Context<'_>,
) -> Poll<()> {
    if dotrs_pal::now_micros() >= deadline_micros {
        return Poll::Ready(());
    }

    let should_spawn = {
        let mut guard = state.lock();
        if guard.completed {
            return Poll::Ready(());
        }
        let should_update = match &guard.waker {
            Some(existing) => !existing.will_wake(cx.waker()),
            None => true,
        };
        if should_update {
            guard.waker = Some(cx.waker().clone());
        }
        if !guard.started {
            guard.started = true;
            true
        } else {
            false
        }
    };

    if should_spawn && !timer::schedule_delay(deadline_micros, state) {
        state.lock().started = false;
        let rem_micros = deadline_micros.saturating_sub(dotrs_pal::now_micros());
        if rem_micros == 0 {
            state.lock().completed = true;
            return Poll::Ready(());
        }
        let step_ms = rem_micros.div_ceil(1_000).clamp(1, 5) as u32;
        dotrs_pal::sleep_ms(step_ms);
        if dotrs_pal::now_micros() >= deadline_micros {
            state.lock().completed = true;
            return Poll::Ready(());
        }
        cx.waker().wake_by_ref();
    }

    Poll::Pending
}

/// `Task::delay` が返す非同期タイマー待機用 `Future`
pub struct DelayTask {
    deadline_micros: u64,
    state: Arc<Mutex<DelayState>>,
}

impl Drop for DelayTask {
    fn drop(&mut self) {
        let mut guard = self.state.lock();
        guard.aborted = true;
        guard.waker = None;
    }
}

impl Future for DelayTask {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        poll_delay_state(&self.state, self.deadline_micros, cx)
    }
}

/// `Task::delay_with_token` が返すキャンセル対応タイマー待機用 `Future`
pub struct CancellableDelayTask {
    deadline_micros: u64,
    state: Arc<Mutex<DelayState>>,
    token: CancellationToken,
}

impl Drop for CancellableDelayTask {
    fn drop(&mut self) {
        let mut guard = self.state.lock();
        guard.aborted = true;
        guard.waker = None;
    }
}

impl Future for CancellableDelayTask {
    type Output = Result<(), OperationCanceledError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.token.register_waker(cx.waker()) {
            return Poll::Ready(Err(OperationCanceledError));
        }

        match poll_delay_state(&self.state, self.deadline_micros, cx) {
            Poll::Ready(()) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// `Task::when_all` が返す 2 つの `Future` を並行駆動する `Future`
pub struct WhenAll2<F1: Future, F2: Future> {
    f1: Option<Pin<Box<F1>>>,
    r1: Option<F1::Output>,
    f2: Option<Pin<Box<F2>>>,
    r2: Option<F2::Output>,
}

impl<F1: Future, F2: Future> Unpin for WhenAll2<F1, F2> {}

impl<F1: Future, F2: Future> Future for WhenAll2<F1, F2> {
    type Output = (F1::Output, F2::Output);

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        let f1_done = match this.f1.as_mut() {
            Some(fut1) => match fut1.as_mut().poll(cx) {
                Poll::Ready(val) => {
                    this.r1 = Some(val);
                    true
                }
                Poll::Pending => false,
            },
            None => false,
        };
        if f1_done {
            this.f1 = None;
        }

        let f2_done = match this.f2.as_mut() {
            Some(fut2) => match fut2.as_mut().poll(cx) {
                Poll::Ready(val) => {
                    this.r2 = Some(val);
                    true
                }
                Poll::Pending => false,
            },
            None => false,
        };
        if f2_done {
            this.f2 = None;
        }

        if this.f1.is_none() && this.f2.is_none() {
            if let (Some(out1), Some(out2)) = (this.r1.take(), this.r2.take()) {
                return Poll::Ready((out1, out2));
            }
        }
        Poll::Pending
    }
}

/// .NET の `System.Threading.Tasks.Task` に相当する非同期操作のエントリポイント
pub struct Task;

impl Task {
    /// 重い計算やブロッキング処理を別 OS スレッドへ逃がし、完了を `.await` できるタスクを起動します。
    /// スレッド起動に失敗した場合は `None` を返します。
    pub fn try_run<F, T>(f: F) -> Option<RunTask<T>>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let state = Arc::new(Mutex::new(RunState {
            result: None,
            waker: None,
        }));
        let worker_state = Arc::clone(&state);

        dotrs_pal::spawn_thread(move || {
            let value = f();
            let waker = {
                let mut guard = worker_state.lock();
                guard.result = Some(value);
                guard.waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        })?;

        Some(RunTask { state })
    }

    /// 重い計算やブロッキング処理を別 OS スレッドへ逃がし、完了を `.await` できるタスクを起動します。
    /// （C# の `Task.Run(...)` に相当）
    /// スレッド起動に失敗した場合は呼び出し側スレッドで同期実行して結果を格納します。
    pub fn run<F, T>(f: F) -> RunTask<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let state = Arc::new(Mutex::new(RunState {
            result: None,
            waker: None,
        }));
        let worker_state = Arc::clone(&state);
        let task_fn = Arc::new(Mutex::new(Some(f)));
        let worker_fn = Arc::clone(&task_fn);

        let handle = dotrs_pal::spawn_thread(move || {
            let Some(func) = worker_fn.lock().take() else {
                return;
            };
            let value = func();
            let waker = {
                let mut guard = worker_state.lock();
                guard.result = Some(value);
                guard.waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        });

        if handle.is_none()
            && let Some(func) = task_fn.lock().take()
        {
            let value = func();
            let mut guard = state.lock();
            guard.result = Some(value);
        }

        RunTask { state }
    }

    /// 指定ミリ秒だけ非同期で待機します。
    /// （C# の `Task.Delay(milliseconds)` に相当）
    pub fn delay(millis: u32) -> DelayTask {
        let deadline_micros = dotrs_pal::now_micros().saturating_add((millis as u64) * 1_000);
        DelayTask {
            deadline_micros,
            state: Arc::new(Mutex::new(DelayState {
                completed: millis == 0,
                aborted: false,
                started: false,
                waker: None,
            })),
        }
    }

    /// キャンセル監視付きで指定ミリ秒だけ非同期で待機します。
    /// （C# の `Task.Delay(milliseconds, cancellationToken)` に相当）
    pub fn delay_with_token(millis: u32, token: &CancellationToken) -> CancellableDelayTask {
        let deadline_micros = dotrs_pal::now_micros().saturating_add((millis as u64) * 1_000);
        CancellableDelayTask {
            deadline_micros,
            state: Arc::new(Mutex::new(DelayState {
                completed: millis == 0,
                aborted: false,
                started: false,
                waker: None,
            })),
            token: token.clone(),
        }
    }

    /// 2 つの非同期処理を並行して進め、両方の完了結果をタプルで返します。
    /// （C# の `Task.WhenAll(t1, t2)` に相当）
    pub fn when_all<F1, F2>(f1: F1, f2: F2) -> WhenAll2<F1, F2>
    where
        F1: Future,
        F2: Future,
    {
        WhenAll2 {
            f1: Some(Box::pin(f1)),
            r1: None,
            f2: Some(Box::pin(f2)),
            r2: None,
        }
    }
}
