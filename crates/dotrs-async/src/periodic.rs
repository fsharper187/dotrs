use crate::{CancellationToken, DelayState, OperationCanceledError, poll_delay_state};
use alloc::sync::Arc;
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use dotrs_pal::Mutex;

struct PeriodicShared {
    closed: bool,
    pending_delay: Option<Arc<Mutex<DelayState>>>,
}

/// 時間ドリフトと遅延後のバースト発火を抑えて一定間隔で非同期ティックを刻むタイマー
/// （.NET の `System.Threading.PeriodicTimer` に相当）
pub struct PeriodicTimer {
    period: Duration,
    period_micros: u64,
    next_deadline_micros: u64,
    state: Mutex<PeriodicShared>,
}

impl PeriodicTimer {
    /// 指定間隔の定期タイマーを作成します（マイクロ秒換算で `0` 以下の場合はパニックせず `None`）。
    pub fn create(period: Duration) -> Option<Self> {
        let period_micros = match u64::try_from(period.as_micros()) {
            Ok(0) => return None,
            Ok(v) => v,
            Err(_) => u64::MAX,
        };
        let now = dotrs_pal::now_micros();
        Some(Self {
            period,
            period_micros,
            next_deadline_micros: now.saturating_add(period_micros),
            state: Mutex::new(PeriodicShared {
                closed: false,
                pending_delay: None,
            }),
        })
    }

    /// ミリ秒指定で定期タイマーを作成します（`0` の場合は `None`）。
    pub fn from_millis(millis: u64) -> Option<Self> {
        Self::create(Duration::from_millis(millis))
    }

    /// 設定されたティック間隔を返します。
    pub const fn period(&self) -> Duration {
        self.period
    }

    /// 次のティック時刻まで非同期で待機します（クローズ済みなら `false`）。
    pub fn wait_for_next_tick_async(&mut self) -> NextTickFuture<'_> {
        NextTickFuture {
            timer: self,
            delay: None,
        }
    }

    /// キャンセル監視付きで次のティック時刻まで非同期で待機します。
    pub fn wait_for_next_tick_with_token_async<'a>(
        &'a mut self,
        token: &'a CancellationToken,
    ) -> CancellableNextTickFuture<'a> {
        CancellableNextTickFuture {
            timer: self,
            token,
            delay: None,
        }
    }

    /// 次回ティック目標時刻を現在時刻から 1 周期後へ再設定します。
    pub fn reset(&mut self) {
        self.next_deadline_micros = dotrs_pal::now_micros().saturating_add(self.period_micros);
    }

    /// タイマーを終了し、待機中のタスクがあれば即座に起床させます。
    pub fn close(&self) {
        let pending = {
            let mut guard = self.state.lock();
            guard.closed = true;
            guard.pending_delay.take()
        };
        if let Some(delay) = pending {
            let waker = {
                let mut dguard = delay.lock();
                dguard.completed = true;
                dguard.waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        }
    }

    /// タイマーが既に閉じられているかを返します。
    pub fn is_closed(&self) -> bool {
        self.state.lock().closed
    }

    fn advance_deadline(&mut self, now: u64) {
        let candidate = self.next_deadline_micros.saturating_add(self.period_micros);
        self.next_deadline_micros = if now >= candidate {
            now.saturating_add(self.period_micros)
        } else {
            candidate
        };
    }

    fn clear_delay(&self, delay_slot: &mut Option<Arc<Mutex<DelayState>>>) {
        let Some(delay) = delay_slot.take() else {
            return;
        };
        {
            let mut guard = self.state.lock();
            if let Some(current) = guard.pending_delay.as_ref()
                && Arc::ptr_eq(current, &delay)
            {
                guard.pending_delay = None;
            }
        }
        let mut dguard = delay.lock();
        dguard.aborted = true;
        dguard.waker = None;
    }

    fn poll_next_tick(
        &mut self,
        delay_slot: &mut Option<Arc<Mutex<DelayState>>>,
        cx: &mut Context<'_>,
    ) -> Poll<bool> {
        if self.is_closed() {
            self.clear_delay(delay_slot);
            return Poll::Ready(false);
        }

        let now = dotrs_pal::now_micros();
        if now >= self.next_deadline_micros {
            self.clear_delay(delay_slot);
            self.advance_deadline(now);
            return Poll::Ready(true);
        }

        let delay = match delay_slot.as_ref() {
            Some(existing) => Arc::clone(existing),
            None => {
                let created = Arc::new(Mutex::new(DelayState {
                    completed: false,
                    aborted: false,
                    started: false,
                    waker: None,
                }));
                {
                    let mut guard = self.state.lock();
                    if guard.closed {
                        return Poll::Ready(false);
                    }
                    guard.pending_delay = Some(Arc::clone(&created));
                }
                *delay_slot = Some(Arc::clone(&created));
                created
            }
        };

        match poll_delay_state(&delay, self.next_deadline_micros, cx) {
            Poll::Ready(()) => {
                self.clear_delay(delay_slot);
                if self.is_closed() {
                    Poll::Ready(false)
                } else {
                    let fired_at = dotrs_pal::now_micros().max(self.next_deadline_micros);
                    self.advance_deadline(fired_at);
                    Poll::Ready(true)
                }
            }
            Poll::Pending => {
                if self.is_closed() {
                    self.clear_delay(delay_slot);
                    Poll::Ready(false)
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl fmt::Debug for PeriodicTimer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeriodicTimer")
            .field("period", &self.period)
            .field("closed", &self.is_closed())
            .finish()
    }
}

/// `PeriodicTimer::wait_for_next_tick_async` が返す待機用 `Future`
pub struct NextTickFuture<'a> {
    timer: &'a mut PeriodicTimer,
    delay: Option<Arc<Mutex<DelayState>>>,
}

impl Unpin for NextTickFuture<'_> {}

impl Drop for NextTickFuture<'_> {
    fn drop(&mut self) {
        self.timer.clear_delay(&mut self.delay);
    }
}

impl Future for NextTickFuture<'_> {
    type Output = bool;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        this.timer.poll_next_tick(&mut this.delay, cx)
    }
}

/// `PeriodicTimer::wait_for_next_tick_with_token_async` が返すキャンセル対応待機用 `Future`
pub struct CancellableNextTickFuture<'a> {
    timer: &'a mut PeriodicTimer,
    token: &'a CancellationToken,
    delay: Option<Arc<Mutex<DelayState>>>,
}

impl Unpin for CancellableNextTickFuture<'_> {}

impl Drop for CancellableNextTickFuture<'_> {
    fn drop(&mut self) {
        self.timer.clear_delay(&mut self.delay);
    }
}

impl Future for CancellableNextTickFuture<'_> {
    type Output = Result<bool, OperationCanceledError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        if this.token.register_waker(cx.waker()) {
            this.timer.clear_delay(&mut this.delay);
            return Poll::Ready(Err(OperationCanceledError));
        }

        match this.timer.poll_next_tick(&mut this.delay, cx) {
            Poll::Ready(ticked) => Poll::Ready(Ok(ticked)),
            Poll::Pending => {
                if this.token.is_cancellation_requested() {
                    this.timer.clear_delay(&mut this.delay);
                    Poll::Ready(Err(OperationCanceledError))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}
