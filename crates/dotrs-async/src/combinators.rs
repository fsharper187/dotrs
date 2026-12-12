use crate::DelayTask;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

/// 現在のタスクの実行権を一時的にエグゼキュータへ譲る `Future`
pub struct YieldNow {
    yielded: bool,
}

impl YieldNow {
    pub(crate) const fn new() -> Self {
        Self { yielded: false }
    }
}

impl Future for YieldNow {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// タイムアウト期限を超過したことを表すエラー型
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutError;

impl fmt::Display for TimeoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("操作がタイムアウトしました")
    }
}

impl Error for TimeoutError {}

/// `Task::with_timeout` / `Task::with_timeout_ms` が返すタイムアウト監視付き `Future`
pub struct TimeoutTask<F: Future> {
    future: Option<Pin<Box<F>>>,
    delay: Option<DelayTask>,
}

impl<F: Future> TimeoutTask<F> {
    pub(crate) fn new(future: F, delay: DelayTask) -> Self {
        Self {
            future: Some(Box::pin(future)),
            delay: Some(delay),
        }
    }
}

impl<F: Future> Unpin for TimeoutTask<F> {}

impl<F: Future> Future for TimeoutTask<F> {
    type Output = Result<F::Output, TimeoutError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        if let Some(fut) = this.future.as_mut()
            && let Poll::Ready(val) = fut.as_mut().poll(cx)
        {
            this.future = None;
            this.delay = None;
            return Poll::Ready(Ok(val));
        }

        if let Some(delay) = this.delay.as_mut() {
            if let Poll::Ready(()) = Pin::new(delay).poll(cx) {
                this.future = None;
                this.delay = None;
                return Poll::Ready(Err(TimeoutError));
            }
            return Poll::Pending;
        }

        Poll::Ready(Err(TimeoutError))
    }
}

/// `Task::when_any` が返す 2 択の勝者結果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Either2<A, B> {
    First(A),
    Second(B),
}

/// `Task::when_any` が返す 2 つの `Future` のいずれか先着完了を待つ `Future`
pub struct WhenAny2<F1: Future, F2: Future> {
    f1: Option<Pin<Box<F1>>>,
    f2: Option<Pin<Box<F2>>>,
}

impl<F1: Future, F2: Future> WhenAny2<F1, F2> {
    pub(crate) fn new(f1: F1, f2: F2) -> Self {
        Self {
            f1: Some(Box::pin(f1)),
            f2: Some(Box::pin(f2)),
        }
    }
}

impl<F1: Future, F2: Future> Unpin for WhenAny2<F1, F2> {}

impl<F1: Future, F2: Future> Future for WhenAny2<F1, F2> {
    type Output = Either2<F1::Output, F2::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        if let Some(fut1) = this.f1.as_mut()
            && let Poll::Ready(val) = fut1.as_mut().poll(cx)
        {
            this.f1 = None;
            this.f2 = None;
            return Poll::Ready(Either2::First(val));
        }

        if let Some(fut2) = this.f2.as_mut()
            && let Poll::Ready(val) = fut2.as_mut().poll(cx)
        {
            this.f1 = None;
            this.f2 = None;
            return Poll::Ready(Either2::Second(val));
        }

        Poll::Pending
    }
}

/// `Task::when_any_vec` が返す複数の同型 `Future` の最速完了を待つ `Future`
pub struct WhenAnyVec<F: Future> {
    futures: Vec<Pin<Box<F>>>,
}

impl<F: Future> WhenAnyVec<F> {
    pub(crate) fn new(futures: Vec<F>) -> Self {
        let mut pinned = Vec::with_capacity(futures.len());
        for fut in futures {
            pinned.push(Box::pin(fut));
        }
        Self { futures: pinned }
    }
}

impl<F: Future> Unpin for WhenAnyVec<F> {}

impl<F: Future> Future for WhenAnyVec<F> {
    type Output = Option<(usize, F::Output)>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.futures.is_empty() {
            return Poll::Ready(None);
        }

        let mut winner: Option<(usize, F::Output)> = None;
        for (idx, fut) in this.futures.iter_mut().enumerate() {
            if let Poll::Ready(val) = fut.as_mut().poll(cx) {
                winner = Some((idx, val));
                break;
            }
        }

        if let Some((idx, val)) = winner {
            this.futures.clear();
            return Poll::Ready(Some((idx, val)));
        }

        Poll::Pending
    }
}

enum WhenAllSlot<F: Future> {
    Pending(Pin<Box<F>>),
    Done(F::Output),
    Taken,
}

/// `Task::when_all_vec` が返す複数の同型 `Future` を並行駆動し入力順で結果を収集する `Future`
pub struct WhenAllVec<F: Future> {
    slots: Vec<WhenAllSlot<F>>,
}

impl<F: Future> WhenAllVec<F> {
    pub(crate) fn new(futures: Vec<F>) -> Self {
        let mut slots = Vec::with_capacity(futures.len());
        for fut in futures {
            slots.push(WhenAllSlot::Pending(Box::pin(fut)));
        }
        Self { slots }
    }
}

impl<F: Future> Unpin for WhenAllVec<F> {}

impl<F: Future> Future for WhenAllVec<F> {
    type Output = Vec<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut all_done = true;

        for slot in this.slots.iter_mut() {
            if let WhenAllSlot::Pending(fut) = slot {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(val) => {
                        *slot = WhenAllSlot::Done(val);
                    }
                    Poll::Pending => {
                        all_done = false;
                    }
                }
            }
        }

        if all_done {
            let mut out = Vec::with_capacity(this.slots.len());
            for slot in this.slots.iter_mut() {
                if let WhenAllSlot::Done(val) = core::mem::replace(slot, WhenAllSlot::Taken) {
                    out.push(val);
                }
            }
            return Poll::Ready(out);
        }

        Poll::Pending
    }
}
