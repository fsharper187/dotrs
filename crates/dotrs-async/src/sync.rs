use crate::{CancellationToken, OperationCanceledError};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::future::Future;
use core::ops::{Deref, DerefMut};
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use dotrs_pal::{ExclusiveSlot, ExclusiveSlotGuard, Mutex};

struct WaiterState {
    granted: bool,
    cancelled: bool,
    waker: Option<Waker>,
}

struct WaiterNode {
    id: u64,
    state: Mutex<WaiterState>,
}

struct SemaphoreState {
    permits: usize,
    next_waiter_id: u64,
    waiters: VecDeque<Arc<WaiterNode>>,
}

/// 非同期タスク間で同時実行数（パーミット）を制御する軽量セマフォ
/// （C# の `SemaphoreSlim` 相当）
pub struct AsyncSemaphore {
    state: Mutex<SemaphoreState>,
}

impl AsyncSemaphore {
    /// 指定された初期パーミット数で新しい `AsyncSemaphore` を生成します。
    pub const fn new(initial_permits: usize) -> Self {
        Self {
            state: Mutex::new(SemaphoreState {
                permits: initial_permits,
                next_waiter_id: 0,
                waiters: VecDeque::new(),
            }),
        }
    }

    /// 現在即座に取得可能なパーミット数を返します。
    pub fn available_permits(&self) -> usize {
        self.state.lock().permits
    }

    fn try_consume_one(&self) -> bool {
        let mut sem = self.state.lock();
        if sem.permits > 0 {
            sem.permits -= 1;
            true
        } else {
            false
        }
    }

    /// 1 つのパーミットを返却し、待機中の先頭タスクがあれば起床させます（Waker はロック外で起動）。
    fn release_one(&self) {
        let mut waker_to_wake: Option<Waker> = None;
        {
            let mut sem = self.state.lock();
            let mut granted = false;
            while let Some(node) = sem.waiters.pop_front() {
                let mut ws = node.state.lock();
                if !ws.cancelled {
                    ws.granted = true;
                    waker_to_wake = ws.waker.take();
                    granted = true;
                    break;
                }
            }
            if !granted {
                sem.permits = sem.permits.saturating_add(1);
            }
        }
        if let Some(w) = waker_to_wake {
            w.wake();
        }
    }

    /// 指定数だけパーミットを追加し、待機中のタスクを FIFO 順で起床させます。
    pub fn add_permits(&self, n: usize) {
        if n == 0 {
            return;
        }
        if n == 1 {
            self.release_one();
            return;
        }

        let mut wakers = Vec::new();
        {
            let mut sem = self.state.lock();
            let mut remaining = n;
            while remaining > 0 {
                let Some(node) = sem.waiters.pop_front() else {
                    break;
                };
                let mut ws = node.state.lock();
                if !ws.cancelled {
                    ws.granted = true;
                    if let Some(w) = ws.waker.take() {
                        wakers.push(w);
                    }
                    remaining -= 1;
                }
            }
            if remaining > 0 {
                sem.permits = sem.permits.saturating_add(remaining);
            }
        }
        for w in wakers {
            w.wake();
        }
    }

    /// 待機せずに 1 つのパーミット取得を試みます。
    pub fn try_acquire(&self) -> Option<SemaphorePermit<'_>> {
        if self.try_consume_one() {
            Some(SemaphorePermit {
                sem: self,
                active: true,
            })
        } else {
            None
        }
    }

    /// 待機せずに所有権付きパーミット取得を試みます。
    pub fn try_acquire_owned(self: &Arc<Self>) -> Option<OwnedSemaphorePermit> {
        if self.try_consume_one() {
            Some(OwnedSemaphorePermit {
                sem: Arc::clone(self),
                active: true,
            })
        } else {
            None
        }
    }

    /// 1 つのパーミットを取得するまで非同期で待機します。
    pub fn acquire_async(&self) -> AcquireFuture<'_> {
        AcquireFuture {
            sem: self,
            waiter: None,
        }
    }

    /// キャンセル監視付きで 1 つのパーミットを取得するまで非同期で待機します。
    pub fn acquire_with_token_async<'a>(
        &'a self,
        token: &'a CancellationToken,
    ) -> CancellableAcquireFuture<'a> {
        CancellableAcquireFuture {
            sem: self,
            token,
            waiter: None,
        }
    }

    /// 所有権付きパーミットを取得するまで非同期で待機します。
    pub fn acquire_owned_async(self: Arc<Self>) -> OwnedAcquireFuture {
        OwnedAcquireFuture {
            sem: self,
            waiter: None,
        }
    }

    /// キャンセル監視付きで所有権付きパーミットを取得するまで非同期で待機します。
    pub fn acquire_owned_with_token_async(
        self: Arc<Self>,
        token: &CancellationToken,
    ) -> CancellableOwnedAcquireFuture {
        CancellableOwnedAcquireFuture {
            sem: self,
            token: token.clone(),
            waiter: None,
        }
    }

    fn poll_acquire(
        &self,
        waiter_slot: &mut Option<Arc<WaiterNode>>,
        cx: &mut Context<'_>,
    ) -> Poll<()> {
        if let Some(node) = waiter_slot.as_ref() {
            let mut ws = node.state.lock();
            if ws.granted {
                drop(ws);
                *waiter_slot = None;
                return Poll::Ready(());
            }
            let should_update = match &ws.waker {
                Some(existing) => !existing.will_wake(cx.waker()),
                None => true,
            };
            if should_update {
                ws.waker = Some(cx.waker().clone());
            }
            return Poll::Pending;
        }

        let mut sem = self.state.lock();
        if sem.permits > 0 {
            sem.permits -= 1;
            return Poll::Ready(());
        }
        let id = sem.next_waiter_id;
        sem.next_waiter_id = sem.next_waiter_id.wrapping_add(1);
        let node = Arc::new(WaiterNode {
            id,
            state: Mutex::new(WaiterState {
                granted: false,
                cancelled: false,
                waker: Some(cx.waker().clone()),
            }),
        });
        sem.waiters.push_back(Arc::clone(&node));
        *waiter_slot = Some(node);
        Poll::Pending
    }

    fn abort_waiter(&self, waiter_slot: &mut Option<Arc<WaiterNode>>) {
        let Some(node) = waiter_slot.take() else {
            return;
        };
        let was_granted = {
            let mut ws = node.state.lock();
            ws.cancelled = true;
            ws.waker = None;
            ws.granted
        };
        if was_granted {
            self.release_one();
        } else {
            self.state.lock().waiters.retain(|w| w.id != node.id);
        }
    }
}

impl fmt::Debug for AsyncSemaphore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncSemaphore")
            .field("available_permits", &self.available_permits())
            .finish()
    }
}

/// `AsyncSemaphore` から借用取得されたパーミット（ドロップ時に自動返却）
pub struct SemaphorePermit<'a> {
    sem: &'a AsyncSemaphore,
    active: bool,
}

impl SemaphorePermit<'_> {
    /// ドロップ時の自動返却を無効化し、パーミットを消費したままにします。
    pub fn forget(mut self) {
        self.active = false;
    }
}

impl Drop for SemaphorePermit<'_> {
    fn drop(&mut self) {
        if self.active {
            self.sem.release_one();
        }
    }
}

impl fmt::Debug for SemaphorePermit<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SemaphorePermit")
            .field("active", &self.active)
            .finish()
    }
}

/// `AsyncSemaphore` から所有権付きで取得されたパーミット（ドロップ時に自動返却）
pub struct OwnedSemaphorePermit {
    sem: Arc<AsyncSemaphore>,
    active: bool,
}

impl OwnedSemaphorePermit {
    /// ドロップ時の自動返却を無効化し、パーミットを消費したままにします（`Arc` は通常通り解放）。
    pub fn forget(mut self) {
        self.active = false;
    }
}

impl Drop for OwnedSemaphorePermit {
    fn drop(&mut self) {
        if self.active {
            self.sem.release_one();
        }
    }
}

impl fmt::Debug for OwnedSemaphorePermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedSemaphorePermit")
            .field("active", &self.active)
            .finish()
    }
}

/// `AsyncSemaphore::acquire_async` が返す待機用 `Future`
pub struct AcquireFuture<'a> {
    sem: &'a AsyncSemaphore,
    waiter: Option<Arc<WaiterNode>>,
}

impl Unpin for AcquireFuture<'_> {}

impl Drop for AcquireFuture<'_> {
    fn drop(&mut self) {
        self.sem.abort_waiter(&mut self.waiter);
    }
}

impl<'a> Future for AcquireFuture<'a> {
    type Output = SemaphorePermit<'a>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        match this.sem.poll_acquire(&mut this.waiter, cx) {
            Poll::Ready(()) => Poll::Ready(SemaphorePermit {
                sem: this.sem,
                active: true,
            }),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// `AsyncSemaphore::acquire_with_token_async` が返すキャンセル対応待機用 `Future`
pub struct CancellableAcquireFuture<'a> {
    sem: &'a AsyncSemaphore,
    token: &'a CancellationToken,
    waiter: Option<Arc<WaiterNode>>,
}

impl Unpin for CancellableAcquireFuture<'_> {}

impl Drop for CancellableAcquireFuture<'_> {
    fn drop(&mut self) {
        self.sem.abort_waiter(&mut self.waiter);
    }
}

impl<'a> Future for CancellableAcquireFuture<'a> {
    type Output = Result<SemaphorePermit<'a>, OperationCanceledError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        if this.token.register_waker(cx.waker()) {
            this.sem.abort_waiter(&mut this.waiter);
            return Poll::Ready(Err(OperationCanceledError));
        }

        match this.sem.poll_acquire(&mut this.waiter, cx) {
            Poll::Ready(()) => Poll::Ready(Ok(SemaphorePermit {
                sem: this.sem,
                active: true,
            })),
            Poll::Pending => {
                if this.token.is_cancellation_requested() {
                    this.sem.abort_waiter(&mut this.waiter);
                    Poll::Ready(Err(OperationCanceledError))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

/// `AsyncSemaphore::acquire_owned_async` が返す所有権付き待機用 `Future`
pub struct OwnedAcquireFuture {
    sem: Arc<AsyncSemaphore>,
    waiter: Option<Arc<WaiterNode>>,
}

impl Unpin for OwnedAcquireFuture {}

impl Drop for OwnedAcquireFuture {
    fn drop(&mut self) {
        self.sem.abort_waiter(&mut self.waiter);
    }
}

impl Future for OwnedAcquireFuture {
    type Output = OwnedSemaphorePermit;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        match this.sem.poll_acquire(&mut this.waiter, cx) {
            Poll::Ready(()) => Poll::Ready(OwnedSemaphorePermit {
                sem: Arc::clone(&this.sem),
                active: true,
            }),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// `AsyncSemaphore::acquire_owned_with_token_async` が返すキャンセル対応所有権付き待機用 `Future`
pub struct CancellableOwnedAcquireFuture {
    sem: Arc<AsyncSemaphore>,
    token: CancellationToken,
    waiter: Option<Arc<WaiterNode>>,
}

impl Unpin for CancellableOwnedAcquireFuture {}

impl Drop for CancellableOwnedAcquireFuture {
    fn drop(&mut self) {
        self.sem.abort_waiter(&mut self.waiter);
    }
}

impl Future for CancellableOwnedAcquireFuture {
    type Output = Result<OwnedSemaphorePermit, OperationCanceledError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        if this.token.register_waker(cx.waker()) {
            this.sem.abort_waiter(&mut this.waiter);
            return Poll::Ready(Err(OperationCanceledError));
        }

        match this.sem.poll_acquire(&mut this.waiter, cx) {
            Poll::Ready(()) => Poll::Ready(Ok(OwnedSemaphorePermit {
                sem: Arc::clone(&this.sem),
                active: true,
            })),
            Poll::Pending => {
                if this.token.is_cancellation_requested() {
                    this.sem.abort_waiter(&mut this.waiter);
                    Poll::Ready(Err(OperationCanceledError))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

/// `.await` を跨いで保持できる `#![forbid(unsafe_code)]` 非同期排他ロック
pub struct AsyncMutex<T> {
    sem: AsyncSemaphore,
    slot: ExclusiveSlot<T>,
}

impl<T> AsyncMutex<T> {
    /// 指定した初期値を持つ未ロック状態の `AsyncMutex` を生成します。
    pub const fn new(value: T) -> Self {
        Self {
            sem: AsyncSemaphore::new(1),
            slot: ExclusiveSlot::new(value),
        }
    }

    /// 待機せずに排他ロックの取得を試みます。
    pub fn try_lock(&self) -> Option<AsyncMutexGuard<'_, T>> {
        let permit = self.sem.try_acquire()?;
        let slot_guard = self.slot.try_enter()?;
        Some(AsyncMutexGuard {
            slot_guard,
            _permit: permit,
        })
    }

    /// 排他ロックを取得するまで非同期で待機します。
    pub fn lock_async(&self) -> AsyncMutexLockFuture<'_, T> {
        AsyncMutexLockFuture {
            mutex: self,
            acquire: self.sem.acquire_async(),
            permit: None,
        }
    }

    /// キャンセル監視付きで排他ロックを取得するまで非同期で待機します。
    pub fn lock_with_token_async<'a>(
        &'a self,
        token: &'a CancellationToken,
    ) -> CancellableAsyncMutexLockFuture<'a, T> {
        CancellableAsyncMutexLockFuture {
            mutex: self,
            acquire: self.sem.acquire_with_token_async(token),
            token,
            permit: None,
        }
    }

    /// 排他借用下で内部データへの可変参照を取得します。
    pub fn get_mut(&mut self) -> &mut T {
        self.slot.get_mut()
    }

    /// ロックを消費して内部の所有権を取り出します。
    pub fn into_inner(self) -> T {
        self.slot.into_inner()
    }
}

impl<T: Default> Default for AsyncMutex<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T> From<T> for AsyncMutex<T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<T: fmt::Debug> fmt::Debug for AsyncMutex<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("AsyncMutex");
        match self.try_lock() {
            Some(guard) => d.field("data", &*guard),
            None => d.field("data", &format_args!("<locked>")),
        };
        d.finish()
    }
}

/// `AsyncMutex` の排他ロックガード（ドロップ時に先にスロットを解放してから次タスクを起床）
pub struct AsyncMutexGuard<'a, T> {
    slot_guard: ExclusiveSlotGuard<'a, T>,
    _permit: SemaphorePermit<'a>,
}

impl<T> Deref for AsyncMutexGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.slot_guard
    }
}

impl<T> DerefMut for AsyncMutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.slot_guard
    }
}

impl<T: fmt::Debug> fmt::Debug for AsyncMutexGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

/// `AsyncMutex::lock_async` が返す待機用 `Future`
pub struct AsyncMutexLockFuture<'a, T> {
    mutex: &'a AsyncMutex<T>,
    acquire: AcquireFuture<'a>,
    permit: Option<SemaphorePermit<'a>>,
}

impl<T> Unpin for AsyncMutexLockFuture<'_, T> {}

impl<'a, T> Future for AsyncMutexLockFuture<'a, T> {
    type Output = AsyncMutexGuard<'a, T>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        if this.permit.is_none() {
            match Pin::new(&mut this.acquire).poll(cx) {
                Poll::Ready(permit) => this.permit = Some(permit),
                Poll::Pending => return Poll::Pending,
            }
        }

        if let Some(slot_guard) = this.mutex.slot.try_enter()
            && let Some(permit) = this.permit.take()
        {
            return Poll::Ready(AsyncMutexGuard {
                slot_guard,
                _permit: permit,
            });
        }

        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// `AsyncMutex::lock_with_token_async` が返すキャンセル対応待機用 `Future`
pub struct CancellableAsyncMutexLockFuture<'a, T> {
    mutex: &'a AsyncMutex<T>,
    acquire: CancellableAcquireFuture<'a>,
    token: &'a CancellationToken,
    permit: Option<SemaphorePermit<'a>>,
}

impl<T> Unpin for CancellableAsyncMutexLockFuture<'_, T> {}

impl<'a, T> Future for CancellableAsyncMutexLockFuture<'a, T> {
    type Output = Result<AsyncMutexGuard<'a, T>, OperationCanceledError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        if this.permit.is_none() {
            match Pin::new(&mut this.acquire).poll(cx) {
                Poll::Ready(Ok(permit)) => this.permit = Some(permit),
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        } else if this.token.register_waker(cx.waker()) {
            this.permit = None;
            return Poll::Ready(Err(OperationCanceledError));
        }

        if let Some(slot_guard) = this.mutex.slot.try_enter()
            && let Some(permit) = this.permit.take()
        {
            return Poll::Ready(Ok(AsyncMutexGuard {
                slot_guard,
                _permit: permit,
            }));
        }

        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
