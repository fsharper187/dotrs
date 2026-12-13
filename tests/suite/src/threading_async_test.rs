use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use dotrs::System::Collections::HashSet;
use dotrs::System::Environment;
use dotrs::System::IO::{IoError, IoErrorKind};
use dotrs::System::Threading::{
    AsyncMutex, AsyncSemaphore, BoundedChannelFullMode, BoundedChannelOptions, CancellationToken,
    CancellationTokenSource, Channel, ChannelRecvError, ChannelSendError, ChannelSender, Channels,
    Condvar, Either2, LazyLock, Mutex, OnceLock, OperationCanceledError, OwnedSemaphorePermit,
    PeriodicTimer, RwLock, Task, TimeoutError, block_on, current_thread_id, sleep, sleep_ms,
    spawn_thread,
};
use dotrs::System::TimeSpan;
use dotrs_pal::ExclusiveSlot;

fn check(condition: bool, name: &str) {
    if !condition {
        dotrs::System::Console::write("FAIL: ");
        dotrs::System::Console::write_line(name);
        dotrs::runtime::exit_process(1);
    }
    dotrs::System::Console::write("PASS: ");
    dotrs::System::Console::write_line(name);
}

fn static_lazy_init() -> i32 {
    40
}

static STATIC_MUTEX: Mutex<i32> = Mutex::new(10);
static STATIC_RWLOCK: RwLock<i32> = RwLock::new(20);
static STATIC_ONCE: OnceLock<i32> = OnceLock::new();
static STATIC_LAZY: LazyLock<i32> = LazyLock::new(static_lazy_init as fn() -> i32);

fn test_static_sync_primitives() {
    let once_before = STATIC_ONCE.get().is_none();
    let lazy_before = LazyLock::get(&STATIC_LAZY).is_none();
    *STATIC_MUTEX.lock() += 5;
    *STATIC_RWLOCK.write() += 10;
    let once_set = STATIC_ONCE.set(30).is_ok();
    let lazy_val = *STATIC_LAZY;
    let ok1 = once_before && lazy_before && *STATIC_MUTEX.lock() == 15;
    let ok2 = *STATIC_RWLOCK.read() == 30 && once_set && STATIC_ONCE.get() == Some(&30);
    let ok3 = lazy_val == 40 && LazyLock::get(&STATIC_LAZY) == Some(&40);
    check(
        ok1 && ok2 && ok3,
        "static 同期プリミティブ初期化・参照・更新 (Mutex/RwLock/OnceLock/LazyLock)",
    );
}

fn signal_and_wait(sync: &(Mutex<u8>, Condvar)) {
    let mut st = sync.0.lock();
    *st = 1;
    sync.1.notify_all();
    while *st != 2 {
        st = sync.1.wait(st);
    }
}

fn wait_ready_and_release<R>(sync: &(Mutex<u8>, Condvar), f: impl FnOnce() -> R) -> R {
    {
        let mut st = sync.0.lock();
        while *st != 1 {
            st = sync.1.wait(st);
        }
    }
    let out = f();
    let mut st = sync.0.lock();
    *st = 2;
    sync.1.notify_all();
    out
}

fn with_contended<S: Send + Sync + 'static, R>(
    target: &Arc<S>,
    hold: fn(&S, &(Mutex<u8>, Condvar)),
    probe: impl FnOnce() -> R,
) -> (bool, R) {
    let sync = Arc::new((Mutex::new(0u8), Condvar::new()));
    let (tw, sw) = (Arc::clone(target), Arc::clone(&sync));
    let handle = spawn_thread(move || hold(&tw, &sw));
    let res = wait_ready_and_release(&sync, probe);
    (handle.is_some_and(|h| h.join()), res)
}

fn test_rwlock_and_mutex_try_lock() {
    let rw = Arc::new(RwLock::new(123i32));
    let (reader_joined, main_read_val) = with_contended(
        &rw,
        |r, s| {
            let g = r.read();
            assert!(*g == 123);
            signal_and_wait(s);
        },
        || {
            let (g1, g2) = (rw.read(), rw.try_read());
            assert!(rw.try_write().is_none());
            if g2.as_deref() == Some(&123) { *g1 } else { -1 }
        },
    );
    let (writer_joined, (read_blocked, write_blocked)) = with_contended(
        &rw,
        |r, s| {
            let mut g = r.write();
            *g = 777;
            signal_and_wait(s);
        },
        || (rw.try_read().is_none(), rw.try_write().is_none()),
    );
    let updated_val = *rw.read();
    let mut owned_rw = RwLock::new(String::from("hello"));
    owned_rw.get_mut().push_str("-rw");
    let inner_str = owned_rw.into_inner();

    let mtx = Arc::new(Mutex::new(10u32));
    let (mtx_joined, mtx_try_failed) = with_contended(
        &mtx,
        |m, s| {
            let mut g = m.lock();
            *g = 50;
            signal_and_wait(s);
        },
        || mtx.try_lock().is_none(),
    );
    let mtx_try_ok = mtx.try_lock().is_some_and(|mut g| {
        *g += 5;
        *g == 55
    });
    let ok1 = main_read_val == 123 && reader_joined && read_blocked && write_blocked;
    let ok2 = writer_joined && updated_val == 777 && inner_str == "hello-rw";
    let ok3 = mtx_try_failed && mtx_joined && mtx_try_ok;
    check(
        ok1 && ok2 && ok3,
        "RwLock (並行read・write排他・try_read/try_write・into_inner) & Mutex::try_lock",
    );
}

fn test_once_lock() {
    let cell = OnceLock::new();
    let first_set = cell.set(String::from("first")).is_ok();
    let dup_set = cell.set(String::from("second")) == Err(String::from("second"));
    let eq_ok = cell == cell.clone() && cell == OnceLock::from(String::from("first"));
    let mut owned = cell;
    if let Some(s) = owned.get_mut() {
        s.push_str("-mut");
    }
    let taken = owned.take();
    let empty_after_take = owned.get().is_none() && owned.into_inner().is_none();

    let try_cell = Arc::new(OnceLock::<u32>::new());
    let sync = Arc::new((Mutex::new(false), Condvar::new()));
    let (wc, ws) = (Arc::clone(&try_cell), Arc::clone(&sync));
    let worker = spawn_thread(move || {
        *ws.0.lock() = true;
        ws.1.notify_one();
        let _ = wc.get_or_try_init(|| -> Result<u32, ()> {
            sleep_ms(15);
            Err(())
        });
    });
    {
        let mut ready = sync.0.lock();
        while !*ready {
            ready = sync.1.wait(ready);
        }
    }
    sleep_ms(5);
    let recovered = try_cell.get_or_try_init(|| -> Result<u32, ()> { Ok(999) });
    let worker_joined = worker.is_some_and(|h| h.join());
    let drop_check = OnceLock::new();
    let _ = drop_check.set(String::from("owned"));
    let ok1 = first_set && dup_set && eq_ok && taken == Some(String::from("first-mut"));
    let ok2 = empty_after_take && recovered == Ok(&999) && try_cell.get() == Some(&999);
    let ok3 = worker_joined && drop_check.into_inner() == Some(String::from("owned"));
    check(
        ok1 && ok2 && ok3,
        "OnceLock (set重複・get_or_try_init失敗復帰・take/into_inner・トレイト実装)",
    );
}

fn fn_ptr_init() -> i32 {
    314
}

fn test_lazy_lock() {
    let fn_lazy: LazyLock<i32> = LazyLock::new(fn_ptr_init as fn() -> i32);
    let def_lazy: LazyLock<Vec<u8>> = LazyLock::default();
    let fn_before = LazyLock::get(&fn_lazy).is_none();
    let (fn_val, def_empty) = (*fn_lazy, def_lazy.is_empty());
    let eval_count = Arc::new(AtomicUsize::new(0));
    let eval_in = Arc::clone(&eval_count);
    let prefix = String::from("lazy-");
    let shared_lazy = Arc::new(LazyLock::new(move || {
        eval_in.fetch_add(1, Ordering::SeqCst);
        alloc::format!("{prefix}ok")
    }));
    let handles: Vec<_> = (0..4)
        .filter_map(|_| {
            let cell = Arc::clone(&shared_lazy);
            spawn_thread(move || assert!(LazyLock::force(&cell) == "lazy-ok"))
        })
        .collect();
    let main_ref: &str = shared_lazy.as_str();
    let all_joined = handles.len() == 4 && handles.into_iter().all(|h| h.join());
    let ok1 = fn_before && fn_val == 314 && def_empty && main_ref == "lazy-ok";
    check(
        ok1 && all_joined && eval_count.load(Ordering::SeqCst) == 1,
        "LazyLock (関数ポインタ・Default・キャプチャ付クロージャの1回限り評価)",
    );
}

fn test_thread_id_sleep_and_exclusive_slot() {
    let main_tid = current_thread_id();
    let worker_tid = Arc::new(Mutex::new(0u64));
    let wt = Arc::clone(&worker_tid);
    let joined = spawn_thread(move || *wt.lock() = current_thread_id()).is_some_and(|t| t.join());
    let child_tid = *worker_tid.lock();
    sleep(TimeSpan::from_millis(-10));
    sleep(TimeSpan::ZERO);
    let t0 = dotrs_pal::now_micros();
    sleep(TimeSpan::from_millis(20));
    let elapsed_us = dotrs_pal::now_micros().saturating_sub(t0);

    static STATIC_SLOT: ExclusiveSlot<u32> = ExclusiveSlot::new(10u32);
    let g1 = STATIC_SLOT.try_enter();
    let contended = STATIC_SLOT.try_enter().is_none();
    let sent_ok = g1
        .and_then(|mut guard| {
            *guard += 5;
            spawn_thread(move || {
                *guard += 7;
                drop(guard);
            })
        })
        .is_some_and(|t| t.join());
    let reentered_val = STATIC_SLOT.try_enter().map(|g| *g);
    let mut owned_slot = ExclusiveSlot::new(String::from("slot"));
    owned_slot.get_mut().push_str("-ok");
    let ok1 = main_tid != 0 && child_tid != 0 && main_tid != child_tid && joined;
    let ok2 = elapsed_us >= 15_000 && contended && sent_ok && reentered_val == Some(22);
    check(
        ok1 && ok2 && owned_slot.into_inner() == "slot-ok",
        "current_thread_id・sleep(TimeSpan)・ExclusiveSlot (占有/Send解放)",
    );
}

struct DropWatchPending(Arc<AtomicUsize>);
impl Future for DropWatchPending {
    type Output = i32;
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<i32> {
        Poll::Pending
    }
}
impl Drop for DropWatchPending {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct DelayedWithDrop(dotrs::System::Threading::DelayTask, i32, Arc<AtomicUsize>);
impl DelayedWithDrop {
    fn new(ms: u32, value: i32, dropped: &Arc<AtomicUsize>) -> Self {
        Self(Task::delay(ms), value, Arc::clone(dropped))
    }
}
impl Future for DelayedWithDrop {
    type Output = i32;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<i32> {
        Pin::new(&mut self.0).poll(cx).map(|()| self.1)
    }
}
impl Drop for DelayedWithDrop {
    fn drop(&mut self) {
        self.2.fetch_add(1, Ordering::SeqCst);
    }
}

fn test_worker_pool_reuse() {
    let max_workers = Environment::processor_count()
        .saturating_mul(8)
        .clamp(32, 256);
    let (mut tids, mut sum) = (HashSet::<u64>::new(), 0usize);
    for round in 0..10usize {
        let mut tasks = Vec::with_capacity(20);
        for i in 0..20usize {
            let idx = round * 20 + i;
            tasks.push(Task::run(move || {
                if round == 0 && i < 4 {
                    sleep_ms(5);
                }
                (idx, current_thread_id())
            }));
        }
        for (idx, tid) in block_on(Task::when_all_vec(tasks)) {
            assert!(tid != 0);
            tids.add(tid);
            sum += idx;
        }
    }
    let nested = block_on(Task::run(|| block_on(Task::run(|| 21 + 21))));
    let try_val = Task::try_run(|| 7 * 8).map(block_on);
    let ok1 = sum == (0..200).sum::<usize>() && !tids.is_empty() && tids.count() <= max_workers;
    check(
        ok1 && tids.count() < 200 && nested == 42 && try_val == Some(56),
        "軽量ワーカープール (Task::run 200回投入・スレッド再利用・入れ子・try_run)",
    );
}

fn test_linked_cancellation() {
    let [p1, p2, p3] = core::array::from_fn(|_| CancellationTokenSource::new());
    let l_toks = [
        p1.token(),
        p2.token(),
        p3.token(),
        CancellationToken::none(),
    ];
    let linked = CancellationTokenSource::create_linked(&l_toks);
    let initial_untriggered = !linked.is_cancellation_requested();
    p2.cancel();
    let propagated = linked.is_cancellation_requested()
        && !p1.is_cancellation_requested()
        && !p3.is_cancellation_requested();

    let [q1, q2] = core::array::from_fn(|_| CancellationTokenSource::new());
    let child_only = CancellationTokenSource::create_linked2(&q1.token(), &q2.token());
    child_only.cancel();
    let no_reverse = child_only.is_cancellation_requested()
        && !q1.is_cancellation_requested()
        && !q2.is_cancellation_requested();
    let pre_cancelled = CancellationTokenSource::create_linked(&[p1.token(), p2.token()])
        .is_cancellation_requested();

    let [a, b] = core::array::from_fn(|_| CancellationTokenSource::new());
    let linked2 = CancellationTokenSource::create_linked2(&a.token(), &b.token());
    let linked2_tok = linked2.token();
    let trig_task = Task::run(move || {
        sleep_ms(15);
        b.cancel();
        99
    });
    let (_, trig) = block_on(Task::when_all(linked2_tok.cancelled(), trig_task));

    let long_parent = CancellationTokenSource::new();
    for _ in 0..24 {
        let ch = CancellationTokenSource::create_linked(&[long_parent.token()]);
        assert!(!ch.is_cancellation_requested());
    }
    let parent_alive = !long_parent.is_cancellation_requested();
    let survivor = CancellationTokenSource::create_linked(&[long_parent.token()]);
    long_parent.cancel();
    let ok1 = initial_untriggered && propagated && no_reverse && pre_cancelled;
    let ok2 = trig == 99 && linked2.is_cancellation_requested() && parent_alive;
    check(
        ok1 && ok2 && survivor.is_cancellation_requested(),
        "CancellationTokenSource::create_linked / create_linked2 (連動・Weak圧縮・子ドロップ耐性)",
    );
}

fn test_task_timeout() {
    let ok_res = block_on(Task::with_timeout(Duration::from_millis(300), async {
        Task::delay(10).await;
        123i32
    }));
    let zero_ready = block_on(Task::with_timeout_ms(0, async { 77i32 }));
    let dropped = Arc::new(AtomicUsize::new(0));
    let timeout_res = block_on(Task::with_timeout_ms(
        20,
        DropWatchPending(Arc::clone(&dropped)),
    ));
    let io_err: IoError = TimeoutError.into();
    let ok1 = ok_res == Ok(123) && zero_ready == Ok(77) && timeout_res == Err(TimeoutError);
    check(
        ok1 && dropped.load(Ordering::SeqCst) == 1 && io_err.kind() == IoErrorKind::TimedOut,
        "Task::with_timeout / with_timeout_ms (正常完了・0ms優先・タイムアウト破棄・IoError変換)",
    );
}

fn test_task_combinators_and_yield() {
    use dotrs::System::Threading as F;
    use dotrs_core::System::Threading as C;
    type R = core::future::Ready<i32>;
    let _: Option<(F::WhenAny2<R, R>, F::WhenAnyVec<R>, F::WhenAllVec<R>)> = None;
    let _: Option<(F::TimeoutTask<R>, F::YieldNow, C::TimeoutError, C::YieldNow)> = None;
    let _: Option<(C::Either2<i32, i32>, C::WhenAny2<R, R>, C::WhenAnyVec<R>)> = None;
    let _: Option<(C::WhenAllVec<R>, C::TimeoutTask<R>)> = None;
    let _ = (
        TimeoutError,
        Either2::<i32, i32>::First(1),
        C::Task::yield_now,
    );
    let _ = (C::Task::when_any::<R, R>, C::Task::when_any_vec::<R>);
    let _ = (C::Task::when_all_vec::<R>, C::Task::with_timeout::<R>);

    let [ld1, ld2, vd, dd] = core::array::from_fn(|_| Arc::new(AtomicUsize::new(0)));
    let any1 = block_on(Task::when_any(
        async {
            Task::delay(10).await;
            10i32
        },
        DelayedWithDrop::new(5_000, 999, &ld1),
    ));
    let any2 = block_on(Task::when_any(
        DelayedWithDrop::new(5_000, 999, &ld2),
        async {
            Task::delay(10).await;
            20i32
        },
    ));
    let mut t_tasks = Vec::new();
    for (p, s) in [(5_000, 100), (10, 200), (5_000, 300)] {
        t_tasks.push(DelayedWithDrop::new(p, s, &vd));
    }
    let (empty_any, win_vec) = (
        block_on(Task::when_any_vec(Vec::<R>::new())),
        block_on(Task::when_any_vec(t_tasks)),
    );
    let mut a_tasks = Vec::new();
    for (p, s) in [(30, 1), (5, 2), (15, 3)] {
        a_tasks.push(DelayedWithDrop::new(p, s, &dd));
    }
    let (empty_all, all_vec) = (
        block_on(Task::when_all_vec(Vec::<R>::new())),
        block_on(Task::when_all_vec(a_tasks)),
    );

    let trace = Arc::new(Mutex::new(Vec::new()));
    let (t1, t2) = (Arc::clone(&trace), Arc::clone(&trace));
    let _ = block_on(Task::when_all(
        async move {
            t1.lock().push(1u32);
            Task::yield_now().await;
            t1.lock().push(3u32);
        },
        async move {
            t2.lock().push(2u32);
            Task::yield_now().await;
            t2.lock().push(4u32);
        },
    ));
    let ok1 = any1 == Either2::First(10) && ld1.load(Ordering::SeqCst) == 1;
    let ok2 = any2 == Either2::Second(20) && ld2.load(Ordering::SeqCst) == 1;
    let ok3 = empty_any.is_none() && win_vec == Some((1, 200)) && vd.load(Ordering::SeqCst) == 3;
    let ok4 = empty_all.is_empty()
        && all_vec == alloc::vec![1, 2, 3]
        && *trace.lock() == alloc::vec![1, 2, 3, 4];
    check(
        ok1 && ok2 && ok3 && ok4,
        "Task::when_any / when_any_vec / when_all_vec / yield_now (勝敗・敗者破棄・順序収集・協調譲歩)",
    );
}

static STATIC_ASYNC_SEM: AsyncSemaphore = AsyncSemaphore::new(1);
static STATIC_ASYNC_MTX: AsyncMutex<u32> = AsyncMutex::new(10);

fn test_async_semaphore() {
    use dotrs::System::Threading as F;
    use dotrs_core::System::Threading as C;
    let _: Option<(F::AcquireFuture<'_>, F::CancellableAcquireFuture<'_>)> = None;
    let _: Option<(F::OwnedAcquireFuture, F::CancellableOwnedAcquireFuture)> = None;
    let _: Option<(F::SemaphorePermit<'_>, F::OwnedSemaphorePermit)> = None;
    let _: Option<(
        F::AsyncMutexGuard<'_, u32>,
        F::AsyncMutexLockFuture<'_, u32>,
    )> = None;
    let _: Option<(
        F::CancellableAsyncMutexLockFuture<'_, u32>,
        F::NextTickFuture<'_>,
    )> = None;
    let _: Option<(F::CancellableNextTickFuture<'_>, C::AsyncSemaphore)> = None;
    let _: Option<(C::AsyncMutex<u32>, C::PeriodicTimer)> = None;
    assert!(
        STATIC_ASYNC_SEM.available_permits() == 1 && *STATIC_ASYNC_MTX.try_lock().unwrap() == 10
    );

    let sem = Arc::new(AsyncSemaphore::new(2));
    let (active, max_seen) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let mut futs = Vec::new();
    for _ in 0..6 {
        let (s, a, m) = (Arc::clone(&sem), Arc::clone(&active), Arc::clone(&max_seen));
        futs.push(async move {
            let _p = s.acquire_owned_async().await;
            let _ = m.fetch_max(a.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            Task::delay(12).await;
            a.fetch_sub(1, Ordering::SeqCst);
        });
    }
    block_on(Task::when_all_vec(futs));

    let (p1, p2) = (sem.try_acquire(), sem.try_acquire_owned());
    let try_exhausted = sem.try_acquire().is_none() && sem.try_acquire_owned().is_none();
    drop(p1);
    let _ = p2.map(OwnedSemaphorePermit::forget);
    let (cnt_forget, after_forget) = (Arc::strong_count(&sem), sem.available_permits());
    sem.add_permits(1);
    let (ha, hb) = (sem.try_acquire(), sem.try_acquire());
    let any_res = block_on(Task::when_any(sem.acquire_async(), async { 1i32 }));
    let cts = CancellationTokenSource::new();
    let tok = cts.token();
    cts.cancel_after_ms(10);
    let cancel_b =
        block_on(sem.acquire_with_token_async(&tok)).err() == Some(OperationCanceledError);
    let cancel_o = block_on(Arc::clone(&sem).acquire_owned_with_token_async(&tok)).err()
        == Some(OperationCanceledError);
    {
        let mut fut = sem.acquire_async();
        assert!(poll_once(&mut fut, Waker::noop()).is_pending());
        sem.add_permits(1);
    }
    drop((ha, hb));
    let ok1 = max_seen.load(Ordering::SeqCst) == 2
        && try_exhausted
        && cnt_forget == 1
        && after_forget == 1;
    let ok2 = matches!(any_res, Either2::Second(1))
        && cancel_b
        && cancel_o
        && sem.available_permits() == 3;
    check(
        ok1 && ok2,
        "AsyncSemaphore (同時実行上限2・try_acquire・forget非リーク・when_any/キャンセル/付与後Drop回復)",
    );
}

fn test_async_mutex() {
    let mtx = Arc::new(AsyncMutex::new(0u32));
    let (active, max_seen) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let mut futs = Vec::new();
    for _ in 0..4 {
        let (m, a, mx) = (Arc::clone(&mtx), Arc::clone(&active), Arc::clone(&max_seen));
        futs.push(async move {
            let mut g = m.lock_async().await;
            let _ = mx.fetch_max(a.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            let before = *g;
            Task::delay(10).await;
            *g = before + 1;
            a.fetch_sub(1, Ordering::SeqCst);
        });
    }
    block_on(Task::when_all_vec(futs));
    let held = mtx.try_lock();
    let contended = mtx.try_lock().is_none();
    let cts = CancellationTokenSource::new();
    let tok = cts.token();
    cts.cancel_after_ms(10);
    let cancelled = block_on(mtx.lock_with_token_async(&tok)).err() == Some(OperationCanceledError);
    drop(held);
    let reacquired = *block_on(mtx.lock_async());
    let mut owned_mtx = AsyncMutex::new(100u32);
    *owned_mtx.get_mut() += 23;
    let ok1 = max_seen.load(Ordering::SeqCst) == 1 && contended && cancelled;
    check(
        ok1 && reacquired == 4 && owned_mtx.into_inner() == 123,
        "AsyncMutex (.await跨ぎ4タスク直列更新・try_lock・lock_with_token_async・into_inner)",
    );
}

fn test_periodic_timer() {
    let invalid_none = PeriodicTimer::create(Duration::ZERO).is_none()
        && PeriodicTimer::create(Duration::from_nanos(500)).is_none()
        && PeriodicTimer::from_millis(0).is_none();
    let mut timer = PeriodicTimer::from_millis(20).unwrap();
    let period_ok = timer.period() == Duration::from_millis(20) && !timer.is_closed();
    let ticks_ok = (0..3).all(|_| block_on(timer.wait_for_next_tick_async()));
    sleep_ms(50);
    let catchup = block_on(timer.wait_for_next_tick_async());
    let after_start = dotrs_pal::now_micros();
    let after_catchup = block_on(timer.wait_for_next_tick_async());
    let next_us = dotrs_pal::now_micros().saturating_sub(after_start);
    timer.reset();
    let cts = CancellationTokenSource::new();
    cts.cancel_after_ms(8);
    let cancelled = block_on(timer.wait_for_next_tick_with_token_async(&cts.token()));
    timer.close();
    let ok1 =
        invalid_none && period_ok && ticks_ok && catchup && after_catchup && next_us >= 10_000;
    let ok2 = matches!(cancelled, Err(OperationCanceledError)) && timer.is_closed();
    check(
        ok1 && ok2 && !block_on(timer.wait_for_next_tick_async()),
        "PeriodicTimer (0間隔None・連続ティック・遅延後非バースト・キャンセル・close即false)",
    );
}

struct CountWake(AtomicUsize);
impl alloc::task::Wake for CountWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn count_waker() -> (Arc<CountWake>, Waker) {
    let c = Arc::new(CountWake(AtomicUsize::new(0)));
    let w = Waker::from(Arc::clone(&c));
    (c, w)
}

fn poll_once<F: Future + Unpin>(fut: &mut F, waker: &Waker) -> Poll<F::Output> {
    Pin::new(fut).poll(&mut Context::from_waker(waker))
}

fn make_bounded<T>(
    cap: usize,
    mode: BoundedChannelFullMode,
) -> (
    ChannelSender<T>,
    dotrs::System::Threading::ChannelReceiver<T>,
) {
    Channel::create_bounded_with_options(BoundedChannelOptions::new(cap).with_full_mode(mode))
}

fn test_channels() {
    #[derive(Debug, PartialEq, Eq)]
    struct NonDisplay(i32);

    use dotrs::System::Threading as F;
    use dotrs_core::System::Threading as C;
    let _: Option<(
        dotrs_async::Channel,
        dotrs_async::Channels::ChannelSender<i32>,
    )> = None;
    let _: Option<(C::Channel, C::Channels::ChannelReceiver<i32>)> = None;
    let _: Option<(Channels::BoundedChannelOptions, F::SendFuture<'_, i32>)> = None;
    let _: Option<(F::CancellableSendFuture<'_, i32>, F::RecvFuture<'_, i32>)> = None;
    let _: Option<F::CancellableRecvFuture<'_, i32>> = None;
    let (z_tx, z_rx) = Channel::create_bounded::<i32>(0);
    let opts0 = BoundedChannelOptions {
        capacity: 0,
        full_mode: BoundedChannelFullMode::Wait,
    };
    let (z2_tx, _z2_rx) = Channel::create_bounded_with_options::<i32>(opts0);
    let zero_clamped = BoundedChannelOptions::new(0).capacity == 1
        && z_tx.capacity() == Some(1)
        && z_rx.capacity() == Some(1)
        && z2_tx.capacity() == Some(1);

    let ef = ChannelSendError::Full(NonDisplay(7));
    let ec = ChannelSendError::Closed(NonDisplay(8));
    let ex = ChannelSendError::Canceled(NonDisplay(9));
    let se1 = ef.is_full() && !ef.is_closed() && !ef.is_canceled() && ef.as_ref() == &NonDisplay(7);
    let se2 = !alloc::format!("{ef}").is_empty() && ec.is_closed() && ex.is_canceled();
    let se3 = ef.into_inner() == NonDisplay(7) && ec.into_inner() == NonDisplay(8);
    let re1 = ChannelRecvError::Empty.is_empty() && ChannelRecvError::Closed.is_closed();
    let err_ok = se1
        && se2
        && se3
        && ex.into_inner() == NonDisplay(9)
        && re1
        && ChannelRecvError::Canceled.is_canceled()
        && !alloc::format!("{}", ChannelRecvError::Closed).is_empty();

    let (utx, urx) = Channel::create_unbounded::<usize>();
    let (mut producers, mut consumers) = (Vec::new(), Vec::new());
    for p in 0..4usize {
        let (s, r) = (utx.clone(), urx.clone());
        producers.push(Task::run(move || {
            block_on(async move {
                for i in 0..100usize {
                    let _ = s.send_async(p * 100 + i).await;
                }
            })
        }));
        consumers.push(Task::run(move || {
            block_on(async move {
                let mut local = Vec::new();
                while let Ok(v) = r.recv_async().await {
                    local.push(v);
                }
                local
            })
        }));
    }
    drop((utx, urx));
    block_on(Task::when_all_vec(producers));
    let mut seen = alloc::vec![0u8; 400];
    let mut total_mpmc = 0usize;
    for batch in block_on(Task::when_all_vec(consumers)) {
        for v in batch {
            total_mpmc += 1;
            if let Some(slot) = seen.get_mut(v) {
                *slot += 1;
            }
        }
    }
    let mpmc_ok = total_mpmc == 400 && seen.iter().all(|&c| c == 1);

    let (wtx, wrx) = Channel::create_bounded::<i32>(2);
    let full_err = wtx.try_send(10).is_ok()
        && wtx.try_send(20).is_ok()
        && matches!(wtx.try_send(30), Err(ChannelSendError::Full(30)));
    let (send_res, recv_first) = block_on(Task::when_all(wtx.send_async(30), async {
        Task::delay(15).await;
        wrx.recv_async().await
    }));
    let wait_bp_ok = full_err
        && send_res.is_ok()
        && recv_first == Ok(10)
        && wrx.try_recv() == Ok(20)
        && wrx.try_recv() == Ok(30);

    let (rtx, rrx) = Channel::create_bounded::<i32>(1);
    assert!(rtx.try_send(1).is_ok());
    let ((w1_cnt, w1), (w2_cnt, w2)) = (count_waker(), count_waker());
    let (mut sf1, mut sf2) = (rtx.send_async(2), rtx.send_async(3));
    assert!(poll_once(&mut sf1, &w1).is_pending() && poll_once(&mut sf2, &w2).is_pending());
    assert!(rrx.try_recv() == Ok(1) && w1_cnt.0.load(Ordering::SeqCst) == 1);
    drop(sf1);
    let send_relay_ok = w2_cnt.0.load(Ordering::SeqCst) == 1
        && poll_once(&mut sf2, &w2) == Poll::Ready(Ok(()))
        && rrx.try_recv() == Ok(3);

    let ((rw1_cnt, rw1), (rw2_cnt, rw2)) = (count_waker(), count_waker());
    let (mut rf1, mut rf2) = (rrx.recv_async(), rrx.recv_async());
    assert!(poll_once(&mut rf1, &rw1).is_pending() && poll_once(&mut rf2, &rw2).is_pending());
    assert!(rtx.try_send(99).is_ok() && rw1_cnt.0.load(Ordering::SeqCst) == 1);
    drop(rf1);
    let recv_relay_ok =
        rw2_cnt.0.load(Ordering::SeqCst) == 1 && poll_once(&mut rf2, &rw2) == Poll::Ready(Ok(99));

    let drain2 = |mode: BoundedChannelFullMode| {
        let (tx, rx) = make_bounded::<i32>(2, mode);
        assert!(tx.try_send(1).is_ok() && tx.try_send(2).is_ok() && tx.try_send(3).is_ok());
        alloc::vec![rx.try_recv().unwrap(), rx.try_recv().unwrap()]
    };
    use BoundedChannelFullMode as M;
    let modes_ok = drain2(M::DropOldest) == [2, 3]
        && drain2(M::DropNewest) == [1, 3]
        && drain2(M::DropWrite) == [1, 2];

    struct ProbeDrop(ChannelSender<ProbeDrop>, Arc<AtomicUsize>);
    impl Drop for ProbeDrop {
        fn drop(&mut self) {
            let _ = (self.0.len(), self.0.is_closed());
            self.1.fetch_add(1, Ordering::SeqCst);
        }
    }
    let dropped_cnt = Arc::new(AtomicUsize::new(0));
    for mode in [M::DropOldest, M::DropNewest, M::DropWrite] {
        let (ptx, prx) = make_bounded::<ProbeDrop>(1, mode);
        let mk = || ProbeDrop(ptx.clone(), Arc::clone(&dropped_cnt));
        let _ = (ptx.try_send(mk()), ptx.try_send(mk()));
        drop(prx);
    }

    let cancel_10ms = || {
        let c = CancellationTokenSource::new();
        let t = c.token();
        c.cancel_after_ms(10);
        (c, t)
    };
    let (ctx_tx, ctx_rx) = Channel::create_bounded::<String>(1);
    assert!(ctx_tx.try_send(String::from("hold")).is_ok());
    let (_cts, tok) = cancel_10ms();
    let send_cancel_res = block_on(ctx_tx.send_with_token_async(String::from("unsent"), &tok));
    let (_etx, erx) = Channel::create_unbounded::<i32>();
    let (_cts_r, tok_r) = cancel_10ms();
    let recv_cancel_res = block_on(erx.recv_with_token_async(&tok_r));
    let ctx_rx2 = ctx_rx.clone();
    drop(ctx_rx);
    let still_open = !ctx_tx.is_closed() && ctx_tx.len() == 1;
    drop(ctx_rx2);
    let closed_immed = ctx_tx.is_closed()
        && ctx_tx.is_empty()
        && ctx_tx.try_send(String::from("x")) == Err(ChannelSendError::Closed(String::from("x")))
        && block_on(ctx_tx.send_async(String::from("y")))
            == Err(ChannelSendError::Closed(String::from("y")));

    let ok1 = zero_clamped && err_ok && mpmc_ok && wait_bp_ok && send_relay_ok && recv_relay_ok;
    let ok2 = modes_ok && dropped_cnt.load(Ordering::SeqCst) == 6 && still_open && closed_immed;
    let ok3 = send_cancel_res == Err(ChannelSendError::Canceled(String::from("unsent")))
        && recv_cancel_res == Err(ChannelRecvError::Canceled);
    check(
        ok1 && ok2 && ok3,
        "System::Threading::Channels (4x4無界MPMC・有界4モード・起床リレー・キャンセル値回収・即時Closed)",
    );
}

pub fn run() {
    test_static_sync_primitives();
    test_rwlock_and_mutex_try_lock();
    test_once_lock();
    test_lazy_lock();
    test_thread_id_sleep_and_exclusive_slot();
    test_worker_pool_reuse();
    test_linked_cancellation();
    test_task_timeout();
    test_task_combinators_and_yield();
    test_async_semaphore();
    test_async_mutex();
    test_periodic_timer();
    test_channels();
}
