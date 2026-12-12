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
    AcquireFuture, AsyncMutex, AsyncMutexGuard, AsyncMutexLockFuture, AsyncSemaphore,
    CancellableAcquireFuture, CancellableAsyncMutexLockFuture, CancellableNextTickFuture,
    CancellableOwnedAcquireFuture, CancellationToken, CancellationTokenSource, Condvar, Either2,
    LazyLock, Mutex, NextTickFuture, OnceLock, OperationCanceledError, OwnedAcquireFuture,
    OwnedSemaphorePermit, PeriodicTimer, RwLock, SemaphorePermit, Task, TimeoutError, TimeoutTask,
    WhenAllVec, WhenAny2, WhenAnyVec, YieldNow, block_on, current_thread_id, sleep, sleep_ms,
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

    {
        let mut m = STATIC_MUTEX.lock();
        *m += 5;
    }
    {
        let mut w = STATIC_RWLOCK.write();
        *w += 10;
    }
    let once_set = STATIC_ONCE.set(30).is_ok();
    let lazy_val = *STATIC_LAZY;

    let ok = once_before
        && lazy_before
        && *STATIC_MUTEX.lock() == 15
        && *STATIC_RWLOCK.read() == 30
        && once_set
        && STATIC_ONCE.get() == Some(&30)
        && lazy_val == 40
        && LazyLock::get(&STATIC_LAZY) == Some(&40);
    check(
        ok,
        "static 同期プリミティブ初期化・参照・更新 (Mutex/RwLock/OnceLock/LazyLock)",
    );
}

fn test_rwlock_and_mutex_try_lock() {
    // 1. 複数リーダー同時取得とリーダー保持中の try_write 競合
    let rw = Arc::new(RwLock::new(123i32));
    let sync = Arc::new((Mutex::new(0u8), Condvar::new()));

    let rw_worker = Arc::clone(&rw);
    let sync_worker = Arc::clone(&sync);
    let reader_handle = spawn_thread(move || {
        let guard = rw_worker.read();
        let val = *guard;
        assert!(val == 123);
        {
            let mut st = sync_worker.0.lock();
            *st = 1;
            sync_worker.1.notify_all();
            while *st != 2 {
                st = sync_worker.1.wait(st);
            }
        }
    });

    {
        let mut st = sync.0.lock();
        while *st != 1 {
            st = sync.1.wait(st);
        }
    }
    let main_read_val = {
        let g1 = rw.read();
        let g2 = rw.try_read();
        let write_blocked = rw.try_write().is_none();
        assert!(write_blocked);
        if g2.as_deref() == Some(&123) { *g1 } else { -1 }
    };
    {
        let mut st = sync.0.lock();
        *st = 2;
        sync.1.notify_all();
    }
    let reader_joined = reader_handle.map(|h| h.join()).unwrap_or(false);

    // 2. write() 排他中の try_read / try_write 競合と get_mut / into_inner
    let sync2 = Arc::new((Mutex::new(0u8), Condvar::new()));
    let rw_writer = Arc::clone(&rw);
    let sync2_worker = Arc::clone(&sync2);
    let writer_handle = spawn_thread(move || {
        let mut guard = rw_writer.write();
        *guard = 777;
        {
            let mut st = sync2_worker.0.lock();
            *st = 1;
            sync2_worker.1.notify_all();
            while *st != 2 {
                st = sync2_worker.1.wait(st);
            }
        }
    });

    {
        let mut st = sync2.0.lock();
        while *st != 1 {
            st = sync2.1.wait(st);
        }
    }
    let read_blocked = rw.try_read().is_none();
    let write_blocked = rw.try_write().is_none();
    {
        let mut st = sync2.0.lock();
        *st = 2;
        sync2.1.notify_all();
    }
    let writer_joined = writer_handle.map(|h| h.join()).unwrap_or(false);
    let updated_val = *rw.read();

    let mut owned_rw = RwLock::new(String::from("hello"));
    owned_rw.get_mut().push_str("-rw");
    let inner_str = owned_rw.into_inner();

    // 3. Mutex::try_lock 競合検証
    let mtx = Arc::new(Mutex::new(10u32));
    let sync3 = Arc::new((Mutex::new(0u8), Condvar::new()));
    let mtx_worker = Arc::clone(&mtx);
    let sync3_worker = Arc::clone(&sync3);
    let mtx_handle = spawn_thread(move || {
        let mut guard = mtx_worker.lock();
        *guard = 50;
        {
            let mut st = sync3_worker.0.lock();
            *st = 1;
            sync3_worker.1.notify_all();
            while *st != 2 {
                st = sync3_worker.1.wait(st);
            }
        }
    });

    {
        let mut st = sync3.0.lock();
        while *st != 1 {
            st = sync3.1.wait(st);
        }
    }
    let mtx_try_failed = mtx.try_lock().is_none();
    {
        let mut st = sync3.0.lock();
        *st = 2;
        sync3.1.notify_all();
    }
    let mtx_joined = mtx_handle.map(|h| h.join()).unwrap_or(false);
    let mtx_try_ok = match mtx.try_lock() {
        Some(mut g) => {
            *g += 5;
            *g == 55
        }
        None => false,
    };

    check(
        main_read_val == 123
            && reader_joined
            && read_blocked
            && write_blocked
            && writer_joined
            && updated_val == 777
            && inner_str == "hello-rw"
            && mtx_try_failed
            && mtx_joined
            && mtx_try_ok,
        "RwLock (並行read・write排他・try_read/try_write・into_inner) & Mutex::try_lock",
    );
}

fn test_once_lock() {
    // 1. set 重複失敗・get_mut・take・into_inner・From/Clone/PartialEq
    let cell = OnceLock::new();
    let first_set = cell.set(String::from("first")).is_ok();
    let dup_set = cell.set(String::from("second")) == Err(String::from("second"));
    let cloned = cell.clone();
    let eq_ok = cell == cloned && cell == OnceLock::from(String::from("first"));

    let mut owned = cell;
    if let Some(s) = owned.get_mut() {
        s.push_str("-mut");
    }
    let taken = owned.take();
    let empty_after_take = owned.get().is_none() && owned.into_inner().is_none();

    // 2. get_or_try_init 失敗後の非 Poison 復帰と競合スレッドへの引き継ぎ
    let try_cell = Arc::new(OnceLock::<u32>::new());
    let sync = Arc::new((Mutex::new(false), Condvar::new()));

    let worker_cell = Arc::clone(&try_cell);
    let worker_sync = Arc::clone(&sync);
    let worker = spawn_thread(move || {
        {
            let mut ready = worker_sync.0.lock();
            *ready = true;
            worker_sync.1.notify_one();
        }
        let _ = worker_cell.get_or_try_init(|| -> Result<u32, ()> {
            dotrs::System::Threading::sleep_ms(15);
            Err(())
        });
    });

    {
        let mut ready = sync.0.lock();
        while !*ready {
            ready = sync.1.wait(ready);
        }
    }
    // 待機後に先着失敗を受けて再初期化へ成功するか、先着完了を待って再初期化できること
    dotrs::System::Threading::sleep_ms(5);
    let recovered = try_cell.get_or_try_init(|| -> Result<u32, ()> { Ok(999) });
    let worker_joined = worker.map(|h| h.join()).unwrap_or(false);

    let drop_check = OnceLock::new();
    let _ = drop_check.set(String::from("owned"));
    let into_val = drop_check.into_inner();

    check(
        first_set
            && dup_set
            && eq_ok
            && taken == Some(String::from("first-mut"))
            && empty_after_take
            && recovered == Ok(&999)
            && try_cell.get() == Some(&999)
            && worker_joined
            && into_val == Some(String::from("owned")),
        "OnceLock (set重複・get_or_try_init失敗復帰・take/into_inner・トレイト実装)",
    );
}

fn fn_ptr_init() -> i32 {
    314
}

fn test_lazy_lock() {
    let fn_lazy: LazyLock<i32> = LazyLock::new(fn_ptr_init as fn() -> i32);
    let default_lazy: LazyLock<Vec<u8>> = LazyLock::default();
    let fn_before = LazyLock::get(&fn_lazy).is_none();
    let fn_val = *fn_lazy;
    let def_empty = default_lazy.is_empty();

    let eval_count = Arc::new(AtomicUsize::new(0));
    let eval_count_in = Arc::clone(&eval_count);
    let prefix = String::from("lazy-");
    let shared_lazy = Arc::new(LazyLock::new(move || {
        eval_count_in.fetch_add(1, Ordering::SeqCst);
        let mut out = prefix;
        out.push_str("ok");
        out
    }));

    let mut handles = Vec::new();
    for _ in 0..4 {
        let cell = Arc::clone(&shared_lazy);
        if let Some(h) = spawn_thread(move || {
            let v: &String = LazyLock::force(&cell);
            assert!(v == "lazy-ok");
        }) {
            handles.push(h);
        }
    }
    let main_ref: &str = shared_lazy.as_str();
    let all_joined = handles.into_iter().all(|h| h.join());

    check(
        fn_before
            && fn_val == 314
            && def_empty
            && main_ref == "lazy-ok"
            && all_joined
            && eval_count.load(Ordering::SeqCst) == 1,
        "LazyLock (関数ポインタ・Default・キャプチャ付クロージャの1回限り評価)",
    );
}

fn test_thread_id_sleep_and_exclusive_slot() {
    let main_tid = current_thread_id();
    let worker_tid = Arc::new(Mutex::new(0u64));
    let worker_tid_out = Arc::clone(&worker_tid);
    let h = spawn_thread(move || {
        *worker_tid_out.lock() = current_thread_id();
    });
    let joined = h.map(|t| t.join()).unwrap_or(false);
    let child_tid = *worker_tid.lock();

    // 負数・ゼロの sleep(TimeSpan) がパニックせず即座に戻ること
    sleep(TimeSpan::from_millis(-10));
    sleep(TimeSpan::ZERO);

    let t0 = dotrs_pal::now_micros();
    sleep(TimeSpan::from_millis(20));
    let elapsed_us = dotrs_pal::now_micros().saturating_sub(t0);

    // ExclusiveSlot の排他占有とガードの Send 境界検証
    static STATIC_SLOT: ExclusiveSlot<u32> = ExclusiveSlot::new(10u32);
    let g1 = STATIC_SLOT.try_enter();
    let contended = STATIC_SLOT.try_enter().is_none();
    let sent_ok = if let Some(mut guard) = g1 {
        *guard += 5;
        let h_drop = spawn_thread(move || {
            *guard += 7;
            drop(guard);
        });
        h_drop.map(|t| t.join()).unwrap_or(false)
    } else {
        false
    };
    let reentered_val = STATIC_SLOT.try_enter().map(|g| *g);

    let mut owned_slot = ExclusiveSlot::new(String::from("slot"));
    owned_slot.get_mut().push_str("-ok");
    let slot_inner = owned_slot.into_inner();

    check(
        main_tid != 0
            && child_tid != 0
            && main_tid != child_tid
            && joined
            && elapsed_us >= 15_000
            && contended
            && sent_ok
            && reentered_val == Some(22)
            && slot_inner == "slot-ok",
        "current_thread_id・sleep(TimeSpan)・ExclusiveSlot (占有/Send解放)",
    );
}

struct DropWatchPending {
    dropped: Arc<AtomicUsize>,
}

impl Future for DropWatchPending {
    type Output = i32;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Pending
    }
}

impl Drop for DropWatchPending {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

struct DelayedWithDrop {
    delay: dotrs::System::Threading::DelayTask,
    value: i32,
    dropped: Arc<AtomicUsize>,
}

impl Future for DelayedWithDrop {
    type Output = i32;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.delay).poll(cx) {
            Poll::Ready(()) => Poll::Ready(self.value),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for DelayedWithDrop {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

fn test_worker_pool_reuse() {
    let max_workers = Environment::processor_count()
        .saturating_mul(8)
        .clamp(32, 256);

    let mut tids: HashSet<u64> = HashSet::new();
    let mut sum: usize = 0;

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
        let batch = block_on(Task::when_all_vec(tasks));
        for (idx, tid) in batch {
            assert!(tid != 0);
            tids.add(tid);
            sum += idx;
        }
    }

    let nested_val = block_on(Task::run(|| block_on(Task::run(|| 21 + 21))));
    let try_val = Task::try_run(|| 7 * 8).map(block_on);

    check(
        sum == (0..200).sum::<usize>()
            && !tids.is_empty()
            && tids.count() <= max_workers
            && tids.count() < 200
            && nested_val == 42
            && try_val == Some(56),
        "軽量ワーカープール (Task::run 200回投入・スレッド再利用・入れ子・try_run)",
    );
}

fn test_linked_cancellation() {
    // 1. 複数親リンクと単独キャンセル非逆流・事前キャンセル親の即時伝達
    let p1 = CancellationTokenSource::new();
    let p2 = CancellationTokenSource::new();
    let p3 = CancellationTokenSource::new();
    let linked = CancellationTokenSource::create_linked(&[
        p1.token(),
        p2.token(),
        p3.token(),
        CancellationToken::none(),
    ]);
    let initial_untriggered = !linked.is_cancellation_requested();
    p2.cancel();
    let propagated_from_parent = linked.is_cancellation_requested()
        && !p1.is_cancellation_requested()
        && !p3.is_cancellation_requested();

    let q1 = CancellationTokenSource::new();
    let q2 = CancellationTokenSource::new();
    let child_only = CancellationTokenSource::create_linked2(&q1.token(), &q2.token());
    child_only.cancel();
    let child_does_not_cancel_parents = child_only.is_cancellation_requested()
        && !q1.is_cancellation_requested()
        && !q2.is_cancellation_requested();

    let pre_linked = CancellationTokenSource::create_linked(&[p1.token(), p2.token()]);
    let pre_cancelled_ok = pre_linked.is_cancellation_requested();

    // 2. create_linked2 による非同期 cancelled().await 起床連動
    let a = CancellationTokenSource::new();
    let b = CancellationTokenSource::new();
    let linked2 = CancellationTokenSource::create_linked2(&a.token(), &b.token());
    let linked2_token = linked2.token();
    let trigger = Task::run(move || {
        sleep_ms(15);
        b.cancel();
        99
    });
    let (_, trigger_res) = block_on(Task::when_all(linked2_token.cancelled(), trigger));

    // 3. 子ソース多数生成・ドロップ後の Weak 圧縮と親の正常性維持
    let long_parent = CancellationTokenSource::new();
    for _ in 0..24 {
        let transient = CancellationTokenSource::create_linked(&[long_parent.token()]);
        assert!(!transient.is_cancellation_requested());
    }
    let parent_still_alive = !long_parent.is_cancellation_requested();
    let survivor = CancellationTokenSource::create_linked(&[long_parent.token()]);
    long_parent.cancel();
    let survivor_cancelled = survivor.is_cancellation_requested();

    check(
        initial_untriggered
            && propagated_from_parent
            && child_does_not_cancel_parents
            && pre_cancelled_ok
            && trigger_res == 99
            && linked2.is_cancellation_requested()
            && parent_still_alive
            && survivor_cancelled,
        "CancellationTokenSource::create_linked / create_linked2 (連動・Weak圧縮・子ドロップ耐性)",
    );
}

fn test_task_timeout() {
    let ok_res = block_on(Task::with_timeout(Duration::from_millis(300), async {
        Task::delay(10).await;
        123i32
    }));

    let zero_ready = block_on(Task::with_timeout_ms(0, async { 77i32 }));

    let dropped_count = Arc::new(AtomicUsize::new(0));
    let timeout_res = block_on(Task::with_timeout_ms(
        20,
        DropWatchPending {
            dropped: Arc::clone(&dropped_count),
        },
    ));

    let io_err: IoError = TimeoutError.into();
    let timed_out_kind_ok = io_err.kind() == IoErrorKind::TimedOut;

    check(
        ok_res == Ok(123)
            && zero_ready == Ok(77)
            && timeout_res == Err(TimeoutError)
            && dropped_count.load(Ordering::SeqCst) == 1
            && timed_out_kind_ok,
        "Task::with_timeout / with_timeout_ms (正常完了・0ms優先・タイムアウト破棄・IoError変換)",
    );
}

fn test_task_combinators_and_yield() {
    // dotrs_core::System::Threading と dotrs::System::Threading 双方の再公開整合確認
    fn assert_reexports() {
        let _: fn(core::future::Ready<i32>, core::future::Ready<i32>) -> WhenAny2<_, _> =
            Task::when_any;
        let _: fn(Vec<core::future::Ready<i32>>) -> WhenAnyVec<_> = Task::when_any_vec;
        let _: fn(Vec<core::future::Ready<i32>>) -> WhenAllVec<_> = Task::when_all_vec;
        let _: fn(Duration, core::future::Ready<i32>) -> TimeoutTask<_> = Task::with_timeout;
        let _: fn() -> YieldNow = Task::yield_now;
        let _core_err: dotrs_core::System::Threading::TimeoutError = TimeoutError;
        let _core_either: dotrs_core::System::Threading::Either2<i32, i32> = Either2::First(1);
        let _: fn(
            core::future::Ready<i32>,
            core::future::Ready<i32>,
        ) -> dotrs_core::System::Threading::WhenAny2<_, _> =
            dotrs_core::System::Threading::Task::when_any;
        let _: fn(Vec<core::future::Ready<i32>>) -> dotrs_core::System::Threading::WhenAnyVec<_> =
            dotrs_core::System::Threading::Task::when_any_vec;
        let _: fn(Vec<core::future::Ready<i32>>) -> dotrs_core::System::Threading::WhenAllVec<_> =
            dotrs_core::System::Threading::Task::when_all_vec;
        let _: fn(
            Duration,
            core::future::Ready<i32>,
        ) -> dotrs_core::System::Threading::TimeoutTask<_> =
            dotrs_core::System::Threading::Task::with_timeout;
        let _: fn() -> dotrs_core::System::Threading::YieldNow =
            dotrs_core::System::Threading::Task::yield_now;
    }
    assert_reexports();

    // 1. Task::when_any (First勝利 / Second勝利 + 敗者即時ドロップ)
    let loser_dropped_1 = Arc::new(AtomicUsize::new(0));
    let any_first = block_on(Task::when_any(
        async {
            Task::delay(10).await;
            10i32
        },
        DelayedWithDrop {
            delay: Task::delay(5_000),
            value: 999,
            dropped: Arc::clone(&loser_dropped_1),
        },
    ));
    let first_ok = any_first == Either2::First(10) && loser_dropped_1.load(Ordering::SeqCst) == 1;

    let loser_dropped_2 = Arc::new(AtomicUsize::new(0));
    let any_second = block_on(Task::when_any(
        DelayedWithDrop {
            delay: Task::delay(5_000),
            value: 999,
            dropped: Arc::clone(&loser_dropped_2),
        },
        async {
            Task::delay(10).await;
            20i32
        },
    ));
    let second_ok =
        any_second == Either2::Second(20) && loser_dropped_2.load(Ordering::SeqCst) == 1;

    // 2. Task::when_any_vec (空ベクタ None + 最速インデックス特定 + 敗者全ドロップ)
    let empty_any = block_on(Task::when_any_vec(Vec::<core::future::Ready<i32>>::new()));
    let vec_dropped = Arc::new(AtomicUsize::new(0));
    let vec_winner = block_on(Task::when_any_vec(alloc::vec![
        DelayedWithDrop {
            delay: Task::delay(5_000),
            value: 100,
            dropped: Arc::clone(&vec_dropped),
        },
        DelayedWithDrop {
            delay: Task::delay(10),
            value: 200,
            dropped: Arc::clone(&vec_dropped),
        },
        DelayedWithDrop {
            delay: Task::delay(5_000),
            value: 300,
            dropped: Arc::clone(&vec_dropped),
        },
    ]));
    let any_vec_ok = empty_any.is_none()
        && vec_winner == Some((1, 200))
        && vec_dropped.load(Ordering::SeqCst) == 3;

    // 3. Task::when_all_vec (空ベクタ + 逆順完了でも元のインデックス順で収集)
    let empty_all = block_on(Task::when_all_vec(Vec::<core::future::Ready<i32>>::new()));
    let all_vec = block_on(Task::when_all_vec(alloc::vec![
        DelayedWithDrop {
            delay: Task::delay(30),
            value: 1,
            dropped: Arc::new(AtomicUsize::new(0)),
        },
        DelayedWithDrop {
            delay: Task::delay(5),
            value: 2,
            dropped: Arc::new(AtomicUsize::new(0)),
        },
        DelayedWithDrop {
            delay: Task::delay(15),
            value: 3,
            dropped: Arc::new(AtomicUsize::new(0)),
        },
    ]));

    // 4. Task::yield_now (2タスクの交互進行)
    let trace = Arc::new(Mutex::new(Vec::new()));
    let t1 = Arc::clone(&trace);
    let t2 = Arc::clone(&trace);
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
    let yield_trace = trace.lock().clone();

    check(
        first_ok
            && second_ok
            && any_vec_ok
            && empty_all.is_empty()
            && all_vec == alloc::vec![1, 2, 3]
            && yield_trace == alloc::vec![1, 2, 3, 4],
        "Task::when_any / when_any_vec / when_all_vec / yield_now (勝敗・敗者破棄・順序収集・協調譲歩)",
    );
}

static STATIC_ASYNC_SEM: AsyncSemaphore = AsyncSemaphore::new(1);
static STATIC_ASYNC_MTX: AsyncMutex<u32> = AsyncMutex::new(10);

fn test_async_semaphore() {
    let _: Option<(
        AcquireFuture<'_>, CancellableAcquireFuture<'_>, OwnedAcquireFuture, CancellableOwnedAcquireFuture,
        SemaphorePermit<'_>, OwnedSemaphorePermit, AsyncMutexGuard<'_, u32>, AsyncMutexLockFuture<'_, u32>,
        CancellableAsyncMutexLockFuture<'_, u32>, NextTickFuture<'_>, CancellableNextTickFuture<'_>,
        dotrs_core::System::Threading::AsyncSemaphore, dotrs_core::System::Threading::AsyncMutex<u32>,
        dotrs_core::System::Threading::PeriodicTimer,
    )> = None;
    assert!(STATIC_ASYNC_SEM.available_permits() == 1 && *STATIC_ASYNC_MTX.try_lock().unwrap() == 10);

    let sem = Arc::new(AsyncSemaphore::new(2));
    let (active, max_seen) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let futs: Vec<_> = (0..6).map(|_| {
        let (s, a, m) = (Arc::clone(&sem), Arc::clone(&active), Arc::clone(&max_seen));
        async move {
            let _p = s.acquire_owned_async().await;
            let _ = m.fetch_max(a.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            Task::delay(12).await;
            a.fetch_sub(1, Ordering::SeqCst);
        }
    }).collect();
    block_on(Task::when_all_vec(futs));

    let (p1, p2) = (sem.try_acquire(), sem.try_acquire_owned());
    let try_exhausted = sem.try_acquire().is_none() && sem.try_acquire_owned().is_none();
    drop(p1);
    let _ = p2.map(OwnedSemaphorePermit::forget);
    let (count_after_forget, after_forget) = (Arc::strong_count(&sem), sem.available_permits());
    sem.add_permits(1);
    let (hold_a, hold_b) = (sem.try_acquire(), sem.try_acquire());
    let any_res = block_on(Task::when_any(sem.acquire_async(), async { 1i32 }));
    let (cts, token) = {
        let c = CancellationTokenSource::new();
        let t = c.token();
        (c, t)
    };
    cts.cancel_after_ms(10);
    let cancel_borrow = matches!(block_on(sem.acquire_with_token_async(&token)), Err(OperationCanceledError));
    let cancel_owned = matches!(block_on(Arc::clone(&sem).acquire_owned_with_token_async(&token)), Err(OperationCanceledError));
    {
        let mut fut = sem.acquire_async();
        assert!(Pin::new(&mut fut).poll(&mut Context::from_waker(Waker::noop())).is_pending());
        sem.add_permits(1);
    }
    drop((hold_a, hold_b));
    check(
        max_seen.load(Ordering::SeqCst) == 2 && try_exhausted && count_after_forget == 1
            && after_forget == 1 && matches!(any_res, Either2::Second(1))
            && cancel_borrow && cancel_owned && sem.available_permits() == 3,
        "AsyncSemaphore (同時実行上限2・try_acquire・forget非リーク・when_any/キャンセル/付与後Drop回復)",
    );
}

fn test_async_mutex() {
    let mtx = Arc::new(AsyncMutex::new(0u32));
    let (active, max_seen) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let futs: Vec<_> = (0..4).map(|_| {
        let (m, a, mx) = (Arc::clone(&mtx), Arc::clone(&active), Arc::clone(&max_seen));
        async move {
            let mut guard = m.lock_async().await;
            let _ = mx.fetch_max(a.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            let before = *guard;
            Task::delay(10).await;
            *guard = before + 1;
            a.fetch_sub(1, Ordering::SeqCst);
        }
    }).collect();
    block_on(Task::when_all_vec(futs));

    let held = mtx.try_lock();
    let contended = mtx.try_lock().is_none();
    let cts = CancellationTokenSource::new();
    let token = cts.token();
    cts.cancel_after_ms(10);
    let cancelled = matches!(block_on(mtx.lock_with_token_async(&token)), Err(OperationCanceledError));
    drop(held);
    let reacquired = *block_on(mtx.lock_async());
    let mut owned_mtx = AsyncMutex::new(100u32);
    *owned_mtx.get_mut() += 23;
    check(
        max_seen.load(Ordering::SeqCst) == 1 && contended && cancelled
            && reacquired == 4 && owned_mtx.into_inner() == 123,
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
    let next_elapsed_us = dotrs_pal::now_micros().saturating_sub(after_start);
    timer.reset();
    let cts = CancellationTokenSource::new();
    cts.cancel_after_ms(8);
    let cancelled = block_on(timer.wait_for_next_tick_with_token_async(&cts.token()));
    timer.close();
    let (closed_flag, after_close) = (timer.is_closed(), block_on(timer.wait_for_next_tick_async()));
    check(
        invalid_none && period_ok && ticks_ok && catchup && after_catchup && next_elapsed_us >= 10_000
            && matches!(cancelled, Err(OperationCanceledError)) && closed_flag && !after_close,
        "PeriodicTimer (0間隔None・連続ティック・遅延後非バースト・キャンセル・close即false)",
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
}
