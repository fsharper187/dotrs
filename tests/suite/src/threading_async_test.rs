use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use dotrs::System::TimeSpan;
use dotrs::System::Threading::{
    Condvar, LazyLock, Mutex, OnceLock, RwLock, current_thread_id, sleep, spawn_thread,
};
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

static STATIC_MUTEX: Mutex<i32> = Mutex::new(10);
static STATIC_RWLOCK: RwLock<i32> = RwLock::new(20);
static STATIC_ONCE: OnceLock<i32> = OnceLock::new();
static STATIC_LAZY: LazyLock<i32> = LazyLock::new(|| 40);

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
    check(ok, "static 同期プリミティブ初期化・参照・更新 (Mutex/RwLock/OnceLock/LazyLock)");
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
    let fn_lazy: LazyLock<i32> = LazyLock::new(fn_ptr_init);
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

pub fn run() {
    test_static_sync_primitives();
    test_rwlock_and_mutex_try_lock();
    test_once_lock();
    test_lazy_lock();
    test_thread_id_sleep_and_exclusive_slot();
}
