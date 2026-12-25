#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![windows_subsystem = "console"]

extern crate alloc;
mod collections_ext_test;
mod compression_suite;
mod console_diag_test;
mod core_tests;
mod crypto_aead_test;
mod crypto_argon2_aes_cbc_test;
mod crypto_curve25519_test;
mod crypto_ecc_test;
mod crypto_hash_mac_test;
mod crypto_mac_kdf_test;
mod crypto_pem_test;
mod crypto_rsa_test;
mod crypto_rsa_vectors;
mod crypto_sha3_blake2b_test;
mod decimal_test;
mod encoding_ebcdic_test;
mod encoding_test;
mod env_test;
mod facade_test;
mod http_client_ext_test;
mod http_client_stream_test;
mod http_client_test;
mod http_test;
mod io_ext_test;
mod io_test;
mod json_test;
mod math_trans_test;
mod mathf_trans_test;
mod net_test;
mod numerics_bigint_test;
mod numerics_bit_complex_test;
mod numerics_linalg_test;
mod pqc_mldsa_test;
mod pqc_mlkem_test;
mod pqc_slhdsa_test;
mod process_test;
mod regex_test;
mod sse_test;
mod text_formats_test;
mod threading_async_test;
mod tls_test;
mod toml_suite;
mod udp_test;
mod ws_client_test;
mod ws_test;
mod xml_suite;
mod yaml_suite;

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use dotrs_async::{CancellationToken, CancellationTokenSource, Task, block_on};
use dotrs_core::System::Console;
use dotrs_pal::{Condvar, Mutex, ThreadHandle};

pub(crate) fn assert_true(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

fn test_collections() {
    use alloc::string::String;
    use dotrs_core::System::Collections::{Dictionary, HashSet, List, Queue, SortedDictionary};
    use dotrs_core::System::IO::IoErrorKind;

    // 1. Dictionary の基本操作・TryAdd・&str によるゼロアロケーション検索
    let mut scores: Dictionary<String, i32> = Dictionary::new();
    assert_true(
        scores.capacity() == 0 && scores.is_empty(),
        "Dictionary 初期遅延確保",
    );

    scores.insert(String::from("Rust"), 90);
    scores.insert(String::from("FSharp"), 100);
    let old = scores.insert(String::from("Rust"), 95);
    let added_dup = scores.try_add(String::from("FSharp"), 0);
    let added_new = scores.try_add(String::from("CSharp"), 88);

    let missing_err = scores.try_get("Missing").err().map(|e| e.kind());
    let fallback_default = -1;
    assert_true(
        old == Some(90)
            && !added_dup
            && added_new
            && scores.count() == 3
            && *scores.try_get("Rust").unwrap() == 95
            && scores.get("FSharp") == Some(&100)
            && scores.contains_key("CSharp")
            && missing_err == Some(IoErrorKind::NotFound)
            && *scores.get_or("Rust", &fallback_default) == 95
            && *scores.get_or("Missing", &fallback_default) == -1,
        "System::Collections::Dictionary 基本操作・TryAdd・try_get・get_or",
    );

    // 2. 大量要素のリサイズ・削除（トゥームストーン再利用）・整合性検証
    let mut table: Dictionary<u32, u32> = Dictionary::with_capacity(16);
    for i in 0..200 {
        table.insert(i, i * 10);
    }
    // 偶数キー 100 件を削除してトゥームストーンを発生させる
    for i in (0..200).step_by(2) {
        let removed = table.remove(&i);
        if removed != Some(i * 10) {
            assert_true(false, "Dictionary 削除値の一致");
        }
    }
    // 新規キー 100 件を追加（トゥームストーン再利用および再ハッシュ）
    for i in 1000..1100 {
        table.insert(i, i + 1);
    }

    let mut valid = table.count() == 200;
    for i in (1..200).step_by(2) {
        if table.get(&i) != Some(&(i * 10)) {
            valid = false;
        }
    }
    for i in 1000..1100 {
        if table.get(&i) != Some(&(i + 1)) {
            valid = false;
        }
    }
    assert_true(valid, "Dictionary リサイズ・トゥームストーン再利用 (200件)");

    // 3. get_or_add による集計とイテレータ収集 (.collect)
    let words = ["dotrs", "fsharp", "dotrs", "rust", "dotrs", "fsharp"];
    let mut word_counts: Dictionary<&str, usize> = Dictionary::new();
    for w in words {
        *word_counts.get_or_add(w, || 0) += 1;
    }
    let collected: Dictionary<i32, i32> = (1..=4).map(|x| (x, x * x)).collect();
    assert_true(
        *word_counts.try_get("dotrs").unwrap() == 3
            && *word_counts.try_get("fsharp").unwrap() == 2
            && *collected.try_get(&4).unwrap() == 16,
        "Dictionary get_or_add 集計・FromIterator (.collect)",
    );

    // 4. HashSet の重複排除と集合演算（和・積・差・部分集合）
    let mut set_a: HashSet<i32> = [1, 2, 3, 3, 4].into_iter().collect();
    let set_b: HashSet<i32> = [3, 4, 5, 6].into_iter().collect();
    assert_true(
        set_a.count() == 4 && !set_a.add(2) && set_a.overlaps(&set_b),
        "System::Collections::HashSet 重複排除・Overlaps",
    );

    let mut inter = set_a.clone();
    inter.intersect_with(&set_b); // {3, 4}

    let mut diff = set_a.clone();
    diff.except_with(&set_b); // {1, 2}

    set_a.union_with([5, 6]); // {1, 2, 3, 4, 5, 6}

    assert_true(
        inter.count() == 2
            && inter.contains(&3)
            && inter.contains(&4)
            && diff.count() == 2
            && diff.contains(&1)
            && diff.contains(&2)
            && set_b.is_subset(&set_a)
            && set_a.is_superset(&set_b)
            && set_a.count() == 6,
        "HashSet 集合演算 (Union / Intersect / Except / Subset)",
    );

    // 5. List / Queue / SortedDictionary の統合確認
    let mut queue: Queue<&str> = Queue::new();
    queue.push_back("first");
    queue.push_back("second");

    let mut sorted: SortedDictionary<i32, &str> = SortedDictionary::new();
    sorted.insert(30, "C");
    sorted.insert(10, "A");
    sorted.insert(20, "B");
    let keys: List<i32> = sorted.keys().copied().collect();

    assert_true(
        queue.pop_front() == Some("first") && keys == [10, 20, 30],
        "Queue (FIFO) / SortedDictionary (昇順ソート) / List",
    );
}

fn suite_main() -> u32 {
    let boot_args = dotrs_core::System::Environment::args();
    if boot_args.get(1).map(alloc::string::String::as_str) == Some("--dotrs-child-mode") {
        let child_args = boot_args.get(2..).unwrap_or(&[]);
        return process_test::run_child_mode(child_args);
    }

    Console::write_line("dotrs 動作検証テストを開始します...");
    Console::write_line("PASS: System::Console::write_line");

    // 1. OS ヒープ確保のテスト（Vec と String の動的生成）
    let mut numbers: Vec<i32> = Vec::new();
    for i in 1..=5 {
        numbers.push(i * 10);
    }
    let sum: i32 = numbers.iter().sum();
    let message = format!("合計値 = {}", sum);
    assert_true(
        sum == 150 && message == "合計値 = 150",
        "OSヒープ確保 (Vec / String)",
    );

    // 2. 高精度タイマーのテスト
    let t1 = dotrs_pal::now_micros();
    let t2 = dotrs_pal::now_micros();
    assert_true(t1 > 0 && t2 >= t1, "高精度タイマー (now_micros)");

    // 3. OS スレッド起動と排他ロック (Mutex) のテスト
    let counter = Arc::new(Mutex::new(0u32));
    let mut handles: Vec<ThreadHandle> = Vec::new();
    for _ in 0..4 {
        let shared = Arc::clone(&counter);
        let handle = dotrs_pal::spawn_thread(move || {
            for _ in 0..100 {
                let mut guard = shared.lock();
                *guard += 1;
            }
        });
        assert_true(handle.is_some(), "OSスレッド生成 (spawn_thread)");
        if let Some(h) = handle {
            handles.push(h);
        }
    }
    for h in handles {
        assert_true(h.join(), "OSスレッド完了待機 (join)");
    }
    assert_true(*counter.lock() == 400, "マルチスレッド排他制御 (Mutex)");

    // 4. 待機通知 (Condvar) とスリープのテスト
    let signal = Arc::new((Mutex::new(false), Condvar::new()));
    let worker_signal = Arc::clone(&signal);
    let before = dotrs_pal::now_micros();

    let worker = dotrs_pal::spawn_thread(move || {
        dotrs_pal::sleep_ms(20);
        let (lock, cvar) = &*worker_signal;
        let mut ready = lock.lock();
        *ready = true;
        cvar.notify_one();
    });

    {
        let (lock, cvar) = &*signal;
        let mut ready = lock.lock();
        while !*ready {
            ready = cvar.wait(ready);
        }
    }
    let after = dotrs_pal::now_micros();
    if let Some(h) = worker {
        h.join();
    }
    assert_true(
        *signal.0.lock() && after > before,
        "スレッド間待機・通知 (Condvar)",
    );

    // 5. block_on と Task::run による並列実行・await のテスト
    let calc_result = block_on(async {
        let job1 = Task::run(|| {
            dotrs_pal::sleep_ms(15);
            10 + 20
        });
        let job2 = Task::run(|| {
            dotrs_pal::sleep_ms(15);
            30 + 40
        });
        job1.await + job2.await
    });
    assert_true(
        calc_result == 100,
        "async/await 実行基盤 (block_on / Task::run)",
    );

    // 6. Task::delay と Task::when_all による非同期タイマー並行待機のテスト
    let delay_start = dotrs_pal::now_micros();
    let (d1, d2) = block_on(Task::when_all(
        async {
            Task::delay(30).await;
            11
        },
        async {
            Task::delay(30).await;
            22
        },
    ));
    let delay_elapsed = dotrs_pal::now_micros() - delay_start;
    assert_true(
        d1 == 11 && d2 == 22 && delay_elapsed >= 30_000,
        "非同期タイマーと並行待機 (Task::delay / Task::when_all)",
    );

    // 7. CancellationTokenSource (自動タイムアウト) による待機中断のテスト
    let cancel_start = dotrs_pal::now_micros();
    let cts = CancellationTokenSource::new();
    let token = cts.token();
    cts.cancel_after_ms(25);
    let cancel_result = block_on(Task::delay_with_token(5_000, &token));
    let cancel_elapsed = dotrs_pal::now_micros() - cancel_start;
    let none_result = block_on(Task::delay_with_token(10, &CancellationToken::none()));
    assert_true(
        cancel_result.is_err()
            && token.is_cancellation_requested()
            && token.check().is_err()
            && cancel_elapsed < 1_000_000
            && none_result.is_ok(),
        "非同期キャンセル・タイムアウト制御 (CancellationToken)",
    );

    // 8. token.cancelled().await と別スレッドからの手動 cancel() のテスト
    let cts2 = CancellationTokenSource::new();
    let token2 = cts2.token();
    let cancel_worker = Task::run(move || {
        dotrs_pal::sleep_ms(15);
        cts2.cancel();
        99
    });
    let (_, worker_val) = block_on(Task::when_all(token2.cancelled(), cancel_worker));
    assert_true(
        worker_val == 99 && token2.is_cancellation_requested(),
        "キャンセル完了待機 (token.cancelled().await)",
    );

    // 9. Condvar::wait_timeout・const fn 静的初期化・WaitTimeoutResult 再公開のテスト
    static STATIC_SYNC: (Mutex<u32>, Condvar) = (Mutex::new(7), Condvar::new());
    let static_val = *STATIC_SYNC.0.lock();
    let timeout_lock = Mutex::new(false);
    let timeout_cvar = Condvar::new();
    let (timeout_guard, timeout_res): (_, dotrs::System::Threading::WaitTimeoutResult) =
        timeout_cvar.wait_timeout(timeout_lock.lock(), core::time::Duration::from_millis(20));
    drop(timeout_guard);

    let notify_sig = Arc::new((Mutex::new(false), Condvar::new()));
    let notify_worker_sig = Arc::clone(&notify_sig);
    let notify_start = dotrs_pal::now_micros();
    let notify_worker = dotrs_pal::spawn_thread(move || {
        dotrs_pal::sleep_ms(15);
        let (lock, cvar) = &*notify_worker_sig;
        let mut ready = lock.lock();
        *ready = true;
        cvar.notify_one();
    });
    let notified_ok = {
        let (lock, cvar) = &*notify_sig;
        let mut ready = lock.lock();
        while !*ready {
            let (next_guard, res) =
                cvar.wait_timeout(ready, core::time::Duration::from_millis(2_000));
            ready = next_guard;
            if res.timed_out() {
                break;
            }
        }
        *ready
    };
    let notify_elapsed = dotrs_pal::now_micros() - notify_start;
    if let Some(h) = notify_worker {
        h.join();
    }
    assert_true(
        static_val == 7 && timeout_res.timed_out() && notified_ok && notify_elapsed < 1_000_000,
        "Condvar::wait_timeout (const初期化・タイムアウト・事前通知)",
    );

    // 10. 単一常駐タイマーディスパッチャ（早期ドロップ圧縮＋12本同時並行 Task::delay）
    struct NoopWake;
    impl alloc::task::Wake for NoopWake {
        fn wake(self: Arc<Self>) {}
    }
    struct JoinAll<F: core::future::Future> {
        items: Vec<Option<core::pin::Pin<alloc::boxed::Box<F>>>>,
        results: Vec<Option<F::Output>>,
    }
    impl<F: core::future::Future> Unpin for JoinAll<F> {}
    impl<F: core::future::Future> core::future::Future for JoinAll<F> {
        type Output = Vec<F::Output>;
        fn poll(
            self: core::pin::Pin<&mut Self>,
            cx: &mut core::task::Context<'_>,
        ) -> core::task::Poll<Self::Output> {
            let this = self.get_mut();
            let mut all_done = true;
            for (slot, res) in this.items.iter_mut().zip(this.results.iter_mut()) {
                if let Some(fut) = slot.as_mut() {
                    match fut.as_mut().poll(cx) {
                        core::task::Poll::Ready(v) => {
                            *res = Some(v);
                            *slot = None;
                        }
                        core::task::Poll::Pending => {
                            all_done = false;
                        }
                    }
                }
            }
            if all_done {
                let out = this.results.iter_mut().filter_map(|r| r.take()).collect();
                core::task::Poll::Ready(out)
            } else {
                core::task::Poll::Pending
            }
        }
    }

    let noop_waker = core::task::Waker::from(Arc::new(NoopWake));
    let mut noop_cx = core::task::Context::from_waker(&noop_waker);
    let mut early_delays = Vec::new();
    for _ in 0..70 {
        let mut d = alloc::boxed::Box::pin(Task::delay(10_000));
        let _ = core::future::Future::poll(d.as_mut(), &mut noop_cx);
        early_delays.push(d);
    }
    drop(early_delays);

    let multi_start = dotrs_pal::now_micros();
    let mut items = Vec::new();
    let mut results = Vec::new();
    for idx in 1..=12usize {
        items.push(Some(alloc::boxed::Box::pin(async move {
            Task::delay(25).await;
            idx
        })));
        results.push(None);
    }
    let multi_vals = block_on(JoinAll { items, results });
    let multi_elapsed = dotrs_pal::now_micros() - multi_start;
    let multi_sum: usize = multi_vals.into_iter().sum();
    assert_true(
        multi_sum == 78 && multi_elapsed >= 20_000 && multi_elapsed < 1_000_000,
        "単一タイマーディスパッチャ (早期ドロップ圧縮・12本並行 Task::delay)",
    );

    // 11. Task::try_run のテスト
    let try_task = Task::try_run(|| 21 * 2);
    let try_val = try_task.map(block_on);
    assert_true(
        try_val == Some(42),
        "Task::try_run (スレッド起動成功・結果取得)",
    );

    core_tests::run_step3a();
    decimal_test::run();
    test_collections();
    collections_ext_test::run();
    io_test::run();
    io_ext_test::run();
    env_test::run();
    net_test::run();
    udp_test::run();
    tls_test::run();
    http_test::run();
    http_client_test::run();
    http_client_ext_test::run();
    http_client_stream_test::run();
    sse_test::run();
    ws_test::run();
    ws_client_test::run();
    json_test::run();
    text_formats_test::run();
    encoding_test::run();
    regex_test::run();
    threading_async_test::run();
    facade_test::run();
    process_test::run();
    console_diag_test::run();
    crypto_hash_mac_test::run();
    crypto_mac_kdf_test::run();
    crypto_aead_test::run();
    crypto_sha3_blake2b_test::run();
    crypto_argon2_aes_cbc_test::run();
    crypto_ecc_test::run();
    crypto_curve25519_test::run();
    crypto_pem_test::run();
    crypto_rsa_test::run();
    pqc_mlkem_test::run();
    pqc_mldsa_test::run();
    pqc_slhdsa_test::run();
    math_trans_test::run();
    mathf_trans_test::run();
    numerics_linalg_test::run();
    numerics_bit_complex_test::run();
    numerics_bigint_test::run();
    toml_suite::run();
    yaml_suite::run();
    xml_suite::run();
    compression_suite::run();
    0
}

dotrs::entry!(suite_main);
