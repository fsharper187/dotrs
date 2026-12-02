#![no_std]
#![no_main]
#![windows_subsystem = "console"]

extern crate alloc;
mod core_tests;

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use dotrs_async::{CancellationToken, CancellationTokenSource, Task, block_on};
use dotrs_core::System::Console;
use dotrs_pal::{Condvar, Mutex, ThreadHandle};
mod env_test;
mod facade_test;
mod http_client_test;
mod http_test;
mod io_test;
mod json_test;
mod net_test;
mod process_test;
mod tls_test;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    dotrs_pal::exit_process(101);
}

fn assert_true(condition: bool, name: &str) {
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

    assert_true(
        old == Some(90)
            && !added_dup
            && added_new
            && scores.count() == 3
            && scores["Rust"] == 95
            && scores.get("FSharp") == Some(&100)
            && scores.contains_key("CSharp"),
        "System::Collections::Dictionary 基本操作・TryAdd・インデクサ",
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
        word_counts["dotrs"] == 3 && word_counts["fsharp"] == 2 && collected[&4] == 16,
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

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let boot_args = dotrs_core::System::Environment::args();
    if boot_args.get(1).map(alloc::string::String::as_str) == Some("--dotrs-child-mode") {
        let code = process_test::run_child_mode(&boot_args[2..]);
        dotrs_pal::exit_process(code);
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
        assert_true(handle.is_some(), "OSスレッド生成 (CreateThread)");
        if let Some(h) = handle {
            handles.push(h);
        }
    }
    for h in handles {
        assert_true(h.join(), "OSスレッド完了待機 (join)");
    }
    assert_true(
        *counter.lock() == 400,
        "マルチスレッド排他制御 (SRWLOCK / Mutex)",
    );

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
        "スレッド間待機・通知 (CONDITION_VARIABLE)",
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

    core_tests::run_step3a();
    test_collections();
    io_test::run();
    env_test::run();
    net_test::run();
    tls_test::run();
    http_test::run();
    http_client_test::run();
    json_test::run();
    facade_test::run();
    process_test::run();
    dotrs_pal::exit_process(0);
}
