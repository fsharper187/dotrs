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

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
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
    dotrs_pal::exit_process(0);
}
