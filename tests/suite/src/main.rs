#![no_std]
#![no_main]
#![windows_subsystem = "console"]

extern crate alloc;

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use dotrs_async as _;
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

    dotrs_pal::exit_process(0);
}
