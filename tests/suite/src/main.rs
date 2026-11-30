#![no_std]
#![no_main]
#![windows_subsystem = "console"]

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use dotrs_async as _;
use dotrs_core::System::Console;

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

    dotrs_pal::exit_process(0);
}
