#![no_std]
#![no_main]
#![windows_subsystem = "console"]

use core::panic::PanicInfo;
use dotrs_async as _;
use dotrs_core::System::Console;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    dotrs_pal::exit_process(101);
}

#[no_mangle]
pub extern "C" fn mainCRTStartup() -> ! {
    Console::write_line("dotrs 動作検証テストを開始します...");
    Console::write_line("PASS: System::Console::write_line");
    dotrs_pal::exit_process(0);
}