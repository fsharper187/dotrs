#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

mod checks_core;
mod checks_crypto_async;
mod checks_io_baremetal;

use alloc::format;
use dotrs::System::Console;
use dotrs::runtime::{exit_process, uefi_context};

pub struct Stats {
    pub pass: usize,
    pub fail: usize,
}

impl Stats {
    pub const fn new() -> Self {
        Self { pass: 0, fail: 0 }
    }

    pub fn record(&mut self, ok: bool, name: &str) {
        if ok {
            self.pass = self.pass.saturating_add(1);
            Console::write("PASS: ");
            Console::write_line(name);
        } else {
            self.fail = self.fail.saturating_add(1);
            Console::write("FAIL: ");
            Console::write_line(name);
        }
    }
}

fn uefi_e2e_main() -> i32 {
    Console::write_line("[DOTRS-UEFI-E2E] START");
    let mut stats = Stats::new();

    // 1. UefiContext 検証
    let ctx_ok = match uefi_context() {
        Some(ctx) => ctx.image_handle_addr() != 0 && ctx.system_table_addr() != 0,
        None => false,
    };
    stats.record(ctx_ok, "runtime::uefi_context (Boot Services 有効時 Some)");

    // 2. コア・コレクション・数値・形式・圧縮
    checks_core::run_all(&mut stats);

    // 3. 暗号・RSA・PQC・非同期縮退
    checks_crypto_async::run_all(&mut stats);

    // 4. UEFI SimpleFileSystem / BareMetalNetDriver / 未サポート縮退
    checks_io_baremetal::run_pre_bare_metal(&mut stats);

    // 遷移前サマリ出力
    let summary = format!("[DOTRS-UEFI-E2E] PASS={} FAIL={}", stats.pass, stats.fail);
    Console::write_line(&summary);
    if stats.fail != 0 {
        exit_process(1);
    }

    // 5. 最終段：ExitBootServices 離脱遷移シミュレーション
    Console::write_line("[DOTRS-UEFI-E2E] BM_STAGE_BEGIN");
    let bm_ok = checks_io_baremetal::run_bare_metal_transition();
    if bm_ok {
        exit_process(0);
    } else {
        exit_process(1);
    }
}

dotrs::entry!(uefi_e2e_main);
