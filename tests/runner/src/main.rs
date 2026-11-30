use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

// ビルド時間の許容上限（必要に応じて調整してください）
const MAX_BUILD_DURATION: Duration = Duration::from_secs(5);

fn main() -> ExitCode {
    println!("=== [1/2] Windows ビルド＆所要時間計測 ===");
    let start = Instant::now();
    let build_status = Command::new("cargo")
        .args(["build", "-p", "dotrs-test-suite"])
        .status()
        .expect("cargo build の起動に失敗しました");
    let elapsed = start.elapsed();

    if !build_status.success() {
        eprintln!("FAIL: ビルドに失敗しました");
        return ExitCode::FAILURE;
    }

    println!(
        "ビルド完了: {:.3} 秒 (許容上限: {:.1} 秒)",
        elapsed.as_secs_f64(),
        MAX_BUILD_DURATION.as_secs_f64()
    );
    assert!(
        elapsed <= MAX_BUILD_DURATION,
        "ビルド時間が許容上限 ({:.1}秒) を超過しました: {:.3}秒",
        MAX_BUILD_DURATION.as_secs_f64(),
        elapsed.as_secs_f64()
    );

    println!("\n=== [2/2] 実機バイナリ (#![no_std]) テスト実行 ===");
    let output = Command::new("target/debug/dotrs-test-suite.exe")
        .output()
        .expect("テストバイナリの起動に失敗しました");

    let stdout = String::from_utf8_lossy(&output.stdout);
    print!("{}", stdout);

    assert!(
        output.status.success(),
        "テストバイナリが異常終了しました (code: {:?})",
        output.status.code()
    );
    assert!(
        stdout.contains("PASS: System::Console::write_line"),
        "期待されるコンソール出力が得られませんでした"
    );

    // TODO: Linux (WSL) 対応時はここに `wsl -e cargo ...` の計測・実行を追加します

    println!("\nすべての検証が正常に完了しました！");
    ExitCode::SUCCESS
}