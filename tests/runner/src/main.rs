use std::io::Write;
use std::process::{Command, ExitCode, Stdio};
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
    let mut child = Command::new("target/debug/dotrs-test-suite.exe")
        .args(["--mode=test", "日本語引数 空白入り"])
        .env("DOTRS_RUNNER_ENV", "from_runner_OK")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("テストバイナリの起動に失敗しました");

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(
                "1行目:標準入力テスト\r\n2行目:非同期読み取り\n3行目:Readトレイト経由".as_bytes(),
            )
            .expect("標準入力への書き込みに失敗しました");
    }

    let output = child
        .wait_with_output()
        .expect("テストバイナリの完了待機に失敗しました");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    print!("{}", stdout);

    assert!(
        output.status.success(),
        "テストバイナリが異常終了しました (code: {:?})\nstderr: {}",
        output.status.code(),
        stderr
    );
    assert!(
        stdout.contains("PASS: System::Console::write_line"),
        "期待されるコンソール出力が得られませんでした"
    );
    assert!(
        stderr.contains("[STDERR_CHECK:エラー出力テストOK]")
            && stderr.contains("[STDERR_STREAM_OK]"),
        "期待される標準エラー出力が得られませんでした: {}",
        stderr
    );

    // TODO: Linux (WSL) 対応時はここに `wsl -e cargo ...` の計測・実行を追加します

    println!("\nすべての検証が正常に完了しました！");
    ExitCode::SUCCESS
}
