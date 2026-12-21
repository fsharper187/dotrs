use alloc::format;
use dotrs::System::Console;
use dotrs::System::Environment;
use dotrs::System::Text::Toml as TomlNs;
use dotrs::System::Text::Toml::*;

mod convert_io_quota_test;
mod datetime_test;
mod document_edit_test;
mod scalar_lexer_test;
mod scope_table_test;

pub(crate) struct TestHarness {
    passed: usize,
    failed: usize,
}

impl TestHarness {
    pub(crate) const fn new() -> Self {
        Self {
            passed: 0,
            failed: 0,
        }
    }

    pub(crate) fn check(&mut self, condition: bool, name: &str) {
        if condition {
            self.passed = self.passed.saturating_add(1);
            Console::write("PASS: ");
            Console::write_line(name);
        } else {
            self.failed = self.failed.saturating_add(1);
            Console::write("FAIL: ");
            Console::write_line(name);
        }
    }

    pub(crate) fn check_eq<T: PartialEq>(&mut self, actual: &T, expected: &T, name: &str) {
        self.check(actual == expected, name);
    }

    pub(crate) fn check_err_kind<T>(
        &mut self,
        result: &TomlResult<T>,
        expected: TomlErrorKind,
        name: &str,
    ) {
        let ok = match result {
            Err(e) => e.kind() == expected,
            Ok(_) => false,
        };
        self.check(ok, name);
    }

    pub(crate) fn check_err<T>(&mut self, result: &TomlResult<T>, name: &str) {
        self.check(result.is_err(), name);
    }

    pub(crate) const fn failed(&self) -> usize {
        self.failed
    }

    pub(crate) const fn passed(&self) -> usize {
        self.passed
    }
}

fn test_environment_and_namespaces(h: &mut TestHarness) {
    let is_win = Environment::is_windows();
    let is_lin = Environment::is_linux();
    let os_name = Environment::os_name();
    let arch = Environment::arch_name();
    Console::write_line(&format!(
        "実行環境: os={os_name}, arch={arch}, is_windows={is_win}, is_linux={is_lin}"
    ));
    h.check(
        (is_win && !is_lin && os_name == "windows") || (!is_win && is_lin && os_name == "linux"),
        "実行環境判定 (Environment::is_windows / is_linux)",
    );

    let sample = "title = \"dotrs-toml\"\ncount = 42\n";
    let t1 = dotrs::System::Text::Toml::parse(sample);
    let t2 = TomlNs::parse(sample);
    let t3 = parse(sample);
    let doc = TomlDocument::parse(sample);
    let ns_ok = match (t1, t2, t3, doc) {
        (Ok(a), Ok(b), Ok(c), Ok(d)) => {
            a.structural_eq(&b)
                && b.structural_eq(&c)
                && d.to_toml_string() == sample
                && d.to_table().structural_eq(&a)
        }
        _ => false,
    };
    h.check(
        ns_ok,
        "公開名前空間 (ルート / System::Text::Toml / prelude) 再エクスポート一致",
    );
}

pub fn run() {
    Console::write_line("dotrs-toml 統合テストスイートを開始します...");
    let mut h = TestHarness::new();
    test_environment_and_namespaces(&mut h);
    scalar_lexer_test::run(&mut h);
    scope_table_test::run(&mut h);
    datetime_test::run(&mut h);
    document_edit_test::run(&mut h);
    convert_io_quota_test::run(&mut h);

    Console::write_line(&format!(
        "テスト集計: PASS {} 件 / FAIL {} 件",
        h.passed(),
        h.failed()
    ));
    if h.failed() > 0 {
        Console::write_error_line("一部のテスト項目が失敗しました。");
        dotrs_pal::exit_process(1);
    } else {
        Console::write_line("全テスト項目の検証が正常に完了しました。");
    }
}
