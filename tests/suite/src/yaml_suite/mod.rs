use alloc::format;
use dotrs::System::Console;
use dotrs::System::Environment;
use dotrs::System::Text::Yaml as YamlNs;
use dotrs::System::Text::Yaml;
use dotrs::System::Text::Yaml::*;

mod anchor_merge_emit_test;
mod block_flow_stream_test;
mod datetime_convert_io_test;
mod document_roundtrip_test;
mod schema_scalar_test;
mod security_audit_test;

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

    pub(crate) fn check_err_kind<T>(
        &mut self,
        result: &YamlResult<T>,
        expected: YamlErrorKind,
        name: &str,
    ) {
        let ok = match result {
            Err(e) => e.kind() == expected,
            Ok(_) => false,
        };
        self.check(ok, name);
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

    let sample = "title: dotrs-yaml\ncount: 42\n";
    let v1 = dotrs::System::Text::Yaml::parse(sample);
    let v2 = YamlNs::parse(sample);
    let v3 = Yaml::parse(sample);
    let v4 = parse(sample);
    let doc = YamlDocument::parse(sample);
    let ns_ok = match (v1, v2, v3, v4, doc) {
        (Ok(a), Ok(b), Ok(c), Ok(d), Ok(doc)) => {
            a.structural_eq(&b)
                && b.structural_eq(&c)
                && c.structural_eq(&d)
                && doc.to_yaml_string() == sample
                && doc.to_value().is_ok_and(|dv| dv.structural_eq(&a))
        }
        _ => false,
    };
    h.check(
        ns_ok,
        "公開名前空間 (ルート / System::Text::Yaml / prelude) 再エクスポート一致",
    );
}

pub fn run() {
    Console::write_line("dotrs-yaml 統合テストスイートを開始します...");
    let mut h = TestHarness::new();
    test_environment_and_namespaces(&mut h);
    schema_scalar_test::run(&mut h);
    block_flow_stream_test::run(&mut h);
    anchor_merge_emit_test::run(&mut h);
    datetime_convert_io_test::run(&mut h);
    document_roundtrip_test::run(&mut h);
    security_audit_test::run(&mut h);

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
