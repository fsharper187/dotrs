use alloc::format;
use dotrs::System::Console;
use dotrs::System::Environment;
use dotrs::System::Xml as XmlNs;
use dotrs::System::Xml::*;

mod convert_path_io_test;
mod encoding_jp_test;
mod lossless_roundtrip_test;
mod reader_writer_ns_test;
mod security_dtd_quota_test;
mod xdoc_query_format_test;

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
        result: &XmlResult<T>,
        expected: XmlErrorKind,
        name: &str,
    ) {
        let ok = match result {
            Err(e) => e.kind() == expected,
            Ok(_) => false,
        };
        if !ok {
            let actual = match result {
                Err(e) => format!("Err({:?}: {})", e.kind(), e.message()),
                Ok(_) => alloc::string::String::from("Ok(...)"),
            };
            Console::write_line(&format!(
                "  詳細 [{name}]: expected={expected:?}, actual={actual}"
            ));
        }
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

    let sample = "<config><item id=\"1\">dotrs-xml</item></config>";
    let d1 = dotrs::System::Xml::XDocument::parse(sample);
    let d2 = XmlNs::XDocument::parse(sample);
    let d3 = XDocument::parse(sample);
    let ok = match (d1, d2, d3) {
        (Ok(a), Ok(b), Ok(c)) => {
            a.root().map(XElement::value) == b.root().map(XElement::value)
                && b.root().map(XElement::value) == c.root().map(XElement::value)
                && a.root().map(|e| e.value()).as_deref() == Some("dotrs-xml")
        }
        _ => false,
    };
    h.check(
        ok,
        "単一公開名前空間 (ルート / System::Xml / prelude) 再エクスポート一致",
    );
}

pub fn run() {
    Console::write_line("dotrs-xml 統合テストスイートを開始します...");
    let mut h = TestHarness::new();
    test_environment_and_namespaces(&mut h);
    reader_writer_ns_test::run(&mut h);
    xdoc_query_format_test::run(&mut h);
    lossless_roundtrip_test::run(&mut h);
    encoding_jp_test::run(&mut h);
    convert_path_io_test::run(&mut h);
    security_dtd_quota_test::run(&mut h);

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
