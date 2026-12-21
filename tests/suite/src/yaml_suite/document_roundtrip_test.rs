use dotrs::System::Text::Yaml::*;

use super::TestHarness;

const COMPLEX_LF: &str = "\
%YAML 1.2
# アプリケーション全体設定
---
defaults: &def
  timeout: 30 # 秒単位
  retry: 2

# サーバー設定セクション
server:
  <<: *def
  host: 127.0.0.1 # バインドアドレス
  port: 8080
  debug: false
  script: |
    echo start
    echo ready

# データベース設定セクション
database:
  url: https://db.example.local:5432/main#primary
  tags: [prod, v1]
...
# 末尾コメント
";

pub(crate) fn run(h: &mut TestHarness) {
    // LF 版 1 バイト完全一致ラウンドトリップ
    h.check(
        YamlDocument::parse(COMPLEX_LF).is_ok_and(|doc| doc.to_yaml_string() == COMPLEX_LF),
        "YamlDocument: 複雑 YAML (LF 版) の 1 バイト完全一致ラウンドトリップ",
    );

    // CRLF 版 1 バイト完全一致ラウンドトリップ
    let complex_crlf = COMPLEX_LF.replace('\n', "\r\n");
    h.check(
        YamlDocument::parse(&complex_crlf).is_ok_and(|doc| {
            doc.default_line_ending() == LineEnding::Crlf && doc.to_yaml_string() == complex_crlf
        }),
        "YamlDocument: 複雑 YAML (CRLF 版) の 1 バイト完全一致ラウンドトリップ",
    );

    // マルチ文書ストリーム `YamlDocumentStream` の LF / CRLF 1 バイト完全一致
    let stream_lf =
        "%YAML 1.2\n---\n# doc 1\na: 1 # one\n...\n---\n# doc 2\nitems:\n  - x\n  - y\n";
    let stream_crlf = stream_lf.replace('\n', "\r\n");
    h.check(
        YamlDocumentStream::parse(stream_lf)
            .is_ok_and(|s| s.len() == 2 && s.to_yaml_string() == stream_lf)
            && YamlDocumentStream::parse(&stream_crlf)
                .is_ok_and(|s| s.len() == 2 && s.to_yaml_string() == stream_crlf),
        "YamlDocumentStream: 複数文書 LF / CRLF 1 バイト完全一致ラウンドトリップ",
    );

    // 非破壊 `set_path` / `remove_path`（他コメント・アンカー・`|`・`# 行末コメント`・改行保護）
    let edit_ok = match YamlDocument::parse(COMPLEX_LF) {
        Ok(mut doc) => {
            let r1 = doc.set_path("server.port", 9090);
            let r2 = doc.remove_path("server.debug");
            let r3 = doc.set_path("server.workers", 4);
            let out = doc.to_yaml_string();
            let resolved = doc.to_value();
            r1.is_ok()
                && r2 == Ok(true)
                && r3.is_ok()
                && out.contains("# アプリケーション全体設定\n")
                && out.contains("defaults: &def\n")
                && out.contains("<<: *def\n")
                && out.contains("host: 127.0.0.1 # バインドアドレス\n")
                && out.contains("port: 9090\n")
                && !out.contains("debug:")
                && out.contains("  workers: 4\n")
                && out.contains("script: |\n    echo start\n    echo ready\n")
                && out.contains("# データベース設定セクション\ndatabase:\n")
                && out.contains("# 末尾コメント\n")
                && resolved.is_ok_and(|v| {
                    v.get_path_i64("server.port") == Some(9090)
                        && v.get_path("server.debug").is_none()
                        && v.get_path_i64("server.workers") == Some(4)
                        && v.get_path_i64("server.timeout") == Some(30)
                        && v.get_path_str("server.script") == Some("echo start\necho ready\n")
                })
        }
        Err(_) => false,
    };
    h.check(
        edit_ok,
        "YamlDocument: set_path / remove_path 後もコメント・アンカー・|・to_value が完全維持",
    );

    // CRLF 文書へ新規キー追加しても CRLF が維持されること
    let crlf_add_ok = match YamlDocument::parse(&complex_crlf) {
        Ok(mut doc) => {
            let _ = doc.set_path("server.workers", 8);
            let out = doc.to_yaml_string();
            out.contains("  workers: 8\r\n") && !out.replace("\r\n", "").contains('\n')
        }
        Err(_) => false,
    };
    h.check(
        crlf_add_ok,
        "YamlDocument: CRLF 文書への set_path 追記で CRLF 改行コードを維持",
    );

    // アンカー定義側を編集すると `doc.to_value()` のエイリアス/`<<` 解決値にも反映
    let anchor_edit_ok = match YamlDocument::parse("base: &b\n  k: 1\nref: *b\n") {
        Ok(mut doc) => {
            let _ = doc.set_path("base.k", 99);
            let out = doc.to_yaml_string();
            out.contains("base: &b\n")
                && out.contains("ref: *b\n")
                && doc
                    .to_value()
                    .is_ok_and(|v| v.get_path_i64("ref.k") == Some(99))
        }
        Err(_) => false,
    };
    h.check(
        anchor_edit_ok,
        "YamlDocument: アンカー定義編集後も &b/*b を維持し to_value() で最新値を解決",
    );

    // 先行コメント・インラインコメントの取得・更新・削除
    let comment_ok = match YamlDocument::parse("# 旧ヘッダ\nport: 8080 # 旧ポート\n") {
        Ok(mut doc) => {
            let old_lead = doc.leading_comment("port").ok().flatten();
            let old_inl = doc.inline_comment("port").ok().flatten();
            let _ = doc.set_leading_comment("port", Some("新ヘッダ"));
            let _ = doc.set_inline_comment("port", Some("新ポート"));
            let out1 = doc.to_yaml_string();
            let _ = doc.set_inline_comment("port", None);
            let out2 = doc.to_yaml_string();
            old_lead.as_deref() == Some("旧ヘッダ")
                && old_inl.as_deref() == Some("旧ポート")
                && out1 == "# 新ヘッダ\nport: 8080 # 新ポート\n"
                && out2 == "# 新ヘッダ\nport: 8080\n"
        }
        Err(_) => false,
    };
    h.check(
        comment_ok,
        "YamlDocument: 先行コメント・インラインコメントの取得/更新/削除",
    );

    // Flow マッピング / シーケンスの無損失編集
    let flow_edit_ok = match YamlDocument::parse("cfg: {a: 1, b: 2}\nlist: [x, y]\n") {
        Ok(mut doc) => {
            let _ = doc.set_path("cfg.b", "NO");
            let _ = doc.set_path("list.1", 42);
            let out = doc.to_yaml_string();
            out == "cfg: {a: 1, b: \"NO\"}\nlist: [x, 42]\n"
        }
        Err(_) => false,
    };
    h.check(
        flow_edit_ok,
        "YamlDocument: Flow コレクション部分編集と Yaml11CompatSafe クォート適用",
    );

    // 単一文書 API に 2 文書を渡すと拒否
    h.check_err_kind(
        &YamlDocument::parse("---\na: 1\n---\nb: 2\n"),
        YamlErrorKind::MultipleDocuments,
        "YamlDocument::parse: 複数文書は MultipleDocuments で拒否",
    );

    // インラインコメントに改行を含めた場合は拒否
    let bad_cmt = YamlDocument::parse("a: 1\n")
        .and_then(|mut d| d.set_inline_comment("a", Some("line1\nline2")));
    h.check_err_kind(
        &bad_cmt,
        YamlErrorKind::InvalidControlChar,
        "YamlDocument::set_inline_comment: 改行混入を拒否",
    );

    // BOM 付き入力の無損失パース（had_bom() == true）
    h.check(
        YamlDocument::parse("\u{FEFF}a: 1\n")
            .is_ok_and(|d| d.had_bom() && d.to_yaml_string() == "a: 1\n"),
        "YamlDocument: BomPolicy::Skip で had_bom() を記録し本体を保持",
    );
}
