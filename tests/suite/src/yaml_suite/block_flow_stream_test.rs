use dotrs::System::Text::Yaml;
use dotrs::System::Text::Yaml::*;

use super::TestHarness;

pub(crate) fn run(h: &mut TestHarness) {
    // Indentless Sequence（親キーと同列の `-` とコンパクトマッピング）
    let indentless = "\
servers:
- host: 127.0.0.1
  port: 8080
- host: 127.0.0.2
  port: 9090
enabled: true
";
    h.check(
        Yaml::parse(indentless).is_ok_and(|v| {
            v.get_path_str("servers.0.host") == Some("127.0.0.1")
                && v.get_path_i64("servers.0.port") == Some(8080)
                && v.get_path_str("servers.1.host") == Some("127.0.0.2")
                && v.get_path_i64("servers.1.port") == Some(9090)
                && v.get_path_bool("enabled") == Some(true)
        }),
        "Indentless Sequence とコンパクトマッピング解析",
    );

    // 通常のインデント付きシーケンス & ネストシーケンス
    let nested_seq = "\
matrix:
  - - 1
    - 2
  - - 3
    - 4
";
    h.check(
        Yaml::parse(nested_seq).is_ok_and(|v| {
            v.get_path_i64("matrix.0.0") == Some(1)
                && v.get_path_i64("matrix.0.1") == Some(2)
                && v.get_path_i64("matrix.1.0") == Some(3)
                && v.get_path_i64("matrix.1.1") == Some(4)
        }),
        "ネストされた Block Sequence (- - ...) 解析",
    );

    // 空値キーと URL 内コロン / '#' 非切断
    let url_yaml = "\
empty_key:
endpoint: https://example.com:8080/api#top # 行末コメント
fragment: foo#bar
";
    h.check(
        Yaml::parse(url_yaml).is_ok_and(|v| {
            v.get("empty_key").is_some_and(YamlValue::is_null)
                && v.get_path_str("endpoint") == Some("https://example.com:8080/api#top")
                && v.get_path_str("fragment") == Some("foo#bar")
        }),
        "空値 key: と URL 内コロン・# 非誤切断",
    );

    // Flow コレクション {} / []・末尾カンマ・JSON 完全互換
    let json_compat = r#"{"a":1,"b":[true,null,{"c":"ok",},],}"#;
    h.check(
        Yaml::parse(json_compat).is_ok_and(|v| {
            v.get_path_i64("a") == Some(1)
                && v.get_path_bool("b.0") == Some(true)
                && v.get_path("b.1").is_some_and(YamlValue::is_null)
                && v.get_path_str("b.2.c") == Some("ok")
        }),
        "Flow JSON 完全互換 (空白なしコロン) と末尾カンマ許容",
    );

    // Flow Sequence 内単一ペア暗黙マッピング `[a: 1, b: 2]`
    h.check(
        Yaml::parse("pairs: [a: 1, b: 2]\n").is_ok_and(|v| {
            v.get_path_i64("pairs.0.a") == Some(1) && v.get_path_i64("pairs.1.b") == Some(2)
        }),
        "Flow Sequence 内単一ペア暗黙マッピング [a: 1, b: 2]",
    );

    // Flow 空コレクション
    h.check(
        Yaml::parse("m: {}\ns: []\n").is_ok_and(|v| {
            v.get_path_mapping("m").is_some_and(YamlMapping::is_empty)
                && v.get_path_sequence("s")
                    .is_some_and(<[YamlValue]>::is_empty)
        }),
        "Flow 空マッピング {} と空シーケンス []",
    );

    // Flow 非文字列キー・複合キー `{[1, 2]: val}`
    let flow_complex = Yaml::parse("{[1, 2]: pair_val, 404: NotFound, true: yes_flag}");
    h.check(
        flow_complex.is_ok_and(|v| {
            if let Some(m) = v.as_mapping() {
                let ck =
                    YamlValue::Sequence(alloc::vec![YamlValue::Integer(1), YamlValue::Integer(2)]);
                m.get_by_key(&ck).and_then(YamlValue::as_str) == Some("pair_val")
                    && m.get_by_key(&YamlValue::Integer(404))
                        .and_then(YamlValue::as_str)
                        == Some("NotFound")
                    && m.get_by_key(&YamlValue::Boolean(true))
                        .and_then(YamlValue::as_str)
                        == Some("yes_flag")
            } else {
                false
            }
        }),
        "Flow 複合キー / 数値キー / 真偽値キー保持",
    );

    // Block 非文字列キー・明示 `?` 複合キー
    let block_complex = "\
404: Not Found
true: enabled_label
? [a, b]
: composite_value
";
    h.check(
        Yaml::parse(block_complex).is_ok_and(|v| {
            if let Some(m) = v.as_mapping() {
                let ck = YamlValue::Sequence(alloc::vec![
                    YamlValue::String(alloc::string::String::from("a")),
                    YamlValue::String(alloc::string::String::from("b")),
                ]);
                m.get_by_key(&YamlValue::Integer(404))
                    .and_then(YamlValue::as_str)
                    == Some("Not Found")
                    && m.get_by_key(&YamlValue::Boolean(true))
                        .and_then(YamlValue::as_str)
                        == Some("enabled_label")
                    && m.get_by_key(&ck).and_then(YamlValue::as_str) == Some("composite_value")
            } else {
                false
            }
        }),
        "Block 数値キー / 真偽値キー / 明示 '?' 複合キー解析",
    );

    // %YAML 1.2 / %TAG ディレクティブ展開
    let directive_doc = "\
%YAML 1.2
%TAG !e! tag:example.com,2026:app/
---
name: !e!label hello
num: !!int \"42\"
txt: !!str 123
flt: !!float 7
flag: !!bool True
empty: !!null ~
";
    h.check(
        Yaml::parse(directive_doc).is_ok_and(|v| {
            v.get("name")
                .and_then(YamlValue::as_tagged)
                .is_some_and(|t| {
                    t.tag == "tag:example.com,2026:app/label" && t.value.as_str() == Some("hello")
                })
                && v.get_path_i64("num") == Some(42)
                && v.get_path_str("txt") == Some("123")
                && v.get_path_f64("flt") == Some(7.0)
                && v.get_path_bool("flag") == Some(true)
                && v.get("empty").is_some_and(YamlValue::is_null)
        }),
        "%YAML 1.2 / %TAG ハンドル展開と標準 !!* タグ強制変換",
    );

    // 定義順保持
    let ordered = Yaml::parse("z: 1\na: 2\nm: 3\n");
    h.check(
        ordered.is_ok_and(|v| {
            v.as_mapping().is_some_and(|m| {
                m.entries().first().and_then(|(k, _)| k.as_str()) == Some("z")
                    && m.entries().get(1).and_then(|(k, _)| k.as_str()) == Some("a")
                    && m.entries().get(2).and_then(|(k, _)| k.as_str()) == Some("m")
            })
        }),
        "YamlMapping: 定義順（挿入順）完全保持",
    );

    // 単一文書 `parse`: 空入力 / コメントのみ / `---`...`...` 受理 / 2 文書拒否
    h.check(
        Yaml::parse("").is_ok_and(|v| v.is_null()),
        "parse: 空入力は Null",
    );
    h.check(
        Yaml::parse("# コメントのみ\n\n  # もう一行\n").is_ok_and(|v| v.is_null()),
        "parse: コメントのみは Null",
    );
    h.check(
        Yaml::parse("%YAML 1.2\n---\nkey: value\n...\n# 末尾コメント\n")
            .is_ok_and(|v| v.get_path_str("key") == Some("value")),
        "parse: %YAML + --- + ... + 末尾コメントの単一文書を受理",
    );
    h.check_err_kind(
        &Yaml::parse("---\na: 1\n---\nb: 2\n"),
        YamlErrorKind::MultipleDocuments,
        "parse: 2 文書以上は MultipleDocuments で拒否",
    );

    // マルチ文書 `parse_all`
    let multi = "---\na: 1\n...\n---\nb: 2\n---\n- x\n- y\n";
    h.check(
        Yaml::parse_all(multi).is_ok_and(|docs| {
            docs.len() == 3
                && docs.first().and_then(|d| d.get_path_i64("a")) == Some(1)
                && docs.get(1).and_then(|d| d.get_path_i64("b")) == Some(2)
                && docs.get(2).and_then(|d| d.get_path_str("1")) == Some("y")
        }),
        "parse_all: マルチドキュメントストリーム 3 文書解析",
    );

    // 同一行ルート `--- scalar`
    h.check(
        Yaml::parse("--- hello\n").is_ok_and(|v| v.as_str() == Some("hello")),
        "--- 直後の同一行スカラー文書受理",
    );
    h.check(
        Yaml::parse("---\n").is_ok_and(|v| v.is_null()),
        "空の '---' ドキュメントは Null",
    );

    // 複数行 Plain スカラー
    h.check(
        Yaml::parse("msg: hello\n  world\n\n  again\n")
            .is_ok_and(|v| v.get_path_str("msg") == Some("hello world\nagain")),
        "複数行 Plain スカラーの折返しと空行保持",
    );

    // 明示 `!` 非特定タグで強制文字列
    h.check(
        Yaml::parse("n: ! 123\n").is_ok_and(|v| v.get_path_str("n") == Some("123")),
        "非特定タグ '!' による強制文字列化",
    );
    // ブロックスカラーへのタグ適用
    h.check(
        Yaml::parse("code: !!str |\n  123\n")
            .is_ok_and(|v| v.get_path_str("code") == Some("123\n")),
        "ブロックスカラーへの !!str タグ適用",
    );
    // タグ付きマッピング
    h.check(
        Yaml::parse("item: !Custom\n  x: 1\n").is_ok_and(|v| {
            v.get("item")
                .and_then(YamlValue::as_tagged)
                .is_some_and(|t| t.tag == "!Custom" && t.value.get_path_i64("x") == Some(1))
        }),
        "カスタムタグ付きブロックマッピング保持",
    );
    // !!map / !!seq 不正適用は拒否
    h.check_err_kind(
        &Yaml::parse("a: !!seq 123\n"),
        YamlErrorKind::TypeMismatch,
        "!!seq タグのスカラー適用は TypeMismatch で拒否",
    );
}
