use alloc::string::String;
use alloc::vec;
use dotrs::System::Text::Yaml;
use dotrs::System::Text::Yaml::*;

use super::TestHarness;

pub(crate) fn run(h: &mut TestHarness) {
    // 基本アンカー & エイリアス
    let basic_anchor = "\
defaults: &def
  timeout: 30
  retries: 3
copy: *def
";
    h.check(
        Yaml::parse(basic_anchor).is_ok_and(|v| {
            v.get_path_i64("copy.timeout") == Some(30) && v.get_path_i64("copy.retries") == Some(3)
        }),
        "基本アンカー '&def' とエイリアス '*def'",
    );

    // 同一文書内アンカー再束縛（後方定義が有効）
    let rebind = "\
a: &x [1, 2]
b: *x
c: &x [3, 4]
d: *x
";
    h.check(
        Yaml::parse(rebind).is_ok_and(|v| {
            v.get_path_i64("b.0") == Some(1)
                && v.get_path_i64("b.1") == Some(2)
                && v.get_path_i64("d.0") == Some(3)
                && v.get_path_i64("d.1") == Some(4)
        }),
        "同一文書内アンカー再束縛",
    );

    // ドキュメント境界でのアンカースコープリセット
    let scope_reset = "---\na: &shared 10\n---\nb: *shared\n";
    h.check_err_kind(
        &Yaml::parse_all(scope_reset),
        YamlErrorKind::UndefinedAlias,
        "ドキュメント境界でアンカースコープがリセットされる",
    );

    // `<<: *base` 単一マージと明示キー最優先
    let single_merge = "\
base: &base
  host: localhost
  port: 8080
  debug: false
service:
  <<: *base
  port: 9090
";
    h.check(
        Yaml::parse(single_merge).is_ok_and(|v| {
            v.get_path_str("service.host") == Some("localhost")
                && v.get_path_i64("service.port") == Some(9090)
                && v.get_path_bool("service.debug") == Some(false)
        }),
        "マージキー '<<: *base' と明示キー最優先",
    );

    // `<<: [*b1, *b2]` 複数マージ優先順位（明示 ＞ *b1 ＞ *b2）
    let multi_merge = "\
b1: &b1
  a: from_b1
  b: from_b1
b2: &b2
  b: from_b2
  c: from_b2
merged:
  <<: [*b1, *b2]
  a: explicit
";
    h.check(
        Yaml::parse(multi_merge).is_ok_and(|v| {
            v.get_path_str("merged.a") == Some("explicit")
                && v.get_path_str("merged.b") == Some("from_b1")
                && v.get_path_str("merged.c") == Some("from_b2")
        }),
        "マージキー '<<: [*b1, *b2]' 優先順位 (明示 > b1 > b2)",
    );

    // 明示キーが `<<:` より前に書かれていても明示キー最優先
    let before_merge = "\
base: &base
  port: 80
app:
  port: 443
  <<: *base
";
    h.check(
        Yaml::parse(before_merge).is_ok_and(|v| v.get_path_i64("app.port") == Some(443)),
        "明示キーが '<<' より前にあっても明示キー最優先",
    );

    // クォート付き `"<<"` と `'<<'` はマージにならず通常キー
    let quoted_merge = "\
base: &base
  x: 1
a:
  \"<<\": *base
b:
  '<<': *base
";
    h.check(
        Yaml::parse(quoted_merge).is_ok_and(|v| {
            v.get_path_i64("a.<<.x") == Some(1)
                && v.get_path("a.x").is_none()
                && v.get_path_i64("b.<<.x") == Some(1)
                && v.get_path("b.x").is_none()
        }),
        "クォート付き \"<<\" / '<<' は非マージの通常文字列キー",
    );

    // MergeKeyPolicy::Disabled で Plain `<<` も通常キー
    let no_merge_opts = YamlParseOptions::new().with_merge_key_policy(MergeKeyPolicy::Disabled);
    h.check(
        Yaml::parse_with_options(single_merge, &no_merge_opts).is_ok_and(|v| {
            v.get_path_str("service.<<.host") == Some("localhost")
                && v.get_path("service.host").is_none()
        }),
        "MergeKeyPolicy::Disabled で '<<' が通常キー",
    );

    // 不正 `<<` 値拒否
    h.check_err_kind(
        &Yaml::parse("a:\n  <<: 123\n"),
        YamlErrorKind::InvalidMergeValue,
        "マッピング以外の '<<' 値は InvalidMergeValue で拒否",
    );
    h.check_err_kind(
        &Yaml::parse("a:\n  <<: [{x: 1}, invalid]\n"),
        YamlErrorKind::InvalidMergeValue,
        "非マッピング要素を含む '<<' シーケンスは InvalidMergeValue で拒否",
    );

    // 正規シリアライザ Yaml11CompatSafe 自動クォート & 往復一致
    let mut map = YamlMapping::new();
    let _ = map.insert("country", "NO");
    let _ = map.insert("switch", "on");
    let _ = map.insert("off_val", "OFF");
    let _ = map.insert("yes_val", "yes");
    let _ = map.insert("zip", "0123");
    let _ = map.insert("clock", "10:30");
    let _ = map.insert("ratio", "80:80");
    let _ = map.insert("bool_str", "true");
    let _ = map.insert("null_str", "null");
    let _ = map.insert("merge_sym", "<<");
    let _ = map.insert("plain", "hello");
    let root = YamlValue::Mapping(map);

    let emitted = Yaml::to_string(&root);
    let rt_ok = match &emitted {
        Ok(s) => {
            s.contains("\"NO\"")
                && s.contains("\"on\"")
                && s.contains("\"OFF\"")
                && s.contains("\"yes\"")
                && s.contains("\"0123\"")
                && s.contains("\"10:30\"")
                && s.contains("\"80:80\"")
                && s.contains("\"true\"")
                && s.contains("\"null\"")
                && s.contains("\"<<\"")
                && Yaml::parse(s).is_ok_and(|reparsed| reparsed.structural_eq(&root))
        }
        Err(_) => false,
    };
    h.check(
        rt_ok,
        "Yaml11CompatSafe: NO/on/0123/10:30/80:80 等を自動クォートし往復一致",
    );

    // MinimalYaml12 方針（NO 等はクォートしないが true はクォート）
    let min_opts = YamlEmitOptions::new().with_quote_policy(QuotePolicy::MinimalYaml12);
    h.check(
        Yaml::to_string_with_options(&YamlValue::from("NO"), &min_opts).is_ok_and(|s| s == "NO\n")
            && Yaml::to_string_with_options(&YamlValue::from("true"), &min_opts)
                .is_ok_and(|s| s == "\"true\"\n"),
        "QuotePolicy::MinimalYaml12 のクォート判定切替",
    );

    // AlwaysDouble 方針
    let dbl_opts = YamlEmitOptions::new().with_quote_policy(QuotePolicy::AlwaysDouble);
    h.check(
        Yaml::to_string_with_options(&YamlValue::from("plain"), &dbl_opts)
            .is_ok_and(|s| s == "\"plain\"\n"),
        "QuotePolicy::AlwaysDouble の常時二重引用符出力",
    );

    // 複数行文字列の '|' ブロック出力往復
    let mut ml_map = YamlMapping::new();
    let _ = ml_map.insert("script", "echo 1\necho 2\n");
    let ml_val = YamlValue::Mapping(ml_map);
    let ml_opts = YamlEmitOptions::new().with_literal_block_strings(true);
    h.check(
        Yaml::to_string_with_options(&ml_val, &ml_opts).is_ok_and(|s| {
            s.contains('|') && Yaml::parse(&s).is_ok_and(|r| r.structural_eq(&ml_val))
        }),
        "literal_block_strings による '|' 出力と往復一致",
    );

    // Flow スタイル出力と CRLF 改行
    let flow_opts = YamlEmitOptions::new()
        .with_flow_style(true)
        .with_line_ending(LineEnding::Crlf);
    h.check(
        Yaml::to_string_with_options(&ml_val, &flow_opts).is_ok_and(|s| {
            s.starts_with('{')
                && s.ends_with("}\r\n")
                && Yaml::parse(&s).is_ok_and(|r| r.structural_eq(&ml_val))
        }),
        "flow_style 出力と CRLF 改行・往復一致",
    );

    // 特殊浮動小数点・複合キー・u64 のシリアライズ往復
    let mut sp_map = YamlMapping::new();
    sp_map.insert_key(
        YamlValue::Sequence(vec![YamlValue::from("k1"), YamlValue::from("k2")]),
        YamlValue::from("v"),
    );
    let _ = sp_map.insert("nan", YamlValue::Float(f64::NAN));
    let _ = sp_map.insert("inf", YamlValue::Float(f64::INFINITY));
    let _ = sp_map.insert("ninf", YamlValue::Float(f64::NEG_INFINITY));
    let _ = sp_map.insert("whole", YamlValue::Float(2.0));
    let _ = sp_map.insert("big", YamlValue::UnsignedInteger(u64::MAX));
    let sp_val = YamlValue::Mapping(sp_map);
    h.check(
        Yaml::to_string(&sp_val).is_ok_and(|s| {
            s.contains("2.0")
                && s.contains(".nan")
                && s.contains(".inf")
                && s.contains("-.inf")
                && Yaml::parse(&s).is_ok_and(|r| r.structural_eq(&sp_val))
        }),
        "特殊浮動小数点・u64・複合キーの正規シリアライズ往復",
    );

    // マルチ文書 `to_string_all` 往復
    let docs = vec![
        YamlValue::from(1i64),
        YamlValue::from(String::from("two")),
        YamlValue::Boolean(true),
    ];
    h.check(
        Yaml::to_string_all(&docs).is_ok_and(|s| {
            Yaml::parse_all(&s).is_ok_and(|r| {
                r.len() == 3
                    && r.first()
                        .is_some_and(|x| x.structural_eq(&YamlValue::from(1i64)))
                    && r.get(1)
                        .is_some_and(|x| x.structural_eq(&YamlValue::from("two")))
                    && r.get(2)
                        .is_some_and(|x| x.structural_eq(&YamlValue::Boolean(true)))
            })
        }),
        "to_string_all マルチ文書出力と parse_all 往復一致",
    );

    // Flow アンカー・エイリアス
    h.check(
        Yaml::parse("{a: &x [1, 2], b: *x}")
            .is_ok_and(|v| v.get_path_i64("b.0") == Some(1) && v.get_path_i64("b.1") == Some(2)),
        "Flow 内アンカー & エイリアス解析",
    );
}
