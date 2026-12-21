use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::Cursor;
use dotrs::System::Text::Yaml;
use dotrs::System::Text::Yaml::*;

use super::TestHarness;

pub(crate) fn run(h: &mut TestHarness) {
    // Billion Laughs（多段エイリアス増幅）の即時遮断
    let laughs = "\
a: &a [lol, lol, lol, lol, lol, lol, lol, lol, lol]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]
";
    let q_exp = YamlParseOptions::new().with_quota(YamlQuota::new().with_max_alias_expansions(500));
    h.check_err_kind(
        &Yaml::parse_with_options(laughs, &q_exp),
        YamlErrorKind::QuotaExceeded,
        "Billion Laughs: max_alias_expansions でメモリ確保前に即時遮断",
    );
    h.check_err_kind(
        &Yaml::parse(laughs),
        YamlErrorKind::QuotaExceeded,
        "Billion Laughs: 既定クォータでも即時遮断",
    );

    // 自己循環・相互循環エイリアス遮断
    h.check_err_kind(
        &Yaml::parse("a: &a [*a]\n"),
        YamlErrorKind::CyclicAlias,
        "Flow 自己循環エイリアス 'a: &a [*a]' を CyclicAlias で遮断",
    );
    h.check_err_kind(
        &Yaml::parse("a: &a\n  self: *a\n"),
        YamlErrorKind::CyclicAlias,
        "Block 自己循環エイリアスを CyclicAlias で遮断",
    );
    h.check_err_kind(
        &Yaml::parse("a: &a\n  b: &b\n    back: *a\n"),
        YamlErrorKind::CyclicAlias,
        "Block 相互/祖先循環エイリアスを CyclicAlias で遮断",
    );

    // 未定義エイリアス遮断
    h.check_err_kind(
        &Yaml::parse("x: *missing\n"),
        YamlErrorKind::UndefinedAlias,
        "未定義エイリアス '*missing' を UndefinedAlias で遮断",
    );

    // 重複キー方針 3 種
    let dup = "k: 1\nk: 2\n";
    h.check_err_kind(
        &Yaml::parse(dup),
        YamlErrorKind::DuplicateKey,
        "DuplicateKeyPolicy::Reject (既定): 重複キー拒否",
    );
    let dup_over = YamlParseOptions::new().with_duplicate_key_policy(DuplicateKeyPolicy::Overwrite);
    h.check(
        Yaml::parse_with_options(dup, &dup_over).is_ok_and(|v| v.get_path_i64("k") == Some(2)),
        "DuplicateKeyPolicy::Overwrite: 後方優先",
    );
    let dup_first =
        YamlParseOptions::new().with_duplicate_key_policy(DuplicateKeyPolicy::KeepFirst);
    h.check(
        Yaml::parse_with_options(dup, &dup_first).is_ok_and(|v| v.get_path_i64("k") == Some(1)),
        "DuplicateKeyPolicy::KeepFirst: 先頭保持",
    );

    // 深さ制限 `max_depth` 遮断（Flow & Block）
    let mut deep_flow = String::new();
    for _ in 0..40 {
        deep_flow.push('[');
    }
    deep_flow.push('1');
    for _ in 0..40 {
        deep_flow.push(']');
    }
    let q_depth = YamlParseOptions::new().with_quota(YamlQuota::new().with_max_depth(16));
    h.check_err_kind(
        &Yaml::parse_with_options(&deep_flow, &q_depth),
        YamlErrorKind::QuotaExceeded,
        "max_depth 超過 (Flow 40 階層) を非再帰で QuotaExceeded 遮断",
    );

    // `max_nodes` / `max_input_bytes` / `max_documents` / `max_scalar_bytes`
    let q_nodes = YamlParseOptions::new().with_quota(YamlQuota::new().with_max_nodes(3));
    h.check_err_kind(
        &Yaml::parse_with_options("[1, 2, 3, 4]", &q_nodes),
        YamlErrorKind::QuotaExceeded,
        "max_nodes 超過を QuotaExceeded で遮断",
    );
    let q_bytes = YamlParseOptions::new().with_quota(YamlQuota::new().with_max_input_bytes(8));
    h.check_err_kind(
        &Yaml::parse_with_options("long_key: value\n", &q_bytes),
        YamlErrorKind::QuotaExceeded,
        "max_input_bytes 超過を QuotaExceeded で遮断",
    );
    let q_docs = YamlParseOptions::new().with_quota(YamlQuota::new().with_max_documents(2));
    h.check_err_kind(
        &Yaml::parse_all_with_options("---\n1\n---\n2\n---\n3\n", &q_docs),
        YamlErrorKind::QuotaExceeded,
        "max_documents 超過を QuotaExceeded で遮断",
    );
    let q_scalar = YamlParseOptions::new().with_quota(YamlQuota::new().with_max_scalar_bytes(4));
    h.check_err_kind(
        &Yaml::parse_with_options("k: abcdef\n", &q_scalar),
        YamlErrorKind::QuotaExceeded,
        "max_scalar_bytes 超過を QuotaExceeded で遮断",
    );

    // ハードタブ字下げ遮断（区切り空白・クォート内・ブロックスカラー本文内の `\t` は合法）
    h.check_err_kind(
        &Yaml::parse("a:\n\tb: 1\n"),
        YamlErrorKind::InvalidTabIndentation,
        "字下げ領域のタブ文字 '\\t' を InvalidTabIndentation で遮断",
    );
    h.check(
        Yaml::parse("a:\t\"x\ty\"\ncode: |\n  line\twith\ttab\n").is_ok_and(|v| {
            v.get_path_str("a") == Some("x\ty")
                && v.get_path_str("code") == Some("line\twith\ttab\n")
        }),
        "区切り空白・クォート内・ブロックスカラー本文内のタブ文字を許容",
    );

    // 生 NUL・制御文字・非文字 U+FFFE / U+FFFF 遮断
    h.check_err_kind(
        &Yaml::parse("a: bad\0nul\n"),
        YamlErrorKind::InvalidControlChar,
        "生 NUL (0x00) を InvalidControlChar で遮断",
    );
    h.check_err_kind(
        &Yaml::parse("a: bad\u{0007}bel\n"),
        YamlErrorKind::InvalidControlChar,
        "生制御文字 (U+0007) を InvalidControlChar で遮断",
    );
    h.check_err_kind(
        &Yaml::parse("a: bad\u{FFFE}\n"),
        YamlErrorKind::InvalidControlChar,
        "非文字 U+FFFE を InvalidControlChar で遮断",
    );
    h.check_err_kind(
        &Yaml::parse("a: bad\u{FFFF}\n"),
        YamlErrorKind::InvalidControlChar,
        "非文字 U+FFFF を InvalidControlChar で遮断",
    );

    // BomPolicy::Skip / Reject と UTF-16/32 BOM 拒否
    h.check(
        Yaml::parse("\u{FEFF}a: 1\n").is_ok_and(|v| v.get_path_i64("a") == Some(1)),
        "BomPolicy::Skip (既定): 先頭 UTF-8 BOM をスキップ",
    );
    let bom_rej = YamlParseOptions::new().with_bom_policy(BomPolicy::Reject);
    h.check_err_kind(
        &Yaml::parse_with_options("\u{FEFF}a: 1\n", &bom_rej),
        YamlErrorKind::UnexpectedBom,
        "BomPolicy::Reject: 先頭 UTF-8 BOM を UnexpectedBom で拒否",
    );
    let mut utf16_le = Cursor::new(vec![0xFFu8, 0xFE, b'a', 0]);
    let mut utf16_be = Cursor::new(vec![0xFEu8, 0xFF, 0, b'a']);
    let mut utf32_be = Cursor::new(vec![0x00u8, 0x00, 0xFE, 0xFF]);
    h.check_err_kind(
        &Yaml::read_from(&mut utf16_le),
        YamlErrorKind::UnexpectedBom,
        "UTF-16 LE BOM を UnexpectedBom で拒否",
    );
    h.check_err_kind(
        &Yaml::read_from(&mut utf16_be),
        YamlErrorKind::UnexpectedBom,
        "UTF-16 BE BOM を UnexpectedBom で拒否",
    );
    h.check_err_kind(
        &Yaml::read_from(&mut utf32_be),
        YamlErrorKind::UnexpectedBom,
        "UTF-32 BE BOM を UnexpectedBom で拒否",
    );

    // UnknownTagPolicy::Preserve / Reject
    let tagged_in = "ref: !Ref MyResource\n";
    h.check(
        Yaml::parse(tagged_in).is_ok_and(|v| {
            v.get("ref")
                .and_then(YamlValue::as_tagged)
                .is_some_and(|t| t.tag == "!Ref" && t.value.as_str() == Some("MyResource"))
        }),
        "UnknownTagPolicy::Preserve (既定): カスタムタグを安全に保持",
    );
    let tag_rej = YamlParseOptions::new().with_unknown_tag_policy(UnknownTagPolicy::Reject);
    h.check_err_kind(
        &Yaml::parse_with_options(tagged_in, &tag_rej),
        YamlErrorKind::UnknownTag,
        "UnknownTagPolicy::Reject: 未知カスタムタグを UnknownTag で拒否",
    );

    // 不正・重複ディレクティブ拒否
    h.check_err_kind(
        &Yaml::parse("%YAML 2.0\n---\na: 1\n"),
        YamlErrorKind::InvalidDirective,
        "%YAML 2.0 (メジャー != 1) を InvalidDirective で拒否",
    );
    h.check_err_kind(
        &Yaml::parse("%YAML 1.2\n%YAML 1.2\n---\na: 1\n"),
        YamlErrorKind::InvalidDirective,
        "同一文書内重複 %YAML を InvalidDirective で拒否",
    );

    // 256 階層超 Flow ネストでもスタックオーバーフローしないこと
    let mut ultra_deep = String::new();
    for _ in 0..200 {
        ultra_deep.push('[');
    }
    ultra_deep.push('1');
    for _ in 0..200 {
        ultra_deep.push(']');
    }
    h.check_err_kind(
        &Yaml::parse(&ultra_deep),
        YamlErrorKind::QuotaExceeded,
        "200 階層 Flow 入れ子を既定 max_depth=128 で安全遮断",
    );

    // `read_from` でのストリーム長制限事前遮断
    let mut big_stream = Cursor::new(Vec::<u8>::from("a: 12345678901234567890\n"));
    h.check_err_kind(
        &Yaml::read_from_with_options(&mut big_stream, &q_bytes),
        YamlErrorKind::QuotaExceeded,
        "read_from: ストリーム読み込み中の max_input_bytes 事前遮断",
    );
}
