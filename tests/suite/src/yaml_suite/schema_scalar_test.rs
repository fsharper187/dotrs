use dotrs::System::Text::Yaml;
use dotrs::System::Text::Yaml::*;

use super::TestHarness;

pub(crate) fn run(h: &mut TestHarness) {
    // Core Schema: ノルウェー問題完全防止（YAML 1.1 の誤解釈をすべて String として保護）
    let norway_input = "\
country_upper: NO
country_lower: no
country_cap: No
ans_y: y
ans_Y: Y
ans_n: n
ans_N: N
ans_yes: yes
ans_Yes: Yes
ans_YES: YES
flag_on: on
flag_On: On
flag_ON: ON
flag_off: off
flag_Off: Off
flag_OFF: OFF
postal: 0123
sexag: 10:30
ratio: 80:80
";
    let parsed = Yaml::parse(norway_input);
    let ok = match &parsed {
        Ok(v) => {
            v.get_path_str("country_upper") == Some("NO")
                && v.get_path_str("country_lower") == Some("no")
                && v.get_path_str("country_cap") == Some("No")
                && v.get_path_str("ans_y") == Some("y")
                && v.get_path_str("ans_Y") == Some("Y")
                && v.get_path_str("ans_n") == Some("n")
                && v.get_path_str("ans_N") == Some("N")
                && v.get_path_str("ans_yes") == Some("yes")
                && v.get_path_str("ans_Yes") == Some("Yes")
                && v.get_path_str("ans_YES") == Some("YES")
                && v.get_path_str("flag_on") == Some("on")
                && v.get_path_str("flag_On") == Some("On")
                && v.get_path_str("flag_ON") == Some("ON")
                && v.get_path_str("flag_off") == Some("off")
                && v.get_path_str("flag_Off") == Some("Off")
                && v.get_path_str("flag_OFF") == Some("OFF")
                && v.get_path_str("postal") == Some("0123")
                && v.get_path_str("sexag") == Some("10:30")
                && v.get_path_str("ratio") == Some("80:80")
        }
        Err(_) => false,
    };
    h.check(
        ok,
        "Core Schema: ノルウェー問題・先頭ゼロ・60進数風がすべて String",
    );

    // Core Schema: Null 4 種と空スカラー
    let nulls = Yaml::parse("a: null\nb: Null\nc: NULL\nd: ~\ne:\n");
    h.check(
        nulls.is_ok_and(|v| {
            v.get("a").is_some_and(YamlValue::is_null)
                && v.get("b").is_some_and(YamlValue::is_null)
                && v.get("c").is_some_and(YamlValue::is_null)
                && v.get("d").is_some_and(YamlValue::is_null)
                && v.get("e").is_some_and(YamlValue::is_null)
        }),
        "Core Schema: null / Null / NULL / ~ / 空値が Null",
    );

    // Core Schema: Boolean 6 種厳格
    let bools = Yaml::parse("a: true\nb: True\nc: TRUE\nd: false\ne: False\nf: FALSE\n");
    h.check(
        bools.is_ok_and(|v| {
            v.get_path_bool("a") == Some(true)
                && v.get_path_bool("b") == Some(true)
                && v.get_path_bool("c") == Some(true)
                && v.get_path_bool("d") == Some(false)
                && v.get_path_bool("e") == Some(false)
                && v.get_path_bool("f") == Some(false)
        }),
        "Core Schema: true/True/TRUE/false/False/FALSE 真偽値判定",
    );

    // 整数 10/8/16 進 & i64 / u64 境界
    let ints = Yaml::parse(
        "dec: -42\nplus: +12\noct: 0o755\nhex: 0x1A\ni64_min: -9223372036854775808\ni64_max: 9223372036854775807\nu64_max: 0xFFFFFFFFFFFFFFFF\nu64_dec: 18446744073709551615\n",
    );
    h.check(
        ints.is_ok_and(|v| {
            v.get_path_i64("dec") == Some(-42)
                && v.get_path_i64("plus") == Some(12)
                && v.get_path_i64("oct") == Some(0o755)
                && v.get_path_i64("hex") == Some(0x1A)
                && v.get_path_i64("i64_min") == Some(i64::MIN)
                && v.get_path_i64("i64_max") == Some(i64::MAX)
                && v.get("u64_max").is_some_and(YamlValue::is_u64)
                && v.get_path_u64("u64_max") == Some(u64::MAX)
                && v.get_path_i64("u64_max").is_none()
                && v.get_path_u64("u64_dec") == Some(u64::MAX)
        }),
        "整数 10/8/16 進と i64/u64 境界値 (0xFFFFFFFFFFFFFFFF)",
    );

    h.check_err_kind(
        &Yaml::parse("x: 18446744073709551616\n"),
        YamlErrorKind::NumberOutOfRange,
        "u64::MAX + 1 は NumberOutOfRange で拒否",
    );
    h.check_err_kind(
        &Yaml::parse("x: -9223372036854775809\n"),
        YamlErrorKind::NumberOutOfRange,
        "i64::MIN - 1 は NumberOutOfRange で拒否",
    );
    h.check_err_kind(
        &Yaml::parse("x: 0x10000000000000000\n"),
        YamlErrorKind::NumberOutOfRange,
        "16 進 u64 桁溢れは NumberOutOfRange で拒否",
    );

    // 浮動小数点と特殊値 (.inf / -.inf / .nan + structural_eq)
    let flt = Yaml::parse("a: 3.14\nb: .5\nc: 1e3\nd: .inf\ne: -.INF\nf: .NaN\n");
    let flt2 = Yaml::parse("a: 3.14\nb: 0.5\nc: 1000.0\nd: +.Inf\ne: -.inf\nf: .nan\n");
    h.check(
        match (&flt, &flt2) {
            (Ok(x), Ok(y)) => {
                x.get_path_f64("d")
                    .is_some_and(|n| n.is_infinite() && n > 0.0)
                    && x.get_path_f64("e")
                        .is_some_and(|n| n.is_infinite() && n < 0.0)
                    && x.get_path_f64("f").is_some_and(f64::is_nan)
                    && x.structural_eq(y)
            }
            _ => false,
        },
        "浮動小数点と .inf / -.inf / .nan の structural_eq 一致",
    );

    // JSON Schema: 未クォート文字列拒否
    let json_opts = YamlParseOptions::new().with_schema(YamlSchema::Json);
    h.check(
        Yaml::parse_with_options("{\"a\": 1, \"b\": true, \"c\": null}", &json_opts).is_ok(),
        "Json Schema: 合法 JSON 入力を受理",
    );
    h.check_err_kind(
        &Yaml::parse_with_options("a: hello\n", &json_opts),
        YamlErrorKind::SyntaxError,
        "Json Schema: 未クォート任意文字列を拒否",
    );
    h.check_err_kind(
        &Yaml::parse_with_options("a: ~", &json_opts),
        YamlErrorKind::SyntaxError,
        "Json Schema: '~' を拒否",
    );

    // Failsafe Schema: 全スカラーを String として扱う
    let fs_opts = YamlParseOptions::new().with_schema(YamlSchema::Failsafe);
    h.check(
        Yaml::parse_with_options("n: 42\nb: true\nz: null\n", &fs_opts).is_ok_and(|v| {
            v.get_path_str("n") == Some("42")
                && v.get_path_str("b") == Some("true")
                && v.get_path_str("z") == Some("null")
        }),
        "Failsafe Schema: 未タグスカラーがすべて String",
    );

    // Single Quoted: '' エスケープ・複数行折返し
    h.check(
        Yaml::parse("s: 'it''s a\n  test\n\n  para'\n")
            .is_ok_and(|v| v.get_path_str("s") == Some("it's a test\npara")),
        "シングルクォート: '' エスケープと複数行折返し",
    );

    // Double Quoted: YAML 1.2.2 全エスケープ
    let dq = Yaml::parse(
        "s: \"\\0\\a\\b\\t\\n\\v\\f\\r\\e\\ \\\"\\/\\\\\\N\\_\\L\\P\\x41\\u3042\\U0001F600\"\n",
    );
    let expected = "\0\u{0007}\u{0008}\t\n\u{000B}\u{000C}\r\u{001B} \"/\\\u{0085}\u{00A0}\u{2028}\u{2029}Aあ😀";
    h.check(
        dq.is_ok_and(|v| v.get_path_str("s") == Some(expected)),
        "ダブルクォート: YAML 1.2.2 全エスケープ展開一致",
    );

    // Double Quoted: 行末 '\' 改行継続
    h.check(
        Yaml::parse("s: \"foo\\\n    bar\"\n").is_ok_and(|v| v.get_path_str("s") == Some("foobar")),
        "ダブルクォート: 行末 '\\' 改行継続",
    );

    // Double Quoted: サロゲート拒否
    h.check_err_kind(
        &Yaml::parse("s: \"\\uD800\"\n"),
        YamlErrorKind::InvalidEscape,
        "ダブルクォート: 上位サロゲート \\uD800 拒否",
    );
    h.check_err_kind(
        &Yaml::parse("s: \"\\uDFFF\"\n"),
        YamlErrorKind::InvalidEscape,
        "ダブルクォート: 下位サロゲート \\uDFFF 拒否",
    );
    h.check_err_kind(
        &Yaml::parse("s: \"\\U00110000\"\n"),
        YamlErrorKind::InvalidEscape,
        "ダブルクォート: 範囲外 \\U00110000 拒否",
    );

    // ブロックスカラー Literal '|' × Chomping 3 種 (Clip / Strip / Keep)
    h.check(
        Yaml::parse("clip: |\n  a\n  b\n\n")
            .is_ok_and(|v| v.get_path_str("clip") == Some("a\nb\n")),
        "Literal '|' Clip: 末尾単一改行を保持",
    );
    h.check(
        Yaml::parse("strip: |-\n  a\n  b\n\n")
            .is_ok_and(|v| v.get_path_str("strip") == Some("a\nb")),
        "Literal '|-' Strip: 末尾改行を全除去",
    );
    h.check(
        Yaml::parse("keep: |+\n  a\n  b\n\n")
            .is_ok_and(|v| v.get_path_str("keep") == Some("a\nb\n\n")),
        "Literal '|+' Keep: 末尾複数改行を全保持",
    );

    // ブロックスカラー Folded '>' × Chomping 3 種 + 詳細インデント改行保持
    h.check(
        Yaml::parse("f: >\n  line1\n  line2\n\n  para2\n")
            .is_ok_and(|v| v.get_path_str("f") == Some("line1 line2\npara2\n")),
        "Folded '>' Clip: 通常行折返しと空行保持",
    );
    h.check(
        Yaml::parse("f: >-\n  head\n    indented1\n    indented2\n  tail\n")
            .is_ok_and(|v| v.get_path_str("f") == Some("head\n  indented1\n  indented2\ntail")),
        "Folded '>-' Strip: 詳細インデント行の改行保持",
    );
    h.check(
        Yaml::parse("f: >+\n  one\n  two\n\n")
            .is_ok_and(|v| v.get_path_str("f") == Some("one two\n\n")),
        "Folded '>+' Keep: 末尾複数改行保持",
    );

    // 明示インデント指定 1..=9 (順序自由: |2- / |-2)
    h.check(
        Yaml::parse("a: |2-\n    lead2\n  base\nnext: 1\n").is_ok_and(|v| {
            v.get_path_str("a") == Some("  lead2\nbase") && v.get_path_i64("next") == Some(1)
        }),
        "ブロックスカラー: 明示インデント |2- で先頭空白保持",
    );
    h.check(
        Yaml::parse("a: |-2\n    lead2\n  base\n")
            .is_ok_and(|v| v.get_path_str("a") == Some("  lead2\nbase")),
        "ブロックスカラー: 明示インデント |-2 順不同ヘッダ対応",
    );
    h.check_err_kind(
        &Yaml::parse("a: |0\n  x\n"),
        YamlErrorKind::InvalidIndentation,
        "ブロックスカラー: インデント 0 は拒否",
    );

    // Core Schema: 裸の日付文字列は String のまま
    h.check(
        Yaml::parse("d: 2026-12-21\n").is_ok_and(|v| v.get_path_str("d") == Some("2026-12-21")),
        "Core Schema: 裸の日付 2026-12-21 は String として保持",
    );
    // クォート付き数値・真偽値・Null は常に String
    h.check(
        Yaml::parse("a: \"true\"\nb: '123'\nc: \"null\"\n").is_ok_and(|v| {
            v.get_path_str("a") == Some("true")
                && v.get_path_str("b") == Some("123")
                && v.get_path_str("c") == Some("null")
        }),
        "クォート付きリテラルはスキーマを問わず String",
    );
}
