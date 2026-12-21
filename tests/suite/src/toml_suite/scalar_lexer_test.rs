use alloc::format;
use alloc::string::{String, ToString};
use dotrs::System::Text::Toml::*;

use super::TestHarness;

pub(crate) fn run(h: &mut TestHarness) {
    test_strings_and_escapes(h);
    test_multiline_quotes_and_continuation(h);
    test_control_chars_and_bare_cr(h);
    test_integers_and_floats(h);
    test_structural_eq_and_float_roundtrip(h);
    test_bom_policies(h);
    test_v1_0_vs_v1_1(h);
}

fn test_strings_and_escapes(h: &mut TestHarness) {
    let input = concat!(
        "basic = \"hello\\b\\t\\n\\f\\r\\\"\\\\\\u3042\\U0001F600\"\n",
        "lit = 'C:\\dev\\dotrs\\no_escape\\t'\n",
        "empty_b = \"\"\n",
        "empty_l = ''\n",
    );
    let ok = match parse(input) {
        Ok(tbl) => {
            tbl.get("basic").and_then(TomlValue::as_str)
                == Some("hello\u{0008}\t\n\u{000C}\r\"\\あ\u{1F600}")
                && tbl.get("lit").and_then(TomlValue::as_str)
                    == Some("C:\\dev\\dotrs\\no_escape\\t")
                && tbl.get("empty_b").and_then(TomlValue::as_str) == Some("")
                && tbl.get("empty_l").and_then(TomlValue::as_str) == Some("")
        }
        Err(_) => false,
    };
    h.check(
        ok,
        "文字列 4 種基盤と基本エスケープ全種・Unicode エスケープ",
    );

    // TOML では \/ は不正エスケープ
    h.check_err_kind(
        &parse("bad = \"a\\/b\"\n"),
        TomlErrorKind::InvalidEscape,
        "基本文字列の \\/ は不正エスケープとして拒否",
    );
    h.check_err_kind(
        &parse_with("bad = \"a\\/b\"\n", &ParseOptions::v1_1()),
        TomlErrorKind::InvalidEscape,
        "v1.1 でも \\/ は不正エスケープとして拒否",
    );

    // サロゲートおよび > 0x10FFFF 拒否
    h.check_err_kind(
        &parse("s = \"\\uD800\"\n"),
        TomlErrorKind::InvalidEscape,
        "Unicode サロゲート \\uD800 拒否",
    );
    h.check_err_kind(
        &parse("s = \"\\uDFFF\"\n"),
        TomlErrorKind::InvalidEscape,
        "Unicode サロゲート \\uDFFF 拒否",
    );
    h.check_err_kind(
        &parse("s = \"\\U00110000\"\n"),
        TomlErrorKind::InvalidEscape,
        "Unicode 上限超過 \\U00110000 拒否",
    );
    h.check_err(
        &parse("s = \"line1\nline2\"\n"),
        "単一行基本文字列内の改行拒否",
    );
    h.check_err(&parse("s = 'line1\nline2'\n"), "単一行生文字列内の改行拒否");
}

fn test_multiline_quotes_and_continuation(h: &mut TestHarness) {
    let input = concat!(
        "ml_lf = \"\"\"\nline1\nline2\"\"\"\n",
        "ml_crlf = \"\"\"\r\nlineA\r\nlineB\"\"\"\n",
        "ml_raw_lf = '''\nC:\\raw\\path'''\n",
        "q0 = \"\"\"\"\"\"\n",
        "q1 = \"\"\"\"\"\"\"\n",
        r#"q2 = """""""""#,
        "\n",
        "q_wrap = \"\"\"\"Hello\"\"\"\"\n",
        "lq0 = ''''''\n",
        "lq1 = '''''''\n",
        "lq2 = ''''''''\n",
        "cont = \"\"\"\n",
        "The quick brown \\\n",
        "   \t\n",
        "  fox jumps.\"\"\"\n",
        "cont_ws = \"\"\"alpha \\   \t \r\n  \t beta\"\"\"\n",
    );
    let ok = match parse(input) {
        Ok(t) => {
            t.get("ml_lf").and_then(TomlValue::as_str) == Some("line1\nline2")
                && t.get("ml_crlf").and_then(TomlValue::as_str) == Some("lineA\nlineB")
                && t.get("ml_raw_lf").and_then(TomlValue::as_str) == Some("C:\\raw\\path")
                && t.get("q0").and_then(TomlValue::as_str) == Some("")
                && t.get("q1").and_then(TomlValue::as_str) == Some("\"")
                && t.get("q2").and_then(TomlValue::as_str) == Some("\"\"")
                && t.get("q_wrap").and_then(TomlValue::as_str) == Some("\"Hello\"")
                && t.get("lq0").and_then(TomlValue::as_str) == Some("")
                && t.get("lq1").and_then(TomlValue::as_str) == Some("'")
                && t.get("lq2").and_then(TomlValue::as_str) == Some("''")
                && t.get("cont").and_then(TomlValue::as_str) == Some("The quick brown fox jumps.")
                && t.get("cont_ws").and_then(TomlValue::as_str) == Some("alpha beta")
        }
        Err(_) => false,
    };
    h.check(
        ok,
        "複数行文字列の先頭改行除去・末尾連続クォート 3〜5 個・行継続バックスラッシュ",
    );

    // 6 連続クォート異常系
    h.check_err(
        &parse("bad = \"\"\"\"\"\"\"\"\"\"\"\"\n"),
        "複数行基本文字列の 6 連続クォート拒否",
    );
    h.check_err(
        &parse("bad = '''''\n"),
        "複数行生文字列の未閉じ 5 クォート拒否",
    );

    // 行継続 \ の後ろに非空白・コメントがある場合は拒否
    h.check_err_kind(
        &parse("bad = \"\"\"a \\ # comment\nb\"\"\"\n"),
        TomlErrorKind::InvalidEscape,
        "行継続バックスラッシュ後のコメント拒否",
    );
    h.check_err_kind(
        &parse("bad = \"\"\"a \\ x\nb\"\"\"\n"),
        TomlErrorKind::InvalidEscape,
        "行継続バックスラッシュ後の非空白文字拒否",
    );
}

fn test_control_chars_and_bare_cr(h: &mut TestHarness) {
    let bad_basic = "k = \"a\u{0000}b\"\n";
    let bad_basic_del = "k = \"a\u{007F}b\"\n";
    let bad_lit_ctrl = "k = 'a\u{0007}b'\n";
    let bad_ml_lit_ctrl = "k = '''a\u{001F}b'''\n";
    let bad_comment_ctrl = "# bad\u{000B}comment\nk = 1\n";
    let bad_comment_cr = "# bad\rcomment\nk = 1\n";
    let bad_line_cr = "k = 1\r";
    let bad_ml_cr = "k = \"\"\"a\rb\"\"\"\n";
    let bad_lit_cr = "k = '''a\rb'''\n";

    let all_rejected = [
        bad_basic,
        bad_basic_del,
        bad_lit_ctrl,
        bad_ml_lit_ctrl,
        bad_comment_ctrl,
        bad_comment_cr,
        bad_line_cr,
        bad_ml_cr,
        bad_lit_cr,
    ]
    .iter()
    .all(|s| {
        matches!(
            parse(s),
            Err(e) if e.kind() == TomlErrorKind::InvalidControlChar
        )
    });
    h.check(
        all_rejected,
        "禁止制御文字 (NUL/BEL/VT/US/DEL) と単独 CR の全箇所遮断",
    );
}

fn test_integers_and_floats(h: &mut TestHarness) {
    let input = format!(
        "imin = {}\nimax = {}\npzero = +0\nnzero = -0\nhex = 0xDE_AD_BE_EF\noct = 0o7_5_5\nbin = 0b1101_0010\n",
        i64::MIN,
        i64::MAX
    );
    let int_ok = match parse(&input) {
        Ok(t) => {
            t.get("imin").and_then(TomlValue::as_integer) == Some(i64::MIN)
                && t.get("imax").and_then(TomlValue::as_integer) == Some(i64::MAX)
                && t.get("pzero").and_then(TomlValue::as_integer) == Some(0)
                && t.get("nzero").and_then(TomlValue::as_integer) == Some(0)
                && t.get("hex").and_then(TomlValue::as_integer) == Some(0xDEAD_BEEF)
                && t.get("oct").and_then(TomlValue::as_integer) == Some(0o755)
                && t.get("bin").and_then(TomlValue::as_integer) == Some(0b1101_0010)
        }
        Err(_) => false,
    };
    h.check(
        int_ok,
        "整数 i64::MIN/MAX・+0/-0・0x/0o/0b・正常アンダースコア",
    );

    // オーバーフローと不正整数
    let bad_ints = [
        "a = 9223372036854775808\n",
        "a = -9223372036854775809\n",
        "a = 01\n",
        "a = -01\n",
        "a = +01\n",
        "a = 0_0\n",
        "a = _1\n",
        "a = 1_\n",
        "a = 1__0\n",
        "a = 0x_1\n",
        "a = 0x1_\n",
        "a = +0x1\n",
        "a = -0x1\n",
        "a = 0X1\n",
        "a = 0O7\n",
        "a = 0B1\n",
        "a = 0x8000000000000000\n",
    ];
    let bad_int_ok = bad_ints.iter().all(|s| parse(s).is_err());
    h.check(
        bad_int_ok,
        "整数オーバーフロー・先頭ゼロ・不正アンダースコア・符号付き/大文字基数拒否",
    );

    let float_in = "f1 = 1.0\nf2 = 0.0\nf3 = -0.0\nf4 = 1e+02\npinf = +inf\nninf = -inf\ninf0 = inf\nn1 = nan\nn2 = +nan\nn3 = -nan\n";
    let float_ok = match parse(float_in) {
        Ok(t) => {
            t.get("f1").and_then(TomlValue::as_float) == Some(1.0)
                && t.get("f2").and_then(TomlValue::as_float) == Some(0.0)
                && t.get("f3")
                    .and_then(TomlValue::as_float)
                    .is_some_and(|v| v == 0.0 && v.is_sign_negative())
                && t.get("f4").and_then(TomlValue::as_float) == Some(100.0)
                && t.get("pinf").and_then(TomlValue::as_float) == Some(f64::INFINITY)
                && t.get("ninf").and_then(TomlValue::as_float) == Some(f64::NEG_INFINITY)
                && t.get("inf0").and_then(TomlValue::as_float) == Some(f64::INFINITY)
                && t.get("n1")
                    .and_then(TomlValue::as_float)
                    .is_some_and(f64::is_nan)
                && t.get("n2")
                    .and_then(TomlValue::as_float)
                    .is_some_and(f64::is_nan)
                && t.get("n3")
                    .and_then(TomlValue::as_float)
                    .is_some_and(f64::is_nan)
        }
        Err(_) => false,
    };
    h.check(float_ok, "浮動小数点・-0.0・指数先頭ゼロ・inf/nan 全表記");

    let bad_floats = [
        "a = .5\n",
        "a = 5.\n",
        "a = 00.5\n",
        "a = 1_.0\n",
        "a = 1._0\n",
        "a = 1e_2\n",
        "a = INF\n",
        "a = NaN\n",
    ];
    let bad_float_ok = bad_floats.iter().all(|s| parse(s).is_err());
    h.check(
        bad_float_ok,
        "不正浮動小数点 (.5 / 5. / 00.5 / アンダースコア位置 / 大文字特殊値) 拒否",
    );
}

fn test_structural_eq_and_float_roundtrip(h: &mut TestHarness) {
    let v_nan_a = TomlValue::Float(f64::NAN);
    let v_nan_b = TomlValue::Float(-f64::NAN);
    let v_int = TomlValue::Integer(1);
    let v_flt = TomlValue::Float(1.0);
    h.check(
        v_nan_a.structural_eq(&v_nan_b) && !v_int.structural_eq(&v_flt),
        "structural_eq (NaN 同士は true、Integer(1) と Float(1.0) は false)",
    );

    let mut tbl = TomlTable::new();
    tbl.insert("whole_float", 1.0f64);
    tbl.insert("neg_zero", -0.0f64);
    tbl.insert("nan_val", f64::NAN);
    let roundtrip_ok = to_string(&tbl)
        .and_then(|s| {
            let reparsed = parse(&s)?;
            Ok(reparsed.structural_eq(&tbl)
                && s.contains("whole_float = 1.0")
                && s.contains("neg_zero = -0.0")
                && s.contains("nan_val = nan"))
        })
        .unwrap_or(false);
    h.check(roundtrip_ok, "1.0 / -0.0 / nan のシリアライズ型維持往復");
}

fn test_bom_policies(h: &mut TestHarness) {
    let with_bom = "\u{FEFF}a = 1\n";
    let skip_ok = TomlDocument::parse(with_bom)
        .map(|doc| {
            doc.had_bom()
                && doc.to_toml_string() == "a = 1\n"
                && doc.get_path("a") == Some(TomlValue::Integer(1))
        })
        .unwrap_or(false);
    h.check(skip_ok, "BomPolicy::Skip 既定動作と had_bom() 検知");

    let reject_err = parse_with(
        with_bom,
        &ParseOptions::default().with_bom_policy(BomPolicy::Reject),
    );
    let reject_ok = match reject_err {
        Err(e) => {
            e.kind() == TomlErrorKind::UnexpectedBom
                && e.line() == Some(1)
                && e.column() == Some(1)
                && e.byte_offset() == Some(0)
        }
        Ok(_) => false,
    };
    h.check(
        reject_ok,
        "BomPolicy::Reject の行 1・列 1 UnexpectedBom 拒否",
    );

    h.check_err(
        &parse("a = 1\n\u{FEFF}b = 2\n"),
        "ファイル途中の BOM は不正文字として拒否",
    );
}

fn test_v1_0_vs_v1_1(h: &mut TestHarness) {
    let v1_0 = ParseOptions::default();
    let v1_1 = ParseOptions::v1_1();

    let case_inline_nl = "t = {\n  a = 1,\n  b = 2\n}\n";
    let case_inline_comma = "t = { a = 1, }\n";
    let case_esc_e = "s = \"\\e[31m\"\n";
    let case_esc_x = "s = \"\\x41\\x7a\"\n";
    let case_no_sec = "tm = 14:15\ndt = 2026-12-21T14:15Z\n";

    // v1.0 はすべて厳格拒否
    let v1_0_rejects = parse_with(case_inline_nl, &v1_0).is_err()
        && parse_with(case_inline_comma, &v1_0).is_err()
        && parse_with(case_esc_e, &v1_0).is_err()
        && parse_with(case_esc_x, &v1_0).is_err()
        && parse_with("tm = 14:15\n", &v1_0).is_err()
        && parse_with("dt = 2026-12-21T14:15Z\n", &v1_0).is_err();
    h.check(
        v1_0_rejects,
        "TOML v1.0 厳格モードで v1.1 の 4 拡張をすべて拒否",
    );

    // v1.1 はすべて許可
    let inline_ok = parse_with(case_inline_nl, &v1_1)
        .map(|t| t.get_path("t.b") == Some(&TomlValue::Integer(2)))
        .unwrap_or(false)
        && parse_with(case_inline_comma, &v1_1)
            .map(|t| t.get_path("t.a") == Some(&TomlValue::Integer(1)))
            .unwrap_or(false);
    let esc_ok = parse_with(case_esc_e, &v1_1)
        .map(|t| t.get("s").and_then(TomlValue::as_str) == Some("\u{001B}[31m"))
        .unwrap_or(false)
        && parse_with(case_esc_x, &v1_1)
            .map(|t| t.get("s").and_then(TomlValue::as_str) == Some("Az"))
            .unwrap_or(false);
    let nosec_ok = parse_with(case_no_sec, &v1_1)
        .map(|t| {
            t.get("tm")
                .and_then(TomlValue::as_datetime)
                .map(ToString::to_string)
                == Some(String::from("14:15:00"))
                && t.get("dt")
                    .and_then(TomlValue::as_datetime)
                    .map(ToString::to_string)
                    == Some(String::from("2026-12-21T14:15:00Z"))
        })
        .unwrap_or(false);
    h.check(
        inline_ok && esc_ok && nosec_ok,
        "TOML v1.1 モードで 4 拡張（複数行/末尾カンマ・\\e・\\xHH・秒省略）をすべて許可",
    );
}
