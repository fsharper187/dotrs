use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use dotrs::System::Text::RegularExpressions as FacadeRegex;
use dotrs::System::Threading::spawn_thread;
use dotrs_core::System::Console;
use dotrs_core::System::Text::RegularExpressions::{
    Regex, RegexErrorKind, RegexOptions, ValueMatch,
};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

fn check_err(pattern: &str, options: RegexOptions, expected: RegexErrorKind) -> bool {
    match Regex::create_with_options(pattern, options) {
        Err(err) => err.kind() == expected && !err.message().is_empty(),
        Ok(_) => false,
    }
}

fn test_options_and_types() {
    let mut opts = RegexOptions::IGNORE_CASE | RegexOptions::MULTILINE;
    opts |= RegexOptions::SINGLELINE;
    let masked = opts & (RegexOptions::IGNORE_CASE | RegexOptions::EXPLICIT_CAPTURE);
    let removed = opts.without(RegexOptions::MULTILINE);

    let vm = ValueMatch {
        index: 3,
        length: 4,
        text: "rust",
    };
    let facade_ok = FacadeRegex::Regex::create("abc").is_ok();
    let _phantom_types: Option<(
        FacadeRegex::Group<'_>,
        FacadeRegex::RegexError,
        FacadeRegex::RegexMatch<'_>,
        FacadeRegex::RegexMatches<'_, '_>,
        FacadeRegex::ValueMatches<'_, '_>,
    )> = None;
    let _ = (
        FacadeRegex::RegexErrorKind::InvalidEscape,
        FacadeRegex::RegexOptions::NONE,
        FacadeRegex::ValueMatch {
            index: 0,
            length: 0,
            text: "",
        },
    );

    check(
        RegexOptions::NONE.is_empty()
            && opts.contains(RegexOptions::IGNORE_CASE | RegexOptions::SINGLELINE)
            && !opts.contains(RegexOptions::EXPLICIT_CAPTURE)
            && masked == RegexOptions::IGNORE_CASE
            && removed == RegexOptions::IGNORE_CASE.union(RegexOptions::SINGLELINE)
            && vm.as_str() == "rust"
            && vm.start() == 3
            && vm.end() == 7
            && vm.len() == 4
            && !vm.is_empty()
            && facade_ok,
        "RegexOptions ビット演算・ValueMatch・ファサード公開",
    );
}

fn test_escape_and_unescape() {
    let meta = "\\ * + ? | { [ ( ) ^ $ . # \t\n\r\x0c 日本語";
    let escaped = Regex::escape(meta);
    let roundtrip = Regex::unescape(&escaped);

    let escapes_ok = Regex::unescape("\\n\\r\\t\\0\\a\\f\\v\\e\\x41\\u3042\\u{1F600}\\*")
        .as_deref()
        == Ok("\n\r\t\0\x07\x0c\x0b\x1bAあ😀*");

    let err_eof = Regex::unescape("abc\\");
    let err_unknown = Regex::unescape("\\q");
    let err_hex_short = Regex::unescape("\\x4");
    let err_hex_bad = Regex::unescape("\\x1G");
    let err_u_surrogate = Regex::unescape("\\uD800");
    let err_u_empty = Regex::unescape("\\u{}");
    let err_u_range = Regex::unescape("\\u{110000}");
    let err_u_long = Regex::unescape("\\u{0001234}");
    let err_u_unclosed = Regex::unescape("\\u{41");

    let display_ok = match &err_hex_bad {
        Err(e) => {
            let s = format!("{e}");
            e.kind() == RegexErrorKind::InvalidHexEscape
                && e.offset() == 0
                && s.contains("正規表現エラー (位置 0):")
        }
        Ok(_) => false,
    };

    check(
        escaped
            == "\\\\\\ \\*\\ \\+\\ \\?\\ \\|\\ \\{\\ \\[\\ \\(\\ \\)\\ \\^\\ \\$\\ \\.\\ \\#\\ \\t\\n\\r\\f\\ 日本語"
            && roundtrip.as_deref() == Ok(meta)
            && escapes_ok
            && err_eof.as_ref().err().map(|e| e.kind()) == Some(RegexErrorKind::InvalidEscape)
            && err_unknown.as_ref().err().map(|e| e.kind()) == Some(RegexErrorKind::InvalidEscape)
            && err_hex_short.as_ref().err().map(|e| e.kind())
                == Some(RegexErrorKind::InvalidHexEscape)
            && err_u_surrogate.as_ref().err().map(|e| e.kind())
                == Some(RegexErrorKind::InvalidHexEscape)
            && err_u_empty.as_ref().err().map(|e| e.kind())
                == Some(RegexErrorKind::InvalidHexEscape)
            && err_u_range.as_ref().err().map(|e| e.kind())
                == Some(RegexErrorKind::InvalidHexEscape)
            && err_u_long.as_ref().err().map(|e| e.kind())
                == Some(RegexErrorKind::InvalidHexEscape)
            && err_u_unclosed.as_ref().err().map(|e| e.kind())
                == Some(RegexErrorKind::InvalidHexEscape)
            && display_ok,
        "Regex::escape / unescape (メタ文字・Unicode・エラー詳細)",
    );
}

fn test_syntax_and_options() {
    let jp_ok = Regex::create("[あ-ん]+").is_ok()
        && Regex::create("[ア-ンー]+").is_ok()
        && Regex::create("[一-龠]+").is_ok()
        && Regex::create("[]a][^]a][-a][a-][\\s\\S]").is_ok();

    let named = Regex::create("(?<year>\\d{4})-(?<month>\\d{2})-(\\d{2})");
    let named_ok = match named {
        Ok(ref re) => {
            re.pattern() == "(?<year>\\d{4})-(?<month>\\d{2})-(\\d{2})"
                && re.options() == RegexOptions::NONE
                && re.group_names() == ["0", "year", "month", "3"]
                && re.group_index("0") == Some(0)
                && re.group_index("year") == Some(1)
                && re.group_index("month") == Some(2)
                && re.group_index("3") == Some(3)
                && re.group_index("missing").is_none()
        }
        Err(_) => false,
    };

    let explicit = Regex::create_with_options(
        "(abc)(?<tag>[a-z]+)(?:def)((?-n)(xyz))",
        RegexOptions::EXPLICIT_CAPTURE,
    );
    let explicit_ok = match explicit {
        Ok(ref re) => {
            re.group_names() == ["0", "tag", "2"]
                && re.group_index("tag") == Some(1)
                && re.group_index("2") == Some(2)
        }
        Err(_) => false,
    };

    let inline_n = Regex::create("(?n)(skip)(?<keep>ok)");
    let inline_n_ok = match inline_n {
        Ok(ref re) => re.group_names() == ["0", "keep"],
        Err(_) => false,
    };

    let ws_pattern = r"
        (?<id> [ #a-z]{2,} ) # 文字クラス内の空白と#は保持
        -
        \d{4} # 末尾コメント
    ";
    let ws_re = Regex::create_with_options(ws_pattern, RegexOptions::IGNORE_PATTERN_WHITESPACE);
    let ws_ok = match ws_re {
        Ok(ref re) => re.group_names() == ["0", "id"],
        Err(_) => false,
    };

    let mut depth_128 = String::new();
    for _ in 0..128 {
        depth_128.push('(');
    }
    depth_128.push('a');
    for _ in 0..128 {
        depth_128.push(')');
    }
    let depth_128_ok = Regex::create(&depth_128).is_ok();
    let quant_ok = Regex::create("").is_ok()
        && Regex::create("a||b|").is_ok()
        && Regex::create("a*b+?c??d{3}e{2,}f{2,5}?").is_ok();

    check(
        jp_ok && named_ok && explicit_ok && inline_n_ok && ws_ok && depth_128_ok && quant_ok,
        "Regex 構文受理 (日本語文字クラス・名前付きグループ・EXPLICIT_CAPTURE・xフラグ・128重括弧)",
    );
}

fn test_all_error_kinds() {
    let mut depth_140 = String::new();
    for _ in 0..140 {
        depth_140.push('(');
    }
    depth_140.push('a');
    for _ in 0..140 {
        depth_140.push(')');
    }

    let ok = check_err("(?<>a)", RegexOptions::NONE, RegexErrorKind::EmptyGroupName)
        && check_err(
            "(?<1a>x)",
            RegexOptions::NONE,
            RegexErrorKind::InvalidGroupName,
        )
        && check_err(
            "(?<a-b>x)",
            RegexOptions::NONE,
            RegexErrorKind::InvalidGroupName,
        )
        && check_err(
            "(?<abc",
            RegexOptions::NONE,
            RegexErrorKind::InvalidGroupName,
        )
        && check_err(
            "(?<a>x)(?<a>y)",
            RegexOptions::NONE,
            RegexErrorKind::DuplicateGroupName,
        )
        && check_err(
            "(abc",
            RegexOptions::NONE,
            RegexErrorKind::UnclosedParenthesis,
        )
        && check_err(
            "(?x: a # comment )",
            RegexOptions::NONE,
            RegexErrorKind::UnclosedParenthesis,
        )
        && check_err(
            "abc)",
            RegexOptions::NONE,
            RegexErrorKind::UnmatchedClosingParenthesis,
        )
        && check_err(
            "[abc",
            RegexOptions::NONE,
            RegexErrorKind::UnclosedCharClass,
        )
        && check_err("[]", RegexOptions::NONE, RegexErrorKind::UnclosedCharClass)
        && check_err("[^]", RegexOptions::NONE, RegexErrorKind::UnclosedCharClass)
        && check_err(
            "[z-a]",
            RegexOptions::NONE,
            RegexErrorKind::InvalidCharRange,
        )
        && check_err(
            "[ん-あ]",
            RegexOptions::NONE,
            RegexErrorKind::InvalidCharRange,
        )
        && check_err(
            "[\\d-z]",
            RegexOptions::NONE,
            RegexErrorKind::InvalidCharRange,
        )
        && check_err("\\q", RegexOptions::NONE, RegexErrorKind::InvalidEscape)
        && check_err("abc\\", RegexOptions::NONE, RegexErrorKind::InvalidEscape)
        && check_err("[\\q]", RegexOptions::NONE, RegexErrorKind::InvalidEscape)
        && check_err(
            "\\x1G",
            RegexOptions::NONE,
            RegexErrorKind::InvalidHexEscape,
        )
        && check_err(
            "\\uD800",
            RegexOptions::NONE,
            RegexErrorKind::InvalidHexEscape,
        )
        && check_err(
            "\\u{110000}",
            RegexOptions::NONE,
            RegexErrorKind::InvalidHexEscape,
        )
        && check_err("a**", RegexOptions::NONE, RegexErrorKind::InvalidQuantifier)
        && check_err(
            "a*??",
            RegexOptions::NONE,
            RegexErrorKind::InvalidQuantifier,
        )
        && check_err(
            "a{5,2}",
            RegexOptions::NONE,
            RegexErrorKind::InvalidQuantifier,
        )
        && check_err(
            "a{abc}",
            RegexOptions::NONE,
            RegexErrorKind::InvalidQuantifier,
        )
        && check_err(
            "*abc",
            RegexOptions::NONE,
            RegexErrorKind::QuantifierTargetMissing,
        )
        && check_err(
            "(*a)",
            RegexOptions::NONE,
            RegexErrorKind::QuantifierTargetMissing,
        )
        && check_err(
            "a|*",
            RegexOptions::NONE,
            RegexErrorKind::QuantifierTargetMissing,
        )
        && check_err(
            "^+",
            RegexOptions::NONE,
            RegexErrorKind::QuantifierTargetMissing,
        )
        && check_err(
            "(?i)*",
            RegexOptions::NONE,
            RegexErrorKind::QuantifierTargetMissing,
        )
        && check_err(
            &depth_140,
            RegexOptions::NONE,
            RegexErrorKind::NestingTooDeep,
        )
        && check_err(
            "a{999999999999}",
            RegexOptions::NONE,
            RegexErrorKind::PatternTooLarge,
        )
        && check_err(
            "\\1",
            RegexOptions::NONE,
            RegexErrorKind::UnsupportedFeature,
        )
        && check_err(
            "\\k<id>",
            RegexOptions::NONE,
            RegexErrorKind::UnsupportedFeature,
        )
        && check_err(
            "(?=a)",
            RegexOptions::NONE,
            RegexErrorKind::UnsupportedFeature,
        )
        && check_err(
            "(?!a)",
            RegexOptions::NONE,
            RegexErrorKind::UnsupportedFeature,
        )
        && check_err(
            "(?<=a)",
            RegexOptions::NONE,
            RegexErrorKind::UnsupportedFeature,
        )
        && check_err(
            "(?<!a)",
            RegexOptions::NONE,
            RegexErrorKind::UnsupportedFeature,
        )
        && check_err(
            "(?>a)",
            RegexOptions::NONE,
            RegexErrorKind::UnsupportedFeature,
        );

    check(
        ok,
        "Regex 全 14 種エラー分類 (ネスト超過140重・後方参照・先読み/後読み拒否含む)",
    );
}

fn test_nfa_limits_and_dos_guard() {
    let a_1000 = "a".repeat(1000);
    let a_999 = "a".repeat(999);
    let exact_1000 = Regex::create("^a{1000}$");
    let opt_1000 = Regex::create("^a{0,1000}$");
    let unbounded_1000 = Regex::create("^a{1000,}$");
    let zero_rep = Regex::create("^a{0}$");
    let empty_nested = Regex::create("(?:(?:){1000}){1000}");
    let empty_capture_nested = Regex::create("((?:){1000}){1000}");

    let compile_ok = exact_1000
        .as_ref()
        .is_ok_and(|r| r.is_match(&a_1000) && !r.is_match(&a_999))
        && opt_1000
            .as_ref()
            .is_ok_and(|r| r.is_match("") && r.is_match(&a_1000))
        && unbounded_1000
            .as_ref()
            .is_ok_and(|r| !r.is_match(&a_999) && r.is_match(&a_1000))
        && zero_rep
            .as_ref()
            .is_ok_and(|r| r.is_match("") && !r.is_match("a"))
        && empty_nested.as_ref().is_ok_and(|r| r.is_match("x"))
        && empty_capture_nested.as_ref().is_ok_and(|r| r.is_match("x"));

    let guard_ok = check_err(
        "a{1001}",
        RegexOptions::NONE,
        RegexErrorKind::PatternTooLarge,
    ) && check_err(
        "a{0,1001}",
        RegexOptions::NONE,
        RegexErrorKind::PatternTooLarge,
    ) && check_err(
        "a{1001,}",
        RegexOptions::NONE,
        RegexErrorKind::PatternTooLarge,
    ) && check_err(
        "(a{100}){200}",
        RegexOptions::NONE,
        RegexErrorKind::PatternTooLarge,
    ) && check_err(
        "(((a{20}){20}){50})",
        RegexOptions::NONE,
        RegexErrorKind::PatternTooLarge,
    );

    check(
        compile_ok && guard_ok,
        "NFA 量指定子上限 (a{1000}許可 / a{1001}・(a{100}){200} PatternTooLarge拒否)",
    );
}

fn test_nfa_char_classes() {
    let ascii_opt_ok = Regex::create("^\\d+$").is_ok_and(|r| r.is_match("09") && !r.is_match("0a"))
        && Regex::create("^\\w+$").is_ok_and(|r| r.is_match("aZ_9") && !r.is_match("あ"))
        && Regex::create("^\\s+$").is_ok_and(|r| r.is_match(" \t\r\n") && !r.is_match("a"));

    let neg_ok = Regex::create("^[^0-9]$").is_ok_and(|r| r.is_match("あ") && !r.is_match("5"))
        && Regex::create("^\\D$").is_ok_and(|r| r.is_match("漢") && !r.is_match("0"))
        && Regex::create("^\\W$")
            .is_ok_and(|r| r.is_match("あ") && !r.is_match("a") && !r.is_match("_"))
        && Regex::create("^\\S$").is_ok_and(|r| r.is_match("あ") && !r.is_match(" "));

    let icase_ok = Regex::create("(?i)^[a-f]+$")
        .is_ok_and(|r| r.is_match("Af") && !r.is_match("Ag") && !r.is_match("Ａ"));

    let jp_complex = Regex::create("^[あ-んア-ン一-龠0-9a-zA-Z_]+$");
    let jp_ok = jp_complex
        .as_ref()
        .is_ok_and(|r| r.is_match("あカ漢9Z_") && !r.is_match("あ!") && !r.is_match("😀"));

    check(
        ascii_opt_ok && neg_ok && icase_ok && jp_ok,
        "NFA 文字クラス実行 (ByteSet / 否定クラスUTF-8一致 / 複合Unicode範囲)",
    );
}

fn test_utf8_options_anchors_and_lazy() {
    let jp_hira = Regex::create("[あ-ん]+");
    let jp_kata = Regex::create("[ア-ンー]+");
    let jp_kanji = Regex::create("[一-龠]+");
    let jp_ok = jp_hira.as_ref().is_ok_and(|r| {
        r.match_first("123あいうXYZ")
            .is_some_and(|m| m.value() == "あいう")
    }) && jp_kata.as_ref().is_ok_and(|r| {
        r.match_first("テスト・サーバー")
            .is_some_and(|m| m.value() == "テスト")
    }) && jp_kanji.as_ref().is_ok_and(|r| {
        r.match_first("カタカナ漢字123")
            .is_some_and(|m| m.value() == "漢字")
    });

    let zero_utf8_ok = Regex::create("").is_ok_and(|r| {
        let starts: Vec<usize> = r.enumerate_matches("あいう").map(|m| m.start()).collect();
        starts == [0, 3, 6, 9]
    }) && Regex::create("a*").is_ok_and(|r| {
        let vals: Vec<&str> = r.enumerate_matches("あaい").map(|m| m.as_str()).collect();
        vals == ["", "a", "", ""]
    }) && Regex::create("aab").is_ok_and(|r| {
        r.match_first("aaab")
            .is_some_and(|m| m.index() == 1 && m.value() == "aab")
    });

    let ml_crlf = Regex::create_with_options("^.*$", RegexOptions::MULTILINE);
    let ml_crlf_ok = ml_crlf.as_ref().is_ok_and(|r| {
        let lines: Vec<&str> = r
            .enumerate_matches("one\r\ntwo\n\r\nthree")
            .map(|m| m.as_str())
            .collect();
        lines == ["one", "two", "", "three"]
    }) && Regex::create("(?m)^ERROR:").is_ok_and(|r| {
        r.match_first("xxERROR:1\nERROR:2")
            .is_some_and(|m| m.index() == 10 && m.value() == "ERROR:")
    });

    let singleline_ok = Regex::create("a.b").is_ok_and(|r| !r.is_match("a\nb"))
        && Regex::create_with_options("a.b", RegexOptions::SINGLELINE)
            .is_ok_and(|r| r.is_match("a\nb"));

    let anchors_ok = Regex::create("\\Aabc\\z")
        .is_ok_and(|r| r.is_match("abc") && !r.is_match("\nabc") && !r.is_match("abc\n"))
        && Regex::create("\\bword\\b").is_ok_and(|r| {
            r.is_match("a word!").then_some(true) == Some(true)
                && !r.is_match("sword")
                && !r.is_match("words")
                && r.is_match("日本語wordテスト")
        })
        && Regex::create("\\Bword\\B").is_ok_and(|r| r.is_match("swords") && !r.is_match("word"));

    let greedy_lazy_ok = Regex::create("a.*b")
        .is_ok_and(|r| r.match_first("axbxb").is_some_and(|m| m.value() == "axbxb"))
        && Regex::create("a.*?b")
            .is_ok_and(|r| r.match_first("axbxb").is_some_and(|m| m.value() == "axb"))
        && Regex::create("a{2,4}?")
            .is_ok_and(|r| r.match_first("aaaa").is_some_and(|m| m.value() == "aa"))
        && Regex::create("a|ab")
            .is_ok_and(|r| r.match_first("ab").is_some_and(|m| m.value() == "a"))
        && Regex::create("ab|a")
            .is_ok_and(|r| r.match_first("ab").is_some_and(|m| m.value() == "ab"));

    check(
        jp_ok && zero_utf8_ok && ml_crlf_ok && singleline_ok && anchors_ok && greedy_lazy_ok,
        "PikeVM 日本語UTF-8・ゼロ長境界・MULTILINE(CRLF/LF)・SINGLELINE・アンカー・Greedy/Lazy",
    );
}

fn test_captures_matches_and_count() {
    let re = Regex::create("(?<y>\\d{4})-(?<m>\\d{2})-(?<d>\\d{2})");
    let cap_ok = re.as_ref().is_ok_and(|r| {
        let input = "dates: 2026-12-01 and 2027-01-15";
        let first_ok = r.match_first(input).is_some_and(|m| {
            m.success()
                && m.index() == 7
                && m.length() == 10
                && m.value() == "2026-12-01"
                && m.groups().len() == 4
                && m.group(1).is_some_and(|g| g.value() == "2026")
                && m.named_group("m")
                    .is_some_and(|g| g.success() && g.name() == "m" && g.value() == "12")
                && m.named_group("d").is_some_and(|g| g.value() == "01")
                && m.named_group("none").is_none()
        });
        let all_years: Vec<&str> = r
            .matches(input)
            .filter_map(|m| m.named_group("y").map(|g| g.value()))
            .collect();
        let val_all: Vec<&str> = r.enumerate_matches(input).map(|m| m.as_str()).collect();
        first_ok
            && all_years == ["2026", "2027"]
            && val_all == ["2026-12-01", "2027-01-15"]
            && r.count(input) == 2
    });

    let opt_group_ok = Regex::create("(a)(b)?(c)").is_ok_and(|r| {
        r.match_first("ac").is_some_and(|m| {
            m.group(1).is_some_and(|g| g.success() && g.value() == "a")
                && m.group(2)
                    .is_some_and(|g| !g.success() && g.value().is_empty())
                && m.group(3).is_some_and(|g| g.success() && g.value() == "c")
        })
    });

    let explicit_cap_ok =
        Regex::create_with_options("(abc)-(?<id>\\d+)", RegexOptions::EXPLICIT_CAPTURE).is_ok_and(
            |r| {
                r.match_first("abc-42").is_some_and(|m| {
                    m.groups().len() == 2
                        && m.group(1).is_some_and(|g| g.value() == "42")
                        && m.named_group("id").is_some_and(|g| g.value() == "42")
                })
            },
        );

    check(
        cap_ok && opt_group_ok && explicit_cap_ok,
        "Regex キャプチャグループ・named_group・matches・enumerate_matches・count",
    );
}

fn test_replace_and_split() {
    let date_re = Regex::create("(?<y>\\d{4})-(?<m>\\d{2})-(?<d>\\d{2})");
    let repl_ok = date_re.as_ref().is_ok_and(|r| {
        let plain = r.replace("2026-12-01 / 2026-12-02", "DATE");
        let no_hit = r.replace("no match", "X");
        let tmpl = r.replace(
            "D=2026-12-01!",
            "$$[$&][$0][$1][${2}][${m}][${none}][$`][$'][$_]",
        );
        let limited0 = r.replace_count("2026-12-01, 2026-12-02", "X", 0);
        let limited1 = r.replace_count("2026-12-01, 2026-12-02", "X", 1);
        let with_fn = r.replace_with("2026-12-01 & 2026-12-02", |m| {
            let day = m.named_group("d").map_or("", |g| g.value());
            format!("{day}日")
        });
        plain == "DATE / DATE"
            && no_hit == "no match"
            && tmpl == "D=$[2026-12-01][2026-12-01][2026][12][12][][D=][!][D=2026-12-01!]!"
            && limited0 == "2026-12-01, 2026-12-02"
            && limited1 == "X, 2026-12-02"
            && with_fn == "01日 & 02日"
    });

    let ten_groups = Regex::create("(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)");
    let num_fallback_ok = ten_groups
        .as_ref()
        .is_ok_and(|r| r.replace("abcdefghij", "$10-$9") == "j-i")
        && Regex::create("(a)").is_ok_and(|r| r.replace("a", "$10-$9") == "a0-");

    let split_input = String::from(",a,,b,");
    let split_parts = match Regex::create(",") {
        Ok(r) => r.split(&split_input),
        Err(_) => Vec::new(),
    };
    let split_ok = split_parts == ["", "a", "", "b", ""]
        && Regex::create(",").is_ok_and(|r| {
            r.split("") == [""]
                && r.split_count("a,b,c", 0) == ["a", "b", "c"]
                && r.split_count("a,b,c", 1) == ["a,b,c"]
                && r.split_count("a,b,c", 2) == ["a", "b,c"]
                && r.split_count("a,b,c", 3) == ["a", "b", "c"]
                && r.split_count("a,b,c", 5) == ["a", "b", "c"]
        });

    check(
        repl_ok && num_fallback_ok && split_ok,
        "Regex replace / replace_count / replace_with (全テンプレート記号) ＆ split / split_count",
    );
}

fn test_redos_linear_time_and_multithread() {
    let redos_input = format!("{}c", "a".repeat(64));
    let redos_ok = Regex::create("(a+)+b").is_ok_and(|r| !r.is_match(&redos_input))
        && Regex::create("(a|aa)*b").is_ok_and(|r| !r.is_match(&redos_input));

    let shared = Arc::new(Regex::create("(?<k>[a-z]+)=(\\d+)").ok());
    let mt_ok = match shared.as_ref() {
        Some(re_ref) => {
            let mut handles = Vec::new();
            let shared_re = Arc::new(re_ref.clone());
            for tid in 0..4usize {
                let re = Arc::clone(&shared_re);
                if let Some(h) = spawn_thread(move || {
                    for iter in 0..32usize {
                        let text = format!("id={tid},cnt={iter}");
                        let vals: Vec<&str> = re
                            .matches(&text)
                            .filter_map(|m| m.group(2).map(|g| g.value()))
                            .collect();
                        let expected_tid = format!("{tid}");
                        let expected_iter = format!("{iter}");
                        if vals != [expected_tid.as_str(), expected_iter.as_str()] {
                            dotrs_pal::exit_process(1);
                        }
                        let replaced = re.replace(&text, "${k}:$2");
                        if replaced != format!("id:{tid},cnt:{iter}") {
                            dotrs_pal::exit_process(1);
                        }
                    }
                }) {
                    handles.push(h);
                }
            }
            handles.len() == 4 && handles.into_iter().all(|h| h.join())
        }
        None => false,
    };

    check(
        redos_ok && mt_ok,
        "Regex 線形時間 ReDoS 耐性 ((a+)+b / (a|aa)*b × 64文字) ＆ 4スレッド並列実行",
    );
}

pub fn run() {
    test_options_and_types();
    test_escape_and_unescape();
    test_syntax_and_options();
    test_all_error_kinds();
    test_nfa_limits_and_dos_guard();
    test_nfa_char_classes();
    test_utf8_options_anchors_and_lazy();
    test_captures_matches_and_count();
    test_replace_and_split();
    test_redos_linear_time_and_multithread();
}
