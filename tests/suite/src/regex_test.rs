use alloc::format;
use alloc::string::String;
use dotrs::System::Text::RegularExpressions as FacadeRegex;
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
        escaped == "\\\\\\ \\*\\ \\+\\ \\?\\ \\|\\ \\{\\ \\[\\ \\(\\ \\)\\ \\^\\ \\$\\ \\.\\ \\#\\ \\t\\n\\r\\f\\ 日本語"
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
            && err_u_long.as_ref().err().map(|e| e.kind()) == Some(RegexErrorKind::InvalidHexEscape)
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
        && check_err("(?<abc", RegexOptions::NONE, RegexErrorKind::InvalidGroupName)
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
        && check_err("[abc", RegexOptions::NONE, RegexErrorKind::UnclosedCharClass)
        && check_err("[]", RegexOptions::NONE, RegexErrorKind::UnclosedCharClass)
        && check_err("[^]", RegexOptions::NONE, RegexErrorKind::UnclosedCharClass)
        && check_err("[z-a]", RegexOptions::NONE, RegexErrorKind::InvalidCharRange)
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
        && check_err("\\x1G", RegexOptions::NONE, RegexErrorKind::InvalidHexEscape)
        && check_err("\\uD800", RegexOptions::NONE, RegexErrorKind::InvalidHexEscape)
        && check_err(
            "\\u{110000}",
            RegexOptions::NONE,
            RegexErrorKind::InvalidHexEscape,
        )
        && check_err("a**", RegexOptions::NONE, RegexErrorKind::InvalidQuantifier)
        && check_err("a*??", RegexOptions::NONE, RegexErrorKind::InvalidQuantifier)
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
        && check_err("\\1", RegexOptions::NONE, RegexErrorKind::UnsupportedFeature)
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
    let exact_1000 = Regex::create("a{1000}");
    let opt_1000 = Regex::create("a{0,1000}");
    let unbounded_1000 = Regex::create("a{1000,}");
    let zero_rep = Regex::create("a{0}");
    let empty_nested = Regex::create("(?:(?:){1000}){1000}");
    let empty_capture_nested = Regex::create("((?:){1000}){1000}");

    let compile_ok = exact_1000.as_ref().is_ok_and(|r| r.__inst_count() == 1003)
        && opt_1000.is_ok()
        && unbounded_1000.is_ok()
        && zero_rep.as_ref().is_ok_and(|r| r.__inst_count() == 3)
        && empty_nested.as_ref().is_ok_and(|r| r.__inst_count() == 3)
        && empty_capture_nested.is_ok();

    let guard_ok = check_err("a{1001}", RegexOptions::NONE, RegexErrorKind::PatternTooLarge)
        && check_err("a{0,1001}", RegexOptions::NONE, RegexErrorKind::PatternTooLarge)
        && check_err("a{1001,}", RegexOptions::NONE, RegexErrorKind::PatternTooLarge)
        && check_err(
            "(a{100}){200}",
            RegexOptions::NONE,
            RegexErrorKind::PatternTooLarge,
        )
        && check_err(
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
    let ascii_opt_ok = ["[0-9]", "\\d", "\\w", "\\s"].iter().all(|pat| {
        Regex::create(pat)
            .is_ok_and(|r| r.__unicode_class_count() == 0 && r.__inst_count() == 4)
    });

    let neg_digits = Regex::create("[^0-9]");
    let neg_d = Regex::create("\\D");
    let neg_w = Regex::create("\\W");
    let neg_s = Regex::create("\\S");
    let neg_ok = neg_digits.as_ref().is_ok_and(|r| {
        r.__unicode_class_count() == 1
            && r.__unicode_class_matches(0, 'あ') == Some(true)
            && r.__unicode_class_matches(0, '5') == Some(false)
    }) && neg_d.as_ref().is_ok_and(|r| {
        r.__unicode_class_count() == 1
            && r.__unicode_class_matches(0, '漢') == Some(true)
            && r.__unicode_class_matches(0, '0') == Some(false)
    }) && neg_w.as_ref().is_ok_and(|r| {
        r.__unicode_class_count() == 1
            && r.__unicode_class_matches(0, 'あ') == Some(true)
            && r.__unicode_class_matches(0, 'a') == Some(false)
            && r.__unicode_class_matches(0, '_') == Some(false)
    }) && neg_s.as_ref().is_ok_and(|r| {
        r.__unicode_class_count() == 1
            && r.__unicode_class_matches(0, 'あ') == Some(true)
            && r.__unicode_class_matches(0, ' ') == Some(false)
    });

    let icase_ok = Regex::create("(?i)[a-f]").is_ok_and(|r| {
        r.__unicode_class_count() == 1
            && r.__unicode_class_matches(0, 'A') == Some(true)
            && r.__unicode_class_matches(0, 'f') == Some(true)
            && r.__unicode_class_matches(0, 'g') == Some(false)
    });

    let jp_complex = Regex::create("[あ-んア-ン一-龠0-9a-zA-Z_]+");
    let jp_ok = jp_complex.as_ref().is_ok_and(|r| {
        r.__unicode_class_count() == 1
            && r.__unicode_class_matches(0, 'あ') == Some(true)
            && r.__unicode_class_matches(0, 'カ') == Some(true)
            && r.__unicode_class_matches(0, '漢') == Some(true)
            && r.__unicode_class_matches(0, '9') == Some(true)
            && r.__unicode_class_matches(0, 'Z') == Some(true)
            && r.__unicode_class_matches(0, '_') == Some(true)
            && r.__unicode_class_matches(0, '!') == Some(false)
            && r.__unicode_class_matches(0, '😀') == Some(false)
    });

    check(
        ascii_opt_ok && neg_ok && icase_ok && jp_ok,
        "NFA 文字クラス最適化 (ByteSet化 / 否定クラスUTF-8一致 / 複合Unicode範囲)",
    );
}

fn test_prefilter_and_candidate_seek() {
    let anchored_ok = Regex::create("^abc").is_ok_and(|r| {
        r.__prefilter_kind() == "anchored_start"
            && r.__find_candidate("abc", 0) == Some(0)
            && r.__find_candidate("abc", 1).is_none()
    }) && Regex::create("\\Axyz").is_ok_and(|r| {
        r.__prefilter_kind() == "anchored_start"
            && r.__find_candidate("xyz", 0) == Some(0)
            && r.__find_candidate("xyz", 1).is_none()
    });

    let literal_ok = Regex::create("ERROR:").is_ok_and(|r| {
        r.__prefilter_kind() == "literal"
            && r.__find_candidate("info\nERROR: fail", 0) == Some(5)
            && r.__find_candidate("info\nERROR: fail", 6).is_none()
    }) && Regex::create("(?m)^ERROR:").is_ok_and(|r| {
        r.__prefilter_kind() == "literal"
            && r.__find_candidate("info\nERROR: fail", 0) == Some(5)
    }) && Regex::create("日本語+").is_ok_and(|r| {
        r.__prefilter_kind() == "literal"
            && r.__find_candidate("abc日本語", 0) == Some(3)
    });

    let start_bytes_ok = Regex::create("\\d{4}-\\d{2}").is_ok_and(|r| {
        r.__prefilter_kind() == "start_bytes"
            && r.__find_candidate("date=2026-12", 0) == Some(5)
            && r.__find_candidate("no digits", 0).is_none()
    }) && Regex::create("(WARN|ERROR):").is_ok_and(|r| {
        r.__prefilter_kind() == "start_bytes"
            && r.__find_candidate("ok: WARN: x", 0) == Some(4)
    }) && Regex::create("[あ-ん]+").is_ok_and(|r| {
        r.__prefilter_kind() == "start_bytes"
            && r.__find_candidate("abcあいう", 0) == Some(3)
    });

    let none_ok = Regex::create(".*foo").is_ok_and(|r| {
        r.__prefilter_kind() == "none"
            && r.__find_candidate("あa", 0) == Some(0)
            && r.__find_candidate("あa", 3) == Some(3)
    }) && Regex::create("a*").is_ok_and(|r| {
        r.__prefilter_kind() == "none" && r.__find_candidate("あa", 0) == Some(0)
    });

    check(
        anchored_ok && literal_ok && start_bytes_ok && none_ok,
        "Regex プリフィルタ抽出・候補シーク (AnchoredStart / Literal / StartBytes / None)",
    );
}

pub fn run() {
    test_options_and_types();
    test_escape_and_unescape();
    test_syntax_and_options();
    test_all_error_kinds();
    test_nfa_limits_and_dos_guard();
    test_nfa_char_classes();
    test_prefilter_and_candidate_seek();
}
