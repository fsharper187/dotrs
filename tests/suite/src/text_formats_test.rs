use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Text as FacadeText;
use dotrs::prelude::{
    AmbiguousWidth as PreludeAmbiguousWidth, WidthTargets as PreludeWidthTargets,
};
use dotrs_core::System::Console;
use dotrs_core::System::IO::{IoErrorKind, IoResult, Read};
use dotrs_core::System::Text::Csv::{CsvErrorKind, CsvOptions, CsvReader, CsvRecord, CsvWriter};
use dotrs_core::System::Text::{
    AmbiguousWidth, KeyValueDocument, KeyValueFormat, KeyValueText, WidthTargets, char_width,
    char_width_cjk, char_width_with, display_width, display_width_cjk, display_width_with,
    fullwidth_katakana_to_halfwidth, glob_match, glob_match_ignore_ascii_case,
    halfwidth_katakana_to_fullwidth, hiragana_to_katakana, katakana_to_hiragana, path_glob_match,
    path_glob_match_ignore_ascii_case, to_fullwidth, to_fullwidth_with, to_halfwidth,
    to_halfwidth_with, truncate_by_width,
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

struct SmallChunkReader<'a> {
    data: &'a [u8],
    max_chunk: usize,
}

impl<'a> SmallChunkReader<'a> {
    fn new(data: &'a [u8], max_chunk: usize) -> Self {
        Self {
            data,
            max_chunk: max_chunk.max(1),
        }
    }
}

impl Read for SmallChunkReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        let amt = buf.len().min(self.data.len()).min(self.max_chunk);
        if let (Some(dst), Some(src), Some(rest)) = (
            buf.get_mut(..amt),
            self.data.get(..amt),
            self.data.get(amt..),
        ) {
            dst.copy_from_slice(src);
            self.data = rest;
            Ok(amt)
        } else {
            Ok(0)
        }
    }
}

fn test_ini_nondestructive() {
    let raw = "\u{FEFF}# グローバル設定\napp_name = dotrs\n\n; サーバー設定\n[server]\nhost = 127.0.0.1\nport = 8080\n\n# データベース\n[db]\nurl = postgres://user:pass@localhost/db;ssl=1\n";

    let mut doc = match KeyValueDocument::parse(raw) {
        Ok(d) => d,
        Err(_) => {
            check(false, "INI 解析 (BOM 除去・コメント保持)");
            return;
        }
    };

    let read_ok = doc.format() == KeyValueFormat::Ini
        && doc.get("app_name") == Some("dotrs")
        && doc.try_get("app_name") == Ok("dotrs")
        && doc.try_get("missing").err().map(|e| e.kind()) == Some(IoErrorKind::NotFound)
        && doc.get_in_section("server", "port") == Some("8080")
        && doc.try_get_in_section("db", "url") == Ok("postgres://user:pass@localhost/db;ssl=1")
        && doc.try_get_in_section("db", "none").err().map(|e| e.kind())
            == Some(IoErrorKind::NotFound)
        && doc.sections() == ["server", "db"];

    // 非破壊更新・各セクション末尾への差し込み・新規グローバルキー追加・新規セクション追加
    doc.set_in_section("server", "port", "9090");
    doc.set_in_section("server", "workers", "4");
    doc.set("env", "production");
    doc.set_in_section("cache", "ttl", "60");

    let rendered = doc.to_text();
    let expected = "# グローバル設定\napp_name = dotrs\nenv = production\n\n; サーバー設定\n[server]\nhost = 127.0.0.1\nport = 9090\nworkers = 4\n\n# データベース\n[db]\nurl = postgres://user:pass@localhost/db;ssl=1\n[cache]\nttl = 60\n";

    let removed_worker = doc.remove_in_section("server", "workers");
    let removed_global = doc.remove("env");

    let dict = doc.to_dictionary(Some("server"));
    let ordered = doc.to_ordered_dictionary(Some("server"));
    let flat_dict = KeyValueText::parse_to_dictionary(raw, KeyValueFormat::Ini);

    let ordered_ok = ordered
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .eq([("host", "127.0.0.1"), ("port", "9090")]);

    let flat_ok = match flat_dict {
        Ok(d) => {
            d.get("app_name").map(String::as_str) == Some("dotrs")
                && d.get("server.port").map(String::as_str) == Some("8080")
        }
        Err(_) => false,
    };

    let err_ok = KeyValueDocument::parse("[unclosed\na=1").is_err()
        && KeyValueDocument::parse("[]\na=1").is_err()
        && KeyValueDocument::parse("[sec] junk\na=1").is_err()
        && KeyValueDocument::parse("invalid_line_without_eq").is_err();

    check(
        read_ok
            && rendered == expected
            && removed_worker == Some(String::from("4"))
            && removed_global == Some(String::from("production"))
            && dict.get("port").map(String::as_str) == Some("9090")
            && ordered_ok
            && flat_ok
            && err_ok,
        "KeyValueDocument (INI 非破壊編集・コメント/空行保持・セクション追加/削除・エラー検出)",
    );
}

fn test_dotenv_and_properties() {
    let dotenv_src = "\
# .env サンプル\n\
export APP_ENV=\"prod\" # 実行環境\n\
exported_dir=/var/app\n\
RAW_KEY='a\\nb$c' # 単一引用符は生文字\n\
MSG=\"hello\\n\\\"dotrs\\\"\\t\\\\ok\"\n\
COLOR=#ff0000 # 背景色\n\
URL=https://example.com#top\n";

    let mut env_doc = match KeyValueText::parse_dotenv(dotenv_src) {
        Ok(d) => d,
        Err(_) => {
            check(false, ".env 解析");
            return;
        }
    };

    let env_read_ok = env_doc.get("APP_ENV") == Some("prod")
        && env_doc.get("exported_dir") == Some("/var/app")
        && env_doc.get("RAW_KEY") == Some("a\\nb$c")
        && env_doc.get("MSG") == Some("hello\n\"dotrs\"\t\\ok")
        && env_doc.get("COLOR") == Some("#ff0000")
        && env_doc.get("URL") == Some("https://example.com#top");

    env_doc.set("APP_ENV", "staging");
    let env_text = env_doc.to_text();
    let env_roundtrip_ok = env_text.contains("export APP_ENV=\"staging\" # 実行環境")
        && env_text.contains("COLOR=#ff0000 # 背景色")
        && KeyValueText::parse_dotenv("BAD=\"unclosed").is_err()
        && KeyValueText::parse_dotenv("BAD='unclosed").is_err();

    let props_src = "\
# コメント末尾の \\ は継続しない\n\
! 感嘆符コメント\n\
app.title = dotrs\n\
app.greeting : \\u3053\\u3093\\u306b\\u3061\\u306f\\u3042\n\
app.emoji = \\uD83D\\uDE00\n\
multi.line = first \\\n\
    second \\\n\
    third\n\
even.backslash = trail\\\\\n\
space\\ key value with spaces\n";

    let props_doc = match KeyValueText::parse_properties(props_src) {
        Ok(d) => d,
        Err(_) => {
            check(false, ".properties 解析");
            return;
        }
    };

    let ordered = props_doc.to_ordered_dictionary(None);
    let ordered_keys: Vec<&str> = ordered.keys().map(String::as_str).collect();
    let props_ok = props_doc.get("app.title") == Some("dotrs")
        && props_doc.get("app.greeting") == Some("こんにちはあ")
        && props_doc.get("app.emoji") == Some("😀")
        && props_doc.get("multi.line") == Some("first second third")
        && props_doc.get("even.backslash") == Some("trail\\")
        && props_doc.get("space key") == Some("value with spaces")
        && ordered_keys
            == [
                "app.title",
                "app.greeting",
                "app.emoji",
                "multi.line",
                "even.backslash",
                "space key",
            ]
        && KeyValueText::parse_properties("bad = \\u12ZZ").is_err()
        && KeyValueText::parse_properties("bad = \\uD800only").is_err();

    check(
        env_read_ok && env_roundtrip_ok && props_ok,
        "KeyValueText (.env export/引用符/インラインコメント・.properties 継続行/\\uXXXX/OrderedDictionary)",
    );
}

fn test_csv_streaming_and_chunks() {
    let csv_payload = concat!(
        "\u{FEFF}",
        "id,name,note\r\n",
        "1,\"佐藤, 太郎\",\"1行目\n2行目\"\"引用\"\"\"\r\n",
        "2,Bob,\"CRLF\r\n改行\"\"あり\"\"\"\r\n",
        "3,Carol,\n"
    );

    // 1 回 3 バイトしか返さないリーダーで BOM / UTF-8 日本語 / "" / 改行のチャンク跨ぎを検証
    let chunk_reader = SmallChunkReader::new(csv_payload.as_bytes(), 3);
    let mut reader = CsvReader::new(chunk_reader);

    let header_ok = match reader.headers() {
        Ok(Some(h)) => h.as_slice() == ["id", "name", "note"],
        _ => false,
    };

    let headers_owned = match reader.headers() {
        Ok(Some(h)) => h.clone(),
        _ => CsvRecord::new(),
    };

    let mut rec = CsvRecord::new();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut loop_ok = true;
    loop {
        match reader.read_record_into(&mut rec) {
            Ok(true) => {
                if rows.is_empty()
                    && rec.get_by_header(&headers_owned, "name") != Some("佐藤, 太郎")
                {
                    loop_ok = false;
                }
                rows.push(rec.as_slice().to_vec());
            }
            Ok(false) => break,
            Err(_) => {
                loop_ok = false;
                break;
            }
        }
    }

    let rows_ok = loop_ok
        && rows.len() == 3
        && rows.first().map(Vec::as_slice)
            == Some(
                [
                    String::from("1"),
                    String::from("佐藤, 太郎"),
                    String::from("1行目\n2行目\"引用\""),
                ]
                .as_slice(),
            )
        && rows.get(1).map(Vec::as_slice)
            == Some(
                [
                    String::from("2"),
                    String::from("Bob"),
                    String::from("CRLF\r\n改行\"あり\""),
                ]
                .as_slice(),
            )
        && rows.get(2).map(Vec::as_slice)
            == Some([String::from("3"), String::from("Carol"), String::from("")].as_slice());

    // 1 バイトチャンクで BOM 未存在時の先頭読み戻し検証 + 空白トリム
    let no_bom_csv = " a , \"b \" , c \r\n 1 , 2 , 3 ";
    let mut one_byte_reader = CsvReader::with_options(
        SmallChunkReader::new(no_bom_csv.as_bytes(), 1),
        CsvOptions::new()
            .with_has_headers(false)
            .with_trim_whitespace(true),
    );
    let trim_ok = match one_byte_reader.read_all() {
        Ok(all) => {
            all.len() == 2
                && all.first().map(CsvRecord::as_slice)
                    == Some([String::from("a"), String::from("b "), String::from("c")].as_slice())
                && all.get(1).map(CsvRecord::as_slice)
                    == Some([String::from("1"), String::from("2"), String::from("3")].as_slice())
        }
        Err(_) => false,
    };

    check(
        header_ok && rows_ok && trim_ok,
        "CsvReader (RFC 4180 BOM・クォート内改行・\"\"・3バイト/1バイトチャンク跨ぎ・read_record_into)",
    );
}

fn test_csv_writer_tsv_and_errors() {
    // CSV ライター (BOM + CRLF + 先頭空白クォート + "" エスケープ) & 往復
    let written = CsvWriter::write_to_string(
        CsvOptions::new().with_write_utf8_bom(true),
        Some(&["col1", "col2"]),
        &[&["hello, world", " a\"b\nc "]],
    );
    let written_ok = match &written {
        Ok(text) => {
            let mut r = CsvReader::from_str_slice(text, CsvOptions::new());
            let hdr_ok = matches!(r.headers(), Ok(Some(h)) if h.as_slice() == ["col1", "col2"]);
            let row_ok = match r.read_record() {
                Ok(Some(rec)) => {
                    rec.try_get(0) == Ok("hello, world")
                        && rec.try_get(1) == Ok(" a\"b\nc ")
                        && rec.try_get(2).err().map(|e| e.kind()) == Some(IoErrorKind::NotFound)
                }
                _ => false,
            };
            text.starts_with('\u{FEFF}') && text.ends_with("\r\n") && hdr_ok && row_ok
        }
        Err(_) => false,
    };

    // TSV 往復 (LF 出力)
    let tsv_res = CsvWriter::write_to_string(
        CsvOptions::tsv().with_write_crlf(false),
        Some(&["key", "val"]),
        &[&["tab\there", "plain"]],
    );
    let tsv_ok = match &tsv_res {
        Ok(tsv) => {
            let mut r = CsvReader::from_str_slice(tsv, CsvOptions::tsv());
            let mut buf = CsvRecord::new();
            let hdr_ok = matches!(r.headers(), Ok(Some(h)) if h.as_slice() == ["key", "val"]);
            let row_ok = matches!(r.read_record_into(&mut buf), Ok(true))
                && buf.as_slice() == ["tab\there", "plain"];
            hdr_ok && row_ok
        }
        Err(_) => false,
    };

    // エラー検出（列数不一致・未閉じ引用符・不正引用符・不正 UTF-8）および flexible_column_count
    let mut mismatch_reader = CsvReader::from_str_slice("a,b\n1,2,3\n", CsvOptions::new());
    let mismatch_ok = matches!(
        mismatch_reader.read_all(),
        Err(e) if matches!(e.kind(), CsvErrorKind::ColumnCountMismatch { expected: 2, actual: 3 })
    );

    let mut flex_reader = CsvReader::from_str_slice(
        "a,b\n1\n1,2,3\n",
        CsvOptions::new().with_flexible_column_count(true),
    );
    let flex_ok = matches!(flex_reader.read_all(), Ok(rows) if rows.len() == 2);

    let mut unclosed_reader =
        CsvReader::from_str_slice("a,\"unclosed", CsvOptions::new().with_has_headers(false));
    let unclosed_ok = matches!(
        unclosed_reader.read_record(),
        Err(e) if matches!(e.kind(), CsvErrorKind::UnexpectedEofInQuote)
    );

    let mut bad_quote1 =
        CsvReader::from_str_slice("ab\"cd", CsvOptions::new().with_has_headers(false));
    let mut bad_quote2 =
        CsvReader::from_str_slice("\"ab\"cd", CsvOptions::new().with_has_headers(false));
    let bad_quote_ok = matches!(
        bad_quote1.read_record(),
        Err(e) if matches!(e.kind(), CsvErrorKind::InvalidQuote)
    ) && matches!(
        bad_quote2.read_record(),
        Err(e) if matches!(e.kind(), CsvErrorKind::InvalidQuote)
    );

    let bad_utf8: &[u8] = &[b'a', b',', 0xFF, b'\n'];
    let mut utf8_reader =
        CsvReader::with_options(bad_utf8, CsvOptions::new().with_has_headers(false));
    let utf8_ok = matches!(
        utf8_reader.read_record(),
        Err(e) if matches!(e.kind(), CsvErrorKind::InvalidUtf8)
    );

    // dotrs ファサード経由の名前空間解決確認
    let facade_kv = FacadeText::KeyValueDocument::parse("k=v");
    let facade_csv = FacadeText::Csv::CsvWriter::write_to_string(
        FacadeText::Csv::CsvOptions::new(),
        None,
        &[&[format!(
            "v={}",
            facade_kv.as_ref().map_or("", |d| d.get("k").unwrap_or(""))
        )
        .as_str()]],
    );
    let facade_ok = matches!(facade_csv, Ok(s) if s == "v=v\r\n");

    check(
        written_ok
            && tsv_ok
            && mismatch_ok
            && flex_ok
            && unclosed_ok
            && bad_quote_ok
            && utf8_ok
            && facade_ok,
        "CsvWriter / TSV / エラー検出 (列数不一致・未閉じ引用符・不正引用符・不正UTF-8) とファサード公開",
    );
}

fn test_east_asian_width_and_truncate() {
    let basic_widths_ok = char_width('A') == 1
        && char_width(' ') == 1
        && char_width('~') == 1
        && char_width('あ') == 2
        && char_width('漢') == 2
        && char_width('ｱ') == 1
        && char_width('｡') == 1
        && char_width('ﾞ') == 1
        && char_width('😀') == 2
        && char_width('\u{3FFFD}') == 2
        && char_width('\0') == 0
        && char_width('\n') == 0
        && char_width('\x7F') == 0
        && char_width('\u{0085}') == 0
        && char_width('\u{00AD}') == 0
        && char_width('\u{0301}') == 0
        && char_width('\u{200B}') == 0
        && char_width('\u{200D}') == 0
        && char_width('\u{2060}') == 0
        && char_width('\u{3099}') == 0
        && char_width('\u{309A}') == 0
        && char_width('\u{FE0F}') == 0
        && char_width('\u{FEFF}') == 0
        && char_width('\u{E0100}') == 0;

    let ambiguous_ok = char_width('○') == 1
        && char_width_cjk('○') == 2
        && char_width_with('☆', AmbiguousWidth::Narrow) == 1
        && char_width_with('☆', AmbiguousWidth::Wide) == 2
        && char_width('Ω') == 1
        && char_width_cjk('Ω') == 2
        && char_width('①') == 1
        && char_width_cjk('①') == 2
        && char_width('─') == 1
        && char_width_cjk('─') == 2
        && char_width_cjk('\u{3099}') == 0
        && char_width_cjk('\u{FE0F}') == 0;

    let display_ok = display_width("ｱｲｳ全角ABC") == 10
        && display_width("○×△") == 3
        && display_width_cjk("○×△") == 6
        && display_width_with("か\u{3099}き\u{0301}!", AmbiguousWidth::Narrow) == 5;

    let truncate_ok = truncate_by_width("あいう", 5, AmbiguousWidth::Narrow) == "あい"
        && truncate_by_width("あいう", 4, AmbiguousWidth::Narrow) == "あい"
        && truncate_by_width("あいう", 3, AmbiguousWidth::Narrow) == "あ"
        && truncate_by_width("あいう", 1, AmbiguousWidth::Narrow).is_empty()
        && truncate_by_width("あいう", 0, AmbiguousWidth::Narrow).is_empty()
        && truncate_by_width("あいう", 10, AmbiguousWidth::Narrow) == "あいう"
        && truncate_by_width("か\u{3099}き", 2, AmbiguousWidth::Narrow) == "か\u{3099}"
        && truncate_by_width("か\u{3099}き", 1, AmbiguousWidth::Narrow).is_empty()
        && truncate_by_width("葛\u{E0100}飾", 2, AmbiguousWidth::Narrow) == "葛\u{E0100}"
        && truncate_by_width("\u{0301}A", 0, AmbiguousWidth::Narrow).is_empty()
        && truncate_by_width("\u{0301}A", 1, AmbiguousWidth::Narrow) == "\u{0301}A"
        && truncate_by_width("○△", 2, AmbiguousWidth::Narrow) == "○△"
        && truncate_by_width("○△", 2, AmbiguousWidth::Wide) == "○";

    check(
        basic_widths_ok && ambiguous_ok && display_ok && truncate_ok,
        "東アジア文字表示幅 (UAX #11・結合文字・AmbiguousWidth切替・truncate_by_width)",
    );
}

fn test_width_targets_and_kana_conversions() {
    let half_ascii_syms = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
    let full_ascii_syms = "！＂＃＄％＆＇（）＊＋，－．／：；＜＝＞？＠［＼］＾＿｀｛｜｝～";
    let half_currency = "$¢£¬¦¥₩";
    let full_currency = "＄￠￡￢￤￥￦";

    let half_all = format!("AZaz 0123456789 {half_ascii_syms} {half_currency} ｱｲｳｴｵｶﾞｷﾞﾊﾟｳﾞﾜﾞｦﾞ｡｢｣､･ｰ");
    let full_all = format!(
        "ＡＺａｚ　０１２３４５６７８９　{full_ascii_syms}　{full_currency}　アイウエオガギパヴヷヺ。「」、・ー"
    );
    let all_roundtrip_ok =
        to_fullwidth(&half_all) == full_all && to_halfwidth(&full_all) == half_all;

    // マクロン (U+00AF)・オーバーライン (U+203E)・全角マクロン (U+FFE3) は対象外として保持
    let excluded_preserved_ok = to_fullwidth("¯‾￣") == "¯‾￣"
        && to_halfwidth("¯‾￣") == "¯‾￣"
        && to_fullwidth_with("¥¯¢‾￣", WidthTargets::CURRENCY_SYMBOLS) == "￥¯￠‾￣"
        && to_halfwidth_with("￥¯￠‾￣", WidthTargets::CURRENCY_SYMBOLS) == "¥¯¢‾￣";

    let selective_ok = to_fullwidth_with("Abc123", WidthTargets::UPPER_ALPHA) == "Ａbc123"
        && to_halfwidth_with("ＡＢｃ１", WidthTargets::UPPER_ALPHA) == "ABｃ１"
        && to_fullwidth_with("Abc123", WidthTargets::LOWER_ALPHA) == "Aｂｃ123"
        && to_fullwidth_with("Abc123", WidthTargets::ALPHA) == "Ａｂｃ123"
        && to_fullwidth_with("A12-34", WidthTargets::DIGITS) == "A１２-３４"
        && to_fullwidth_with("A1-!", WidthTargets::ALPHANUMERIC) == "Ａ１-!"
        && to_fullwidth_with("$!?¢¥", WidthTargets::ASCII_SYMBOLS) == "＄！？¢¥"
        && to_fullwidth_with("$¢£¬¦¥₩!¯‾￣", WidthTargets::CURRENCY_SYMBOLS)
            == "＄￠￡￢￤￥￦!¯‾￣"
        && to_halfwidth_with("＄￠￡￢￤￥￦！¯‾￣", WidthTargets::CURRENCY_SYMBOLS)
            == "$¢£¬¦¥₩！¯‾￣"
        && to_fullwidth_with("A B", WidthTargets::SPACE) == "A　B"
        && to_fullwidth_with("A1 !$¢", WidthTargets::ASCII) == "Ａ１　！＄¢"
        && to_fullwidth_with("abc", WidthTargets::NONE) == "abc";

    // 業務複合正規化（英数記号空白を半角、カタカナを全角）
    let biz_step1 = to_halfwidth_with("ＡＢＣ　１２３　ｶﾞｷﾞｸﾞ！", WidthTargets::ASCII);
    let biz_norm = to_fullwidth_with(&biz_step1, WidthTargets::KATAKANA);
    let biz_ok = biz_norm == "ABC 123 ガギグ!";

    let mut combined = WidthTargets::UPPER_ALPHA | WidthTargets::DIGITS;
    combined |= WidthTargets::SPACE;
    let masked = combined & (WidthTargets::ALPHA | WidthTargets::SPACE);
    let mut sub = combined;
    sub -= WidthTargets::SPACE;
    let ops_ok = combined.contains(WidthTargets::UPPER_ALPHA | WidthTargets::DIGITS)
        && !combined.contains(WidthTargets::LOWER_ALPHA)
        && masked == (WidthTargets::UPPER_ALPHA | WidthTargets::SPACE)
        && sub == (WidthTargets::UPPER_ALPHA | WidthTargets::DIGITS)
        && WidthTargets::NONE.is_empty()
        && WidthTargets::SYMBOLS == (WidthTargets::ASCII_SYMBOLS | WidthTargets::CURRENCY_SYMBOLS);

    let half_kana_all = "｡｢｣､･ｰﾞﾟｶﾞｷﾞｸﾞｹﾞｺﾞｻﾞｼﾞｽﾞｾﾞｿﾞﾀﾞﾁﾞﾂﾞﾃﾞﾄﾞﾊﾞﾋﾞﾌﾞﾍﾞﾎﾞﾊﾟﾋﾟﾌﾟﾍﾟﾎﾟｳﾞﾜﾞｦﾞ";
    let full_kana_all = "。「」、・ー゛゜ガギグゲゴザジズゼゾダヂヅデドバビブベボパピプペポヴヷヺ";
    let kana_conv_ok = halfwidth_katakana_to_fullwidth(half_kana_all) == full_kana_all
        && fullwidth_katakana_to_halfwidth(full_kana_all) == half_kana_all
        && halfwidth_katakana_to_fullwidth("ｶ\u{3099}ﾊ\u{309A}カ\u{3099}ハ\u{309A}ｱﾞ")
            == "ガパガパア゛"
        && fullwidth_katakana_to_halfwidth("カ\u{3099}ハ\u{309A}か\u{3099}") == "ｶﾞﾊﾟか\u{3099}"
        && halfwidth_katakana_to_fullwidth("あか\u{3099}ヵヶヮヰヱヸヹ東京ABC123")
            == "あか\u{3099}ヵヶヮヰヱヸヹ東京ABC123"
        && fullwidth_katakana_to_halfwidth("あか\u{3099}ヵヶヮヰヱヸヹ東京ABC123")
            == "あか\u{3099}ヵヶヮヰヱヸヹ東京ABC123";

    let hira_src = "ぁあゔゕゖゝゞー・東京ABCｱｲｳ";
    let kata_exp = "ァアヴヵヶヽヾー・東京ABCｱｲｳ";
    let hira_kata_ok = hiragana_to_katakana(hira_src) == kata_exp
        && katakana_to_hiragana(kata_exp) == hira_src
        && katakana_to_hiragana("ヷヸヹヺー・") == "ヷヸヹヺー・";

    // dotrs ファサード・prelude 経由の確認
    let facade_width_ok = FacadeText::display_width_with("○あ", PreludeAmbiguousWidth::Wide) == 4
        && FacadeText::to_fullwidth_with("a1$", PreludeWidthTargets::CURRENCY_SYMBOLS) == "a1＄"
        && FacadeText::hiragana_to_katakana("あいう") == "アイウ"
        && FacadeText::katakana_to_hiragana("アイウ") == "あいう";

    check(
        all_roundtrip_ok
            && excluded_preserved_ok
            && selective_ok
            && biz_ok
            && ops_ok
            && kana_conv_ok
            && hira_kata_ok
            && facade_width_ok,
        "WidthTargets 半角⇔全角全パターン・業務正規化・カナ濁点結合分解・ひらがな⇔カタカナ変換",
    );
}

fn test_glob_and_path_glob_match() {
    let basic_ok = glob_match("*.rs", "main.rs")
        && !glob_match("*.rs", "main.rs.bak")
        && glob_match("a***b", "ab")
        && glob_match("a***b", "axxxb")
        && glob_match("foo?bar", "fooXbar")
        && glob_match("あ?う", "あいう")
        && !glob_match("あ?う", "あいうえ")
        && glob_match("", "")
        && !glob_match("", "a");

    let class_ok = glob_match("[a-z][0-9]", "k7")
        && !glob_match("[a-z][0-9]", "K7")
        && glob_match("[!0-9]", "a")
        && !glob_match("[!0-9]", "5")
        && glob_match("[^0-9]", "あ")
        && glob_match("[あ-ん]*", "あいうabc")
        && !glob_match("[あ-ん]*", "アイウ")
        && glob_match("[]a]", "]")
        && glob_match("[]a]", "a")
        && !glob_match("[]a]", "b")
        && glob_match("[!]a]", "b")
        && !glob_match("[!]a]", "]")
        && glob_match("[-a]", "-")
        && glob_match("[a-]", "-")
        && !glob_match("[z-a]", "m");

    let escape_and_fallback_ok = glob_match("escaped\\*lit", "escaped*lit")
        && !glob_match("escaped\\*lit", "escapedXlit")
        && glob_match("q\\?b\\[c\\]", "q?b[c]")
        && !glob_match("q\\?b\\[c\\]", "qxb[c]")
        && glob_match("trail\\", "trail\\")
        && !glob_match("trail\\", "trail")
        && glob_match("[\\]a]", "]")
        && glob_match("[abc", "[abc")
        && !glob_match("[abc", "a")
        && glob_match("pre[def*", "pre[defxyz");

    let ignore_case_ok = glob_match_ignore_ascii_case("*.JSON", "config.json")
        && glob_match_ignore_ascii_case("[A-F][0-9]", "e9")
        && glob_match_ignore_ascii_case("[a-f][0-9]", "E9")
        && !glob_match_ignore_ascii_case("abc", "abd");

    // 悪意ある連続 * パターンでも指数爆発せず線形反復で即時 false を返すこと
    let long_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let pathological_ok = !glob_match("a*a*a*a*b", long_a) && !glob_match("*a*a*a*a*a*b", long_a);

    let path_ok = path_glob_match("src/**/*.rs", "src\\text\\regex\\mod.rs")
        && !path_glob_match("src/*.rs", "src/text/mod.rs")
        && path_glob_match("src/**/*.rs", "src/lib.rs")
        && path_glob_match("**/test_*.txt", "test_1.txt")
        && path_glob_match("crates/**", "crates")
        && path_glob_match("**/a/*.rs", "a/dummy.txt/a/main.rs")
        && !path_glob_match("**/a/*.rs", "a/dummy.txt/b/main.rs")
        && path_glob_match("src\\*\\mod.rs", "src\\text\\mod.rs")
        && path_glob_match("./src//text/./glob.rs", "src/text/glob.rs")
        && path_glob_match(".", "./")
        && path_glob_match("/", "\\")
        && path_glob_match("", "")
        && !path_glob_match("", "/")
        && path_glob_match_ignore_ascii_case("DOCS/*.MD", "docs/readme.md")
        && path_glob_match_ignore_ascii_case("App\\Config\\**\\*.INI", "app/config/prod/db.ini");

    let facade_glob_ok = FacadeText::glob_match("*.rs", "glob.rs")
        && FacadeText::glob_match_ignore_ascii_case("*.RS", "glob.rs")
        && FacadeText::path_glob_match("src/**/*.rs", "src\\text\\glob.rs")
        && FacadeText::path_glob_match_ignore_ascii_case("SRC/**/*.RS", "src/text/glob.rs");

    check(
        basic_ok
            && class_ok
            && escape_and_fallback_ok
            && ignore_case_ok
            && pathological_ok
            && path_ok
            && facade_glob_ok,
        "glob_match / path_glob_match (非再帰2ポインタ・文字クラス・エスケープ/未閉じ保護・**階層・線形時間)",
    );
}

pub fn run() {
    test_ini_nondestructive();
    test_dotenv_and_properties();
    test_csv_streaming_and_chunks();
    test_csv_writer_tsv_and_errors();
    test_east_asian_width_and_truncate();
    test_width_targets_and_kana_conversions();
    test_glob_and_path_glob_match();
}
