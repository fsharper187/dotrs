use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Text as FacadeText;
use dotrs_core::System::Console;
use dotrs_core::System::IO::{IoErrorKind, IoResult, Read};
use dotrs_core::System::Text::Csv::{
    CsvErrorKind, CsvOptions, CsvReader, CsvRecord, CsvWriter,
};
use dotrs_core::System::Text::{
    KeyValueDocument, KeyValueFormat, KeyValueText,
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
        Ok(d) => d.get("app_name").map(String::as_str) == Some("dotrs")
            && d.get("server.port").map(String::as_str) == Some("8080"),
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
    let mut utf8_reader = CsvReader::with_options(bad_utf8, CsvOptions::new().with_has_headers(false));
    let utf8_ok = matches!(
        utf8_reader.read_record(),
        Err(e) if matches!(e.kind(), CsvErrorKind::InvalidUtf8)
    );

    // dotrs ファサード経由の名前空間解決確認
    let facade_kv = FacadeText::KeyValueDocument::parse("k=v");
    let facade_csv = FacadeText::Csv::CsvWriter::write_to_string(
        FacadeText::Csv::CsvOptions::new(),
        None,
        &[&[format!("v={}", facade_kv.as_ref().map_or("", |d| d.get("k").unwrap_or(""))).as_str()]],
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

pub fn run() {
    test_ini_nondestructive();
    test_dotenv_and_properties();
    test_csv_streaming_and_chunks();
    test_csv_writer_tsv_and_errors();
}
