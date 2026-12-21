use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::IO::{Cursor, TempDirectory};
use dotrs::System::Xml::*;
use dotrs::System::{DateOnly, JstDateTime, OffsetDateTime, TimeOnly, TimeSpan, UtcDateTime};

use super::TestHarness;

struct ServerConfig {
    name: String,
    port: u16,
    enabled: bool,
    timeout: TimeSpan,
    created: UtcDateTime,
}

impl FromXml for ServerConfig {
    fn from_xml_element(element: &XElement) -> XmlResult<Self> {
        let mut dec = XmlElementDecoder::from_element(element);
        let name = dec.require_attr("name", |s| Ok(String::from(s)))?;
        let port = dec.require_child::<u16>("port")?;
        let enabled = dec.require_child::<bool>("enabled")?;
        let timeout = dec.require_child::<TimeSpan>("timeout")?;
        let created = dec.require_child::<UtcDateTime>("created")?;
        dec.finish_strict()?;
        Ok(Self {
            name,
            port,
            enabled,
            timeout,
            created,
        })
    }
}

impl ToXml for ServerConfig {
    fn to_xml_element(&self, name: XName) -> XElement {
        let mut root = XElement::new(name);
        root.set_attribute_value(XName::local("name"), Some(&self.name));
        root.add_element(self.port.to_xml_element(XName::local("port")));
        root.add_element(self.enabled.to_xml_element(XName::local("enabled")));
        root.add_element(self.timeout.to_xml_element(XName::local("timeout")));
        root.add_element(self.created.to_xml_element(XName::local("created")));
        root
    }
}

pub(crate) fn run(h: &mut TestHarness) {
    // 1. XmlConvert 名前エスケープ往復（空白・先頭数字・コロン・既存 _x0020_ 衝突・BMP 外絵文字）
    let enc_sp = XmlConvert::encode_name("order details");
    h.check(
        enc_sp == "order_x0020_details" && XmlConvert::decode_name(&enc_sp) == "order details",
        "XmlConvert: 空白入り名前の _x0020_ 往復",
    );
    let enc_digit = XmlConvert::encode_name("123item");
    h.check(
        enc_digit == "_x0031_23item" && XmlConvert::decode_name(&enc_digit) == "123item",
        "XmlConvert: 先頭数字名前のエスケープ往復",
    );
    let enc_colon_name = XmlConvert::encode_name("ns:item");
    let enc_colon_local = XmlConvert::encode_local_name("ns:item");
    h.check(
        enc_colon_name == "ns:item"
            && enc_colon_local == "ns_x003A_item"
            && XmlConvert::decode_name(&enc_colon_local) == "ns:item",
        "XmlConvert: encode_name vs encode_local_name のコロン扱いと大文字16進往復",
    );
    let enc_sym = XmlConvert::encode_name("Order Detail+1");
    h.check(
        enc_sym == "Order_x0020_Detail_x002B_1"
            && XmlConvert::decode_name(&enc_sym) == "Order Detail+1",
        "XmlConvert: 空白・記号の大文字16進エスケープ往復",
    );
    let collide = "a_x0020_b";
    let enc_col = XmlConvert::encode_name(collide);
    h.check(
        enc_col == "a_x005F_x0020_b" && XmlConvert::decode_name(&enc_col) == collide,
        "XmlConvert: 既存 _x0020_ パターン衝突退避（大文字16進）と可逆復元",
    );
    let enc_col_upper = XmlConvert::encode_name("_x005F_");
    h.check(
        enc_col_upper == "_x005F_x005F_" && XmlConvert::decode_name(&enc_col_upper) == "_x005F_",
        "XmlConvert: 既存 _x005F_ パターン衝突退避（大文字16進）と可逆復元",
    );
    let emoji_src = "item\u{1F680}";
    let enc_emoji = XmlConvert::encode_name(emoji_src);
    h.check(
        enc_emoji == "item_x0001F680_"
            && XmlConvert::decode_name(&enc_emoji) == emoji_src
            && XmlConvert::decode_name("item_x0001f680_") == emoji_src,
        "XmlConvert: 非 BMP 文字の 8 桁大文字16進 (_x0001F680_) 往復と大小文字デコード",
    );
    h.check(
        XmlConvert::decode_name("_xd83d__xde00_") == "\u{1F600}"
            && XmlConvert::decode_name("_xD83D__xDE00_") == "\u{1F600}",
        "XmlConvert::decode_name: UTF-16 サロゲートペア連接表記（大小文字双方）の復元",
    );
    h.check(
        XmlConvert::verify_name("ns:ok").is_ok(),
        "XmlConvert::verify_name 正常",
    );
    h.check(
        XmlConvert::verify_nc_name("ns:bad").is_err(),
        "XmlConvert::verify_nc_name コロン拒否",
    );
    h.check(
        XmlConvert::verify_xml_chars("a\tb\nc\r").is_ok(),
        "XmlConvert::verify_xml_chars 正常",
    );
    h.check(
        XmlConvert::verify_xml_chars("a\x00b").is_err(),
        "XmlConvert::verify_xml_chars NUL 拒否",
    );

    // 2. XSD boolean / 整数 / float / double（INF / -INF / NaN 厳格）
    h.check(
        XmlConvert::to_boolean(" true ") == Ok(true),
        "XmlConvert::to_boolean(' true ')",
    );
    h.check(
        XmlConvert::to_boolean("\t1\n") == Ok(true),
        "XmlConvert::to_boolean('1')",
    );
    h.check(
        XmlConvert::to_boolean("false") == Ok(false),
        "XmlConvert::to_boolean('false')",
    );
    h.check(
        XmlConvert::to_boolean("0") == Ok(false),
        "XmlConvert::to_boolean('0')",
    );
    h.check(
        XmlConvert::to_boolean("TRUE").is_err(),
        "XmlConvert::to_boolean('TRUE') 拒否",
    );
    h.check(
        XmlConvert::format_boolean(true) == "true",
        "XmlConvert::format_boolean(true)",
    );

    h.check(XmlConvert::to_i32(" -42 ") == Ok(-42), "XmlConvert::to_i32");
    h.check(
        XmlConvert::to_i64("9223372036854775807") == Ok(i64::MAX),
        "XmlConvert::to_i64 MAX",
    );
    h.check(
        XmlConvert::to_u64("18446744073709551615") == Ok(u64::MAX),
        "XmlConvert::to_u64 MAX",
    );

    h.check(
        XmlConvert::to_f64("INF").is_ok_and(|v| v.is_infinite() && v.is_sign_positive()),
        "XmlConvert::to_f64('INF')",
    );
    h.check(
        XmlConvert::to_f64("-INF").is_ok_and(|v| v.is_infinite() && v.is_sign_negative()),
        "XmlConvert::to_f64('-INF')",
    );
    h.check(
        XmlConvert::to_f64("NaN").is_ok_and(f64::is_nan),
        "XmlConvert::to_f64('NaN')",
    );
    h.check(
        XmlConvert::to_f64("+INF").is_err(),
        "XmlConvert::to_f64('+INF') 拒否",
    );
    h.check(
        XmlConvert::to_f64("Infinity").is_err(),
        "XmlConvert::to_f64('Infinity') 拒否",
    );
    h.check(
        XmlConvert::to_f32("nan").is_err(),
        "XmlConvert::to_f32('nan') 拒否",
    );
    h.check(
        XmlConvert::format_f64(f64::INFINITY) == "INF"
            && XmlConvert::format_f64(f64::NEG_INFINITY) == "-INF"
            && XmlConvert::format_f64(f64::NAN) == "NaN",
        "XmlConvert::format_f64 特殊値整形",
    );

    // 3. dotrs 日時 5 型＆TimeSpan 往復
    let utc = UtcDateTime::from_ymd_hms(2026, 12, 21, 4, 5, 6);
    h.check(
        utc.is_some_and(|u| {
            XmlConvert::to_utc_date_time(&XmlConvert::format_utc_date_time(u)) == Ok(u)
        }),
        "XmlConvert: UtcDateTime 往復",
    );
    let odt = OffsetDateTime::from_ymd_hms_offset(2026, 12, 21, 13, 5, 6, 540);
    h.check(
        odt.is_some_and(|o| {
            XmlConvert::to_offset_date_time(&XmlConvert::format_offset_date_time(o))
                .is_ok_and(|r| r.exact_eq(&o))
        }),
        "XmlConvert: OffsetDateTime 往復",
    );
    let jst = JstDateTime::from_ymd_hms(2026, 12, 21, 13, 5, 6);
    h.check(
        jst.is_some_and(|j| {
            XmlConvert::to_jst_date_time(&XmlConvert::format_jst_date_time(j)) == Ok(j)
        }),
        "XmlConvert: JstDateTime 往復",
    );
    let d_only = DateOnly::from_ymd(2026, 12, 21);
    h.check(
        d_only.is_some_and(|d| XmlConvert::to_date_only(&XmlConvert::format_date_only(d)) == Ok(d)),
        "XmlConvert: DateOnly 往復",
    );
    let t_only = TimeOnly::from_hms_milli(13, 5, 6, 250);
    h.check(
        t_only.is_some_and(|t| XmlConvert::to_time_only(&XmlConvert::format_time_only(t)) == Ok(t)),
        "XmlConvert: TimeOnly 往復",
    );
    let span = TimeSpan::from_days(2)
        + TimeSpan::from_hours(3)
        + TimeSpan::from_minutes(4)
        + TimeSpan::from_secs(5)
        + TimeSpan::from_millis(500);
    let span_str = XmlConvert::format_time_span(span);
    h.check(
        span_str == "P2DT3H4M5.5S" && XmlConvert::to_time_span(&span_str) == Ok(span),
        "XmlConvert: TimeSpan ISO 8601 (P2DT3H4M5.5S) 往復",
    );
    h.check(
        XmlConvert::format_time_span(TimeSpan::ZERO) == "PT0S"
            && XmlConvert::to_time_span("PT0S") == Ok(TimeSpan::ZERO)
            && XmlConvert::to_time_span("-PT1H30M")
                == Ok(-(TimeSpan::from_hours(1) + TimeSpan::from_minutes(30))),
        "XmlConvert: TimeSpan ゼロ・負値期間往復",
    );
    let expected_ym = TimeSpan::from_days(365 + 60 + 3) + TimeSpan::from_hours(4);
    h.check(
        XmlConvert::to_time_span("P1Y2M3DT4H") == Ok(expected_ym),
        "XmlConvert: TimeSpan 年・月換算 (P1Y2M3DT4H -> 365+60+3日+4時間)",
    );

    // 4. XPath サブセット
    let xp_xml = r#"
<configuration xmlns:w="urn:web">
  <services>
    <service name="api" port="8080"><status>up</status></service>
    <service name="web" port="8443"><status>ready</status></service>
    <w:handler id="h1">ok</w:handler>
  </services>
  <items><item>first</item><item>second</item></items>
</configuration>"#;
    let xp_doc = XDocument::parse(xp_xml);
    if let Ok(ref d) = xp_doc {
        let mut ns_map = XmlNamespaceMap::new();
        ns_map.add_namespace("web", "urn:web");

        h.check(
            d.xpath_value("/configuration/services/service[@name='web']/@port")
                .ok()
                .flatten()
                .as_deref()
                == Some("8443"),
            "XPath: 属性一致述語 [@name='web'] と属性取得 /@port",
        );
        h.check(
            d.xpath_value("//item[2]").ok().flatten().as_deref() == Some("second"),
            "XPath: 子孫検索 // と 1 始まり位置述語 [2]",
        );
        h.check(
            d.xpath_elements("/configuration/services/*")
                .is_ok_and(|v| v.len() == 3),
            "XPath: ワイルドカード *",
        );
        h.check(
            d.xpath_elements("./services/service")
                .is_ok_and(|v| v.len() == 2)
                || d.root().is_some_and(|r| {
                    r.xpath_elements("./services/service")
                        .is_ok_and(|v| v.len() == 2)
                }),
            "XPath: 相対パス ./services/service",
        );
        h.check(
            select_elements_with_ns(d, "//web:handler[@id='h1']", &ns_map)
                .is_ok_and(|v| v.len() == 1),
            "XPath: 名前空間マップ付き prefix:local 検索",
        );
        h.check(
            d.xpath_value("//{urn:web}handler")
                .ok()
                .flatten()
                .as_deref()
                == Some("ok"),
            "XPath: Clark 記法 {ns}local 検索",
        );
        h.check(
            d.xpath_elements("//service[status='ready']")
                .is_ok_and(|v| v.len() == 1),
            "XPath: 子要素テキスト一致述語 [status='ready']",
        );
        h.check(
            d.xpath_elements("//service[unclosed").is_err(),
            "XPath: 不正な述語を InvalidPath で拒否",
        );
    } else {
        h.check(false, "XPath: 前提パース失敗");
    }

    // 5. FromXml / ToXml 構造体変換と要素パス付きエラー
    let Some(created_dt) = UtcDateTime::from_ymd_hms(2026, 12, 21, 0, 0, 0) else {
        h.check(false, "FromXml/ToXml: 日時生成失敗");
        return;
    };
    let cfg = ServerConfig {
        name: String::from("main"),
        port: 8443,
        enabled: true,
        timeout: TimeSpan::from_secs(30),
        created: created_dt,
    };
    let xml_str = to_xml_string("server", &cfg).unwrap_or_default();
    let decoded = from_xml_str::<ServerConfig>(&xml_str);
    h.check(
        decoded.is_ok_and(|c| {
            c.name == "main"
                && c.port == 8443
                && c.enabled
                && c.timeout == TimeSpan::from_secs(30)
                && c.created == created_dt
        }),
        "FromXml/ToXml: 構造体ラウンドトリップ",
    );

    let bad_cfg = "<server name=\"main\"><port>99999</port><enabled>true</enabled><timeout>PT30S</timeout><created>2026-12-21T00:00:00Z</created></server>";
    let bad_res = from_xml_str::<ServerConfig>(bad_cfg);
    h.check(
        bad_res.is_err_and(|e| {
            e.kind() == XmlErrorKind::ValueOutOfRange && e.path() == Some("/server/port")
        }),
        "FromXml: u16 範囲外エラーに要素パス '/server/port' を付与",
    );

    let missing_cfg = "<server name=\"main\"><enabled>true</enabled></server>";
    let miss_res = from_xml_str::<ServerConfig>(missing_cfg);
    h.check(
        miss_res.is_err_and(|e| {
            e.kind() == XmlErrorKind::PathNotFound && e.path() == Some("/server/port")
        }),
        "FromXml: 必須子要素欠落時に '/server/port' を付与",
    );

    // 6. ストリーム I/O（Cursor<Vec<u8>>）と一時ファイル・原子的保存 I/O
    if let Ok(doc) = XDocument::parse_lossless("<cfg>\n  <v>1</v>\n</cfg>\n") {
        let mut cursor = Cursor::new(Vec::new());
        let w_ok = write_lossless_to(&mut cursor, &doc).is_ok();
        let buf = cursor.into_inner();
        let mut r_cursor = Cursor::new(buf);
        let r_doc = read_lossless_from(&mut r_cursor);
        h.check(
            w_ok && r_doc
                .ok()
                .and_then(|d| d.to_lossless_string().ok())
                .as_deref()
                == Some("<cfg>\n  <v>1</v>\n</cfg>\n"),
            "IO: Cursor ストリーム無損失書込・読込往復",
        );

        let mut fmt_cur = Cursor::new(Vec::new());
        let fw_ok = write_to(&mut fmt_cur, &doc).is_ok();
        let mut fr_cur = Cursor::new(fmt_cur.into_inner());
        let fr_ok = read_from(&mut fr_cur).is_ok();
        h.check(fw_ok && fr_ok, "IO: Cursor ストリーム通常書込・読込往復");

        if let Ok(tmp) = TempDirectory::create() {
            let p1 = tmp.path().join("sample.xml");
            let p2 = tmp.path().join("atomic.xml");
            let p3 = tmp.path().join("sjis.xml");
            let s1 = save_file_lossless(&p1, &doc).is_ok()
                && load_file_lossless(&p1)
                    .ok()
                    .and_then(|d| d.to_lossless_string().ok())
                    .as_deref()
                    == Some("<cfg>\n  <v>1</v>\n</cfg>\n");
            let s2 = save_atomic_file(&p2, &doc).is_ok()
                && load_file(&p2)
                    .ok()
                    .and_then(|d| d.root().map(XElement::value))
                    .as_deref()
                    == Some("1");
            let s3 = save_file_with_encoding(&p3, &doc, XmlEncoding::ShiftJis, SaveOptions::None)
                .is_ok()
                && load_file(&p3).is_ok();
            h.check(s1, "File IO: save_file_lossless / load_file_lossless 往復");
            h.check(
                s2,
                "File IO: save_atomic_file / load_file 原子的保存・読込往復",
            );
            h.check(
                s3,
                "File IO: save_file_with_encoding(Shift_JIS) / load_file 自動判別往復",
            );
        } else {
            h.check(false, "File IO: TempDirectory 作成失敗");
        }
    } else {
        h.check(false, "IO: 前提パース失敗");
    }
}
