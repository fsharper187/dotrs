use alloc::vec::Vec;
use dotrs::System::Text::Encoding;
use dotrs::System::Xml::*;

use super::TestHarness;

fn check_roundtrip_encoding(
    h: &mut TestHarness,
    enc: XmlEncoding,
    sample_xml: &str,
    expected_text: &str,
    label: &str,
) {
    let doc = match XDocument::parse(sample_xml) {
        Ok(d) => d,
        Err(_) => {
            h.check(false, label);
            return;
        }
    };
    let bytes = match doc.to_xml_bytes(enc, SaveOptions::DisableFormatting) {
        Ok(b) => b,
        Err(_) => {
            h.check(false, label);
            return;
        }
    };
    let reloaded = XDocument::load_bytes(&bytes);
    let ok = reloaded
        .as_ref()
        .ok()
        .and_then(XDocument::root)
        .map(XElement::value)
        .as_deref()
        == Some(expected_text);
    h.check(ok, label);
}

pub(crate) fn run(h: &mut TestHarness) {
    let jp_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><msg>日本語テスト：東京・大阪㈱①</msg>";
    let jp_text = "日本語テスト：東京・大阪㈱①";

    // 1. UTF-8 BOM あり / なし
    let mut utf8_bom = b"\xEF\xBB\xBF".to_vec();
    utf8_bom.extend_from_slice(jp_xml.as_bytes());
    let mut r_bom = XmlReader::create_from_bytes(&utf8_bom);
    let bom_ok = match r_bom.as_mut() {
        Ok(r) => {
            r.detected_encoding() == XmlEncoding::Utf8Bom
                && r.raw_bom() == b"\xEF\xBB\xBF"
                && r.read().is_ok()
                && r.move_to_content().is_ok()
                && r.read_element_content_as_string().ok().as_deref() == Some(jp_text)
        }
        Err(_) => false,
    };
    h.check(bom_ok, "Encoding: UTF-8 BOM 自動判別・除去・日本語デコード");

    let bom_reject = XmlReader::create_from_bytes_with_settings(
        &utf8_bom,
        XmlReaderSettings::new().with_bom_policy(BomPolicy::Reject),
    );
    h.check(
        bom_reject.is_err_and(|e| e.kind() == XmlErrorKind::UnexpectedBom),
        "Encoding: BomPolicy::Reject で UTF-8 BOM を拒否",
    );
    check_roundtrip_encoding(
        h,
        XmlEncoding::Utf8,
        jp_xml,
        jp_text,
        "Encoding: UTF-8 (BOM なし) 往復",
    );
    check_roundtrip_encoding(
        h,
        XmlEncoding::Utf8Bom,
        jp_xml,
        jp_text,
        "Encoding: UTF-8 (BOM あり) 往復",
    );

    // 2. UTF-16LE / UTF-16BE（BOM あり / BOM なし 4 バイト境界自動判別）
    let jp_xml_u16 =
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?><msg>日本語テスト：東京・大阪㈱①</msg>";
    let utf16le_no_bom = Encoding::Utf16Le.encode(jp_xml_u16).unwrap_or_default();
    let utf16be_no_bom = Encoding::Utf16Be.encode(jp_xml_u16).unwrap_or_default();
    let mut utf16le_bom = b"\xFF\xFE".to_vec();
    utf16le_bom.extend_from_slice(&utf16le_no_bom);
    let mut utf16be_bom = b"\xFE\xFF".to_vec();
    utf16be_bom.extend_from_slice(&utf16be_no_bom);

    let r_le_bom = XmlReader::create_from_bytes(&utf16le_bom);
    h.check(
        r_le_bom.is_ok_and(|mut r| {
            r.detected_encoding() == XmlEncoding::Utf16LeBom
                && r.read().is_ok()
                && r.move_to_content().is_ok()
                && r.read_element_content_as_string().ok().as_deref() == Some(jp_text)
        }),
        "Encoding: UTF-16LE BOM 自動判別・日本語デコード",
    );
    let r_be_bom = XmlReader::create_from_bytes(&utf16be_bom);
    h.check(
        r_be_bom.is_ok_and(|mut r| {
            r.detected_encoding() == XmlEncoding::Utf16BeBom
                && r.read().is_ok()
                && r.move_to_content().is_ok()
                && r.read_element_content_as_string().ok().as_deref() == Some(jp_text)
        }),
        "Encoding: UTF-16BE BOM 自動判別・日本語デコード",
    );
    let r_le_nb = XmlReader::create_from_bytes(&utf16le_no_bom);
    h.check(
        r_le_nb.is_ok_and(|mut r| {
            r.detected_encoding() == XmlEncoding::Utf16Le
                && r.read().is_ok()
                && r.move_to_content().is_ok()
                && r.read_element_content_as_string().ok().as_deref() == Some(jp_text)
        }),
        "Encoding: BOM なし UTF-16LE (3C 00 3F 00) 自動判別",
    );
    let r_be_nb = XmlReader::create_from_bytes(&utf16be_no_bom);
    h.check(
        r_be_nb.is_ok_and(|mut r| {
            r.detected_encoding() == XmlEncoding::Utf16Be
                && r.read().is_ok()
                && r.move_to_content().is_ok()
                && r.read_element_content_as_string().ok().as_deref() == Some(jp_text)
        }),
        "Encoding: BOM なし UTF-16BE (00 3C 00 3F) 自動判別",
    );
    check_roundtrip_encoding(
        h,
        XmlEncoding::Utf16Le,
        jp_xml,
        jp_text,
        "Encoding: UTF-16LE (BOM なし) 往復",
    );
    check_roundtrip_encoding(
        h,
        XmlEncoding::Utf16LeBom,
        jp_xml,
        jp_text,
        "Encoding: UTF-16LE (BOM あり) 往復",
    );
    check_roundtrip_encoding(
        h,
        XmlEncoding::Utf16Be,
        jp_xml,
        jp_text,
        "Encoding: UTF-16BE (BOM なし) 往復",
    );
    check_roundtrip_encoding(
        h,
        XmlEncoding::Utf16BeBom,
        jp_xml,
        jp_text,
        "Encoding: UTF-16BE (BOM あり) 往復",
    );

    // 3. Shift_JIS / Windows-31J / CP932（dotrs Encoding 連携）
    let sjis_src = "<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><doc><title>日本語CP932</title><sym>㈱①髙</sym></doc>";
    let sjis_bytes = Encoding::ShiftJis.encode(sjis_src).unwrap_or_default();
    let sjis_doc = XDocument::load_bytes(&sjis_bytes);
    let sjis_ok = sjis_doc
        .as_ref()
        .ok()
        .and_then(XDocument::root)
        .is_some_and(|r| {
            r.element_by_local("title").map(XElement::value).as_deref() == Some("日本語CP932")
                && r.element_by_local("sym").map(XElement::value).as_deref() == Some("㈱①髙")
        });
    h.check(
        sjis_ok,
        "Encoding: Shift_JIS (CP932 拡張文字含む) 自動判別デコード",
    );

    let cp932_decl = "<?xml version=\"1.0\" encoding=\"Windows-31J\"?><v>確認①</v>";
    let cp932_bytes = Encoding::ShiftJis.encode(cp932_decl).unwrap_or_default();
    h.check(
        XDocument::load_bytes(&cp932_bytes)
            .ok()
            .and_then(|d| d.root().map(XElement::value))
            .as_deref()
            == Some("確認①"),
        "Encoding: Windows-31J 宣言ラベル自動判別",
    );
    check_roundtrip_encoding(
        h,
        XmlEncoding::ShiftJis,
        jp_xml,
        jp_text,
        "Encoding: Shift_JIS 書出→再読込往復",
    );

    // 4. EUC-JP / ISO-2022-JP / ISO-8859-1 / US-ASCII
    let euc_src = "<?xml version=\"1.0\" encoding=\"EUC-JP\"?><msg>日本語EUCテスト</msg>";
    let euc_bytes = Encoding::EucJp.encode(euc_src).unwrap_or_default();
    h.check(
        XDocument::load_bytes(&euc_bytes)
            .ok()
            .and_then(|d| d.root().map(XElement::value))
            .as_deref()
            == Some("日本語EUCテスト"),
        "Encoding: EUC-JP 自動判別デコード",
    );
    check_roundtrip_encoding(
        h,
        XmlEncoding::EucJp,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><msg>日本語EUC出力</msg>",
        "日本語EUC出力",
        "Encoding: EUC-JP 書出→再読込往復",
    );

    let jis_src = "<?xml version=\"1.0\" encoding=\"ISO-2022-JP\"?><msg>日本語JIS</msg>";
    let jis_bytes = Encoding::Iso2022Jp.encode(jis_src).unwrap_or_default();
    h.check(
        XDocument::load_bytes(&jis_bytes)
            .ok()
            .and_then(|d| d.root().map(XElement::value))
            .as_deref()
            == Some("日本語JIS"),
        "Encoding: ISO-2022-JP 自動判別デコード",
    );
    check_roundtrip_encoding(
        h,
        XmlEncoding::Iso2022Jp,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><msg>日本語JIS出力</msg>",
        "日本語JIS出力",
        "Encoding: ISO-2022-JP 書出→再読込往復",
    );

    let latin1_src = "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><msg>caf\u{00E9}</msg>";
    let latin1_bytes = Encoding::Latin1.encode(latin1_src).unwrap_or_default();
    h.check(
        XDocument::load_bytes(&latin1_bytes)
            .ok()
            .and_then(|d| d.root().map(XElement::value))
            .as_deref()
            == Some("café"),
        "Encoding: ISO-8859-1 (Latin-1) 自動判別デコード",
    );
    check_roundtrip_encoding(
        h,
        XmlEncoding::Latin1,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><msg>café</msg>",
        "café",
        "Encoding: ISO-8859-1 書出→再読込往復",
    );
    check_roundtrip_encoding(
        h,
        XmlEncoding::Ascii,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><msg>hello ASCII</msg>",
        "hello ASCII",
        "Encoding: US-ASCII 書出→再読込往復",
    );

    // 5. 無損失日本語バイト列 1 バイト一致往復
    let sjis_raw = "<?xml  version='1.0' encoding='Shift_JIS' ?>\r\n<r  a='1' >日本語</r>\r\n";
    let sjis_raw_bytes = Encoding::ShiftJis.encode(sjis_raw).unwrap_or_default();
    let sjis_ll = XDocument::load_bytes_lossless(&sjis_raw_bytes);
    let sjis_ll_bytes = sjis_ll.ok().and_then(|d| d.to_lossless_bytes().ok());
    h.check(
        sjis_ll_bytes.as_deref() == Some(sjis_raw_bytes.as_slice()),
        "Encoding: Shift_JIS 無損失バイト列 1 バイト完全一致往復",
    );

    // 6. BOM と XML 宣言 encoding の矛盾エラー検証
    let mut bad_utf8_bom = b"\xEF\xBB\xBF".to_vec();
    bad_utf8_bom.extend_from_slice(b"<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><r/>");
    let e1 = XDocument::load_bytes(&bad_utf8_bom);
    h.check_err_kind(
        &e1,
        XmlErrorKind::EncodingMismatch,
        "Encoding 矛盾: UTF-8 BOM + Shift_JIS 宣言を拒否",
    );

    let mut bad_utf16le_bom = b"\xFF\xFE".to_vec();
    bad_utf16le_bom.extend_from_slice(
        &Encoding::Utf16Le
            .encode("<?xml version=\"1.0\" encoding=\"UTF-8\"?><r/>")
            .unwrap_or_default(),
    );
    let e2 = XDocument::load_bytes(&bad_utf16le_bom);
    h.check_err_kind(
        &e2,
        XmlErrorKind::EncodingMismatch,
        "Encoding 矛盾: UTF-16LE BOM + UTF-8 宣言を拒否",
    );

    let mut bad_utf16be_bom = b"\xFE\xFF".to_vec();
    bad_utf16be_bom.extend_from_slice(
        &Encoding::Utf16Be
            .encode("<?xml version=\"1.0\" encoding=\"UTF-16LE\"?><r/>")
            .unwrap_or_default(),
    );
    let e3 = XDocument::load_bytes(&bad_utf16be_bom);
    h.check_err_kind(
        &e3,
        XmlErrorKind::EncodingMismatch,
        "Encoding 矛盾: UTF-16BE BOM + UTF-16LE 宣言を拒否",
    );

    let bad_utf16_ascii = b"<?xml version=\"1.0\" encoding=\"UTF-16\"?><r/>";
    let e4 = XDocument::load_bytes(bad_utf16_ascii);
    h.check_err_kind(
        &e4,
        XmlErrorKind::EncodingMismatch,
        "Encoding 矛盾: ASCII 先頭 + UTF-16 宣言を拒否",
    );

    // 7. XmlWriter での Shift_JIS バイト出力＆宣言自動書き換え
    let mut sw =
        XmlWriter::with_settings(XmlWriterSettings::new().with_encoding(XmlEncoding::ShiftJis));
    let _ = sw.write_start_document();
    let _ = sw.write_element_string("k", "漢字");
    let sw_bytes: Vec<u8> = sw.into_bytes().unwrap_or_default();
    let sw_re = XDocument::load_bytes(&sw_bytes);
    h.check(
        sw_re
            .as_ref()
            .ok()
            .and_then(XDocument::root)
            .map(XElement::value)
            .as_deref()
            == Some("漢字")
            && sw_re
                .as_ref()
                .ok()
                .and_then(XDocument::declaration)
                .and_then(|d| d.encoding.as_deref())
                == Some("Shift_JIS"),
        "XmlWriter: Shift_JIS バイト出力と XML 宣言 encoding 自動整合",
    );

    // 8. UTF-32 BOM 拒否
    let utf32_bom = b"\xFF\xFE\x00\x00<\x00\x00\x00";
    let e5 = XDocument::load_bytes(utf32_bom);
    h.check_err_kind(
        &e5,
        XmlErrorKind::UnsupportedEncoding,
        "Encoding: UTF-32 BOM を安全に UnsupportedEncoding 拒否",
    );
}
