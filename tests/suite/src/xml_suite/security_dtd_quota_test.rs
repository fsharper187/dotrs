use alloc::string::String;
use dotrs::System::Xml::*;

use super::TestHarness;

pub(crate) fn run(h: &mut TestHarness) {
    // 1. DtdPolicy::Prohibit（既定）: <!DOCTYPE 即時拒否
    let simple_dtd = "<!DOCTYPE root [<!ENTITY greet \"hello\">]><root>&greet;</root>";
    let prohibit_res = XDocument::parse(simple_dtd);
    h.check_err_kind(
        &prohibit_res,
        XmlErrorKind::DtdProhibited,
        "DTD 既定(Prohibit): <!DOCTYPE を即時拒否",
    );

    // 2. DtdPolicy::Ignore: 内部サブセット付き DOCTYPE を外部アクセスゼロで安全スキップ
    let ignore_settings = XmlReaderSettings::new().with_dtd_policy(DtdPolicy::Ignore);
    let ignore_ok = XDocument::parse_with_settings(
        "<!DOCTYPE root SYSTEM \"http://example.invalid/evil.dtd\" [<!ENTITY x \"ignored\">]><root>safe</root>",
        &ignore_settings,
    );
    h.check(
        ignore_ok
            .as_ref()
            .ok()
            .and_then(XDocument::root)
            .map(XElement::value)
            .as_deref()
            == Some("safe")
            && ignore_ok
                .as_ref()
                .ok()
                .and_then(XDocument::document_type)
                .is_none(),
        "DTD(Ignore): 外部識別子・内部サブセットを安全に読み飛ばし DocumentType 非生成",
    );

    let ignore_undef = XDocument::parse_with_settings(
        "<!DOCTYPE root [<!ENTITY x \"ignored\">]><root>&x;</root>",
        &ignore_settings,
    );
    h.check_err_kind(
        &ignore_undef,
        XmlErrorKind::UndefinedEntity,
        "DTD(Ignore): 未展開のカスタム実体参照は UndefinedEntity エラー",
    );

    // 3. DtdPolicy::AllowInternalEntities: 正常内部実体展開（テキスト・属性・ウェルフォームド要素）
    let allow_settings = XmlReaderSettings::new().with_dtd_policy(DtdPolicy::AllowInternalEntities);
    let ok_ent = XDocument::parse_with_settings(
        "<!DOCTYPE r [<!ENTITY hi \"こんにちは\"><!ENTITY tag \"<b>ok</b>\">]><r a=\"&hi;\">&hi;/&tag;</r>",
        &allow_settings,
    );
    let ent_verified = ok_ent
        .as_ref()
        .ok()
        .and_then(XDocument::root)
        .is_some_and(|r| {
            r.attribute_value(&XName::local("a")) == Some("こんにちは")
                && r.element_by_local("b").map(XElement::value).as_deref() == Some("ok")
                && r.value() == "こんにちは/ok"
        });
    h.check(
        ent_verified,
        "DTD(AllowInternalEntities): 内部一般実体の属性・テキスト・要素展開",
    );

    // 同名宣言の先勝ち規則
    let first_wins = XDocument::parse_with_settings(
        "<!DOCTYPE r [<!ENTITY v \"first\"><!ENTITY v \"second\">]><r>&v;</r>",
        &allow_settings,
    );
    h.check(
        first_wins
            .ok()
            .and_then(|d| d.root().map(XElement::value))
            .as_deref()
            == Some("first"),
        "DTD(AllowInternalEntities): 同名 ENTITY 宣言は先頭定義優先",
    );

    // 実体展開内の不正未閉じタグはエラー
    let bad_tag_ent = XDocument::parse_with_settings(
        "<!DOCTYPE r [<!ENTITY broken \"<b>unclosed\">]><r>&broken;</r>",
        &allow_settings,
    );
    h.check_err_kind(
        &bad_tag_ent,
        XmlErrorKind::MismatchedEndTag,
        "DTD(AllowInternalEntities): 実体展開内の開始/終了タグ不一致を拒否",
    );

    // 3 段ネスト内部実体展開時に連続する Text ノードが単一ノードへ結合されること
    let nested_ent_xml =
        "<!DOCTYPE r [<!ENTITY a \"A\"><!ENTITY b \"[&a;]\"><!ENTITY c \"(&b;-&a;)\">]><r>&c;</r>";
    let mut nested_reader =
        XmlReader::create_from_str_with_settings(nested_ent_xml, allow_settings.clone());
    let mut text_nodes = alloc::vec::Vec::new();
    let mut nested_read_ok = false;
    if let Ok(ref mut r) = nested_reader {
        nested_read_ok = true;
        loop {
            match r.read() {
                Ok(true) => {
                    if r.node_type() == XmlNodeType::Text {
                        text_nodes.push(String::from(r.value()));
                    }
                }
                Ok(false) => break,
                Err(_) => {
                    nested_read_ok = false;
                    break;
                }
            }
        }
    }
    h.check(
        nested_read_ok
            && text_nodes.len() == 1
            && text_nodes.first().map(String::as_str) == Some("([A]-A)"),
        "DTD(AllowInternalEntities): 3 段ネスト内部一般実体の連続テキストを単一 Text ノードへ結合",
    );

    // 4. XXE 防御（SYSTEM / PUBLIC / NDATA / パラメータ実体 %）
    let xxe_file = "<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>";
    h.check_err_kind(
        &XDocument::parse_with_settings(xxe_file, &allow_settings),
        XmlErrorKind::ExternalEntityProhibited,
        "XXE 防御: SYSTEM file:// 外部実体を即時拒否",
    );
    let xxe_http = "<!DOCTYPE r [<!ENTITY x SYSTEM \"http://127.0.0.1/secret\">]><r>&x;</r>";
    h.check_err_kind(
        &XDocument::parse_with_settings(xxe_http, &allow_settings),
        XmlErrorKind::ExternalEntityProhibited,
        "XXE 防御: SYSTEM http:// 外部実体を即時拒否",
    );
    let xxe_public =
        "<!DOCTYPE r [<!ENTITY x PUBLIC \"-//W3C//TEST\" \"http://example.invalid/x\">]><r>&x;</r>";
    h.check_err_kind(
        &XDocument::parse_with_settings(xxe_public, &allow_settings),
        XmlErrorKind::ExternalEntityProhibited,
        "XXE 防御: PUBLIC 外部実体を即時拒否",
    );
    let xxe_ndata = "<!DOCTYPE r [<!ENTITY img \"bin\" NDATA gif>]><r/>";
    h.check_err_kind(
        &XDocument::parse_with_settings(xxe_ndata, &allow_settings),
        XmlErrorKind::ExternalEntityProhibited,
        "XXE 防御: NDATA 解析対象外実体を即時拒否",
    );
    let xxe_pe_decl = "<!DOCTYPE r [<!ENTITY % pe \"foo\">]><r/>";
    h.check_err_kind(
        &XDocument::parse_with_settings(xxe_pe_decl, &allow_settings),
        XmlErrorKind::ExternalEntityProhibited,
        "XXE 防御: パラメータ実体宣言 <!ENTITY % ...> を即時拒否",
    );
    let xxe_ext_dtd = "<!DOCTYPE r SYSTEM \"http://example.invalid/a.dtd\"><r/>";
    h.check_err_kind(
        &XDocument::parse_with_settings(xxe_ext_dtd, &allow_settings),
        XmlErrorKind::ExternalEntityProhibited,
        "XXE 防御: 外部 DOCTYPE SYSTEM を即時拒否",
    );

    // 5. 循環実体参照の即時遮断
    let self_cycle = "<!DOCTYPE r [<!ENTITY a \"&a;\">]><r>&a;</r>";
    h.check_err_kind(
        &XDocument::parse_with_settings(self_cycle, &allow_settings),
        XmlErrorKind::CyclicEntity,
        "循環実体遮断: 自己循環 &a; -> &a; をテキストで即時遮断",
    );
    let mutual_cycle = "<!DOCTYPE r [<!ENTITY a \"&b;\"><!ENTITY b \"&a;\">]><r>&a;</r>";
    h.check_err_kind(
        &XDocument::parse_with_settings(mutual_cycle, &allow_settings),
        XmlErrorKind::CyclicEntity,
        "循環実体遮断: 相互循環 &a; <-> &b; をテキストで即時遮断",
    );
    let attr_cycle = "<!DOCTYPE r [<!ENTITY a \"&b;\"><!ENTITY b \"&a;\">]><r k=\"&a;\"/>";
    h.check_err_kind(
        &XDocument::parse_with_settings(attr_cycle, &allow_settings),
        XmlErrorKind::CyclicEntity,
        "循環実体遮断: 属性値内の相互循環を即時遮断",
    );

    // 6. Billion Laughs（指数展開 DoS）遮断
    let lol_xml = concat!(
        "<!DOCTYPE lolz [",
        "<!ENTITY lol \"lol\">",
        "<!ENTITY lol2 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">",
        "<!ENTITY lol3 \"&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;\">",
        "<!ENTITY lol4 \"&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;\">",
        "<!ENTITY lol5 \"&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;\">",
        "<!ENTITY lol6 \"&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;\">",
        "<!ENTITY lol7 \"&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;\">",
        "]><lolz>&lol7;</lolz>"
    );
    let mut strict_chars = XmlQuota::new();
    strict_chars.max_characters_from_entities = 2_000;
    let lol_res1 = XDocument::parse_with_settings(
        lol_xml,
        &XmlReaderSettings::new()
            .with_dtd_policy(DtdPolicy::AllowInternalEntities)
            .with_quota(strict_chars),
    );
    h.check_err_kind(
        &lol_res1,
        XmlErrorKind::QuotaExceeded,
        "Billion Laughs 防御: max_characters_from_entities で即時遮断",
    );

    let mut strict_exp = XmlQuota::new();
    strict_exp.max_entity_expansions = 50;
    let lol_res2 = XDocument::parse_with_settings(
        lol_xml,
        &XmlReaderSettings::new()
            .with_dtd_policy(DtdPolicy::AllowInternalEntities)
            .with_quota(strict_exp),
    );
    h.check_err_kind(
        &lol_res2,
        XmlErrorKind::QuotaExceeded,
        "Billion Laughs 防御: max_entity_expansions で即時遮断",
    );

    let mut strict_ent_depth = XmlQuota::new();
    strict_ent_depth.max_entity_depth = 3;
    let lol_res3 = XDocument::parse_with_settings(
        lol_xml,
        &XmlReaderSettings::new()
            .with_dtd_policy(DtdPolicy::AllowInternalEntities)
            .with_quota(strict_ent_depth),
    );
    h.check_err_kind(
        &lol_res3,
        XmlErrorKind::QuotaExceeded,
        "Billion Laughs 防御: max_entity_depth で即時遮断",
    );

    // 7. XmlQuota: max_depth / max_attributes_per_element / max_name_length / max_characters_in_document / max_nodes
    let mut q_depth = XmlQuota::new();
    q_depth.max_depth = 3;
    h.check_err_kind(
        &XDocument::parse_with_settings(
            "<a><b><c><d/></c></b></a>",
            &XmlReaderSettings::new().with_quota(q_depth),
        ),
        XmlErrorKind::QuotaExceeded,
        "XmlQuota: max_depth 超過遮断",
    );

    let mut q_attr = XmlQuota::new();
    q_attr.max_attributes_per_element = 2;
    h.check_err_kind(
        &XDocument::parse_with_settings(
            "<r a=\"1\" b=\"2\" c=\"3\"/>",
            &XmlReaderSettings::new().with_quota(q_attr),
        ),
        XmlErrorKind::QuotaExceeded,
        "XmlQuota: max_attributes_per_element 超過遮断",
    );

    let mut q_name = XmlQuota::new();
    q_name.max_name_length = 4;
    h.check_err_kind(
        &XDocument::parse_with_settings("<abcdef/>", &XmlReaderSettings::new().with_quota(q_name)),
        XmlErrorKind::QuotaExceeded,
        "XmlQuota: max_name_length 超過遮断",
    );

    let mut q_chars = XmlQuota::new();
    q_chars.max_characters_in_document = 10;
    h.check_err_kind(
        &XDocument::parse_with_settings(
            "<root>1234567890</root>",
            &XmlReaderSettings::new().with_quota(q_chars),
        ),
        XmlErrorKind::QuotaExceeded,
        "XmlQuota: max_characters_in_document 超過遮断",
    );

    let mut q_nodes = XmlQuota::new();
    q_nodes.max_nodes = 3;
    h.check_err_kind(
        &XDocument::parse_with_settings(
            "<r><a/><b/><c/></r>",
            &XmlReaderSettings::new().with_quota(q_nodes),
        ),
        XmlErrorKind::QuotaExceeded,
        "XmlQuota: max_nodes 超過遮断",
    );

    // 8. 非許容文字（生バイト・数値文字参照）
    h.check_err_kind(
        &XDocument::parse("<r>a\x00b</r>"),
        XmlErrorKind::InvalidCharacter,
        "文字規則: 生 NUL (0x00) 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<r>a\x08b</r>"),
        XmlErrorKind::InvalidCharacter,
        "文字規則: 生 C0 制御文字 (0x08) 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<r>&#x0;</r>"),
        XmlErrorKind::InvalidCharacter,
        "文字規則: 数値文字参照 &#x0; 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<r>&#x0B;</r>"),
        XmlErrorKind::InvalidCharacter,
        "文字規則: 数値文字参照 &#x0B; 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<r>&#xD800;</r>"),
        XmlErrorKind::InvalidCharacter,
        "文字規則: サロゲート &#xD800; 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<r>&#xFFFE;</r>"),
        XmlErrorKind::InvalidCharacter,
        "文字規則: 非文字 &#xFFFE; 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<r>&#xFFFF;</r>"),
        XmlErrorKind::InvalidCharacter,
        "文字規則: 非文字 &#xFFFF; 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<r>&#X41;</r>"),
        XmlErrorKind::SyntaxError,
        "文字規則: 大文字接頭辞 &#X41; 拒否",
    );

    // 9. コメント・CDATA・PI・XML 宣言・タグ構造違反
    h.check_err_kind(
        &XDocument::parse("<r><!-- a--b --></r>"),
        XmlErrorKind::InvalidComment,
        "構文規則: コメント内 '--' 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<r><!-- a---></r>"),
        XmlErrorKind::InvalidComment,
        "構文規則: コメント末尾 '--->' 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<r>abc]]>def</r>"),
        XmlErrorKind::InvalidCData,
        "構文規則: 通常テキスト内 ']]>' 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<r><?xml version=\"1.0\"?></r>"),
        XmlErrorKind::InvalidXmlDeclaration,
        "構文規則: 先頭以外の <?xml 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<r><?XML version=\"1.0\"?></r>"),
        XmlErrorKind::InvalidXmlDeclaration,
        "構文規則: 大文字 <?XML 拒否",
    );
    h.check_err_kind(
        &XDocument::parse(" <?xml version=\"1.0\"?><r/>"),
        XmlErrorKind::InvalidXmlDeclaration,
        "構文規則: 先頭空白後の <?xml 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<r><?pi unclosed"),
        XmlErrorKind::InvalidProcessingInstruction,
        "構文規則: 未閉じ PI 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<a><b></a>"),
        XmlErrorKind::MismatchedEndTag,
        "構文規則: タグ不一致 <a><b></a> 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<a><b></b>"),
        XmlErrorKind::UnclosedElement,
        "構文規則: 未閉じ要素 <a> 拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<r a=\"1\" a=\"2\"/>"),
        XmlErrorKind::DuplicateAttribute,
        "構文規則: 同名属性重複拒否",
    );
    h.check_err_kind(
        &XDocument::parse("<r a=\"x<y\"/>"),
        XmlErrorKind::SyntaxError,
        "構文規則: 属性値内生 '<' 拒否",
    );

    // 10. XmlWriter 側の不正コンテンツ拒否
    let mut bw = XmlWriter::new_string();
    let _ = bw.write_start_element("r");
    h.check_err_kind(
        &bw.write_comment("a--b"),
        XmlErrorKind::InvalidComment,
        "XmlWriter: コメント内 '--' 拒否",
    );
    h.check_err_kind(
        &bw.write_cdata("x]]>y"),
        XmlErrorKind::InvalidCData,
        "XmlWriter: CDATA 内 ']]>' 拒否",
    );
    h.check_err_kind(
        &bw.write_processing_instruction("XML", "a"),
        XmlErrorKind::InvalidProcessingInstruction,
        "XmlWriter: PI ターゲット 'XML' 拒否",
    );
    h.check_err_kind(
        &bw.write_processing_instruction("app", "a?>b"),
        XmlErrorKind::InvalidProcessingInstruction,
        "XmlWriter: PI データ内 '?>' 拒否",
    );

    // 11. エラー診断情報（行・列・要素パス）確認
    let diag_xml = "<configuration>\n  <system.web>\n    <compilation>\n      <bad></wrong>\n    </compilation>\n  </system.web>\n</configuration>";
    let diag_err = XDocument::parse(diag_xml);
    let diag_ok = diag_err.err().is_some_and(|e| {
        e.kind() == XmlErrorKind::MismatchedEndTag
            && e.line() == Some(4)
            && e.path()
                .is_some_and(|p| p == "/configuration/system.web/compilation/bad")
    });
    h.check(
        diag_ok,
        "エラー診断: 行番号(4行目)と要素パス(/configuration/system.web/compilation/bad)付与",
    );

    // 12. 正常系: 数値文字参照による Unicode 文字（日本語・絵文字）
    let mut ref_doc = String::from("<r>");
    ref_doc.push_str("&#x3042;&#65;&#x1F600;");
    ref_doc.push_str("</r>");
    h.check(
        XDocument::parse(&ref_doc)
            .ok()
            .and_then(|d| d.root().map(XElement::value))
            .as_deref()
            == Some("あA\u{1F600}"),
        "文字参照: 16進/10進/BMP外数値文字参照の正常復元",
    );
}
