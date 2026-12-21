use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Xml::*;

use super::TestHarness;

fn collect_node_types(xml: &str, settings: XmlReaderSettings) -> XmlResult<Vec<XmlNodeType>> {
    let mut r = XmlReader::create_from_str_with_settings(xml, settings)?;
    let mut out = Vec::new();
    while r.read()? {
        out.push(r.node_type());
    }
    Ok(out)
}

pub(crate) fn run(h: &mut TestHarness) {
    // 1. 全ノード種別の XmlReader / XmlWriter 往復
    let mut w = XmlWriter::new_string();
    let write_ok = w.write_start_document_standalone(true).is_ok()
        && w.write_comment(" 宣言直後コメント ").is_ok()
        && w.write_processing_instruction("xml-stylesheet", "type=\"text/xsl\" href=\"a.xsl\"")
            .is_ok()
        && w.write_start_element("root").is_ok()
        && w.write_attribute_string("ver", "1.0").is_ok()
        && w.write_start_element("text").is_ok()
        && w.write_string("A & B < C > D\rE").is_ok()
        && w.write_end_element().is_ok()
        && w.write_start_element("raw").is_ok()
        && w.write_cdata("<tag>&raw;</tag>").is_ok()
        && w.write_end_element().is_ok()
        && w.write_start_element("empty").is_ok()
        && w.write_end_element().is_ok()
        && w.write_start_element("full_empty").is_ok()
        && w.write_full_end_element().is_ok()
        && w.write_end_document().is_ok();
    h.check(write_ok, "XmlWriter: 全ノード種別ストリーム書き出し");

    let built = w.into_string().unwrap_or_default();
    h.check(
        built.contains("standalone=\"yes\"")
            && built.contains("A &amp; B &lt; C &gt; D&#xD;E")
            && built.contains("<![CDATA[<tag>&raw;</tag>]]>")
            && built.contains("<empty />")
            && built.contains("<full_empty></full_empty>"),
        "XmlWriter: XML 宣言・エスケープ・空要素短縮/明示終了の出力確認",
    );

    let types = collect_node_types(&built, XmlReaderSettings::new());
    let has_all_types = types.as_ref().is_ok_and(|ts| {
        ts.contains(&XmlNodeType::XmlDeclaration)
            && ts.contains(&XmlNodeType::Comment)
            && ts.contains(&XmlNodeType::ProcessingInstruction)
            && ts.contains(&XmlNodeType::Element)
            && ts.contains(&XmlNodeType::Text)
            && ts.contains(&XmlNodeType::CDATA)
            && ts.contains(&XmlNodeType::EndElement)
    });
    h.check(
        has_all_types,
        "XmlReader: 全ノード種別（Decl/Comment/PI/Element/Text/CDATA/End）検出",
    );

    // 2. 属性改行・タブ往復と §3.3.3 正規化
    let mut aw = XmlWriter::new_string();
    let _ = aw.write_start_element("item");
    let _ = aw.write_attribute_string("ws", "a\tb\nc\rd\r\ne");
    let _ = aw.write_end_element();
    let aw_xml = aw.into_string().unwrap_or_default();
    h.check(
        aw_xml.contains("&#x9;") && aw_xml.contains("&#xA;") && aw_xml.contains("&#xD;"),
        "XmlWriter: 属性値中のタブ・LF・CR を文字参照へエスケープ",
    );
    let mut ar = XmlReader::create_from_str(&aw_xml);
    let attr_roundtrip = match ar.as_mut() {
        Ok(r) => r.read().is_ok() && r.get_attribute("ws") == Some("a\tb\nc\rd\r\ne"),
        Err(_) => false,
    };
    h.check(
        attr_roundtrip,
        "XmlReader/XmlWriter: 属性値内タブ・改行の完全往復保持",
    );

    let norm_xml = "<item raw=\"a\tb\nc\rd\r\ne\" esc=\"a&#x9;b&#xA;c&#xD;d\" />";
    let mut nr = XmlReader::create_from_str(norm_xml);
    let (raw_val, esc_val) = match nr.as_mut() {
        Ok(r) => {
            if r.read().is_ok() {
                (
                    r.get_attribute("raw").map(String::from),
                    r.get_attribute("esc").map(String::from),
                )
            } else {
                (None, None)
            }
        }
        Err(_) => (None, None),
    };
    h.check(
        raw_val.as_deref() == Some("a b c d e"),
        "XML 1.0 §3.3.3: 生の TAB/LF/CR/CRLF を半角空白へ正規化",
    );
    h.check(
        esc_val.as_deref() == Some("a\tb\nc\rd"),
        "XML 1.0 §3.3.3: 数値文字参照 &#x9;/&#xA;/&#xD; を保持",
    );

    // 3. §2.11 テキスト改行正規化
    let nl_xml = "<t>line1\r\nline2\rline3\nline4</t>";
    let mut nlr = XmlReader::create_from_str(nl_xml);
    let nl_val = match nlr.as_mut() {
        Ok(r) => {
            if r.read().is_ok() {
                r.read_element_content_as_string().ok()
            } else {
                None
            }
        }
        Err(_) => None,
    };
    h.check(
        nl_val.as_deref() == Some("line1\nline2\nline3\nline4"),
        "XML 1.0 §2.11: テキスト中 CRLF および単独 CR を LF へ正規化",
    );

    // 4. 深いネストの非再帰処理（120 段）
    let mut deep = String::new();
    for _ in 0..120 {
        deep.push_str("<n>");
    }
    deep.push_str("leaf");
    for _ in 0..120 {
        deep.push_str("</n>");
    }
    let mut dr = XmlReader::create_from_str(&deep);
    let mut max_depth = 0usize;
    let mut leaf_ok = false;
    if let Ok(ref mut r) = dr {
        while let Ok(true) = r.read() {
            if r.node_type() == XmlNodeType::Element && r.depth() > max_depth {
                max_depth = r.depth();
            }
            if r.node_type() == XmlNodeType::Text && r.value() == "leaf" {
                leaf_ok = r.depth() == 120;
            }
        }
    }
    h.check(
        max_depth == 119 && leaf_ok,
        "XmlReader: 120 段ネストの非再帰走査と深度検証",
    );

    // 5. ConformanceLevel: Document vs Fragment
    let frag = "<a/><b/>テキスト";
    let doc_err = collect_node_types(
        frag,
        XmlReaderSettings::new().with_conformance_level(ConformanceLevel::Document),
    );
    h.check_err_kind(
        &doc_err,
        XmlErrorKind::MultipleRootElements,
        "ConformanceLevel::Document: 複数ルート要素を拒否",
    );
    let frag_ok = collect_node_types(
        frag,
        XmlReaderSettings::new().with_conformance_level(ConformanceLevel::Fragment),
    );
    h.check(
        frag_ok.is_ok_and(|ts| ts.len() == 3),
        "ConformanceLevel::Fragment: 複数トップレベル要素とテキストを受理",
    );

    // 6. Document モード: ルート外テキスト・ルートなし拒否
    let out_txt = collect_node_types("outside<root/>", XmlReaderSettings::new());
    h.check_err_kind(
        &out_txt,
        XmlErrorKind::UnexpectedContentOutsideRoot,
        "Document モード: ルート外テキストを拒否",
    );
    let no_root = collect_node_types(
        "<?xml version=\"1.0\"?><!-- empty -->",
        XmlReaderSettings::new(),
    );
    h.check_err_kind(
        &no_root,
        XmlErrorKind::MissingRootElement,
        "Document モード: ルート要素なしを拒否",
    );

    // 7. Namespaces in XML 1.0: デフォルト xmlns は要素のみ適用・無接頭辞属性は空名前空間
    let ns_xml = "<root xmlns=\"urn:def\" a=\"1\" xmlns:p=\"urn:p\" p:b=\"2\"><child xmlns=\"\"><sub/></child><p:item/></root>";
    let mut nsr = XmlReader::create_from_str(ns_xml);
    let mut ns_checks = (false, false, false, false, false);
    if let Ok(ref mut r) = nsr {
        while let Ok(true) = r.read() {
            if r.node_type() == XmlNodeType::Element {
                match r.local_name() {
                    "root" => {
                        ns_checks.0 = r.namespace_uri() == "urn:def";
                        ns_checks.1 = r.get_attribute_ns("a", "") == Some("1")
                            && r.get_attribute_ns("a", "urn:def").is_none();
                        ns_checks.2 = r.get_attribute_ns("b", "urn:p") == Some("2");
                    }
                    "child" => ns_checks.3 = r.namespace_uri().is_empty(),
                    "item" => ns_checks.4 = r.namespace_uri() == "urn:p" && r.prefix() == "p",
                    _ => {}
                }
            }
        }
    }
    h.check(ns_checks.0, "Namespaces: デフォルト xmlns を要素に適用");
    h.check(
        ns_checks.1,
        "Namespaces: デフォルト xmlns を無接頭辞属性へ非適用",
    );
    h.check(ns_checks.2, "Namespaces: 接頭辞付き属性の名前空間 URI 解決");
    h.check(
        ns_checks.3,
        "Namespaces: xmlns=\"\" によるデフォルト名前空間解除",
    );
    h.check(
        ns_checks.4,
        "Namespaces: 接頭辞付き要素の prefix / namespace_uri 解決",
    );

    // 8. スコープ上書きと復元
    let scope_xml = "<r xmlns:a=\"urn:1\"><x xmlns:a=\"urn:2\"><a:inner/></x><a:outer/></r>";
    let mut sr = XmlReader::create_from_str(scope_xml);
    let (mut inner_ns, mut outer_ns) = (String::new(), String::new());
    if let Ok(ref mut r) = sr {
        while let Ok(true) = r.read() {
            if r.node_type() == XmlNodeType::Element {
                if r.local_name() == "inner" {
                    inner_ns = String::from(r.namespace_uri());
                } else if r.local_name() == "outer" {
                    outer_ns = String::from(r.namespace_uri());
                }
            }
        }
    }
    h.check(
        inner_ns == "urn:2" && outer_ns == "urn:1",
        "Namespaces: 内側スコープ上書きと外側スコープ復元",
    );

    // 9. 予約 xml / xmlns 不正束縛・未定義接頭辞・展開属性重複
    let bad_xml_pfx = collect_node_types("<r xmlns:xml=\"urn:evil\"/>", XmlReaderSettings::new());
    h.check_err_kind(
        &bad_xml_pfx,
        XmlErrorKind::InvalidNamespace,
        "Namespaces: xml 接頭辞の不正 URI 再束縛を拒否",
    );
    let bad_xml_uri = collect_node_types(
        &format!("<r xmlns:x=\"{XML_NS_URI}\"/>"),
        XmlReaderSettings::new(),
    );
    h.check_err_kind(
        &bad_xml_uri,
        XmlErrorKind::InvalidNamespace,
        "Namespaces: 他接頭辞への xml URI 束縛を拒否",
    );
    let bad_xmlns_pfx =
        collect_node_types("<r xmlns:xmlns=\"urn:evil\"/>", XmlReaderSettings::new());
    h.check_err_kind(
        &bad_xmlns_pfx,
        XmlErrorKind::InvalidNamespace,
        "Namespaces: xmlns 接頭辞の再束縛を拒否",
    );
    let bad_xmlns_uri = collect_node_types(
        &format!("<r xmlns:x=\"{XMLNS_URI}\"/>"),
        XmlReaderSettings::new(),
    );
    h.check_err_kind(
        &bad_xmlns_uri,
        XmlErrorKind::InvalidNamespace,
        "Namespaces: 他接頭辞への xmlns URI 束縛を拒否",
    );
    let bad_unbind = collect_node_types(
        "<r xmlns:p=\"urn:1\"><c xmlns:p=\"\"/></r>",
        XmlReaderSettings::new(),
    );
    h.check_err_kind(
        &bad_unbind,
        XmlErrorKind::InvalidNamespace,
        "Namespaces 1.0: xmlns:p=\"\" 解除を拒否",
    );
    let undef_pfx = collect_node_types("<p:root/>", XmlReaderSettings::new());
    h.check_err_kind(
        &undef_pfx,
        XmlErrorKind::UndefinedPrefix,
        "Namespaces: 未定義接頭辞を拒否",
    );
    let dup_expanded = collect_node_types(
        "<r xmlns:a=\"urn:1\" xmlns:b=\"urn:1\" a:k=\"x\" b:k=\"y\"/>",
        XmlReaderSettings::new(),
    );
    h.check_err_kind(
        &dup_expanded,
        XmlErrorKind::DuplicateAttribute,
        "Namespaces: 展開属性名 (ns, local) 重複を拒否",
    );
    let multi_colon = collect_node_types("<a:b:c/>", XmlReaderSettings::new());
    h.check_err_kind(
        &multi_colon,
        XmlErrorKind::InvalidName,
        "Namespaces: 複数コロン混入 QName を拒否",
    );
    let valid_xml_bind = collect_node_types(
        &format!("<r xmlns:xml=\"{XML_NS_URI}\" xml:lang=\"ja\"/>"),
        XmlReaderSettings::new(),
    );
    h.check(
        valid_xml_bind.is_ok(),
        "Namespaces: xml 接頭辞の正規 URI 再指定を許可",
    );

    // 10. xml:space="preserve" / xml:lang 継承と ignore_whitespace
    let sp_xml = "<r xml:lang=\"ja\"><p xml:space=\"preserve\">   <d xml:space=\"default\">   </d>  </p>   </r>";
    let mut spr = XmlReader::create_from_str_with_settings(
        sp_xml,
        XmlReaderSettings::new().with_ignore_whitespace(true),
    );
    let mut sig_ws_count = 0usize;
    let mut ws_count = 0usize;
    let mut lang_ok = false;
    if let Ok(ref mut r) = spr {
        while let Ok(true) = r.read() {
            match r.node_type() {
                XmlNodeType::SignificantWhitespace => {
                    sig_ws_count = sig_ws_count.saturating_add(1);
                    if r.xml_lang() == "ja" {
                        lang_ok = true;
                    }
                }
                XmlNodeType::Whitespace => ws_count = ws_count.saturating_add(1),
                _ => {}
            }
        }
    }
    h.check(
        sig_ws_count == 2 && ws_count == 0 && lang_ok,
        "xml:space='preserve' の SignificantWhitespace 保持と xml:lang 継承",
    );

    // 10b. EndElement / 空要素上での xml:space / xml:lang 保持と次 read() ポップ、xml:lang="" リセット
    let scope_hold_xml = "<r xml:space=\"preserve\" xml:lang=\"ja\"><p xml:space=\"default\" xml:lang=\"en-US\"><e/></p><c xml:lang=\"\"></c><d/></r>";
    let mut shr = XmlReader::create_from_str(scope_hold_xml);
    let mut p_end_ok = false;
    let mut e_empty_ok = false;
    let mut c_start_reset_ok = false;
    let mut c_end_reset_ok = false;
    let mut d_restore_ok = false;
    if let Ok(ref mut r) = shr {
        while let Ok(true) = r.read() {
            match (r.node_type(), r.local_name()) {
                (XmlNodeType::Element, "e") => {
                    e_empty_ok = r.xml_space() == XmlSpace::Default && r.xml_lang() == "en-US";
                }
                (XmlNodeType::EndElement, "p") => {
                    p_end_ok = r.xml_space() == XmlSpace::Default && r.xml_lang() == "en-US";
                }
                (XmlNodeType::Element, "c") => {
                    c_start_reset_ok =
                        r.xml_space() == XmlSpace::Preserve && r.xml_lang().is_empty();
                }
                (XmlNodeType::EndElement, "c") => {
                    c_end_reset_ok = r.xml_space() == XmlSpace::Preserve && r.xml_lang().is_empty();
                }
                (XmlNodeType::Element, "d") => {
                    d_restore_ok = r.xml_space() == XmlSpace::Preserve && r.xml_lang() == "ja";
                }
                _ => {}
            }
        }
    }
    h.check(
        e_empty_ok && p_end_ok && c_start_reset_ok && c_end_reset_ok && d_restore_ok,
        "XmlReader: EndElement/空要素の xml:space・xml:lang 保持と xml:lang=\"\" リセット・親復帰",
    );

    // 11. move_to_content / skip / ignore_comments / ignore_processing_instructions
    let nav_xml = "<!-- c --><?pi d?><r><skip_me><a>1</a></skip_me><keep>ok</keep></r>";
    let mut navr = XmlReader::create_from_str(nav_xml);
    let nav_ok = match navr.as_mut() {
        Ok(r) => {
            let first_ok = r.read().is_ok()
                && r.move_to_content().is_ok_and(|t| t == XmlNodeType::Element)
                && r.name() == "r";
            let child_ok = r.read().is_ok() && r.name() == "skip_me" && r.skip().is_ok();
            let keep_ok = r.name() == "keep"
                && r.read_element_content_as_string().ok().as_deref() == Some("ok");
            first_ok && child_ok && keep_ok
        }
        Err(_) => false,
    };
    h.check(
        nav_ok,
        "XmlReader: move_to_content / skip / read_element_content_as_string 連携",
    );

    let filtered = collect_node_types(
        "<!-- c --><?pi d?><r/>",
        XmlReaderSettings::new()
            .with_ignore_comments(true)
            .with_ignore_processing_instructions(true),
    );
    h.check(
        filtered.is_ok_and(|ts| {
            !ts.contains(&XmlNodeType::Comment) && !ts.contains(&XmlNodeType::ProcessingInstruction)
        }),
        "XmlReader: ignore_comments / ignore_processing_instructions フィルタ動作",
    );

    // 12. XmlWriter インデント＋属性改行＋指定名前空間書き出し
    let ws = XmlWriterSettings::new()
        .with_indent(true)
        .with_indent_chars("  ")
        .with_new_line_on_attributes(true)
        .with_omit_xml_declaration(true);
    let mut iw = XmlWriter::create_for_string(ws).ok();
    let iw_out = iw.as_mut().and_then(|w| {
        w.write_start_element_ns(Some("x"), "root", "urn:x").ok()?;
        w.write_attribute_string_ns(Some("y"), "id", "urn:y", "42")
            .ok()?;
        w.write_element_string("name", "太郎").ok()?;
        w.write_end_document().ok()?;
        None::<String>
    });
    let _ = iw_out;
    let iw_str = iw.and_then(|w| w.into_string().ok()).unwrap_or_default();
    h.check(
        iw_str.contains("xmlns:x=\"urn:x\"")
            && iw_str.contains("xmlns:y=\"urn:y\"")
            && iw_str.contains("\n  y:id=\"42\"")
            && iw_str.contains("\n  <name>太郎</name>"),
        "XmlWriter: indent / new_line_on_attributes / ns 自動宣言",
    );
}
