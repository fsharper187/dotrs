use alloc::vec::Vec;
use dotrs::System::Xml::*;

use super::TestHarness;

pub(crate) fn run(h: &mut TestHarness) {
    // 1. XNamespace / XName / Clark 記法
    let ns_none = XNamespace::none();
    let ns_xml = XNamespace::xml();
    let ns_xmlns = XNamespace::xmlns();
    h.check(ns_none.is_empty(), "XNamespace::none は空文字列");
    h.check(ns_xml.as_str() == XML_NS_URI, "XNamespace::xml URI 一致");
    h.check(ns_xmlns.as_str() == XMLNS_URI, "XNamespace::xmlns URI 一致");

    let custom_ns = XNamespace::new("http://example.com/ns");
    let xn1 = custom_ns.get_name("item");
    let xn2 = XName::parse("{http://example.com/ns}item");
    h.check(
        xn2.as_ref().is_ok_and(|n| {
            n == &xn1 && n.local_name() == "item" && n.namespace_name() == "http://example.com/ns"
        }),
        "XName::parse: Clark 記法 '{ns}local' 解析一致",
    );
    h.check(
        alloc::format!("{xn1}") == "{http://example.com/ns}item",
        "XName Display: Clark 記法出力",
    );
    let xn_local = XName::parse("plain");
    h.check(
        xn_local.is_ok_and(|n| n.namespace().is_empty() && n.local_name() == "plain"),
        "XName::parse: 名前空間なしローカル名解析",
    );
    h.check_err_kind(
        &XName::parse("{unclosed"),
        XmlErrorKind::InvalidName,
        "XName::parse: 未閉じ '{' 拒否",
    );
    h.check_err_kind(
        &XName::parse("{urn:a}"),
        XmlErrorKind::InvalidName,
        "XName::parse: 空ローカル名拒否",
    );
    h.check_err_kind(
        &XName::parse("{}item"),
        XmlErrorKind::InvalidName,
        "XName::parse: 空名前空間波括弧 '{}item' 拒否",
    );
    h.check_err_kind(
        &XName::parse(""),
        XmlErrorKind::InvalidName,
        "XName::parse: 空文字列拒否",
    );

    // 2. XElement::value()（Text + CData のみ連結、Comment / PI 除外）
    let mixed =
        "<root>Hello<!-- ignored --><?pi skipped?><sub/> <![CDATA[World]]><inner>!</inner></root>";
    let doc = XDocument::parse(mixed);
    let val = doc
        .as_ref()
        .ok()
        .and_then(XDocument::root)
        .map(XElement::value);
    h.check(
        val.as_deref() == Some("HelloWorld!"),
        "XElement::value: Text/CDATA のみ連結し Comment/PI・既定要素間空白を除外",
    );

    // 3. set_value / remove_nodes / add_element / add_text
    let mut e = XElement::new(XName::local("box"));
    e.add_text("a");
    e.add_element(XElement::with_value(XName::local("c"), "b"));
    h.check(e.value() == "ab", "XElement: add_text / add_element 連結値");
    e.set_value("replaced");
    h.check(
        e.value() == "replaced" && e.elements().count() == 0,
        "XElement::set_value: 既存子ノード置換",
    );
    e.remove_nodes();
    h.check(
        e.nodes().is_empty() && e.value().is_empty(),
        "XElement::remove_nodes: 子ノード全削除",
    );

    // 4. attribute / set_attribute_value（追加・更新・None削除）
    let attr_name = XName::local("mode");
    e.set_attribute_value(attr_name.clone(), Some("fast"));
    h.check(
        e.attribute_value(&attr_name) == Some("fast"),
        "XElement::set_attribute_value: 属性追加",
    );
    e.set_attribute_value(attr_name.clone(), Some("safe"));
    h.check(
        e.attribute_value(&attr_name) == Some("safe") && e.attributes().len() == 1,
        "XElement::set_attribute_value: 属性更新",
    );
    e.set_attribute_value(attr_name.clone(), None);
    h.check(
        e.attribute(&attr_name).is_none() && e.attributes().is_empty(),
        "XElement::set_attribute_value(None): 属性削除",
    );

    // 5. elements / elements_named / descendants / descendants_named（非再帰）
    let tree_xml = "<r><a id='1'><b/><a id='2'><c/></a></a><b/><a id='3'/></r>";
    let tree_doc = XDocument::parse(tree_xml);
    let tree_ok = match tree_doc.as_ref().ok().and_then(XDocument::root) {
        Some(root) => {
            let na = XName::local("a");
            let nb = XName::local("b");
            let direct_all = root.elements().count();
            let direct_a = root.elements_named(&na).count();
            let desc_all = root.descendants().len();
            let desc_a: Vec<&str> = root
                .descendants_named(&na)
                .iter()
                .filter_map(|x| x.attribute_value(&XName::local("id")))
                .collect();
            let desc_b = root.descendants_named(&nb).len();
            direct_all == 3
                && direct_a == 2
                && desc_all == 6
                && desc_a == ["1", "2", "3"]
                && desc_b == 2
        }
        None => false,
    };
    h.check(
        tree_ok,
        "XElement: elements / elements_named / descendants / descendants_named 順序・件数",
    );

    // 6. get_default_namespace / get_namespace_of_prefix / get_prefix_of_namespace
    let ns_doc = XDocument::parse("<root xmlns=\"urn:def\" xmlns:p=\"urn:p\"><p:item/></root>");
    let ns_query_ok = match ns_doc.as_ref().ok().and_then(XDocument::root) {
        Some(root) => {
            let p_ns = XNamespace::new("urn:p");
            root.get_default_namespace().as_str() == "urn:def"
                && root
                    .get_namespace_of_prefix("p")
                    .as_ref()
                    .map(XNamespace::as_str)
                    == Some("urn:p")
                && root.get_prefix_of_namespace(&p_ns) == Some("p")
                && root
                    .get_namespace_of_prefix("xml")
                    .as_ref()
                    .map(XNamespace::as_str)
                    == Some(XML_NS_URI)
        }
        None => false,
    };
    h.check(
        ns_query_ok,
        "XElement: get_default_namespace / get_namespace_of_prefix / get_prefix_of_namespace",
    );

    // 7. XDocument 宣言と SaveOptions（None 整形・DisableFormatting・OmitDuplicateNamespaces）
    let mut manual = XDocument::with_root({
        let mut r = XElement::new(XName::new(XNamespace::new("urn:app"), "app"));
        r.add_attribute(XAttribute::with_prefix(
            XName::new(XNamespace::xmlns(), "xmlns"),
            None,
            "urn:app",
        ));
        let mut child = XElement::new(XName::new(XNamespace::new("urn:app"), "item"));
        child.add_attribute(XAttribute::with_prefix(
            XName::new(XNamespace::xmlns(), "xmlns"),
            None,
            "urn:app",
        ));
        child.set_value("hello");
        r.add_element(child);
        r
    });
    manual.set_declaration(Some(XDeclaration::new(
        "1.0",
        Some(alloc::string::String::from("UTF-8")),
        None,
    )));

    let formatted = manual
        .to_xml_string_with_options(SaveOptions::None)
        .unwrap_or_default();
    let xmlns_count = formatted.matches("xmlns=\"urn:app\"").count();
    h.check(
        formatted.contains("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
            && formatted.contains("\n  <item>hello</item>")
            && xmlns_count == 1,
        "SaveOptions::None: インデント整形および重複 xmlns 宣言の抑制",
    );

    let compact = manual
        .to_xml_string_with_options(SaveOptions::DisableFormatting)
        .unwrap_or_default();
    h.check(
        !compact.contains('\n') && compact.matches("xmlns=\"urn:app\"").count() == 1,
        "SaveOptions::DisableFormatting: 改行なしコンパクト出力と重複 xmlns 抑制",
    );

    let omitted = manual
        .to_xml_string_with_options(SaveOptions::OmitDuplicateNamespaces)
        .unwrap_or_default();
    h.check(
        omitted.matches("xmlns=\"urn:app\"").count() == 1,
        "SaveOptions::OmitDuplicateNamespaces: 重複 xmlns 宣言抑制",
    );

    // 8. Clark 名からの自動名前空間宣言補完
    let auto_root = XElement::with_value(XName::new(XNamespace::new("urn:auto"), "msg"), "hi");
    let auto_xml = auto_root.to_xml_string().unwrap_or_default();
    h.check(
        auto_xml == "<msg xmlns=\"urn:auto\">hi</msg>",
        "XElement::to_xml_string: 未宣言名前空間への自動 xmlns 補完",
    );

    // 9. 名前空間付き属性の自動接頭辞補完往復
    let mut attr_root = XElement::new(XName::local("r"));
    attr_root.set_attribute_value(XName::new(XNamespace::new("urn:k"), "tag"), Some("v"));
    let attr_xml = attr_root.to_xml_string().unwrap_or_default();
    let reparsed = XDocument::parse(&attr_xml);
    let attr_roundtrip = reparsed
        .as_ref()
        .ok()
        .and_then(XDocument::root)
        .and_then(|r| r.attribute_value(&XName::new(XNamespace::new("urn:k"), "tag")));
    h.check(
        attr_roundtrip == Some("v"),
        "XElement: 名前空間付き属性の自動接頭辞補完と再解析往復",
    );

    // 10. ルート外コメント・PI 保持
    let prolog_xml = "<!-- top --><?app run?><root/><!-- tail -->";
    let pdoc = XDocument::parse(prolog_xml);
    let has_comments = pdoc.as_ref().is_ok_and(|d| {
        d.nodes().iter().any(|n| matches!(n, XNode::Comment(c) if c == " top "))
            && d.nodes().iter().any(|n| matches!(n, XNode::ProcessingInstruction { target, data } if target == "app" && data == "run"))
            && d.nodes().iter().any(|n| matches!(n, XNode::Comment(c) if c == " tail "))
    });
    h.check(
        has_comments,
        "XDocument: プロローグ/エピローグのコメント・PI 保持",
    );

    // 11. 名前空間別要素参照の区別
    let same_local = "<r><a xmlns=\"urn:1\">one</a><a xmlns=\"urn:2\">two</a></r>";
    let sdoc = XDocument::parse(same_local);
    let s_ok = match sdoc.as_ref().ok().and_then(XDocument::root) {
        Some(r) => {
            r.element(&XName::new(XNamespace::new("urn:1"), "a"))
                .map(XElement::value)
                .as_deref()
                == Some("one")
                && r.element(&XName::new(XNamespace::new("urn:2"), "a"))
                    .map(XElement::value)
                    .as_deref()
                    == Some("two")
        }
        None => false,
    };
    h.check(
        s_ok,
        "XElement::element: 同一ローカル名でも名前空間 URI ごとに正確に区別",
    );

    // 12. 大きな文書（要素 500 個）の非再帰ツリー構築
    let mut big = alloc::string::String::from("<items>");
    for i in 0..500 {
        big.push_str(&alloc::format!("<item i=\"{i}\">v{i}</item>"));
    }
    big.push_str("</items>");
    let bdoc = XDocument::parse(&big);
    h.check(
        bdoc.as_ref()
            .ok()
            .and_then(XDocument::root)
            .is_some_and(|r| r.elements().count() == 500),
        "XDocument::parse: 500 子要素ツリーの非再帰構築",
    );
}
