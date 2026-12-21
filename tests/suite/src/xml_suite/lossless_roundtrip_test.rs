use dotrs::System::Xml::*;

use super::TestHarness;

pub(crate) fn run(h: &mut TestHarness) {
    // 1. 複雑 XML の 1 バイト完全一致ラウンドトリップ（BOM・宣言内空白/単一引用符・CRLF/LF・コメント・PI・空行・余白・クォート混在・空要素3種・CDATA・生文字参照）
    let complex_lf = concat!(
        "\u{FEFF}<?xml  version='1.0'   encoding = 'UTF-8'  ?>\n",
        "<!-- 先頭コメント -->\n",
        "<?xml-stylesheet  type='text/xsl'  href=\"style.xsl\" ?>\n",
        "\n",
        "<configuration  env = 'prod'  region=\"jp\" >\n",
        "  <!-- DB 設定 -->\n",
        "  <database  host='localhost'  port=\"5432\" />\n",
        "  <empty1/>\n",
        "  <empty2 />\n",
        "  <empty3></empty3>\n",
        "  <message>A &amp; B &#x3042; &#65;</message>\n",
        "  <script><![CDATA[if (a < b && c > d) {}]]></script>\n",
        "  <nested>\n",
        "    <item  a = '1'  b=\"2\" >val</item >\n",
        "  </nested>\n",
        "</configuration>\n",
        "\n",
        "<!-- 末尾コメント -->\n",
    );
    let doc_lf = XDocument::parse_lossless(complex_lf);
    let out_lf = doc_lf
        .as_ref()
        .ok()
        .and_then(|d| d.to_lossless_string().ok());
    h.check(
        out_lf.as_deref() == Some(complex_lf),
        "無損失往復(LF): BOM/宣言余白/単引用符/コメント/PI/空行/属性余白/空要素3種/CDATA/生実体の 1 バイト完全一致",
    );

    // 2. CRLF 改行コードを含む複雑 XML の 1 バイト完全一致
    let complex_crlf = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n",
        "<!-- CRLF ファイル -->\r\n",
        "<app  mode='dev' >\r\n",
        "  <host>127.0.0.1</host>\r\n",
        "  <port>8080</port>\r\n",
        "</app>\r\n",
    );
    let doc_crlf = XDocument::parse_lossless(complex_crlf);
    h.check(
        doc_crlf
            .as_ref()
            .ok()
            .and_then(|d| d.to_lossless_string().ok())
            .as_deref()
            == Some(complex_crlf),
        "無損失往復(CRLF): CRLF 改行と属性余白・単引用符の 1 バイト完全一致",
    );

    // 3. set_path_text: 未編集領域が 1 バイトも変化せず、対象要素のみエスケープ更新されること
    if let Ok(mut d) = XDocument::parse_lossless(complex_crlf) {
        let edit_ok = d.set_path_text("/app/port", "9090").is_ok();
        let edited = d.to_lossless_string().unwrap_or_default();
        h.check(
            edit_ok
                && edited.contains("<!-- CRLF ファイル -->\r\n")
                && edited.contains("<app  mode='dev' >\r\n")
                && edited.contains("  <host>127.0.0.1</host>\r\n")
                && edited.contains("  <port>9090</port>\r\n")
                && d.root().and_then(|r| r.element_by_local("port")).map(XElement::value).as_deref() == Some("9090"),
            "非破壊編集(set_path_text): CRLF/コメント/余白を破壊せず対象テキストのみ更新＆ツリー同期",
        );

        // 自己終了タグへのテキスト設定
        let esc_ok = d.set_path_text("/app/host", "a&b<c>").is_ok();
        let esc_out = d.to_lossless_string().unwrap_or_default();
        h.check(
            esc_ok && esc_out.contains("<host>a&amp;b&lt;c&gt;</host>"),
            "非破壊編集(set_path_text): 更新テキストの自動エスケープ",
        );
    } else {
        h.check(false, "非破壊編集(set_path_text): 前提パース失敗");
        h.check(false, "非破壊編集(set_path_text): 前提パース失敗(2)");
    }

    // 4. 自己終了タグ <flag/> への set_path_text
    if let Ok(mut sd) = XDocument::parse_lossless("<r><flag/></r>") {
        let ok = sd.set_path_text("/r/flag", "on").is_ok();
        h.check(
            ok && sd.to_lossless_string().ok().as_deref() == Some("<r><flag>on</flag></r>"),
            "非破壊編集(set_path_text): 自己終了タグの展開とテキスト設定",
        );
    } else {
        h.check(false, "非破壊編集(set_path_text): 自己終了前提失敗");
    }

    // 5. set_path_attribute: 既存クォート・余白維持更新／新規追加／削除
    let attr_src = "<r><item  a = '1'  b=\"2\" /><other/></r>";
    if let Ok(mut ad) = XDocument::parse_lossless(attr_src) {
        let u1 = ad.set_path_attribute("/r/item", "a", Some("10'x")).is_ok();
        let s1 = ad.to_lossless_string().unwrap_or_default();
        h.check(
            u1 && s1 == "<r><item  a = '10&apos;x'  b=\"2\" /><other/></r>",
            "非破壊編集(set_path_attribute): 既存単引用符と '=' 前後余白を維持して更新",
        );

        let u2 = ad.set_path_attribute("/r/item", "c", Some("3")).is_ok();
        let s2 = ad.to_lossless_string().unwrap_or_default();
        h.check(
            u2 && s2 == "<r><item  a = '10&apos;x'  b=\"2\" c=\"3\" /><other/></r>",
            "非破壊編集(set_path_attribute): 末尾クォート種別を引き継いで属性追加",
        );

        let u3 = ad.set_path_attribute("/r/item", "b", None).is_ok();
        let s3 = ad.to_lossless_string().unwrap_or_default();
        h.check(
            u3 && s3 == "<r><item  a = '10&apos;x' c=\"3\" /><other/></r>",
            "非破壊編集(set_path_attribute): 属性削除時に他属性・他要素を保持",
        );
    } else {
        h.check(false, "非破壊編集(set_path_attribute): 前提失敗1");
        h.check(false, "非破壊編集(set_path_attribute): 前提失敗2");
        h.check(false, "非破壊編集(set_path_attribute): 前提失敗3");
    }

    // 6. remove_path: 要素削除および /@attr 属性削除
    let rm_src =
        "<root>\r\n  <keep>1</keep>\r\n  <drop>2</drop>\r\n  <tag k=\"v\"/>\r\n</root>\r\n";
    if let Ok(mut rd) = XDocument::parse_lossless(rm_src) {
        let rm_elem = rd.remove_path("/root/drop").unwrap_or(false);
        let rm_out = rd.to_lossless_string().unwrap_or_default();
        h.check(
            rm_elem && rm_out == "<root>\r\n  <keep>1</keep>\r\n  <tag k=\"v\"/>\r\n</root>\r\n",
            "非破壊編集(remove_path): CRLF 独占行要素の綺麗な削除",
        );

        let rm_attr = rd.remove_path("/root/tag/@k").unwrap_or(false);
        let rm_out2 = rd.to_lossless_string().unwrap_or_default();
        h.check(
            rm_attr && rm_out2.contains("<tag/>"),
            "非破壊編集(remove_path): /@attr 指定による属性削除",
        );

        let rm_none = rd.remove_path("/root/missing").unwrap_or(true);
        h.check(
            !rm_none,
            "非破壊編集(remove_path): 不在パス削除時は Ok(false)",
        );
    } else {
        h.check(false, "非破壊編集(remove_path): 前提失敗1");
        h.check(false, "非破壊編集(remove_path): 前提失敗2");
        h.check(false, "非破壊編集(remove_path): 前提失敗3");
    }

    // 7. append_child_at_path: CRLF/インデント/クォート継承
    let add_src = "<items>\r\n  <item id='1'>one</item>\r\n</items>\r\n";
    if let Ok(mut xd) = XDocument::parse_lossless(add_src) {
        let added = xd
            .append_child_at_path("/items", "item", &[("id", "2")], Some("two"))
            .is_ok();
        let out = xd.to_lossless_string().unwrap_or_default();
        h.check(
            added
                && out == "<items>\r\n  <item id='1'>one</item>\r\n  <item id='2'>two</item>\r\n</items>\r\n",
            "非破壊編集(append_child_at_path): CRLF/インデント/単引用符を引き継いで子要素追加",
        );
    } else {
        h.check(false, "非破壊編集(append_child_at_path): 前提失敗");
    }

    // 8. 位置述語・属性述語パスによる編集
    let pred_src = "<list><entry name='a'>1</entry><entry name='b'>2</entry></list>";
    if let Ok(mut pd) = XDocument::parse_lossless(pred_src) {
        let ok1 = pd.set_path_text("/list/entry[@name='b']", "20").is_ok();
        let ok2 = pd.set_path_text("/list/entry[1]", "10").is_ok();
        h.check(
            ok1 && ok2
                && pd.to_lossless_string().ok().as_deref()
                    == Some("<list><entry name='a'>10</entry><entry name='b'>20</entry></list>"),
            "非破壊編集: 属性述語 [@name='b'] と位置述語 [1] でのピンポイント更新",
        );
    } else {
        h.check(false, "非破壊編集: 述語前提失敗");
    }

    // 9. コメント取得・追加・更新・削除
    let cm_src = "<cfg>\n  <!-- old -->\n  <a>1</a>\n  <b>2</b>\n</cfg>\n";
    if let Ok(mut cd) = XDocument::parse_lossless(cm_src) {
        let before = cd.leading_comment_at_path("/cfg/a").ok().flatten();
        let upd = cd
            .set_leading_comment_at_path("/cfg/a", Some(" updated "))
            .is_ok();
        let ins = cd
            .set_leading_comment_at_path("/cfg/b", Some(" for b "))
            .is_ok();
        let app = cd.append_comment_at_path("/cfg", " tail ").is_ok();
        let out = cd.to_lossless_string().unwrap_or_default();
        h.check(
            before.as_deref() == Some(" old "),
            "コメント取得: leading_comment_at_path",
        );
        h.check(
            upd && ins
                && app
                && out.contains("<!-- updated -->")
                && out.contains("<!-- for b -->")
                && out.contains("<!-- tail -->"),
            "非破壊編集: 直前コメント更新・挿入および末尾コメント追加",
        );
        let bad_cm = cd.set_leading_comment_at_path("/cfg/a", Some("bad--comment"));
        h.check_err_kind(
            &bad_cm,
            XmlErrorKind::InvalidComment,
            "非破壊編集: コメント内 '--' 拒否",
        );
        let del = cd.set_leading_comment_at_path("/cfg/a", None).is_ok();
        let after_del = cd.leading_comment_at_path("/cfg/a").ok().flatten();
        h.check(del && after_del.is_none(), "非破壊編集: 直前コメント削除");
    } else {
        h.check(false, "コメント編集: 前提失敗");
        h.check(false, "コメント編集: 前提失敗2");
        h.check(false, "コメント編集: 前提失敗3");
        h.check(false, "コメント編集: 前提失敗4");
    }

    // 10. 通常 parse 済み文書に対する無損失 API の安全エラー
    if let Ok(mut plain) = XDocument::parse("<r/>") {
        h.check_err_kind(
            &plain.to_lossless_string(),
            XmlErrorKind::InvalidOperation,
            "通常 XDocument での to_lossless_string 拒否",
        );
        h.check_err_kind(
            &plain.set_path_text("/r", "x"),
            XmlErrorKind::InvalidOperation,
            "通常 XDocument での set_path_text 拒否",
        );
    } else {
        h.check(false, "通常 XDocument 前提失敗1");
        h.check(false, "通常 XDocument 前提失敗2");
    }

    // 11. 不在パス編集は PathNotFound エラー
    if let Ok(mut d2) = XDocument::parse_lossless("<r><a/></r>") {
        h.check_err_kind(
            &d2.set_path_text("/r/nope", "x"),
            XmlErrorKind::PathNotFound,
            "非破壊編集: 不在パスへの set_path_text は PathNotFound",
        );
    } else {
        h.check(false, "不在パス編集前提失敗");
    }

    // 12. 属性内生改行・タブ・数値文字参照を破壊せず 1 バイト維持
    let attr_raw_ws = "<r a=\"x\ty\nz&#xA;w\"/>";
    let awdoc = XDocument::parse_lossless(attr_raw_ws);
    h.check(
        awdoc
            .as_ref()
            .ok()
            .and_then(|d| d.to_lossless_string().ok())
            .as_deref()
            == Some(attr_raw_ws),
        "無損失往復: 属性内の生 TAB/LF と数値文字参照 &#xA; を 1 バイト維持",
    );

    // 13. DTD 許可設定の無損失編集・再同期継承検証
    let dtd_ll_src = "<!DOCTYPE cfg [<!ENTITY app \"dotrs\">]>\n<cfg><name>&app;</name><port>8080</port></cfg>\n";
    let dtd_ll_settings =
        XmlReaderSettings::new().with_dtd_policy(DtdPolicy::AllowInternalEntities);
    if let Ok(mut dtd_doc) = XDocument::parse_lossless_with_settings(dtd_ll_src, &dtd_ll_settings) {
        let upd_ok = dtd_doc.set_path_text("/cfg/port", "9090").is_ok();
        let dtd_out = dtd_doc.to_lossless_string().unwrap_or_default();
        h.check(
            upd_ok
                && dtd_out.contains("<!DOCTYPE cfg [<!ENTITY app \"dotrs\">]>")
                && dtd_out.contains("<name>&app;</name>")
                && dtd_out.contains("<port>9090</port>")
                && dtd_doc
                    .root()
                    .and_then(|r| r.element_by_local("name"))
                    .map(XElement::value)
                    .as_deref()
                    == Some("dotrs"),
            "非破壊編集(DTD 設定継承): AllowInternalEntities 維持で再同期・生実体保持",
        );
    } else {
        h.check(false, "非破壊編集(DTD 設定継承): 前提パース失敗");
    }
}
