use alloc::string::String;
use dotrs::System::Text::Toml::*;

use super::TestHarness;

pub(crate) fn run(h: &mut TestHarness) {
    test_lossless_roundtrip_lf_and_crlf(h);
    test_non_destructive_edit_and_section_comment_boundary(h);
    test_inline_table_edit_and_remove(h);
    test_comment_and_decor_apis(h);
    test_table_conversion(h);
}

fn test_lossless_roundtrip_lf_and_crlf(h: &mut TestHarness) {
    let complex_lf = concat!(
        "# ファイル先頭コメント\n",
        "\n",
        "title = 'C:\\dev\\dotrs'   # 生文字列のまま保持\n",
        "big_num = 1_000_000\n",
        "mask = 0xFF_00 # 16進表記保持\n",
        "multi = \"\"\"\n",
        "  hello\n",
        "  world\"\"\"\n",
        "items = [\n",
        "  1, # 1番目\n",
        "  2, # 2番目\n",
        "]\n",
        "\n",
        "# section_a のコメント\n",
        "[section_a] # 見出し行末コメント\n",
        "host  =  \"127.0.0.1\"\n",
        "inline = { x = 0x0A, y = 'raw' }\n",
        "\n",
        "# section_b 用コメント\n",
        "[section_b]\n",
        "enabled = true\n",
        "\n",
        "# ファイル末尾コメント",
    );
    let lf_ok = TomlDocument::parse(complex_lf)
        .map(|d| !d.had_bom() && d.to_toml_string() == complex_lf)
        .unwrap_or(false);
    h.check(
        lf_ok,
        "無損失 TomlDocument ラウンドトリップ (LF・全コメント・0xFF_00・生文字列・配列内コメント・EOF 末尾)",
    );

    let complex_crlf = "# CRLF header\r\n\r\n[app]\r\nname = \"dotrs\" # inline\r\nnum = 0b1010_0101\r\n\r\n# trailing\r\n";
    let crlf_ok = TomlDocument::parse(complex_crlf)
        .map(|d| d.to_toml_string() == complex_crlf)
        .unwrap_or(false);
    h.check(
        crlf_ok,
        "無損失 TomlDocument ラウンドトリップ (CRLF 1 バイト完全一致)",
    );
}

fn test_non_destructive_edit_and_section_comment_boundary(h: &mut TestHarness) {
    let src = concat!(
        "# global\n",
        "mask = 0xFF_00\n",
        "path = 'C:\\dev\\dotrs'\n",
        "\n",
        "# section_a 説明\n",
        "[section_a]\n",
        "port = 8080 # ポート番号\n",
        "debug = true\n",
        "\n",
        "# section_b 用コメント\n",
        "[section_b]\n",
        "name = \"worker\"\n",
    );
    let expected = concat!(
        "# global\n",
        "mask = 0xFF_00\n",
        "path = 'C:\\dev\\dotrs'\n",
        "\n",
        "# section_a 説明\n",
        "[section_a]\n",
        "port = 9090 # ポート番号\n",
        "timeout = 30\n",
        "\n",
        "# section_b 用コメント\n",
        "[section_b]\n",
        "name = \"worker\"\n",
    );

    let edit_ok = TomlDocument::parse(src)
        .and_then(|mut doc| {
            doc.set_path("section_a.port", 9090)?;
            let removed = doc.remove_path("section_a.debug")?;
            doc.set_path("section_a.timeout", 30)?;
            Ok((doc.to_toml_string(), removed))
        })
        .map(|(out, removed)| out == expected && removed == Some(TomlValue::Boolean(true)))
        .unwrap_or(false);
    h.check(
        edit_ok,
        "非破壊編集 (set_path 更新・remove_path 削除・section_a 追記時に # section_b 用コメントが完全維持)",
    );

    // 新規セクション追加
    let add_sec_ok = TomlDocument::parse("[a]\nx = 1")
        .and_then(|mut doc| {
            doc.set_path("new_sec.key", "val")?;
            Ok(doc.to_toml_string())
        })
        .map(|s| s == "[a]\nx = 1\n\n[new_sec]\nkey = \"val\"\n")
        .unwrap_or(false);
    h.check(
        add_sec_ok,
        "非破壊編集: 改行なし EOF 後の新規セクション自動追加",
    );

    // 型衝突拒否
    let conflict = TomlDocument::parse("a = 1\n").and_then(|mut d| d.set_path("a.b", 2));
    h.check_err_kind(
        &conflict,
        TomlErrorKind::KeyConflict,
        "非破壊編集: スカラー値配下への set_path 衝突拒否",
    );
}

fn test_inline_table_edit_and_remove(h: &mut TestHarness) {
    let src = "server = { host = 'localhost', port = 8080 }\nother = 0x10_00\n";
    let ok = TomlDocument::parse(src)
        .and_then(|mut doc| {
            doc.set_path("server.port", 9090)?;
            let removed = doc.remove_path("server.host")?;
            doc.set_path("server.tls", false)?;
            Ok((doc.to_toml_string(), removed))
        })
        .map(|(out, removed)| {
            removed == Some(TomlValue::String(String::from("localhost")))
                && out == "server = { port = 9090, tls = false }\nother = 0x10_00\n"
        })
        .unwrap_or(false);
    h.check(
        ok,
        "インラインテーブル内の部分更新・先頭削除・追記（他キー元表記保持）",
    );
}

fn test_comment_and_decor_apis(h: &mut TestHarness) {
    let src = "\n# 古いセクション説明\n[app]\n# 古いキー説明\nname = \"dotrs\" # old inline\n";
    let ok = TomlDocument::parse(src)
        .and_then(|mut doc| {
            let old_sec = doc.leading_comment("app")?;
            let old_key = doc.leading_comment("app.name")?;
            let old_inl = doc.inline_comment("app.name")?;
            doc.set_leading_comment("app", Some("新しいセクション説明"))?;
            doc.set_leading_comment("app.name", Some("新しいキー説明"))?;
            doc.set_inline_comment("app.name", Some("new inline"))?;
            doc.set_trailing_decor("\n# EOF tail\n")?;
            let trailing = String::from(doc.trailing_decor());
            let out = doc.to_toml_string();
            Ok((old_sec, old_key, old_inl, trailing, out))
        })
        .map(|(old_sec, old_key, old_inl, trailing, out)| {
            old_sec.as_deref() == Some("古いセクション説明")
                && old_key.as_deref() == Some("古いキー説明")
                && old_inl.as_deref() == Some("old inline")
                && trailing == "\n# EOF tail\n"
                && out
                    == "\n# 新しいセクション説明\n[app]\n# 新しいキー説明\nname = \"dotrs\" # new inline\n\n# EOF tail\n"
        })
        .unwrap_or(false);
    h.check(
        ok,
        "コメント API (leading_comment / inline_comment / trailing_decor) 取得・更新",
    );

    let bad_inl = TomlDocument::parse("a = 1\n")
        .and_then(|mut doc| doc.set_inline_comment("a", Some("bad\ncomment")));
    h.check_err_kind(
        &bad_inl,
        TomlErrorKind::InvalidControlChar,
        "set_inline_comment の改行混入拒否",
    );
    let bad_decor =
        TomlDocument::parse("a = 1\n").and_then(|mut doc| doc.set_trailing_decor("x = 2\n"));
    h.check_err_kind(
        &bad_decor,
        TomlErrorKind::SyntaxError,
        "set_trailing_decor の非コメント文混入拒否",
    );
}

fn test_table_conversion(h: &mut TestHarness) {
    let mut table = TomlTable::new();
    table.insert("name", "dotrs");
    table.insert("count", 10);
    let ok = TomlDocument::from_table(&table)
        .map(|doc| doc.to_table().structural_eq(&table))
        .unwrap_or(false);
    h.check(ok, "TomlDocument::from_table / to_table 往復変換");
}
