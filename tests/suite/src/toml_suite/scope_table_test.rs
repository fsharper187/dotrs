use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Text::Toml::*;

use super::TestHarness;

pub(crate) fn run(h: &mut TestHarness) {
    test_implicit_and_dotted_scopes(h);
    test_inline_table_frozen(h);
    test_arrays_and_array_of_tables(h);
    test_numeric_and_empty_quoted_keys(h);
    test_insertion_order_preserved(h);
}

fn test_implicit_and_dotted_scopes(h: &mut TestHarness) {
    // [a.b.c] -> [a] で b.d = 1 は合法
    let valid_implicit = "[a.b.c]\nz = 9\n[a]\nb.d = 1\n";
    let ok1 = match parse(valid_implicit) {
        Ok(t) => {
            t.get_path("a.b.c.z") == Some(&TomlValue::Integer(9))
                && t.get_path("a.b.d") == Some(&TomlValue::Integer(1))
        }
        Err(_) => false,
    };
    h.check(
        ok1,
        "4 状態スコープ: [a.b.c] → [a] で暗黙親へ b.d = 1 追記は合法",
    );

    // 上記のあと [a.b] を明示定義するのはエラー、新しい子 [a.b.f] は合法
    h.check_err_kind(
        &parse("[a.b.c]\nz = 9\n[a]\nb.d = 1\n[a.b]\ne = 2\n"),
        TomlErrorKind::TableRedefinition,
        "4 状態スコープ: ドットキー追記済み暗黙親の [a.b] 再定義拒否",
    );
    h.check(
        parse("[a.b.c]\nz = 9\n[a]\nb.d = 1\n[a.b.f]\ne = 2\n").is_ok(),
        "4 状態スコープ: ドットキー追記済み暗黙親配下の新規子 [a.b.f] は合法",
    );

    // 明示定義済み [a.b] へ [a] からドットキー追記はエラー
    h.check_err_kind(
        &parse("[a.b]\nx = 1\n[a]\nb.y = 2\n"),
        TomlErrorKind::TableRedefinition,
        "4 状態スコープ: 明示定義済み [a.b] へ別ヘッダからのドットキー追記拒否",
    );

    // [fruit] で apple.color = "red" -> [fruit.apple] エラー vs [fruit.apple.texture] 合法
    h.check_err_kind(
        &parse("[fruit]\napple.color = \"red\"\n[fruit.apple]\nsize = 1\n"),
        TomlErrorKind::TableRedefinition,
        "4 状態スコープ: ドットキー生成テーブルの [fruit.apple] 再オープン拒否",
    );
    h.check(
        parse("[fruit]\napple.color = \"red\"\napple.taste.sweet = true\n[fruit.apple.texture]\nsmooth = true\n").is_ok(),
        "4 状態スコープ: 同一ヘッダ連続ドットキーと新規子見出し [fruit.apple.texture] は合法",
    );

    // 別ヘッダへ移った後のドットキー追記拒否（[a.b] 定義後に [a] から b.y = 2 は既に上で検証済み）
    // ルート定義のテーブルへ [sub] 後から触ることは不可なので、明示再定義 [apple] を確認
    h.check_err_kind(
        &parse("apple.color = \"red\"\n[apple]\ntaste = \"sweet\"\n"),
        TomlErrorKind::TableRedefinition,
        "4 状態スコープ: ルートドットキー生成 apple の [apple] 再オープン拒否",
    );
}

fn test_inline_table_frozen(h: &mut TestHarness) {
    h.check_err_kind(
        &parse("t = { a = 1 }\nt.b = 2\n"),
        TomlErrorKind::InlineTableFrozen,
        "インラインテーブル凍結: 外部ドットキー追記拒否",
    );
    h.check_err_kind(
        &parse("t = { a = 1 }\n[t]\nb = 2\n"),
        TomlErrorKind::InlineTableFrozen,
        "インラインテーブル凍結: 同名見出し再定義拒否",
    );
    h.check_err_kind(
        &parse("t = { a = 1 }\n[t.sub]\nb = 2\n"),
        TomlErrorKind::InlineTableFrozen,
        "インラインテーブル凍結: 子見出し [t.sub] 追加拒否",
    );
    h.check(
        parse("a = { b.c = 1, b.d = 2 }\n").is_ok(),
        "インラインテーブル内の同一スコープ連続ドットキーは合法",
    );
    h.check_err_kind(
        &parse("a = { b = { c = 1 }, b.d = 2 }\n"),
        TomlErrorKind::InlineTableFrozen,
        "インラインテーブル凍結: 内包インラインテーブル b へのドットキー追記拒否",
    );
}

fn test_arrays_and_array_of_tables(h: &mut TestHarness) {
    // 静的配列後の [[a]] / [a.sub] 拒否
    h.check_err_kind(
        &parse("a = [{}]\n[[a]]\nx = 1\n"),
        TomlErrorKind::KeyConflict,
        "静的配列 a = [{}] 後の [[a]] 定義拒否",
    );
    h.check_err_kind(
        &parse("a = [{}]\n[a.sub]\nx = 1\n"),
        TomlErrorKind::KeyConflict,
        "静的配列 a = [{}] 後の [a.sub] 定義拒否",
    );

    // テーブル配列 [[products]] と子 [products.sub]
    let aot = concat!(
        "[[products]]\n",
        "name = \"Hammer\"\n",
        "[products.meta]\n",
        "weight = 500\n",
        "[[products]]\n",
        "name = \"Nail\"\n",
        "[products.meta]\n",
        "weight = 5\n",
        "mixed = [1, \"two\", true, { k = 3.5 }]\n",
    );
    let aot_ok = match parse(aot) {
        Ok(t) => match t.get("products").and_then(TomlValue::as_array) {
            Some(items) if items.len() == 2 => {
                let first_ok = items
                    .first()
                    .and_then(|v| v.get("name"))
                    .and_then(TomlValue::as_str)
                    == Some("Hammer")
                    && items
                        .first()
                        .and_then(|v| v.get_path("meta.weight"))
                        .and_then(TomlValue::as_integer)
                        == Some(500);
                let second_ok = items
                    .get(1)
                    .and_then(|v| v.get("name"))
                    .and_then(TomlValue::as_str)
                    == Some("Nail")
                    && items
                        .get(1)
                        .and_then(|v| v.get_path("meta.weight"))
                        .and_then(TomlValue::as_integer)
                        == Some(5)
                    && items
                        .get(1)
                        .and_then(|v| v.get_path("meta.mixed"))
                        .and_then(TomlValue::as_array)
                        .is_some_and(|m| m.len() == 4);
                first_ok && second_ok
            }
            _ => false,
        },
        Err(_) => false,
    };
    h.check(
        aot_ok,
        "テーブル配列 [[products]]・子 [products.meta]・異種混合配列",
    );

    // 同一パスの [[a]] 後に [a] で再定義はエラー
    h.check_err_kind(
        &parse("[[a]]\nx = 1\n[a]\ny = 2\n"),
        TomlErrorKind::KeyConflict,
        "テーブル配列 [[a]] 後の [a] 定義拒否",
    );
}

fn test_numeric_and_empty_quoted_keys(h: &mut TestHarness) {
    let input = "1.2 = 3\n[3.4]\n\"\" = 10\n'' = 20\n";
    // "" と '' は同じ空キーなので重複エラーになるはず
    h.check_err_kind(
        &parse(input),
        TomlErrorKind::DuplicateKey,
        "空クォートキー \"\" と '' の重複定義検出",
    );

    let valid = "1.2 = 3\n\"\" = \"empty-basic\"\n[3.4]\n'' = \"empty-lit\"\n";
    let ok = match parse(valid) {
        Ok(t) => {
            t.get_path("1.2") == Some(&TomlValue::Integer(3))
                && t.get("").and_then(TomlValue::as_str) == Some("empty-basic")
                && t.get_path("3.4.''").and_then(TomlValue::as_str) == Some("empty-lit")
        }
        Err(_) => false,
    };
    h.check(
        ok,
        "数値風ドットキー 1.2 = 3 / [3.4] および空クォートキー \"\" / ''",
    );

    h.check_err(
        &parse("\"\"\"k\"\"\" = 1\n"),
        "3 連クォート基本文字列のキー使用拒否",
    );
    h.check_err(
        &parse("'''k''' = 1\n"),
        "3 連クォート生文字列のキー使用拒否",
    );
}

fn test_insertion_order_preserved(h: &mut TestHarness) {
    let input = "zebra = 1\nalpha = 2\nmiddle = 3\nbeta = 4\n";
    let keys: Vec<String> = parse(input)
        .map(|t| t.keys().cloned().collect())
        .unwrap_or_default();
    let expected = alloc::vec![
        String::from("zebra"),
        String::from("alpha"),
        String::from("middle"),
        String::from("beta"),
    ];
    h.check_eq(&keys, &expected, "TomlTable のキー定義順（挿入順）厳密保持");
}
