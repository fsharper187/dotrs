use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::{IoResult, Read, TempDirectory, TempFile};
use dotrs::System::Text::Toml::*;

use super::TestHarness;

pub(crate) fn run(h: &mut TestHarness) {
    test_serializer_key_ordering(h);
    test_struct_convert_and_error_paths(h);
    test_file_and_stream_io(h);
    test_quotas_and_nonrecursive_depth(h);
}

fn test_serializer_key_ordering(h: &mut TestHarness) {
    let mut root = TomlTable::new();
    let mut sub = TomlTable::new();
    sub.insert("child_key", "inside");
    root.insert("sub", sub);
    // サブテーブルの後ろに親スカラーを追加しても吸い込まれないこと
    root.insert("parent_after", 123);
    root.insert("empty_tbl", TomlTable::new());
    root.insert(
        "items",
        TomlValue::Array(vec![TomlValue::Table(TomlTable::new()), {
            let mut t = TomlTable::new();
            t.insert("id", 2);
            TomlValue::Table(t)
        }]),
    );

    let ok = to_string(&root)
        .and_then(|s| {
            let reparsed = parse(&s)?;
            Ok(reparsed.structural_eq(&root)
                && reparsed.get("parent_after") == Some(&TomlValue::Integer(123))
                && reparsed.get_path("sub.parent_after").is_none()
                && s.contains("[empty_tbl]")
                && s.contains("[[items]]"))
        })
        .unwrap_or(false);
    h.check(
        ok,
        "正規シリアライザ順序整列（親スカラー吸い込み防止・空テーブル・空 [[items]] 維持）",
    );
}

#[derive(Clone, Debug, PartialEq)]
struct PoolConfig {
    max_connections: u32,
    timeout_secs: u64,
}

#[derive(Clone, Debug, PartialEq)]
struct AppConfig {
    name: String,
    pool: PoolConfig,
    tags: Vec<String>,
}

impl ToToml for PoolConfig {
    fn to_toml(&self) -> TomlValue {
        let mut t = TomlTable::new();
        t.insert("max_connections", self.max_connections);
        t.insert("timeout_secs", self.timeout_secs as i64);
        TomlValue::Table(t)
    }
}

impl FromToml for PoolConfig {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        let mut d = TomlTableDecoder::from_value(value)?;
        let cfg = Self {
            max_connections: d.require("max_connections")?,
            timeout_secs: d.optional_or("timeout_secs", 30)?,
        };
        d.finish_strict()?;
        Ok(cfg)
    }
}

impl ToToml for AppConfig {
    fn to_toml(&self) -> TomlValue {
        let mut t = TomlTable::new();
        t.insert("name", self.name.clone());
        t.insert("pool", self.pool.to_toml());
        t.insert("tags", self.tags.to_toml());
        TomlValue::Table(t)
    }
}

impl FromToml for AppConfig {
    fn from_toml(value: &TomlValue) -> TomlResult<Self> {
        let mut d = TomlTableDecoder::from_value(value)?;
        let pool_val = d.require::<TomlValue>("pool")?;
        let pool = PoolConfig::from_toml(&pool_val).map_err(|e| e.prepend_key_segment("pool"))?;
        let cfg = Self {
            name: d.require("name")?,
            pool,
            tags: d.optional_or("tags", Vec::new())?,
        };
        d.finish_strict()?;
        Ok(cfg)
    }
}

fn test_struct_convert_and_error_paths(h: &mut TestHarness) {
    let orig = AppConfig {
        name: String::from("api"),
        pool: PoolConfig {
            max_connections: 64,
            timeout_secs: 15,
        },
        tags: vec![String::from("prod"), String::from("fast")],
    };
    let roundtrip_ok = to_toml_string(&orig)
        .and_then(|s| from_str::<AppConfig>(&s))
        .map(|decoded| decoded == orig)
        .unwrap_or(false);
    h.check(roundtrip_ok, "ネスト構造体の ToToml → from_str 往復変換");

    // 欠落キーの正確なドットパス
    let missing_err = from_str::<AppConfig>("name = \"api\"\n[pool]\ntimeout_secs = 5\n");
    let missing_ok = match missing_err {
        Err(e) => {
            e.kind() == TomlErrorKind::KeyNotFound && e.key_path() == Some("pool.max_connections")
        }
        Ok(_) => false,
    };
    h.check(
        missing_ok,
        "構造体デコード欠落キーのドットパスエラー (pool.max_connections)",
    );

    // 未知キー拒否
    let unknown_err =
        from_str::<AppConfig>("name = \"api\"\n[pool]\nmax_connections = 8\nextra = true\n");
    let unknown_ok = match unknown_err {
        Err(e) => e.kind() == TomlErrorKind::UnknownKey && e.key_path() == Some("pool.extra"),
        Ok(_) => false,
    };
    h.check(unknown_ok, "構造体デコード未知キー拒否 (pool.extra)");

    // 型不一致エラー
    let type_err = from_str::<AppConfig>("name = \"api\"\n[pool]\nmax_connections = \"many\"\n");
    let type_ok = match type_err {
        Err(e) => {
            e.kind() == TomlErrorKind::TypeMismatch && e.key_path() == Some("pool.max_connections")
        }
        Ok(_) => false,
    };
    h.check(
        type_ok,
        "構造体デコード型不一致のドットパスエラー (pool.max_connections)",
    );
}

struct InfiniteReader {
    calls: usize,
}

impl Read for InfiniteReader {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.calls = self.calls.saturating_add(1);
        buf.fill(b'a');
        Ok(buf.len())
    }
}

fn test_file_and_stream_io(h: &mut TestHarness) {
    let io_ok = match (TempFile::create(), TempDirectory::create()) {
        (Ok(tmp_file), Ok(tmp_dir)) => {
            let src = "# file test\n[server]\nport = 8080\n";
            let doc_path = tmp_dir.path().join("config.toml");
            let tbl_path = tmp_file.path().to_path_buf();
            let res = TomlDocument::parse(src).and_then(|mut doc| {
                write_document_atomic_to_file(&doc_path, &doc)?;
                let loaded = read_document_from_file(&doc_path)?;
                if loaded.to_toml_string() != src {
                    return Err(TomlError::new(
                        TomlErrorKind::SyntaxError,
                        "読み込み内容不一致",
                    ));
                }
                doc.set_path("server.port", 9000)?;
                let mut mem = Vec::new();
                write_document_to_writer(&mut mem, &doc)?;
                let mut cursor = mem.as_slice();
                let from_stream = read_document_from_reader(&mut cursor)?;
                let tbl = from_stream.to_table();
                write_table_to_file(&tbl_path, &tbl)?;
                let reloaded_tbl = read_table_from_file(&tbl_path)?;
                Ok(reloaded_tbl.get_path("server.port") == Some(&TomlValue::Integer(9000)))
            });
            res.unwrap_or(false)
        }
        _ => false,
    };
    h.check(
        io_ok,
        "TempFile / TempDirectory 実ファイル入出力・原子的保存・Read/Write ストリーム連携",
    );

    // 無限ストリームに対する max_bytes 事前遮断
    let mut inf = InfiniteReader { calls: 0 };
    let opts = ParseOptions::default().with_quota(TomlQuota::new().with_max_bytes(4096));
    let stream_err = read_table_from_reader_with(&mut inf, &opts);
    let stopped_early = match stream_err {
        Err(e) => e.kind() == TomlErrorKind::QuotaExceeded && inf.calls <= 3,
        Ok(_) => false,
    };
    h.check(
        stopped_early,
        "無限 Read ストリームの max_bytes 事前遮断 (QuotaExceeded)",
    );
}

fn test_quotas_and_nonrecursive_depth(h: &mut TestHarness) {
    // 129 階層ドットキー
    let mut deep_key = String::new();
    for i in 0..129 {
        if i > 0 {
            deep_key.push('.');
        }
        deep_key.push('a');
    }
    deep_key.push_str(" = 1\n");
    h.check_err_kind(
        &parse(&deep_key),
        TomlErrorKind::QuotaExceeded,
        "129 階層ドットキーの QuotaExceeded 即時遮断（非再帰）",
    );

    // 129 階層ネスト配列
    let mut deep_arr = String::from("a = ");
    for _ in 0..129 {
        deep_arr.push('[');
    }
    deep_arr.push('1');
    for _ in 0..129 {
        deep_arr.push(']');
    }
    deep_arr.push('\n');
    h.check_err_kind(
        &parse(&deep_arr),
        TomlErrorKind::QuotaExceeded,
        "129 階層ネスト配列の QuotaExceeded 即時遮断（非再帰）",
    );

    // max_keys 超過
    let q_keys = ParseOptions::default().with_quota(TomlQuota::new().with_max_keys(3));
    h.check_err_kind(
        &parse_with("a = 1\nb = 2\nc = 3\nd = 4\n", &q_keys),
        TomlErrorKind::QuotaExceeded,
        "max_keys 上限超過の QuotaExceeded 遮断",
    );

    // max_array_len 超過
    let q_arr = ParseOptions::default().with_quota(TomlQuota::new().with_max_array_len(3));
    h.check_err_kind(
        &parse_with("a = [1, 2, 3, 4]\n", &q_arr),
        TomlErrorKind::QuotaExceeded,
        "max_array_len 上限超過の QuotaExceeded 遮断",
    );

    // max_bytes 超過
    let q_bytes = ParseOptions::default().with_quota(TomlQuota::new().with_max_bytes(8));
    h.check_err_kind(
        &parse_with(&format!("k = \"{}\"\n", "x".repeat(20)), &q_bytes),
        TomlErrorKind::QuotaExceeded,
        "max_bytes 上限超過の QuotaExceeded 遮断",
    );
}
