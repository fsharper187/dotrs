/// パース時に準拠する TOML 仕様バージョン
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TomlVersion {
    /// TOML v1.0.0 厳格準拠（既定）
    #[default]
    V1_0,
    /// TOML v1.1.0 拡張許可（インラインテーブル改行/末尾カンマ、`\e`、`\xHH`、秒省略時刻）
    V1_1,
}

/// 入力先頭の UTF-8 BOM（`0xEF, 0xBB, 0xBF`）の扱い方針
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BomPolicy {
    /// 先頭 BOM をスキップしてパースを継続（既定）
    #[default]
    Skip,
    /// 先頭 BOM を `TomlErrorKind::UnexpectedBom`（行 1・列 1）として拒否
    Reject,
}

/// RFC 3339 閏秒（秒 `60`）の扱い方針
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LeapSecondPolicy {
    /// `TomlDateTime` 内に秒 `60` として保持（既定・RFC 3339 準拠）
    #[default]
    Allow,
    /// パース時に秒 `59` へ安全に丸める
    ClampTo59,
    /// 秒 `60` を `TomlErrorKind::InvalidDateTime` として拒否
    Reject,
}

/// 正規シリアライザおよび新規追記時に使用する改行コード
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LineEnding {
    /// LF（`\n`、既定）
    #[default]
    Lf,
    /// CRLF（`\r\n`）
    Crlf,
}

impl LineEnding {
    /// 改行コード文字列スライスを返します。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lf => "\n",
            Self::Crlf => "\r\n",
        }
    }
}

/// 過大入力・深いネストによるリソース枯渇を防ぐ安全上限設定
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TomlQuota {
    /// 許可する最大入力バイト数（既定: 16 MiB）
    pub max_bytes: usize,
    /// 許可する最大ネスト深度（ヘッダ階層・ドットキー・配列・インラインテーブル共通、既定: 128）
    pub max_depth: usize,
    /// 許可する最大キー定義数（既定: 65,536）
    pub max_keys: usize,
    /// 単一配列およびテーブル配列の最大要素数（既定: 65,536）
    pub max_array_len: usize,
}

impl TomlQuota {
    pub const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;
    pub const DEFAULT_MAX_DEPTH: usize = 128;
    pub const DEFAULT_MAX_KEYS: usize = 65_536;
    pub const DEFAULT_MAX_ARRAY_LEN: usize = 65_536;

    /// 既定値で新しい `TomlQuota` を生成します。
    pub const fn new() -> Self {
        Self {
            max_bytes: Self::DEFAULT_MAX_BYTES,
            max_depth: Self::DEFAULT_MAX_DEPTH,
            max_keys: Self::DEFAULT_MAX_KEYS,
            max_array_len: Self::DEFAULT_MAX_ARRAY_LEN,
        }
    }

    /// 最大入力バイト数を設定します。
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// 最大ネスト深度を設定します。
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// 最大キー数を設定します。
    pub const fn with_max_keys(mut self, max_keys: usize) -> Self {
        self.max_keys = max_keys;
        self
    }

    /// 最大配列要素数を設定します。
    pub const fn with_max_array_len(mut self, max_array_len: usize) -> Self {
        self.max_array_len = max_array_len;
        self
    }
}

impl Default for TomlQuota {
    fn default() -> Self {
        Self::new()
    }
}

/// TOML パーサオプション（既定は `TomlVersion::V1_0` 厳格準拠）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseOptions {
    pub version: TomlVersion,
    pub bom_policy: BomPolicy,
    pub leap_second_policy: LeapSecondPolicy,
    pub quota: TomlQuota,
}

impl ParseOptions {
    /// 既定オプション（TOML v1.0.0 厳格準拠）を生成します。
    pub const fn new() -> Self {
        Self {
            version: TomlVersion::V1_0,
            bom_policy: BomPolicy::Skip,
            leap_second_policy: LeapSecondPolicy::Allow,
            quota: TomlQuota::new(),
        }
    }

    /// TOML v1.0.0 厳格準拠オプションを生成します。
    pub const fn v1_0() -> Self {
        Self::new()
    }

    /// TOML v1.1.0 拡張許可オプションを生成します。
    pub const fn v1_1() -> Self {
        Self {
            version: TomlVersion::V1_1,
            bom_policy: BomPolicy::Skip,
            leap_second_policy: LeapSecondPolicy::Allow,
            quota: TomlQuota::new(),
        }
    }

    /// 準拠 TOML バージョンを設定します。
    pub const fn with_version(mut self, version: TomlVersion) -> Self {
        self.version = version;
        self
    }

    /// 先頭 BOM 処理方針を設定します。
    pub const fn with_bom_policy(mut self, bom_policy: BomPolicy) -> Self {
        self.bom_policy = bom_policy;
        self
    }

    /// RFC 3339 閏秒処理方針を設定します。
    pub const fn with_leap_second_policy(mut self, policy: LeapSecondPolicy) -> Self {
        self.leap_second_policy = policy;
        self
    }

    /// 安全上限クォータを設定します。
    pub const fn with_quota(mut self, quota: TomlQuota) -> Self {
        self.quota = quota;
        self
    }
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// 第 1 層正規シリアライザ出力オプション（常に TOML v1.0.0 準拠形式）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SerializeOptions {
    /// スカラーキーを持たずサブテーブルのみを持つ中間親テーブルの見出しを省略するか（既定: `true`）
    pub omit_empty_parent_tables: bool,
    /// 出力改行コード（既定: LF）
    pub line_ending: LineEnding,
    /// 許可する最大ネスト深度（既定: `TomlQuota::DEFAULT_MAX_DEPTH`）
    pub max_depth: usize,
}

impl SerializeOptions {
    /// 既定オプションを生成します。
    pub const fn new() -> Self {
        Self {
            omit_empty_parent_tables: true,
            line_ending: LineEnding::Lf,
            max_depth: TomlQuota::DEFAULT_MAX_DEPTH,
        }
    }

    /// 中間空親テーブルの見出し省略有無を設定します。
    pub const fn with_omit_empty_parent_tables(mut self, omit: bool) -> Self {
        self.omit_empty_parent_tables = omit;
        self
    }

    /// 出力改行コードを設定します。
    pub const fn with_line_ending(mut self, line_ending: LineEnding) -> Self {
        self.line_ending = line_ending;
        self
    }

    /// 最大出力ネスト深度を設定します。
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }
}

impl Default for SerializeOptions {
    fn default() -> Self {
        Self::new()
    }
}
