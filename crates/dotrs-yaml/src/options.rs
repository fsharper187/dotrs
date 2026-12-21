/// YAML 1.2.2 スカラー型解決スキーマ
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum YamlSchema {
    /// YAML 1.2.2 Core Schema 厳格準拠（既定）
    #[default]
    Core,
    /// Core Schema に加え、未クォート Plain スカラーの RFC 3339 / YAML Timestamp を日時へ自動解決
    CoreWithTimestamp,
    /// YAML 1.2.2 JSON Schema（未クォートの任意文字列を拒否）
    Json,
    /// YAML 1.2.2 Failsafe Schema（タグ未指定の全スカラーを文字列として保持）
    Failsafe,
}

/// 入力先頭 BOM の扱い方針
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BomPolicy {
    /// 先頭 UTF-8 BOM をスキップ（UTF-16 / UTF-32 BOM は常に拒否）（既定）
    #[default]
    Skip,
    /// 先頭 UTF-8 BOM も `YamlErrorKind::UnexpectedBom` で拒否
    Reject,
}

/// 同一マッピング内の明示キー重複時の処理方針
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DuplicateKeyPolicy {
    /// 重複キーを即座に `YamlErrorKind::DuplicateKey` で拒否（既定）
    #[default]
    Reject,
    /// 後方出現の値で上書きする
    Overwrite,
    /// 先頭出現の値を保持し後続を無視する
    KeepFirst,
}

/// マージキー（クォート無し `<<`）の処理方針
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MergeKeyPolicy {
    /// `<<: *base` および `<<: [*b1, *b2]` の継承解決を有効化（既定）
    #[default]
    Enabled,
    /// `<<` を通常キーとして扱う
    Disabled,
}

/// 未知のカスタムタグ（`!Ref` / `!env` 等）の扱い方針
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum UnknownTagPolicy {
    /// コード実行せず `YamlValue::Tagged` にタグ名と値を保持（既定）
    #[default]
    Preserve,
    /// `YamlErrorKind::UnknownTag` で拒否
    Reject,
}

/// シリアライザの文字列クォート方針
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum QuotePolicy {
    /// YAML 1.2.2 安全性に加え、古い YAML 1.1 パーサ誤変換文字列（`NO`/`on`/`0123`/`10:30` 等）も自動クォート（既定）
    #[default]
    Yaml11CompatSafe,
    /// YAML 1.2.2 Core Schema 上で曖昧になる文字列のみ最小限クォート
    MinimalYaml12,
    /// すべての文字列を常に二重引用符で出力
    AlwaysDouble,
}

/// 改行コード種別
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LineEnding {
    /// LF（`\n`、既定）
    #[default]
    Lf,
    /// CRLF（`\r\n`）
    Crlf,
}

impl LineEnding {
    /// 改行文字列スライスを返します。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lf => "\n",
            Self::Crlf => "\r\n",
        }
    }
}

/// 過大入力・深いネスト・Billion Laughs 展開によるリソース枯渇を防ぐ安全上限設定
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct YamlQuota {
    /// 許可する最大入力バイト数（既定: 16 MiB）
    pub max_input_bytes: usize,
    /// 許可する最大ネスト深度（既定: 128）
    pub max_depth: usize,
    /// 許可する総ノード数（既定: 200,000）
    pub max_nodes: usize,
    /// エイリアス・マージ展開で複製される累計ノード数上限（既定: 50,000）
    pub max_alias_expansions: usize,
    /// マルチドキュメントストリームの最大文書数（既定: 1,024）
    pub max_documents: usize,
    /// 単一スカラー値の最大バイト長（既定: 8 MiB）
    pub max_scalar_bytes: usize,
}

impl YamlQuota {
    pub const DEFAULT_MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
    pub const DEFAULT_MAX_DEPTH: usize = 128;
    pub const DEFAULT_MAX_NODES: usize = 200_000;
    pub const DEFAULT_MAX_ALIAS_EXPANSIONS: usize = 50_000;
    pub const DEFAULT_MAX_DOCUMENTS: usize = 1_024;
    pub const DEFAULT_MAX_SCALAR_BYTES: usize = 8 * 1024 * 1024;

    /// 既定値で新しい `YamlQuota` を生成します。
    pub const fn new() -> Self {
        Self {
            max_input_bytes: Self::DEFAULT_MAX_INPUT_BYTES,
            max_depth: Self::DEFAULT_MAX_DEPTH,
            max_nodes: Self::DEFAULT_MAX_NODES,
            max_alias_expansions: Self::DEFAULT_MAX_ALIAS_EXPANSIONS,
            max_documents: Self::DEFAULT_MAX_DOCUMENTS,
            max_scalar_bytes: Self::DEFAULT_MAX_SCALAR_BYTES,
        }
    }

    /// 最大入力バイト数を設定します。
    pub const fn with_max_input_bytes(mut self, max_input_bytes: usize) -> Self {
        self.max_input_bytes = max_input_bytes;
        self
    }

    /// 最大ネスト深度を設定します。
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// 総ノード数上限を設定します。
    pub const fn with_max_nodes(mut self, max_nodes: usize) -> Self {
        self.max_nodes = max_nodes;
        self
    }

    /// エイリアス展開累計ノード数上限を設定します。
    pub const fn with_max_alias_expansions(mut self, max_alias_expansions: usize) -> Self {
        self.max_alias_expansions = max_alias_expansions;
        self
    }

    /// 最大ドキュメント数を設定します。
    pub const fn with_max_documents(mut self, max_documents: usize) -> Self {
        self.max_documents = max_documents;
        self
    }

    /// 単一スカラー最大バイト数を設定します。
    pub const fn with_max_scalar_bytes(mut self, max_scalar_bytes: usize) -> Self {
        self.max_scalar_bytes = max_scalar_bytes;
        self
    }
}

impl Default for YamlQuota {
    fn default() -> Self {
        Self::new()
    }
}

/// YAML パーサ設定オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct YamlParseOptions {
    pub schema: YamlSchema,
    pub bom_policy: BomPolicy,
    pub duplicate_key_policy: DuplicateKeyPolicy,
    pub merge_key_policy: MergeKeyPolicy,
    pub unknown_tag_policy: UnknownTagPolicy,
    pub quota: YamlQuota,
}

impl YamlParseOptions {
    /// 既定オプション（Core Schema・重複キー拒否・マージ有効・BOM スキップ・未知タグ保持）を生成します。
    pub const fn new() -> Self {
        Self {
            schema: YamlSchema::Core,
            bom_policy: BomPolicy::Skip,
            duplicate_key_policy: DuplicateKeyPolicy::Reject,
            merge_key_policy: MergeKeyPolicy::Enabled,
            unknown_tag_policy: UnknownTagPolicy::Preserve,
            quota: YamlQuota::new(),
        }
    }

    /// スキーマを設定します。
    pub const fn with_schema(mut self, schema: YamlSchema) -> Self {
        self.schema = schema;
        self
    }

    /// 先頭 BOM 方針を設定します。
    pub const fn with_bom_policy(mut self, bom_policy: BomPolicy) -> Self {
        self.bom_policy = bom_policy;
        self
    }

    /// 重複キー方針を設定します。
    pub const fn with_duplicate_key_policy(mut self, policy: DuplicateKeyPolicy) -> Self {
        self.duplicate_key_policy = policy;
        self
    }

    /// マージキー `<<` 方針を設定します。
    pub const fn with_merge_key_policy(mut self, policy: MergeKeyPolicy) -> Self {
        self.merge_key_policy = policy;
        self
    }

    /// 未知タグ方針を設定します。
    pub const fn with_unknown_tag_policy(mut self, policy: UnknownTagPolicy) -> Self {
        self.unknown_tag_policy = policy;
        self
    }

    /// 安全上限クォータを設定します。
    pub const fn with_quota(mut self, quota: YamlQuota) -> Self {
        self.quota = quota;
        self
    }
}

impl Default for YamlParseOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// 正規シリアライザ出力オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct YamlEmitOptions {
    /// 文字列クォート方針（既定: `Yaml11CompatSafe`）
    pub quote_policy: QuotePolicy,
    /// インデント幅（既定: 2、1..=16 にクランプ）
    pub indent: usize,
    /// 出力改行コード（既定: `LineEnding::Lf`）
    pub line_ending: LineEnding,
    /// 改行を含む文字列を `|` ブロックスカラーで出力するか（既定: `false`）
    pub literal_block_strings: bool,
    /// Flow スタイル（`{}` / `[]`）で出力するか（既定: `false`）
    pub flow_style: bool,
    /// 先頭に `---` 開始マーカーを明示出力するか（既定: `false`）
    pub explicit_start: bool,
    /// 許可する最大ネスト深度（既定: `YamlQuota::DEFAULT_MAX_DEPTH`）
    pub max_depth: usize,
}

impl YamlEmitOptions {
    /// 既定出力オプションを生成します。
    pub const fn new() -> Self {
        Self {
            quote_policy: QuotePolicy::Yaml11CompatSafe,
            indent: 2,
            line_ending: LineEnding::Lf,
            literal_block_strings: false,
            flow_style: false,
            explicit_start: false,
            max_depth: YamlQuota::DEFAULT_MAX_DEPTH,
        }
    }

    /// クォート方針を設定します。
    pub const fn with_quote_policy(mut self, quote_policy: QuotePolicy) -> Self {
        self.quote_policy = quote_policy;
        self
    }

    /// インデント幅を設定します。
    pub const fn with_indent(mut self, indent: usize) -> Self {
        self.indent = indent;
        self
    }

    /// 出力改行コードを設定します。
    pub const fn with_line_ending(mut self, line_ending: LineEnding) -> Self {
        self.line_ending = line_ending;
        self
    }

    /// 複数行文字列の `|` ブロック出力を切り替えます。
    pub const fn with_literal_block_strings(mut self, enabled: bool) -> Self {
        self.literal_block_strings = enabled;
        self
    }

    /// Flow スタイル出力を切り替えます。
    pub const fn with_flow_style(mut self, enabled: bool) -> Self {
        self.flow_style = enabled;
        self
    }

    /// 先頭 `---` マーカー出力を切り替えます。
    pub const fn with_explicit_start(mut self, enabled: bool) -> Self {
        self.explicit_start = enabled;
        self
    }

    /// 最大出力深度を設定します。
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }
}

impl Default for YamlEmitOptions {
    fn default() -> Self {
        Self::new()
    }
}
