use alloc::string::String;

/// XML ノード種別（`.NET` `XmlNodeType` 整合）
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum XmlNodeType {
    #[default]
    None,
    Element,
    Attribute,
    Text,
    CDATA,
    ProcessingInstruction,
    Comment,
    DocumentType,
    Whitespace,
    SignificantWhitespace,
    EndElement,
    XmlDeclaration,
}

/// XML 準拠レベル（文書全体 vs フラグメント）
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ConformanceLevel {
    /// 単一ルート要素を要求する完全な XML 文書（既定）
    #[default]
    Document,
    /// 複数トップレベル要素・テキストを許容する XML フラグメント
    Fragment,
    /// 入力内容に応じて文書／フラグメントを自動判別
    Auto,
}

/// `xml:space` 属性の継承状態
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum XmlSpace {
    #[default]
    None,
    Default,
    Preserve,
}

/// 先頭 BOM の取り扱い方針
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BomPolicy {
    /// UTF-8 / UTF-16LE / UTF-16BE の BOM を自動判別して除去（既定）
    #[default]
    AutoSkip,
    /// 先頭 BOM が存在した場合は `UnexpectedBom` エラーで拒否
    Reject,
}

/// DTD および内部実体宣言のセキュリティ方針
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DtdPolicy {
    /// `<!DOCTYPE` の出現時点で即時拒否（既定・`.NET` `DtdProcessing.Prohibit` 相当）
    #[default]
    Prohibit,
    /// 外部通信一切なしで `<!DOCTYPE ...>` を安全に読み飛ばす（`.NET` `DtdProcessing.Ignore` 相当）
    Ignore,
    /// 内部サブセット内の純粋な一般実体のみ登録・展開を許可（外部実体・パラメータ実体は拒否）
    AllowInternalEntities,
}

/// XML 入出力で扱う文字エンコーディング
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum XmlEncoding {
    /// UTF-8（BOM なし・既定）
    #[default]
    Utf8,
    /// UTF-8（BOM あり）
    Utf8Bom,
    /// UTF-16LE（BOM なし）
    Utf16Le,
    /// UTF-16LE（BOM あり）
    Utf16LeBom,
    /// UTF-16BE（BOM なし）
    Utf16Be,
    /// UTF-16BE（BOM あり）
    Utf16BeBom,
    /// Shift_JIS（CP932 / Windows-31J）
    ShiftJis,
    /// EUC-JP
    EucJp,
    /// ISO-2022-JP
    Iso2022Jp,
    /// ISO-8859-1（Latin-1）
    Latin1,
    /// US-ASCII
    Ascii,
}

impl XmlEncoding {
    /// XML 宣言の `encoding="..."` 属性に出力する標準名を返します。
    pub const fn header_name(self) -> &'static str {
        match self {
            Self::Utf8 | Self::Utf8Bom => "UTF-8",
            Self::Utf16Le | Self::Utf16LeBom | Self::Utf16Be | Self::Utf16BeBom => "UTF-16",
            Self::ShiftJis => "Shift_JIS",
            Self::EucJp => "EUC-JP",
            Self::Iso2022Jp => "ISO-2022-JP",
            Self::Latin1 => "ISO-8859-1",
            Self::Ascii => "US-ASCII",
        }
    }

    /// エンコーディング宣言ラベル（大小文字・前後空白無視）から `XmlEncoding` を解決します。
    pub fn from_label(label: &str) -> Option<Self> {
        let trimmed = crate::char_rules::trim_xml_whitespace(label);
        if trimmed.is_empty() || trimmed.len() > 32 || !trimmed.is_ascii() {
            return None;
        }
        let mut buf = [0u8; 32];
        let mut len = 0usize;
        for &b in trimmed.as_bytes() {
            let slot = buf.get_mut(len)?;
            *slot = b.to_ascii_lowercase();
            len = len.saturating_add(1);
        }
        let norm = buf.get(..len)?;
        match norm {
            b"utf-8" | b"utf8" | b"unicode-1-1-utf-8" | b"cp65001" => Some(Self::Utf8),
            b"utf-16" | b"utf16" | b"utf-16le" | b"utf16le" | b"ucs-2" | b"ucs-2le"
            | b"unicode" => Some(Self::Utf16Le),
            b"utf-16be" | b"utf16be" | b"ucs-2be" | b"unicodefffe" => Some(Self::Utf16Be),
            b"shift_jis" | b"shift-jis" | b"sjis" | b"s-jis" | b"cp932" | b"windows-31j"
            | b"ms932" | b"cswindows31j" | b"csshiftjis" | b"x-sjis" | b"ms_kanji" => {
                Some(Self::ShiftJis)
            }
            b"euc-jp"
            | b"euc_jp"
            | b"eucjp"
            | b"x-euc-jp"
            | b"cseucpkdfmtjapanese"
            | b"cp51932" => Some(Self::EucJp),
            b"iso-2022-jp" | b"iso2022-jp" | b"iso2022jp" | b"csiso2022jp" | b"jis"
            | b"cp50220" => Some(Self::Iso2022Jp),
            b"iso-8859-1" | b"iso_8859-1" | b"iso8859-1" | b"iso88591" | b"latin1" | b"latin-1"
            | b"l1" | b"cp819" | b"ibm819" | b"csisolatin1" | b"cp28591" => Some(Self::Latin1),
            b"us-ascii" | b"ascii" | b"ansi_x3.4-1968" | b"iso-ir-6" | b"cp367" | b"ibm367"
            | b"csascii" | b"cp20127" => Some(Self::Ascii),
            _ => None,
        }
    }
}

/// DoS・巨大展開防御用のクォータ設定
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XmlQuota {
    /// 要素ネストの最大深さ（既定 `256`）
    pub max_depth: usize,
    /// 文書全体の最大文字／バイト数（既定 `67_108_864`、`0` で無制限）
    pub max_characters_in_document: usize,
    /// 実体参照の累積展開回数上限（既定 `10_000`）
    pub max_entity_expansions: usize,
    /// 実体参照展開で生成される累積文字数上限（既定 `1_048_576`）
    pub max_characters_from_entities: usize,
    /// 実体参照のネスト展開深さ上限（既定 `16`）
    pub max_entity_depth: usize,
    /// 1 要素あたりの最大属性数（既定 `1_024`）
    pub max_attributes_per_element: usize,
    /// 要素名・属性名・接頭辞の最大バイト長（既定 `65_536`）
    pub max_name_length: usize,
    /// ツリー構築時の最大ノード数（既定 `1_000_000`）
    pub max_nodes: usize,
}

impl Default for XmlQuota {
    fn default() -> Self {
        Self::new()
    }
}

impl XmlQuota {
    /// 既定の安全クォータを返します。
    pub const fn new() -> Self {
        Self {
            max_depth: 256,
            max_characters_in_document: 67_108_864,
            max_entity_expansions: 10_000,
            max_characters_from_entities: 1_048_576,
            max_entity_depth: 16,
            max_attributes_per_element: 1_024,
            max_name_length: 65_536,
            max_nodes: 1_000_000,
        }
    }
}

/// `XmlReader` 用の読み込み設定
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmlReaderSettings {
    pub conformance_level: ConformanceLevel,
    pub dtd_policy: DtdPolicy,
    pub bom_policy: BomPolicy,
    pub check_characters: bool,
    pub ignore_whitespace: bool,
    pub ignore_comments: bool,
    pub ignore_processing_instructions: bool,
    pub process_namespaces: bool,
    pub quota: XmlQuota,
}

impl Default for XmlReaderSettings {
    fn default() -> Self {
        Self::new()
    }
}

impl XmlReaderSettings {
    /// 既定の安全な読み込み設定を返します（`DtdPolicy::Prohibit`・文字検査有効・名前空間有効）。
    pub const fn new() -> Self {
        Self {
            conformance_level: ConformanceLevel::Document,
            dtd_policy: DtdPolicy::Prohibit,
            bom_policy: BomPolicy::AutoSkip,
            check_characters: true,
            ignore_whitespace: false,
            ignore_comments: false,
            ignore_processing_instructions: false,
            process_namespaces: true,
            quota: XmlQuota::new(),
        }
    }

    pub const fn with_conformance_level(mut self, level: ConformanceLevel) -> Self {
        self.conformance_level = level;
        self
    }

    pub const fn with_dtd_policy(mut self, policy: DtdPolicy) -> Self {
        self.dtd_policy = policy;
        self
    }

    pub const fn with_bom_policy(mut self, policy: BomPolicy) -> Self {
        self.bom_policy = policy;
        self
    }

    pub const fn with_check_characters(mut self, check: bool) -> Self {
        self.check_characters = check;
        self
    }

    pub const fn with_ignore_whitespace(mut self, ignore: bool) -> Self {
        self.ignore_whitespace = ignore;
        self
    }

    pub const fn with_ignore_comments(mut self, ignore: bool) -> Self {
        self.ignore_comments = ignore;
        self
    }

    pub const fn with_ignore_processing_instructions(mut self, ignore: bool) -> Self {
        self.ignore_processing_instructions = ignore;
        self
    }

    pub const fn with_process_namespaces(mut self, process: bool) -> Self {
        self.process_namespaces = process;
        self
    }

    pub const fn with_quota(mut self, quota: XmlQuota) -> Self {
        self.quota = quota;
        self
    }
}

/// `XmlWriter` 用の書き出し設定
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmlWriterSettings {
    pub indent: bool,
    pub indent_chars: String,
    pub new_line_chars: String,
    pub omit_xml_declaration: bool,
    pub encoding: XmlEncoding,
    pub write_utf8_bom: bool,
    pub conformance_level: ConformanceLevel,
    pub new_line_on_attributes: bool,
    pub check_characters: bool,
}

impl Default for XmlWriterSettings {
    fn default() -> Self {
        Self::new()
    }
}

impl XmlWriterSettings {
    /// 既定の書き出し設定を返します（非インデント・LF・UTF-8 BOM なし・XML 宣言出力）。
    pub fn new() -> Self {
        Self {
            indent: false,
            indent_chars: String::from("  "),
            new_line_chars: String::from("\n"),
            omit_xml_declaration: false,
            encoding: XmlEncoding::Utf8,
            write_utf8_bom: false,
            conformance_level: ConformanceLevel::Document,
            new_line_on_attributes: false,
            check_characters: true,
        }
    }

    pub fn with_indent(mut self, indent: bool) -> Self {
        self.indent = indent;
        self
    }

    pub fn with_indent_chars(mut self, chars: impl Into<String>) -> Self {
        self.indent_chars = chars.into();
        self
    }

    pub fn with_new_line_chars(mut self, chars: impl Into<String>) -> Self {
        self.new_line_chars = chars.into();
        self
    }

    pub fn with_omit_xml_declaration(mut self, omit: bool) -> Self {
        self.omit_xml_declaration = omit;
        self
    }

    pub fn with_encoding(mut self, encoding: XmlEncoding) -> Self {
        self.encoding = encoding;
        self
    }

    pub fn with_write_utf8_bom(mut self, write_bom: bool) -> Self {
        self.write_utf8_bom = write_bom;
        self
    }

    pub fn with_conformance_level(mut self, level: ConformanceLevel) -> Self {
        self.conformance_level = level;
        self
    }

    pub fn with_new_line_on_attributes(mut self, on_attr: bool) -> Self {
        self.new_line_on_attributes = on_attr;
        self
    }

    pub fn with_check_characters(mut self, check: bool) -> Self {
        self.check_characters = check;
        self
    }
}

/// `XDocument` シリアライズ時の整形オプション（`.NET` `SaveOptions` 整合）
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SaveOptions {
    /// インデント整形出力（重複 `xmlns` 宣言も抑制）
    #[default]
    None,
    /// インデントを行わないコンパクト出力（重複 `xmlns` 宣言は抑制）
    DisableFormatting,
    /// インデント整形出力と重複 `xmlns` 宣言の明示的抑制
    OmitDuplicateNamespaces,
}
