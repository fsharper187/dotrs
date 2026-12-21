use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::doc_decor::{DocNewline, LineSuffix};
use crate::options::LineEnding;

/// 第 2 層 CST スカラーのリテラル表現スタイル
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DocScalarStyle {
    Plain,
    SingleQuoted,
    DoubleQuoted,
    LiteralBlock,
    FoldedBlock,
}

/// 値配置形態（同一行値または次行ブロック値）
#[derive(Clone, Debug)]
pub(crate) enum DocValueShape {
    /// `key: value # comment\n` または `- value # comment\n`
    Inline {
        sep_raw: String,
        value: DocNode,
        line_suffix: LineSuffix,
        newline: DocNewline,
    },
    /// `key: &anc # comment\n  child: ...`
    NextLine {
        header_props_raw: String,
        header_suffix: LineSuffix,
        header_newline: DocNewline,
        value: DocNode,
    },
}

/// ブロックマッピングの 1 エントリ（Gapless 無損失保持）
#[derive(Clone, Debug)]
pub(crate) struct DocBlockEntry {
    pub(crate) leading_trivia: String,
    pub(crate) indent_raw: String,
    pub(crate) key_node: DocNode,
    pub(crate) key_text: Option<String>,
    pub(crate) key_to_colon_raw: String,
    pub(crate) value_shape: DocValueShape,
}

/// ブロックマッピング CST
#[derive(Clone, Debug)]
pub(crate) struct DocBlockMap {
    pub(crate) indent: usize,
    pub(crate) entries: Vec<DocBlockEntry>,
}

/// ブロックシーケンスの 1 要素（Gapless 無損失保持）
#[derive(Clone, Debug)]
pub(crate) struct DocBlockSeqItem {
    pub(crate) leading_trivia: String,
    pub(crate) indent_raw: String,
    pub(crate) value_shape: DocValueShape,
}

/// ブロックシーケンス CST
#[derive(Clone, Debug)]
pub(crate) struct DocBlockSeq {
    pub(crate) indent: usize,
    pub(crate) items: Vec<DocBlockSeqItem>,
}

/// Flow マッピングの 1 エントリ
#[derive(Clone, Debug)]
pub(crate) struct DocFlowMapEntry {
    pub(crate) leading_sep: String,
    pub(crate) key_node: DocNode,
    pub(crate) key_text: Option<String>,
    pub(crate) key_to_colon_raw: String,
    pub(crate) colon_to_val_raw: String,
    pub(crate) value: DocNode,
}

/// Flow マッピング CST
#[derive(Clone, Debug)]
pub(crate) struct DocFlowMap {
    pub(crate) entries: Vec<DocFlowMapEntry>,
    pub(crate) trailing_sep: String,
}

/// Flow シーケンスの 1 要素
#[derive(Clone, Debug)]
pub(crate) struct DocFlowSeqItem {
    pub(crate) leading_sep: String,
    pub(crate) value: DocNode,
}

/// Flow シーケンス CST
#[derive(Clone, Debug)]
pub(crate) struct DocFlowSeq {
    pub(crate) items: Vec<DocFlowSeqItem>,
    pub(crate) trailing_sep: String,
}

/// 無損失 CST ノード種別
#[derive(Clone, Debug)]
pub(crate) enum DocNodeKind {
    Empty,
    Scalar {
        raw: String,
        #[allow(dead_code)]
        style: DocScalarStyle,
    },
    Alias {
        raw: String,
        #[allow(dead_code)]
        target: String,
    },
    BlockMap(DocBlockMap),
    BlockSeq(DocBlockSeq),
    FlowMap(DocFlowMap),
    FlowSeq(DocFlowSeq),
    /// 明示 `?` 複合キー等の複雑ノードを 1 バイトそのまま保持するノード
    Raw {
        raw: String,
    },
}

/// アンカー `&name`・タグ `!tag` を展開せず保持する無損失 CST ノード
#[derive(Clone, Debug)]
pub(crate) struct DocNode {
    pub(crate) props_raw: String,
    pub(crate) kind: DocNodeKind,
}

impl DocNode {
    pub(crate) fn empty() -> Self {
        Self {
            props_raw: String::new(),
            kind: DocNodeKind::Empty,
        }
    }

    pub(crate) fn scalar(raw: String, style: DocScalarStyle) -> Self {
        Self {
            props_raw: String::new(),
            kind: DocNodeKind::Scalar { raw, style },
        }
    }

    pub(crate) fn with_props(mut self, props_raw: String) -> Self {
        self.props_raw = props_raw;
        self
    }

    pub(crate) fn is_raw_block_scalar(&self) -> bool {
        matches!(
            self.kind,
            DocNodeKind::Scalar {
                style: DocScalarStyle::LiteralBlock | DocScalarStyle::FoldedBlock,
                ..
            }
        )
    }
}

/// 第 2 層：コメント・空行・改行種別・ディレクティブ・アンカー/エイリアスを 1 バイト無損失保持する単一 YAML ドキュメント
#[derive(Clone, Debug)]
pub struct YamlDocument {
    pub(crate) had_bom: bool,
    pub(crate) default_newline: LineEnding,
    pub(crate) prologue_raw: String,
    pub(crate) root: DocNode,
    pub(crate) epilogue_raw: String,
}

impl YamlDocument {
    /// 空のドキュメントを生成します。
    pub fn new() -> Self {
        Self {
            had_bom: false,
            default_newline: LineEnding::Lf,
            prologue_raw: String::new(),
            root: DocNode::empty(),
            epilogue_raw: String::new(),
        }
    }

    /// 入力先頭に UTF-8 BOM が含まれていたか（`BomPolicy::Skip` 時）を返します。
    pub const fn had_bom(&self) -> bool {
        self.had_bom
    }

    /// ドキュメント既定の改行コード（CRLF / LF）を返します。
    pub const fn default_line_ending(&self) -> LineEnding {
        self.default_newline
    }
}

impl Default for YamlDocument {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for YamlDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_yaml_string())
    }
}

/// 第 2 層：複数ドキュメントストリームを 1 バイト無損失保持するコンテナ
#[derive(Clone, Debug)]
pub struct YamlDocumentStream {
    pub(crate) had_bom: bool,
    pub(crate) default_newline: LineEnding,
    pub(crate) documents: Vec<YamlDocument>,
    pub(crate) trailing_raw: String,
}

impl YamlDocumentStream {
    /// 空のドキュメントストリームを生成します。
    pub fn new() -> Self {
        Self {
            had_bom: false,
            default_newline: LineEnding::Lf,
            documents: Vec::new(),
            trailing_raw: String::new(),
        }
    }

    /// 入力先頭に UTF-8 BOM が含まれていたかを返します。
    pub const fn had_bom(&self) -> bool {
        self.had_bom
    }

    /// 保持しているドキュメント数を返します。
    pub fn len(&self) -> usize {
        self.documents.len()
    }

    /// ストリームが空かを返します。
    pub fn is_empty(&self) -> bool {
        self.documents.is_empty()
    }

    /// 格納されたドキュメント列の参照スライスを返します。
    pub fn documents(&self) -> &[YamlDocument] {
        self.documents.as_slice()
    }

    /// 格納されたドキュメント列の可変参照スライスを返します。
    pub fn documents_mut(&mut self) -> &mut [YamlDocument] {
        self.documents.as_mut_slice()
    }
}

impl Default for YamlDocumentStream {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for YamlDocumentStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_yaml_string())
    }
}
