use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
#[cfg(feature = "fs")]
use dotrs_core::System::IO::AsPath;
use dotrs_core::System::IO::{Read, Write};

use crate::error::TomlResult;
use crate::io;
use crate::options::{LineEnding, ParseOptions};
use crate::serializer;
use crate::value::TomlValue;

/// 行末に付随する空白とインラインコメント（`#` 以降、改行の手前まで）
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LineSuffix {
    pub(crate) ws: String,
    pub(crate) comment: Option<String>,
}

impl LineSuffix {
    pub(crate) fn write_to(&self, out: &mut String) {
        out.push_str(&self.ws);
        if let Some(c) = &self.comment {
            out.push_str(c);
        }
    }

    pub(crate) fn comment_text(&self) -> Option<String> {
        let raw = self.comment.as_deref()?;
        let body = raw.strip_prefix('#').unwrap_or(raw);
        let trimmed = body.strip_prefix(' ').unwrap_or(body);
        Some(String::from(trimmed))
    }
}

/// 元の改行種別（未編集時の CRLF / LF / EOF 改行なし を 1 バイト再現）
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DocNewline {
    #[default]
    None,
    Lf,
    Crlf,
}

impl DocNewline {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Lf => "\n",
            Self::Crlf => "\r\n",
        }
    }

    pub(crate) const fn from_line_ending(ending: LineEnding) -> Self {
        match ending {
            LineEnding::Lf => Self::Lf,
            LineEnding::Crlf => Self::Crlf,
        }
    }
}

/// インラインテーブル内の単一キー・値フィールド
#[derive(Clone, Debug)]
pub(crate) struct DocInlineField {
    /// `{` または直前要素の直後からキー直前までの生文字列（2 番目以降は `,` を含む）
    pub(crate) leading_sep: String,
    pub(crate) key_segments: Vec<String>,
    pub(crate) key_raw: String,
    pub(crate) eq_raw: String,
    pub(crate) value: DocValue,
}

/// 無損失インラインテーブル表現
#[derive(Clone, Debug)]
pub(crate) struct DocInlineTableRepr {
    pub(crate) fields: Vec<DocInlineField>,
    /// 末尾要素（空テーブルなら `{`）から `}` 直前までの生文字列（v1.1 末尾カンマ・コメント含む）
    pub(crate) trailing_sep: String,
}

impl DocInlineTableRepr {
    pub(crate) fn write_to(&self, out: &mut String, max_depth: usize) {
        out.push('{');
        for field in &self.fields {
            out.push_str(&field.leading_sep);
            out.push_str(&field.key_raw);
            out.push_str(&field.eq_raw);
            field.value.write_to(out, max_depth);
        }
        out.push_str(&self.trailing_sep);
        out.push('}');
    }
}

/// 意味値と元リテラル表記の双方を保持する無損失ドキュメント値
#[derive(Clone, Debug)]
pub(crate) struct DocValue {
    pub(crate) value: TomlValue,
    pub(crate) raw: Option<String>,
    pub(crate) inline_table: Option<DocInlineTableRepr>,
}

impl DocValue {
    pub(crate) fn from_formatted(value: TomlValue) -> Self {
        Self {
            value,
            raw: None,
            inline_table: None,
        }
    }

    pub(crate) fn write_to(&self, out: &mut String, max_depth: usize) {
        if let Some(inline) = &self.inline_table {
            inline.write_to(out, max_depth);
        } else if let Some(raw) = &self.raw {
            out.push_str(raw);
        } else {
            let formatted = serializer::format_inline_value(&self.value, max_depth)
                .unwrap_or_else(|_| String::new());
            out.push_str(&formatted);
        }
    }
}

/// 無損失キー・値エントリ
#[derive(Clone, Debug)]
pub(crate) struct DocEntry {
    pub(crate) leading_decor: String,
    pub(crate) key_segments: Vec<String>,
    pub(crate) key_raw: String,
    pub(crate) eq_raw: String,
    pub(crate) value: DocValue,
    pub(crate) line_suffix: LineSuffix,
    pub(crate) newline: DocNewline,
}

impl DocEntry {
    pub(crate) fn write_to(&self, out: &mut String, max_depth: usize) {
        out.push_str(&self.leading_decor);
        out.push_str(&self.key_raw);
        out.push_str(&self.eq_raw);
        self.value.write_to(out, max_depth);
        self.line_suffix.write_to(out);
        out.push_str(self.newline.as_str());
    }
}

/// セクション種別
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DocSectionKind {
    Root,
    Table,
    ArrayOfTables,
}

/// 無損失セクションノード（次セクション直前のコメントは次セクションの `leading_decor` へ帰属）
#[derive(Clone, Debug)]
pub(crate) struct DocSection {
    pub(crate) kind: DocSectionKind,
    pub(crate) leading_decor: String,
    pub(crate) header_segments: Vec<String>,
    pub(crate) header_raw: String,
    pub(crate) line_suffix: LineSuffix,
    pub(crate) newline: DocNewline,
    pub(crate) entries: Vec<DocEntry>,
}

impl DocSection {
    pub(crate) fn root() -> Self {
        Self {
            kind: DocSectionKind::Root,
            leading_decor: String::new(),
            header_segments: Vec::new(),
            header_raw: String::new(),
            line_suffix: LineSuffix::default(),
            newline: DocNewline::None,
            entries: Vec::new(),
        }
    }

    pub(crate) fn write_to(&self, out: &mut String, max_depth: usize) {
        if self.kind != DocSectionKind::Root {
            out.push_str(&self.leading_decor);
            out.push_str(&self.header_raw);
            self.line_suffix.write_to(out);
            out.push_str(self.newline.as_str());
        }
        for entry in &self.entries {
            entry.write_to(out, max_depth);
        }
    }
}

/// 第 2 層：コメント・空行・改行種別・元リテラル表記を完全保持する TOML ドキュメント
#[derive(Clone, Debug)]
pub struct TomlDocument {
    pub(crate) had_bom: bool,
    pub(crate) default_newline: LineEnding,
    pub(crate) max_depth: usize,
    pub(crate) sections: Vec<DocSection>,
    pub(crate) trailing_decor: String,
}

impl TomlDocument {
    /// 空のドキュメントを生成します。
    pub fn new() -> Self {
        Self {
            had_bom: false,
            default_newline: LineEnding::Lf,
            max_depth: crate::options::TomlQuota::DEFAULT_MAX_DEPTH,
            sections: alloc::vec![DocSection::root()],
            trailing_decor: String::new(),
        }
    }

    /// 入力先頭に UTF-8 BOM が含まれていたか（`BomPolicy::Skip` 時）を返します。
    pub const fn had_bom(&self) -> bool {
        self.had_bom
    }

    /// 現在のドキュメントを無損失で TOML 文字列へ戻します。
    pub fn to_toml_string(&self) -> String {
        let mut out = String::new();
        for section in &self.sections {
            section.write_to(&mut out, self.max_depth);
        }
        out.push_str(&self.trailing_decor);
        out
    }

    /// 任意の `Read` ストリームから無損失 `TomlDocument` を読み込みます。
    pub fn read_from_reader<R: Read>(reader: &mut R) -> TomlResult<Self> {
        io::read_document_from_reader(reader)
    }

    /// オプション付きで `Read` ストリームから無損失 `TomlDocument` を読み込みます。
    pub fn read_from_reader_with<R: Read>(
        reader: &mut R,
        options: &ParseOptions,
    ) -> TomlResult<Self> {
        io::read_document_from_reader_with(reader, options)
    }

    /// 無損失 `TomlDocument` を任意の `Write` ストリームへ書き出します。
    pub fn write_to_writer<W: Write>(&self, writer: &mut W) -> TomlResult<()> {
        io::write_document_to_writer(writer, self)
    }

    /// ファイルから無損失 `TomlDocument` を読み込みます。
    #[cfg(feature = "fs")]
    pub fn read_from_file(path: impl AsPath) -> TomlResult<Self> {
        io::read_document_from_file(path)
    }

    /// オプション付きでファイルから無損失 `TomlDocument` を読み込みます。
    #[cfg(feature = "fs")]
    pub fn read_from_file_with(path: impl AsPath, options: &ParseOptions) -> TomlResult<Self> {
        io::read_document_from_file_with(path, options)
    }

    /// 無損失 `TomlDocument` をファイルへ書き出します。
    #[cfg(feature = "fs")]
    pub fn write_to_file(&self, path: impl AsPath) -> TomlResult<()> {
        io::write_document_to_file(path, self)
    }

    /// 無損失 `TomlDocument` を一時ファイル経由で原子的に保存します。
    #[cfg(feature = "fs")]
    pub fn write_atomic_to_file(&self, path: impl AsPath) -> TomlResult<()> {
        io::write_document_atomic_to_file(path, self)
    }
}

impl Default for TomlDocument {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for TomlDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_toml_string())
    }
}
