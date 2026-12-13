use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::collections::{Dictionary, OrderedDictionary};
use crate::io::{IoError, IoErrorKind, IoResult};

use super::key_value_parser::{parse_dotenv_lines, parse_ini_lines, parse_properties_lines};

/// キー・値テキスト形式の種別
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum KeyValueFormat {
    #[default]
    Ini,
    DotEnv,
    Properties,
}

/// キー・値テキスト解析エラー
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyValueError {
    line: usize,
    message: &'static str,
}

impl KeyValueError {
    pub const fn new(line: usize, message: &'static str) -> Self {
        Self { line, message }
    }

    pub const fn line(&self) -> usize {
        self.line
    }

    pub const fn message(&self) -> &'static str {
        self.message
    }
}

impl fmt::Display for KeyValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(
                f,
                "キー・値テキスト解析エラー ({} 行目): {}",
                self.line, self.message
            )
        } else {
            write!(f, "キー・値テキスト解析エラー: {}", self.message)
        }
    }
}

impl core::error::Error for KeyValueError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum QuoteStyle {
    None,
    Single,
    Double,
}

#[derive(Clone, Debug)]
pub(super) struct KvEntry {
    pub(super) section: Option<String>,
    pub(super) prefix: String,
    pub(super) key: String,
    pub(super) value: String,
    pub(super) separator: String,
    pub(super) quote_style: QuoteStyle,
    pub(super) inline_comment: Option<String>,
    pub(super) raw: Option<String>,
}

#[derive(Clone, Debug)]
pub(super) enum KvNode {
    CommentOrBlank(String),
    SectionHeader { raw: String, name: String },
    Entry(KvEntry),
}

/// コメント・空行・セクション構造を保持したまま非破壊編集できるキー・値ドキュメント
#[derive(Clone, Debug)]
pub struct KeyValueDocument {
    format: KeyValueFormat,
    nodes: Vec<KvNode>,
    use_crlf: bool,
    trailing_newline: bool,
}

impl Default for KeyValueDocument {
    fn default() -> Self {
        Self::new(KeyValueFormat::Ini)
    }
}

impl KeyValueDocument {
    /// 指定形式で空の `KeyValueDocument` を生成します。
    pub const fn new(format: KeyValueFormat) -> Self {
        Self {
            format,
            nodes: Vec::new(),
            use_crlf: false,
            trailing_newline: true,
        }
    }

    /// 既定形式（INI）でテキストを解析します。
    pub fn parse(text: &str) -> Result<Self, KeyValueError> {
        Self::parse_with_format(text, KeyValueFormat::Ini)
    }

    /// 指定した形式（INI / `.env` / `.properties`）でテキストを解析します。
    pub fn parse_with_format(text: &str, format: KeyValueFormat) -> Result<Self, KeyValueError> {
        let body = text.strip_prefix('\u{FEFF}').unwrap_or(text);
        let use_crlf = body.contains("\r\n");
        let trailing_newline = body.ends_with('\n');
        let mut doc = Self {
            format,
            nodes: Vec::new(),
            use_crlf,
            trailing_newline,
        };
        if body.is_empty() {
            return Ok(doc);
        }

        let mut raw_lines: Vec<&str> = body.split('\n').collect();
        if trailing_newline {
            let _ = raw_lines.pop();
        }
        let lines: Vec<&str> = raw_lines
            .into_iter()
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();

        match format {
            KeyValueFormat::Ini => parse_ini_lines(&lines, &mut doc.nodes)?,
            KeyValueFormat::DotEnv => parse_dotenv_lines(&lines, &mut doc.nodes)?,
            KeyValueFormat::Properties => parse_properties_lines(&lines, use_crlf, &mut doc.nodes)?,
        }
        Ok(doc)
    }

    /// ドキュメントの形式を返します。
    pub const fn format(&self) -> KeyValueFormat {
        self.format
    }

    /// 無所属（グローバル）セクションからキーの値を取得します。
    pub fn get(&self, key: &str) -> Option<&str> {
        self.find_value(None, key)
    }

    /// 指定セクション（空文字列は無所属セクション）からキーの値を取得します。
    pub fn get_in_section(&self, section: &str, key: &str) -> Option<&str> {
        self.find_value(normalize_section(Some(section)), key)
    }

    /// 無所属セクションからキーの値を取得します（不在時は `IoErrorKind::NotFound`）。
    pub fn try_get(&self, key: &str) -> IoResult<&str> {
        self.get(key).ok_or_else(|| {
            IoError::new(
                IoErrorKind::NotFound,
                "指定されたキーがドキュメント内に存在しません",
            )
        })
    }

    /// 指定セクションからキーの値を取得します（不在時は `IoErrorKind::NotFound`）。
    pub fn try_get_in_section(&self, section: &str, key: &str) -> IoResult<&str> {
        self.get_in_section(section, key).ok_or_else(|| {
            IoError::new(
                IoErrorKind::NotFound,
                "指定されたキーがセクション内に存在しません",
            )
        })
    }

    /// 無所属セクションへキーと値を設定します（既存キーは元の位置・コメントを保持して更新）。
    pub fn set(&mut self, key: &str, value: &str) {
        self.set_target(None, key, value);
    }

    /// 指定セクションへキーと値を設定します（未存在セクションは末尾へ作成）。
    pub fn set_in_section(&mut self, section: &str, key: &str, value: &str) {
        self.set_target(normalize_section(Some(section)), key, value);
    }

    /// 無所属セクションからキーを削除し、最後の値を返します。
    pub fn remove(&mut self, key: &str) -> Option<String> {
        self.remove_target(None, key)
    }

    /// 指定セクションからキーを削除し、最後の値を返します。
    pub fn remove_in_section(&mut self, section: &str, key: &str) -> Option<String> {
        self.remove_target(normalize_section(Some(section)), key)
    }

    /// 出現順（重複排除済み）のセクション名一覧を返します。
    pub fn sections(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for node in &self.nodes {
            if let KvNode::SectionHeader { name, .. } = node {
                let s = name.as_str();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
        out
    }

    /// 指定セクション（`None` または `Some("")` は無所属）の全エントリを文書順で返します。
    pub fn entries(&self, section: Option<&str>) -> Vec<(&str, &str)> {
        let target = normalize_section(section);
        let mut out = Vec::new();
        for node in &self.nodes {
            if let KvNode::Entry(entry) = node
                && entry.section.as_deref() == target
            {
                out.push((entry.key.as_str(), entry.value.as_str()));
            }
        }
        out
    }

    /// 指定セクションのエントリを `Dictionary<String, String>` へ変換します（重複キーは後勝ち）。
    pub fn to_dictionary(&self, section: Option<&str>) -> Dictionary<String, String> {
        let mut dict = Dictionary::new();
        for (k, v) in self.entries(section) {
            dict.insert(String::from(k), String::from(v));
        }
        dict
    }

    /// 指定セクションのエントリを順序保持辞書 `OrderedDictionary<String, String>` へ変換します。
    pub fn to_ordered_dictionary(
        &self,
        section: Option<&str>,
    ) -> OrderedDictionary<String, String> {
        let mut dict = OrderedDictionary::new();
        for (k, v) in self.entries(section) {
            dict.insert(String::from(k), String::from(v));
        }
        dict
    }

    /// 既存コメント・空行・セクション配置を維持したテキストへシリアライズします。
    pub fn to_text(&self) -> String {
        if self.nodes.is_empty() {
            return String::new();
        }
        let nl = if self.use_crlf { "\r\n" } else { "\n" };
        let mut out = String::new();
        for (idx, node) in self.nodes.iter().enumerate() {
            if idx > 0 {
                out.push_str(nl);
            }
            match node {
                KvNode::CommentOrBlank(raw) | KvNode::SectionHeader { raw, .. } => {
                    out.push_str(raw)
                }
                KvNode::Entry(entry) => match &entry.raw {
                    Some(raw) => out.push_str(raw),
                    None => format_entry(self.format, entry, &mut out),
                },
            }
        }
        if self.trailing_newline {
            out.push_str(nl);
        }
        out
    }

    fn find_value(&self, target: Option<&str>, key: &str) -> Option<&str> {
        self.nodes.iter().rev().find_map(|node| match node {
            KvNode::Entry(e) if e.section.as_deref() == target && e.key == key => {
                Some(e.value.as_str())
            }
            _ => None,
        })
    }

    fn set_target(&mut self, target: Option<&str>, key: &str, value: &str) {
        for node in self.nodes.iter_mut().rev() {
            if let KvNode::Entry(e) = node
                && e.section.as_deref() == target
                && e.key == key
            {
                e.value.clear();
                e.value.push_str(value);
                e.raw = None;
                return;
            }
        }
        let new_entry = KvNode::Entry(KvEntry {
            section: target.map(String::from),
            prefix: String::new(),
            key: String::from(key),
            value: String::from(value),
            separator: String::from(default_separator(self.format)),
            quote_style: QuoteStyle::None,
            inline_comment: None,
            raw: None,
        });
        let insert_pos = match target {
            None => self
                .nodes
                .iter()
                .rposition(|n| matches!(n, KvNode::Entry(e) if e.section.is_none()))
                .map(|p| p.saturating_add(1))
                .or_else(|| {
                    self.nodes
                        .iter()
                        .position(|n| matches!(n, KvNode::SectionHeader { .. }))
                }),
            Some(sec) => self
                .nodes
                .iter()
                .rposition(|n| matches!(n, KvNode::Entry(e) if e.section.as_deref() == Some(sec)))
                .or_else(|| {
                    self.nodes.iter().rposition(
                        |n| matches!(n, KvNode::SectionHeader { name, .. } if name == sec),
                    )
                })
                .map(|p| p.saturating_add(1)),
        };
        if let Some(pos) = insert_pos {
            self.nodes.insert(pos, new_entry);
        } else {
            if let Some(sec) = target {
                self.nodes.push(KvNode::SectionHeader {
                    raw: format!("[{sec}]"),
                    name: String::from(sec),
                });
            }
            self.nodes.push(new_entry);
        }
    }

    fn remove_target(&mut self, target: Option<&str>, key: &str) -> Option<String> {
        let mut last_value = None;
        let mut idx = 0usize;
        while let Some(node) = self.nodes.get(idx) {
            if matches!(node, KvNode::Entry(e) if e.section.as_deref() == target && e.key == key) {
                if let KvNode::Entry(removed) = self.nodes.remove(idx) {
                    last_value = Some(removed.value);
                }
            } else {
                idx = idx.saturating_add(1);
            }
        }
        last_value
    }
}

impl fmt::Display for KeyValueDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_text())
    }
}

/// INI / `.env` / `.properties` 向け簡易静的解析ヘルパー
pub struct KeyValueText;

impl KeyValueText {
    /// INI 形式テキストを解析します。
    pub fn parse_ini(text: &str) -> Result<KeyValueDocument, KeyValueError> {
        KeyValueDocument::parse_with_format(text, KeyValueFormat::Ini)
    }
    /// `.env` 形式テキストを解析します。
    pub fn parse_dotenv(text: &str) -> Result<KeyValueDocument, KeyValueError> {
        KeyValueDocument::parse_with_format(text, KeyValueFormat::DotEnv)
    }
    /// Java `.properties` 形式テキストを解析します。
    pub fn parse_properties(text: &str) -> Result<KeyValueDocument, KeyValueError> {
        KeyValueDocument::parse_with_format(text, KeyValueFormat::Properties)
    }
    /// 指定形式でテキストを解析し、`Dictionary<String, String>` へ変換します（INI の名前付きセクションは `"section.key"`）。
    pub fn parse_to_dictionary(
        text: &str,
        format: KeyValueFormat,
    ) -> Result<Dictionary<String, String>, KeyValueError> {
        let doc = KeyValueDocument::parse_with_format(text, format)?;
        let mut dict = Dictionary::new();
        for node in &doc.nodes {
            if let KvNode::Entry(entry) = node {
                let full_key = match &entry.section {
                    Some(sec) => format!("{sec}.{}", entry.key),
                    None => entry.key.clone(),
                };
                dict.insert(full_key, entry.value.clone());
            }
        }
        Ok(dict)
    }
}

fn normalize_section(section: Option<&str>) -> Option<&str> {
    match section {
        Some(s) if !s.is_empty() => Some(s),
        _ => None,
    }
}

const fn default_separator(format: KeyValueFormat) -> &'static str {
    match format {
        KeyValueFormat::Ini => " = ",
        KeyValueFormat::DotEnv | KeyValueFormat::Properties => "=",
    }
}

fn format_entry(format: KeyValueFormat, entry: &KvEntry, out: &mut String) {
    out.push_str(&entry.prefix);
    if format == KeyValueFormat::Properties {
        write_properties_escaped(&entry.key, true, out);
    } else {
        out.push_str(&entry.key);
    }
    out.push_str(&entry.separator);

    if format == KeyValueFormat::Properties {
        write_properties_escaped(&entry.value, false, out);
    } else if entry.quote_style == QuoteStyle::Single && !entry.value.contains('\'') {
        out.push('\'');
        out.push_str(&entry.value);
        out.push('\'');
    } else if entry.quote_style != QuoteStyle::None
        || (format == KeyValueFormat::DotEnv
            && (entry.value.contains(['\n', '\r', '#'])
                || entry.value.starts_with([' ', '\t'])
                || entry.value.ends_with([' ', '\t'])))
    {
        write_double_quoted(&entry.value, out);
    } else {
        out.push_str(&entry.value);
    }

    if let Some(comment) = &entry.inline_comment {
        out.push_str(comment);
    }
}

fn write_double_quoted(val: &str, out: &mut String) {
    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_properties_escaped(val: &str, is_key: bool, out: &mut String) {
    for (idx, ch) in val.char_indices() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0C' => out.push_str("\\f"),
            '=' | ':' if is_key => {
                out.push('\\');
                out.push(ch);
            }
            ' ' if is_key || idx == 0 => out.push_str("\\ "),
            c => out.push(c),
        }
    }
}
