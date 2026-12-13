use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::collections::{Dictionary, OrderedDictionary};
use crate::io::{IoError, IoErrorKind, IoResult};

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
enum QuoteStyle {
    None,
    Single,
    Double,
}

#[derive(Clone, Debug)]
struct KvEntry {
    section: Option<String>,
    prefix: String,
    key: String,
    value: String,
    separator: String,
    quote_style: QuoteStyle,
    inline_comment: Option<String>,
    raw: Option<String>,
}

#[derive(Clone, Debug)]
enum KvNode {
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

fn split_leading_ws(s: &str) -> (&str, &str) {
    let rest = s.trim_start_matches([' ', '\t']);
    (s.strip_suffix(rest).unwrap_or(""), rest)
}

fn split_assignment(
    line_no: usize,
    assignment: &str,
    forbid_space_in_key: bool,
) -> Result<(&str, String, &str), KeyValueError> {
    let Some((raw_lhs, raw_rhs)) = assignment.split_once('=') else {
        return Err(KeyValueError::new(
            line_no,
            "エントリに '=' が見つかりません",
        ));
    };
    let key = raw_lhs.trim_end_matches([' ', '\t']);
    if key.is_empty() || (forbid_space_in_key && key.contains([' ', '\t'])) {
        return Err(KeyValueError::new(line_no, "キー名が空または不正です"));
    }
    let sep_left = raw_lhs.strip_prefix(key).unwrap_or("");
    let (sep_right, rhs_after_ws) = split_leading_ws(raw_rhs);
    Ok((key, format!("{sep_left}={sep_right}"), rhs_after_ws))
}

fn parse_quoted_rhs(
    line_no: usize,
    rhs: &str,
    allow_semicolon_comment: bool,
    dotenv_dollar: bool,
) -> Result<Option<(String, QuoteStyle, Option<String>)>, KeyValueError> {
    let (val, style, tail) = if let Some(after_q) = rhs.strip_prefix('\'') {
        let Some((inner, tail)) = after_q.split_once('\'') else {
            return Err(KeyValueError::new(
                line_no,
                "単一引用符が閉じられていません",
            ));
        };
        (String::from(inner), QuoteStyle::Single, tail)
    } else if let Some(after_q) = rhs.strip_prefix('"') {
        let (val, tail) = parse_double_quoted(line_no, after_q, dotenv_dollar)?;
        (val, QuoteStyle::Double, tail)
    } else {
        return Ok(None);
    };

    let tail_trimmed = tail.trim_ascii();
    let valid_comment =
        tail_trimmed.starts_with('#') || (allow_semicolon_comment && tail_trimmed.starts_with(';'));
    if !tail_trimmed.is_empty() && !valid_comment {
        return Err(KeyValueError::new(
            line_no,
            "引用符の後ろに不正な文字があります",
        ));
    }
    let comment = (!tail_trimmed.is_empty()).then(|| String::from(tail));
    Ok(Some((val, style, comment)))
}

fn push_entry(
    nodes: &mut Vec<KvNode>,
    section: Option<String>,
    prefix: &str,
    key: &str,
    separator: String,
    parsed: (String, QuoteStyle, Option<String>),
    raw_line: &str,
) {
    nodes.push(KvNode::Entry(KvEntry {
        section,
        prefix: String::from(prefix),
        key: String::from(key),
        value: parsed.0,
        separator,
        quote_style: parsed.1,
        inline_comment: parsed.2,
        raw: Some(String::from(raw_line)),
    }));
}

fn parse_ini_lines(lines: &[&str], nodes: &mut Vec<KvNode>) -> Result<(), KeyValueError> {
    let mut current_section: Option<String> = None;

    for (idx, &line) in lines.iter().enumerate() {
        let line_no = idx.saturating_add(1);
        let trimmed = line.trim_ascii();
        if trimmed.is_empty() || trimmed.starts_with([';', '#']) {
            nodes.push(KvNode::CommentOrBlank(String::from(line)));
            continue;
        }
        if let Some(after_open) = trimmed.strip_prefix('[') {
            let Some((raw_sec, after_close)) = after_open.split_once(']') else {
                return Err(KeyValueError::new(
                    line_no,
                    "INI セクションヘッダの閉じ括弧 ']' がありません",
                ));
            };
            let tail = after_close.trim_ascii();
            if !tail.is_empty() && !tail.starts_with([';', '#']) {
                return Err(KeyValueError::new(
                    line_no,
                    "INI セクションヘッダの後ろに不正な文字があります",
                ));
            }
            let name = raw_sec.trim_ascii();
            if name.is_empty() {
                return Err(KeyValueError::new(line_no, "INI セクション名が空です"));
            }
            let sec_name = String::from(name);
            current_section = Some(sec_name.clone());
            nodes.push(KvNode::SectionHeader {
                raw: String::from(line),
                name: sec_name,
            });
            continue;
        }
        let (prefix, after_ws) = split_leading_ws(line);
        let (key, separator, rhs) = split_assignment(line_no, after_ws, false)?;
        let parsed = match parse_quoted_rhs(line_no, rhs, true, false)? {
            Some(p) => p,
            None => (
                String::from(rhs.trim_end_matches([' ', '\t'])),
                QuoteStyle::None,
                None,
            ),
        };
        push_entry(
            nodes,
            current_section.clone(),
            prefix,
            key,
            separator,
            parsed,
            line,
        );
    }
    Ok(())
}

fn parse_dotenv_lines(lines: &[&str], nodes: &mut Vec<KvNode>) -> Result<(), KeyValueError> {
    for (idx, &line) in lines.iter().enumerate() {
        let line_no = idx.saturating_add(1);
        let trimmed = line.trim_ascii();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            nodes.push(KvNode::CommentOrBlank(String::from(line)));
            continue;
        }
        let (leading_ws, after_ws) = split_leading_ws(line);
        let (prefix, assignment) = if let Some(after_exp) = after_ws.strip_prefix("export")
            && after_exp.starts_with([' ', '\t'])
        {
            let rest = after_exp.trim_start_matches([' ', '\t']);
            (line.strip_suffix(rest).unwrap_or(leading_ws), rest)
        } else {
            (leading_ws, after_ws)
        };
        let (key, separator, rhs) = split_assignment(line_no, assignment, true)?;
        let parsed = match parse_quoted_rhs(line_no, rhs, false, true)? {
            Some(p) => p,
            None => parse_dotenv_unquoted(rhs),
        };
        push_entry(nodes, None, prefix, key, separator, parsed, line);
    }
    Ok(())
}

fn parse_dotenv_unquoted(rhs: &str) -> (String, QuoteStyle, Option<String>) {
    let mut prev_space = false;
    let mut comment_pos = None;
    for (byte_idx, ch) in rhs.char_indices() {
        if ch == '#' && prev_space {
            comment_pos = Some(byte_idx);
            break;
        }
        prev_space = matches!(ch, ' ' | '\t');
    }
    let Some(pos) = comment_pos else {
        return (
            String::from(rhs.trim_end_matches([' ', '\t'])),
            QuoteStyle::None,
            None,
        );
    };
    let before = rhs.get(..pos).unwrap_or("");
    let val_trimmed = before.trim_end_matches([' ', '\t']);
    let ws_gap = before.strip_prefix(val_trimmed).unwrap_or("");
    let comment_text = rhs.get(pos..).unwrap_or("");
    (
        String::from(val_trimmed),
        QuoteStyle::None,
        Some(format!("{ws_gap}{comment_text}")),
    )
}

fn parse_double_quoted(
    line_no: usize,
    after_open: &str,
    dotenv_dollar: bool,
) -> Result<(String, &str), KeyValueError> {
    let mut out = String::new();
    let mut chars = after_open.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Ok((out, after_open.get(idx.saturating_add(1)..).unwrap_or(""))),
            '\\' => match chars.next() {
                Some((_, 'n')) => out.push('\n'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 't')) => out.push('\t'),
                Some((_, '"')) => out.push('"'),
                Some((_, '\\')) => out.push('\\'),
                Some((_, '$')) if dotenv_dollar => out.push('$'),
                Some((_, other)) => {
                    out.push('\\');
                    out.push(other);
                }
                None => {
                    return Err(KeyValueError::new(
                        line_no,
                        "二重引用符内のエスケープが途中で終了しています",
                    ));
                }
            },
            c => out.push(c),
        }
    }
    Err(KeyValueError::new(
        line_no,
        "二重引用符が閉じられていません",
    ))
}

fn has_odd_trailing_backslashes(s: &str) -> bool {
    s.chars().rev().take_while(|&c| c == '\\').count() % 2 == 1
}

fn parse_properties_lines(
    lines: &[&str],
    use_crlf: bool,
    nodes: &mut Vec<KvNode>,
) -> Result<(), KeyValueError> {
    let nl = if use_crlf { "\r\n" } else { "\n" };
    let mut idx = 0usize;

    while let Some(&line) = lines.get(idx) {
        let start_line_no = idx.saturating_add(1);
        let trimmed_start = line.trim_start_matches([' ', '\t', '\x0C']);
        if trimmed_start.is_empty() || trimmed_start.starts_with(['#', '!']) {
            nodes.push(KvNode::CommentOrBlank(String::from(line)));
            idx = idx.saturating_add(1);
            continue;
        }

        let mut raw_buf = String::from(line);
        let mut logical = String::new();
        if has_odd_trailing_backslashes(line) {
            logical.push_str(line.strip_suffix('\\').unwrap_or(line));
            loop {
                idx = idx.saturating_add(1);
                let Some(&next_line) = lines.get(idx) else {
                    break;
                };
                raw_buf.push_str(nl);
                raw_buf.push_str(next_line);
                let cont = next_line.trim_start_matches([' ', '\t', '\x0C']);
                if has_odd_trailing_backslashes(cont) {
                    logical.push_str(cont.strip_suffix('\\').unwrap_or(cont));
                } else {
                    logical.push_str(cont);
                    break;
                }
            }
        } else {
            logical.push_str(line);
        }

        let trimmed_logical = logical.trim_start_matches([' ', '\t', '\x0C']);
        let prefix = logical.strip_suffix(trimmed_logical).unwrap_or("");
        let (key, separator, value) = parse_properties_kv(start_line_no, trimmed_logical)?;
        nodes.push(KvNode::Entry(KvEntry {
            section: None,
            prefix: String::from(prefix),
            key,
            value,
            separator,
            quote_style: QuoteStyle::None,
            inline_comment: None,
            raw: Some(raw_buf),
        }));
        idx = idx.saturating_add(1);
    }
    Ok(())
}

fn parse_properties_kv(
    line_no: usize,
    text: &str,
) -> Result<(String, String, String), KeyValueError> {
    let mut chars = text.char_indices().peekable();
    let mut key = String::new();
    let mut sep_start = None;

    while let Some(&(idx, ch)) = chars.peek() {
        if matches!(ch, '=' | ':' | ' ' | '\t' | '\x0C') {
            sep_start = Some(idx);
            break;
        }
        let _ = chars.next();
        if ch == '\\' {
            push_properties_escape(line_no, &mut chars, &mut key)?;
        } else {
            key.push(ch);
        }
    }
    if key.is_empty() {
        return Err(KeyValueError::new(line_no, "プロパティキー名が空です"));
    }
    let Some(s_start) = sep_start else {
        return Ok((key, String::from("="), String::new()));
    };

    skip_prop_ws(&mut chars);
    if matches!(chars.peek(), Some(&(_, '=' | ':'))) {
        let _ = chars.next();
        skip_prop_ws(&mut chars);
    }

    let val_start = chars.peek().map_or(text.len(), |&(idx, _)| idx);
    let raw_sep = text.get(s_start..val_start).unwrap_or("=");
    let separator = if raw_sep.contains(['\r', '\n']) {
        String::from("=")
    } else {
        String::from(raw_sep)
    };

    let mut value = String::new();
    while let Some((_, ch)) = chars.next() {
        if ch == '\\' {
            push_properties_escape(line_no, &mut chars, &mut value)?;
        } else {
            value.push(ch);
        }
    }
    Ok((key, separator, value))
}

fn skip_prop_ws(chars: &mut core::iter::Peekable<core::str::CharIndices<'_>>) {
    while matches!(chars.peek(), Some(&(_, ' ' | '\t' | '\x0C'))) {
        let _ = chars.next();
    }
}

fn push_properties_escape(
    line_no: usize,
    chars: &mut core::iter::Peekable<core::str::CharIndices<'_>>,
    out: &mut String,
) -> Result<(), KeyValueError> {
    let Some((_, esc)) = chars.next() else {
        return Ok(());
    };
    match esc {
        'n' => out.push('\n'),
        'r' => out.push('\r'),
        't' => out.push('\t'),
        'f' => out.push('\x0C'),
        'u' => {
            let code = read_hex4(line_no, chars)?;
            let scalar = if (0xD800..=0xDBFF).contains(&code) {
                if !matches!(chars.next(), Some((_, '\\')))
                    || !matches!(chars.next(), Some((_, 'u')))
                {
                    return Err(KeyValueError::new(
                        line_no,
                        "上位サロゲートの後に下位サロゲート '\\uXXXX' がありません",
                    ));
                }
                let low = read_hex4(line_no, chars)?;
                if !(0xDC00..=0xDFFF).contains(&low) {
                    return Err(KeyValueError::new(
                        line_no,
                        "不正な下位サロゲート '\\uXXXX' です",
                    ));
                }
                0x10000u32
                    .saturating_add((u32::from(code).saturating_sub(0xD800)) << 10)
                    .saturating_add(u32::from(low).saturating_sub(0xDC00))
            } else if (0xDC00..=0xDFFF).contains(&code) {
                return Err(KeyValueError::new(
                    line_no,
                    "孤立した下位サロゲート '\\uXXXX' です",
                ));
            } else {
                u32::from(code)
            };
            let ch = char::from_u32(scalar)
                .ok_or_else(|| KeyValueError::new(line_no, "Unicode コードポイントが不正です"))?;
            out.push(ch);
        }
        other => out.push(other),
    }
    Ok(())
}

fn read_hex4(
    line_no: usize,
    chars: &mut core::iter::Peekable<core::str::CharIndices<'_>>,
) -> Result<u16, KeyValueError> {
    let mut val = 0u16;
    for _ in 0..4 {
        let Some((_, ch)) = chars.next() else {
            return Err(KeyValueError::new(
                line_no,
                "Unicode エスケープ '\\uXXXX' の桁数が不足しています",
            ));
        };
        let Some(digit) = ch.to_digit(16) else {
            return Err(KeyValueError::new(
                line_no,
                "Unicode エスケープ '\\uXXXX' に 16 進以外の文字が含まれています",
            ));
        };
        val = (val << 4) | (digit as u16);
    }
    Ok(val)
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
