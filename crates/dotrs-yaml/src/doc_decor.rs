use alloc::string::String;
use alloc::vec::Vec;

use crate::char_rules::{is_yaml_printable, is_yaml_ws};
use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::options::LineEnding;

/// 元の改行種別（未編集時の CRLF / LF / 改行なし を 1 バイト再現）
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

/// 行末に付随する空白とインライン `#` コメント（改行手前まで）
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
        let after_hash = raw.strip_prefix('#').unwrap_or(raw);
        let trimmed = after_hash.strip_prefix(' ').unwrap_or(after_hash);
        Some(String::from(trimmed))
    }

    pub(crate) fn set_comment_text(&mut self, comment: Option<&str>) -> YamlResult<()> {
        match comment {
            None => {
                self.ws.clear();
                self.comment = None;
            }
            Some(text) => {
                validate_inline_comment(text)?;
                if self.ws.is_empty() {
                    self.ws = String::from(" ");
                }
                if text.starts_with('#') {
                    self.comment = Some(String::from(text));
                } else {
                    let mut c = String::with_capacity(text.len().saturating_add(2));
                    c.push_str("# ");
                    c.push_str(text);
                    self.comment = Some(c);
                }
            }
        }
        Ok(())
    }
}

/// 入力テキスト内で最初に出現する改行コード（CRLF / LF）を検出します。
pub(crate) fn detect_default_newline(text: &str) -> LineEnding {
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                return LineEnding::Crlf;
            }
            return LineEnding::Lf;
        }
        if ch == '\n' {
            return LineEnding::Lf;
        }
    }
    LineEnding::Lf
}

/// `[空白][#コメント][改行]` の生行末文字列を `LineSuffix` と `DocNewline` へ無損失分解します。
pub(crate) fn split_line_suffix_and_newline(raw: &str) -> (LineSuffix, DocNewline) {
    let (body, nl) = if let Some(s) = raw.strip_suffix("\r\n") {
        (s, DocNewline::Crlf)
    } else if let Some(s) = raw.strip_suffix('\n') {
        (s, DocNewline::Lf)
    } else {
        (raw, DocNewline::None)
    };
    let mut ws_end: usize = 0;
    for (idx, ch) in body.char_indices() {
        if is_yaml_ws(ch) {
            ws_end = idx.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    let ws = String::from(body.get(..ws_end).unwrap_or(""));
    let rest = body.get(ws_end..).unwrap_or("");
    let comment = if rest.is_empty() {
        None
    } else {
        Some(String::from(rest))
    };
    (LineSuffix { ws, comment }, nl)
}

/// トリビア文字列内の先行 `# コメント` 行群をテキストとして抽出します。
pub(crate) fn extract_comment_lines(trivia: &str) -> Option<String> {
    let mut lines: Vec<&str> = Vec::new();
    for raw_line in trivia.split('\n') {
        let line = raw_line
            .strip_suffix('\r')
            .unwrap_or(raw_line)
            .trim_start_matches([' ', '\t']);
        if let Some(after_hash) = line.strip_prefix('#') {
            lines.push(after_hash.strip_prefix(' ').unwrap_or(after_hash));
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

/// 指定インデントと改行コードでコメントブロック文字列を整形します。
pub(crate) fn format_comment_block(text: &str, indent: &str, nl: &str) -> YamlResult<String> {
    let mut out = String::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        validate_comment_line_chars(line)?;
        out.push_str(indent);
        if line.starts_with('#') {
            out.push_str(line);
        } else {
            out.push_str("# ");
            out.push_str(line);
        }
        out.push_str(nl);
    }
    Ok(out)
}

/// 既存トリビア内の先頭空行を保持したまま、コメント行群のみを差し替えます。
pub(crate) fn replace_comment_in_trivia(existing: &str, new_block: Option<&str>) -> String {
    let mut prefix_blanks = String::new();
    let mut rest = existing;
    while let Some(pos) = rest.find('\n') {
        let line_with_nl = rest.get(..pos.saturating_add(1)).unwrap_or("");
        let no_nl = line_with_nl.strip_suffix('\n').unwrap_or(line_with_nl);
        let body = no_nl.strip_suffix('\r').unwrap_or(no_nl);
        if body.trim_matches([' ', '\t']).is_empty() {
            prefix_blanks.push_str(line_with_nl);
            rest = rest.get(pos.saturating_add(1)..).unwrap_or("");
        } else {
            break;
        }
    }
    if let Some(block) = new_block {
        prefix_blanks.push_str(block);
    }
    prefix_blanks
}

pub(crate) fn validate_inline_comment(text: &str) -> YamlResult<()> {
    if text.contains(['\n', '\r']) {
        return Err(YamlError::new(
            YamlErrorKind::InvalidControlChar,
            "インラインコメントに改行を含めることはできません",
        ));
    }
    validate_comment_line_chars(text)
}

fn validate_comment_line_chars(line: &str) -> YamlResult<()> {
    for ch in line.chars() {
        if matches!(ch, '\n' | '\r') || !is_yaml_printable(ch) {
            return Err(YamlError::new(
                YamlErrorKind::InvalidControlChar,
                "コメント文字列に許可されない制御文字または改行が含まれています",
            ));
        }
    }
    Ok(())
}
