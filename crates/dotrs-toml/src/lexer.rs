use alloc::string::String;

use crate::datetime::TomlDateTime;
use crate::error::{TomlError, TomlErrorKind, TomlResult};
use crate::options::{BomPolicy, ParseOptions};
use crate::value::TomlValue;

/// ソース上の位置情報（0 始まりバイト位置＋1 始まり行・列）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SourcePos {
    pub(crate) offset: usize,
    pub(crate) line: usize,
    pub(crate) column: usize,
}

/// 元のソース文字列上のバイト範囲
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Span {
    pub(crate) start: usize,
    pub(crate) end: usize,
}

/// 字句解析済みのキーセグメント
#[derive(Clone, Debug)]
pub(crate) struct LexKey {
    pub(crate) value: String,
    pub(crate) pos: SourcePos,
}

/// 字句解析済みのスカラー値
#[derive(Clone, Debug)]
pub(crate) struct LexScalar {
    pub(crate) value: TomlValue,
    pub(crate) span: Span,
}

/// 添字・範囲スライス・`split_at` を一切使用しないカーソル駆動レキサ
#[derive(Clone, Copy)]
pub(crate) struct Lexer<'a> {
    src: &'a str,
    pos: usize,
    line: usize,
    column: usize,
    options: ParseOptions,
}

impl<'a> Lexer<'a> {
    /// 先頭 BOM チェックと入力サイズクォータ検査を行ってレキサを初期化します。
    pub(crate) fn create(input: &'a str, options: ParseOptions) -> TomlResult<(Self, bool)> {
        if input.len() > options.quota.max_bytes {
            return Err(TomlError::new(
                TomlErrorKind::QuotaExceeded,
                "入力バイト数が max_bytes 上限を超過しています",
            ));
        }

        let (src, had_bom) = if let Some(stripped) = input.strip_prefix('\u{FEFF}') {
            match options.bom_policy {
                BomPolicy::Skip => (stripped, true),
                BomPolicy::Reject => {
                    return Err(TomlError::new(
                        TomlErrorKind::UnexpectedBom,
                        "入力先頭の UTF-8 BOM は設定により拒否されました",
                    )
                    .with_position(1, 1, 0));
                }
            }
        } else {
            (input, false)
        };

        Ok((
            Self {
                src,
                pos: 0,
                line: 1,
                column: 1,
                options,
            },
            had_bom,
        ))
    }

    pub(crate) const fn src(&self) -> &'a str {
        self.src
    }

    pub(crate) const fn options(&self) -> ParseOptions {
        self.options
    }

    pub(crate) const fn pos(&self) -> SourcePos {
        SourcePos {
            offset: self.pos,
            line: self.line,
            column: self.column,
        }
    }

    pub(crate) fn slice(&self, span: Span) -> &'a str {
        self.src.get(span.start..span.end).unwrap_or("")
    }

    pub(crate) fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    pub(crate) fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    pub(crate) fn peek_byte(&self) -> Option<u8> {
        self.rest().as_bytes().first().copied()
    }

    pub(crate) fn peek_byte_at(&self, delta: usize) -> Option<u8> {
        self.rest().as_bytes().get(delta).copied()
    }

    pub(crate) fn peek_char(&self) -> Option<char> {
        self.rest().chars().next()
    }

    pub(crate) fn starts_with(&self, prefix: &str) -> bool {
        self.rest().starts_with(prefix)
    }

    pub(crate) fn err_here(&self, kind: TomlErrorKind, msg: &str) -> TomlError {
        TomlError::new(kind, msg).with_position(self.line, self.column, self.pos)
    }

    pub(crate) fn err_at(&self, pos: SourcePos, kind: TomlErrorKind, msg: &str) -> TomlError {
        TomlError::new(kind, msg).with_position(pos.line, pos.column, pos.offset)
    }

    pub(crate) fn advance_triple_open(&mut self) {
        self.pos = self.pos.saturating_add(3);
        self.column = self.column.saturating_add(3);
    }

    pub(crate) fn bump_byte(&mut self) -> Option<u8> {
        let b = self.peek_byte()?;
        self.pos = self.pos.saturating_add(1);
        if b == b'\n' {
            self.line = self.line.saturating_add(1);
            self.column = 1;
        } else {
            self.column = self.column.saturating_add(1);
        }
        Some(b)
    }

    pub(crate) fn bump_char(&mut self) -> Option<char> {
        let ch = self.peek_char()?;
        self.pos = self.pos.saturating_add(ch.len_utf8());
        if ch == '\n' {
            self.line = self.line.saturating_add(1);
            self.column = 1;
        } else {
            self.column = self.column.saturating_add(1);
        }
        Some(ch)
    }

    /// 水平空白（半角スペース・タブ）のみをスキップします。
    pub(crate) fn skip_ws(&mut self) {
        while matches!(self.peek_byte(), Some(b' ' | b'\t')) {
            self.bump_byte();
        }
    }

    /// 改行（`\n` または `\r\n`）を消費します。単独 `\r` はエラー。
    pub(crate) fn consume_newline(&mut self) -> TomlResult<bool> {
        match self.peek_byte() {
            Some(b'\n') => {
                self.bump_byte();
                Ok(true)
            }
            Some(b'\r') => {
                if self.peek_byte_at(1) == Some(b'\n') {
                    self.pos = self.pos.saturating_add(2);
                    self.line = self.line.saturating_add(1);
                    self.column = 1;
                    Ok(true)
                } else {
                    Err(self.err_here(
                        TomlErrorKind::InvalidControlChar,
                        "LF を伴わない単独の CR は許可されません",
                    ))
                }
            }
            _ => Ok(false),
        }
    }

    /// コメント本体（`#` から改行直前まで）を禁止制御文字チェックしつつ消費します。
    pub(crate) fn skip_comment(&mut self) -> TomlResult<bool> {
        if self.peek_byte() != Some(b'#') {
            return Ok(false);
        }
        self.bump_byte();
        while let Some(ch) = self.peek_char() {
            if ch == '\n' {
                break;
            }
            if ch == '\r' {
                if self.peek_byte_at(1) == Some(b'\n') {
                    break;
                }
                return Err(self.err_here(
                    TomlErrorKind::InvalidControlChar,
                    "コメント内の単独 CR は許可されません",
                ));
            }
            if is_disallowed_comment_control(ch) {
                return Err(self.err_here(
                    TomlErrorKind::InvalidControlChar,
                    "コメント内に禁止制御文字が含まれています",
                ));
            }
            self.bump_char();
        }
        Ok(true)
    }

    /// 空白・コメント・改行をスキップします。
    pub(crate) fn skip_ws_comments_newlines(&mut self) -> TomlResult<()> {
        loop {
            self.skip_ws();
            if self.skip_comment()? {
                continue;
            }
            if self.consume_newline()? {
                continue;
            }
            break;
        }
        Ok(())
    }

    /// キーセグメント（裸キー・単一行基本文字列・単一行生文字列）を文脈分離解析します。
    pub(crate) fn lex_key_segment(&mut self) -> TomlResult<LexKey> {
        let start_pos = self.pos();
        match self.peek_byte() {
            Some(b'"') => {
                if self.starts_with("\"\"\"") {
                    return Err(self.err_here(
                        TomlErrorKind::SyntaxError,
                        "複数行基本文字列はキーとして使用できません",
                    ));
                }
                let value = self.lex_basic_string()?;
                Ok(LexKey {
                    value,
                    pos: start_pos,
                })
            }
            Some(b'\'') => {
                if self.starts_with("'''") {
                    return Err(self.err_here(
                        TomlErrorKind::SyntaxError,
                        "複数行生文字列はキーとして使用できません",
                    ));
                }
                let value = self.lex_literal_string()?;
                Ok(LexKey {
                    value,
                    pos: start_pos,
                })
            }
            Some(b) if is_bare_key_byte(b) => {
                while let Some(nb) = self.peek_byte() {
                    if is_bare_key_byte(nb) {
                        self.bump_byte();
                    } else {
                        break;
                    }
                }
                let span = Span {
                    start: start_pos.offset,
                    end: self.pos,
                };
                Ok(LexKey {
                    value: String::from(self.slice(span)),
                    pos: start_pos,
                })
            }
            Some(_) => Err(self.err_here(
                TomlErrorKind::SyntaxError,
                "キーに許可されない文字が含まれています",
            )),
            None => Err(self.err_here(
                TomlErrorKind::UnexpectedEof,
                "キーが期待されましたが入力が終了しました",
            )),
        }
    }

    /// 値位置のスカラーリテラルを読み取ります。
    pub(crate) fn lex_scalar(&mut self) -> TomlResult<LexScalar> {
        let start = self.pos;
        let value = match self.peek_byte() {
            Some(b'"') => {
                if self.starts_with("\"\"\"") {
                    TomlValue::String(self.lex_ml_basic_string()?)
                } else {
                    TomlValue::String(self.lex_basic_string()?)
                }
            }
            Some(b'\'') => {
                if self.starts_with("'''") {
                    TomlValue::String(self.lex_ml_literal_string()?)
                } else {
                    TomlValue::String(self.lex_literal_string()?)
                }
            }
            Some(b't' | b'f' | b'i' | b'n') => self.lex_keyword_or_special_float()?,
            Some(b'+' | b'-' | b'0'..=b'9') => self.lex_number_or_datetime()?,
            Some(_) => {
                return Err(self.err_here(
                    TomlErrorKind::SyntaxError,
                    "値として無効な文字が出現しました",
                ));
            }
            None => {
                return Err(self.err_here(
                    TomlErrorKind::UnexpectedEof,
                    "値が期待されましたが入力が終了しました",
                ));
            }
        };
        Ok(LexScalar {
            value,
            span: Span {
                start,
                end: self.pos,
            },
        })
    }

    fn lex_keyword_or_special_float(&mut self) -> TomlResult<TomlValue> {
        let start_pos = self.pos();
        while let Some(b) = self.peek_byte() {
            if is_bare_value_byte(b) {
                self.bump_byte();
            } else {
                break;
            }
        }
        let raw = self.slice(Span {
            start: start_pos.offset,
            end: self.pos,
        });
        match raw {
            "true" => Ok(TomlValue::Boolean(true)),
            "false" => Ok(TomlValue::Boolean(false)),
            "inf" => Ok(TomlValue::Float(f64::INFINITY)),
            "nan" => Ok(TomlValue::Float(f64::NAN)),
            _ => Err(self.err_at(
                start_pos,
                TomlErrorKind::SyntaxError,
                "不正なリテラルキーワードです（小文字のみ許可）",
            )),
        }
    }

    fn lex_number_or_datetime(&mut self) -> TomlResult<TomlValue> {
        let start_pos = self.pos();
        while let Some(b) = self.peek_byte() {
            if is_bare_value_byte(b) {
                self.bump_byte();
            } else {
                break;
            }
        }
        let first_part = self.slice(Span {
            start: start_pos.offset,
            end: self.pos,
        });

        // YYYY-MM-DD の直後が単一半角スペース＋時刻 (HH:) の場合のみ一括して日時トークン化
        if looks_like_date_prefix(first_part)
            && first_part.len() == 10
            && self.peek_byte() == Some(b' ')
            && starts_with_time_pattern(self.rest().get(1..).unwrap_or(""))
        {
            self.bump_byte(); // ' '
            while let Some(b) = self.peek_byte() {
                if is_bare_value_byte(b) {
                    self.bump_byte();
                } else {
                    break;
                }
            }
        }

        let raw = self.slice(Span {
            start: start_pos.offset,
            end: self.pos,
        });

        if raw == "+inf" {
            return Ok(TomlValue::Float(f64::INFINITY));
        }
        if raw == "-inf" {
            return Ok(TomlValue::Float(f64::NEG_INFINITY));
        }
        if raw == "+nan" || raw == "-nan" {
            return Ok(TomlValue::Float(f64::NAN));
        }

        if looks_like_date_prefix(raw) || starts_with_time_pattern(raw) {
            return TomlDateTime::parse_with(
                raw,
                self.options.version,
                self.options.leap_second_policy,
            )
            .map(TomlValue::DateTime)
            .map_err(|e| e.with_position(start_pos.line, start_pos.column, start_pos.offset));
        }

        if raw.contains(['.', 'e', 'E']) && !raw.starts_with("0x") {
            return crate::number::parse_toml_float(raw)
                .map(TomlValue::Float)
                .map_err(|e| e.with_position(start_pos.line, start_pos.column, start_pos.offset));
        }

        crate::number::parse_toml_integer(raw)
            .map(TomlValue::Integer)
            .map_err(|e| e.with_position(start_pos.line, start_pos.column, start_pos.offset))
    }
}

const fn is_bare_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

const fn is_bare_value_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'.' | b':')
}

const fn is_disallowed_comment_control(ch: char) -> bool {
    let code = ch as u32;
    code <= 0x08 || (code >= 0x0A && code <= 0x1F) || code == 0x7F
}

fn looks_like_date_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 10
        && b.get(0..4)
            .is_some_and(|y| y.iter().all(u8::is_ascii_digit))
        && b.get(4) == Some(&b'-')
        && b.get(5..7)
            .is_some_and(|m| m.iter().all(u8::is_ascii_digit))
        && b.get(7) == Some(&b'-')
        && b.get(8..10)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
}

fn starts_with_time_pattern(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3
        && b.first().is_some_and(u8::is_ascii_digit)
        && b.get(1).is_some_and(u8::is_ascii_digit)
        && b.get(2) == Some(&b':')
}
