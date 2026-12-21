use alloc::string::String;

use crate::TomlErrorKind;
use crate::error::TomlResult;
use crate::lexer::{Lexer, SourcePos};
use crate::options::TomlVersion;

impl<'a> Lexer<'a> {
    pub(crate) fn lex_basic_string(&mut self) -> TomlResult<String> {
        let start_pos = self.pos();
        self.bump_byte(); // '"'
        let mut out = String::new();
        while let Some(ch) = self.peek_char() {
            match ch {
                '"' => {
                    self.bump_byte();
                    return Ok(out);
                }
                '\\' => {
                    let esc_char = self.lex_escape_seq()?;
                    out.push(esc_char);
                }
                '\n' | '\r' => {
                    return Err(self.err_here(
                        TomlErrorKind::InvalidControlChar,
                        "単一行基本文字列内に改行を含めることはできません",
                    ));
                }
                c if is_disallowed_string_control(c) => {
                    return Err(self.err_here(
                        TomlErrorKind::InvalidControlChar,
                        "基本文字列内に禁止制御文字が含まれています",
                    ));
                }
                c => {
                    out.push(c);
                    self.bump_char();
                }
            }
        }
        Err(self.err_at(
            start_pos,
            TomlErrorKind::UnexpectedEof,
            "基本文字列が閉じられていません",
        ))
    }

    pub(crate) fn lex_literal_string(&mut self) -> TomlResult<String> {
        let start_pos = self.pos();
        self.bump_byte(); // '\''
        let mut out = String::new();
        while let Some(ch) = self.peek_char() {
            match ch {
                '\'' => {
                    self.bump_byte();
                    return Ok(out);
                }
                '\n' | '\r' => {
                    return Err(self.err_here(
                        TomlErrorKind::InvalidControlChar,
                        "単一行生文字列内に改行を含めることはできません",
                    ));
                }
                c if is_disallowed_string_control(c) => {
                    return Err(self.err_here(
                        TomlErrorKind::InvalidControlChar,
                        "生文字列内に禁止制御文字が含まれています",
                    ));
                }
                c => {
                    out.push(c);
                    self.bump_char();
                }
            }
        }
        Err(self.err_at(
            start_pos,
            TomlErrorKind::UnexpectedEof,
            "生文字列が閉じられていません",
        ))
    }

    pub(crate) fn lex_ml_basic_string(&mut self) -> TomlResult<String> {
        let start_pos = self.pos();
        self.advance_triple_open();
        let _ = self.consume_newline()?;

        let mut out = String::new();
        while let Some(ch) = self.peek_char() {
            if ch == '"' {
                if let Some(done) = self.consume_ml_quotes(b'"', '"', &mut out)? {
                    return Ok(done);
                }
                continue;
            }
            if ch == '\\' {
                if self.is_line_ending_backslash() {
                    self.skip_line_ending_backslash()?;
                    continue;
                }
                let esc = self.lex_escape_seq()?;
                out.push(esc);
                continue;
            }
            if ch == '\r' {
                self.consume_newline()?;
                out.push('\n');
                continue;
            }
            if ch == '\n' {
                self.bump_byte();
                out.push('\n');
                continue;
            }
            if is_disallowed_string_control(ch) {
                return Err(self.err_here(
                    TomlErrorKind::InvalidControlChar,
                    "複数行基本文字列内に禁止制御文字が含まれています",
                ));
            }
            out.push(ch);
            self.bump_char();
        }
        Err(self.err_at(
            start_pos,
            TomlErrorKind::UnexpectedEof,
            "複数行基本文字列が閉じられていません",
        ))
    }

    pub(crate) fn lex_ml_literal_string(&mut self) -> TomlResult<String> {
        let start_pos = self.pos();
        self.advance_triple_open();
        let _ = self.consume_newline()?;

        let mut out = String::new();
        while let Some(ch) = self.peek_char() {
            if ch == '\'' {
                if let Some(done) = self.consume_ml_quotes(b'\'', '\'', &mut out)? {
                    return Ok(done);
                }
                continue;
            }
            if ch == '\r' {
                self.consume_newline()?;
                out.push('\n');
                continue;
            }
            if ch == '\n' {
                self.bump_byte();
                out.push('\n');
                continue;
            }
            if is_disallowed_string_control(ch) {
                return Err(self.err_here(
                    TomlErrorKind::InvalidControlChar,
                    "複数行生文字列内に禁止制御文字が含まれています",
                ));
            }
            out.push(ch);
            self.bump_char();
        }
        Err(self.err_at(
            start_pos,
            TomlErrorKind::UnexpectedEof,
            "複数行生文字列が閉じられていません",
        ))
    }

    fn consume_ml_quotes(
        &mut self,
        q_byte: u8,
        q_char: char,
        out: &mut String,
    ) -> TomlResult<Option<String>> {
        let mut count: usize = 0;
        while self.peek_byte() == Some(q_byte) {
            self.bump_byte();
            count = count.saturating_add(1);
        }
        match count {
            1 => {
                out.push(q_char);
                Ok(None)
            }
            2 => {
                out.push(q_char);
                out.push(q_char);
                Ok(None)
            }
            3 => Ok(Some(core::mem::take(out))),
            4 => {
                out.push(q_char);
                Ok(Some(core::mem::take(out)))
            }
            5 => {
                out.push(q_char);
                out.push(q_char);
                Ok(Some(core::mem::take(out)))
            }
            _ => Err(self.err_here(
                TomlErrorKind::SyntaxError,
                "複数行文字列の閉じデリミタ付近に 6 個以上の連続クォートがあります",
            )),
        }
    }

    fn is_line_ending_backslash(&self) -> bool {
        let Some(after_bs) = self.rest().get(1..) else {
            return false;
        };
        for &b in after_bs.as_bytes() {
            match b {
                b' ' | b'\t' => continue,
                b'\n' | b'\r' => return true,
                _ => return false,
            }
        }
        false
    }

    fn skip_line_ending_backslash(&mut self) -> TomlResult<()> {
        self.bump_byte(); // '\\'
        self.skip_ws();
        if !self.consume_newline()? {
            return Err(self.err_here(
                TomlErrorKind::InvalidEscape,
                "行継続バックスラッシュの直後は空白・タブと改行のみ許可されます",
            ));
        }
        loop {
            self.skip_ws();
            if self.consume_newline()? {
                continue;
            }
            break;
        }
        Ok(())
    }

    fn lex_escape_seq(&mut self) -> TomlResult<char> {
        let esc_pos = self.pos();
        self.bump_byte(); // '\\'
        let Some(ch) = self.bump_char() else {
            return Err(self.err_at(
                esc_pos,
                TomlErrorKind::UnexpectedEof,
                "エスケープシーケンスが途中で終了しました",
            ));
        };
        let is_v1_1 = self.options().version == TomlVersion::V1_1;
        match ch {
            'b' => Ok('\u{0008}'),
            't' => Ok('\t'),
            'n' => Ok('\n'),
            'f' => Ok('\u{000C}'),
            'r' => Ok('\r'),
            '"' => Ok('"'),
            '\\' => Ok('\\'),
            'e' if is_v1_1 => Ok('\u{001B}'),
            'x' if is_v1_1 => self.lex_hex_escape(2, esc_pos),
            'u' => self.lex_hex_escape(4, esc_pos),
            'U' => self.lex_hex_escape(8, esc_pos),
            'e' | 'x' => Err(self.err_at(
                esc_pos,
                TomlErrorKind::InvalidEscape,
                "\\e および \\xHH エスケープは TOML v1.1 モードでのみ許可されます",
            )),
            _ => Err(self.err_at(
                esc_pos,
                TomlErrorKind::InvalidEscape,
                "サポートされていないエスケープシーケンスです",
            )),
        }
    }

    fn lex_hex_escape(&mut self, digits: usize, esc_pos: SourcePos) -> TomlResult<char> {
        let mut val: u32 = 0;
        for _ in 0..digits {
            let Some(ch) = self.bump_char() else {
                return Err(self.err_at(
                    esc_pos,
                    TomlErrorKind::InvalidEscape,
                    "16 進エスケープの桁数が不足しています",
                ));
            };
            let Some(d) = ch.to_digit(16) else {
                return Err(self.err_at(
                    esc_pos,
                    TomlErrorKind::InvalidEscape,
                    "16 進エスケープに非 16 進文字が含まれています",
                ));
            };
            val = (val << 4) | d;
        }
        if (0xD800..=0xDFFF).contains(&val) {
            return Err(self.err_at(
                esc_pos,
                TomlErrorKind::InvalidEscape,
                "Unicode サロゲートコードポイントは許可されません",
            ));
        }
        char::from_u32(val).ok_or_else(|| {
            self.err_at(
                esc_pos,
                TomlErrorKind::InvalidEscape,
                "Unicode スカラー値の範囲 (0..=0x10FFFF) を超えています",
            )
        })
    }
}

const fn is_disallowed_string_control(ch: char) -> bool {
    let code = ch as u32;
    code <= 0x08 || (code >= 0x0B && code <= 0x1F) || code == 0x7F
}
