use alloc::string::String;
use alloc::vec::Vec;

use super::error::{JsonError, JsonErrorKind, JsonOptions, JsonResult};
use super::value::{JsonNumber, JsonObject, JsonValue};

pub(super) struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    options: &'a JsonOptions,
}

impl<'a> Parser<'a> {
    pub(super) const fn new(input: &'a str, options: &'a JsonOptions) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
            options,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn error_at(&self, offset: usize, kind: JsonErrorKind) -> JsonError {
        let (line, column) = compute_line_col(self.bytes, offset);
        JsonError::new(kind, offset, line, column)
    }

    fn error(&self, kind: JsonErrorKind) -> JsonError {
        self.error_at(self.pos, kind)
    }

    fn unexpected_char(&self) -> JsonError {
        let ch = self
            .input
            .get(self.pos..)
            .and_then(|s| s.chars().next())
            .unwrap_or('\0');
        self.error(JsonErrorKind::UnexpectedToken(ch))
    }

    pub(super) fn parse_root(&mut self) -> JsonResult<JsonValue> {
        self.skip_trivia()?;
        let root = self.parse_value(0)?;
        self.skip_trivia()?;
        if self.pos < self.bytes.len() {
            return Err(self.error(JsonErrorKind::TrailingCharacters));
        }
        Ok(root)
    }

    fn skip_trivia(&mut self) -> JsonResult<()> {
        loop {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                    self.pos += 1;
                } else {
                    break;
                }
            }

            if self.options.allow_comments
                && self.bytes.get(self.pos) == Some(&b'/')
                && let Some(&next) = self.bytes.get(self.pos + 1)
            {
                if next == b'/' {
                    self.pos += 2;
                    while let Some(b) = self.peek() {
                        self.pos += 1;
                        if b == b'\n' {
                            break;
                        }
                    }
                    continue;
                } else if next == b'*' {
                    let comment_start = self.pos;
                    self.pos += 2;
                    let mut closed = false;
                    while self.pos + 1 < self.bytes.len() {
                        if self.bytes.get(self.pos..self.pos + 2) == Some(b"*/") {
                            self.pos += 2;
                            closed = true;
                            break;
                        }
                        self.pos += 1;
                    }
                    if !closed {
                        return Err(self.error_at(comment_start, JsonErrorKind::UnexpectedEof));
                    }
                    continue;
                }
            }

            return Ok(());
        }
    }

    fn parse_value(&mut self, depth: usize) -> JsonResult<JsonValue> {
        let Some(b) = self.peek() else {
            return Err(self.error(JsonErrorKind::UnexpectedEof));
        };
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(self.unexpected_char()),
        }
    }

    fn parse_literal(&mut self, literal: &[u8], value: JsonValue) -> JsonResult<JsonValue> {
        let rem = self.bytes.get(self.pos..).unwrap_or(&[]);
        if rem.len() < literal.len() {
            if literal.starts_with(rem) {
                return Err(self.error_at(self.bytes.len(), JsonErrorKind::UnexpectedEof));
            }
            return Err(self.unexpected_char());
        }
        if rem.starts_with(literal) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(self.unexpected_char())
        }
    }

    fn parse_string(&mut self) -> JsonResult<String> {
        self.pos += 1; // 先頭の '"' をスキップ
        let mut out = String::new();
        let mut chunk_start = self.pos;

        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                let slice = self
                    .input
                    .get(chunk_start..self.pos)
                    .ok_or_else(|| self.error(JsonErrorKind::InvalidUtf8))?;
                if out.is_empty() {
                    self.pos += 1;
                    return Ok(String::from(slice));
                }
                if chunk_start < self.pos {
                    out.push_str(slice);
                }
                self.pos += 1;
                return Ok(out);
            } else if b == b'\\' {
                if chunk_start < self.pos {
                    let slice = self
                        .input
                        .get(chunk_start..self.pos)
                        .ok_or_else(|| self.error(JsonErrorKind::InvalidUtf8))?;
                    out.push_str(slice);
                }
                let esc_start = self.pos;
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(self.error(JsonErrorKind::UnexpectedEof));
                };
                match esc {
                    b'"' => {
                        out.push('"');
                        self.pos += 1;
                    }
                    b'\\' => {
                        out.push('\\');
                        self.pos += 1;
                    }
                    b'/' => {
                        out.push('/');
                        self.pos += 1;
                    }
                    b'b' => {
                        out.push('\u{0008}');
                        self.pos += 1;
                    }
                    b'f' => {
                        out.push('\u{000C}');
                        self.pos += 1;
                    }
                    b'n' => {
                        out.push('\n');
                        self.pos += 1;
                    }
                    b'r' => {
                        out.push('\r');
                        self.pos += 1;
                    }
                    b't' => {
                        out.push('\t');
                        self.pos += 1;
                    }
                    b'u' => {
                        self.pos += 1;
                        let code = self.parse_hex4(esc_start)?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos.saturating_add(6) > self.bytes.len()
                                || self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u")
                            {
                                return Err(
                                    self.error_at(esc_start, JsonErrorKind::InvalidUnicodeEscape)
                                );
                            }
                            self.pos += 2;
                            let low = self.parse_hex4(esc_start)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(
                                    self.error_at(esc_start, JsonErrorKind::InvalidUnicodeEscape)
                                );
                            }
                            let scalar =
                                0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(scalar).ok_or_else(|| {
                                self.error_at(esc_start, JsonErrorKind::InvalidUnicodeEscape)
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(
                                self.error_at(esc_start, JsonErrorKind::InvalidUnicodeEscape)
                            );
                        } else {
                            let ch = char::from_u32(code as u32).ok_or_else(|| {
                                self.error_at(esc_start, JsonErrorKind::InvalidUnicodeEscape)
                            })?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.error_at(esc_start, JsonErrorKind::InvalidEscape)),
                }
                chunk_start = self.pos;
            } else if b < 0x20 {
                return Err(self.error(JsonErrorKind::UnexpectedControlChar));
            } else {
                self.pos += 1;
            }
        }

        Err(self.error(JsonErrorKind::UnexpectedEof))
    }

    fn parse_hex4(&mut self, esc_start: usize) -> JsonResult<u16> {
        let Some(hex) = self.bytes.get(self.pos..self.pos.saturating_add(4)) else {
            return Err(self.error_at(self.bytes.len(), JsonErrorKind::UnexpectedEof));
        };
        let mut val = 0u16;
        for &b in hex {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(self.error_at(esc_start, JsonErrorKind::InvalidUnicodeEscape)),
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> JsonResult<JsonValue> {
        let start = self.pos;
        let mut is_float = false;

        let is_neg = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };

        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.error_at(start, JsonErrorKind::InvalidNumber));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            Some(_) => return Err(self.error_at(start, JsonErrorKind::InvalidNumber)),
            None => return Err(self.error(JsonErrorKind::UnexpectedEof)),
        }

        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error_at(start, JsonErrorKind::InvalidNumber));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error_at(start, JsonErrorKind::InvalidNumber));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let Some(raw) = self.input.get(start..self.pos) else {
            return Err(self.error_at(start, JsonErrorKind::InvalidNumber));
        };
        if !is_float {
            if raw == "-0" {
                return Ok(JsonValue::Number(JsonNumber::from_u64(0)));
            }
            if is_neg {
                if let Ok(i) = raw.parse::<i64>() {
                    return Ok(JsonValue::Number(JsonNumber::from_i64(i)));
                }
            } else if let Ok(u) = raw.parse::<u64>() {
                return Ok(JsonValue::Number(JsonNumber::from_u64(u)));
            }
        }

        let f = raw
            .parse::<f64>()
            .map_err(|_| self.error_at(start, JsonErrorKind::InvalidNumber))?;
        let num = JsonNumber::from_f64(f)
            .ok_or_else(|| self.error_at(start, JsonErrorKind::NonFiniteNumber))?;
        Ok(JsonValue::Number(num))
    }

    fn parse_array(&mut self, depth: usize) -> JsonResult<JsonValue> {
        if depth >= self.options.max_depth {
            return Err(self.error(JsonErrorKind::MaxDepthExceeded));
        }
        self.pos += 1; // '['
        self.skip_trivia()?;
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(Vec::new()));
        }

        let mut items = Vec::new();
        loop {
            let val = self.parse_value(depth + 1)?;
            items.push(val);
            self.skip_trivia()?;

            match self.peek() {
                Some(b',') => {
                    let comma_pos = self.pos;
                    self.pos += 1;
                    self.skip_trivia()?;
                    if self.peek() == Some(b']') {
                        if self.options.allow_trailing_commas {
                            self.pos += 1;
                            return Ok(JsonValue::Array(items));
                        }
                        return Err(self.error_at(comma_pos, JsonErrorKind::TrailingComma));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                Some(_) => return Err(self.error(JsonErrorKind::ExpectedCommaOrEnd)),
                None => return Err(self.error(JsonErrorKind::UnexpectedEof)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> JsonResult<JsonValue> {
        if depth >= self.options.max_depth {
            return Err(self.error(JsonErrorKind::MaxDepthExceeded));
        }
        self.pos += 1; // '{'
        self.skip_trivia()?;
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(JsonObject::new()));
        }

        let mut obj = JsonObject::new();
        loop {
            match self.peek() {
                Some(b'"') => {}
                Some(_) => return Err(self.error(JsonErrorKind::ExpectedPropertyName)),
                None => return Err(self.error(JsonErrorKind::UnexpectedEof)),
            }
            let key = self.parse_string()?;
            self.skip_trivia()?;

            match self.peek() {
                Some(b':') => self.pos += 1,
                Some(_) => return Err(self.error(JsonErrorKind::ExpectedColon)),
                None => return Err(self.error(JsonErrorKind::UnexpectedEof)),
            }
            self.skip_trivia()?;

            let val = self.parse_value(depth + 1)?;
            obj.insert(key, val);
            self.skip_trivia()?;

            match self.peek() {
                Some(b',') => {
                    let comma_pos = self.pos;
                    self.pos += 1;
                    self.skip_trivia()?;
                    if self.peek() == Some(b'}') {
                        if self.options.allow_trailing_commas {
                            self.pos += 1;
                            return Ok(JsonValue::Object(obj));
                        }
                        return Err(self.error_at(comma_pos, JsonErrorKind::TrailingComma));
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(obj));
                }
                Some(_) => return Err(self.error(JsonErrorKind::ExpectedCommaOrEnd)),
                None => return Err(self.error(JsonErrorKind::UnexpectedEof)),
            }
        }
    }
}

fn compute_line_col(bytes: &[u8], offset: usize) -> (usize, usize) {
    let limit = offset.min(bytes.len());
    let mut line = 1usize;
    let mut col = 1usize;
    for &b in bytes.get(..limit).unwrap_or(bytes) {
        if b == b'\n' {
            line += 1;
            col = 1;
        } else if (b & 0xC0) != 0x80 {
            col += 1;
        }
    }
    (line, col)
}
