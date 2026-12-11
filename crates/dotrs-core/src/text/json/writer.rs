use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use super::error::{JsonError, JsonErrorKind, JsonOptions, JsonResult};
use super::ser_de::JsonSerialize;
use super::value::JsonNumber;

#[derive(Clone, Copy)]
struct WriterScope {
    has_elements: bool,
}

/// 中間 DOM を経由せず UTF-8 JSON テキストを直接構築するライター
pub struct JsonWriter {
    buf: String,
    pretty: bool,
    ignore_null_fields: bool,
    stack: Vec<WriterScope>,
}

impl JsonWriter {
    pub fn new(pretty: bool) -> Self {
        Self {
            buf: String::with_capacity(128),
            pretty,
            ignore_null_fields: false,
            stack: Vec::new(),
        }
    }

    pub fn with_options(options: &JsonOptions) -> Self {
        Self {
            buf: String::with_capacity(128),
            pretty: options.write_indented,
            ignore_null_fields: options.ignore_null_fields,
            stack: Vec::new(),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.buf
    }

    pub fn into_string(self) -> String {
        self.buf
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf.into_bytes()
    }

    pub fn write_null(&mut self) {
        self.buf.push_str("null");
    }

    pub fn write_bool(&mut self, value: bool) {
        self.buf.push_str(if value { "true" } else { "false" });
    }

    pub fn write_u64(&mut self, value: u64) {
        let _ = write!(self.buf, "{value}");
    }

    pub fn write_i64(&mut self, value: i64) {
        let _ = write!(self.buf, "{value}");
    }

    pub fn write_f64(&mut self, value: f64) -> JsonResult<()> {
        let num = JsonNumber::from_f64(value)
            .ok_or_else(|| JsonError::semantic(JsonErrorKind::NonFiniteNumber))?;
        num.write_to_string(&mut self.buf);
        Ok(())
    }

    pub fn write_number(&mut self, value: &JsonNumber) {
        value.write_to_string(&mut self.buf);
    }

    pub fn write_str(&mut self, value: &str) {
        self.buf.push('"');
        let bytes = value.as_bytes();
        let mut chunk_start = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            let escaped = match b {
                b'"' => "\\\"",
                b'\\' => "\\\\",
                0x08 => "\\b",
                0x0C => "\\f",
                b'\n' => "\\n",
                b'\r' => "\\r",
                b'\t' => "\\t",
                0x00..=0x1F => {
                    if chunk_start < i
                        && let Some(part) = value.get(chunk_start..i)
                    {
                        self.buf.push_str(part);
                    }
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    self.buf.push_str("\\u00");
                    self.buf
                        .push(HEX.get((b >> 4) as usize).copied().unwrap_or(b'0') as char);
                    self.buf
                        .push(HEX.get((b & 0x0F) as usize).copied().unwrap_or(b'0') as char);
                    chunk_start = i + 1;
                    continue;
                }
                _ => continue,
            };
            if chunk_start < i
                && let Some(part) = value.get(chunk_start..i)
            {
                self.buf.push_str(part);
            }
            self.buf.push_str(escaped);
            chunk_start = i + 1;
        }
        if chunk_start < bytes.len()
            && let Some(part) = value.get(chunk_start..)
        {
            self.buf.push_str(part);
        }
        self.buf.push('"');
    }

    pub fn begin_array(&mut self) {
        self.buf.push('[');
        self.stack.push(WriterScope {
            has_elements: false,
        });
    }

    pub fn write_array_element<T: JsonSerialize + ?Sized>(&mut self, value: &T) -> JsonResult<()> {
        if let Some(scope) = self.stack.last_mut() {
            if scope.has_elements {
                self.buf.push(',');
            } else {
                scope.has_elements = true;
            }
        }
        if self.pretty {
            self.buf.push('\n');
            self.write_indent(self.stack.len());
        }
        value.serialize_json(self)
    }

    pub fn end_array(&mut self) {
        let had_elements = self.stack.pop().is_some_and(|s| s.has_elements);
        if self.pretty && had_elements {
            self.buf.push('\n');
            self.write_indent(self.stack.len());
        }
        self.buf.push(']');
    }

    pub fn begin_object(&mut self) {
        self.buf.push('{');
        self.stack.push(WriterScope {
            has_elements: false,
        });
    }

    pub fn write_object_field<T: JsonSerialize + ?Sized>(
        &mut self,
        key: &str,
        value: &T,
    ) -> JsonResult<()> {
        if self.ignore_null_fields && value.is_json_null() {
            return Ok(());
        }
        if let Some(scope) = self.stack.last_mut() {
            if scope.has_elements {
                self.buf.push(',');
            } else {
                scope.has_elements = true;
            }
        }
        if self.pretty {
            self.buf.push('\n');
            self.write_indent(self.stack.len());
        }
        self.write_str(key);
        if self.pretty {
            self.buf.push_str(": ");
        } else {
            self.buf.push(':');
        }
        value.serialize_json(self)
    }

    pub fn end_object(&mut self) {
        let had_elements = self.stack.pop().is_some_and(|s| s.has_elements);
        if self.pretty && had_elements {
            self.buf.push('\n');
            self.write_indent(self.stack.len());
        }
        self.buf.push('}');
    }

    fn write_indent(&mut self, depth: usize) {
        for _ in 0..depth {
            self.buf.push_str("  ");
        }
    }
}
