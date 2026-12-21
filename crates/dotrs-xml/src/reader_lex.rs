use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::char_rules::{
    is_xml_char, is_xml_whitespace, push_normalized_newlines, split_and_validate_qname,
    trim_xml_whitespace, validate_name, validate_nc_name,
};
use crate::entity::{EntityQuotaTracker, EntityTable, expand_attribute_value};
use crate::error::{XmlError, XmlErrorKind, XmlResult};
use crate::options::XmlQuota;

/// 位置追跡付きの添字ゼロ入力フレーム
#[derive(Clone, Debug)]
pub(crate) struct InputFrame {
    pub(crate) text: String,
    pub(crate) pos: usize,
    pub(crate) line: usize,
    pub(crate) column: usize,
    pub(crate) entity_name: Option<String>,
    pub(crate) base_element_depth: usize,
    pub(crate) prev_cr: bool,
}

impl InputFrame {
    pub(crate) fn root(text: String) -> Self {
        Self {
            text,
            pos: 0,
            line: 1,
            column: 1,
            entity_name: None,
            base_element_depth: 0,
            prev_cr: false,
        }
    }

    pub(crate) fn entity(
        name: String,
        text: String,
        line: usize,
        column: usize,
        base_element_depth: usize,
    ) -> Self {
        Self {
            text,
            pos: 0,
            line,
            column,
            entity_name: Some(name),
            base_element_depth,
            prev_cr: false,
        }
    }

    pub(crate) fn remaining(&self) -> &str {
        self.text.get(self.pos..).unwrap_or("")
    }

    pub(crate) fn is_eof(&self) -> bool {
        self.pos >= self.text.len()
    }

    pub(crate) fn advance_str(&mut self, consumed: usize) {
        let end = self.pos.saturating_add(consumed).min(self.text.len());
        let slice = self.text.get(self.pos..end).unwrap_or("");
        for ch in slice.chars() {
            if ch == '\r' {
                self.line = self.line.saturating_add(1);
                self.column = 1;
                self.prev_cr = true;
            } else if ch == '\n' {
                if !self.prev_cr {
                    self.line = self.line.saturating_add(1);
                    self.column = 1;
                }
                self.prev_cr = false;
            } else {
                self.column = self.column.saturating_add(1);
                self.prev_cr = false;
            }
        }
        self.pos = end;
    }

    pub(crate) fn advance_char(&mut self, ch: char) {
        self.advance_str(ch.len_utf8());
    }

    pub(crate) fn error_here(&self, kind: XmlErrorKind, msg: impl Into<String>) -> XmlError {
        XmlError::new(kind, msg).with_position(self.line, self.column, self.pos)
    }
}

/// 解析済み XML 宣言属性
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedXmlDecl {
    pub(crate) version: String,
    pub(crate) encoding: Option<String>,
    pub(crate) standalone: Option<String>,
    pub(crate) raw_value: String,
}

/// 開始タグの生属性
#[derive(Clone, Debug)]
pub(crate) struct RawAttr {
    pub(crate) name: String,
    pub(crate) value: String,
}

/// 解析済み開始タグ情報
#[derive(Clone, Debug)]
pub(crate) struct ParsedStartTag {
    pub(crate) name: String,
    pub(crate) attrs: Vec<RawAttr>,
    pub(crate) is_empty: bool,
}

/// `<?xml ... ?>` 宣言を厳格検証・解析します（呼び出し元は文書先頭オフセット 0 を保証）。
pub(crate) fn parse_xml_declaration(frame: &mut InputFrame) -> XmlResult<ParsedXmlDecl> {
    let start_line = frame.line;
    let start_col = frame.column;
    let start_pos = frame.pos;
    let rem = frame.remaining();
    let Some(after_open) = rem.strip_prefix("<?xml") else {
        return Err(XmlError::new(
            XmlErrorKind::InvalidXmlDeclaration,
            "XML 宣言が '<?xml' で始まっていません",
        )
        .with_position(start_line, start_col, start_pos));
    };
    let Some(first_after) = after_open.chars().next() else {
        return Err(XmlError::new(
            XmlErrorKind::UnexpectedEof,
            "XML 宣言が途中で終了しています",
        )
        .with_position(start_line, start_col, start_pos));
    };
    if !is_xml_whitespace(first_after) {
        return Err(XmlError::new(
            XmlErrorKind::InvalidXmlDeclaration,
            "<?xml の直後に空白が必要です",
        )
        .with_position(start_line, start_col, start_pos));
    }
    let Some(end_rel) = after_open.find("?>") else {
        return Err(XmlError::new(
            XmlErrorKind::InvalidXmlDeclaration,
            "XML 宣言の終端 '?>' が見つかりません",
        )
        .with_position(start_line, start_col, start_pos));
    };
    let inner = after_open.get(..end_rel).unwrap_or("");
    let consumed = 5usize.saturating_add(end_rel).saturating_add(2);
    let mut normalized_inner = String::with_capacity(inner.len());
    push_normalized_newlines(inner, &mut normalized_inner);
    let trimmed_inner = trim_xml_whitespace(&normalized_inner);
    let mut version: Option<String> = None;
    let mut encoding: Option<String> = None;
    let mut standalone: Option<String> = None;
    let mut pos = 0usize;
    let mut stage: u8 = 0; // 0: version必須, 1: encoding可, 2: standalone可, 3: 終了のみ

    while pos < normalized_inner.len() {
        let prev_pos = pos;
        pos = skip_ws(&normalized_inner, pos);
        let ws_seen = pos > prev_pos;
        if pos >= normalized_inner.len() {
            break;
        }
        if stage > 0 && !ws_seen {
            return Err(XmlError::new(
                XmlErrorKind::InvalidXmlDeclaration,
                "XML 宣言の属性間には空白が必要です",
            )
            .with_position(start_line, start_col, start_pos));
        }
        let rest = normalized_inner.get(pos..).unwrap_or("");
        let name_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        if name_len == 0 {
            return Err(XmlError::new(
                XmlErrorKind::InvalidXmlDeclaration,
                "XML 宣言内に不正な文字があります",
            )
            .with_position(start_line, start_col, start_pos));
        }
        let name = rest.get(..name_len).unwrap_or("");
        let mut p = skip_ws(&normalized_inner, pos.saturating_add(name_len));
        if !normalized_inner.get(p..).unwrap_or("").starts_with('=') {
            return Err(XmlError::new(
                XmlErrorKind::InvalidXmlDeclaration,
                format!("XML 宣言属性 '{name}' の後に '=' がありません"),
            )
            .with_position(start_line, start_col, start_pos));
        }
        p = skip_ws(&normalized_inner, p.saturating_add(1));
        let quote_rest = normalized_inner.get(p..).unwrap_or("");
        let Some(quote) = quote_rest.chars().next() else {
            return Err(XmlError::new(
                XmlErrorKind::InvalidXmlDeclaration,
                "XML 宣言属性値の開始引用符がありません",
            )
            .with_position(start_line, start_col, start_pos));
        };
        if quote != '"' && quote != '\'' {
            return Err(XmlError::new(
                XmlErrorKind::InvalidXmlDeclaration,
                "XML 宣言属性値は引用符で囲む必要があります",
            )
            .with_position(start_line, start_col, start_pos));
        }
        let val_rest = quote_rest.get(1..).unwrap_or("");
        let Some(val_end) = val_rest.find(quote) else {
            return Err(XmlError::new(
                XmlErrorKind::InvalidXmlDeclaration,
                "XML 宣言属性値の閉じ引用符がありません",
            )
            .with_position(start_line, start_col, start_pos));
        };
        let val = val_rest.get(..val_end).unwrap_or("");
        match name {
            "version" if stage == 0 => {
                if val != "1.0" {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidXmlDeclaration,
                        format!("未対応の XML バージョン宣言です: '{val}' (1.0 のみ対応)"),
                    )
                    .with_position(start_line, start_col, start_pos));
                }
                version = Some(String::from(val));
                stage = 1;
            }
            "encoding" if stage == 1 => {
                if !is_valid_enc_name(val) {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidXmlDeclaration,
                        format!("XML 宣言の encoding 名 '{val}' が不正です"),
                    )
                    .with_position(start_line, start_col, start_pos));
                }
                encoding = Some(String::from(val));
                stage = 2;
            }
            "standalone" if stage == 1 || stage == 2 => {
                if val != "yes" && val != "no" {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidXmlDeclaration,
                        format!(
                            "XML 宣言の standalone 値 '{val}' は 'yes' または 'no' でなければなりません"
                        ),
                    )
                    .with_position(start_line, start_col, start_pos));
                }
                standalone = Some(String::from(val));
                stage = 3;
            }
            _ => {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidXmlDeclaration,
                    format!("XML 宣言の属性名または順序が不正です: '{name}'"),
                )
                .with_position(start_line, start_col, start_pos));
            }
        }
        pos = p
            .saturating_add(1)
            .saturating_add(val_end)
            .saturating_add(1);
    }

    let Some(ver) = version else {
        return Err(XmlError::new(
            XmlErrorKind::InvalidXmlDeclaration,
            "XML 宣言には version='1.0' が必須です",
        )
        .with_position(start_line, start_col, start_pos));
    };

    frame.advance_str(consumed);
    Ok(ParsedXmlDecl {
        version: ver,
        encoding,
        standalone,
        raw_value: String::from(trimmed_inner),
    })
}

fn is_valid_enc_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// コメント `<!-- ... -->` を検証・解析します（内部 `--`・末尾 `-` を拒否）。
pub(crate) fn parse_comment(frame: &mut InputFrame, check_chars: bool) -> XmlResult<String> {
    let start_line = frame.line;
    let start_col = frame.column;
    let start_pos = frame.pos;
    let Some(after_open) = frame.remaining().strip_prefix("<!--") else {
        return Err(XmlError::new(
            XmlErrorKind::InvalidComment,
            "コメント開始 '<!--' が不正です",
        )
        .with_position(start_line, start_col, start_pos));
    };
    let Some(end_rel) = after_open.find("-->") else {
        return Err(XmlError::new(
            XmlErrorKind::InvalidComment,
            "コメントの終端 '-->' が見つかりません",
        )
        .with_position(start_line, start_col, start_pos));
    };
    let body = after_open.get(..end_rel).unwrap_or("");
    if body.contains("--") {
        return Err(XmlError::new(
            XmlErrorKind::InvalidComment,
            "XML コメント内に '--' は含められません",
        )
        .with_position(start_line, start_col, start_pos));
    }
    if body.ends_with('-') {
        return Err(XmlError::new(
            XmlErrorKind::InvalidComment,
            "XML コメントは '--->' で終端できません",
        )
        .with_position(start_line, start_col, start_pos));
    }
    if check_chars {
        for ch in body.chars() {
            if !is_xml_char(ch) {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidCharacter,
                    format!(
                        "コメント内に XML 非許容文字 U+{:04X} が含まれています",
                        ch as u32
                    ),
                )
                .with_position(start_line, start_col, start_pos));
            }
        }
    }
    let mut normalized = String::with_capacity(body.len());
    push_normalized_newlines(body, &mut normalized);
    frame.advance_str(4usize.saturating_add(end_rel).saturating_add(3));
    Ok(normalized)
}

/// 処理命令 `<?target data?>` を検証・解析します（ターゲット `xml` 大小文字無視を拒否）。
pub(crate) fn parse_pi(
    frame: &mut InputFrame,
    process_namespaces: bool,
    check_chars: bool,
    quota: &XmlQuota,
) -> XmlResult<(String, String)> {
    let start_line = frame.line;
    let start_col = frame.column;
    let start_pos = frame.pos;
    let Some(after_open) = frame.remaining().strip_prefix("<?") else {
        return Err(XmlError::new(
            XmlErrorKind::InvalidProcessingInstruction,
            "処理命令開始 '<?' が不正です",
        )
        .with_position(start_line, start_col, start_pos));
    };
    let target_len = scan_name_token_len(after_open);
    if target_len == 0 {
        return Err(XmlError::new(
            XmlErrorKind::InvalidProcessingInstruction,
            "処理命令ターゲットが空です",
        )
        .with_position(start_line, start_col, start_pos));
    }
    let target = after_open.get(..target_len).unwrap_or("");
    if target.eq_ignore_ascii_case("xml") {
        return Err(XmlError::new(
            XmlErrorKind::InvalidXmlDeclaration,
            "XML 宣言 '<?xml' は文書先頭以外には配置できません",
        )
        .with_position(start_line, start_col, start_pos));
    }
    let name_res = if process_namespaces {
        validate_nc_name(target, quota.max_name_length)
    } else {
        validate_name(target, quota.max_name_length)
    };
    if let Err(err) = name_res {
        return Err(err.with_position_if_absent(start_line, start_col, start_pos));
    }
    let after_target = after_open.get(target_len..).unwrap_or("");
    let (data_raw, consumed_after_target) =
        if let Some(rest_close) = after_target.strip_prefix("?>") {
            let _ = rest_close;
            ("", 2usize)
        } else {
            let Some(first_ch) = after_target.chars().next() else {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidProcessingInstruction,
                    "処理命令が途中で終了しています",
                )
                .with_position(start_line, start_col, start_pos));
            };
            if !is_xml_whitespace(first_ch) {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidProcessingInstruction,
                    "処理命令ターゲットとデータ部の間には空白が必要です",
                )
                .with_position(start_line, start_col, start_pos));
            }
            let ws_end = skip_ws(after_target, 0);
            let data_start = after_target.get(ws_end..).unwrap_or("");
            let Some(end_rel) = data_start.find("?>") else {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidProcessingInstruction,
                    "処理命令の終端 '?>' が見つかりません",
                )
                .with_position(start_line, start_col, start_pos));
            };
            (
                data_start.get(..end_rel).unwrap_or(""),
                ws_end.saturating_add(end_rel).saturating_add(2),
            )
        };
    if check_chars {
        for ch in data_raw.chars() {
            if !is_xml_char(ch) {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidCharacter,
                    format!(
                        "処理命令内に XML 非許容文字 U+{:04X} が含まれています",
                        ch as u32
                    ),
                )
                .with_position(start_line, start_col, start_pos));
            }
        }
    }
    let mut normalized = String::with_capacity(data_raw.len());
    push_normalized_newlines(data_raw, &mut normalized);
    let owned_target = String::from(target);
    frame.advance_str(
        2usize
            .saturating_add(target_len)
            .saturating_add(consumed_after_target),
    );
    Ok((owned_target, normalized))
}

/// CDATA 区間 `<![CDATA[ ... ]]>` を検証・解析します。
pub(crate) fn parse_cdata(frame: &mut InputFrame, check_chars: bool) -> XmlResult<String> {
    let start_line = frame.line;
    let start_col = frame.column;
    let start_pos = frame.pos;
    let Some(after_open) = frame.remaining().strip_prefix("<![CDATA[") else {
        return Err(XmlError::new(
            XmlErrorKind::InvalidCData,
            "CDATA 開始 '<![CDATA[' が不正です",
        )
        .with_position(start_line, start_col, start_pos));
    };
    let Some(end_rel) = after_open.find("]]>") else {
        return Err(XmlError::new(
            XmlErrorKind::InvalidCData,
            "CDATA 区間の終端 ']]>' が見つかりません",
        )
        .with_position(start_line, start_col, start_pos));
    };
    let body = after_open.get(..end_rel).unwrap_or("");
    if check_chars {
        for ch in body.chars() {
            if !is_xml_char(ch) {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidCharacter,
                    format!(
                        "CDATA 内に XML 非許容文字 U+{:04X} が含まれています",
                        ch as u32
                    ),
                )
                .with_position(start_line, start_col, start_pos));
            }
        }
    }
    let mut normalized = String::with_capacity(body.len());
    push_normalized_newlines(body, &mut normalized);
    frame.advance_str(9usize.saturating_add(end_rel).saturating_add(3));
    Ok(normalized)
}

/// 開始タグ `<name attr="val" ...>` / `<name ... />` を解析します。
pub(crate) fn parse_start_tag(
    frame: &mut InputFrame,
    process_namespaces: bool,
    check_chars: bool,
    entities: &EntityTable,
    tracker: &mut EntityQuotaTracker,
    quota: &XmlQuota,
) -> XmlResult<ParsedStartTag> {
    let start_line = frame.line;
    let start_col = frame.column;
    let start_pos = frame.pos;
    frame.advance_char('<');
    let name_len = scan_name_token_len(frame.remaining());
    if name_len == 0 {
        return Err(XmlError::new(
            XmlErrorKind::InvalidName,
            "開始タグの要素名が不足しています",
        )
        .with_position(start_line, start_col, start_pos));
    }
    let tag_name = String::from(frame.remaining().get(..name_len).unwrap_or(""));
    let name_res = if process_namespaces {
        split_and_validate_qname(&tag_name, quota.max_name_length).map(|_| ())
    } else {
        validate_name(&tag_name, quota.max_name_length)
    };
    if let Err(err) = name_res {
        return Err(err.with_position_if_absent(start_line, start_col, start_pos));
    }
    frame.advance_str(name_len);

    let mut attrs: Vec<RawAttr> = Vec::new();
    let is_empty: bool;
    loop {
        let before_ws = frame.pos;
        skip_frame_ws(frame);
        let saw_ws = frame.pos > before_ws;
        let rem = frame.remaining();
        if rem.is_empty() {
            return Err(frame.error_here(
                XmlErrorKind::UnexpectedEof,
                format!("開始タグ '<{tag_name}' が閉じられていません"),
            ));
        }
        if rem.starts_with("/>") {
            frame.advance_str(2);
            is_empty = true;
            break;
        }
        if rem.starts_with('>') {
            frame.advance_char('>');
            is_empty = false;
            break;
        }
        if !saw_ws {
            return Err(frame.error_here(
                XmlErrorKind::SyntaxError,
                format!("開始タグ '<{tag_name}' 内の属性間には空白が必要です"),
            ));
        }
        if quota.max_attributes_per_element > 0 && attrs.len() >= quota.max_attributes_per_element {
            return Err(frame.error_here(
                XmlErrorKind::QuotaExceeded,
                format!(
                    "要素 '<{tag_name}>' の属性数が max_attributes_per_element ({}) を超過しました",
                    quota.max_attributes_per_element
                ),
            ));
        }
        let attr_line = frame.line;
        let attr_col = frame.column;
        let attr_pos = frame.pos;
        let attr_name_len = scan_name_token_len(frame.remaining());
        if attr_name_len == 0 {
            return Err(frame.error_here(
                XmlErrorKind::InvalidName,
                format!("要素 '<{tag_name}>' 内の属性名が不正です"),
            ));
        }
        let attr_name = String::from(frame.remaining().get(..attr_name_len).unwrap_or(""));
        let attr_name_res = if process_namespaces {
            split_and_validate_qname(&attr_name, quota.max_name_length).map(|_| ())
        } else {
            validate_name(&attr_name, quota.max_name_length)
        };
        if let Err(err) = attr_name_res {
            return Err(err.with_position_if_absent(attr_line, attr_col, attr_pos));
        }
        frame.advance_str(attr_name_len);
        skip_frame_ws(frame);
        if !frame.remaining().starts_with('=') {
            return Err(frame.error_here(
                XmlErrorKind::SyntaxError,
                format!("属性 '{attr_name}' の直後に '=' がありません"),
            ));
        }
        frame.advance_char('=');
        skip_frame_ws(frame);
        let Some(quote) = frame.remaining().chars().next() else {
            return Err(frame.error_here(
                XmlErrorKind::UnexpectedEof,
                format!("属性 '{attr_name}' の開始引用符がありません"),
            ));
        };
        if quote != '"' && quote != '\'' {
            return Err(frame.error_here(
                XmlErrorKind::SyntaxError,
                format!("属性 '{attr_name}' の値は引用符で囲む必要があります"),
            ));
        }
        frame.advance_char(quote);
        let Some(val_end_rel) = frame.remaining().find(quote) else {
            return Err(frame.error_here(
                XmlErrorKind::UnexpectedEof,
                format!("属性 '{attr_name}' の閉じ引用符がありません"),
            ));
        };
        let raw_val = frame.remaining().get(..val_end_rel).unwrap_or("");
        let val = expand_attribute_value(raw_val, entities, tracker, quota, check_chars)
            .map_err(|e| e.with_position_if_absent(attr_line, attr_col, attr_pos))?;
        frame.advance_str(val_end_rel.saturating_add(1));
        attrs.push(RawAttr {
            name: attr_name,
            value: val,
        });
    }

    Ok(ParsedStartTag {
        name: tag_name,
        attrs,
        is_empty,
    })
}

/// 終了タグ `</name>` を解析します。
pub(crate) fn parse_end_tag(
    frame: &mut InputFrame,
    process_namespaces: bool,
    quota: &XmlQuota,
) -> XmlResult<String> {
    let start_line = frame.line;
    let start_col = frame.column;
    let start_pos = frame.pos;
    if !frame.remaining().starts_with("</") {
        return Err(
            XmlError::new(XmlErrorKind::SyntaxError, "終了タグ開始 '</' が不正です")
                .with_position(start_line, start_col, start_pos),
        );
    }
    frame.advance_str(2);
    let name_len = scan_name_token_len(frame.remaining());
    if name_len == 0 {
        return Err(XmlError::new(
            XmlErrorKind::InvalidName,
            "終了タグの要素名が不足しています",
        )
        .with_position(start_line, start_col, start_pos));
    }
    let name = String::from(frame.remaining().get(..name_len).unwrap_or(""));
    let name_res = if process_namespaces {
        split_and_validate_qname(&name, quota.max_name_length).map(|_| ())
    } else {
        validate_name(&name, quota.max_name_length)
    };
    if let Err(err) = name_res {
        return Err(err.with_position_if_absent(start_line, start_col, start_pos));
    }
    frame.advance_str(name_len);
    skip_frame_ws(frame);
    if !frame.remaining().starts_with('>') {
        return Err(frame.error_here(
            XmlErrorKind::SyntaxError,
            format!("終了タグ '</{name}' に終端 '>' がありません"),
        ));
    }
    frame.advance_char('>');
    Ok(name)
}

/// テキスト区間の先頭 `<` または `&` 手前までを読み取り、§2.11 改行正規化・`]]>` 禁止・文字検証を行います。
pub(crate) fn scan_text_chunk(frame: &mut InputFrame, check_chars: bool) -> XmlResult<String> {
    let start_line = frame.line;
    let start_col = frame.column;
    let start_pos = frame.pos;
    let rem = frame.remaining();
    let mut len = 0usize;
    for ch in rem.chars() {
        if ch == '<' || ch == '&' {
            break;
        }
        if check_chars && !is_xml_char(ch) {
            return Err(XmlError::new(
                XmlErrorKind::InvalidCharacter,
                format!(
                    "テキスト内に XML 非許容文字 U+{:04X} が含まれています",
                    ch as u32
                ),
            )
            .with_position(start_line, start_col, start_pos));
        }
        len = len.saturating_add(ch.len_utf8());
    }
    let chunk = rem.get(..len).unwrap_or("");
    if chunk.contains("]]>") {
        return Err(XmlError::new(
            XmlErrorKind::InvalidCData,
            "通常テキスト内に CDATA 終端列 ']]>' は含められません",
        )
        .with_position(start_line, start_col, start_pos));
    }
    let mut normalized = String::with_capacity(chunk.len());
    let mut prev_cr = frame.prev_cr;
    for ch in chunk.chars() {
        if ch == '\r' {
            normalized.push('\n');
            prev_cr = true;
        } else if ch == '\n' {
            if !prev_cr {
                normalized.push('\n');
            }
            prev_cr = false;
        } else {
            normalized.push(ch);
            prev_cr = false;
        }
    }
    frame.advance_str(len);
    Ok(normalized)
}

fn skip_ws(s: &str, mut pos: usize) -> usize {
    while let Some(rest) = s.get(pos..) {
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if is_xml_whitespace(ch) {
            pos = pos.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    pos
}

fn skip_frame_ws(frame: &mut InputFrame) {
    let rem = frame.remaining();
    let ws_len = skip_ws(rem, 0);
    if ws_len > 0 {
        frame.advance_str(ws_len);
    }
}

fn scan_name_token_len(s: &str) -> usize {
    let mut len = 0usize;
    for ch in s.chars() {
        if is_xml_whitespace(ch) || matches!(ch, '/' | '>' | '<' | '=' | '"' | '\'' | '?' | '!') {
            break;
        }
        len = len.saturating_add(ch.len_utf8());
    }
    len
}
