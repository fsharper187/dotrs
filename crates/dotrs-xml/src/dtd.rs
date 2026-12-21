use alloc::format;
use alloc::string::String;

use crate::char_rules::{is_xml_char, is_xml_whitespace, validate_name};
use crate::entity::{EntityTable, parse_entity_literal};
use crate::error::{XmlError, XmlErrorKind, XmlResult};
use crate::options::{DtdPolicy, XmlQuota};

/// 解析済みの `<!DOCTYPE ...>` 情報
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedDoctype {
    pub(crate) name: String,
    pub(crate) public_id: Option<String>,
    pub(crate) system_id: Option<String>,
    pub(crate) internal_subset: Option<String>,
}

/// `<!DOCTYPE` の直後から対応する `>` までを `DtdPolicy` に従って安全に処理し、消費バイト数を返します。
pub(crate) fn process_doctype(
    after_keyword: &str,
    policy: DtdPolicy,
    entities: &mut EntityTable,
    check_characters: bool,
    quota: &XmlQuota,
) -> XmlResult<(Option<ParsedDoctype>, usize)> {
    if policy == DtdPolicy::Prohibit {
        return Err(XmlError::new(
            XmlErrorKind::DtdProhibited,
            "既定セキュリティ方針により DTD (<!DOCTYPE) は禁止されています",
        ));
    }

    let mut pos = skip_ws(after_keyword, 0);
    let name_len = scan_name_len(after_keyword.get(pos..).unwrap_or(""));
    if name_len == 0 {
        return Err(XmlError::new(
            XmlErrorKind::SyntaxError,
            "<!DOCTYPE の直後にルート要素名が必要です",
        ));
    }
    let name = after_keyword
        .get(pos..pos.saturating_add(name_len))
        .unwrap_or("");
    validate_name(name, quota.max_name_length)?;
    pos = skip_ws(after_keyword, pos.saturating_add(name_len));

    let mut public_id: Option<String> = None;
    let mut system_id: Option<String> = None;
    let mut internal_subset: Option<String> = None;

    let rem = after_keyword.get(pos..).unwrap_or("");
    if let Some(after_sys) = strip_keyword(rem, "SYSTEM") {
        if policy == DtdPolicy::AllowInternalEntities {
            return Err(XmlError::new(
                XmlErrorKind::ExternalEntityProhibited,
                "外部 DTD (SYSTEM) はセキュリティ方針により禁止されています",
            ));
        }
        let consumed_kw = rem.len().saturating_sub(after_sys.len());
        pos = skip_ws(after_keyword, pos.saturating_add(consumed_kw));
        let (sys_lit, next_pos) = read_quoted_literal(after_keyword, pos, check_characters)?;
        system_id = Some(sys_lit);
        pos = skip_ws(after_keyword, next_pos);
    } else if let Some(after_pub) = strip_keyword(rem, "PUBLIC") {
        if policy == DtdPolicy::AllowInternalEntities {
            return Err(XmlError::new(
                XmlErrorKind::ExternalEntityProhibited,
                "外部 DTD (PUBLIC) はセキュリティ方針により禁止されています",
            ));
        }
        let consumed_kw = rem.len().saturating_sub(after_pub.len());
        pos = skip_ws(after_keyword, pos.saturating_add(consumed_kw));
        let (pub_lit, next_pos) = read_quoted_literal(after_keyword, pos, check_characters)?;
        public_id = Some(pub_lit);
        pos = skip_ws(after_keyword, next_pos);
        let (sys_lit, next_pos2) = read_quoted_literal(after_keyword, pos, check_characters)?;
        system_id = Some(sys_lit);
        pos = skip_ws(after_keyword, next_pos2);
    }

    if after_keyword.get(pos..).unwrap_or("").starts_with('[') {
        let subset_start = pos.saturating_add(1);
        let subset_end = find_internal_subset_end(after_keyword, subset_start, check_characters)?;
        let subset = after_keyword.get(subset_start..subset_end).unwrap_or("");
        if policy == DtdPolicy::AllowInternalEntities {
            parse_internal_subset(subset, entities, check_characters, quota)?;
            internal_subset = Some(String::from(subset));
        }
        pos = skip_ws(after_keyword, subset_end.saturating_add(1));
    }

    if !after_keyword.get(pos..).unwrap_or("").starts_with('>') {
        return Err(XmlError::new(
            XmlErrorKind::SyntaxError,
            "<!DOCTYPE 宣言の終端 '>' が見つかりません",
        ));
    }
    let consumed = pos.saturating_add(1);

    if policy == DtdPolicy::Ignore {
        return Ok((None, consumed));
    }
    Ok((
        Some(ParsedDoctype {
            name: String::from(name),
            public_id,
            system_id,
            internal_subset,
        }),
        consumed,
    ))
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

fn scan_name_len(s: &str) -> usize {
    let mut len = 0usize;
    for ch in s.chars() {
        if is_xml_whitespace(ch) || matches!(ch, '>' | '[' | ']' | '<' | '/' | '=' | '"' | '\'') {
            break;
        }
        len = len.saturating_add(ch.len_utf8());
    }
    len
}

fn strip_keyword<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    let next = rest.chars().next()?;
    if is_xml_whitespace(next) {
        Some(rest)
    } else {
        None
    }
}

fn read_quoted_literal(s: &str, pos: usize, check_characters: bool) -> XmlResult<(String, usize)> {
    let rest = s.get(pos..).unwrap_or("");
    let Some(quote) = rest.chars().next() else {
        return Err(XmlError::new(
            XmlErrorKind::UnexpectedEof,
            "DTD 識別子リテラルの開始引用符が不足しています",
        ));
    };
    if quote != '"' && quote != '\'' {
        return Err(XmlError::new(
            XmlErrorKind::SyntaxError,
            "DTD 識別子リテラルは引用符で囲む必要があります",
        ));
    }
    let after_q = rest.get(1..).unwrap_or("");
    let Some(end_rel) = after_q.find(quote) else {
        return Err(XmlError::new(
            XmlErrorKind::UnexpectedEof,
            "DTD 識別子リテラルの閉じ引用符が見つかりません",
        ));
    };
    let val = after_q.get(..end_rel).unwrap_or("");
    if check_characters {
        for ch in val.chars() {
            if !is_xml_char(ch) {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidCharacter,
                    format!(
                        "DTD リテラルに非許容文字 U+{:04X} が含まれています",
                        ch as u32
                    ),
                ));
            }
        }
    }
    Ok((
        String::from(val),
        pos.saturating_add(1)
            .saturating_add(end_rel)
            .saturating_add(1),
    ))
}

fn find_internal_subset_end(s: &str, start: usize, check_characters: bool) -> XmlResult<usize> {
    let mut pos = start;
    while let Some(rest) = s.get(pos..) {
        if rest.is_empty() {
            break;
        }
        if rest.starts_with("<!--") {
            let after = rest.get(4..).unwrap_or("");
            let Some(end_rel) = after.find("-->") else {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidComment,
                    "DTD 内部コメントが閉じられていません",
                ));
            };
            let body = after.get(..end_rel).unwrap_or("");
            if body.contains("--") || body.ends_with('-') {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidComment,
                    "DTD コメント内に不正な '--' が含まれています",
                ));
            }
            pos = pos
                .saturating_add(4)
                .saturating_add(end_rel)
                .saturating_add(3);
            continue;
        }
        if rest.starts_with("<?") {
            let after = rest.get(2..).unwrap_or("");
            let Some(end_rel) = after.find("?>") else {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidProcessingInstruction,
                    "DTD 内の処理命令が閉じられていません",
                ));
            };
            pos = pos
                .saturating_add(2)
                .saturating_add(end_rel)
                .saturating_add(2);
            continue;
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if ch == ']' {
            return Ok(pos);
        }
        if ch == '"' || ch == '\'' {
            let after_q = rest.get(1..).unwrap_or("");
            let Some(end_rel) = after_q.find(ch) else {
                return Err(XmlError::new(
                    XmlErrorKind::UnexpectedEof,
                    "DTD 内部サブセットの引用符が閉じられていません",
                ));
            };
            pos = pos
                .saturating_add(1)
                .saturating_add(end_rel)
                .saturating_add(1);
            continue;
        }
        if check_characters && !is_xml_char(ch) {
            return Err(XmlError::new(
                XmlErrorKind::InvalidCharacter,
                format!(
                    "DTD 内部サブセットに非許容文字 U+{:04X} が含まれています",
                    ch as u32
                ),
            ));
        }
        pos = pos.saturating_add(ch.len_utf8());
    }
    Err(XmlError::new(
        XmlErrorKind::UnexpectedEof,
        "DTD 内部サブセットの終端 ']' が見つかりません",
    ))
}

fn parse_internal_subset(
    subset: &str,
    entities: &mut EntityTable,
    check_characters: bool,
    quota: &XmlQuota,
) -> XmlResult<()> {
    let mut pos = 0usize;
    while pos < subset.len() {
        pos = skip_ws(subset, pos);
        let Some(rest) = subset.get(pos..) else {
            break;
        };
        if rest.is_empty() {
            break;
        }
        if rest.starts_with('%') {
            return Err(XmlError::new(
                XmlErrorKind::ExternalEntityProhibited,
                "DTD パラメータ実体参照 '%' はセキュリティ方針により禁止されています",
            ));
        }
        if rest.starts_with("<!--") {
            let after = rest.get(4..).unwrap_or("");
            let Some(end_rel) = after.find("-->") else {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidComment,
                    "DTD コメントが閉じられていません",
                ));
            };
            pos = pos
                .saturating_add(4)
                .saturating_add(end_rel)
                .saturating_add(3);
            continue;
        }
        if rest.starts_with("<?") {
            let after = rest.get(2..).unwrap_or("");
            let Some(end_rel) = after.find("?>") else {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidProcessingInstruction,
                    "DTD 内の処理命令が閉じられていません",
                ));
            };
            pos = pos
                .saturating_add(2)
                .saturating_add(end_rel)
                .saturating_add(2);
            continue;
        }
        if let Some(after_entity) = rest.strip_prefix("<!ENTITY") {
            let next_ch = after_entity.chars().next();
            if !next_ch.is_some_and(is_xml_whitespace) {
                return Err(XmlError::new(
                    XmlErrorKind::SyntaxError,
                    "<!ENTITY の直後に空白が必要です",
                ));
            }
            let consumed = parse_entity_decl(after_entity, entities, check_characters, quota)?;
            pos = pos.saturating_add(8).saturating_add(consumed);
            continue;
        }
        if rest.starts_with("<!ELEMENT")
            || rest.starts_with("<!ATTLIST")
            || rest.starts_with("<!NOTATION")
        {
            if rest.starts_with("<!NOTATION") {
                return Err(XmlError::new(
                    XmlErrorKind::ExternalEntityProhibited,
                    "DTD 内の <!NOTATION 宣言はセキュリティ方針により禁止されています",
                ));
            }
            let end_rel = find_decl_end(rest)?;
            let decl_body = rest.get(..end_rel).unwrap_or("");
            if decl_body.contains('%') {
                return Err(XmlError::new(
                    XmlErrorKind::ExternalEntityProhibited,
                    "DTD 宣言内のパラメータ実体参照 '%' は禁止されています",
                ));
            }
            pos = pos.saturating_add(end_rel).saturating_add(1);
            continue;
        }
        return Err(XmlError::new(
            XmlErrorKind::SyntaxError,
            "DTD 内部サブセットに不正なマークアップ宣言があります",
        ));
    }
    Ok(())
}

fn find_decl_end(s: &str) -> XmlResult<usize> {
    let mut pos = 0usize;
    while let Some(rest) = s.get(pos..) {
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if ch == '>' {
            return Ok(pos);
        }
        if ch == '"' || ch == '\'' {
            let after_q = rest.get(1..).unwrap_or("");
            let Some(end_rel) = after_q.find(ch) else {
                return Err(XmlError::new(
                    XmlErrorKind::UnexpectedEof,
                    "DTD 宣言内の引用符が閉じられていません",
                ));
            };
            pos = pos
                .saturating_add(1)
                .saturating_add(end_rel)
                .saturating_add(1);
            continue;
        }
        pos = pos.saturating_add(ch.len_utf8());
    }
    Err(XmlError::new(
        XmlErrorKind::UnexpectedEof,
        "DTD 宣言の終端 '>' が見つかりません",
    ))
}

fn parse_entity_decl(
    after_entity: &str,
    entities: &mut EntityTable,
    check_characters: bool,
    quota: &XmlQuota,
) -> XmlResult<usize> {
    let mut pos = skip_ws(after_entity, 0);
    let rem = after_entity.get(pos..).unwrap_or("");
    if rem.starts_with('%') {
        return Err(XmlError::new(
            XmlErrorKind::ExternalEntityProhibited,
            "パラメータ実体宣言 (<!ENTITY % ...) はセキュリティ方針により禁止されています",
        ));
    }
    let name_len = scan_name_len(rem);
    if name_len == 0 {
        return Err(XmlError::new(
            XmlErrorKind::SyntaxError,
            "<!ENTITY の実体名が不足しています",
        ));
    }
    let name = rem.get(..name_len).unwrap_or("");
    validate_name(name, quota.max_name_length)?;
    pos = skip_ws(after_entity, pos.saturating_add(name_len));

    let val_rem = after_entity.get(pos..).unwrap_or("");
    if strip_keyword(val_rem, "SYSTEM").is_some() || strip_keyword(val_rem, "PUBLIC").is_some() {
        return Err(XmlError::new(
            XmlErrorKind::ExternalEntityProhibited,
            format!(
                "外部実体宣言 (<!ENTITY {name} SYSTEM/PUBLIC ...) はセキュリティ方針により禁止されています"
            ),
        ));
    }
    let (raw_val, next_pos) = read_quoted_literal(after_entity, pos, check_characters)?;
    pos = skip_ws(after_entity, next_pos);
    let tail = after_entity.get(pos..).unwrap_or("");
    if strip_keyword(tail, "NDATA").is_some() {
        return Err(XmlError::new(
            XmlErrorKind::ExternalEntityProhibited,
            format!(
                "解析対象外実体宣言 (<!ENTITY {name} ... NDATA) はセキュリティ方針により禁止されています"
            ),
        ));
    }
    if !tail.starts_with('>') {
        return Err(XmlError::new(
            XmlErrorKind::SyntaxError,
            format!("<!ENTITY {name} ...> の終端 '>' が見つかりません"),
        ));
    }
    let resolved_val = parse_entity_literal(&raw_val, check_characters, quota)?;
    entities.declare(String::from(name), resolved_val);
    Ok(pos.saturating_add(1))
}
