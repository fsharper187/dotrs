use alloc::string::String;
use alloc::vec::Vec;

use crate::char_rules::is_xml_whitespace;
use crate::error::{XmlError, XmlErrorKind, XmlResult};
use crate::options::{XmlEncoding, XmlReaderSettings};
use crate::xdoc_lossless::{
    LosslessAttr, LosslessDocument, LosslessElement, LosslessNode, detect_default_newline,
};

/// 厳格検証済みの XML テキストを 1 バイト欠落ゼロの Gapless CST へ非再帰分解します。
pub(crate) fn parse_lossless_from_decoded(
    text: &str,
    raw_bom: Vec<u8>,
    encoding: XmlEncoding,
    settings: XmlReaderSettings,
) -> XmlResult<LosslessDocument> {
    let default_newline = detect_default_newline(text);
    let mut root_nodes: Vec<LosslessNode> = Vec::new();
    let mut stack: Vec<LosslessElement> = Vec::new();
    let mut pos = 0usize;

    while let Some(rem) = text.get(pos..) {
        if rem.is_empty() {
            break;
        }
        if rem.starts_with('<') {
            if rem.starts_with("<?") {
                let Some(end_rel) = rem.find("?>") else {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidProcessingInstruction,
                        "無損失解析中に処理命令または XML 宣言の終端 '?>' が見つかりません",
                    ));
                };
                let token_len = end_rel.saturating_add(2);
                let raw = String::from(rem.get(..token_len).unwrap_or(""));
                let node = if raw.starts_with("<?xml")
                    && raw
                        .get(5..)
                        .and_then(|s| s.chars().next())
                        .is_some_and(is_xml_whitespace)
                {
                    LosslessNode::Raw(raw)
                } else {
                    LosslessNode::ProcessingInstruction(raw)
                };
                push_lossless(&mut stack, &mut root_nodes, node);
                pos = pos.saturating_add(token_len);
                continue;
            }
            if rem.starts_with("<!--") {
                let after = rem.get(4..).unwrap_or("");
                let Some(end_rel) = after.find("-->") else {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidComment,
                        "無損失解析中にコメントの終端 '-->' が見つかりません",
                    ));
                };
                let token_len = 4usize.saturating_add(end_rel).saturating_add(3);
                let raw = String::from(rem.get(..token_len).unwrap_or(""));
                push_lossless(&mut stack, &mut root_nodes, LosslessNode::Comment(raw));
                pos = pos.saturating_add(token_len);
                continue;
            }
            if rem.starts_with("<![CDATA[") {
                let after = rem.get(9..).unwrap_or("");
                let Some(end_rel) = after.find("]]>") else {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidCData,
                        "無損失解析中に CDATA 終端 ']]>' が見つかりません",
                    ));
                };
                let token_len = 9usize.saturating_add(end_rel).saturating_add(3);
                let raw = String::from(rem.get(..token_len).unwrap_or(""));
                push_lossless(&mut stack, &mut root_nodes, LosslessNode::CData(raw));
                pos = pos.saturating_add(token_len);
                continue;
            }
            if rem.starts_with("<!DOCTYPE") {
                let token_len = scan_doctype_raw_len(rem)?;
                let raw = String::from(rem.get(..token_len).unwrap_or(""));
                push_lossless(&mut stack, &mut root_nodes, LosslessNode::Raw(raw));
                pos = pos.saturating_add(token_len);
                continue;
            }
            if rem.starts_with("</") {
                let Some(end_rel) = rem.find('>') else {
                    return Err(XmlError::new(
                        XmlErrorKind::SyntaxError,
                        "無損失解析中に終了タグの '>' が見つかりません",
                    ));
                };
                let token_len = end_rel.saturating_add(1);
                let raw_end = String::from(rem.get(..token_len).unwrap_or(""));
                let Some(mut elem) = stack.pop() else {
                    return Err(XmlError::new(
                        XmlErrorKind::MismatchedEndTag,
                        "無損失解析中に対応する開始タグが存在しません",
                    ));
                };
                elem.end_tag_raw = raw_end;
                push_lossless(&mut stack, &mut root_nodes, LosslessNode::Element(elem));
                pos = pos.saturating_add(token_len);
                continue;
            }
            let (elem, consumed) = scan_start_tag_lossless(rem)?;
            if elem.self_closing {
                push_lossless(&mut stack, &mut root_nodes, LosslessNode::Element(elem));
            } else {
                stack.push(elem);
            }
            pos = pos.saturating_add(consumed);
            continue;
        }

        let text_len = rem.find('<').unwrap_or(rem.len());
        let raw_text = String::from(rem.get(..text_len).unwrap_or(""));
        push_lossless(&mut stack, &mut root_nodes, LosslessNode::Raw(raw_text));
        pos = pos.saturating_add(text_len);
    }

    while let Some(elem) = stack.pop() {
        push_lossless(&mut stack, &mut root_nodes, LosslessNode::Element(elem));
    }

    Ok(LosslessDocument {
        raw_bom,
        encoding,
        default_newline,
        settings,
        nodes: root_nodes,
    })
}

fn push_lossless(
    stack: &mut [LosslessElement],
    root_nodes: &mut Vec<LosslessNode>,
    node: LosslessNode,
) {
    if let Some(top) = stack.last_mut() {
        top.children.push(node);
    } else {
        root_nodes.push(node);
    }
}

fn scan_start_tag_lossless(rem: &str) -> XmlResult<(LosslessElement, usize)> {
    let mut pos = 1usize; // '<' をスキップ
    let after_lt = rem.get(pos..).unwrap_or("");
    let name_len = scan_name_token_len(after_lt);
    let raw_name = String::from(after_lt.get(..name_len).unwrap_or(""));
    pos = pos.saturating_add(name_len);

    let mut attrs: Vec<LosslessAttr> = Vec::new();
    let trailing_ws: String;
    let self_closing: bool;

    loop {
        let ws_len = scan_ws_len(rem.get(pos..).unwrap_or(""));
        let ws = String::from(rem.get(pos..pos.saturating_add(ws_len)).unwrap_or(""));
        pos = pos.saturating_add(ws_len);
        let cur = rem.get(pos..).unwrap_or("");
        if cur.starts_with("/>") {
            trailing_ws = ws;
            self_closing = true;
            pos = pos.saturating_add(2);
            break;
        }
        if cur.starts_with('>') {
            trailing_ws = ws;
            self_closing = false;
            pos = pos.saturating_add(1);
            break;
        }
        if cur.is_empty() {
            return Err(XmlError::new(
                XmlErrorKind::UnexpectedEof,
                "無損失解析中に開始タグが閉じられていません",
            ));
        }
        let aname_len = scan_name_token_len(cur);
        if aname_len == 0 {
            return Err(XmlError::new(
                XmlErrorKind::SyntaxError,
                "無損失解析中に属性名が読み取れません",
            ));
        }
        let raw_attr_name = String::from(cur.get(..aname_len).unwrap_or(""));
        pos = pos.saturating_add(aname_len);

        let b_eq_len = scan_ws_len(rem.get(pos..).unwrap_or(""));
        let ws_before_eq = String::from(rem.get(pos..pos.saturating_add(b_eq_len)).unwrap_or(""));
        pos = pos.saturating_add(b_eq_len);
        if !rem.get(pos..).unwrap_or("").starts_with('=') {
            return Err(XmlError::new(
                XmlErrorKind::SyntaxError,
                "無損失解析中に属性 '=' が見つかりません",
            ));
        }
        pos = pos.saturating_add(1);

        let a_eq_len = scan_ws_len(rem.get(pos..).unwrap_or(""));
        let ws_after_eq = String::from(rem.get(pos..pos.saturating_add(a_eq_len)).unwrap_or(""));
        pos = pos.saturating_add(a_eq_len);

        let q_rest = rem.get(pos..).unwrap_or("");
        let Some(quote) = q_rest.chars().next() else {
            return Err(XmlError::new(
                XmlErrorKind::UnexpectedEof,
                "無損失解析中に属性引用符が不足しています",
            ));
        };
        if quote != '"' && quote != '\'' {
            return Err(XmlError::new(
                XmlErrorKind::SyntaxError,
                "無損失解析中に不正な属性引用符が検出されました",
            ));
        }
        pos = pos.saturating_add(1);
        let v_rest = rem.get(pos..).unwrap_or("");
        let Some(v_end) = v_rest.find(quote) else {
            return Err(XmlError::new(
                XmlErrorKind::UnexpectedEof,
                "無損失解析中に属性値の閉じ引用符が見つかりません",
            ));
        };
        let raw_value = String::from(v_rest.get(..v_end).unwrap_or(""));
        pos = pos.saturating_add(v_end).saturating_add(1);
        attrs.push(LosslessAttr {
            leading_ws: ws,
            raw_name: raw_attr_name,
            ws_before_eq,
            ws_after_eq,
            quote,
            raw_value,
        });
    }

    Ok((
        LosslessElement {
            raw_name,
            attrs,
            trailing_ws,
            self_closing,
            children: Vec::new(),
            end_tag_raw: String::new(),
        },
        pos,
    ))
}

fn scan_doctype_raw_len(rem: &str) -> XmlResult<usize> {
    let mut pos = 9usize; // "<!DOCTYPE"
    let mut in_subset = false;
    while let Some(cur) = rem.get(pos..) {
        if cur.is_empty() {
            break;
        }
        if in_subset && cur.starts_with("<!--") {
            let after = cur.get(4..).unwrap_or("");
            let Some(end_rel) = after.find("-->") else {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidComment,
                    "DOCTYPE コメントが閉じられていません",
                ));
            };
            pos = pos
                .saturating_add(4)
                .saturating_add(end_rel)
                .saturating_add(3);
            continue;
        }
        if in_subset && cur.starts_with("<?") {
            let after = cur.get(2..).unwrap_or("");
            let Some(end_rel) = after.find("?>") else {
                return Err(XmlError::new(
                    XmlErrorKind::InvalidProcessingInstruction,
                    "DOCTYPE 処理命令が閉じられていません",
                ));
            };
            pos = pos
                .saturating_add(2)
                .saturating_add(end_rel)
                .saturating_add(2);
            continue;
        }
        let Some(ch) = cur.chars().next() else {
            break;
        };
        if ch == '"' || ch == '\'' {
            let after_q = cur.get(1..).unwrap_or("");
            let Some(end_rel) = after_q.find(ch) else {
                return Err(XmlError::new(
                    XmlErrorKind::UnexpectedEof,
                    "DOCTYPE 引用符が閉じられていません",
                ));
            };
            pos = pos
                .saturating_add(1)
                .saturating_add(end_rel)
                .saturating_add(1);
            continue;
        }
        if ch == '[' {
            in_subset = true;
            pos = pos.saturating_add(1);
            continue;
        }
        if ch == ']' {
            in_subset = false;
            pos = pos.saturating_add(1);
            continue;
        }
        if ch == '>' && !in_subset {
            return Ok(pos.saturating_add(1));
        }
        pos = pos.saturating_add(ch.len_utf8());
    }
    Err(XmlError::new(
        XmlErrorKind::UnexpectedEof,
        "DOCTYPE 宣言の終端 '>' が見つかりません",
    ))
}

fn scan_ws_len(s: &str) -> usize {
    let mut len = 0usize;
    for ch in s.chars() {
        if is_xml_whitespace(ch) {
            len = len.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    len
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
