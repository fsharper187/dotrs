use alloc::string::String;
use alloc::vec::Vec;

use crate::options::{XmlEncoding, XmlReaderSettings};

/// 無損失保持される属性トークン（余白・`=` 前後空白・クォート種別・未展開生値を完全保持）
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LosslessAttr {
    pub(crate) leading_ws: String,
    pub(crate) raw_name: String,
    pub(crate) ws_before_eq: String,
    pub(crate) ws_after_eq: String,
    pub(crate) quote: char,
    pub(crate) raw_value: String,
}

impl LosslessAttr {
    pub(crate) fn render_into(&self, out: &mut String) {
        out.push_str(&self.leading_ws);
        out.push_str(&self.raw_name);
        out.push_str(&self.ws_before_eq);
        out.push('=');
        out.push_str(&self.ws_after_eq);
        out.push(self.quote);
        out.push_str(&self.raw_value);
        out.push(self.quote);
    }
}

/// 無損失保持される要素トークン（タグ内空白・自己終了表記・終了タグ生表記を完全保持）
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LosslessElement {
    pub(crate) raw_name: String,
    pub(crate) attrs: Vec<LosslessAttr>,
    pub(crate) trailing_ws: String,
    pub(crate) self_closing: bool,
    pub(crate) children: Vec<LosslessNode>,
    pub(crate) end_tag_raw: String,
}

/// ギャップなし無損失 XML ノード
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LosslessNode {
    /// XML 宣言・DOCTYPE・生テキスト（未展開実体参照含む）・空白・改行
    Raw(String),
    /// コメント（`<!--...-->` 生文字列）
    Comment(String),
    /// 処理命令（`<?...?>` 生文字列）
    ProcessingInstruction(String),
    /// CDATA 区間（`<![CDATA[...]]>` 生文字列）
    CData(String),
    /// 要素ノード
    Element(LosslessElement),
}

/// 無損失 XML ドキュメント本体（BOM・エンコーディング・既定改行・Gapless CST）
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LosslessDocument {
    pub(crate) raw_bom: Vec<u8>,
    pub(crate) encoding: XmlEncoding,
    pub(crate) default_newline: String,
    pub(crate) settings: XmlReaderSettings,
    pub(crate) nodes: Vec<LosslessNode>,
}

enum RenderTask<'a> {
    Node(&'a LosslessNode),
    EndTag(&'a str),
}

/// 無損失 CST を非再帰で文字列化します。`include_utf8_bom` が `true` の場合は `\u{FEFF}` も復元します。
pub(crate) fn render_lossless_document(doc: &LosslessDocument, include_utf8_bom: bool) -> String {
    let mut out = String::new();
    if include_utf8_bom && doc.raw_bom.as_slice() == b"\xEF\xBB\xBF" {
        out.push('\u{FEFF}');
    }
    let mut stack: Vec<RenderTask<'_>> = Vec::new();
    for node in doc.nodes.iter().rev() {
        stack.push(RenderTask::Node(node));
    }
    while let Some(task) = stack.pop() {
        match task {
            RenderTask::EndTag(raw_end) => {
                out.push_str(raw_end);
            }
            RenderTask::Node(node) => match node {
                LosslessNode::Raw(s)
                | LosslessNode::Comment(s)
                | LosslessNode::ProcessingInstruction(s)
                | LosslessNode::CData(s) => out.push_str(s),
                LosslessNode::Element(elem) => {
                    out.push('<');
                    out.push_str(&elem.raw_name);
                    for attr in &elem.attrs {
                        attr.render_into(&mut out);
                    }
                    out.push_str(&elem.trailing_ws);
                    if elem.self_closing {
                        out.push_str("/>");
                    } else {
                        out.push('>');
                        stack.push(RenderTask::EndTag(&elem.end_tag_raw));
                        for child in elem.children.iter().rev() {
                            stack.push(RenderTask::Node(child));
                        }
                    }
                }
            },
        }
    }
    out
}

/// 文字列内の多数派改行コード（CRLF または LF）を検出します。
pub(crate) fn detect_default_newline(text: &str) -> String {
    let mut crlf_count: usize = 0;
    let mut lf_count: usize = 0;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'\r' && bytes.get(i.saturating_add(1)) == Some(&b'\n') {
            crlf_count = crlf_count.saturating_add(1);
            i = i.saturating_add(2);
            continue;
        }
        if b == b'\n' {
            lf_count = lf_count.saturating_add(1);
        }
        i = i.saturating_add(1);
    }
    if crlf_count > lf_count {
        String::from("\r\n")
    } else {
        String::from("\n")
    }
}
