use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_core::System::Collections::Dictionary;

use crate::error::{XmlError, XmlErrorKind, XmlResult};
use crate::xdoc::XDocument;
use crate::xelem::XElement;
use crate::xname::XName;

/// XPath クエリ評価時に使用する接頭辞 → 名前空間 URI マップ
#[derive(Clone, Debug, Default)]
pub struct XmlNamespaceMap {
    entries: Dictionary<String, String>,
}

impl XmlNamespaceMap {
    pub fn new() -> Self {
        Self {
            entries: Dictionary::new(),
        }
    }

    /// 接頭辞に名前空間 URI を登録します。
    pub fn add_namespace(&mut self, prefix: impl Into<String>, uri: impl Into<String>) {
        self.entries.insert(prefix.into(), uri.into());
    }

    pub fn lookup(&self, prefix: &str) -> Option<&str> {
        self.entries.get(prefix).map(String::as_str)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StepAxis {
    Child,
    Descendant,
    SelfNode,
}

#[derive(Clone, Debug)]
enum NameTest {
    Any,
    Local(String),
    Prefixed { prefix: String, local: String },
    Clark { ns_uri: String, local: String },
}

#[derive(Clone, Debug)]
enum Predicate {
    Position(usize),
    AttrExists(NameTest),
    AttrEquals { attr: NameTest, value: String },
    ChildEquals { child: NameTest, value: String },
}

#[derive(Clone, Debug)]
struct XPathStep {
    axis: StepAxis,
    test: NameTest,
    predicates: Vec<Predicate>,
}

/// 事前解析済みの安全・非再帰 XPath サブセット式
#[derive(Clone, Debug)]
pub struct XPathExpr {
    is_absolute: bool,
    steps: Vec<XPathStep>,
    attr_target: Option<NameTest>,
}

impl XPathExpr {
    /// XPath サブセット式文字列を解析します。
    pub fn parse(expr: &str) -> XmlResult<Self> {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            return Err(XmlError::new(
                XmlErrorKind::InvalidPath,
                "XPath 式が空文字列です",
            ));
        }
        let mut is_absolute = false;
        let mut pos = 0usize;
        let mut steps: Vec<XPathStep> = Vec::new();
        let mut attr_target: Option<NameTest> = None;

        if trimmed.starts_with("//") {
            is_absolute = true;
            pos = 2;
        } else if trimmed.starts_with('/') {
            is_absolute = true;
            pos = 1;
        }

        let mut next_axis = if trimmed.starts_with("//") {
            StepAxis::Descendant
        } else {
            StepAxis::Child
        };

        while let Some(rem) = trimmed.get(pos..) {
            if rem.is_empty() {
                break;
            }
            if rem.starts_with("//") {
                next_axis = StepAxis::Descendant;
                pos = pos.saturating_add(2);
                continue;
            }
            if rem.starts_with('/') {
                next_axis = StepAxis::Child;
                pos = pos.saturating_add(1);
                continue;
            }
            let seg_len = scan_xpath_segment_len(rem)?;
            let seg = rem.get(..seg_len).unwrap_or("");
            pos = pos.saturating_add(seg_len);

            if seg == "." {
                steps.push(XPathStep {
                    axis: StepAxis::SelfNode,
                    test: NameTest::Any,
                    predicates: Vec::new(),
                });
                next_axis = StepAxis::Child;
                continue;
            }
            if let Some(attr_name) = seg.strip_prefix('@') {
                attr_target = Some(parse_name_test(attr_name)?);
                if trimmed.get(pos..).is_some_and(|r| !r.is_empty()) {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidPath,
                        "属性セレクタ '@...' は XPath 式の末尾でのみ指定できます",
                    ));
                }
                break;
            }
            let (name_part, pred_part) = split_step_predicates(seg)?;
            let test = parse_name_test(name_part)?;
            let predicates = parse_predicates(pred_part)?;
            steps.push(XPathStep {
                axis: next_axis,
                test,
                predicates,
            });
            next_axis = StepAxis::Child;
        }

        if steps.is_empty() && attr_target.is_none() {
            return Err(XmlError::new(
                XmlErrorKind::InvalidPath,
                format!("XPath 式 '{expr}' に有効なステップがありません"),
            ));
        }
        Ok(Self {
            is_absolute,
            steps,
            attr_target,
        })
    }
}

/// 文書に対して XPath サブセットを実行し、一致要素群を返します。
pub fn select_elements<'a>(doc: &'a XDocument, expr: &str) -> XmlResult<Vec<&'a XElement>> {
    select_elements_from_doc(doc, expr, None)
}

/// 名前空間マップ付きで文書に対して XPath サブセットを実行し、一致要素群を返します。
pub fn select_elements_with_ns<'a>(
    doc: &'a XDocument,
    expr: &str,
    ns_map: &XmlNamespaceMap,
) -> XmlResult<Vec<&'a XElement>> {
    select_elements_from_doc(doc, expr, Some(ns_map))
}

/// 文書に対して最初に一致する要素を返します。
pub fn select_first_element<'a>(doc: &'a XDocument, expr: &str) -> XmlResult<Option<&'a XElement>> {
    Ok(select_elements_from_doc(doc, expr, None)?
        .into_iter()
        .next())
}

/// 名前空間マップ付きで文書に対して最初に一致する要素を返します。
pub fn select_first_element_with_ns<'a>(
    doc: &'a XDocument,
    expr: &str,
    ns_map: &XmlNamespaceMap,
) -> XmlResult<Option<&'a XElement>> {
    Ok(select_elements_from_doc(doc, expr, Some(ns_map))?
        .into_iter()
        .next())
}

/// 文書に対して一致する要素テキストまたは属性値の一覧を返します。
pub fn select_values(doc: &XDocument, expr: &str) -> XmlResult<Vec<String>> {
    select_values_from_doc(doc, expr, None)
}

/// 名前空間マップ付きで一致する要素テキストまたは属性値の一覧を返します。
pub fn select_values_with_ns(
    doc: &XDocument,
    expr: &str,
    ns_map: &XmlNamespaceMap,
) -> XmlResult<Vec<String>> {
    select_values_from_doc(doc, expr, Some(ns_map))
}

pub(crate) fn select_elements_from_doc<'a>(
    doc: &'a XDocument,
    expr: &str,
    ns_map: Option<&XmlNamespaceMap>,
) -> XmlResult<Vec<&'a XElement>> {
    let parsed = XPathExpr::parse(expr)?;
    let Some(root) = doc.root() else {
        return Ok(Vec::new());
    };
    eval_elements(root, true, &parsed, ns_map)
}

pub(crate) fn select_elements_from_elem<'a>(
    elem: &'a XElement,
    expr: &str,
    ns_map: Option<&XmlNamespaceMap>,
) -> XmlResult<Vec<&'a XElement>> {
    let parsed = XPathExpr::parse(expr)?;
    eval_elements(elem, false, &parsed, ns_map)
}

pub(crate) fn select_values_from_doc(
    doc: &XDocument,
    expr: &str,
    ns_map: Option<&XmlNamespaceMap>,
) -> XmlResult<Vec<String>> {
    let parsed = XPathExpr::parse(expr)?;
    let Some(root) = doc.root() else {
        return Ok(Vec::new());
    };
    let elems = eval_elements(root, true, &parsed, ns_map)?;
    if let Some(ref attr_test) = parsed.attr_target {
        let mut out = Vec::new();
        for elem in elems {
            for attr in elem.attributes() {
                if !attr.is_namespace_declaration()
                    && matches_name_test(attr.name(), attr.prefix(), attr_test, Some(elem), ns_map)
                {
                    out.push(String::from(attr.value()));
                }
            }
        }
        Ok(out)
    } else {
        Ok(elems.into_iter().map(XElement::value).collect())
    }
}

fn eval_elements<'a>(
    root: &'a XElement,
    root_is_doc_root: bool,
    expr: &XPathExpr,
    ns_map: Option<&XmlNamespaceMap>,
) -> XmlResult<Vec<&'a XElement>> {
    if expr.steps.is_empty() {
        return Ok(alloc::vec![root]);
    }
    let mut current: Vec<&'a XElement> = Vec::new();
    for (si, step) in expr.steps.iter().enumerate() {
        if si == 0 {
            match (root_is_doc_root, expr.is_absolute, step.axis) {
                (true, true, StepAxis::Child) => {
                    if matches_name_test(root.name(), root.prefix(), &step.test, Some(root), ns_map)
                    {
                        current.push(root);
                    }
                    current = filter_by_predicates(current, &step.predicates, ns_map);
                }
                (true, true, StepAxis::Descendant) => {
                    let mut cands = Vec::new();
                    if matches_name_test(root.name(), root.prefix(), &step.test, Some(root), ns_map)
                    {
                        cands.push(root);
                    }
                    for desc in root.descendants() {
                        if matches_name_test(
                            desc.name(),
                            desc.prefix(),
                            &step.test,
                            Some(desc),
                            ns_map,
                        ) {
                            cands.push(desc);
                        }
                    }
                    current = filter_by_predicates(cands, &step.predicates, ns_map);
                }
                (_, _, StepAxis::SelfNode) => {
                    current.push(root);
                }
                (_, _, StepAxis::Child) => {
                    let cands: Vec<&'a XElement> = root
                        .elements()
                        .filter(|e| {
                            matches_name_test(e.name(), e.prefix(), &step.test, Some(e), ns_map)
                        })
                        .collect();
                    current = filter_by_predicates(cands, &step.predicates, ns_map);
                }
                (_, _, StepAxis::Descendant) => {
                    let cands: Vec<&'a XElement> = root
                        .descendants()
                        .into_iter()
                        .filter(|e| {
                            matches_name_test(e.name(), e.prefix(), &step.test, Some(e), ns_map)
                        })
                        .collect();
                    current = filter_by_predicates(cands, &step.predicates, ns_map);
                }
            }
            continue;
        }

        let mut next_all: Vec<&'a XElement> = Vec::new();
        for node in current {
            match step.axis {
                StepAxis::SelfNode => next_all.push(node),
                StepAxis::Child => {
                    let cands: Vec<&'a XElement> = node
                        .elements()
                        .filter(|e| {
                            matches_name_test(e.name(), e.prefix(), &step.test, Some(e), ns_map)
                        })
                        .collect();
                    let filtered = filter_by_predicates(cands, &step.predicates, ns_map);
                    next_all.extend(filtered);
                }
                StepAxis::Descendant => {
                    let cands: Vec<&'a XElement> = node
                        .descendants()
                        .into_iter()
                        .filter(|e| {
                            matches_name_test(e.name(), e.prefix(), &step.test, Some(e), ns_map)
                        })
                        .collect();
                    let filtered = filter_by_predicates(cands, &step.predicates, ns_map);
                    next_all.extend(filtered);
                }
            }
        }
        current = next_all;
    }
    Ok(current)
}

fn filter_by_predicates<'a>(
    mut list: Vec<&'a XElement>,
    predicates: &[Predicate],
    ns_map: Option<&XmlNamespaceMap>,
) -> Vec<&'a XElement> {
    for pred in predicates {
        match pred {
            Predicate::Position(pos) => {
                if *pos == 0 {
                    list.clear();
                } else if let Some(elem) = list.get(pos.saturating_sub(1)).copied() {
                    list.clear();
                    list.push(elem);
                } else {
                    list.clear();
                }
            }
            Predicate::AttrExists(at) => {
                list.retain(|e| {
                    e.attributes().iter().any(|a| {
                        !a.is_namespace_declaration()
                            && matches_name_test(a.name(), a.prefix(), at, Some(e), ns_map)
                    })
                });
            }
            Predicate::AttrEquals { attr, value } => {
                list.retain(|e| {
                    e.attributes().iter().any(|a| {
                        !a.is_namespace_declaration()
                            && matches_name_test(a.name(), a.prefix(), attr, Some(e), ns_map)
                            && a.value() == value.as_str()
                    })
                });
            }
            Predicate::ChildEquals { child, value } => {
                list.retain(|e| {
                    e.elements().any(|c| {
                        matches_name_test(c.name(), c.prefix(), child, Some(c), ns_map)
                            && c.value() == value.as_str()
                    })
                });
            }
        }
    }
    list
}

fn matches_name_test(
    name: &XName,
    prefix: Option<&str>,
    test: &NameTest,
    scope_elem: Option<&XElement>,
    ns_map: Option<&XmlNamespaceMap>,
) -> bool {
    match test {
        NameTest::Any => true,
        NameTest::Local(loc) => name.local_name() == loc.as_str(),
        NameTest::Clark { ns_uri, local } => {
            name.namespace_name() == ns_uri.as_str() && name.local_name() == local.as_str()
        }
        NameTest::Prefixed {
            prefix: qpfx,
            local,
        } => {
            if name.local_name() != local.as_str() {
                return false;
            }
            if let Some(map) = ns_map
                && let Some(uri) = map.lookup(qpfx)
            {
                return name.namespace_name() == uri;
            }
            if let Some(elem) = scope_elem
                && let Some(uri) = elem.get_namespace_of_prefix(qpfx)
            {
                return name.namespace_name() == uri.as_str();
            }
            prefix == Some(qpfx.as_str())
        }
    }
}

fn scan_xpath_segment_len(rem: &str) -> XmlResult<usize> {
    let mut pos = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut quote: Option<char> = None;
    while let Some(cur) = rem.get(pos..) {
        let Some(ch) = cur.chars().next() else {
            break;
        };
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            pos = pos.saturating_add(ch.len_utf8());
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '{' => brace_depth = brace_depth.saturating_add(1),
            '}' => brace_depth = brace_depth.saturating_sub(1),
            '[' => bracket_depth = bracket_depth.saturating_add(1),
            ']' => {
                if bracket_depth == 0 {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidPath,
                        "XPath 式に余分な ']' があります",
                    ));
                }
                bracket_depth = bracket_depth.saturating_sub(1);
            }
            '/' if bracket_depth == 0 && brace_depth == 0 => break,
            _ => {}
        }
        pos = pos.saturating_add(ch.len_utf8());
    }
    if quote.is_some() || bracket_depth > 0 || brace_depth > 0 {
        return Err(XmlError::new(
            XmlErrorKind::InvalidPath,
            "XPath 式の引用符または括弧が閉じられていません",
        ));
    }
    Ok(pos)
}

fn split_step_predicates(seg: &str) -> XmlResult<(&str, &str)> {
    let Some(lb) = seg.find('[') else {
        return Ok((seg, ""));
    };
    let name_part = seg.get(..lb).unwrap_or("");
    let pred_part = seg.get(lb..).unwrap_or("");
    if name_part.is_empty() {
        return Err(XmlError::new(
            XmlErrorKind::InvalidPath,
            format!("XPath ステップ名が空です: '{seg}'"),
        ));
    }
    Ok((name_part, pred_part))
}

fn parse_name_test(s: &str) -> XmlResult<NameTest> {
    if s.is_empty() {
        return Err(XmlError::new(
            XmlErrorKind::InvalidPath,
            "XPath 名前テストが空です",
        ));
    }
    if s == "*" {
        return Ok(NameTest::Any);
    }
    if let Some(after_open) = s.strip_prefix('{') {
        let Some(close_idx) = after_open.find('}') else {
            return Err(XmlError::new(
                XmlErrorKind::InvalidPath,
                format!("Clark 記法 '{s}' に閉じ '}}' がありません"),
            ));
        };
        let uri = after_open.get(..close_idx).unwrap_or("");
        let loc = after_open.get(close_idx.saturating_add(1)..).unwrap_or("");
        if loc.is_empty() {
            return Err(XmlError::new(
                XmlErrorKind::InvalidPath,
                format!("Clark 記法 '{s}' のローカル名が空です"),
            ));
        }
        return Ok(NameTest::Clark {
            ns_uri: String::from(uri),
            local: String::from(loc),
        });
    }
    if let Some((pfx, loc)) = s.split_once(':') {
        if pfx.is_empty() || loc.is_empty() || loc.contains(':') {
            return Err(XmlError::new(
                XmlErrorKind::InvalidPath,
                format!("XPath QName '{s}' が不正です"),
            ));
        }
        Ok(NameTest::Prefixed {
            prefix: String::from(pfx),
            local: String::from(loc),
        })
    } else {
        Ok(NameTest::Local(String::from(s)))
    }
}

fn parse_predicates(raw: &str) -> XmlResult<Vec<Predicate>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rem) = raw.get(pos..) {
        if rem.is_empty() {
            break;
        }
        let Some(after_lb) = rem.strip_prefix('[') else {
            return Err(XmlError::new(
                XmlErrorKind::InvalidPath,
                format!("XPath 述語の開始 '[' が不正です: '{rem}'"),
            ));
        };
        let Some(rb) = find_predicate_end(after_lb) else {
            return Err(XmlError::new(
                XmlErrorKind::InvalidPath,
                format!("XPath 述語の閉じ ']' が見つかりません: '{rem}'"),
            ));
        };
        let body = after_lb.get(..rb).unwrap_or("").trim();
        out.push(parse_single_predicate(body)?);
        pos = pos.saturating_add(1).saturating_add(rb).saturating_add(1);
    }
    Ok(out)
}

fn find_predicate_end(s: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (idx, ch) in s.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
        } else if ch == ']' {
            return Some(idx);
        }
    }
    None
}

fn parse_single_predicate(body: &str) -> XmlResult<Predicate> {
    if body.is_empty() {
        return Err(XmlError::new(
            XmlErrorKind::InvalidPath,
            "XPath 述語が空です",
        ));
    }
    if body.bytes().all(|b| b.is_ascii_digit()) {
        let idx = body.parse::<usize>().map_err(|_| {
            XmlError::new(
                XmlErrorKind::InvalidPath,
                format!("XPath 位置述語が範囲外です: '{body}'"),
            )
        })?;
        return Ok(Predicate::Position(idx));
    }
    if let Some((lhs, rhs)) = body.split_once('=') {
        let lhs_t = lhs.trim();
        let val = strip_literal_quotes(rhs.trim())?;
        if let Some(attr_name) = lhs_t.strip_prefix('@') {
            return Ok(Predicate::AttrEquals {
                attr: parse_name_test(attr_name)?,
                value: String::from(val),
            });
        }
        return Ok(Predicate::ChildEquals {
            child: parse_name_test(lhs_t)?,
            value: String::from(val),
        });
    }
    if let Some(attr_name) = body.strip_prefix('@') {
        return Ok(Predicate::AttrExists(parse_name_test(attr_name)?));
    }
    Err(XmlError::new(
        XmlErrorKind::InvalidPath,
        format!("未対応の XPath 述語です: '[{body}]'"),
    ))
}

fn strip_literal_quotes(s: &str) -> XmlResult<&str> {
    if let Some(inner) = s.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) {
        return Ok(inner);
    }
    if let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        return Ok(inner);
    }
    Err(XmlError::new(
        XmlErrorKind::InvalidPath,
        format!("XPath リテラル値は引用符で囲んでください: '{s}'"),
    ))
}
