use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_core::System::Collections::Dictionary;

use crate::char_rules::{is_xml_char_u32, validate_name};
use crate::error::{XmlError, XmlErrorKind, XmlResult};
use crate::options::XmlQuota;

/// XML 1.0 標準定義の 5 実体を解決します。
pub(crate) fn resolve_predefined_entity(name: &str) -> Option<&'static str> {
    match name {
        "lt" => Some("<"),
        "gt" => Some(">"),
        "amp" => Some("&"),
        "apos" => Some("'"),
        "quot" => Some("\""),
        _ => None,
    }
}

/// 数値文字参照（`&#...;` または `&#x...;` の `&` と `;` を除いた本体）を検証・変換します。
///
/// W3C XML 1.0 仕様通り、16 進接頭辞は小文字 `#x` のみを受理します。
pub(crate) fn parse_char_ref(body: &str, check_characters: bool) -> XmlResult<char> {
    let cp: u32 = if let Some(hex) = body.strip_prefix("#x") {
        if hex.is_empty() {
            return Err(XmlError::new(
                XmlErrorKind::SyntaxError,
                "16 進数値文字参照が空です",
            ));
        }
        let mut acc: u32 = 0;
        for b in hex.bytes() {
            let digit = match b {
                b'0'..=b'9' => (b.saturating_sub(b'0')) as u32,
                b'a'..=b'f' => (b.saturating_sub(b'a')).saturating_add(10) as u32,
                b'A'..=b'F' => (b.saturating_sub(b'A')).saturating_add(10) as u32,
                _ => {
                    return Err(XmlError::new(
                        XmlErrorKind::SyntaxError,
                        format!("16 進数値文字参照 '&#{body};' に不正な文字が含まれています"),
                    ));
                }
            };
            acc = acc
                .checked_mul(16)
                .and_then(|v| v.checked_add(digit))
                .ok_or_else(|| {
                    XmlError::new(
                        XmlErrorKind::InvalidCharacter,
                        format!("数値文字参照 '&#{body};' が Unicode 範囲外です"),
                    )
                })?;
        }
        acc
    } else if let Some(dec) = body.strip_prefix('#') {
        if dec.is_empty() {
            return Err(XmlError::new(
                XmlErrorKind::SyntaxError,
                "10 進数値文字参照が空です",
            ));
        }
        let mut acc: u32 = 0;
        for b in dec.bytes() {
            if !b.is_ascii_digit() {
                return Err(XmlError::new(
                    XmlErrorKind::SyntaxError,
                    format!("10 進数値文字参照 '&#{body};' に不正な文字が含まれています"),
                ));
            }
            let digit = (b.saturating_sub(b'0')) as u32;
            acc = acc
                .checked_mul(10)
                .and_then(|v| v.checked_add(digit))
                .ok_or_else(|| {
                    XmlError::new(
                        XmlErrorKind::InvalidCharacter,
                        format!("数値文字参照 '&#{body};' が Unicode 範囲外です"),
                    )
                })?;
        }
        acc
    } else {
        return Err(XmlError::new(
            XmlErrorKind::SyntaxError,
            format!("数値文字参照の形式が不正です: '&{body};'"),
        ));
    };

    if cp == 0 || (check_characters && !is_xml_char_u32(cp)) || !is_xml_char_u32(cp) {
        return Err(XmlError::new(
            XmlErrorKind::InvalidCharacter,
            format!("数値文字参照 U+{cp:04X} は XML 許容文字ではありません"),
        ));
    }
    char::from_u32(cp).ok_or_else(|| {
        XmlError::new(
            XmlErrorKind::InvalidCharacter,
            format!("数値文字参照 U+{cp:04X} は有効な Unicode スカラー値ではありません"),
        )
    })
}

/// 内部サブセットで定義された一般実体の辞書（最初の宣言が優先）
#[derive(Clone, Debug)]
pub(crate) struct EntityTable {
    entries: Dictionary<String, String>,
}

impl EntityTable {
    pub(crate) fn new() -> Self {
        Self {
            entries: Dictionary::new(),
        }
    }

    /// 内部一般実体を登録します（XML 1.0 §4.2 により同名宣言は最初の定義を優先）。
    pub(crate) fn declare(&mut self, name: String, value: String) {
        if !self.entries.contains_key(&name) {
            self.entries.insert(name, value);
        }
    }

    /// 内部一般実体の置換テキストを取得します。
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.entries.get(name).map(String::as_str)
    }
}

/// 実体展開の累積クォータを追跡する管理構造体
#[derive(Clone, Debug)]
pub(crate) struct EntityQuotaTracker {
    pub(crate) expansions: usize,
    pub(crate) expanded_chars: usize,
}

impl EntityQuotaTracker {
    pub(crate) const fn new() -> Self {
        Self {
            expansions: 0,
            expanded_chars: 0,
        }
    }

    /// 実体展開 1 回分と出力文字数を記録し、クォータ超過時は即エラーを返します。
    pub(crate) fn record_expansion(
        &mut self,
        added_chars: usize,
        depth: usize,
        quota: &XmlQuota,
    ) -> XmlResult<()> {
        if quota.max_entity_depth > 0 && depth > quota.max_entity_depth {
            return Err(XmlError::new(
                XmlErrorKind::QuotaExceeded,
                format!(
                    "実体展開のネスト深さ ({depth}) が max_entity_depth ({}) を超過しました",
                    quota.max_entity_depth
                ),
            ));
        }
        self.expansions = self.expansions.saturating_add(1);
        if quota.max_entity_expansions > 0 && self.expansions > quota.max_entity_expansions {
            return Err(XmlError::new(
                XmlErrorKind::QuotaExceeded,
                format!(
                    "実体参照の展開回数 ({}) が max_entity_expansions ({}) を超過しました",
                    self.expansions, quota.max_entity_expansions
                ),
            ));
        }
        self.expanded_chars = self
            .expanded_chars
            .checked_add(added_chars)
            .ok_or_else(|| {
                XmlError::new(
                    XmlErrorKind::QuotaExceeded,
                    "実体参照展開の累積文字数がオーバーフローしました",
                )
            })?;
        if quota.max_characters_from_entities > 0
            && self.expanded_chars > quota.max_characters_from_entities
        {
            return Err(XmlError::new(
                XmlErrorKind::QuotaExceeded,
                format!(
                    "実体展開の累積文字数 ({}) が max_characters_from_entities ({}) を超過しました",
                    self.expanded_chars, quota.max_characters_from_entities
                ),
            ));
        }
        Ok(())
    }
}

/// 実体宣言のリテラル値を XML 1.0 §4.4.5 に従って検証・文字参照解決します（パラメータ実体 `%` 拒否）。
pub(crate) fn parse_entity_literal(
    raw: &str,
    check_characters: bool,
    quota: &XmlQuota,
) -> XmlResult<String> {
    let mut out = String::with_capacity(raw.len());
    let mut pos = 0usize;
    while let Some(rest) = raw.get(pos..) {
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if ch == '%' {
            return Err(XmlError::new(
                XmlErrorKind::ExternalEntityProhibited,
                "DTD 内部実体定義内のパラメータ実体参照 '%' は許可されていません",
            ));
        }
        if ch == '&' {
            let after_amp = rest.get(1..).unwrap_or("");
            let Some(semi) = after_amp.find(';') else {
                return Err(XmlError::new(
                    XmlErrorKind::SyntaxError,
                    "実体定義内の文字参照または実体参照に ';' がありません",
                ));
            };
            let ref_body = after_amp.get(..semi).unwrap_or("");
            if ref_body.starts_with('#') {
                let resolved = parse_char_ref(ref_body, check_characters)?;
                out.push(resolved);
            } else {
                validate_name(ref_body, quota.max_name_length)?;
                out.push('&');
                out.push_str(ref_body);
                out.push(';');
            }
            pos = pos.saturating_add(semi).saturating_add(2);
            continue;
        }
        if check_characters && !is_xml_char_u32(ch as u32) {
            return Err(XmlError::new(
                XmlErrorKind::InvalidCharacter,
                format!(
                    "実体定義内に非許容文字 U+{:04X} が含まれています",
                    ch as u32
                ),
            ));
        }
        out.push(ch);
        pos = pos.saturating_add(ch.len_utf8());
    }
    Ok(out)
}

struct AttrExpandFrame {
    name: Option<String>,
    text: String,
    pos: usize,
}

/// 属性値内の実体参照を循環・クォータ監視付きで非再帰展開し、§3.3.3 空白正規化を適用します。
pub(crate) fn expand_attribute_value(
    raw: &str,
    entities: &EntityTable,
    tracker: &mut EntityQuotaTracker,
    quota: &XmlQuota,
    check_characters: bool,
) -> XmlResult<String> {
    let mut out = String::with_capacity(raw.len());
    let mut stack: Vec<AttrExpandFrame> = Vec::new();
    let mut active_names: Vec<String> = Vec::new();
    stack.push(AttrExpandFrame {
        name: None,
        text: String::from(raw),
        pos: 0,
    });
    let mut prev_cr = false;

    while !stack.is_empty() {
        let cur_char = stack
            .last()
            .and_then(|f| f.text.get(f.pos..))
            .and_then(|r| r.chars().next());
        let Some(ch) = cur_char else {
            if let Some(p) = stack.pop()
                && p.name.is_some()
            {
                let _ = active_names.pop();
            }
            continue;
        };

        let mut next_frame: Option<AttrExpandFrame> = None;
        if let Some(frame) = stack.last_mut() {
            let rest = frame.text.get(frame.pos..).unwrap_or("");
            if ch == '<' {
                return Err(XmlError::new(
                    XmlErrorKind::SyntaxError,
                    "属性値に生文字 '<' は含められません",
                ));
            }
            if ch == '&' {
                prev_cr = false;
                let after_amp = rest.get(1..).unwrap_or("");
                let Some(semi) = after_amp.find(';') else {
                    return Err(XmlError::new(
                        XmlErrorKind::SyntaxError,
                        "属性値内の実体参照に終端 ';' がありません",
                    ));
                };
                let ref_body = after_amp.get(..semi).unwrap_or("");
                frame.pos = frame.pos.saturating_add(semi).saturating_add(2);
                if ref_body.starts_with('#') {
                    // §3.3.3: 数値文字参照による \t / \r / \n は空白変換せずそのまま保持する
                    let c = parse_char_ref(ref_body, check_characters)?;
                    out.push(c);
                } else if let Some(std_val) = resolve_predefined_entity(ref_body) {
                    out.push_str(std_val);
                } else {
                    validate_name(ref_body, quota.max_name_length)?;
                    let Some(replacement) = entities.get(ref_body) else {
                        return Err(XmlError::new(
                            XmlErrorKind::UndefinedEntity,
                            format!("属性値内で未定義の実体参照 '&{ref_body};' が使用されました"),
                        ));
                    };
                    if active_names.iter().any(|n| n == ref_body) {
                        return Err(XmlError::new(
                            XmlErrorKind::CyclicEntity,
                            format!("実体参照 '&{ref_body};' に循環参照が検出されました"),
                        ));
                    }
                    let next_depth = active_names.len().saturating_add(1);
                    tracker.record_expansion(replacement.chars().count(), next_depth, quota)?;
                    let owned_name = String::from(ref_body);
                    active_names.push(owned_name.clone());
                    next_frame = Some(AttrExpandFrame {
                        name: Some(owned_name),
                        text: String::from(replacement),
                        pos: 0,
                    });
                }
            } else {
                if check_characters && !is_xml_char_u32(ch as u32) {
                    return Err(XmlError::new(
                        XmlErrorKind::InvalidCharacter,
                        format!(
                            "属性値内に XML 非許容文字 U+{:04X} が含まれています",
                            ch as u32
                        ),
                    ));
                }
                frame.pos = frame.pos.saturating_add(ch.len_utf8());
                // §3.3.3: 生の \t, \r\n, \r, \n は半角空白 ' ' へ正規化
                if ch == '\r' {
                    out.push(' ');
                    prev_cr = true;
                } else if ch == '\n' {
                    if !prev_cr {
                        out.push(' ');
                    }
                    prev_cr = false;
                } else if ch == '\t' {
                    out.push(' ');
                    prev_cr = false;
                } else {
                    out.push(ch);
                    prev_cr = false;
                }
            }
        }
        if let Some(nf) = next_frame {
            stack.push(nf);
        }
    }

    Ok(out)
}
