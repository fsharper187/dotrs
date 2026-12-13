use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};

use super::{Uri, UriError, validate_scheme};

/// URL クエリパラメータおよび `application/x-www-form-urlencoded` ペアの順序保持コレクション
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryParams {
    pairs: Vec<(String, String)>,
}

impl QueryParams {
    pub const fn new() -> Self {
        Self { pairs: Vec::new() }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            pairs: Vec::with_capacity(capacity),
        }
    }

    /// URL クエリ文字列（先頭 `'?'` は任意、`'+'` はリテラル `'+'` 扱い）を解析します。
    pub fn parse(raw_query: &str) -> Result<Self, UriError> {
        let query = raw_query.strip_prefix('?').unwrap_or(raw_query);
        parse_pairs(query, false)
    }

    /// `application/x-www-form-urlencoded` 文字列（`'+'` を半角スペース `' '` として変換）を解析します。
    pub fn parse_form_urlencoded(raw_form: &str) -> Result<Self, UriError> {
        parse_pairs(raw_form, true)
    }

    /// 既存同名キーを残したまま末尾へペアを追加します。
    pub fn append(&mut self, key: &str, value: &str) -> &mut Self {
        self.pairs.push((String::from(key), String::from(value)));
        self
    }

    /// 同名キーが存在する場合は最初の要素を上書きして重複を取り除き、不在時は末尾へ追加します。
    pub fn set(&mut self, key: &str, value: &str) -> &mut Self {
        let mut replaced = false;
        self.pairs.retain_mut(|(k, v)| {
            if k == key {
                if !replaced {
                    v.clear();
                    v.push_str(value);
                    replaced = true;
                    true
                } else {
                    false
                }
            } else {
                true
            }
        });

        if !replaced {
            self.pairs.push((String::from(key), String::from(value)));
        }
        self
    }

    /// 指定キーに一致する全エントリを削除し、1 件以上削除された場合は `true` を返します。
    pub fn remove(&mut self, key: &str) -> bool {
        let before = self.pairs.len();
        self.pairs.retain(|(k, _)| k != key);
        self.pairs.len() < before
    }

    /// 指定キーに一致する最初の値を返します。
    pub fn get(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// 指定キーに一致するすべての値を出現順で返します。
    pub fn get_all(&self, key: &str) -> Vec<&str> {
        self.pairs
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn contains(&self, key: &str) -> bool {
        self.pairs.iter().any(|(k, _)| k == key)
    }

    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    pub fn clear(&mut self) {
        self.pairs.clear();
    }

    pub fn iter(&self) -> core::slice::Iter<'_, (String, String)> {
        self.pairs.iter()
    }

    /// 保持している全ペアを `Uri::encode_component` 済みのクエリ文字列（先頭 `'?'` なし）へ変換します。
    pub fn to_encoded_string(&self) -> String {
        let mut out = String::new();
        for (i, (k, v)) in self.pairs.iter().enumerate() {
            if i > 0 {
                out.push('&');
            }
            out.push_str(&Uri::encode_component(k));
            out.push('=');
            out.push_str(&Uri::encode_component(v));
        }
        out
    }
}

impl fmt::Display for QueryParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_encoded_string())
    }
}

impl<'a> IntoIterator for &'a QueryParams {
    type Item = &'a (String, String);
    type IntoIter = core::slice::Iter<'a, (String, String)>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

fn decode_component_with_plus(input: &str, plus_as_space: bool) -> Result<String, UriError> {
    if !plus_as_space || !input.contains('+') {
        return Uri::decode_component(input);
    }
    let replaced = input.replace('+', " ");
    Uri::decode_component(&replaced)
}

fn parse_pairs(raw: &str, plus_as_space: bool) -> Result<QueryParams, UriError> {
    if raw.is_empty() {
        return Ok(QueryParams::new());
    }
    let mut params = QueryParams::new();
    for item in raw.split('&') {
        if item.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = match item.split_once('=') {
            Some((k, v)) => (k, v),
            None => (item, ""),
        };
        let key = decode_component_with_plus(k_raw, plus_as_space)?;
        let val = decode_component_with_plus(v_raw, plus_as_space)?;
        params.pairs.push((key, val));
    }
    Ok(params)
}

/// 既存 `Uri` の部分変更や安全なクエリ・パス組み立てを行うビルダー（.NET の `System.UriBuilder` に相当）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UriBuilder {
    scheme: String,
    user_info: Option<String>,
    host: String,
    port: Option<u16>,
    path: String,
    query: Option<String>,
    fragment: Option<String>,
}

impl Default for UriBuilder {
    fn default() -> Self {
        Self {
            scheme: String::from("http"),
            user_info: None,
            host: String::from("localhost"),
            port: None,
            path: String::from("/"),
            query: None,
            fragment: None,
        }
    }
}

impl UriBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// 既存 `Uri` の各コンポーネントを複製してビルダーを生成します。
    pub fn from_uri(uri: &Uri) -> Self {
        Self {
            scheme: String::from(uri.scheme()),
            user_info: uri.user_info().map(String::from),
            host: String::from(uri.host()),
            port: uri.port(),
            path: String::from(uri.path()),
            query: uri.query().map(String::from),
            fragment: uri.fragment().map(String::from),
        }
    }

    /// 文字列 URI を解析してビルダーを生成します。
    pub fn parse(uri: &str) -> Result<Self, UriError> {
        Ok(Self::from_uri(&Uri::parse(uri)?))
    }

    pub fn scheme(&mut self, scheme: &str) -> &mut Self {
        self.scheme.clear();
        self.scheme.push_str(scheme);
        self
    }

    pub fn user_info(&mut self, user_info: Option<&str>) -> &mut Self {
        self.user_info = user_info.map(String::from);
        self
    }

    pub fn host(&mut self, host: &str) -> &mut Self {
        self.host.clear();
        self.host.push_str(host);
        self
    }

    pub fn port(&mut self, port: Option<u16>) -> &mut Self {
        self.port = port;
        self
    }

    pub fn path(&mut self, path: &str) -> &mut Self {
        self.path.clear();
        if path.is_empty() {
            self.path.push('/');
        } else if path.starts_with('/') {
            self.path.push_str(path);
        } else {
            self.path.push('/');
            self.path.push_str(path);
        }
        self
    }

    pub fn clear_path_segments(&mut self) -> &mut Self {
        self.path.clear();
        self.path.push('/');
        self
    }

    /// パス末尾へ 1 セグメントを追加します（スラッシュ重複を抑止し、`segment` を安全にエンコードします）。
    pub fn append_path_segment(&mut self, segment: &str) -> &mut Self {
        if self.path.is_empty() {
            self.path.push('/');
        }
        if !segment.is_empty() {
            if !self.path.ends_with('/') {
                self.path.push('/');
            }
            self.path.push_str(&Uri::encode_component(segment));
        }
        self
    }

    pub fn raw_query(&mut self, query: Option<&str>) -> &mut Self {
        self.query = query.map(|q| String::from(q.strip_prefix('?').unwrap_or(q)));
        self
    }

    pub fn query_params(&mut self, params: &QueryParams) -> &mut Self {
        if params.is_empty() {
            self.query = None;
        } else {
            self.query = Some(params.to_encoded_string());
        }
        self
    }

    /// クエリ末尾へ `(key, value)` をパーセントエンコードして追加します。
    pub fn add_query_param(&mut self, key: &str, value: &str) -> &mut Self {
        match self.query.as_deref() {
            None | Some("") => {
                let mut params = QueryParams::with_capacity(1);
                params.append(key, value);
                self.query = Some(params.to_encoded_string());
            }
            Some(existing) => {
                if let Ok(mut params) = QueryParams::parse(existing) {
                    params.append(key, value);
                    self.query = Some(params.to_encoded_string());
                } else {
                    let mut out = String::from(existing);
                    if !out.ends_with('&') {
                        out.push('&');
                    }
                    out.push_str(&Uri::encode_component(key));
                    out.push('=');
                    out.push_str(&Uri::encode_component(value));
                    self.query = Some(out);
                }
            }
        }
        self
    }

    /// 指定キーのクエリパラメータを上書き（存在しない場合は末尾追加）します。
    pub fn set_query_param(&mut self, key: &str, value: &str) -> &mut Self {
        match self.query.as_deref() {
            None | Some("") => {
                let mut params = QueryParams::with_capacity(1);
                params.set(key, value);
                self.query = Some(params.to_encoded_string());
            }
            Some(existing) => {
                if let Ok(mut params) = QueryParams::parse(existing) {
                    params.set(key, value);
                    self.query = Some(params.to_encoded_string());
                } else {
                    let enc_key = Uri::encode_component(key);
                    let enc_val = Uri::encode_component(value);
                    let mut out = String::new();
                    let mut replaced = false;
                    for item in existing.split('&') {
                        if item.is_empty() {
                            continue;
                        }
                        let (k_raw, _) = item.split_once('=').unwrap_or((item, ""));
                        if k_raw == key || k_raw == enc_key {
                            if !replaced {
                                if !out.is_empty() {
                                    out.push('&');
                                }
                                out.push_str(&enc_key);
                                out.push('=');
                                out.push_str(&enc_val);
                                replaced = true;
                            }
                        } else {
                            if !out.is_empty() {
                                out.push('&');
                            }
                            out.push_str(item);
                        }
                    }
                    if !replaced {
                        if !out.is_empty() {
                            out.push('&');
                        }
                        out.push_str(&enc_key);
                        out.push('=');
                        out.push_str(&enc_val);
                    }
                    self.query = Some(out);
                }
            }
        }
        self
    }

    pub fn clear_query(&mut self) -> &mut Self {
        self.query = None;
        self
    }

    pub fn fragment(&mut self, fragment: Option<&str>) -> &mut Self {
        self.fragment = fragment.map(|f| String::from(f.strip_prefix('#').unwrap_or(f)));
        self
    }

    /// 現在のビルダー設定から検証・正規化済みの `Uri` を構築します。
    pub fn build(&self) -> Result<Uri, UriError> {
        if self.scheme.is_empty() {
            return Err(UriError::MissingScheme);
        }
        validate_scheme(&self.scheme)?;

        if let Some(ui) = &self.user_info
            && (ui.bytes().any(|b| b <= 0x20 || b == 0x7F)
                || ui.contains('/')
                || ui.contains('?')
                || ui.contains('#'))
        {
            return Err(UriError::InvalidCharacter);
        }
        if self.host.contains('/')
            || self.host.contains('?')
            || self.host.contains('#')
            || self.host.contains('@')
        {
            return Err(UriError::InvalidHost);
        }
        if self.path.contains('?') || self.path.contains('#') {
            return Err(UriError::InvalidCharacter);
        }
        if let Some(q) = &self.query
            && q.contains('#')
        {
            return Err(UriError::InvalidCharacter);
        }

        let mut raw =
            String::with_capacity(self.scheme.len() + self.host.len() + self.path.len() + 16);
        raw.push_str(&self.scheme);
        raw.push_str("://");

        if let Some(ui) = &self.user_info {
            raw.push_str(ui);
            raw.push('@');
        }

        let needs_ipv6_brackets =
            self.host.contains(':') && !(self.host.starts_with('[') && self.host.ends_with(']'));
        if needs_ipv6_brackets {
            raw.push('[');
            raw.push_str(&self.host);
            raw.push(']');
        } else {
            raw.push_str(&self.host);
        }

        if let Some(p) = self.port {
            let _ = write!(raw, ":{}", p);
        }

        if self.path.is_empty() {
            raw.push('/');
        } else if self.path.starts_with('/') {
            raw.push_str(&self.path);
        } else {
            raw.push('/');
            raw.push_str(&self.path);
        }

        if let Some(q) = &self.query {
            raw.push('?');
            raw.push_str(q);
        }
        if let Some(frag) = &self.fragment {
            raw.push('#');
            raw.push_str(frag);
        }

        Uri::parse(&raw)
    }
}
