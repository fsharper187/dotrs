use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};
use core::net::Ipv6Addr;
use core::str::FromStr;

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// URI の解析または操作時に発生するエラー（.NET の UriFormatException に相当）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UriError {
    Empty,
    MissingScheme,
    InvalidScheme,
    EmptyHost,
    InvalidHost,
    InvalidPort,
    InvalidCharacter,
    InvalidPercentEncoding,
    InvalidUtf8,
}

impl fmt::Display for UriError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Empty => "URI が空です",
            Self::MissingScheme => "URI スキーム ('://') が含まれていません",
            Self::InvalidScheme => "URI スキームの形式が不正です",
            Self::EmptyHost => "URI のホスト名が空です",
            Self::InvalidHost => "URI のホスト名または IPv6 アドレスが不正です",
            Self::InvalidPort => "URI のポート番号が不正です",
            Self::InvalidCharacter => "URI に使用できない制御文字または空白が含まれています",
            Self::InvalidPercentEncoding => "パーセントエンコーディング ('%XX') が不正です",
            Self::InvalidUtf8 => "パーセントデコード結果が有効な UTF-8 ではありません",
        };
        f.write_str(msg)
    }
}

/// 正規化された絶対 URI を保持する構造体（.NET の System.Uri に相当）
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Uri {
    raw: String,
    scheme_end: usize,
    user_info_range: Option<(usize, usize)>,
    host_raw_start: usize,
    host_raw_end: usize,
    host_start: usize,
    host_end: usize,
    port: Option<u16>,
    authority_end: usize,
    path_start: usize,
    path_end: usize,
    query_range: Option<(usize, usize)>,
    query_end: usize,
    fragment_range: Option<(usize, usize)>,
}

impl Uri {
    /// 文字列から絶対 URI を解析・正規化します。
    pub fn parse(input: &str) -> Result<Self, UriError> {
        if input.is_empty() {
            return Err(UriError::Empty);
        }
        // CRLF インジェクションや未エンコード空白を入り口で遮断する
        for &b in input.as_bytes() {
            if b <= 0x20 || b == 0x7F {
                return Err(UriError::InvalidCharacter);
            }
        }

        let Some((scheme_part, rest)) = input.split_once("://") else {
            return Err(UriError::MissingScheme);
        };
        validate_scheme(scheme_part)?;

        let (before_frag, frag_opt) = match rest.split_once('#') {
            Some((before, frag)) => (before, Some(frag)),
            None => (rest, None),
        };
        let (authority_and_path, query_opt) = match before_frag.split_once('?') {
            Some((ap, query)) => (ap, Some(query)),
            None => (before_frag, None),
        };
        let (authority_part, path_part) = match authority_and_path.find('/') {
            Some(idx) => (
                authority_and_path.get(..idx).unwrap_or(authority_and_path),
                authority_and_path.get(idx..).unwrap_or(""),
            ),
            None => (authority_and_path, ""),
        };

        if authority_part.is_empty() {
            return Err(UriError::EmptyHost);
        }

        let (user_info_opt, host_port_part) = match authority_part.rsplit_once('@') {
            Some((ui, hp)) => (Some(ui), hp),
            None => (None, authority_part),
        };

        let (is_ipv6, host_clean, port) = if let Some(after_open) = host_port_part.strip_prefix('[')
        {
            let Some((ipv6_inner, after_bracket)) = after_open.split_once(']') else {
                return Err(UriError::InvalidHost);
            };
            if ipv6_inner.parse::<Ipv6Addr>().is_err() {
                return Err(UriError::InvalidHost);
            }
            let parsed_port = if after_bracket.is_empty() {
                None
            } else if let Some(port_str) = after_bracket.strip_prefix(':') {
                if port_str.is_empty() {
                    return Err(UriError::InvalidPort);
                }
                Some(port_str.parse::<u16>().map_err(|_| UriError::InvalidPort)?)
            } else {
                return Err(UriError::InvalidHost);
            };
            (true, ipv6_inner, parsed_port)
        } else {
            let (host_str, parsed_port) = match host_port_part.split_once(':') {
                Some((h, p_str)) => {
                    // ブラケットなしの IPv6 表記 (例: http://::1/) は不正とする
                    if p_str.contains(':') {
                        return Err(UriError::InvalidHost);
                    }
                    if p_str.is_empty() {
                        return Err(UriError::InvalidPort);
                    }
                    let p = p_str.parse::<u16>().map_err(|_| UriError::InvalidPort)?;
                    (h, Some(p))
                }
                None => (host_port_part, None),
            };
            if host_str.is_empty() {
                return Err(UriError::EmptyHost);
            }
            if host_str.contains('[') || host_str.contains(']') {
                return Err(UriError::InvalidHost);
            }
            (false, host_str, parsed_port)
        };

        let mut raw = String::with_capacity(input.len() + 1);
        for ch in scheme_part.chars() {
            raw.push(ch.to_ascii_lowercase());
        }
        let scheme_end = raw.len();
        raw.push_str("://");

        let user_info_range = if let Some(ui) = user_info_opt {
            let start = raw.len();
            raw.push_str(ui);
            let end = raw.len();
            raw.push('@');
            Some((start, end))
        } else {
            None
        };

        let host_raw_start = raw.len();
        if is_ipv6 {
            raw.push('[');
        }
        let host_start = raw.len();
        for ch in host_clean.chars() {
            raw.push(ch.to_ascii_lowercase());
        }
        let host_end = raw.len();
        if is_ipv6 {
            raw.push(']');
        }
        let host_raw_end = raw.len();

        if let Some(p) = port {
            let _ = write!(raw, ":{}", p);
        }
        let authority_end = raw.len();

        let path_start = raw.len();
        if path_part.is_empty() {
            raw.push('/');
        } else {
            raw.push_str(path_part);
        }
        let path_end = raw.len();

        let (query_range, query_end) = if let Some(q) = query_opt {
            raw.push('?');
            let q_start = raw.len();
            raw.push_str(q);
            let q_end = raw.len();
            (Some((q_start, q_end)), q_end)
        } else {
            (None, path_end)
        };

        let fragment_range = if let Some(frag) = frag_opt {
            raw.push('#');
            let f_start = raw.len();
            raw.push_str(frag);
            let f_end = raw.len();
            Some((f_start, f_end))
        } else {
            None
        };

        Ok(Self {
            raw,
            scheme_end,
            user_info_range,
            host_raw_start,
            host_raw_end,
            host_start,
            host_end,
            port,
            authority_end,
            path_start,
            path_end,
            query_range,
            query_end,
            fragment_range,
        })
    }

    /// この URI を基準として相対 URI（または絶対 URI）を解決します（.NET の `new Uri(baseUri, relativeUri)` に相当）。
    pub fn resolve(&self, reference: &str) -> Result<Self, UriError> {
        let base_without_frag = self.raw.get(..self.query_end).unwrap_or(&self.raw);
        if reference.is_empty() {
            return Self::parse(base_without_frag);
        }
        for &b in reference.as_bytes() {
            if b <= 0x20 || b == 0x7F {
                return Err(UriError::InvalidCharacter);
            }
        }

        if has_scheme_prefix(reference) {
            return Self::parse(reference);
        }

        if reference.starts_with("//") {
            let mut full = String::with_capacity(self.scheme_end + 1 + reference.len());
            full.push_str(self.scheme());
            full.push(':');
            full.push_str(reference);
            return Self::parse(&full);
        }

        if reference.starts_with('#') {
            let mut full = String::with_capacity(base_without_frag.len() + reference.len());
            full.push_str(base_without_frag);
            full.push_str(reference);
            return Self::parse(&full);
        }

        let (ref_before_frag, ref_frag) = match reference.find('#') {
            Some(idx) => (
                reference.get(..idx).unwrap_or(reference),
                reference.get(idx..),
            ),
            None => (reference, None),
        };

        if ref_before_frag.starts_with('?') {
            let base_up_to_path = self.raw.get(..self.path_end).unwrap_or(&self.raw);
            let mut full = String::with_capacity(base_up_to_path.len() + reference.len());
            full.push_str(base_up_to_path);
            full.push_str(ref_before_frag);
            if let Some(frag) = ref_frag {
                full.push_str(frag);
            }
            return Self::parse(&full);
        }

        let (ref_path, ref_query) = match ref_before_frag.find('?') {
            Some(idx) => (
                ref_before_frag.get(..idx).unwrap_or(ref_before_frag),
                ref_before_frag.get(idx..),
            ),
            None => (ref_before_frag, None),
        };

        let merged_path = if ref_path.starts_with('/') {
            normalize_dot_segments(ref_path)
        } else {
            let base_path = self.path();
            let dir_end = base_path.rfind('/').map_or(0, |i| i.saturating_add(1));
            let mut combined = String::with_capacity(dir_end + ref_path.len() + 1);
            if dir_end == 0 {
                combined.push('/');
            } else if let Some(dir_prefix) = base_path.get(..dir_end) {
                combined.push_str(dir_prefix);
            } else {
                combined.push('/');
            }
            combined.push_str(ref_path);
            normalize_dot_segments(&combined)
        };

        let prefix = self.raw.get(..self.authority_end).unwrap_or(&self.raw);
        let mut full = String::with_capacity(prefix.len() + merged_path.len() + reference.len());
        full.push_str(prefix);
        full.push_str(&merged_path);
        if let Some(q) = ref_query {
            full.push_str(q);
        }
        if let Some(f) = ref_frag {
            full.push_str(f);
        }
        Self::parse(&full)
    }

    /// 正規化された URI 全体の文字列スライスを返します。
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// スキーム名（例: `"http"`, `"https"`）を小文字で返します。
    pub fn scheme(&self) -> &str {
        self.raw.get(..self.scheme_end).unwrap_or("")
    }

    pub fn is_http(&self) -> bool {
        self.scheme() == "http"
    }

    pub fn is_https(&self) -> bool {
        self.scheme() == "https"
    }

    /// ユーザー情報（`user:pass` 部分）が存在する場合に返します。
    pub fn user_info(&self) -> Option<&str> {
        self.user_info_range.and_then(|(s, e)| self.raw.get(s..e))
    }

    /// オーソリティ全体（`[userinfo@]host[:port]`）を返します。
    pub fn authority(&self) -> &str {
        self.raw
            .get(self.scheme_end.saturating_add(3)..self.authority_end)
            .unwrap_or("")
    }

    /// DNS 解決・TCP 接続・TLS SNI にそのまま渡せるホスト名（IPv6 の `[` `]` を除いた値）を返します。
    pub fn host(&self) -> &str {
        self.raw.get(self.host_start..self.host_end).unwrap_or("")
    }

    /// 明示的に指定されたポート番号を返します。
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    /// 明示指定ポート、またはスキーム既定ポート（`http` = 80, `https` = 443 等）を返します。
    pub fn port_or_default(&self) -> Option<u16> {
        self.port.or_else(|| default_port_for_scheme(self.scheme()))
    }

    /// HTTP/1.1 の `Host` ヘッダーに設定すべき値（既定ポート省略・IPv6 ブラケット保持）をゼロコピーで返します。
    pub fn host_header(&self) -> &str {
        let default_port = default_port_for_scheme(self.scheme());
        let end = match (self.port, default_port) {
            (None, _) => self.host_raw_end,
            (Some(p), Some(def)) if p == def => self.host_raw_end,
            (Some(_), _) => self.authority_end,
        };
        self.raw.get(self.host_raw_start..end).unwrap_or("")
    }

    /// パス部分（最低でも `"/"`）を返します。
    pub fn path(&self) -> &str {
        self.raw.get(self.path_start..self.path_end).unwrap_or("/")
    }

    /// 先頭の `'?'` を除いたクエリ文字列を返します。
    pub fn query(&self) -> Option<&str> {
        self.query_range.and_then(|(s, e)| self.raw.get(s..e))
    }

    /// HTTP リクエストラインにそのまま使える `path[?query]` をゼロコピーで返します（.NET の `PathAndQuery` に相当）。
    pub fn path_and_query(&self) -> &str {
        self.raw.get(self.path_start..self.query_end).unwrap_or("/")
    }

    /// 先頭の `'#'` を除いたフラグメント文字列を返します。
    pub fn fragment(&self) -> Option<&str> {
        self.fragment_range.and_then(|(s, e)| self.raw.get(s..e))
    }

    /// RFC 3986 非予約文字以外を `%XX` へパーセントエンコードします（.NET の `Uri.EscapeDataString` に相当）。
    pub fn encode_component(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        for &b in input.as_bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(b as char);
            } else {
                let hi = HEX_UPPER.get((b >> 4) as usize).copied().unwrap_or(b'0');
                let lo = HEX_UPPER.get((b & 0x0F) as usize).copied().unwrap_or(b'0');
                out.push('%');
                out.push(hi as char);
                out.push(lo as char);
            }
        }
        out
    }

    /// パーセントエンコードされた文字列を UTF-8 へデコードします（.NET の `Uri.UnescapeDataString` に相当）。
    pub fn decode_component(input: &str) -> Result<String, UriError> {
        let bytes = input.as_bytes();
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while let Some(&b) = bytes.get(i) {
            if b == b'%' {
                let Some(&hi_b) = bytes.get(i.saturating_add(1)) else {
                    return Err(UriError::InvalidPercentEncoding);
                };
                let Some(&lo_b) = bytes.get(i.saturating_add(2)) else {
                    return Err(UriError::InvalidPercentEncoding);
                };
                let hi = hex_val(hi_b).ok_or(UriError::InvalidPercentEncoding)?;
                let lo = hex_val(lo_b).ok_or(UriError::InvalidPercentEncoding)?;
                decoded.push((hi << 4) | lo);
                i = i.saturating_add(3);
            } else {
                decoded.push(b);
                i = i.saturating_add(1);
            }
        }
        String::from_utf8(decoded).map_err(|_| UriError::InvalidUtf8)
    }
}

impl fmt::Display for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl FromStr for Uri {
    type Err = UriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    }
}

fn is_scheme_start(b: u8) -> bool {
    b.is_ascii_alphabetic()
}

fn is_scheme_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

fn validate_scheme(s: &str) -> Result<(), UriError> {
    let Some((&first, rest)) = s.as_bytes().split_first() else {
        return Err(UriError::InvalidScheme);
    };
    if !is_scheme_start(first) {
        return Err(UriError::InvalidScheme);
    }
    if rest.iter().all(|&b| is_scheme_char(b)) {
        Ok(())
    } else {
        Err(UriError::InvalidScheme)
    }
}

fn has_scheme_prefix(s: &str) -> bool {
    let Some((prefix, _)) = s.split_once("://") else {
        return false;
    };
    let Some((&first, rest)) = prefix.as_bytes().split_first() else {
        return false;
    };
    is_scheme_start(first) && rest.iter().all(|&b| is_scheme_char(b))
}

fn normalize_dot_segments(path: &str) -> String {
    let trailing_slash = path.ends_with('/')
        || path.ends_with("/.")
        || path.ends_with("/..")
        || path == "."
        || path == "..";
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            part => stack.push(part),
        }
    }

    if stack.is_empty() {
        return String::from("/");
    }

    let mut out = String::with_capacity(path.len() + 1);
    for seg in &stack {
        out.push('/');
        out.push_str(seg);
    }
    if trailing_slash {
        out.push('/');
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
