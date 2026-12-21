#[cfg(feature = "tls")]
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
#[cfg(feature = "tls")]
use core::fmt::Write as _;
use core::net::IpAddr;
use dotrs_async::CancellationToken;
use dotrs_core::System::Environment;
use dotrs_core::System::IO::Hashing::XxHash64;
#[cfg(feature = "tls")]
use dotrs_core::System::IO::{AsyncWrite, Write};

use super::builder::ClientInner;
#[cfg(feature = "tls")]
use super::pool::CancellableHttpStream;
#[cfg(feature = "tls")]
use super::pool::run_tls_cancellable;
use super::pool::{
    ActiveConnection, HttpStream, PoolKey, connect_tcp_sync, connect_tcp_with_token_async,
    lookup_host_with_token_async, remaining_timeout,
};
use crate::dns::Dns;
#[cfg(feature = "tls")]
use crate::http::headers::validate_header_value;
#[cfg(feature = "tls")]
use crate::http::http1::{read_response_head, read_response_head_async};
use crate::http::{HttpError, HttpHeaders, HttpResult};
#[cfg(feature = "tls")]
use crate::http::{HttpMethod, HttpResponseHead};
use crate::ip_network::IPNetwork;
#[cfg(feature = "tls")]
use crate::tls::TlsStream;
use crate::uri::Uri;

#[derive(Clone, Debug, PartialEq, Eq)]
enum NoProxyRule {
    Wildcard,
    Cidr(IPNetwork),
    Ip { addr: IpAddr, port: Option<u16> },
    Domain { domain: String, port: Option<u16> },
}

impl NoProxyRule {
    fn parse(raw: &str) -> Option<Self> {
        let token = raw.trim();
        if token.is_empty() {
            return None;
        }
        if token == "*" {
            return Some(Self::Wildcard);
        }

        if let Some((addr_part, prefix_part)) = token.split_once('/') {
            let clean_addr = strip_ipv6_brackets(addr_part.trim());
            let addr = clean_addr.parse::<IpAddr>().ok()?;
            let trimmed_prefix = prefix_part.trim();
            if trimmed_prefix.is_empty() || !trimmed_prefix.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let prefix_len = trimmed_prefix.parse::<u8>().ok()?;
            return IPNetwork::create(addr, prefix_len).ok().map(Self::Cidr);
        }

        if let Ok(addr) = token.parse::<IpAddr>() {
            return Some(Self::Ip { addr, port: None });
        }

        if let Some(after_open) = token.strip_prefix('[') {
            let (inner, after_bracket) = after_open.split_once(']')?;
            let addr = inner.parse::<IpAddr>().ok()?;
            let port = if after_bracket.is_empty() {
                None
            } else if let Some(port_str) = after_bracket.strip_prefix(':') {
                if port_str.is_empty() {
                    return None;
                }
                Some(port_str.parse::<u16>().ok()?)
            } else {
                return None;
            };
            return Some(Self::Ip { addr, port });
        }

        let (host_part, port) = match token.split_once(':') {
            Some((h, p_str)) => {
                if p_str.contains(':') || p_str.is_empty() {
                    return None;
                }
                let p = p_str.parse::<u16>().ok()?;
                (h, Some(p))
            }
            None => (token, None),
        };

        if let Ok(addr) = host_part.parse::<IpAddr>() {
            return Some(Self::Ip { addr, port });
        }

        let clean_domain = host_part.strip_prefix('.').unwrap_or(host_part);
        if clean_domain.is_empty()
            || clean_domain.contains('*')
            || clean_domain.contains('[')
            || clean_domain.contains(']')
            || clean_domain.contains(':')
            || clean_domain.bytes().any(|b| b <= 0x20 || b == 0x7F)
        {
            return None;
        }

        Some(Self::Domain {
            domain: String::from(clean_domain),
            port,
        })
    }

    fn matches(
        &self,
        target_host: &str,
        target_ip: Option<IpAddr>,
        target_port: Option<u16>,
    ) -> bool {
        match self {
            Self::Wildcard => true,
            Self::Cidr(net) => target_ip.is_some_and(|ip| net.contains(ip)),
            Self::Ip { addr, port } => {
                port.is_none_or(|p| target_port == Some(p)) && target_ip == Some(*addr)
            }
            Self::Domain { domain, port } => {
                if let Some(p) = port
                    && target_port != Some(*p)
                {
                    return false;
                }
                if target_host.eq_ignore_ascii_case(domain) {
                    return true;
                }
                if target_host.len() > domain.len() {
                    let prefix_len = target_host.len() - domain.len();
                    let has_dot_boundary =
                        target_host.as_bytes().get(prefix_len.saturating_sub(1)) == Some(&b'.');
                    let suffix_matches = target_host
                        .get(prefix_len..)
                        .is_some_and(|s| s.eq_ignore_ascii_case(domain));
                    has_dot_boundary && suffix_matches
                } else {
                    false
                }
            }
        }
    }
}

/// HTTP / HTTPS 通信で使用するプロキシ設定（HTTP 中継および HTTPS CONNECT トンネリング対応）
#[derive(Clone, PartialEq, Eq)]
pub struct HttpProxy {
    uri: Uri,
    basic_auth: Option<String>,
    no_proxy_rules: Vec<NoProxyRule>,
}

impl fmt::Debug for HttpProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let masked_uri = if self.uri.user_info().is_some() {
            format!(
                "{}://<REDACTED>@{}{}",
                self.uri.scheme(),
                self.uri.host_header(),
                self.uri.path_and_query()
            )
        } else {
            String::from(self.uri.as_str())
        };
        f.debug_struct("HttpProxy")
            .field("uri", &masked_uri)
            .field(
                "basic_auth",
                &self.basic_auth.as_ref().map(|_| "<REDACTED>"),
            )
            .field("no_proxy_rules_count", &self.no_proxy_rules.len())
            .finish()
    }
}

impl HttpProxy {
    /// プロキシ URI（例: `"http://proxy.local:8080"`, `"http://user:pass@127.0.0.1:8888"`）を解析します。
    pub fn parse(proxy_uri: &str) -> HttpResult<Self> {
        Self::from_uri(Uri::parse(proxy_uri)?)
    }

    /// 解析済み `Uri` からプロキシ設定を生成します（`http://` スキームのみ対応）。
    pub fn from_uri(uri: Uri) -> HttpResult<Self> {
        if !uri.is_http() {
            return Err(HttpError::UnsupportedScheme);
        }

        let basic_auth = match uri.user_info() {
            Some(raw_ui) if !raw_ui.is_empty() => {
                let (raw_user, raw_pass) = match raw_ui.split_once(':') {
                    Some((u, p)) => (u, p),
                    None => (raw_ui, ""),
                };
                let user = Uri::decode_component(raw_user)?;
                let pass = Uri::decode_component(raw_pass)?;
                Some(encode_proxy_basic_auth(&user, &pass)?)
            }
            _ => None,
        };

        Ok(Self {
            uri,
            basic_auth,
            no_proxy_rules: Vec::new(),
        })
    }

    /// プロキシ認証（`Proxy-Authorization: Basic ...`）を設定します。
    pub fn with_basic_auth(mut self, username: &str, password: &str) -> HttpResult<Self> {
        self.basic_auth = Some(encode_proxy_basic_auth(username, password)?);
        Ok(self)
    }

    /// プロキシを経由しないホスト／CIDR ルール一覧を設定します。
    pub fn with_no_proxy(mut self, rules: &[&str]) -> Self {
        for &rule in rules {
            self.add_no_proxy_rule(rule);
        }
        self
    }

    /// プロキシを経由しないホスト／CIDR ルール（カンマ区切り可）を追加します。
    pub fn add_no_proxy_rule(&mut self, rule: &str) {
        append_no_proxy_rules(&mut self.no_proxy_rules, rule);
    }

    /// プロキシ接続先 URI を返します。
    pub const fn uri(&self) -> &Uri {
        &self.uri
    }

    /// ターゲット URI に対してプロキシをバイパスすべきかを判定します。
    pub fn should_bypass(&self, target: &Uri) -> bool {
        matches_no_proxy_rules(&self.no_proxy_rules, target)
    }

    /// プロセス環境変数（`HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY` および小文字版）から対象 URI 向けプロキシを解決します。
    pub fn resolve_from_env(target: &Uri) -> HttpResult<Option<Self>> {
        Self::resolve_from_env_with(target, Environment::get_var)
    }

    /// 任意の環境変数取得関数を用いて対象 URI 向けプロキシを解決します（テスト・決定論的解決用）。
    pub fn resolve_from_env_with<F>(target: &Uri, get_var: F) -> HttpResult<Option<Self>>
    where
        F: Fn(&str) -> Option<String>,
    {
        if !target.is_http() && !target.is_https() {
            return Err(HttpError::UnsupportedScheme);
        }

        let mut no_proxy_rules = Vec::new();
        if let Some(no_proxy_val) = get_non_empty_var(&get_var, "NO_PROXY")
            .or_else(|| get_non_empty_var(&get_var, "no_proxy"))
        {
            append_no_proxy_rules(&mut no_proxy_rules, &no_proxy_val);
        }

        if matches_no_proxy_rules(&no_proxy_rules, target) {
            return Ok(None);
        }

        let proxy_val = if target.is_https() {
            get_non_empty_var(&get_var, "HTTPS_PROXY")
                .or_else(|| get_non_empty_var(&get_var, "https_proxy"))
                .or_else(|| get_non_empty_var(&get_var, "ALL_PROXY"))
                .or_else(|| get_non_empty_var(&get_var, "all_proxy"))
        } else {
            get_non_empty_var(&get_var, "HTTP_PROXY")
                .or_else(|| get_non_empty_var(&get_var, "http_proxy"))
                .or_else(|| get_non_empty_var(&get_var, "ALL_PROXY"))
                .or_else(|| get_non_empty_var(&get_var, "all_proxy"))
        };

        let Some(raw_proxy) = proxy_val else {
            return Ok(None);
        };

        let mut proxy = Self::parse(raw_proxy.trim())?;
        proxy.no_proxy_rules = no_proxy_rules;
        Ok(Some(proxy))
    }

    pub(super) fn basic_auth(&self) -> Option<&str> {
        self.basic_auth.as_deref()
    }

    pub(super) fn authority_key(&self) -> String {
        let port = self.uri.port_or_default().unwrap_or(80);
        format_host_port(self.uri.host(), port)
    }

    pub(super) fn auth_tag(&self) -> Option<u64> {
        self.basic_auth
            .as_deref()
            .map(|auth| XxHash64::hash_to_u64(auth.as_bytes()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProxySelection {
    Disabled,
    Explicit,
    FromEnv,
}

#[derive(Clone, Debug)]
pub(super) enum ProxyMode {
    Disabled,
    Explicit(HttpProxy),
    FromEnv,
}

pub(super) enum OpenOutcome {
    Connected(ActiveConnection),
    #[cfg(feature = "tls")]
    ProxyRejected {
        head: HttpResponseHead,
        conn: ActiveConnection,
    },
}

impl ClientInner {
    pub(super) fn resolve_proxy_for(&self, target: &Uri) -> HttpResult<Option<HttpProxy>> {
        match &self.proxy_mode {
            ProxyMode::Disabled => Ok(None),
            ProxyMode::Explicit(proxy) => {
                if proxy.should_bypass(target) {
                    Ok(None)
                } else {
                    Ok(Some(proxy.clone()))
                }
            }
            ProxyMode::FromEnv => HttpProxy::resolve_from_env(target),
        }
    }

    pub(super) fn open_routed_connection_sync(
        &self,
        key: &PoolKey,
        proxy: Option<&HttpProxy>,
        request_headers: &HttpHeaders,
        deadline_micros: Option<u64>,
    ) -> HttpResult<OpenOutcome> {
        #[cfg(not(feature = "tls"))]
        {
            let _ = request_headers;
            if key.is_https {
                return Err(HttpError::UnsupportedScheme);
            }
        }

        let _ = remaining_timeout(deadline_micros)?;
        let (connect_host, connect_port) = match proxy {
            Some(p) => (p.uri().host(), p.uri().port_or_default().unwrap_or(80)),
            None => (key.host.as_str(), key.port),
        };
        let addrs = Dns::lookup_host(connect_host, connect_port)?;
        let tcp = connect_tcp_sync(&addrs, self.connect_timeout, deadline_micros)?;
        let _ = tcp.set_nodelay(true);

        let rw_timeout = remaining_timeout(deadline_micros)?;
        tcp.set_read_timeout(rw_timeout)?;
        tcp.set_write_timeout(rw_timeout)?;

        #[cfg(feature = "tls")]
        if key.is_https {
            return match proxy {
                None => {
                    let tls = TlsStream::connect_with_config(tcp, &key.host, &self.tls_config)?;
                    Ok(OpenOutcome::Connected(ActiveConnection {
                        stream: HttpStream::Tls(Box::new(tls)),
                        read_buf: Vec::new(),
                        created_at_micros: dotrs_pal::now_micros(),
                    }))
                }
                Some(p) => {
                    let authority = format_host_port(&key.host, key.port);
                    let auth_val = request_headers
                        .get("Proxy-Authorization")
                        .or_else(|| p.basic_auth());
                    let wire = build_connect_request_wire(&authority, auth_val)?;
                    let mut plain = HttpStream::Plain(tcp);
                    plain.write_all(&wire)?;
                    plain.flush()?;

                    let mut read_buf = Vec::new();
                    let mut head = read_response_head(
                        &mut plain,
                        &mut read_buf,
                        HttpMethod::Connect,
                        &self.http1_options,
                    )?;
                    if !head.status_code.is_success() {
                        head.keep_alive = false;
                        return Ok(OpenOutcome::ProxyRejected {
                            head,
                            conn: ActiveConnection {
                                stream: plain,
                                read_buf,
                                created_at_micros: dotrs_pal::now_micros(),
                            },
                        });
                    }
                    if !read_buf.is_empty() {
                        return Err(HttpError::InvalidProtocol(
                            "CONNECT トンネル応答後に不正な先行バイトが含まれています",
                        ));
                    }
                    let HttpStream::Plain(tunneled_tcp) = plain else {
                        return Err(HttpError::InvalidProtocol(
                            "CONNECT トンネルのストリーム状態が不正です",
                        ));
                    };
                    let tls_timeout = remaining_timeout(deadline_micros)?;
                    tunneled_tcp.set_read_timeout(tls_timeout)?;
                    tunneled_tcp.set_write_timeout(tls_timeout)?;
                    let tls =
                        TlsStream::connect_with_config(tunneled_tcp, &key.host, &self.tls_config)?;
                    Ok(OpenOutcome::Connected(ActiveConnection {
                        stream: HttpStream::Tls(Box::new(tls)),
                        read_buf: Vec::new(),
                        created_at_micros: dotrs_pal::now_micros(),
                    }))
                }
            };
        }

        Ok(OpenOutcome::Connected(ActiveConnection {
            stream: HttpStream::Plain(tcp),
            read_buf: Vec::new(),
            created_at_micros: dotrs_pal::now_micros(),
        }))
    }

    pub(super) async fn open_routed_connection_with_token_async(
        &self,
        key: &PoolKey,
        proxy: Option<&HttpProxy>,
        request_headers: &HttpHeaders,
        deadline_micros: Option<u64>,
        token: &CancellationToken,
    ) -> HttpResult<OpenOutcome> {
        if token.is_cancellation_requested() {
            return Err(HttpError::canceled());
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = request_headers;
            if key.is_https {
                return Err(HttpError::UnsupportedScheme);
            }
        }

        let _ = remaining_timeout(deadline_micros)?;
        let (connect_host, connect_port) = match proxy {
            Some(p) => (p.uri().host(), p.uri().port_or_default().unwrap_or(80)),
            None => (key.host.as_str(), key.port),
        };
        let addrs = lookup_host_with_token_async(connect_host, connect_port, token).await?;
        let tcp =
            connect_tcp_with_token_async(&addrs, self.connect_timeout, deadline_micros, token)
                .await?;
        let _ = tcp.set_nodelay(true);

        let rw_timeout = remaining_timeout(deadline_micros)?;
        tcp.set_read_timeout(rw_timeout)?;
        tcp.set_write_timeout(rw_timeout)?;

        #[cfg(feature = "tls")]
        if key.is_https {
            return match proxy {
                None => {
                    let tcp_abort = if token.can_be_canceled() {
                        tcp.try_clone().ok()
                    } else {
                        None
                    };
                    let hs_fut =
                        TlsStream::connect_with_config_async(tcp, &key.host, &self.tls_config);
                    let tls = if token.can_be_canceled() {
                        run_tls_cancellable(tcp_abort, hs_fut, token).await?
                    } else {
                        hs_fut.await?
                    };
                    Ok(OpenOutcome::Connected(ActiveConnection {
                        stream: HttpStream::Tls(Box::new(tls)),
                        read_buf: Vec::new(),
                        created_at_micros: dotrs_pal::now_micros(),
                    }))
                }
                Some(p) => {
                    let authority = format_host_port(&key.host, key.port);
                    let auth_val = request_headers
                        .get("Proxy-Authorization")
                        .or_else(|| p.basic_auth());
                    let wire = build_connect_request_wire(&authority, auth_val)?;
                    let mut plain = HttpStream::Plain(tcp);
                    let mut read_buf = Vec::new();
                    let mut wrapped = CancellableHttpStream {
                        stream: &mut plain,
                        token,
                    };
                    wrapped.write_all_async(&wire).await?;
                    wrapped.flush_async().await?;

                    let mut head = read_response_head_async(
                        &mut wrapped,
                        &mut read_buf,
                        HttpMethod::Connect,
                        &self.http1_options,
                    )
                    .await?;
                    if !head.status_code.is_success() {
                        head.keep_alive = false;
                        return Ok(OpenOutcome::ProxyRejected {
                            head,
                            conn: ActiveConnection {
                                stream: plain,
                                read_buf,
                                created_at_micros: dotrs_pal::now_micros(),
                            },
                        });
                    }
                    if !read_buf.is_empty() {
                        return Err(HttpError::InvalidProtocol(
                            "CONNECT トンネル応答後に不正な先行バイトが含まれています",
                        ));
                    }
                    let HttpStream::Plain(tunneled_tcp) = plain else {
                        return Err(HttpError::InvalidProtocol(
                            "CONNECT トンネルのストリーム状態が不正です",
                        ));
                    };
                    let tls_timeout = remaining_timeout(deadline_micros)?;
                    tunneled_tcp.set_read_timeout(tls_timeout)?;
                    tunneled_tcp.set_write_timeout(tls_timeout)?;
                    let tcp_abort = if token.can_be_canceled() {
                        tunneled_tcp.try_clone().ok()
                    } else {
                        None
                    };
                    let hs_fut = TlsStream::connect_with_config_async(
                        tunneled_tcp,
                        &key.host,
                        &self.tls_config,
                    );
                    let tls = if token.can_be_canceled() {
                        run_tls_cancellable(tcp_abort, hs_fut, token).await?
                    } else {
                        hs_fut.await?
                    };
                    Ok(OpenOutcome::Connected(ActiveConnection {
                        stream: HttpStream::Tls(Box::new(tls)),
                        read_buf: Vec::new(),
                        created_at_micros: dotrs_pal::now_micros(),
                    }))
                }
            };
        }

        Ok(OpenOutcome::Connected(ActiveConnection {
            stream: HttpStream::Plain(tcp),
            read_buf: Vec::new(),
            created_at_micros: dotrs_pal::now_micros(),
        }))
    }
}

pub(super) fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

pub(super) fn format_host_port(host: &str, port: u16) -> String {
    let clean = strip_ipv6_brackets(host);
    if clean.contains(':') {
        format!("[{}]:{}", clean, port)
    } else {
        format!("{}:{}", clean, port)
    }
}

fn encode_proxy_basic_auth(username: &str, password: &str) -> HttpResult<String> {
    let mut tmp = HttpHeaders::with_capacity(1);
    tmp.set_proxy_basic_auth(username, password)?;
    tmp.get("Proxy-Authorization")
        .map(String::from)
        .ok_or(HttpError::InvalidHeader(
            "Proxy-Authorization ヘッダー値の生成に失敗しました",
        ))
}

fn append_no_proxy_rules(out: &mut Vec<NoProxyRule>, raw: &str) {
    for part in raw.split(',') {
        if let Some(rule) = NoProxyRule::parse(part) {
            out.push(rule);
        }
    }
}

fn matches_no_proxy_rules(rules: &[NoProxyRule], target: &Uri) -> bool {
    if rules.is_empty() {
        return false;
    }
    let target_host = strip_ipv6_brackets(target.host());
    let target_ip = target_host.parse::<IpAddr>().ok();
    let target_port = target.port_or_default();
    rules
        .iter()
        .any(|rule| rule.matches(target_host, target_ip, target_port))
}

fn get_non_empty_var<F>(get_var: &F, name: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    get_var(name).filter(|v| !v.trim().is_empty())
}

#[cfg(feature = "tls")]
fn build_connect_request_wire(authority: &str, proxy_auth: Option<&str>) -> HttpResult<Vec<u8>> {
    validate_header_value(authority)?;
    let mut wire = String::with_capacity(128);
    let _ = write!(
        wire,
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\n",
        authority, authority
    );
    if let Some(auth) = proxy_auth {
        validate_header_value(auth)?;
        wire.push_str("Proxy-Authorization: ");
        wire.push_str(auth);
        wire.push_str("\r\n");
    }
    wire.push_str("\r\n");
    Ok(wire.into_bytes())
}
