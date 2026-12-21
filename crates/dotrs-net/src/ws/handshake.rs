use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use dotrs_async::CancellationToken;
use dotrs_core::System::IO::{AsyncWrite, Write};

use crate::dns::Dns;
use crate::http::client::HttpProxy;
use crate::http::http1::{Http1Options, read_response_head, read_response_head_async};
use crate::http::{
    HttpError, HttpHeaders, HttpMethod, HttpResponseHead, HttpResult, HttpStatusCode,
};
use crate::uri::Uri;

use super::client::ClientWebSocketOptions;
use super::transport::{
    CancellableWsTransport, WsTransport, compute_deadline_micros, connect_tcp_sync,
    connect_tcp_with_token_async, lookup_host_with_token_async, map_connect_io_err,
    remaining_timeout,
};
#[cfg(feature = "tls")]
use super::transport::{upgrade_to_tls_async, upgrade_to_tls_sync};
use super::{generate_websocket_key, verify_websocket_accept};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WsProxySelection {
    Disabled,
    Explicit,
    FromEnv,
}

pub(super) struct EstablishedWs {
    pub(super) transport: WsTransport,
    pub(super) initial_read_buf: Vec<u8>,
    pub(super) subprotocol: Option<String>,
    pub(super) response_headers: HttpHeaders,
}

struct ParsedWsTarget {
    uri: Uri,
    #[cfg(feature = "tls")]
    is_wss: bool,
    port: u16,
    proxy: Option<HttpProxy>,
}

impl ParsedWsTarget {
    fn connect_endpoint(&self) -> (&str, u16) {
        match &self.proxy {
            Some(p) => (p.uri().host(), p.uri().port_or_default().unwrap_or(80)),
            None => (self.uri.host(), self.port),
        }
    }

    fn build_connect_wire(&self, headers: &HttpHeaders, proxy: &HttpProxy) -> HttpResult<Vec<u8>> {
        let authority = format_host_port(self.uri.host(), self.port);
        let mut wire = String::with_capacity(128);
        let _ = write!(
            wire,
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
        );
        if let Some(explicit_auth) = headers.get("Proxy-Authorization") {
            let _ = write!(wire, "Proxy-Authorization: {explicit_auth}\r\n");
        } else if let Some(auth) = proxy_basic_auth_from_uri(proxy.uri())? {
            let _ = write!(wire, "Proxy-Authorization: {auth}\r\n");
        }
        wire.push_str("\r\n");
        Ok(wire.into_bytes())
    }

    fn build_upgrade_wire(
        &self,
        options: &ClientWebSocketOptions,
        key: &str,
    ) -> HttpResult<Vec<u8>> {
        let mut wire = String::with_capacity(512);
        let _ = write!(
            wire,
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n",
            self.uri.path_and_query(),
            self.uri.host_header(),
            key
        );
        if !options.subprotocols.is_empty() {
            wire.push_str("Sec-WebSocket-Protocol: ");
            for (idx, proto) in options.subprotocols.iter().enumerate() {
                if idx > 0 {
                    wire.push_str(", ");
                }
                wire.push_str(proto);
            }
            wire.push_str("\r\n");
        }
        let skip_proxy_auth = self.proxy.is_some();
        for (name, val) in options.headers.iter() {
            if skip_proxy_auth && name.eq_ignore_ascii_case("Proxy-Authorization") {
                continue;
            }
            let _ = write!(wire, "{name}: {val}\r\n");
        }
        wire.push_str("\r\n");
        Ok(wire.into_bytes())
    }
}

pub(super) fn establish_sync(
    uri: &str,
    options: &ClientWebSocketOptions,
) -> HttpResult<EstablishedWs> {
    let target = parse_ws_target(uri, options)?;
    let deadline_micros = compute_deadline_micros(options.connect_timeout)?;
    let (connect_host, connect_port) = target.connect_endpoint();
    let addrs = Dns::lookup_host(connect_host, connect_port)?;
    let tcp = connect_tcp_sync(&addrs, options.connect_timeout, deadline_micros)?;
    let _ = tcp.set_nodelay(true);
    let rw_timeout = remaining_timeout(deadline_micros)?;
    tcp.set_read_timeout(rw_timeout)?;
    tcp.set_write_timeout(rw_timeout)?;

    let mut transport = WsTransport::Plain(tcp);
    if let Some(proxy) = &target.proxy {
        let connect_wire = target.build_connect_wire(&options.headers, proxy)?;
        transport.write_all(&connect_wire)?;
        transport.flush()?;
        let mut connect_buf = Vec::new();
        let connect_head = read_response_head(
            &mut transport,
            &mut connect_buf,
            HttpMethod::Connect,
            &Http1Options::new(),
        )?;
        validate_connect_response(&connect_head, &connect_buf)?;
    }

    #[cfg(feature = "tls")]
    if target.is_wss {
        transport = upgrade_to_tls_sync(
            transport,
            target.uri.host(),
            deadline_micros,
            &options.tls_config,
        )?;
    }

    let key = generate_websocket_key()?;
    let upgrade_wire = target.build_upgrade_wire(options, &key)?;
    transport.write_all(&upgrade_wire)?;
    transport.flush()?;

    let mut read_buf = Vec::new();
    let resp_head = read_response_head(
        &mut transport,
        &mut read_buf,
        HttpMethod::Get,
        &Http1Options::new(),
    )?;
    let negotiated = validate_upgrade_response(&resp_head, &key, &options.subprotocols)?;
    let _ = transport.set_rw_timeout(None);

    Ok(EstablishedWs {
        transport,
        initial_read_buf: read_buf,
        subprotocol: negotiated,
        response_headers: resp_head.headers,
    })
}

pub(super) async fn establish_with_token_async(
    uri: &str,
    options: &ClientWebSocketOptions,
    token: &CancellationToken,
) -> HttpResult<EstablishedWs> {
    if token.is_cancellation_requested() {
        return Err(HttpError::canceled());
    }
    let target = parse_ws_target(uri, options)?;
    let deadline_micros = compute_deadline_micros(options.connect_timeout)?;
    let (connect_host, connect_port) = target.connect_endpoint();
    let addrs = lookup_host_with_token_async(connect_host, connect_port, token).await?;
    let tcp = connect_tcp_with_token_async(&addrs, options.connect_timeout, deadline_micros, token)
        .await?;
    let _ = tcp.set_nodelay(true);
    let rw_timeout = remaining_timeout(deadline_micros)?;
    tcp.set_read_timeout(rw_timeout)?;
    tcp.set_write_timeout(rw_timeout)?;

    let mut transport = WsTransport::Plain(tcp);
    if let Some(proxy) = &target.proxy {
        let connect_wire = target.build_connect_wire(&options.headers, proxy)?;
        let mut cancellable = CancellableWsTransport {
            transport: &mut transport,
            token,
        };
        cancellable
            .write_all_async(&connect_wire)
            .await
            .map_err(|e| map_connect_io_err(e, token))?;
        cancellable
            .flush_async()
            .await
            .map_err(|e| map_connect_io_err(e, token))?;
        let mut connect_buf = Vec::new();
        let connect_head = read_response_head_async(
            &mut cancellable,
            &mut connect_buf,
            HttpMethod::Connect,
            &Http1Options::new(),
        )
        .await
        .map_err(|e| map_connect_http_err(e, token))?;
        validate_connect_response(&connect_head, &connect_buf)?;
    }

    #[cfg(feature = "tls")]
    if target.is_wss {
        transport = upgrade_to_tls_async(
            transport,
            target.uri.host(),
            deadline_micros,
            &options.tls_config,
            token,
        )
        .await?;
    }

    let key = generate_websocket_key()?;
    let upgrade_wire = target.build_upgrade_wire(options, &key)?;
    let mut read_buf = Vec::new();
    let resp_head = {
        let mut cancellable = CancellableWsTransport {
            transport: &mut transport,
            token,
        };
        cancellable
            .write_all_async(&upgrade_wire)
            .await
            .map_err(|e| map_connect_io_err(e, token))?;
        cancellable
            .flush_async()
            .await
            .map_err(|e| map_connect_io_err(e, token))?;
        read_response_head_async(
            &mut cancellable,
            &mut read_buf,
            HttpMethod::Get,
            &Http1Options::new(),
        )
        .await
        .map_err(|e| map_connect_http_err(e, token))?
    };
    let negotiated = validate_upgrade_response(&resp_head, &key, &options.subprotocols)?;
    let _ = transport.set_rw_timeout(None);

    Ok(EstablishedWs {
        transport,
        initial_read_buf: read_buf,
        subprotocol: negotiated,
        response_headers: resp_head.headers,
    })
}

pub(super) fn is_reserved_ws_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("Host")
        || name.eq_ignore_ascii_case("Upgrade")
        || name.eq_ignore_ascii_case("Connection")
        || name.eq_ignore_ascii_case("Sec-WebSocket-Key")
        || name.eq_ignore_ascii_case("Sec-WebSocket-Version")
        || name.eq_ignore_ascii_case("Sec-WebSocket-Protocol")
}

pub(super) fn validate_subprotocol_token(protocol: &str) -> HttpResult<()> {
    if protocol.is_empty() {
        return Err(HttpError::InvalidHeader(
            "Sec-WebSocket-Protocol に空文字は指定できません",
        ));
    }
    let valid = protocol.as_bytes().iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    });
    if valid {
        Ok(())
    } else {
        Err(HttpError::InvalidHeader(
            "Sec-WebSocket-Protocol のトークン形式が不正です",
        ))
    }
}

fn parse_ws_target(uri: &str, options: &ClientWebSocketOptions) -> HttpResult<ParsedWsTarget> {
    let parsed = Uri::parse(uri)?;
    let is_wss = if parsed.is_ws() {
        false
    } else if parsed.is_wss() {
        true
    } else {
        return Err(HttpError::UnsupportedScheme);
    };
    #[cfg(not(feature = "tls"))]
    if is_wss {
        return Err(HttpError::UnsupportedScheme);
    }
    let port = parsed
        .port_or_default()
        .unwrap_or(if is_wss { 443 } else { 80 });
    let proxy = resolve_ws_proxy(&parsed, is_wss, options)?;
    Ok(ParsedWsTarget {
        uri: parsed,
        #[cfg(feature = "tls")]
        is_wss,
        port,
        proxy,
    })
}

fn resolve_ws_proxy(
    parsed: &Uri,
    is_wss: bool,
    options: &ClientWebSocketOptions,
) -> HttpResult<Option<HttpProxy>> {
    match options.proxy_selection {
        WsProxySelection::Disabled => Ok(None),
        WsProxySelection::Explicit => match &options.proxy {
            Some(p) if !p.should_bypass(parsed) => Ok(Some(p.clone())),
            _ => Ok(None),
        },
        WsProxySelection::FromEnv => {
            let equiv_str = if is_wss {
                let tail = parsed.as_str().strip_prefix("wss://").unwrap_or("");
                format!("https://{tail}")
            } else {
                let tail = parsed.as_str().strip_prefix("ws://").unwrap_or("");
                format!("http://{tail}")
            };
            let equiv_uri = Uri::parse(&equiv_str)?;
            HttpProxy::resolve_from_env(&equiv_uri)
        }
    }
}

fn proxy_basic_auth_from_uri(proxy_uri: &Uri) -> HttpResult<Option<String>> {
    let Some(raw_ui) = proxy_uri.user_info() else {
        return Ok(None);
    };
    if raw_ui.is_empty() {
        return Ok(None);
    }
    let (raw_user, raw_pass) = match raw_ui.split_once(':') {
        Some((u, p)) => (u, p),
        None => (raw_ui, ""),
    };
    let user = Uri::decode_component(raw_user)?;
    let pass = Uri::decode_component(raw_pass)?;
    let mut tmp = HttpHeaders::with_capacity(1);
    tmp.set_proxy_basic_auth(&user, &pass)?;
    Ok(tmp.get("Proxy-Authorization").map(String::from))
}

fn validate_connect_response(head: &HttpResponseHead, read_buf: &[u8]) -> HttpResult<()> {
    if !head.status_code.is_success() {
        return Err(HttpError::StatusCode {
            status: head.status_code,
            reason: head.reason_phrase.clone(),
        });
    }
    if !read_buf.is_empty() {
        return Err(HttpError::InvalidProtocol(
            "CONNECT トンネル応答後に不正な先行バイトが含まれています",
        ));
    }
    Ok(())
}

fn validate_upgrade_response(
    head: &HttpResponseHead,
    key: &str,
    requested_subprotocols: &[String],
) -> HttpResult<Option<String>> {
    if head.status_code != HttpStatusCode::SWITCHING_PROTOCOLS {
        return Err(HttpError::StatusCode {
            status: head.status_code,
            reason: head.reason_phrase.clone(),
        });
    }

    let mut upgrade_ok = false;
    for raw in head.headers.get_all("Upgrade") {
        for token in raw.split(',') {
            let trimmed = token.trim_matches(|c| c == ' ' || c == '\t');
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.eq_ignore_ascii_case("websocket") {
                upgrade_ok = true;
            } else {
                return Err(HttpError::InvalidProtocol(
                    "Upgrade ヘッダーに websocket 以外の値が含まれています",
                ));
            }
        }
    }
    if !upgrade_ok {
        return Err(HttpError::InvalidProtocol(
            "101 応答に Upgrade: websocket ヘッダーがありません",
        ));
    }

    let has_connection_upgrade = head.headers.get_all("Connection").any(|raw| {
        raw.split(',').any(|tok| {
            tok.trim_matches(|c| c == ' ' || c == '\t')
                .eq_ignore_ascii_case("upgrade")
        })
    });
    if !has_connection_upgrade {
        return Err(HttpError::InvalidProtocol(
            "101 応答に Connection: Upgrade ヘッダーがありません",
        ));
    }

    let mut accept_iter = head.headers.get_all("Sec-WebSocket-Accept");
    let Some(accept_val) = accept_iter.next() else {
        return Err(HttpError::InvalidProtocol(
            "101 応答に Sec-WebSocket-Accept ヘッダーがありません",
        ));
    };
    if accept_iter.next().is_some() || !verify_websocket_accept(key, accept_val) {
        return Err(HttpError::InvalidProtocol(
            "Sec-WebSocket-Accept の検証に失敗しました",
        ));
    }

    if head
        .headers
        .get_all("Sec-WebSocket-Extensions")
        .any(|v| !v.trim().is_empty())
    {
        return Err(HttpError::InvalidProtocol(
            "未要求の Sec-WebSocket-Extensions が応答に含まれています",
        ));
    }

    let mut proto_iter = head.headers.get_all("Sec-WebSocket-Protocol");
    let Some(raw_proto) = proto_iter.next() else {
        return Ok(None);
    };
    if proto_iter.next().is_some() {
        return Err(HttpError::InvalidProtocol(
            "Sec-WebSocket-Protocol ヘッダーが複数含まれています",
        ));
    }
    let trimmed = raw_proto.trim_matches(|c| c == ' ' || c == '\t');
    if validate_subprotocol_token(trimmed).is_err()
        || !requested_subprotocols.iter().any(|req| req == trimmed)
    {
        return Err(HttpError::InvalidProtocol(
            "サーバーから要求外の Sec-WebSocket-Protocol が返却されました",
        ));
    }
    Ok(Some(String::from(trimmed)))
}

fn format_host_port(host: &str, port: u16) -> String {
    let clean = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

fn map_connect_http_err(err: HttpError, token: &CancellationToken) -> HttpError {
    if err.is_canceled() || token.is_cancellation_requested() {
        HttpError::canceled()
    } else {
        err
    }
}
