use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use dotrs_async::CancellationTokenSource;
use dotrs_core::System::IO::{Cursor, Read, Write};
use dotrs_net::System::Net::Http::{
    HttpClient, HttpContent, HttpError, HttpMethod, HttpProxy, HttpRequestMessage, HttpRetryPolicy,
    HttpStatusCode, StreamContent,
};
use dotrs_net::System::Net::Security::{
    TlsCertificate, TlsClientConfig, TlsServerConfig, TlsStream,
};
use dotrs_net::System::Net::Sockets::{Shutdown, TcpListener, TcpStream};
use dotrs_net::System::Uri;

use super::{check, read_raw_http_request_sync};

fn relay_bidirectional(mut client_tcp: TcpStream, mut target_tcp: TcpStream) {
    let (Ok(mut cli_r), Ok(mut tgt_w)) = (client_tcp.try_clone(), target_tcp.try_clone()) else {
        return;
    };
    let up = dotrs_pal::spawn_thread(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = cli_r.read(&mut buf) {
            if n == 0 || tgt_w.write_all(&buf[..n]).is_err() || tgt_w.flush().is_err() {
                break;
            }
        }
        let _ = tgt_w.shutdown(Shutdown::Write);
    });
    let mut buf = [0u8; 4096];
    while let Ok(n) = target_tcp.read(&mut buf) {
        if n == 0 || client_tcp.write_all(&buf[..n]).is_err() || client_tcp.flush().is_err() {
            break;
        }
    }
    let _ = client_tcp.shutdown(Shutdown::Write);
    if let Some(h) = up {
        let _ = h.join();
    }
}

fn write_503(tcp: &mut TcpStream, retry_after: &str, body: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 503 Service Unavailable\r\nRetry-After: {retry_after}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let _ = tcp.write_all(hdr.as_bytes());
    let _ = tcp.write_all(body);
    let _ = tcp.flush();
}

pub(super) fn run_step12_08_proxy_tests() {
    // 5. HttpProxy 解析・Debug マスク・NO_PROXY 境界判定・環境変数クロージャ解決
    let u = |s: &str| Uri::parse(s).unwrap();
    let bad_https = HttpProxy::parse("https://proxy.local:8443");
    let bad_socks = HttpProxy::parse("socks5://127.0.0.1:1080");
    let bad_colon = HttpProxy::parse("http://bad%3Auser:pw@127.0.0.1:8080");
    let bad_crlf = HttpProxy::parse("http://user:pw%0D%0AX-Evil:1@127.0.0.1:8080");
    let decoded_proxy = HttpProxy::parse("http://u%40ser:p%3Ass@127.0.0.1:8080")
        .unwrap()
        .with_no_proxy(&[
            "127.0.0.0/8",
            "::1/128",
            ".example.com",
            "exact.local:8080",
            "secure.local:443",
            "[::1]:9090",
        ]);
    let debug_text = format!("{decoded_proxy:?}");
    let debug_masked = debug_text.contains("REDACTED")
        && !debug_text.contains("p:ss")
        && !debug_text.contains("dUBzZXI6cDpzcw==");

    let bypass_ok = decoded_proxy.should_bypass(&u("http://127.0.0.99:8080/a"))
        && decoded_proxy.should_bypass(&u("http://[::1]/a"))
        && !decoded_proxy.should_bypass(&u("http://10.0.0.1/a"))
        && decoded_proxy.should_bypass(&u("http://example.com/"))
        && decoded_proxy.should_bypass(&u("http://api.example.com/"))
        && !decoded_proxy.should_bypass(&u("http://badexample.com/"))
        && decoded_proxy.should_bypass(&u("http://exact.local:8080/"))
        && !decoded_proxy.should_bypass(&u("http://exact.local/"))
        && decoded_proxy.should_bypass(&u("https://secure.local/"))
        && decoded_proxy.should_bypass(&u("http://[::1]:9090/"));
    let wildcard_proxy = HttpProxy::parse("http://127.0.0.1:8080")
        .unwrap()
        .with_no_proxy(&["*"]);

    let env_lookup = |k: &str| -> Option<String> {
        match k {
            "HTTPS_PROXY" => Some(String::from("http://127.0.0.1:8443")),
            "http_proxy" => Some(String::from("http://127.0.0.1:8080")),
            "ALL_PROXY" => Some(String::from("http://127.0.0.1:8999")),
            "NO_PROXY" => Some(String::from("example.com, 127.0.0.0/8")),
            _ => None,
        }
    };
    let env_https =
        HttpProxy::resolve_from_env_with(&u("https://service.org/"), env_lookup).unwrap();
    let env_http = HttpProxy::resolve_from_env_with(&u("http://service.org/"), env_lookup).unwrap();
    let env_bypass =
        HttpProxy::resolve_from_env_with(&u("https://api.example.com/"), env_lookup).unwrap();
    let env_bad_bypass =
        HttpProxy::resolve_from_env_with(&u("http://badexample.com/"), env_lookup).unwrap();
    let env_all = HttpProxy::resolve_from_env_with(&u("http://service.org/"), |k| {
        (k == "all_proxy").then(|| String::from("http://127.0.0.1:8999"))
    })
    .unwrap();

    check(
        matches!(bad_https, Err(HttpError::UnsupportedScheme))
            && matches!(bad_socks, Err(HttpError::UnsupportedScheme))
            && matches!(bad_colon, Err(HttpError::InvalidHeader(_)))
            && matches!(bad_crlf, Err(HttpError::InvalidHeader(_)))
            && debug_masked
            && bypass_ok
            && wildcard_proxy.should_bypass(&u("https://any.host.invalid/"))
            && env_https
                .as_ref()
                .is_some_and(|p| p.uri().port() == Some(8443))
            && env_http
                .as_ref()
                .is_some_and(|p| p.uri().port() == Some(8080))
            && env_bypass.is_none()
            && env_bad_bypass.is_some()
            && env_all
                .as_ref()
                .is_some_and(|p| p.uri().port() == Some(8999)),
        "System::Net::Http::HttpProxy (スキーム/認証デコード/マスク/NO_PROXY境界/環境変数解決)",
    );

    // 6. 平文 HTTP プロキシ中継 (absolute-form・Proxy-Authorization) ＆ CIDR バイパス＋プール分離
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let direct_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let direct_addr = direct_listener.local_addr().unwrap();

    let proxy_srv = dotrs_pal::spawn_thread(move || {
        let (mut tcp, _) = proxy_listener.accept().unwrap();
        let mut buf = Vec::new();
        for tag in ["sync_ok", "async_ok"] {
            let Some((head, _)) = read_raw_http_request_sync(&mut tcp, &mut buf) else {
                break;
            };
            let ok = head.starts_with("GET http://target.example:8080/items?x=1 HTTP/1.1\r\n")
                && head.contains("Host: target.example:8080\r\n")
                && head.contains("Proxy-Authorization: Basic dXNlcjpwQHNz\r\n");
            let resp = if ok {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    tag.len(),
                    tag
                )
            } else {
                String::from(
                    "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                )
            };
            let _ = tcp.write_all(resp.as_bytes());
            let _ = tcp.flush();
        }
    })
    .unwrap();

    let direct_srv = dotrs_pal::spawn_thread(move || {
        let (mut tcp, _) = direct_listener.accept().unwrap();
        let mut buf = Vec::new();
        let (head, _) = read_raw_http_request_sync(&mut tcp, &mut buf).unwrap();
        let ok = head.starts_with("GET /local HTTP/1.1\r\n")
            && !head.to_ascii_lowercase().contains("proxy-authorization:");
        let body = if ok {
            b"direct_ok".as_slice()
        } else {
            b"direct_bad".as_slice()
        };
        let msg = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        let _ = tcp.write_all(msg.as_bytes());
        let _ = tcp.write_all(body);
        let _ = tcp.flush();
        let _ = tcp.read(&mut [0u8; 1]);
    })
    .unwrap();

    let http_proxy = HttpProxy::parse(&format!(
        "http://user:p%40ss@127.0.0.1:{}",
        proxy_addr.port()
    ))
    .unwrap()
    .with_no_proxy(&["127.0.0.0/8"]);
    let proxy_client = HttpClient::builder().proxy(http_proxy).build();
    let sync_proxied = proxy_client
        .get_string("http://target.example:8080/items?x=1#frag")
        .unwrap();
    let async_proxied = dotrs_async::block_on(async {
        proxy_client
            .get_string_async("http://target.example:8080/items?x=1")
            .await
            .unwrap()
    });
    let direct_bypassed = proxy_client
        .get_string(&format!("http://127.0.0.1:{}/local", direct_addr.port()))
        .unwrap();
    let pooled_both = proxy_client.idle_connection_count();
    proxy_client.clear_idle_connections();
    let _ = proxy_srv.join();
    let _ = direct_srv.join();

    check(
        sync_proxied == "sync_ok"
            && async_proxied == "async_ok"
            && direct_bypassed == "direct_ok"
            && pooled_both == 2
            && proxy_client.idle_connection_count() == 0,
        "System::Net::Http::HttpProxy (平文 HTTP 中継 absolute-form・Basic認証・CIDRバイパス・プール分離)",
    );
}

pub(super) fn run_step12_08_connect_and_retry_tests() {
    // 7. HTTPS CONNECT トンネリング（E2E TLS・認証非漏洩・407非2xx・先行バイト遮断・NO_PROXYバイパス）
    let cert = TlsCertificate::create_self_signed("CN=localhost").unwrap();
    let cert_pem = cert.to_cert_pem().unwrap();
    let tls_srv_cfg = Arc::new(TlsServerConfig::from_certificate(cert));
    let tls_cli_cfg = TlsClientConfig::new()
        .add_root_certificate_pem(&cert_pem)
        .unwrap();

    let tls_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let tls_cfg_bg = Arc::clone(&tls_srv_cfg);
    let tls_srv = dotrs_pal::spawn_thread(move || {
        for _ in 0..2 {
            let Ok((tcp, _)) = tls_listener.accept() else { break };
            let Ok(mut tls) = TlsStream::accept(tcp, &tls_cfg_bg) else { continue };
            let mut buf = Vec::new();
            while let Some((head, body)) = read_raw_http_request_sync(&mut tls, &mut buf) {
                let no_leak = !head.to_ascii_lowercase().contains("proxy-authorization:");
                if head.starts_with("GET /tls-get HTTP/1.1\r\n") && no_leak {
                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\ntunnel_get!");
                } else if head.starts_with("POST /tls-post HTTP/1.1\r\n") && no_leak && body == b"hello-tls" {
                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\ntunnel_post!");
                } else if head.starts_with("GET /direct-tls HTTP/1.1\r\n") && no_leak {
                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\ndirect_tls");
                    let _ = tls.flush();
                    break;
                } else {
                    let _ = tls.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
                    let _ = tls.flush();
                    break;
                }
                let _ = tls.flush();
            }
        }
    })
    .unwrap();

    let connect_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let connect_addr = connect_listener.local_addr().unwrap();
    let connect_hits = Arc::new(AtomicUsize::new(0));
    let connect_hits_srv = Arc::clone(&connect_hits);
    let expected_auth = format!("localhost:{}", tls_addr.port());

    let connect_srv = dotrs_pal::spawn_thread(move || {
        for case_idx in 0..4 {
            let Ok((mut cli_tcp, _)) = connect_listener.accept() else { break };
            connect_hits_srv.fetch_add(1, Ordering::Relaxed);
            let mut buf = Vec::new();
            let Some((head, _)) = read_raw_http_request_sync(&mut cli_tcp, &mut buf) else { continue };
            let req_ok = head.starts_with(&format!("CONNECT {expected_auth} HTTP/1.1\r\n"))
                && head.contains(&format!("Host: {expected_auth}\r\n"))
                && head.contains("Proxy-Authorization: Basic dXNlcjpwQHNz\r\n");
            match case_idx {
                0 if req_ok => {
                    let _ = cli_tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                    let _ = cli_tcp.flush();
                    if let Ok(target_tcp) = TcpStream::connect(tls_addr) {
                        relay_bidirectional(cli_tcp, target_tcp);
                    }
                }
                1 | 2 => {
                    let _ = cli_tcp.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 9\r\n\r\nauth_req!");
                    let _ = cli_tcp.flush();
                }
                3 => {
                    let _ = cli_tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nEVIL");
                    let _ = cli_tcp.flush();
                }
                _ => {}
            }
        }
    })
    .unwrap();

    let connect_proxy = HttpProxy::parse(&format!(
        "http://user:p%40ss@127.0.0.1:{}",
        connect_addr.port()
    ))
    .unwrap();
    let tls_proxy_client = HttpClient::builder()
        .proxy(connect_proxy.clone())
        .tls_config(tls_cli_cfg.clone())
        .build();
    let get_url = format!("https://localhost:{}/tls-get", tls_addr.port());
    let post_url = format!("https://localhost:{}/tls-post", tls_addr.port());
    let tls_get_ok = tls_proxy_client.get_string(&get_url).unwrap() == "tunnel_get!";
    let tls_post_res = dotrs_async::block_on(async {
        tls_proxy_client
            .post_async(&post_url, HttpContent::text("hello-tls"))
            .await
            .unwrap()
    });
    let pooled_tunnel = tls_proxy_client.idle_connection_count();
    tls_proxy_client.clear_idle_connections();

    let reject_client = HttpClient::builder()
        .proxy(connect_proxy.clone())
        .tls_config(tls_cli_cfg.clone())
        .build();
    let res_407 = reject_client.get(&get_url).unwrap();
    let mut s407 = reject_client
        .send_streaming(HttpRequestMessage::get(&get_url).unwrap())
        .unwrap();
    let mut s407_body = String::new();
    let _ = s407.read_to_string(&mut s407_body);
    let reject_idle = reject_client.idle_connection_count();
    let inj_res = reject_client.get(&get_url);
    let hits_before_bypass = connect_hits.load(Ordering::Relaxed);

    let bypass_client = HttpClient::builder()
        .proxy(connect_proxy.with_no_proxy(&["localhost"]))
        .tls_config(tls_cli_cfg)
        .build();
    let direct_tls_res = bypass_client
        .get_string(&format!("https://localhost:{}/direct-tls", tls_addr.port()))
        .unwrap();
    let hits_after_bypass = connect_hits.load(Ordering::Relaxed);
    bypass_client.clear_idle_connections();
    let _ = connect_srv.join();
    let _ = tls_srv.join();

    check(
        tls_get_ok
            && tls_post_res.status_code() == HttpStatusCode::OK
            && tls_post_res.text().unwrap() == "tunnel_post!"
            && pooled_tunnel == 1
            && res_407.status_code() == HttpStatusCode::from_u16(407).unwrap()
            && res_407.text().unwrap() == "auth_req!"
            && s407.status_code() == HttpStatusCode::from_u16(407).unwrap()
            && s407_body == "auth_req!"
            && reject_idle == 0
            && matches!(inj_res, Err(HttpError::InvalidProtocol(_)))
            && hits_before_bypass == 4
            && hits_after_bypass == 4
            && direct_tls_res == "direct_tls",
        "System::Net::Http::HttpProxy (HTTPS CONNECT トンネル・407非2xx・先行バイト遮断・NO_PROXYバイパス)",
    );

    // 8. HttpRetryPolicy（GET 3回目成功 / ストリーミング再試行 / POST・非再生Stream非再送 / 待機中キャンセル）
    let retry_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let retry_addr = retry_listener.local_addr().unwrap();
    let counts = Arc::new([const { AtomicUsize::new(0) }; 5]);
    let counts_srv = Arc::clone(&counts);

    let retry_srv = dotrs_pal::spawn_thread(move || {
        for _ in 0..9 {
            let Ok((mut tcp, _)) = retry_listener.accept() else { break };
            let mut buf = Vec::new();
            let Some((head, _)) = read_raw_http_request_sync(&mut tcp, &mut buf) else { continue };
            if head.starts_with("GET /retry-get HTTP/1.1\r\n") {
                match counts_srv[0].fetch_add(1, Ordering::Relaxed) + 1 {
                    1 => write_503(&mut tcp, "0", b"busy"),
                    2 => write_503(&mut tcp, "Thu, 01 Jan 1970 00:00:00 GMT", b"busy"),
                    _ => {
                        let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 9\r\n\r\nretried_3");
                        let _ = tcp.flush();
                    }
                }
            } else if head.starts_with("GET /retry-stream HTTP/1.1\r\n") {
                if counts_srv[1].fetch_add(1, Ordering::Relaxed) + 1 < 3 {
                    write_503(&mut tcp, "0", b"busy");
                } else {
                    let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nstream_ok");
                    let _ = tcp.flush();
                }
            } else if head.starts_with("POST /no-retry-post HTTP/1.1\r\n") {
                counts_srv[2].fetch_add(1, Ordering::Relaxed);
                write_503(&mut tcp, "0", b"");
            } else if head.starts_with("PUT /no-retry-once-stream HTTP/1.1\r\n") {
                counts_srv[3].fetch_add(1, Ordering::Relaxed);
                write_503(&mut tcp, "0", b"");
            } else if head.starts_with("GET /retry-cancel HTTP/1.1\r\n") {
                counts_srv[4].fetch_add(1, Ordering::Relaxed);
                write_503(&mut tcp, "5", b"");
            }
        }
    })
    .unwrap();

    let retry_base = format!("http://127.0.0.1:{}", retry_addr.port());
    let retry_client = HttpClient::builder()
        .base_address(&retry_base)
        .unwrap()
        .retry_policy(HttpRetryPolicy::standard().with_initial_backoff(Duration::from_millis(5)))
        .build();

    let retried_body = retry_client.get_string("/retry-get").unwrap();
    let (stream_body, stream_idle) = dotrs_async::block_on(async {
        let mut s = retry_client
            .get_stream_async("/retry-stream")
            .await
            .unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        drop(s);
        (out, retry_client.idle_connection_count())
    });
    retry_client.clear_idle_connections();

    let post_res = retry_client
        .post("/no-retry-post", HttpContent::text("once"))
        .unwrap();
    let put_once_req = retry_client
        .new_request(HttpMethod::Put, "/no-retry-once-stream")
        .unwrap()
        .with_stream_content(StreamContent::from_sized_reader(
            Cursor::new(b"once-put".to_vec()),
            8,
        ));
    let put_once_res = retry_client.send(put_once_req).unwrap();

    let (cancel_res, cancel_elapsed_ms) = dotrs_async::block_on(async {
        let cts = CancellationTokenSource::new();
        let tok = cts.token();
        cts.cancel_after_ms(30);
        let t0 = dotrs_pal::now_micros();
        let res = retry_client
            .get_string_with_token_async("/retry-cancel", &tok)
            .await;
        (res, (dotrs_pal::now_micros() - t0) / 1_000)
    });
    let _ = retry_srv.join();

    check(
        retried_body == "retried_3"
            && counts[0].load(Ordering::Relaxed) == 3
            && stream_body == "stream_ok"
            && counts[1].load(Ordering::Relaxed) == 3
            && stream_idle == 1
            && post_res.status_code() == HttpStatusCode::SERVICE_UNAVAILABLE
            && counts[2].load(Ordering::Relaxed) == 1
            && put_once_res.status_code() == HttpStatusCode::SERVICE_UNAVAILABLE
            && counts[3].load(Ordering::Relaxed) == 1
            && cancel_res
                .as_ref()
                .err()
                .is_some_and(HttpError::is_canceled)
            && counts[4].load(Ordering::Relaxed) == 1
            && cancel_elapsed_ms < 1_000,
        "System::Net::Http::HttpRetryPolicy (503/Retry-After 3回目成功・POST/非再生Stream非再送・キャンセル即中断)",
    );
}
