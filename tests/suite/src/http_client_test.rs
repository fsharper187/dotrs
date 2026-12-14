use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use dotrs_async::CancellationTokenSource;
use dotrs_core::System::Console;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, Cursor, IoErrorKind, Read, Write};
use dotrs_net::System::Net::Http::{
    HttpClient, HttpContent, HttpError, HttpMethod, HttpProxy, HttpRequestMessage,
    HttpRetryPolicy, HttpStatusCode, StreamContent,
};
use dotrs_net::System::Net::Security::{
    TlsCertificate, TlsClientConfig, TlsServerConfig, TlsStream,
};
use dotrs_net::System::Net::Sockets::{Shutdown, TcpListener, TcpStream};
use dotrs_net::System::Uri;

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

fn parse_content_length_from_head(head: &str) -> usize {
    for line in head.split("\r\n") {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("Content-Length")
            && let Ok(n) = val.trim().parse::<usize>()
        {
            return n;
        }
    }
    0
}

fn read_raw_http_request_sync(
    stream: &mut impl Read,
    buf: &mut Vec<u8>,
) -> Option<(String, Vec<u8>)> {
    let mut temp = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut temp) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&temp[..n]),
        }
    };

    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    buf.drain(..head_end);

    let content_len = parse_content_length_from_head(&head);
    let mut body = Vec::with_capacity(content_len);
    let from_buf = buf.len().min(content_len);
    if from_buf > 0 {
        body.extend_from_slice(&buf[..from_buf]);
        buf.drain(..from_buf);
    }
    while body.len() < content_len {
        let rem = content_len - body.len();
        let to_read = rem.min(temp.len());
        match stream.read(&mut temp[..to_read]) {
            Ok(0) | Err(_) => return None,
            Ok(n) => body.extend_from_slice(&temp[..n]),
        }
    }
    Some((head, body))
}

async fn read_raw_http_request_async(
    stream: &mut impl AsyncRead,
    buf: &mut Vec<u8>,
) -> Option<(String, Vec<u8>)> {
    let mut temp = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read_async(&mut temp).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&temp[..n]),
        }
    };

    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    buf.drain(..head_end);

    let content_len = parse_content_length_from_head(&head);
    let mut body = Vec::with_capacity(content_len);
    let from_buf = buf.len().min(content_len);
    if from_buf > 0 {
        body.extend_from_slice(&buf[..from_buf]);
        buf.drain(..from_buf);
    }
    while body.len() < content_len {
        let rem = content_len - body.len();
        let to_read = rem.min(temp.len());
        match stream.read_async(&mut temp[..to_read]).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => body.extend_from_slice(&temp[..n]),
        }
    }
    Some((head, body))
}

pub fn run() {
    // 1. Keep-Alive 単一ソケット再利用・base_address・default_header・clear_idle_connections
    let ka_listener = TcpListener::bind("127.0.0.1:0").expect("ka_listener bind 失敗");
    let ka_addr = ka_listener.local_addr().expect("ka_addr 取得失敗");
    let req_counter = Arc::new(dotrs_pal::Mutex::new(0usize));
    let req_counter_srv = Arc::clone(&req_counter);

    let ka_srv = dotrs_pal::spawn_thread(move || {
        // accept は 1 回だけ実行し、同一 TCP ソケット上で 3 リクエスト連続処理する
        let (mut tcp, _) = ka_listener.accept().expect("ka accept 失敗");
        let mut srv_buf = Vec::new();
        while let Some((head, body)) = read_raw_http_request_sync(&mut tcp, &mut srv_buf) {
            let mut count = req_counter_srv.lock();
            *count += 1;
            let has_ua = head.contains("User-Agent: dotrs-test/1.0\r\n");

            if head.starts_with("GET /v1/items/42 HTTP/1.1\r\n") && has_ua {
                let _ = tcp.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 10\r\n\r\nitem_42_ok",
                );
            } else if head.starts_with("POST /v1/echo HTTP/1.1\r\n")
                && has_ua
                && body == br#"{"ok":true}"#
            {
                let _ = tcp.write_all(
                    b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"saved\":true}",
                );
            } else if head.starts_with("GET /v1/missing HTTP/1.1\r\n") && has_ua {
                let _ = tcp.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot_found",
                );
            } else {
                let _ = tcp.write_all(
                    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                );
                break;
            }
            let _ = tcp.flush();
        }
    })
    .expect("ka_srv 起動失敗");

    let base_url = format!("http://127.0.0.1:{}", ka_addr.port());
    let client = HttpClient::builder()
        .base_address(&base_url)
        .unwrap()
        .user_agent("dotrs-test/1.0")
        .unwrap()
        .build();

    let body1 = client.get_string("/v1/items/42").unwrap();
    let post_res = client
        .post("/v1/echo", HttpContent::json(r#"{"ok":true}"#))
        .unwrap();
    let status_err = client.get_string("/v1/missing").err();
    let idle_before_clear = client.idle_connection_count();
    client.clear_idle_connections();
    let idle_after_clear = client.idle_connection_count();
    let _ = ka_srv.join();

    check(
        body1 == "item_42_ok"
            && post_res.status_code() == HttpStatusCode::CREATED
            && post_res.text().unwrap() == r#"{"saved":true}"#
            && status_err.as_ref().and_then(HttpError::status_code)
                == Some(HttpStatusCode::NOT_FOUND)
            && *req_counter.lock() == 3
            && idle_before_clear == 1
            && idle_after_clear == 0,
        "System::Net::Http::HttpClient (同期 Keep-Alive 単一接続再利用・BaseAddress・アイドル接続クリア)",
    );

    // 2. サーバー側アイドル切断からの自動再接続 ＆ 別インスタンス独立プールの検証
    let stale_listener = TcpListener::bind("127.0.0.1:0").expect("stale_listener bind 失敗");
    let stale_addr = stale_listener.local_addr().expect("stale_addr 取得失敗");

    let stale_srv = dotrs_pal::spawn_thread(move || {
        // 1 本目: Keep-Alive 応答を返した直後にサーバー側からソケットを切断する
        {
            let (mut tcp1, _) = stale_listener.accept().expect("accept 1 失敗");
            let mut b1 = Vec::new();
            let _ = read_raw_http_request_sync(&mut tcp1, &mut b1);
            let _ = tcp1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst");
            let _ = tcp1.flush();
        }
        // 2 本目: client_a が自動再接続してくるソケット
        let (mut tcp2, _) = stale_listener.accept().expect("accept 2 失敗");
        let mut b2 = Vec::new();
        let _ = read_raw_http_request_sync(&mut tcp2, &mut b2);
        let _ = tcp2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond");
        let _ = tcp2.flush();

        // 3 本目: 別インスタンス client_b が新規接続してくるソケット
        let (mut tcp3, _) = stale_listener.accept().expect("accept 3 失敗");
        let mut b3 = Vec::new();
        let _ = read_raw_http_request_sync(&mut tcp3, &mut b3);
        let _ = tcp3.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nclientB");
        let _ = tcp3.flush();

        // クライアント側の drop 完了まで待機
        let _ = tcp2.read(&mut [0u8; 1]);
        let _ = tcp3.read(&mut [0u8; 1]);
    })
    .expect("stale_srv 起動失敗");

    let stale_url = format!("http://127.0.0.1:{}/check", stale_addr.port());
    let client_a = HttpClient::new();
    let first = client_a.get_string(&stale_url).unwrap();
    dotrs_pal::sleep_ms(5);
    let second = client_a.get_string(&stale_url).unwrap();

    let client_b = HttpClient::new();
    let third = client_b.get_string(&stale_url).unwrap();

    // client_a を破棄しても、別インスタンスである client_b のプール接続は維持される
    drop(client_a);
    let b_still_pooled = client_b.idle_connection_count();
    drop(client_b);
    let _ = stale_srv.join();

    check(
        first == "first" && second == "second" && third == "clientB" && b_still_pooled == 1,
        "System::Net::Http::HttpClient (アイドル切断の自動再接続・複数インスタンス独立プール)",
    );

    // 3. 302 リダイレクト追跡（POST → GET 変換・別オリジン遷移時の Authorization 除去）
    let origin_a = TcpListener::bind("127.0.0.1:0").expect("origin_a bind 失敗");
    let origin_b = TcpListener::bind("127.0.0.1:0").expect("origin_b bind 失敗");
    let addr_a = origin_a.local_addr().unwrap();
    let addr_b = origin_b.local_addr().unwrap();

    let srv_a = dotrs_pal::spawn_thread(move || {
        let (mut tcp, _) = origin_a.accept().unwrap();
        let mut buf = Vec::new();
        let (head, _) = read_raw_http_request_sync(&mut tcp, &mut buf).unwrap();
        let auth_present = head.contains("Authorization: Bearer secret-token\r\n");
        let resp = if auth_present && head.starts_with("POST /login HTTP/1.1\r\n") {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/landed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                addr_b.port()
            )
        } else {
            String::from("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        };
        let _ = tcp.write_all(resp.as_bytes());
        let _ = tcp.flush();
    })
    .unwrap();

    let srv_b = dotrs_pal::spawn_thread(move || {
        let (mut tcp, _) = origin_b.accept().unwrap();
        let mut buf = Vec::new();
        let (head, body) = read_raw_http_request_sync(&mut tcp, &mut buf).unwrap();
        let auth_stripped = !head.to_ascii_lowercase().contains("authorization:");
        if head.starts_with("GET /landed HTTP/1.1\r\n") && auth_stripped && body.is_empty() {
            let _ = tcp.write_all(
                b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 11\r\n\r\nredirect_ok",
            );
        } else {
            let _ = tcp.write_all(
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            );
        }
        let _ = tcp.flush();
    })
    .unwrap();

    let redirect_client = HttpClient::new();
    let login_url = format!("http://127.0.0.1:{}/login", addr_a.port());
    let redirect_req = redirect_client
        .new_request(HttpMethod::Post, &login_url)
        .unwrap()
        .with_header("Authorization", "Bearer secret-token")
        .unwrap()
        .with_content(HttpContent::text("credentials"));
    let redirect_res = redirect_client.send(redirect_req).unwrap();
    let _ = srv_a.join();
    let _ = srv_b.join();

    check(
        redirect_res.status_code() == HttpStatusCode::OK
            && redirect_res.text().unwrap() == "redirect_ok",
        "System::Net::Http::HttpClient (302 自動リダイレクト・POST→GET変換・別オリジン認証情報除去)",
    );

    // 4. 非同期 HTTPS + clone() による複数コネクション並列共有プール + タイムアウト検証
    let tls_srv_cfg =
        Arc::new(TlsServerConfig::self_signed("CN=localhost").expect("自己署名証明書の作成に失敗"));

    dotrs_async::block_on(async {
        let https_listener = TcpListener::bind_async("127.0.0.1:0")
            .await
            .expect("https_listener bind_async 失敗");
        let https_addr = https_listener.local_addr().unwrap();
        let srv_cfg = Arc::clone(&tls_srv_cfg);

        let server_task = dotrs_async::Task::run(move || {
            dotrs_async::block_on(async move {
                // 2 本の並列 TCP 接続を両方受け入れてから TLS ハンドシェイク・応答を返す
                let (tcp1, _) = https_listener.accept_async().await.unwrap();
                let (tcp2, _) = https_listener.accept_async().await.unwrap();

                let cfg1 = Arc::clone(&srv_cfg);
                let cfg2 = Arc::clone(&srv_cfg);

                let w1 = dotrs_async::Task::run(move || {
                    dotrs_async::block_on(async move {
                        let mut tls = TlsStream::accept_async(tcp1, &cfg1).await.unwrap();
                        let mut buf = Vec::new();
                        let _ = read_raw_http_request_async(&mut tls, &mut buf).await;
                        let _ = tls
                            .write_all_async(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nhttps_1")
                            .await;
                        let _ = tls.flush_async().await;
                        let _ = tls.read_async(&mut [0u8; 1]).await;
                    });
                });

                let w2 = dotrs_async::Task::run(move || {
                    dotrs_async::block_on(async move {
                        let mut tls = TlsStream::accept_async(tcp2, &cfg2).await.unwrap();
                        let mut buf = Vec::new();
                        let _ = read_raw_http_request_async(&mut tls, &mut buf).await;
                        let _ = tls
                            .write_all_async(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nhttps_2")
                            .await;
                        let _ = tls.flush_async().await;
                        let _ = tls.read_async(&mut [0u8; 1]).await;
                    });
                });

                w1.await;
                w2.await;
            });
        });

        let https_base = format!("https://127.0.0.1:{}", https_addr.port());
        let https_client = HttpClient::builder()
            .base_address(&https_base)
            .unwrap()
            .danger_accept_invalid_certs(true)
            .build();

        let c1 = https_client.clone();
        let c2 = https_client.clone();
        let t1 = dotrs_async::Task::run(move || {
            dotrs_async::block_on(async move { c1.get_string_async("/task1").await.unwrap() })
        });
        let t2 = dotrs_async::Task::run(move || {
            dotrs_async::block_on(async move { c2.get_string_async("/task2").await.unwrap() })
        });

        let r1 = t1.await;
        let r2 = t2.await;
        let pooled_parallel = https_client.idle_connection_count();
        https_client.clear_idle_connections();
        server_task.await;

        let both_ok = (r1 == "https_1" && r2 == "https_2") || (r1 == "https_2" && r2 == "https_1");
        check(
            both_ok && pooled_parallel == 2,
            "System::Net::Http::HttpClient (非同期 HTTPS・Clone 共有プールでの 2 接続並列通信)",
        );

        // 無応答サーバーに対するタイムアウト中断の検証
        let slow_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow_addr = slow_listener.local_addr().unwrap();
        let slow_srv = dotrs_pal::spawn_thread(move || {
            let (mut tcp, _) = slow_listener.accept().unwrap();
            let mut req_buf = Vec::new();
            let _ = read_raw_http_request_sync(&mut tcp, &mut req_buf);
            // レスポンスを返さずクライアント側のタイムアウト切断を待つ
            let _ = tcp.read(&mut [0u8; 1]);
        })
        .unwrap();

        let timeout_client = HttpClient::builder()
            .timeout(Duration::from_millis(60))
            .build();
        let slow_url = format!("http://127.0.0.1:{}/slow", slow_addr.port());
        let timeout_res = timeout_client.get_bytes_async(&slow_url).await;
        let _ = slow_srv.join();

        check(
            matches!(timeout_res, Err(HttpError::Io(ref e)) if e.kind() == IoErrorKind::TimedOut),
            "System::Net::Http::HttpClient (非同期タイムアウト制御)",
        );
    });

    run_step12_08_proxy_tests();
    run_step12_08_connect_and_retry_tests();
}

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

fn run_step12_08_proxy_tests() {
    // 5. HttpProxy 解析・Debug マスク・NO_PROXY 境界判定・環境変数クロージャ解決
    let u = |s: &str| Uri::parse(s).unwrap();
    let bad_https = HttpProxy::parse("https://proxy.local:8443");
    let bad_socks = HttpProxy::parse("socks5://127.0.0.1:1080");
    let bad_colon = HttpProxy::parse("http://bad%3Auser:pw@127.0.0.1:8080");
    let bad_crlf = HttpProxy::parse("http://user:pw%0D%0AX-Evil:1@127.0.0.1:8080");
    let decoded_proxy = HttpProxy::parse("http://u%40ser:p%3Ass@127.0.0.1:8080")
        .unwrap()
        .with_no_proxy(&["127.0.0.0/8", "::1/128", ".example.com", "exact.local:8080", "secure.local:443", "[::1]:9090"]);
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
    let wildcard_proxy = HttpProxy::parse("http://127.0.0.1:8080").unwrap().with_no_proxy(&["*"]);

    let env_lookup = |k: &str| -> Option<String> {
        match k {
            "HTTPS_PROXY" => Some(String::from("http://127.0.0.1:8443")),
            "http_proxy" => Some(String::from("http://127.0.0.1:8080")),
            "ALL_PROXY" => Some(String::from("http://127.0.0.1:8999")),
            "NO_PROXY" => Some(String::from("example.com, 127.0.0.0/8")),
            _ => None,
        }
    };
    let env_https = HttpProxy::resolve_from_env_with(&u("https://service.org/"), env_lookup).unwrap();
    let env_http = HttpProxy::resolve_from_env_with(&u("http://service.org/"), env_lookup).unwrap();
    let env_bypass = HttpProxy::resolve_from_env_with(&u("https://api.example.com/"), env_lookup).unwrap();
    let env_bad_bypass = HttpProxy::resolve_from_env_with(&u("http://badexample.com/"), env_lookup).unwrap();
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
            && env_https.as_ref().is_some_and(|p| p.uri().port() == Some(8443))
            && env_http.as_ref().is_some_and(|p| p.uri().port() == Some(8080))
            && env_bypass.is_none()
            && env_bad_bypass.is_some()
            && env_all.as_ref().is_some_and(|p| p.uri().port() == Some(8999)),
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
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", tag.len(), tag)
            } else {
                String::from("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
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
        let body = if ok { b"direct_ok".as_slice() } else { b"direct_bad".as_slice() };
        let msg = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        let _ = tcp.write_all(msg.as_bytes());
        let _ = tcp.write_all(body);
        let _ = tcp.flush();
        let _ = tcp.read(&mut [0u8; 1]);
    })
    .unwrap();

    let http_proxy = HttpProxy::parse(&format!("http://user:p%40ss@127.0.0.1:{}", proxy_addr.port()))
        .unwrap()
        .with_no_proxy(&["127.0.0.0/8"]);
    let proxy_client = HttpClient::builder().proxy(http_proxy).build();
    let sync_proxied = proxy_client.get_string("http://target.example:8080/items?x=1#frag").unwrap();
    let async_proxied = dotrs_async::block_on(async {
        proxy_client.get_string_async("http://target.example:8080/items?x=1").await.unwrap()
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

fn run_step12_08_connect_and_retry_tests() {
    // 7. HTTPS CONNECT トンネリング（E2E TLS・認証非漏洩・407非2xx・先行バイト遮断・NO_PROXYバイパス）
    let cert = TlsCertificate::create_self_signed("CN=localhost").unwrap();
    let cert_pem = cert.to_cert_pem().unwrap();
    let tls_srv_cfg = Arc::new(TlsServerConfig::from_certificate(cert));
    let tls_cli_cfg = TlsClientConfig::new().add_root_certificate_pem(&cert_pem).unwrap();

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

    let connect_proxy = HttpProxy::parse(&format!("http://user:p%40ss@127.0.0.1:{}", connect_addr.port())).unwrap();
    let tls_proxy_client = HttpClient::builder()
        .proxy(connect_proxy.clone())
        .tls_config(tls_cli_cfg.clone())
        .build();
    let get_url = format!("https://localhost:{}/tls-get", tls_addr.port());
    let post_url = format!("https://localhost:{}/tls-post", tls_addr.port());
    let tls_get_ok = tls_proxy_client.get_string(&get_url).unwrap() == "tunnel_get!";
    let tls_post_res = dotrs_async::block_on(async {
        tls_proxy_client.post_async(&post_url, HttpContent::text("hello-tls")).await.unwrap()
    });
    let pooled_tunnel = tls_proxy_client.idle_connection_count();
    tls_proxy_client.clear_idle_connections();

    let reject_client = HttpClient::builder()
        .proxy(connect_proxy.clone())
        .tls_config(tls_cli_cfg.clone())
        .build();
    let res_407 = reject_client.get(&get_url).unwrap();
    let mut s407 = reject_client.send_streaming(HttpRequestMessage::get(&get_url).unwrap()).unwrap();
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
        let mut s = retry_client.get_stream_async("/retry-stream").await.unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        drop(s);
        (out, retry_client.idle_connection_count())
    });
    retry_client.clear_idle_connections();

    let post_res = retry_client.post("/no-retry-post", HttpContent::text("once")).unwrap();
    let put_once_req = retry_client
        .new_request(HttpMethod::Put, "/no-retry-once-stream")
        .unwrap()
        .with_stream_content(StreamContent::from_sized_reader(Cursor::new(b"once-put".to_vec()), 8));
    let put_once_res = retry_client.send(put_once_req).unwrap();

    let (cancel_res, cancel_elapsed_ms) = dotrs_async::block_on(async {
        let cts = CancellationTokenSource::new();
        let tok = cts.token();
        cts.cancel_after_ms(30);
        let t0 = dotrs_pal::now_micros();
        let res = retry_client.get_string_with_token_async("/retry-cancel", &tok).await;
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
            && cancel_res.as_ref().err().is_some_and(HttpError::is_canceled)
            && counts[4].load(Ordering::Relaxed) == 1
            && cancel_elapsed_ms < 1_000,
        "System::Net::Http::HttpRetryPolicy (503/Retry-After 3回目成功・POST/非再生Stream非再送・キャンセル即中断)",
    );
}
