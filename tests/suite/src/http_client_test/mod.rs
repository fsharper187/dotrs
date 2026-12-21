mod proxy_retry;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;
use dotrs_core::System::Console;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoErrorKind, Read, Write};
use dotrs_net::System::Net::Http::{
    HttpClient, HttpContent, HttpError, HttpMethod, HttpStatusCode,
};
use dotrs_net::System::Net::Security::{TlsServerConfig, TlsStream};
use dotrs_net::System::Net::Sockets::TcpListener;

pub(super) fn check(condition: bool, name: &str) {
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

pub(super) fn read_raw_http_request_sync(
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

    proxy_retry::run_step12_08_proxy_tests();
    proxy_retry::run_step12_08_connect_and_retry_tests();
}
