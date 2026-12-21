use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use dotrs_async::CancellationTokenSource;
use dotrs_core::System::Console;
use dotrs_core::System::IO::{IoErrorKind, IoResult, Read, Write};
use dotrs_net::System::Net::Http::{
    Http1Options, HttpError, HttpMethod, HttpProxy, HttpStatusCode, read_request_head,
};
use dotrs_net::System::Net::Security::{
    TlsCertificate, TlsClientConfig, TlsServerConfig, TlsStream,
};
use dotrs_net::System::Net::Sockets::{Shutdown, TcpListener, TcpStream};
use dotrs_net::System::Net::WebSockets::{
    ClientWebSocket, ClientWebSocketOptions, WebSocketCloseStatus, WebSocketCodec,
    WebSocketMessage, WebSocketRole, WebSocketState, compute_websocket_accept,
};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

fn srv_read_msg<S: Read>(stream: &mut S, codec: &mut WebSocketCodec) -> IoResult<WebSocketMessage> {
    let mut buf = [0u8; 4096];
    loop {
        if let Some(msg) = codec.try_decode_message()? {
            return Ok(msg);
        }
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Err(dotrs_core::System::IO::IoError::new(
                IoErrorKind::UnexpectedEof,
                "EOF",
            ));
        }
        codec.push_bytes(&buf[..n])?;
    }
}

fn srv_send_wire<S: Write>(stream: &mut S, wire: &[u8]) -> IoResult<()> {
    stream.write_all(wire)?;
    stream.flush()
}

fn build_101_wire(accept: &str, extra_headers: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n{extra_headers}\r\n"
    )
    .into_bytes()
}

fn relay_bidirectional(mut cli_tcp: TcpStream, mut tgt_tcp: TcpStream) {
    let (Ok(mut cli_r), Ok(mut tgt_w)) = (cli_tcp.try_clone(), tgt_tcp.try_clone()) else {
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
    while let Ok(n) = tgt_tcp.read(&mut buf) {
        if n == 0 || cli_tcp.write_all(&buf[..n]).is_err() || cli_tcp.flush().is_err() {
            break;
        }
    }
    let _ = cli_tcp.shutdown(Shutdown::Write);
    if let Some(h) = up {
        let _ = h.join();
    }
}

fn handle_echo_ws_session<S: Read + Write>(stream: &mut S, expected_target: &str) -> bool {
    let mut req_buf = Vec::new();
    let Ok(head) = read_request_head(stream, &mut req_buf, &Http1Options::new()) else {
        return false;
    };
    let req_ok = head.method == HttpMethod::Get
        && head.raw_target == expected_target
        && head
            .headers
            .get("Upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        && head.headers.get("Sec-WebSocket-Version") == Some("13")
        && head.headers.get("Sec-WebSocket-Protocol") == Some("chat.v1, chat.v2")
        && head.headers.get("X-Client") == Some("dotrs");
    let Some(key) = head.headers.get("Sec-WebSocket-Key") else {
        return false;
    };
    if !req_ok {
        return false;
    }

    let srv_codec = WebSocketCodec::new(WebSocketRole::Server);
    let mut dec_codec =
        WebSocketCodec::with_initial_buffer(WebSocketRole::Server, Default::default(), req_buf);

    // 101 応答ヘッダと初期プッシュフレームを同一バッファで 1 回の write_all により送信（先読み境界試験）
    let mut combined = build_101_wire(
        &compute_websocket_accept(key),
        "Sec-WebSocket-Protocol: chat.v1\r\nX-Server: dotrs-ws\r\n",
    );
    if srv_codec
        .encode_text("初期プッシュメッセージ", &mut combined)
        .is_err()
        || srv_send_wire(stream, &combined).is_err()
    {
        return false;
    }

    // 1) 日本語 Text 往復
    let Ok(WebSocketMessage::Text(txt)) = srv_read_msg(stream, &mut dec_codec) else {
        return false;
    };
    let mut out = Vec::new();
    if srv_codec
        .encode_text(&format!("echo:{txt}"), &mut out)
        .is_err()
        || srv_send_wire(stream, &out).is_err()
    {
        return false;
    }

    // 2) 32 KiB Binary を受信し、Ping(b"hb") + 32 KiB Binary を連続送信して Pong(b"hb") 自動返信を検証
    let Ok(WebSocketMessage::Binary(bin)) = srv_read_msg(stream, &mut dec_codec) else {
        return false;
    };
    out.clear();
    if srv_codec.encode_ping(b"hb", &mut out).is_err()
        || srv_codec.encode_binary(&bin, &mut out).is_err()
        || srv_send_wire(stream, &out).is_err()
    {
        return false;
    }
    let Ok(WebSocketMessage::Pong(pong_data)) = srv_read_msg(stream, &mut dec_codec) else {
        return false;
    };
    if pong_data != b"hb" {
        return false;
    }

    // 3) クライアント Close を受信してサーバー側からも Close(1000, "bye") を返送
    let Ok(WebSocketMessage::Close(Some((st, desc)))) = srv_read_msg(stream, &mut dec_codec) else {
        return false;
    };
    if st != WebSocketCloseStatus::NormalClosure || desc != "bye" {
        return false;
    }
    out.clear();
    srv_codec
        .encode_close(Some((WebSocketCloseStatus::NormalClosure, "bye")), &mut out)
        .is_ok()
        && srv_send_wire(stream, &out).is_ok()
}

fn verify_roundtrip_client(ws: &mut ClientWebSocket, is_async: bool) -> bool {
    let init_ok = ws.state() == WebSocketState::Open
        && ws.subprotocol() == Some("chat.v1")
        && ws.response_headers().get("X-Server") == Some("dotrs-ws");
    if !init_ok {
        return false;
    }

    let push_msg = if is_async {
        dotrs_async::block_on(ws.receive_async())
    } else {
        ws.receive()
    };
    if push_msg.ok()
        != Some(WebSocketMessage::Text(String::from(
            "初期プッシュメッセージ",
        )))
    {
        return false;
    }

    let send_txt_ok = if is_async {
        dotrs_async::block_on(ws.send_text_async("こんにちは WebSocket クライアント！")).is_ok()
    } else {
        ws.send_text("こんにちは WebSocket クライアント！").is_ok()
    };
    let echo_txt = if is_async {
        dotrs_async::block_on(ws.receive_async())
    } else {
        ws.receive()
    };
    if !send_txt_ok
        || echo_txt.ok()
            != Some(WebSocketMessage::Text(String::from(
                "echo:こんにちは WebSocket クライアント！",
            )))
    {
        return false;
    }

    let payload_32k: Vec<u8> = (0..32_768usize)
        .map(|i| ((i * 5 + 3) & 0xFF) as u8)
        .collect();
    let send_bin_ok = if is_async {
        dotrs_async::block_on(ws.send_binary_async(&payload_32k)).is_ok()
    } else {
        ws.send_binary(&payload_32k).is_ok()
    };
    // サーバーからの Ping(b"hb") は auto_pong で自動返信され、直接 Binary が返ること
    let echo_bin = if is_async {
        dotrs_async::block_on(ws.receive_async())
    } else {
        ws.receive()
    };
    if !send_bin_ok || echo_bin.ok() != Some(WebSocketMessage::Binary(payload_32k)) {
        return false;
    }

    let close_ok = if is_async {
        dotrs_async::block_on(ws.close_async(WebSocketCloseStatus::NormalClosure, "bye")).is_ok()
    } else {
        ws.close(WebSocketCloseStatus::NormalClosure, "bye").is_ok()
    };
    let after_close_err = ws
        .send_text("closed")
        .err()
        .is_some_and(|e| e.kind() == IoErrorKind::NotConnected);
    close_ok
        && ws.state() == WebSocketState::Closed
        && ws.close_status() == Some(WebSocketCloseStatus::NormalClosure)
        && ws.close_status_description() == Some("bye")
        && after_close_err
}

fn test_ws_sync_and_async_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_ok_flag = Arc::new(AtomicBool::new(false));
    let srv_ok_bg = Arc::clone(&srv_ok_flag);
    let srv = dotrs_pal::spawn_thread(move || {
        let mut all_ok = true;
        for _ in 0..2 {
            let Ok((mut tcp, _)) = listener.accept() else {
                return;
            };
            if !handle_echo_ws_session(&mut tcp, "/chat?room=v1") {
                all_ok = false;
            }
        }
        srv_ok_bg.store(all_ok, Ordering::Release);
    })
    .unwrap();

    let url = format!("ws://127.0.0.1:{}/chat?room=v1#frag-ignored", addr.port());
    let opts = ClientWebSocketOptions::new()
        .with_subprotocol("chat.v1")
        .unwrap()
        .with_subprotocol("chat.v2")
        .unwrap()
        .with_header("X-Client", "dotrs")
        .unwrap();

    // 1) 同期接続・送受信（ファサード型互換も確認）
    let mut ws_sync: dotrs::System::Net::WebSockets::ClientWebSocket =
        ClientWebSocket::connect_with_options(&url, &opts).unwrap();
    let sync_ok = verify_roundtrip_client(&mut ws_sync, false);

    // 2) 非同期接続・送受信
    let mut ws_async =
        dotrs_async::block_on(ClientWebSocket::connect_with_options_async(&url, &opts)).unwrap();
    let async_ok = verify_roundtrip_client(&mut ws_async, true);

    let joined = srv.join();
    check(
        sync_ok && async_ok && joined && srv_ok_flag.load(Ordering::Acquire),
        "System::Net::WebSockets::ClientWebSocket (ws:// 同期・非同期往復 / 101先読み / 自動Pong / 双方向Close)",
    );
}

fn test_ws_manual_pong_half_close_and_proxy() {
    // 1) 手動 Pong + close_output ハーフクローズ + サーバー先行 Close 応答
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let half_flag = Arc::new(AtomicBool::new(false));
    let half_bg = Arc::clone(&half_flag);
    let srv = dotrs_pal::spawn_thread(move || {
        // 接続1: 手動 Pong + close_output 後残余データ送信 + Close 完了
        let (mut tcp1, _) = listener.accept().unwrap();
        let mut buf1 = Vec::new();
        let head1 = read_request_head(&mut tcp1, &mut buf1, &Http1Options::new()).unwrap();
        let key1 = head1.headers.get("Sec-WebSocket-Key").unwrap();
        srv_send_wire(
            &mut tcp1,
            &build_101_wire(&compute_websocket_accept(key1), ""),
        )
        .unwrap();

        let srv_codec = WebSocketCodec::new(WebSocketRole::Server);
        let mut dec1 =
            WebSocketCodec::with_initial_buffer(WebSocketRole::Server, Default::default(), buf1);
        let mut out = Vec::new();
        srv_codec.encode_ping(b"manual-hb", &mut out).unwrap();
        srv_send_wire(&mut tcp1, &out).unwrap();
        let pong = srv_read_msg(&mut tcp1, &mut dec1).unwrap();
        let half_close = srv_read_msg(&mut tcp1, &mut dec1).unwrap();

        out.clear();
        srv_codec
            .encode_text("tail-after-close-output", &mut out)
            .unwrap();
        srv_codec
            .encode_close(
                Some((WebSocketCloseStatus::NormalClosure, "half-done")),
                &mut out,
            )
            .unwrap();
        srv_send_wire(&mut tcp1, &out).unwrap();

        // 接続2: サーバー先行 Close
        let (mut tcp2, _) = listener.accept().unwrap();
        let mut buf2 = Vec::new();
        let head2 = read_request_head(&mut tcp2, &mut buf2, &Http1Options::new()).unwrap();
        let key2 = head2.headers.get("Sec-WebSocket-Key").unwrap();
        srv_send_wire(
            &mut tcp2,
            &build_101_wire(&compute_websocket_accept(key2), ""),
        )
        .unwrap();
        let mut dec2 =
            WebSocketCodec::with_initial_buffer(WebSocketRole::Server, Default::default(), buf2);
        out.clear();
        srv_codec
            .encode_close(Some((WebSocketCloseStatus::GoingAway, "srv-bye")), &mut out)
            .unwrap();
        srv_send_wire(&mut tcp2, &out).unwrap();
        let cli_ack = srv_read_msg(&mut tcp2, &mut dec2).unwrap();

        let ok = pong == WebSocketMessage::Pong(b"manual-hb".to_vec())
            && half_close
                == WebSocketMessage::Close(Some((
                    WebSocketCloseStatus::NormalClosure,
                    String::from("half"),
                )))
            && cli_ack
                == WebSocketMessage::Close(Some((
                    WebSocketCloseStatus::NormalClosure,
                    String::from("ack"),
                )));
        half_bg.store(ok, Ordering::Release);
    })
    .unwrap();

    let url = format!("ws://127.0.0.1:{}/half", addr.port());
    let no_auto_opts = ClientWebSocketOptions::new().with_auto_pong(false);
    let mut ws1 = ClientWebSocket::connect_with_options(&url, &no_auto_opts).unwrap();
    let got_ping = ws1.receive().unwrap() == WebSocketMessage::Ping(b"manual-hb".to_vec());
    ws1.send_pong(b"manual-hb").unwrap();
    ws1.close_output(WebSocketCloseStatus::NormalClosure, "half")
        .unwrap();
    let state_after_half = ws1.state() == WebSocketState::CloseSent;
    let send_blocked_half = ws1
        .send_text("nope")
        .err()
        .is_some_and(|e| e.kind() == IoErrorKind::NotConnected);
    let tail_msg = ws1.receive().unwrap();
    let close_msg = ws1.receive().unwrap();
    let state_after_peer_close = ws1.state() == WebSocketState::Closed;

    let mut ws2 = ClientWebSocket::connect(&url).unwrap();
    let srv_close = ws2.receive().unwrap();
    let state_close_recv = ws2.state() == WebSocketState::CloseReceived;
    ws2.close(WebSocketCloseStatus::NormalClosure, "ack")
        .unwrap();
    let state_closed_2 = ws2.state() == WebSocketState::Closed;
    let half_joined = srv.join();

    // 2) HTTP CONNECT プロキシ経由 ws:// + 先行バイト混入遮断
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_flag = Arc::new(AtomicBool::new(false));
    let target_bg = Arc::clone(&target_flag);
    let target_srv = dotrs_pal::spawn_thread(move || {
        let (mut tcp, _) = target_listener.accept().unwrap();
        let mut buf = Vec::new();
        let head = read_request_head(&mut tcp, &mut buf, &Http1Options::new()).unwrap();
        let no_auth_leak = !head.headers.contains("Proxy-Authorization");
        let key = head.headers.get("Sec-WebSocket-Key").unwrap();
        srv_send_wire(
            &mut tcp,
            &build_101_wire(&compute_websocket_accept(key), ""),
        )
        .unwrap();
        let srv_codec = WebSocketCodec::new(WebSocketRole::Server);
        let mut dec =
            WebSocketCodec::with_initial_buffer(WebSocketRole::Server, Default::default(), buf);
        let msg = srv_read_msg(&mut tcp, &mut dec).unwrap();
        let mut out = Vec::new();
        srv_codec.encode_text("via-proxy-ok", &mut out).unwrap();
        srv_send_wire(&mut tcp, &out).unwrap();
        let _ = srv_read_msg(&mut tcp, &mut dec);
        out.clear();
        srv_codec
            .encode_close(Some((WebSocketCloseStatus::NormalClosure, "ok")), &mut out)
            .unwrap();
        let _ = srv_send_wire(&mut tcp, &out);
        target_bg.store(
            no_auth_leak && msg == WebSocketMessage::Text(String::from("hello-proxy")),
            Ordering::Release,
        );
    })
    .unwrap();

    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let expected_authority = format!("target.ws.local:{}", target_addr.port());
    let proxy_flag = Arc::new(AtomicBool::new(false));
    let proxy_bg = Arc::clone(&proxy_flag);
    let proxy_srv = dotrs_pal::spawn_thread(move || {
        let mut connect_ok = false;
        for idx in 0..2 {
            let (mut cli_tcp, _) = proxy_listener.accept().unwrap();
            let mut buf = Vec::new();
            let head = read_request_head(&mut cli_tcp, &mut buf, &Http1Options::new()).unwrap();
            if idx == 0 {
                connect_ok = head.method == HttpMethod::Connect
                    && head.raw_target == expected_authority
                    && head.headers.get("Proxy-Authorization") == Some("Basic dXNlcjpwQHNz");
                let _ = cli_tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                let _ = cli_tcp.flush();
                if let Ok(tgt) = TcpStream::connect(target_addr) {
                    relay_bidirectional(cli_tcp, tgt);
                }
            } else {
                let _ = cli_tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nEVIL");
                let _ = cli_tcp.flush();
            }
        }
        proxy_bg.store(connect_ok, Ordering::Release);
    })
    .unwrap();

    let proxy = HttpProxy::parse(&format!(
        "http://user:p%40ss@127.0.0.1:{}",
        proxy_addr.port()
    ))
    .unwrap();
    let proxy_opts = ClientWebSocketOptions::new().with_proxy(proxy);
    let proxied_url = format!("ws://target.ws.local:{}/tunnel", target_addr.port());
    let mut ws_proxied = ClientWebSocket::connect_with_options(&proxied_url, &proxy_opts).unwrap();
    ws_proxied.send_text("hello-proxy").unwrap();
    let proxied_reply = ws_proxied.receive().unwrap();
    ws_proxied
        .close(WebSocketCloseStatus::NormalClosure, "ok")
        .unwrap();
    drop(ws_proxied);
    let evil_proxy_err = ClientWebSocket::connect_with_options(&proxied_url, &proxy_opts);
    let proxy_joined = proxy_srv.join();
    let target_joined = target_srv.join();

    check(
        got_ping
            && state_after_half
            && send_blocked_half
            && tail_msg == WebSocketMessage::Text(String::from("tail-after-close-output"))
            && matches!(
                close_msg,
                WebSocketMessage::Close(Some((WebSocketCloseStatus::NormalClosure, _)))
            )
            && state_after_peer_close
            && matches!(
                srv_close,
                WebSocketMessage::Close(Some((WebSocketCloseStatus::GoingAway, _)))
            )
            && state_close_recv
            && state_closed_2
            && half_joined
            && half_flag.load(Ordering::Acquire)
            && proxied_reply == WebSocketMessage::Text(String::from("via-proxy-ok"))
            && matches!(evil_proxy_err, Err(HttpError::InvalidProtocol(_)))
            && proxy_joined
            && target_joined
            && proxy_flag.load(Ordering::Acquire)
            && target_flag.load(Ordering::Acquire),
        "System::Net::WebSockets::ClientWebSocket (手動Pong / close_outputハーフクローズ / CONNECTプロキシ・先行バイト遮断)",
    );
}

fn test_wss_async_roundtrip() {
    let cert = TlsCertificate::create_self_signed("CN=localhost").unwrap();
    let cert_pem = cert.to_cert_pem().unwrap();
    let srv_cfg = Arc::new(TlsServerConfig::from_certificate(cert));
    let cli_tls_cfg = TlsClientConfig::new()
        .add_root_certificate_pem(&cert_pem)
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_cfg_bg = Arc::clone(&srv_cfg);
    let srv_flag = Arc::new(AtomicBool::new(false));
    let srv_bg = Arc::clone(&srv_flag);
    let srv = dotrs_pal::spawn_thread(move || {
        let Ok((tcp, _)) = listener.accept() else {
            return;
        };
        let Ok(mut tls) = TlsStream::accept(tcp, &srv_cfg_bg) else {
            return;
        };
        let ok = handle_echo_ws_session(&mut tls, "/ws");
        let _ = tls.shutdown_tls();
        srv_bg.store(ok, Ordering::Release);
    })
    .unwrap();

    let wss_url = format!("wss://localhost:{}/ws", addr.port());
    let opts = ClientWebSocketOptions::new()
        .with_subprotocol("chat.v1")
        .unwrap()
        .with_subprotocol("chat.v2")
        .unwrap()
        .with_header("X-Client", "dotrs")
        .unwrap()
        .with_tls_config(cli_tls_cfg);

    let client_ok = dotrs_async::block_on(async {
        let mut ws = ClientWebSocket::connect_with_options_async(&wss_url, &opts)
            .await
            .unwrap();
        let push = ws.receive_async().await.unwrap();
        ws.send_text_async("WSS日本語テスト").await.unwrap();
        let echo_txt = ws.receive_async().await.unwrap();
        let bin_24k: Vec<u8> = (0..24_000usize).map(|i| ((i * 7) & 0xFF) as u8).collect();
        ws.send_binary_async(&bin_24k).await.unwrap();
        let echo_bin = ws.receive_async().await.unwrap();
        ws.close_async(WebSocketCloseStatus::NormalClosure, "bye")
            .await
            .unwrap();
        push == WebSocketMessage::Text(String::from("初期プッシュメッセージ"))
            && echo_txt == WebSocketMessage::Text(String::from("echo:WSS日本語テスト"))
            && echo_bin == WebSocketMessage::Binary(bin_24k)
            && ws.state() == WebSocketState::Closed
    });
    let joined = srv.join();

    check(
        client_ok && joined && srv_flag.load(Ordering::Acquire),
        "System::Net::WebSockets::ClientWebSocket (wss:// 非同期TLS・カスタムルートCA検証・24KiB往復・Close)",
    );
}

fn test_ws_errors_and_cancellation() {
    // 1) 予約ヘッダ・サブプロトコルトークン・非 WS スキーム拒否
    let reserved_err = [
        "Host",
        "upgrade",
        "CONNECTION",
        "Sec-WebSocket-Key",
        "sec-websocket-version",
        "Sec-WebSocket-Protocol",
    ]
    .iter()
    .all(|h| {
        let mut o = ClientWebSocketOptions::new();
        matches!(o.set_header(h, "x"), Err(HttpError::InvalidHeader(_)))
            && matches!(
                ClientWebSocketOptions::new().with_header(h, "x"),
                Err(HttpError::InvalidHeader(_))
            )
    });
    let bad_proto_err = ["", "a,b", "a b", "a\r\nb"].iter().all(|p| {
        matches!(
            ClientWebSocketOptions::new().with_subprotocol(p),
            Err(HttpError::InvalidHeader(_))
        )
    });
    let bad_scheme = matches!(
        ClientWebSocket::connect("http://127.0.0.1:80/ws"),
        Err(HttpError::UnsupportedScheme)
    ) && matches!(
        ClientWebSocket::connect("https://127.0.0.1:443/ws"),
        Err(HttpError::UnsupportedScheme)
    );

    // 2) サーバー応答異常系 (403 / 不正Accept / 未要求サブプロトコル / リスト外サブプロトコル) + キャンセル待機
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = dotrs_pal::spawn_thread(move || {
        for case_idx in 0..5 {
            let Ok((mut tcp, _)) = listener.accept() else {
                break;
            };
            let mut buf = Vec::new();
            let Ok(head) = read_request_head(&mut tcp, &mut buf, &Http1Options::new()) else {
                continue;
            };
            let key = head.headers.get("Sec-WebSocket-Key").unwrap_or("");
            match case_idx {
                0 => {
                    let _ = tcp.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
                    let _ = tcp.flush();
                }
                1 => {
                    let _ = srv_send_wire(
                        &mut tcp,
                        &build_101_wire("AAAAAAAAAAAAAAAAAAAAAAAAAAA=", ""),
                    );
                }
                2 => {
                    let _ = srv_send_wire(
                        &mut tcp,
                        &build_101_wire(
                            &compute_websocket_accept(key),
                            "Sec-WebSocket-Protocol: chat.v1\r\n",
                        ),
                    );
                }
                3 => {
                    let _ = srv_send_wire(
                        &mut tcp,
                        &build_101_wire(
                            &compute_websocket_accept(key),
                            "Sec-WebSocket-Protocol: evil.v9\r\n",
                        ),
                    );
                }
                _ => {
                    let _ = srv_send_wire(
                        &mut tcp,
                        &build_101_wire(&compute_websocket_accept(key), ""),
                    );
                    let mut tmp = [0u8; 64];
                    let _ = tcp.read(&mut tmp);
                }
            }
        }
    })
    .unwrap();

    let url = format!("ws://127.0.0.1:{}/err", addr.port());
    let err_403 = ClientWebSocket::connect(&url)
        .err()
        .is_some_and(|e| e.status_code() == Some(HttpStatusCode::FORBIDDEN));
    let err_accept = matches!(
        ClientWebSocket::connect(&url),
        Err(HttpError::InvalidProtocol(_))
    );
    let err_unsolicited_proto = matches!(
        ClientWebSocket::connect(&url),
        Err(HttpError::InvalidProtocol(_))
    );
    let proto_opts = ClientWebSocketOptions::new()
        .with_subprotocol("chat.v1")
        .unwrap();
    let err_mismatch_proto = matches!(
        ClientWebSocket::connect_with_options(&url, &proto_opts),
        Err(HttpError::InvalidProtocol(_))
    );

    let (ws_cancel_res, ws_elapsed_ms, ws_aborted, ws_after_abort_err) =
        dotrs_async::block_on(async {
            let mut ws = ClientWebSocket::connect_async(&url).await.unwrap();
            let cts = CancellationTokenSource::new();
            let tok = cts.token();
            cts.cancel_after_ms(30);
            let t0 = dotrs_pal::now_micros();
            let res = ws.receive_with_token_async(&tok).await;
            let elapsed = (dotrs_pal::now_micros() - t0) / 1_000;
            let aborted = ws.state() == WebSocketState::Aborted;
            let after_err = ws.send_text("after-abort").err().map(|e| e.kind());
            (res, elapsed, aborted, after_err)
        });
    let _ = srv.join();

    let wss_cancel_ok = {
        let cert = TlsCertificate::create_self_signed("CN=localhost").unwrap();
        let cert_pem = cert.to_cert_pem().unwrap();
        let srv_cfg = Arc::new(TlsServerConfig::from_certificate(cert));
        let cli_tls_cfg = TlsClientConfig::new()
            .add_root_certificate_pem(&cert_pem)
            .unwrap();
        let wss_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let wss_addr = wss_listener.local_addr().unwrap();
        let srv_bg = Arc::clone(&srv_cfg);
        let wss_srv = dotrs_pal::spawn_thread(move || {
            if let Ok((tcp, _)) = wss_listener.accept()
                && let Ok(mut tls) = TlsStream::accept(tcp, &srv_bg)
            {
                let mut buf = Vec::new();
                if let Ok(head) = read_request_head(&mut tls, &mut buf, &Http1Options::new())
                    && let Some(k) = head.headers.get("Sec-WebSocket-Key")
                {
                    let _ =
                        srv_send_wire(&mut tls, &build_101_wire(&compute_websocket_accept(k), ""));
                    let mut tmp = [0u8; 64];
                    let _ = tls.read(&mut tmp);
                }
            }
        })
        .unwrap();
        let wss_url = format!("wss://localhost:{}/cancel", wss_addr.port());
        let wss_opts = ClientWebSocketOptions::new().with_tls_config(cli_tls_cfg);
        let ok = dotrs_async::block_on(async {
            let mut ws = ClientWebSocket::connect_with_options_async(&wss_url, &wss_opts)
                .await
                .unwrap();
            let cts = CancellationTokenSource::new();
            let tok = cts.token();
            cts.cancel_after_ms(30);
            let t0 = dotrs_pal::now_micros();
            let res = ws.receive_with_token_async(&tok).await;
            let elapsed = (dotrs_pal::now_micros() - t0) / 1_000;
            res.err()
                .is_some_and(|e| e.kind() == IoErrorKind::OperationCanceled)
                && elapsed < 1_000
                && ws.state() == WebSocketState::Aborted
        });
        let _ = wss_srv.join();
        ok
    };

    check(
        reserved_err
            && bad_proto_err
            && bad_scheme
            && err_403
            && err_accept
            && err_unsolicited_proto
            && err_mismatch_proto
            && ws_cancel_res
                .err()
                .is_some_and(|e| e.kind() == IoErrorKind::OperationCanceled)
            && ws_elapsed_ms < 1_000
            && ws_aborted
            && ws_after_abort_err == Some(IoErrorKind::NotConnected)
            && wss_cancel_ok,
        "System::Net::WebSockets::ClientWebSocket (予約ヘッダ/不正Accept/サブプロトコル拒否 & 30msキャンセルAborted)",
    );
}

pub fn run() {
    test_ws_sync_and_async_roundtrip();
    test_ws_manual_pong_half_close_and_proxy();
    test_wss_async_roundtrip();
    test_ws_errors_and_cancellation();
}
