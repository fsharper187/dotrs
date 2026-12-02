use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use dotrs_core::System::Console;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoErrorKind, IoResult, Read, Write};
use dotrs_net::System::Net::Security::{SslProtocols, TlsClientConfig, TlsServerConfig, TlsStream};
use dotrs_net::System::Net::Sockets::{TcpListener, TcpStream};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

// MemoryStream や TcpStream と全く同じ Write 関数に TlsStream をそのまま渡せることを検証
fn send_secure_message(out: &mut impl Write, payload: &str) -> IoResult<()> {
    let bytes = payload.as_bytes();
    out.write_all(b"TLS:")?;
    out.write_all(&(bytes.len() as u32).to_be_bytes())?;
    out.write_all(bytes)?;
    out.flush()
}

pub fn run() {
    let server_cfg = Arc::new(
        TlsServerConfig::self_signed("CN=localhost")
            .expect("テスト用自己署名証明書の生成に失敗しました"),
    );

    // 1. デフォルト設定 (TlsStream::connect) が未信頼の自己署名証明書を拒否することを検証
    let reject_listener = TcpListener::bind("127.0.0.1:0").expect("reject_listener bind 失敗");
    let reject_addr = reject_listener.local_addr().expect("reject_addr 取得失敗");
    let srv_cfg_1 = Arc::clone(&server_cfg);
    let reject_srv = dotrs_pal::spawn_thread(move || {
        let (tcp, _) = reject_listener.accept().expect("accept 失敗");
        let _ = TlsStream::accept(tcp, &srv_cfg_1);
    })
    .expect("スレッド起動失敗");

    let raw_tcp_1 = TcpStream::connect(reject_addr).expect("TCP 接続失敗");
    let verify_err = TlsStream::connect(raw_tcp_1, "localhost").err();
    let _ = reject_srv.join();
    check(
        verify_err
            .as_ref()
            .is_some_and(|e| e.kind() == IoErrorKind::AuthenticationFailed),
        "System::Net::Security::TlsStream (サーバー証明書検証・未信頼証明書の拒否)",
    );

    // 2. 同期 TLS ハンドシェイク・プロトコル確認・双方向暗号化 Read/Write・close_notify 検証
    let sync_listener = TcpListener::bind("127.0.0.1:0").expect("sync_listener bind 失敗");
    let sync_addr = sync_listener.local_addr().expect("sync_addr 取得失敗");
    let srv_cfg_2 = Arc::clone(&server_cfg);
    let sync_srv = dotrs_pal::spawn_thread(move || {
        let (tcp, _) = sync_listener.accept().expect("accept 失敗");
        let mut tls_srv = TlsStream::accept(tcp, &srv_cfg_2).expect("サーバー側 TLS accept 失敗");

        let mut header = [0u8; 8];
        tls_srv.read_exact(&mut header).expect("ヘッダ受信失敗");
        let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
        let mut body = vec![0u8; len];
        tls_srv.read_exact(&mut body).expect("本文受信失敗");

        if &header[..4] == b"TLS:" && core::str::from_utf8(&body) == Ok("暗号化通信テスト_UTF8")
        {
            tls_srv
                .write_all("SECURE_ACK:復号成功".as_bytes())
                .expect("応答送信失敗");
            tls_srv.flush().expect("応答フラッシュ失敗");
        }
        tls_srv
            .shutdown_tls()
            .expect("サーバー側 shutdown_tls 失敗");
    })
    .expect("スレッド起動失敗");

    let raw_tcp_2 = TcpStream::connect(sync_addr).expect("TCP 接続失敗");
    let client_cfg = TlsClientConfig::new().danger_accept_invalid_certs(true);
    let mut tls_client = TlsStream::connect_with_config(raw_tcp_2, "localhost", &client_cfg)
        .expect("クライアント側 TLS ハンドシェイク失敗");

    let proto_ok = matches!(
        tls_client.negotiated_protocol(),
        Some(SslProtocols::Tls12 | SslProtocols::Tls13)
    );
    let write_ok = send_secure_message(&mut tls_client, "暗号化通信テスト_UTF8").is_ok();

    let mut reply = String::new();
    let read_ok = tls_client.read_to_string(&mut reply).is_ok();
    let joined = sync_srv.join();
    check(
        proto_ok && write_ok && read_ok && joined && reply == "SECURE_ACK:復号成功",
        "System::Net::Security::TlsStream (同期 TLS 1.2/1.3 暗号化 Read / Write / Shutdown)",
    );

    // 3. 非同期 TLS ハンドシェイク＆16KB超の分割レコード暗号化送受信＋クライアント側 close_notify 検証
    dotrs_async::block_on(async {
        let async_listener = TcpListener::bind_async("127.0.0.1:0")
            .await
            .expect("bind_async 失敗");
        let async_addr = async_listener.local_addr().expect("local_addr 取得失敗");

        let srv_cfg_3 = Arc::clone(&server_cfg);
        let server_task = dotrs_async::Task::run(move || -> bool {
            dotrs_async::block_on(async move {
                let (tcp, _) = async_listener
                    .accept_async()
                    .await
                    .expect("accept_async 失敗");
                let mut tls_srv = TlsStream::accept_async(tcp, &srv_cfg_3)
                    .await
                    .expect("accept_async TLS 失敗");

                let mut len_bytes = [0u8; 4];
                tls_srv
                    .read_exact_async(&mut len_bytes)
                    .await
                    .expect("長さヘッダ非同期受信失敗");
                let total_len = u32::from_be_bytes(len_bytes) as usize;

                let mut received = vec![0u8; total_len];
                tls_srv
                    .read_exact_async(&mut received)
                    .await
                    .expect("ペイロード非同期受信失敗");

                tls_srv
                    .write_all_async(&received)
                    .await
                    .expect("エコー非同期送信失敗");
                tls_srv.flush_async().await.expect("非同期フラッシュ失敗");

                let mut eof_probe = [0u8; 8];
                matches!(tls_srv.read_async(&mut eof_probe).await, Ok(0))
            })
        });

        let raw_tcp_3 = TcpStream::connect_async(async_addr)
            .await
            .expect("connect_async 失敗");
        let async_cfg = TlsClientConfig::new().danger_accept_invalid_certs(true);
        let mut tls_async =
            TlsStream::connect_with_config_async(raw_tcp_3, "localhost", &async_cfg)
                .await
                .expect("connect_with_config_async 失敗");

        // 16KB (TLS 最大レコードサイズ) を超える 24,000 バイトで分割暗号化・復号を検証
        let mut payload = vec![0u8; 24_000];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }

        let len_header = (payload.len() as u32).to_be_bytes();
        let w_ok = tls_async.write_all_async(&len_header).await.is_ok()
            && tls_async.write_all_async(&payload).await.is_ok()
            && tls_async.flush_async().await.is_ok();

        let mut echoed = vec![0u8; payload.len()];
        let r_ok = tls_async.read_exact_async(&mut echoed).await.is_ok();

        let shutdown_ok = tls_async.shutdown_tls_async().await.is_ok();
        let write_after_close_err = tls_async.write_async(b"x").await.err().map(|e| e.kind());
        let srv_eof_ok = server_task.await;

        check(
            w_ok && r_ok
                && shutdown_ok
                && srv_eof_ok
                && write_after_close_err == Some(IoErrorKind::NotConnected)
                && echoed == payload,
            "System::Net::Security::TlsStream (非同期 TLS 接続・24KB 分割レコード暗号化送受信)",
        );
    });
}
