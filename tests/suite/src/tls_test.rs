use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use dotrs_core::System::Console;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoErrorKind, IoResult, Read, Write};
use dotrs_crypto::System::Security::Cryptography::{P256SigningKey, encode_pem};
use dotrs_net::System::Net::Security::{
    SslProtocols, TlsCertificate, TlsClientConfig, TlsServerConfig, TlsStream,
};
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

fn verify_sync_loopback(server_cfg: &Arc<TlsServerConfig>, msg: &str) -> bool {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return false;
    };
    let Ok(addr) = listener.local_addr() else {
        return false;
    };
    let srv_cfg = Arc::clone(server_cfg);
    let expected = String::from(msg);
    let srv_ok_flag = Arc::new(AtomicBool::new(false));
    let srv_ok_inner = Arc::clone(&srv_ok_flag);
    let Some(srv) = dotrs_pal::spawn_thread(move || {
        let Ok((tcp, _)) = listener.accept() else {
            return;
        };
        let Ok(mut tls_srv) = TlsStream::accept(tcp, &srv_cfg) else {
            return;
        };
        let mut header = [0u8; 8];
        if tls_srv.read_exact(&mut header).is_err() {
            return;
        }
        let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
        let mut body = vec![0u8; len];
        if tls_srv.read_exact(&mut body).is_err() {
            return;
        }
        if &header[..4] != b"TLS:" || core::str::from_utf8(&body) != Ok(expected.as_str()) {
            return;
        }
        if tls_srv.write_all(b"LOOPBACK_OK").is_err() || tls_srv.flush().is_err() {
            return;
        }
        if tls_srv.shutdown_tls().is_ok() {
            srv_ok_inner.store(true, Ordering::Release);
        }
    }) else {
        return false;
    };

    let Ok(raw_tcp) = TcpStream::connect(addr) else {
        let _ = srv.join();
        return false;
    };
    let client_cfg = TlsClientConfig::new().danger_accept_invalid_certs(true);
    let Ok(mut tls_client) = TlsStream::connect_with_config(raw_tcp, "localhost", &client_cfg)
    else {
        let _ = srv.join();
        return false;
    };
    let w_ok = send_secure_message(&mut tls_client, msg).is_ok();
    let mut reply = String::new();
    let r_ok = tls_client.read_to_string(&mut reply).is_ok();
    let joined = srv.join();
    w_ok && r_ok && joined && srv_ok_flag.load(Ordering::Acquire) && reply == "LOOPBACK_OK"
}

fn verify_async_loopback(server_cfg: &Arc<TlsServerConfig>) -> bool {
    dotrs_async::block_on(async {
        let Ok(listener) = TcpListener::bind_async("127.0.0.1:0").await else {
            return false;
        };
        let Ok(addr) = listener.local_addr() else {
            return false;
        };
        let srv_cfg = Arc::clone(server_cfg);
        let server_task = dotrs_async::Task::run(move || -> bool {
            dotrs_async::block_on(async move {
                let Ok((tcp, _)) = listener.accept_async().await else {
                    return false;
                };
                let Ok(mut tls_srv) = TlsStream::accept_async(tcp, &srv_cfg).await else {
                    return false;
                };
                let mut buf = [0u8; 9];
                if tls_srv.read_exact_async(&mut buf).await.is_err() || &buf != b"ASYNC_REQ" {
                    return false;
                }
                if tls_srv.write_all_async(b"ASYNC_ACK").await.is_err()
                    || tls_srv.flush_async().await.is_err()
                {
                    return false;
                }
                let mut eof = [0u8; 4];
                matches!(tls_srv.read_async(&mut eof).await, Ok(0))
            })
        });

        let Ok(raw_tcp) = TcpStream::connect_async(addr).await else {
            return false;
        };
        let client_cfg = TlsClientConfig::new().danger_accept_invalid_certs(true);
        let Ok(mut tls_cli) =
            TlsStream::connect_with_config_async(raw_tcp, "localhost", &client_cfg).await
        else {
            return false;
        };
        let w_ok = tls_cli.write_all_async(b"ASYNC_REQ").await.is_ok()
            && tls_cli.flush_async().await.is_ok();
        let mut resp = [0u8; 9];
        let r_ok = tls_cli.read_exact_async(&mut resp).await.is_ok() && &resp == b"ASYNC_ACK";
        let shut_ok = tls_cli.shutdown_tls_async().await.is_ok();
        let srv_ok = server_task.await;
        w_ok && r_ok && shut_ok && srv_ok
    })
}

fn build_sec1_pem_without_public_key(pkcs8_pem: &str) -> String {
    let sk = P256SigningKey::from_pkcs8_pem(pkcs8_pem).expect("P256SigningKey 読込失敗");
    let scalar = sk.to_bytes();
    let mut der = Vec::with_capacity(51);
    der.extend_from_slice(&[0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20]);
    der.extend_from_slice(&*scalar);
    der.extend_from_slice(&[0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]);
    encode_pem("EC PRIVATE KEY", &der)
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

    // 4. TlsCertificate PEM エクスポート＆再読込 (PKCS#8 / SEC1 / チェーン) と同期・非同期ループバック
    let cert_a = TlsCertificate::create_self_signed("CN=localhost")
        .expect("TlsCertificate::create_self_signed 失敗");
    let debug_str = format!("{cert_a:?}");
    let debug_redacted =
        debug_str.contains("REDACTED") && !debug_str.contains("BEGIN PRIVATE KEY");
    let (cert_pem_a, key_pem_a) = cert_a.export_pem().expect("export_pem 失敗");
    let cert_only_pem = cert_a.to_cert_pem().expect("to_cert_pem 失敗");
    let pem_srv_cfg = Arc::new(
        TlsServerConfig::from_pem(&cert_pem_a, &key_pem_a)
            .expect("from_pem 失敗")
            .clone(),
    );
    let pem_sync_ok = verify_sync_loopback(&pem_srv_cfg, "PEM_SYNC_テスト");
    let pem_async_ok = verify_async_loopback(&pem_srv_cfg);

    let sec1_full_pem = P256SigningKey::from_pkcs8_pem(&key_pem_a)
        .expect("PKCS#8 -> P256SigningKey 失敗")
        .to_sec1_pem();
    let sec1_full_cfg = Arc::new(
        TlsServerConfig::from_pem(&cert_pem_a, &sec1_full_pem).expect("SEC1 読込失敗"),
    );
    let sec1_full_ok = verify_sync_loopback(&sec1_full_cfg, "SEC1_FULL_OK");

    let sec1_nopub_pem = build_sec1_pem_without_public_key(&key_pem_a);
    let sec1_nopub_cfg = Arc::new(
        TlsServerConfig::from_pem(&cert_pem_a, &sec1_nopub_pem)
            .expect("公開点省略 SEC1 読込失敗"),
    );
    let sec1_nopub_ok = verify_sync_loopback(&sec1_nopub_cfg, "SEC1_NOPUB_OK");

    let cert_ca = TlsCertificate::create_self_signed("CN=dotrs-dummy-ca")
        .expect("ダミー CA 証明書生成失敗");
    let ca_pem = cert_ca.to_cert_pem().expect("CA to_cert_pem 失敗");
    let chain_pem = format!("{cert_pem_a}{ca_pem}");
    let chain_cfg = Arc::new(
        TlsServerConfig::from_pem(&chain_pem, &key_pem_a).expect("チェーン PEM 読込失敗"),
    );
    let chain_ok = verify_sync_loopback(&chain_cfg, "CHAIN_PEM_OK");

    check(
        debug_redacted
            && cert_only_pem == cert_pem_a
            && pem_sync_ok
            && pem_async_ok
            && sec1_full_ok
            && sec1_nopub_ok
            && chain_ok,
        "System::Net::Security::TlsCertificate (PEM/SEC1/チェーン読込・エクスポート・同期/非同期通信)",
    );

    // 5. PFX (PKCS#12) エクスポート＆再読込・再 PEM エクスポート・ループバック通信
    let pfx_bytes = cert_a
        .export_pfx("dotrs-secret-123")
        .expect("export_pfx 失敗");
    let reloaded_pfx_cert = TlsCertificate::from_pfx(&pfx_bytes, "dotrs-secret-123")
        .expect("from_pfx 失敗");
    let reloaded_cert_pem = reloaded_pfx_cert
        .to_cert_pem()
        .expect("PFX 由来 to_cert_pem 失敗");
    let (pfx_out_cert_pem, pfx_out_key_pem) = reloaded_pfx_cert
        .export_pem()
        .expect("PFX 由来 export_pem 失敗");
    let pfx_srv_cfg = Arc::new(
        TlsServerConfig::from_pfx(&pfx_bytes, "dotrs-secret-123")
            .expect("TlsServerConfig::from_pfx 失敗"),
    );
    let pfx_loopback_ok = verify_sync_loopback(&pfx_srv_cfg, "PFX_LOOPBACK_OK");

    check(
        reloaded_cert_pem == cert_pem_a
            && pfx_out_cert_pem == cert_pem_a
            && pfx_out_key_pem.contains("BEGIN PRIVATE KEY")
            && pfx_loopback_ok,
        "System::Net::Security::TlsCertificate (PFX エクスポート・再読込・再PEM化・ループバック通信)",
    );

    // 6. 異常系（誤パスワード・空/破損データ・暗号化秘密鍵・別鍵ペア不一致の確実な拒否）
    let cert_b = TlsCertificate::create_self_signed("CN=localhost").expect("cert_b 生成失敗");
    let (_cert_pem_b, key_pem_b) = cert_b.export_pem().expect("cert_b export_pem 失敗");
    let key_b_sec1_nopub = build_sec1_pem_without_public_key(&key_pem_b);

    let wrong_pw_err = TlsCertificate::from_pfx(&pfx_bytes, "wrong-password").is_err();
    let empty_pfx_err = TlsCertificate::from_pfx(&[], "dotrs-secret-123").is_err();
    let corrupt_pfx_err = TlsCertificate::from_pfx(b"not-a-valid-pfx", "dotrs-secret-123").is_err();
    let empty_pem_err = TlsCertificate::from_pem("", &key_pem_a).is_err()
        && TlsCertificate::from_pem(&cert_pem_a, "").is_err();
    let corrupt_pem_err = TlsCertificate::from_pem(
        "-----BEGIN CERTIFICATE-----\n@@@@\n-----END CERTIFICATE-----\n",
        &key_pem_a,
    )
    .is_err();
    let corrupt_chain_second_err = TlsCertificate::from_pem(
        &format!("{cert_pem_a}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
        &key_pem_a,
    )
    .is_err();
    let encrypted_key_pem =
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQwwDgQITest\n-----END ENCRYPTED PRIVATE KEY-----\n";
    let encrypted_pem_err = TlsCertificate::from_pem(&cert_pem_a, encrypted_key_pem).is_err();
    let mismatch_pkcs8_err = TlsCertificate::from_pem(&cert_pem_a, &key_pem_b).is_err();
    let mismatch_sec1_nopub_err =
        TlsCertificate::from_pem(&cert_pem_a, &key_b_sec1_nopub).is_err();

    check(
        wrong_pw_err
            && empty_pfx_err
            && corrupt_pfx_err
            && empty_pem_err
            && corrupt_pem_err
            && corrupt_chain_second_err
            && encrypted_pem_err
            && mismatch_pkcs8_err
            && mismatch_sec1_nopub_err,
        "System::Net::Security::TlsCertificate (異常系: 誤パスワード・破損/暗号化PEM・別鍵ペア拒否)",
    );
}
