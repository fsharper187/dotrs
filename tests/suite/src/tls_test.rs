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
    ClientAuthPolicy, SslProtocols, TlsCertificate, TlsClientConfig, TlsServerConfig, TlsStream,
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
    let read_res = tls_client.read_to_string(&mut reply);
    let read_ok = read_res.is_ok();
    let joined = sync_srv.join();
    if !(proto_ok && write_ok && read_ok && joined && reply == "SECURE_ACK:復号成功") {
        Console::write_line(&format!(
            "DIAG sync_tls: proto={:?}, write_ok={write_ok}, read_res={read_res:?}, joined={joined}, reply={reply:?}",
            tls_client.negotiated_protocol()
        ));
    }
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

    run_step12_05_tests();
}

fn verify_custom_sync(
    server_cfg: &Arc<TlsServerConfig>,
    client_cfg: &TlsClientConfig,
    server_name: &str,
) -> (IoResult<(Option<String>, bool)>, IoResult<(Option<String>, bool)>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener bind 失敗");
    let addr = listener.local_addr().expect("local_addr 取得失敗");
    let srv_cfg = Arc::clone(server_cfg);
    let srv_res = Arc::new(dotrs_pal::Mutex::new(None));
    let srv_res_inner = Arc::clone(&srv_res);
    let srv = dotrs_pal::spawn_thread(move || {
        let (tcp, _) = listener.accept().expect("accept 失敗");
        let res = match TlsStream::accept(tcp, &srv_cfg) {
            Ok(mut tls_srv) => {
                let alpn = tls_srv.negotiated_alpn_str().map(String::from);
                let peer_ok = tls_srv.peer_certificate_present();
                let mut req = [0u8; 4];
                let io_res = tls_srv
                    .read_exact(&mut req)
                    .and_then(|()| {
                        if &req != b"PING" {
                            return Err(dotrs_core::System::IO::IoError::new(
                                IoErrorKind::InvalidData,
                                "PING 不一致",
                            ));
                        }
                        tls_srv.write_all(b"PONG")?;
                        tls_srv.flush()?;
                        tls_srv.shutdown_tls()
                    });
                io_res.map(|()| (alpn, peer_ok))
            }
            Err(e) => Err(e),
        };
        *srv_res_inner.lock() = Some(res);
    })
    .expect("スレッド起動失敗");

    let tcp_cli = TcpStream::connect(addr).expect("TCP 接続失敗");
    let cli_res = match TlsStream::connect_with_config(tcp_cli, server_name, client_cfg) {
        Ok(mut tls_cli) => {
            let alpn = tls_cli.negotiated_alpn_str().map(String::from);
            let peer_ok = tls_cli.peer_certificate_present();
            let io_res = tls_cli.write_all(b"PING").and_then(|()| {
                tls_cli.flush()?;
                let mut resp = [0u8; 4];
                tls_cli.read_exact(&mut resp)?;
                if &resp != b"PONG" {
                    return Err(dotrs_core::System::IO::IoError::new(
                        IoErrorKind::InvalidData,
                        "PONG 不一致",
                    ));
                }
                let _ = tls_cli.shutdown_tls();
                Ok(())
            });
            io_res.map(|()| (alpn, peer_ok))
        }
        Err(e) => Err(e),
    };
    let _ = srv.join();
    let srv_final = srv_res.lock().take().expect("サーバー結果未設定");
    (srv_final, cli_res)
}

fn run_step12_05_tests() {
    // 7. カスタム信頼ルート CA ＋ ホスト名検証 (danger_accept_invalid_certs 不使用)
    let srv_cert = TlsCertificate::create_self_signed("CN=localhost")
        .expect("サーバー証明書生成失敗");
    let srv_pem = srv_cert.to_cert_pem().expect("to_cert_pem 失敗");
    let srv_cfg_root = Arc::new(TlsServerConfig::from_certificate(srv_cert));
    let cli_cfg_root = TlsClientConfig::new()
        .add_root_certificate_pem(&srv_pem)
        .expect("add_root_certificate_pem 失敗");

    let (srv_ok_res, cli_ok_res) = verify_custom_sync(&srv_cfg_root, &cli_cfg_root, "localhost");
    let (srv_wrong_res, cli_wrong_res) =
        verify_custom_sync(&srv_cfg_root, &cli_cfg_root, "wrong.example");
    let _ = srv_wrong_res;
    check(
        srv_ok_res == Ok((None, false))
            && cli_ok_res == Ok((None, true))
            && cli_wrong_res
                .as_ref()
                .is_err_and(|e| e.kind() == IoErrorKind::AuthenticationFailed),
        "System::Net::Security::TlsClientConfig (カスタムルートCA検証・ホスト名一致成功/不一致拒否)",
    );

    // 8. mTLS (相互 TLS: Required 成功 / 未提示拒否 / 別証明書拒否 / Optional 未提示許可)
    let cli_cert = TlsCertificate::create_self_signed("CN=dotrs-client")
        .expect("クライアント証明書生成失敗");
    let cli_pem = cli_cert.to_cert_pem().expect("クライアント PEM 取得失敗");
    let bogus_cli_cert = TlsCertificate::create_self_signed("CN=bogus-client")
        .expect("無関係クライアント証明書生成失敗");

    let mtls_req_srv = Arc::new(
        TlsServerConfig::clone(&srv_cfg_root)
            .with_client_auth(ClientAuthPolicy::Required)
            .add_client_ca_pem(&cli_pem)
            .expect("add_client_ca_pem 失敗"),
    );
    let mtls_valid_cli = cli_cfg_root.clone().with_client_certificate(cli_cert);
    let (mtls_srv_ok, mtls_cli_ok) = verify_custom_sync(&mtls_req_srv, &mtls_valid_cli, "localhost");

    let (nocert_srv_res, nocert_cli_res) =
        verify_custom_sync(&mtls_req_srv, &cli_cfg_root, "localhost");
    let mtls_bogus_cli = cli_cfg_root
        .clone()
        .with_client_certificate(bogus_cli_cert);
    let (bogus_srv_res, bogus_cli_res) =
        verify_custom_sync(&mtls_req_srv, &mtls_bogus_cli, "localhost");

    let mtls_opt_srv = Arc::new(
        TlsServerConfig::clone(&srv_cfg_root)
            .with_client_auth(ClientAuthPolicy::Optional)
            .add_client_ca_pem(&cli_pem)
            .expect("Optional add_client_ca_pem 失敗"),
    );
    let (opt_srv_ok, opt_cli_ok) = verify_custom_sync(&mtls_opt_srv, &cli_cfg_root, "localhost");

    let mtls_passed = mtls_srv_ok == Ok((None, true))
        && mtls_cli_ok == Ok((None, true))
        && nocert_srv_res
            .as_ref()
            .is_err_and(|e| e.kind() == IoErrorKind::AuthenticationFailed)
        && nocert_cli_res.is_err()
        && bogus_srv_res
            .as_ref()
            .is_err_and(|e| e.kind() == IoErrorKind::AuthenticationFailed)
        && bogus_cli_res.is_err()
        && opt_srv_ok == Ok((None, false))
        && opt_cli_ok == Ok((None, true));
    if !mtls_passed {
        Console::write_line(&format!(
            "DIAG mTLS: srv_ok={mtls_srv_ok:?}, cli_ok={mtls_cli_ok:?}, nocert_srv={nocert_srv_res:?}, nocert_cli={nocert_cli_res:?}, bogus_srv={bogus_srv_res:?}, bogus_cli={bogus_cli_res:?}, opt_srv={opt_srv_ok:?}, opt_cli={opt_cli_ok:?}"
        ));
    }
    check(
        mtls_passed,
        "System::Net::Security::ClientAuthPolicy (mTLS Required 成功/未提示・不正証明書拒否 / Optional)",
    );

    // 9. ALPN ネゴシエーション (サーバー優先順選択・第2候補フォールバック・入力バリデーション)
    let empty_alpn_err = TlsClientConfig::new()
        .with_alpn_protocols(&[""])
        .err()
        .map(|e| e.kind())
        == Some(IoErrorKind::InvalidInput)
        && TlsServerConfig::clone(&srv_cfg_root)
            .with_alpn_protocols(&[""])
            .err()
            .map(|e| e.kind())
            == Some(IoErrorKind::InvalidInput);
    let long_256 = "a".repeat(256);
    let long_255 = "b".repeat(255);
    let len_validation_ok = TlsClientConfig::new()
        .with_alpn_protocols(&[&long_256])
        .err()
        .map(|e| e.kind())
        == Some(IoErrorKind::InvalidInput)
        && TlsServerConfig::clone(&srv_cfg_root)
            .with_alpn_protocols(&[&long_256])
            .err()
            .map(|e| e.kind())
            == Some(IoErrorKind::InvalidInput)
        && TlsClientConfig::new().with_alpn_protocols(&[&long_255]).is_ok();

    let srv_alpn_h2 = Arc::new(
        TlsServerConfig::clone(&srv_cfg_root)
            .with_alpn_protocols(&["h2", "http/1.1"])
            .expect("サーバー ALPN 設定失敗"),
    );
    let cli_alpn_both = cli_cfg_root
        .clone()
        .with_alpn_protocols(&["http/1.1", "h2"])
        .expect("クライアント ALPN 設定失敗");
    let (alpn_srv_1, alpn_cli_1) = verify_custom_sync(&srv_alpn_h2, &cli_alpn_both, "localhost");

    let srv_alpn_h1 = Arc::new(
        TlsServerConfig::clone(&srv_cfg_root)
            .with_alpn_protocols(&["http/1.1"])
            .expect("サーバー ALPN h1 設定失敗"),
    );
    let cli_alpn_h2_first = cli_cfg_root
        .clone()
        .with_alpn_protocols(&["h2", "http/1.1"])
        .expect("クライアント ALPN h2 設定失敗");
    let (alpn_srv_2, alpn_cli_2) =
        verify_custom_sync(&srv_alpn_h1, &cli_alpn_h2_first, "localhost");

    check(
        empty_alpn_err
            && len_validation_ok
            && alpn_srv_1 == Ok((Some(String::from("h2")), false))
            && alpn_cli_1 == Ok((Some(String::from("h2")), true))
            && alpn_srv_2 == Ok((Some(String::from("http/1.1")), false))
            && alpn_cli_2 == Ok((Some(String::from("http/1.1")), true)),
        "System::Net::Security::TlsStream (ALPN サーバー優先交渉・バリデーション)",
    );

    // 10. 非同期 accept_async / connect_with_config_async における mTLS + カスタムルート + ALPN 同時動作
    let async_srv_cfg = Arc::new(
        (*mtls_req_srv)
            .clone()
            .with_alpn_protocols(&["h2", "http/1.1"])
            .expect("非同期 mTLS+ALPN サーバー設定失敗"),
    );
    let async_cli_cfg = mtls_valid_cli
        .with_alpn_protocols(&["http/1.1", "h2"])
        .expect("非同期 mTLS+ALPN クライアント設定失敗");

    let async_combined_ok = dotrs_async::block_on(async {
        let Ok(listener) = TcpListener::bind_async("127.0.0.1:0").await else {
            return false;
        };
        let Ok(addr) = listener.local_addr() else {
            return false;
        };
        let srv_cfg_task = Arc::clone(&async_srv_cfg);
        let server_task = dotrs_async::Task::run(move || -> bool {
            dotrs_async::block_on(async move {
                let Ok((tcp, _)) = listener.accept_async().await else {
                    return false;
                };
                let Ok(mut tls_srv) = TlsStream::accept_async(tcp, &srv_cfg_task).await else {
                    return false;
                };
                if tls_srv.negotiated_alpn() != Some(b"h2")
                    || tls_srv.negotiated_alpn_str() != Some("h2")
                    || !tls_srv.peer_certificate_present()
                {
                    return false;
                }
                let mut buf = [0u8; 9];
                if tls_srv.read_exact_async(&mut buf).await.is_err() || &buf != b"MTLS_ALPN" {
                    return false;
                }
                if tls_srv.write_all_async(b"MTLS_PASS").await.is_err()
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
        let Ok(mut tls_cli) =
            TlsStream::connect_with_config_async(raw_tcp, "localhost", &async_cli_cfg).await
        else {
            return false;
        };
        let alpn_ok = tls_cli.negotiated_alpn() == Some(b"h2")
            && tls_cli.negotiated_alpn_str() == Some("h2")
            && tls_cli.peer_certificate_present();
        let io_ok = tls_cli.write_all_async(b"MTLS_ALPN").await.is_ok()
            && tls_cli.flush_async().await.is_ok();
        let mut ack = [0u8; 9];
        let ack_ok = tls_cli.read_exact_async(&mut ack).await.is_ok() && &ack == b"MTLS_PASS";
        let shut_ok = tls_cli.shutdown_tls_async().await.is_ok();
        let srv_ok = server_task.await;
        alpn_ok && io_ok && ack_ok && shut_ok && srv_ok
    });
    check(
        async_combined_ok,
        "System::Net::Security::TlsStream (非同期 mTLS + カスタムルートCA + ALPN 統合動作)",
    );

    // 11. SslProtocols::Tls13 明示指定における同期・非同期ループバック送受信
    let tls13_srv_cfg = Arc::new(TlsServerConfig::clone(&srv_cfg_root).with_protocols(SslProtocols::Tls13));
    let tls13_cli_cfg = cli_cfg_root.clone().with_protocols(SslProtocols::Tls13);
    let (tls13_srv_sync, tls13_cli_sync) = verify_custom_sync(&tls13_srv_cfg, &tls13_cli_cfg, "localhost");
    check(
        tls13_srv_sync == Ok((None, false)) && tls13_cli_sync == Ok((None, true)),
        "System::Net::Security::TlsStream (SslProtocols::Tls13 明示指定・同期ループバック)",
    );

    let async_tls13_ok = dotrs_async::block_on(async {
        let Ok(listener) = TcpListener::bind_async("127.0.0.1:0").await else {
            return false;
        };
        let Ok(addr) = listener.local_addr() else {
            return false;
        };
        let srv_cfg = Arc::clone(&tls13_srv_cfg);
        let srv_task = dotrs_async::Task::run(move || -> bool {
            dotrs_async::block_on(async move {
                let Ok((tcp, _)) = listener.accept_async().await else {
                    return false;
                };
                let Ok(mut tls_srv) = TlsStream::accept_async(tcp, &srv_cfg).await else {
                    return false;
                };
                if tls_srv.negotiated_protocol() != Some(SslProtocols::Tls13) {
                    return false;
                }
                let mut buf = [0u8; 12];
                if tls_srv.read_exact_async(&mut buf).await.is_err() || &buf != b"TLS13_ASYNC!" {
                    return false;
                }
                if tls_srv.write_all_async(b"TLS13_PONG!!").await.is_err()
                    || tls_srv.flush_async().await.is_err()
                {
                    return false;
                }
                let _ = tls_srv.shutdown_tls_async().await;
                let mut eof = [0u8; 4];
                matches!(tls_srv.read_async(&mut eof).await, Ok(0))
            })
        });
        let Ok(tcp) = TcpStream::connect_async(addr).await else {
            return false;
        };
        let Ok(mut tls_cli) =
            TlsStream::connect_with_config_async(tcp, "localhost", &tls13_cli_cfg).await
        else {
            return false;
        };
        let proto_ok = tls_cli.negotiated_protocol() == Some(SslProtocols::Tls13);
        let io_ok = tls_cli.write_all_async(b"TLS13_ASYNC!").await.is_ok()
            && tls_cli.flush_async().await.is_ok();
        let mut ack = [0u8; 12];
        let ack_ok = tls_cli.read_exact_async(&mut ack).await.is_ok() && &ack == b"TLS13_PONG!!";
        let shut_ok = tls_cli.shutdown_tls_async().await.is_ok();
        let srv_ok = srv_task.await;
        proto_ok && io_ok && ack_ok && shut_ok && srv_ok
    });
    check(
        async_tls13_ok,
        "System::Net::Security::TlsStream (SslProtocols::Tls13 明示指定・非同期ループバック)",
    );
}
