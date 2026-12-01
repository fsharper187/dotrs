use alloc::string::String;
use core::time::Duration;
use dotrs_core::System::Console;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoErrorKind, IoResult, Read, Write};
use dotrs_net::System::Net::Sockets::{Shutdown, TcpListener, TcpStream};
use dotrs_net::System::Net::{Dns, Ipv4Addr, SocketAddr};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

// MemoryStream (Vec<u8>) や File と同じ Write トレイト関数に TcpStream をそのまま渡せることを検証
fn write_frame(out: &mut impl Write, payload: &str) -> IoResult<()> {
    out.write_all(b"FRAME:")?;
    out.write_all(payload.as_bytes())?;
    out.flush()
}

pub fn run() {
    // 1. IP / SocketAddr 解析と DNS 名前解決 (localhost) の検証
    let parsed_v4 = "127.0.0.1:8080".parse::<SocketAddr>();
    let parsed_v6 = "[::1]:8080".parse::<SocketAddr>();
    let localhost_ips = Dns::get_host_addresses("localhost").unwrap_or_default();
    let empty_err = Dns::lookup_host("", 80).err().map(|e| e.kind());
    check(
        parsed_v4.is_ok()
            && parsed_v6.is_ok()
            && parsed_v4.unwrap().ip() == Ipv4Addr::LOCALHOST
            && !localhost_ips.is_empty()
            && localhost_ips.iter().all(|ip| ip.is_loopback())
            && empty_err == Some(IoErrorKind::InvalidInput),
        "System::Net::Dns / SocketAddr (名前解決・アドレス解析)",
    );

    // 2. 同期 TcpListener / TcpStream による双方向 UTF-8 送受信・TCP_NODELAY・EOF 検証
    let listener = TcpListener::bind("127.0.0.1:0").expect("TcpListener::bind に失敗しました");
    let server_addr = listener.local_addr().expect("local_addr 取得失敗");
    check(
        server_addr.port() > 0,
        "System::Net::Sockets::TcpListener::bind (動的ポート割当)",
    );

    let server_thread = dotrs_pal::spawn_thread(move || {
        let (mut server_stream, _) = listener.accept().expect("accept に失敗しました");
        let mut received = String::new();
        let _ = server_stream.read_to_string(&mut received);
        if received == "FRAME:日本語TCPテスト" {
            let _ = server_stream.write_all("ACK:受信完了".as_bytes());
            let _ = server_stream.flush();
        }
    })
    .expect("サーバースレッド起動失敗");

    let mut client = TcpStream::connect(server_addr).expect("TcpStream::connect に失敗しました");
    let nodelay_ok = client.set_nodelay(true).is_ok() && client.nodelay() == Ok(true);
    let peer_ok = client.peer_addr() == Ok(server_addr);
    let send_ok = write_frame(&mut client, "日本語TCPテスト").is_ok();
    let shutdown_ok = client.shutdown(Shutdown::Write).is_ok();

    let mut reply = String::new();
    let recv_ok = client.read_to_string(&mut reply).is_ok();
    let joined = server_thread.join();
    check(
        nodelay_ok
            && peer_ok
            && send_ok
            && shutdown_ok
            && recv_ok
            && joined
            && reply == "ACK:受信完了",
        "System::Net::Sockets::TcpStream (同期 Read / Write・TCP_NODELAY・Shutdown)",
    );

    // 3. 非ブロッキング WouldBlock 判定と未使用ポートへの connect_timeout 検証
    let nb_listener = TcpListener::bind("127.0.0.1:0").expect("nb_listener bind 失敗");
    let nb_addr = nb_listener.local_addr().expect("nb_addr 取得失敗");
    let mut nb_client = TcpStream::connect(nb_addr).expect("nb_client connect 失敗");
    let (_nb_server, _) = nb_listener.accept().expect("nb_listener accept 失敗");

    let _ = nb_client.set_nonblocking(true);
    let mut probe = [0u8; 8];
    let wb_err = nb_client.read(&mut probe).err().map(|e| e.kind());
    let _ = nb_client.set_nonblocking(false);

    let closed_addr = {
        let temp = TcpListener::bind("127.0.0.1:0").expect("temp bind 失敗");
        temp.local_addr().expect("temp addr 取得失敗")
    };
    let timeout_err = TcpStream::connect_timeout(&closed_addr, Duration::from_millis(60))
        .err()
        .map(|e| e.kind());
    check(
        wb_err == Some(IoErrorKind::WouldBlock)
            && matches!(
                timeout_err,
                Some(IoErrorKind::ConnectionRefused | IoErrorKind::TimedOut)
            ),
        "System::Net::Sockets エラー制御 (WouldBlock / connect_timeout)",
    );

    // 4. 非同期 Dns / bind_async / connect_async / accept_async / AsyncRead・AsyncWrite 検証
    dotrs_async::block_on(async {
        let resolved = Dns::lookup_host_async("localhost", 443)
            .await
            .unwrap_or_default();
        check(
            !resolved.is_empty() && resolved.iter().all(|sa| sa.port() == 443),
            "System::Net::Dns::lookup_host_async (非同期名前解決)",
        );

        let async_listener = TcpListener::bind_async("127.0.0.1:0")
            .await
            .expect("bind_async 失敗");
        let port = async_listener.local_addr().expect("local_addr 失敗").port();

        let mut async_client = TcpStream::connect_async(("127.0.0.1", port))
            .await
            .expect("connect_async 失敗");
        let (mut async_server, client_peer) = async_listener
            .accept_async()
            .await
            .expect("accept_async 失敗");

        let mut client_writer = async_client.try_clone().expect("try_clone 失敗");
        let w1 = client_writer
            .write_all_async("非同期リクエスト".as_bytes())
            .await;
        let _ = client_writer.flush_async().await;
        let _ = client_writer.shutdown(Shutdown::Write);

        let mut server_req = String::new();
        let r1 = async_server.read_to_string_async(&mut server_req).await;
        let w2 = async_server
            .write_all_async("非同期レスポンスOK".as_bytes())
            .await;
        let _ = async_server.flush_async().await;
        drop(async_server);

        let mut client_resp = String::new();
        let r2 = async_client.read_to_string_async(&mut client_resp).await;

        check(
            client_peer == async_client.local_addr().unwrap()
                && w1.is_ok()
                && r1.is_ok()
                && w2.is_ok()
                && r2.is_ok()
                && server_req == "非同期リクエスト"
                && client_resp == "非同期レスポンスOK",
            "System::Net::Sockets 非同期通信 (connect_async / accept_async / AsyncRead・Write)",
        );
    });
}
