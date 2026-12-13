use alloc::format;
use alloc::string::String;
use core::time::Duration;
use dotrs_async::{CancellationToken, CancellationTokenSource, Task};
use dotrs_core::System::Console;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoErrorKind, IoResult, Read, Write};
use dotrs_net::System::Net::Sockets::{
    Shutdown, TcpListener, TcpStream, local_ip_for, primary_local_ip, primary_local_ipv4,
    primary_local_ipv6,
};
use dotrs_net::System::Net::{
    Dns, IPNetwork, IpAddr, IpNetworkError, Ipv4Addr, Ipv6Addr, SocketAddr,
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

    // 5. System::Net::IPNetwork (CIDR 解析・正規化・境界・包含・異常系) 検証
    let v4_all = IPNetwork::parse("192.168.1.45/0").expect("v4 /0 解析失敗");
    let v4_24 = IPNetwork::parse("192.168.1.45/24").expect("v4 /24 解析失敗");
    let v4_32 = "10.0.0.7/32".parse::<IPNetwork>().expect("v4 /32 解析失敗");
    let v4_16 = IPNetwork::parse("192.168.99.1/16").expect("v4 /16 解析失敗");

    let v6_all = IPNetwork::parse("2001:db8::1/0").expect("v6 /0 解析失敗");
    let v6_32 = IPNetwork::parse("2001:db8:abcd::1/32").expect("v6 /32 解析失敗");
    let v6_64 = IPNetwork::parse("2001:db8:0:0:1234::5/64").expect("v6 /64 解析失敗");
    let v6_128 = IPNetwork::parse("::1/128").expect("v6 /128 解析失敗");

    let v4_ok = v4_all.is_ipv4()
        && !v4_all.is_ipv6()
        && v4_all.network_address() == IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))
        && v4_all.netmask_v4() == Some(Ipv4Addr::new(0, 0, 0, 0))
        && v4_all.broadcast_v4() == Some(Ipv4Addr::new(255, 255, 255, 255))
        && v4_all.last_address() == IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255))
        && format!("{v4_24}") == "192.168.1.0/24"
        && v4_24.base_address() == IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0))
        && v4_24.prefix_length() == 24
        && v4_24.netmask_v4() == Some(Ipv4Addr::new(255, 255, 255, 0))
        && v4_24.broadcast_v4() == Some(Ipv4Addr::new(192, 168, 1, 255))
        && v4_32.last_address() == IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));

    let v6_ok = v6_all.is_ipv6()
        && !v6_all.is_ipv4()
        && v6_all.network_address() == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        && v6_all.netmask_v4().is_none()
        && v6_all.broadcast_v4().is_none()
        && v6_all.last_address()
            == IpAddr::V6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap())
        && format!("{v6_32}") == "2001:db8::/32"
        && format!("{v6_64}") == "2001:db8::/64"
        && v6_128.last_address() == IpAddr::V6(Ipv6Addr::LOCALHOST);

    let contains_ok = v4_all.contains(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
        && !v4_all.contains(IpAddr::V6(Ipv6Addr::LOCALHOST))
        && v4_24.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)))
        && v4_24.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 255)))
        && !v4_24.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1)))
        && v4_32.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)))
        && !v4_32.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)))
        && v6_32.contains(IpAddr::V6("2001:db8:ffff::1".parse().unwrap()))
        && !v6_32.contains(IpAddr::V6("2001:db9::1".parse().unwrap()))
        && !v6_32.contains(IpAddr::V4(Ipv4Addr::LOCALHOST))
        && v4_all.contains_network(&v4_16)
        && v4_16.contains_network(&v4_24)
        && v4_24.contains_network(&v4_24)
        && !v4_24.contains_network(&v4_16)
        && !v4_24.contains_network(&v4_32)
        && !v4_all.contains_network(&v6_32)
        && v6_all.contains_network(&v6_32)
        && v6_32.contains_network(&v6_64);

    let err_ok = IPNetwork::parse("") == Err(IpNetworkError::Empty)
        && IPNetwork::parse("192.168.1.0") == Err(IpNetworkError::MissingPrefixLength)
        && IPNetwork::parse("999.1.1.1/24") == Err(IpNetworkError::InvalidAddress)
        && IPNetwork::parse("192.168.1.0/33") == Err(IpNetworkError::InvalidPrefixLength)
        && IPNetwork::parse("2001:db8::/129") == Err(IpNetworkError::InvalidPrefixLength)
        && IPNetwork::parse("192.168.1.0/") == Err(IpNetworkError::InvalidPrefixLength)
        && !format!("{}", IpNetworkError::InvalidPrefixLength).is_empty();

    check(
        v4_ok && v6_ok && contains_ok && err_ok,
        "System::Net::IPNetwork (IPv4/IPv6 CIDR 正規化・包含判定・異常系)",
    );

    // 6. プライマリローカル IP 取得 (local_ip_for / primary_local_ip*) 検証
    let loopback_80: SocketAddr = "127.0.0.1:80".parse().unwrap();
    let loopback_0: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let local_80_ok = local_ip_for(&loopback_80) == Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let local_0_ok = local_ip_for(&loopback_0) == Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let primary_ip_ok = match primary_local_ip() {
        Ok(ip) => !ip.is_unspecified(),
        Err(_) => true,
    };
    let primary_v4_ok = match primary_local_ipv4() {
        Ok(ip) => !ip.is_unspecified(),
        Err(_) => true,
    };
    let primary_v6_ok = match primary_local_ipv6() {
        Ok(ip) => !ip.is_unspecified(),
        Err(_) => true,
    };
    check(
        local_80_ok && local_0_ok && primary_ip_ok && primary_v4_ok && primary_v6_ok,
        "System::Net::Sockets プライマリローカル IP 取得 (local_ip_for / primary_local_ip*)",
    );

    // 7. TcpListener / TcpStream オプション (SO_REUSEADDR / TTL / Keep-Alive) 検証
    let opt_listener = TcpListener::bind_with_reuse_addr("127.0.0.1:0", true)
        .expect("bind_with_reuse_addr に失敗しました");
    let opt_addr = opt_listener.local_addr().expect("opt_addr 取得失敗");
    let listener_ttl_ok = opt_listener.set_ttl(64).is_ok() && opt_listener.ttl() == Ok(64);
    let opt_client = TcpStream::connect(opt_addr).expect("opt_client connect 失敗");
    let (_opt_server, _) = opt_listener.accept().expect("opt_listener accept 失敗");
    let stream_ttl_ok = opt_client.set_ttl(48).is_ok() && opt_client.ttl() == Ok(48);
    let ka_on_ok = opt_client.set_keepalive(true).is_ok() && opt_client.keepalive() == Ok(true);
    let ka_off_ok = opt_client.set_keepalive(false).is_ok() && opt_client.keepalive() == Ok(false);
    let ka_time_ok = opt_client
        .set_keepalive_time(Duration::from_secs(15))
        .is_ok()
        && opt_client.keepalive() == Ok(true);
    let ka_zero_err = opt_client
        .set_keepalive_time(Duration::ZERO)
        .err()
        .map(|e| e.kind())
        == Some(IoErrorKind::InvalidInput);
    check(
        listener_ttl_ok && stream_ttl_ok && ka_on_ok && ka_off_ok && ka_time_ok && ka_zero_err,
        "System::Net::Sockets TCP オプション (bind_with_reuse_addr / TTL / Keep-Alive)",
    );

    // 8. accept_with_token_async / connect_with_token_async / read_with_token_async / write_with_token_async 検証
    dotrs_async::block_on(async {
        let cancel_listener = TcpListener::bind("127.0.0.1:0").expect("cancel_listener bind 失敗");
        let cancel_addr = cancel_listener.local_addr().expect("cancel_addr 取得失敗");

        let cts = CancellationTokenSource::new();
        let token = cts.token();
        let accept_start = dotrs_pal::now_micros();
        cts.cancel_after_ms(30);
        let canceled_accept = cancel_listener.accept_with_token_async(&token).await;
        let accept_elapsed = dotrs_pal::now_micros().saturating_sub(accept_start);
        let accept_cancel_ok = canceled_accept
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::OperationCanceled)
            && accept_elapsed < 1_000_000;

        // キャンセル直後に同一リスナーで通常 connect + accept_async が壊れず成功することを検証
        let (conn_res, acc_res) = Task::when_all(
            TcpStream::connect_with_token_async(cancel_addr, &CancellationToken::none()),
            cancel_listener.accept_async(),
        )
        .await;
        let conn_client = conn_res.expect("キャンセル後の connect_with_token_async に失敗しました");
        let (conn_server, _) = acc_res.expect("キャンセル後の accept_async に失敗しました");

        let cts_read = CancellationTokenSource::new();
        let read_token = cts_read.token();
        let read_start = dotrs_pal::now_micros();
        cts_read.cancel_after_ms(30);
        let mut recv_buf = [0u8; 32];
        let canceled_read = conn_server
            .read_with_token_async(&mut recv_buf, &read_token)
            .await;
        let read_elapsed = dotrs_pal::now_micros().saturating_sub(read_start);
        let read_cancel_ok = canceled_read
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::OperationCanceled)
            && read_elapsed < 1_000_000;

        let written = conn_client
            .write_with_token_async(b"PING-CANCEL-OK", &CancellationToken::none())
            .await
            .expect("write_with_token_async に失敗しました");
        let read_n = conn_server
            .read_with_token_async(&mut recv_buf, &CancellationToken::none())
            .await
            .expect("キャンセル後の read_with_token_async に失敗しました");

        check(
            accept_cancel_ok
                && read_cancel_ok
                && written == 14
                && recv_buf.get(..read_n) == Some(b"PING-CANCEL-OK"),
            "System::Net::Sockets キャンセル対応 (accept / connect / read / write_with_token_async)",
        );
    });
}
