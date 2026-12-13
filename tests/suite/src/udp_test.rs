use core::time::Duration;
use dotrs_async::{CancellationToken, CancellationTokenSource, block_on};
use dotrs_core::System::Console;
use dotrs_core::System::IO::IoErrorKind;
use dotrs_net::System::Net::Sockets::UdpSocket;
use dotrs_net::System::Net::{Ipv4Addr, SocketAddr};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

pub fn run() {
    // 1. 同期・非同期ユニキャスト (127.0.0.1:0) と接続済み send/peek/recv 検証
    let receiver = UdpSocket::bind("127.0.0.1:0").expect("UDP 受信ソケットの bind に失敗しました");
    let receiver_addr = receiver.local_addr().expect("local_addr 取得失敗");
    let cloned = receiver.try_clone().expect("try_clone に失敗しました");
    let sender = UdpSocket::bind("127.0.0.1:0").expect("UDP 送信ソケットの bind に失敗しました");
    let sender_addr = sender.local_addr().expect("sender local_addr 取得失敗");

    let zero_timeout_err = receiver
        .set_read_timeout(Some(Duration::ZERO))
        .err()
        .map(|e| e.kind());
    let _ = receiver.set_nonblocking(true);
    let mut wb_buf = [0u8; 16];
    let wb_err = receiver.recv_from(&mut wb_buf).err().map(|e| e.kind());
    let _ = receiver.set_nonblocking(false);

    let msg_sync = "同期UDP日本語テスト".as_bytes();
    let sent_sync = sender
        .send_to(msg_sync, receiver_addr)
        .expect("send_to に失敗しました");
    let mut peek_buf = [0u8; 64];
    let (peek_n, peek_peer) = cloned
        .peek_from(&mut peek_buf)
        .expect("peek_from に失敗しました");
    let mut recv_buf = [0u8; 64];
    let (recv_n, recv_peer) = receiver
        .recv_from(&mut recv_buf)
        .expect("recv_from に失敗しました");
    let take_err_ok = receiver.take_error() == Ok(None);
    let unconn_sync_ok = sent_sync == msg_sync.len()
        && peek_n == msg_sync.len()
        && peek_peer == sender_addr
        && peek_buf.get(..peek_n) == Some(msg_sync)
        && recv_n == msg_sync.len()
        && recv_peer == sender_addr
        && recv_buf.get(..recv_n) == Some(msg_sync);

    sender
        .connect(receiver_addr)
        .expect("UDP connect に失敗しました");
    receiver
        .connect(sender_addr)
        .expect("UDP receiver connect に失敗しました");
    let peer_ok =
        sender.peer_addr() == Ok(receiver_addr) && receiver.peer_addr() == Ok(sender_addr);

    let msg_conn = "接続済みUDP応答".as_bytes();
    let sent_conn = sender.send(msg_conn).expect("send に失敗しました");
    let mut conn_peek_buf = [0u8; 64];
    let peek_conn_n = receiver
        .peek(&mut conn_peek_buf)
        .expect("peek に失敗しました");
    let mut conn_recv_buf = [0u8; 64];
    let recv_conn_n = receiver
        .recv(&mut conn_recv_buf)
        .expect("recv に失敗しました");

    check(
        receiver_addr.port() > 0
            && zero_timeout_err == Some(IoErrorKind::InvalidInput)
            && wb_err == Some(IoErrorKind::WouldBlock)
            && unconn_sync_ok
            && take_err_ok
            && peer_ok
            && sent_conn == msg_conn.len()
            && peek_conn_n == msg_conn.len()
            && conn_peek_buf.get(..peek_conn_n) == Some(msg_conn)
            && recv_conn_n == msg_conn.len()
            && conn_recv_buf.get(..recv_conn_n) == Some(msg_conn),
        "System::Net::Sockets::UdpSocket 同期ユニキャスト (send_to / peek_from / recv_from / connect)",
    );

    block_on(async {
        let async_rx = UdpSocket::bind_async("127.0.0.1:0")
            .await
            .expect("bind_async に失敗しました");
        let async_rx_addr = async_rx.local_addr().expect("async_rx local_addr 失敗");
        let async_tx = UdpSocket::bind_async("127.0.0.1:0")
            .await
            .expect("async_tx bind_async に失敗しました");
        let async_tx_addr = async_tx.local_addr().expect("async_tx local_addr 失敗");

        let payload1 = "非同期UDPユニキャスト往復".as_bytes();
        let sent1 = async_tx
            .send_to_async(payload1, async_rx_addr)
            .await
            .expect("send_to_async に失敗しました");
        let mut pbuf1 = [0u8; 64];
        let (pn1, pp1) = async_rx
            .peek_from_async(&mut pbuf1)
            .await
            .expect("peek_from_async に失敗しました");
        let mut rbuf1 = [0u8; 64];
        let (rn1, rp1) = async_rx
            .recv_from_async(&mut rbuf1)
            .await
            .expect("recv_from_async に失敗しました");

        async_tx
            .connect_async(async_rx_addr)
            .await
            .expect("connect_async に失敗しました");
        async_rx
            .connect_async(async_tx_addr)
            .await
            .expect("async_rx connect_async に失敗しました");

        let payload2 = "非同期接続済みUDPテスト".as_bytes();
        let sent2 = async_tx
            .send_async(payload2)
            .await
            .expect("send_async に失敗しました");
        let mut pbuf2 = [0u8; 64];
        let pn2 = async_rx
            .peek_async(&mut pbuf2)
            .await
            .expect("peek_async に失敗しました");
        let mut rbuf2 = [0u8; 64];
        let rn2 = async_rx
            .recv_async(&mut rbuf2)
            .await
            .expect("recv_async に失敗しました");

        check(
            sent1 == payload1.len()
                && pn1 == payload1.len()
                && pp1 == async_tx_addr
                && pbuf1.get(..pn1) == Some(payload1)
                && rn1 == payload1.len()
                && rp1 == async_tx_addr
                && rbuf1.get(..rn1) == Some(payload1)
                && sent2 == payload2.len()
                && pn2 == payload2.len()
                && pbuf2.get(..pn2) == Some(payload2)
                && rn2 == payload2.len()
                && rbuf2.get(..rn2) == Some(payload2),
            "System::Net::Sockets::UdpSocket 非同期ユニキャスト (bind_async / send_to_async / connect_async / recv_async)",
        );
    });

    // 2. キャンセルトークン中断およびキャンセル直後の同一ソケット再利用検証
    block_on(async {
        let sock_rx = UdpSocket::bind("127.0.0.1:0").expect("cancel rx bind 失敗");
        let rx_addr = sock_rx.local_addr().expect("cancel rx local_addr 失敗");
        let sock_tx = UdpSocket::bind("127.0.0.1:0").expect("cancel tx bind 失敗");
        let tx_addr = sock_tx.local_addr().expect("cancel tx local_addr 失敗");

        let cts = CancellationTokenSource::new();
        let token = cts.token();
        let start = dotrs_pal::now_micros();
        cts.cancel_after_ms(30);
        let mut buf = [0u8; 64];
        let canceled = sock_rx.recv_from_with_token_async(&mut buf, &token).await;
        let elapsed = dotrs_pal::now_micros().saturating_sub(start);
        let cancel_ok = canceled
            .err()
            .is_some_and(|e| e.kind() == IoErrorKind::OperationCanceled)
            && elapsed < 1_000_000;

        // キャンセル直後に同一ソケットへ送信し、同期 recv_from と非同期 recv_from_with_token_async が正常動作すること
        let msg_after_sync = b"UDP-REUSE-SYNC";
        let sent_a = sock_tx
            .send_to_with_token_async(msg_after_sync, rx_addr, &CancellationToken::none())
            .await
            .expect("send_to_with_token_async に失敗しました");
        let (recv_a, peer_a) = sock_rx
            .recv_from(&mut buf)
            .expect("キャンセル直後の同期 recv_from に失敗しました");
        let reuse_sync_ok = buf.get(..recv_a) == Some(msg_after_sync);

        let msg_after_async = b"UDP-REUSE-ASYNC";
        let sent_b = sock_tx
            .send_to_with_token_async(msg_after_async, rx_addr, &CancellationToken::none())
            .await
            .expect("2回目 send_to_with_token_async に失敗しました");
        let (recv_b, peer_b) = sock_rx
            .recv_from_with_token_async(&mut buf, &CancellationToken::none())
            .await
            .expect("キャンセル直後の recv_from_with_token_async に失敗しました");
        let reuse_async_ok = buf.get(..recv_b) == Some(msg_after_async);

        sock_tx.connect(rx_addr).expect("cancel tx connect 失敗");
        sock_rx.connect(tx_addr).expect("cancel rx connect 失敗");
        let sent_c = sock_tx
            .send_with_token_async(b"UDP-CONN-TOKEN", &CancellationToken::none())
            .await
            .expect("send_with_token_async に失敗しました");
        let recv_c = sock_rx
            .recv_with_token_async(&mut buf, &CancellationToken::none())
            .await
            .expect("recv_with_token_async に失敗しました");

        check(
            cancel_ok
                && sent_a == msg_after_sync.len()
                && recv_a == msg_after_sync.len()
                && peer_a == tx_addr
                && reuse_sync_ok
                && sent_b == msg_after_async.len()
                && peer_b == tx_addr
                && reuse_async_ok
                && sent_c == 14
                && recv_c == 14
                && buf.get(..recv_c) == Some(b"UDP-CONN-TOKEN"),
            "System::Net::Sockets::UdpSocket キャンセル中断と同一ソケット再利用",
        );
    });

    // 3. ソケットオプション (broadcast / ttl / multicast_ttl_v4 / multicast_loop_v4 / IPv6) 検証
    let opt_sock = UdpSocket::bind("127.0.0.1:0").expect("opt_sock bind 失敗");
    let broadcast_ok = opt_sock.set_broadcast(true).is_ok() && opt_sock.broadcast() == Ok(true);
    let ttl_ok = opt_sock.set_ttl(32).is_ok() && opt_sock.ttl() == Ok(32);
    let mcast_ttl_ok =
        opt_sock.set_multicast_ttl_v4(2).is_ok() && opt_sock.multicast_ttl_v4() == Ok(2);
    let mcast_loop_off_ok =
        opt_sock.set_multicast_loop_v4(false).is_ok() && opt_sock.multicast_loop_v4() == Ok(false);
    let mcast_loop_on_ok =
        opt_sock.set_multicast_loop_v4(true).is_ok() && opt_sock.multicast_loop_v4() == Ok(true);

    let v6_opts_ok = match UdpSocket::bind("[::1]:0") {
        Ok(v6_sock) => {
            v6_sock.set_ttl(24).is_ok()
                && v6_sock.ttl() == Ok(24)
                && v6_sock.set_multicast_hops_v6(3).is_ok()
                && v6_sock.multicast_hops_v6() == Ok(3)
                && v6_sock.set_multicast_loop_v6(true).is_ok()
                && v6_sock.multicast_loop_v6() == Ok(true)
                && v6_sock.set_multicast_if_v6(0).is_ok()
        }
        Err(_) => true,
    };

    check(
        broadcast_ok
            && ttl_ok
            && mcast_ttl_ok
            && mcast_loop_off_ok
            && mcast_loop_on_ok
            && v6_opts_ok,
        "System::Net::Sockets::UdpSocket オプション (broadcast / ttl / multicast_v4 / IPv6)",
    );

    // 4. 決定論的 IPv4 マルチキャストループバック検証 (外部 NIC 非依存)
    let group = Ipv4Addr::new(239, 255, 42, 99);
    let mcast_rx = UdpSocket::bind_with_reuse_addr("0.0.0.0:0", true)
        .expect("マルチキャスト受信ソケットの bind_with_reuse_addr に失敗しました");
    let mcast_port = mcast_rx
        .local_addr()
        .expect("mcast_rx local_addr 失敗")
        .port();
    mcast_rx
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("mcast_rx set_read_timeout 失敗");
    mcast_rx
        .join_multicast_v4(group, Ipv4Addr::LOCALHOST)
        .expect("join_multicast_v4 に失敗しました");

    let mcast_tx = UdpSocket::bind("127.0.0.1:0").expect("マルチキャスト送信ソケット bind 失敗");
    mcast_tx
        .set_multicast_if_v4(Ipv4Addr::LOCALHOST)
        .expect("set_multicast_if_v4 に失敗しました");
    mcast_tx
        .set_multicast_loop_v4(true)
        .expect("set_multicast_loop_v4 に失敗しました");
    mcast_tx
        .set_multicast_ttl_v4(1)
        .expect("set_multicast_ttl_v4 に失敗しました");

    let mcast_payload = "UDPマルチキャスト日本語テスト".as_bytes();
    let mcast_target = SocketAddr::from((group, mcast_port));
    let mcast_sent = mcast_tx
        .send_to(mcast_payload, mcast_target)
        .expect("マルチキャスト send_to に失敗しました");

    let mut mcast_buf = [0u8; 64];
    let (mcast_recv, _) = mcast_rx
        .recv_from(&mut mcast_buf)
        .expect("マルチキャスト recv_from に失敗しました");
    let leave_ok = mcast_rx
        .leave_multicast_v4(group, Ipv4Addr::LOCALHOST)
        .is_ok();

    check(
        mcast_sent == mcast_payload.len()
            && mcast_recv == mcast_payload.len()
            && mcast_buf.get(..mcast_recv) == Some(mcast_payload)
            && leave_ok,
        "System::Net::Sockets::UdpSocket IPv4 マルチキャストループバック (join / send_to / recv_from / leave)",
    );
}
