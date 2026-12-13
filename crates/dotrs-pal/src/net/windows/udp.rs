use super::{
    IPPROTO_UDP, SOCK_DGRAM, SOCKET_ERROR, WSAEADDRNOTAVAIL, addr_family, connect, getsockname,
    last_wsa_error, open_wsa_socket, query_socket_addr, socket_addr_to_raw,
};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// 指定されたリモートエンドポイントへの送信経路で使われるローカル IP アドレスを取得します。
pub fn local_ip_for(remote: &SocketAddr) -> Result<IpAddr, u32> {
    let mut target = *remote;
    if target.port() == 0 {
        target.set_port(80);
    }

    let sock = open_wsa_socket(addr_family(&target), SOCK_DGRAM, IPPROTO_UDP)?;
    let (raw, raw_len) = socket_addr_to_raw(&target);
    let rc = unsafe { connect(sock.0, raw.bytes.as_ptr().cast(), raw_len) };
    if rc == SOCKET_ERROR {
        return Err(last_wsa_error());
    }

    let local = query_socket_addr(sock.0, getsockname)?;
    let ip = local.ip();
    if ip.is_unspecified() {
        return Err(WSAEADDRNOTAVAIL);
    }
    Ok(ip)
}

/// 既定ルーティングで使われるプライマリ IPv4 ローカルアドレスを取得します。
pub fn primary_local_ipv4() -> Result<Ipv4Addr, u32> {
    let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 80));
    match local_ip_for(&target)? {
        IpAddr::V4(ip) => Ok(ip),
        IpAddr::V6(_) => Err(WSAEADDRNOTAVAIL),
    }
}

/// 既定ルーティングで使われるプライマリ IPv6 ローカルアドレスを取得します。
pub fn primary_local_ipv6() -> Result<Ipv6Addr, u32> {
    let target = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
        80,
        0,
        0,
    ));
    match local_ip_for(&target)? {
        IpAddr::V6(ip) => Ok(ip),
        IpAddr::V4(_) => Err(WSAEADDRNOTAVAIL),
    }
}

/// 既定ルーティングで使われるプライマリローカル IP アドレス（IPv4 優先、失敗時は IPv6）を取得します。
pub fn primary_local_ip() -> Result<IpAddr, u32> {
    primary_local_ipv4()
        .map(IpAddr::V4)
        .or_else(|_| primary_local_ipv6().map(IpAddr::V6))
}
