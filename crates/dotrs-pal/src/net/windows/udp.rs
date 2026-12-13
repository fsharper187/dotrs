use super::super::{IpMreq, Ipv6Mreq, SockAddrStorage, deadline_from_ms, effective_timeout_ms};
use super::{
    AF_INET6, IP_TTL, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_UDP, IPV6_UNICAST_HOPS, MSG_PEEK,
    OwnedSocket, RawSocketHandle, SO_RCVTIMEO, SO_REUSEADDR, SO_SNDTIMEO, SOCK_DGRAM, SOCKET_ERROR,
    SOL_SOCKET, SocketCancel, WSAEADDRNOTAVAIL, WSAECANCELLED, WSAEINTR, WSAEINVAL, WSAEWOULDBLOCK,
    addr_family, bind, check_rc, connect, ensure_initialized, get_socket_error_raw, getpeername,
    getsockname, getsockopt, last_wsa_error, open_wsa_socket, query_socket_addr, recv, send,
    sendto, set_fionbio_raw, set_sockopt_raw, sockaddr_ptr_to_socket_addr, socket_addr_to_raw,
    wait_io_or_cancel,
};
use core::ffi::c_void;
use core::fmt;
use core::mem::size_of;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const SO_BROADCAST: i32 = 0x0020;

// Winsock2 (<ws2ipdef.h>) のマルチキャスト定数（古い Winsock1 定数 2..=5 とは異なるため厳守）
const IP_MULTICAST_IF: i32 = 9;
const IP_MULTICAST_TTL: i32 = 10;
const IP_MULTICAST_LOOP: i32 = 11;
const IP_ADD_MEMBERSHIP: i32 = 12;
const IP_DROP_MEMBERSHIP: i32 = 13;

const IPV6_MULTICAST_IF: i32 = 9;
const IPV6_MULTICAST_HOPS: i32 = 10;
const IPV6_MULTICAST_LOOP: i32 = 11;
const IPV6_ADD_MEMBERSHIP: i32 = 12;
const IPV6_DROP_MEMBERSHIP: i32 = 13;

const WSAEMSGSIZE: u32 = 10040;

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn recvfrom(
        s: RawSocketHandle,
        buf: *mut u8,
        len: i32,
        flags: i32,
        from: *mut c_void,
        fromlen: *mut i32,
    ) -> i32;
}

fn set_opt_val<T>(handle: RawSocketHandle, level: i32, opt: i32, val: &T) -> Result<(), u32> {
    let ptr = (val as *const T).cast::<u8>();
    let len = i32::try_from(size_of::<T>()).map_err(|_| WSAEINVAL)?;
    check_rc(unsafe { super::setsockopt(handle, level, opt, ptr, len) })
}

fn get_opt_int(handle: RawSocketHandle, level: i32, opt: i32) -> Result<i32, u32> {
    let mut buf = [0u8; 4];
    let mut len = size_of::<[u8; 4]>() as i32;
    check_rc(unsafe { getsockopt(handle, level, opt, buf.as_mut_ptr(), &mut len) })?;
    match len {
        1 => Ok(i32::from(buf.first().copied().unwrap_or(0))),
        4 => Ok(i32::from_ne_bytes(buf)),
        _ => Err(WSAEINVAL),
    }
}

struct UdpNonBlockingGuard<'a> {
    sock: &'a RawUdpSocket,
    restore_blocking: bool,
}

impl<'a> UdpNonBlockingGuard<'a> {
    fn enter(sock: &'a RawUdpSocket) -> Result<Self, u32> {
        let was_nb = sock.nonblocking.load(Ordering::Acquire);
        if !was_nb {
            set_fionbio_raw(sock.sock.0, true)?;
        }
        Ok(Self {
            sock,
            restore_blocking: !was_nb,
        })
    }
}

impl Drop for UdpNonBlockingGuard<'_> {
    fn drop(&mut self) {
        if self.restore_blocking {
            let _ = set_fionbio_raw(self.sock.sock.0, false);
        }
    }
}

/// OS UDP ソケットハンドルの RAII ラッパー（Drop 時に自動で closesocket されます）
pub struct RawUdpSocket {
    sock: OwnedSocket,
    family: i32,
    nonblocking: AtomicBool,
    read_timeout_ms: AtomicU32,
    write_timeout_ms: AtomicU32,
}

// 独立したソケットハンドルと Atomic な状態管理のみを保持し、Winsock2 呼び出しはスレッド間で共有可能。
unsafe impl Send for RawUdpSocket {}
unsafe impl Sync for RawUdpSocket {}

impl fmt::Debug for RawUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawUdpSocket")
            .field("handle", &self.sock.0)
            .finish()
    }
}

impl RawUdpSocket {
    fn from_owned(sock: OwnedSocket, family: i32) -> Self {
        Self {
            sock,
            family,
            nonblocking: AtomicBool::new(false),
            read_timeout_ms: AtomicU32::new(0),
            write_timeout_ms: AtomicU32::new(0),
        }
    }

    const fn ttl_opt(&self) -> (i32, i32) {
        if self.family == AF_INET6 {
            (IPPROTO_IPV6, IPV6_UNICAST_HOPS)
        } else {
            (IPPROTO_IP, IP_TTL)
        }
    }

    /// 指定アドレスにバインドされた UDP ソケットを生成します。
    pub fn bind(addr: &SocketAddr, reuse_addr: bool) -> Result<Self, u32> {
        ensure_initialized()?;
        let family = addr_family(addr);
        let raw_sock = open_wsa_socket(family, SOCK_DGRAM, IPPROTO_UDP)?;
        let sock = Self::from_owned(raw_sock, family);
        if reuse_addr {
            set_sockopt_raw(sock.sock.0, SOL_SOCKET, SO_REUSEADDR, 1)?;
        }
        let (raw, raw_len) = socket_addr_to_raw(addr);
        check_rc(unsafe { bind(sock.sock.0, raw.bytes.as_ptr().cast(), raw_len) })?;
        Ok(sock)
    }

    /// UDP ソケットの既定リモートアドレスを設定します。
    pub fn connect(&self, addr: &SocketAddr) -> Result<(), u32> {
        let (raw, raw_len) = socket_addr_to_raw(addr);
        check_rc(unsafe { connect(self.sock.0, raw.bytes.as_ptr().cast(), raw_len) })
    }

    fn try_send_to_once(&self, buf: &[u8], target: &SocketAddr) -> Result<usize, u32> {
        let len = i32::try_from(buf.len()).map_err(|_| WSAEINVAL)?;
        let (raw, raw_len) = socket_addr_to_raw(target);
        let n = unsafe {
            sendto(
                self.sock.0,
                buf.as_ptr(),
                len,
                0,
                raw.bytes.as_ptr().cast(),
                raw_len,
            )
        };
        if n == SOCKET_ERROR {
            Err(last_wsa_error())
        } else {
            Ok(n as usize)
        }
    }

    /// 指定宛先へデータグラムを送信します。
    pub fn send_to(&self, buf: &[u8], target: &SocketAddr) -> Result<usize, u32> {
        loop {
            match self.try_send_to_once(buf, target) {
                Ok(n) => return Ok(n),
                Err(err) if err == WSAEINTR => continue,
                Err(err) => return Err(err),
            }
        }
    }

    fn try_recv_from_once(&self, buf: &mut [u8], flags: i32) -> Result<(usize, SocketAddr), u32> {
        let len = buf.len().min(i32::MAX as usize) as i32;
        let mut storage = SockAddrStorage { bytes: [0u8; 128] };
        let mut addr_len = size_of::<SockAddrStorage>() as i32;
        let n = unsafe {
            recvfrom(
                self.sock.0,
                buf.as_mut_ptr(),
                len,
                flags,
                storage.bytes.as_mut_ptr().cast(),
                &mut addr_len,
            )
        };
        if n == SOCKET_ERROR {
            let err = last_wsa_error();
            if (flags & MSG_PEEK) != 0 && err == WSAEMSGSIZE {
                let peer = unsafe {
                    sockaddr_ptr_to_socket_addr(storage.bytes.as_ptr(), addr_len.max(0) as usize)
                }?;
                return Ok((len as usize, peer));
            }
            return Err(err);
        }
        let peer = unsafe {
            sockaddr_ptr_to_socket_addr(storage.bytes.as_ptr(), addr_len.max(0) as usize)
        }?;
        Ok((n as usize, peer))
    }

    fn recv_from_flags(&self, buf: &mut [u8], flags: i32) -> Result<(usize, SocketAddr), u32> {
        loop {
            match self.try_recv_from_once(buf, flags) {
                Ok(pair) => return Ok(pair),
                Err(err) if err == WSAEINTR => continue,
                Err(err) => return Err(err),
            }
        }
    }

    /// データグラムと送信元アドレスを受信します。
    pub fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), u32> {
        self.recv_from_flags(buf, 0)
    }

    /// 受信キューから取り出さずにデータグラムと送信元アドレスを覗き見ます。
    pub fn peek_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), u32> {
        self.recv_from_flags(buf, MSG_PEEK)
    }

    fn try_send_once(&self, buf: &[u8]) -> Result<usize, u32> {
        let len = i32::try_from(buf.len()).map_err(|_| WSAEINVAL)?;
        let n = unsafe { send(self.sock.0, buf.as_ptr(), len, 0) };
        if n == SOCKET_ERROR {
            Err(last_wsa_error())
        } else {
            Ok(n as usize)
        }
    }

    /// 接続済みリモートアドレスへデータグラムを送信します。
    pub fn send(&self, buf: &[u8]) -> Result<usize, u32> {
        loop {
            match self.try_send_once(buf) {
                Ok(n) => return Ok(n),
                Err(err) if err == WSAEINTR => continue,
                Err(err) => return Err(err),
            }
        }
    }

    fn try_recv_once(&self, buf: &mut [u8], flags: i32) -> Result<usize, u32> {
        let len = buf.len().min(i32::MAX as usize) as i32;
        let n = unsafe { recv(self.sock.0, buf.as_mut_ptr(), len, flags) };
        if n == SOCKET_ERROR {
            let err = last_wsa_error();
            if (flags & MSG_PEEK) != 0 && err == WSAEMSGSIZE {
                return Ok(len as usize);
            }
            return Err(err);
        }
        Ok(n as usize)
    }

    fn recv_flags(&self, buf: &mut [u8], flags: i32) -> Result<usize, u32> {
        loop {
            match self.try_recv_once(buf, flags) {
                Ok(n) => return Ok(n),
                Err(err) if err == WSAEINTR => continue,
                Err(err) => return Err(err),
            }
        }
    }

    /// 接続済みリモートアドレスからデータグラムを受信します。
    pub fn recv(&self, buf: &mut [u8]) -> Result<usize, u32> {
        self.recv_flags(buf, 0)
    }

    /// 接続済みリモートアドレスからのデータグラムを消費せずに覗き見ます。
    pub fn peek(&self, buf: &mut [u8]) -> Result<usize, u32> {
        self.recv_flags(buf, MSG_PEEK)
    }

    fn poll_op<T>(
        &self,
        watch_read: bool,
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
        mut op: impl FnMut() -> Result<T, u32>,
    ) -> Result<T, u32> {
        if cancel.is_cancelled() {
            return Err(WSAECANCELLED);
        }
        let slot = if watch_read {
            &self.read_timeout_ms
        } else {
            &self.write_timeout_ms
        };
        let deadline_ns = deadline_from_ms(effective_timeout_ms(timeout_ms, slot));
        loop {
            wait_io_or_cancel(
                self.sock.0,
                watch_read,
                !watch_read,
                false,
                deadline_ns,
                Some(cancel),
            )?;
            let res = {
                let _nb = UdpNonBlockingGuard::enter(self)?;
                op()
            };
            match res {
                Ok(val) => return Ok(val),
                Err(err) if err == WSAEINTR || err == WSAEWOULDBLOCK => continue,
                Err(err) => return Err(err),
            }
        }
    }

    /// キャンセル監視付きでデータグラムと送信元アドレスを受信します。
    pub fn recv_from_cancellable(
        &self,
        buf: &mut [u8],
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<(usize, SocketAddr), u32> {
        self.poll_op(true, timeout_ms, cancel, || self.try_recv_from_once(buf, 0))
    }

    /// キャンセル監視付きで接続済み相手からデータグラムを受信します。
    pub fn recv_cancellable(
        &self,
        buf: &mut [u8],
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        self.poll_op(true, timeout_ms, cancel, || self.try_recv_once(buf, 0))
    }

    /// キャンセル監視付きで指定宛先へデータグラムを送信します。
    pub fn send_to_cancellable(
        &self,
        buf: &[u8],
        target: &SocketAddr,
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        self.poll_op(false, timeout_ms, cancel, || {
            self.try_send_to_once(buf, target)
        })
    }

    /// キャンセル監視付きで接続済み相手へデータグラムを送信します。
    pub fn send_cancellable(
        &self,
        buf: &[u8],
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        self.poll_op(false, timeout_ms, cancel, || self.try_send_once(buf))
    }

    pub fn local_addr(&self) -> Result<SocketAddr, u32> {
        query_socket_addr(self.sock.0, getsockname)
    }

    pub fn peer_addr(&self) -> Result<SocketAddr, u32> {
        query_socket_addr(self.sock.0, getpeername)
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), u32> {
        set_fionbio_raw(self.sock.0, nonblocking)?;
        self.nonblocking.store(nonblocking, Ordering::Release);
        Ok(())
    }

    fn set_timeout(&self, opt: i32, slot: &AtomicU32, timeout_ms: Option<u32>) -> Result<(), u32> {
        let val = timeout_ms.unwrap_or(0);
        set_sockopt_raw(self.sock.0, SOL_SOCKET, opt, val as i32)?;
        slot.store(val, Ordering::Release);
        Ok(())
    }

    pub fn set_read_timeout(&self, timeout_ms: Option<u32>) -> Result<(), u32> {
        self.set_timeout(SO_RCVTIMEO, &self.read_timeout_ms, timeout_ms)
    }

    pub fn set_write_timeout(&self, timeout_ms: Option<u32>) -> Result<(), u32> {
        self.set_timeout(SO_SNDTIMEO, &self.write_timeout_ms, timeout_ms)
    }

    pub fn take_error(&self) -> Result<Option<u32>, u32> {
        get_socket_error_raw(self.sock.0)
    }

    pub fn set_broadcast(&self, broadcast: bool) -> Result<(), u32> {
        set_sockopt_raw(self.sock.0, SOL_SOCKET, SO_BROADCAST, i32::from(broadcast))
    }

    pub fn broadcast(&self) -> Result<bool, u32> {
        get_opt_int(self.sock.0, SOL_SOCKET, SO_BROADCAST).map(|v| v != 0)
    }

    pub fn set_ttl(&self, ttl: u32) -> Result<(), u32> {
        let val = i32::try_from(ttl).map_err(|_| WSAEINVAL)?;
        let (lvl, opt) = self.ttl_opt();
        set_sockopt_raw(self.sock.0, lvl, opt, val)
    }

    pub fn ttl(&self) -> Result<u32, u32> {
        let (lvl, opt) = self.ttl_opt();
        let val = get_opt_int(self.sock.0, lvl, opt)?;
        u32::try_from(val).map_err(|_| WSAEINVAL)
    }

    pub fn set_multicast_loop_v4(&self, on: bool) -> Result<(), u32> {
        set_sockopt_raw(self.sock.0, IPPROTO_IP, IP_MULTICAST_LOOP, i32::from(on))
    }

    pub fn multicast_loop_v4(&self) -> Result<bool, u32> {
        get_opt_int(self.sock.0, IPPROTO_IP, IP_MULTICAST_LOOP).map(|v| v != 0)
    }

    pub fn set_multicast_ttl_v4(&self, ttl: u32) -> Result<(), u32> {
        let val = i32::try_from(ttl).map_err(|_| WSAEINVAL)?;
        set_sockopt_raw(self.sock.0, IPPROTO_IP, IP_MULTICAST_TTL, val)
    }

    pub fn multicast_ttl_v4(&self) -> Result<u32, u32> {
        let val = get_opt_int(self.sock.0, IPPROTO_IP, IP_MULTICAST_TTL)?;
        u32::try_from(val).map_err(|_| WSAEINVAL)
    }

    pub fn set_multicast_if_v4(&self, interface: Ipv4Addr) -> Result<(), u32> {
        let raw = u32::from_ne_bytes(interface.octets());
        set_opt_val(self.sock.0, IPPROTO_IP, IP_MULTICAST_IF, &raw)
    }

    pub fn join_multicast_v4(&self, multiaddr: &Ipv4Addr, interface: &Ipv4Addr) -> Result<(), u32> {
        let req = IpMreq {
            imr_multiaddr: multiaddr.octets(),
            imr_interface: interface.octets(),
        };
        set_opt_val(self.sock.0, IPPROTO_IP, IP_ADD_MEMBERSHIP, &req)
    }

    pub fn leave_multicast_v4(
        &self,
        multiaddr: &Ipv4Addr,
        interface: &Ipv4Addr,
    ) -> Result<(), u32> {
        let req = IpMreq {
            imr_multiaddr: multiaddr.octets(),
            imr_interface: interface.octets(),
        };
        set_opt_val(self.sock.0, IPPROTO_IP, IP_DROP_MEMBERSHIP, &req)
    }

    pub fn set_multicast_loop_v6(&self, on: bool) -> Result<(), u32> {
        set_sockopt_raw(
            self.sock.0,
            IPPROTO_IPV6,
            IPV6_MULTICAST_LOOP,
            i32::from(on),
        )
    }

    pub fn multicast_loop_v6(&self) -> Result<bool, u32> {
        get_opt_int(self.sock.0, IPPROTO_IPV6, IPV6_MULTICAST_LOOP).map(|v| v != 0)
    }

    pub fn set_multicast_hops_v6(&self, hops: u32) -> Result<(), u32> {
        let val = i32::try_from(hops).map_err(|_| WSAEINVAL)?;
        set_sockopt_raw(self.sock.0, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, val)
    }

    pub fn multicast_hops_v6(&self) -> Result<u32, u32> {
        let val = get_opt_int(self.sock.0, IPPROTO_IPV6, IPV6_MULTICAST_HOPS)?;
        u32::try_from(val).map_err(|_| WSAEINVAL)
    }

    pub fn set_multicast_if_v6(&self, interface: u32) -> Result<(), u32> {
        set_opt_val(self.sock.0, IPPROTO_IPV6, IPV6_MULTICAST_IF, &interface)
    }

    pub fn join_multicast_v6(&self, multiaddr: &Ipv6Addr, interface: u32) -> Result<(), u32> {
        let req = Ipv6Mreq {
            ipv6mr_multiaddr: multiaddr.octets(),
            ipv6mr_interface: interface,
        };
        set_opt_val(self.sock.0, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &req)
    }

    pub fn leave_multicast_v6(&self, multiaddr: &Ipv6Addr, interface: u32) -> Result<(), u32> {
        let req = Ipv6Mreq {
            ipv6mr_multiaddr: multiaddr.octets(),
            ipv6mr_interface: interface,
        };
        set_opt_val(self.sock.0, IPPROTO_IPV6, IPV6_DROP_MEMBERSHIP, &req)
    }
}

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
