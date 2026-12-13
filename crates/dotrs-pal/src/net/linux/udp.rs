use super::super::{IpMreq, Ipv6Mreq, SockAddrStorage, deadline_from_ms, effective_timeout_ms};
use super::{
    AF_INET6, EADDRNOTAVAIL, EAGAIN, ECANCELED, EINTR, EINVAL, EIO, ETIMEDOUT, F_GETFL, F_SETFL,
    IP_TTL, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_UDP, IPV6_UNICAST_HOPS, MAX_IO_CHUNK, MSG_DONTWAIT,
    MSG_NOSIGNAL, MSG_PEEK, O_NONBLOCK, OwnedSocketFd, POLLIN, POLLOUT, SO_ERROR, SO_RCVTIMEO,
    SO_REUSEADDR, SO_SNDTIMEO, SOCK_DGRAM, SOL_SOCKET, SocketCancel, TimeVal, addr_family,
    check_rc, ffi, last_errno, last_error, open_socket, query_socket_addr,
    sockaddr_ptr_to_socket_addr, socket_addr_to_raw, wait_poll_or_cancel,
};
use core::ffi::c_void;
use core::fmt;
use core::mem::size_of;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use core::sync::atomic::{AtomicU32, Ordering};

const SO_BROADCAST: i32 = 6;

const IP_MULTICAST_IF: i32 = 32;
const IP_MULTICAST_TTL: i32 = 33;
const IP_MULTICAST_LOOP: i32 = 34;
const IP_ADD_MEMBERSHIP: i32 = 35;
const IP_DROP_MEMBERSHIP: i32 = 36;

const IPV6_MULTICAST_IF: i32 = 17;
const IPV6_MULTICAST_HOPS: i32 = 18;
const IPV6_MULTICAST_LOOP: i32 = 19;
const IPV6_ADD_MEMBERSHIP: i32 = 20;
const IPV6_DROP_MEMBERSHIP: i32 = 21;

#[link(name = "c")]
unsafe extern "C" {
    fn recvfrom(
        fd: i32,
        buf: *mut c_void,
        len: usize,
        flags: i32,
        addr: *mut c_void,
        addrlen: *mut u32,
    ) -> isize;
    fn sendto(
        fd: i32,
        buf: *const c_void,
        len: usize,
        flags: i32,
        addr: *const c_void,
        addrlen: u32,
    ) -> isize;
}

fn set_opt_val<T>(fd: i32, level: i32, opt: i32, val: &T) -> Result<(), u32> {
    let ptr = (val as *const T).cast::<u8>();
    let len = u32::try_from(size_of::<T>()).map_err(|_| EINVAL)?;
    check_rc(unsafe { ffi::setsockopt(fd, level, opt, ptr, len) })
}

fn set_opt_i32(fd: i32, level: i32, opt: i32, val: i32) -> Result<(), u32> {
    set_opt_val(fd, level, opt, &val)
}

fn get_opt_int(fd: i32, level: i32, opt: i32) -> Result<i32, u32> {
    let mut buf = [0u8; 4];
    let mut len = size_of::<[u8; 4]>() as u32;
    check_rc(unsafe { ffi::getsockopt(fd, level, opt, buf.as_mut_ptr(), &mut len) })?;
    match len {
        1 => Ok(i32::from(buf.first().copied().unwrap_or(0))),
        4 => Ok(i32::from_ne_bytes(buf)),
        _ => Err(EINVAL),
    }
}

/// OS UDP ソケットファイルディスクリプタの RAII ラッパー（Drop 時に自動で close されます）
pub struct RawUdpSocket {
    sock: OwnedSocketFd,
    family: i32,
    read_timeout_ms: AtomicU32,
    write_timeout_ms: AtomicU32,
}

// Linux のソケットファイルディスクリプタはスレッド間で共有可能であり、
// 送受信およびソケットオプション操作はカーネル内部で同期されるため Send + Sync を実装する。
unsafe impl Send for RawUdpSocket {}
unsafe impl Sync for RawUdpSocket {}

impl fmt::Debug for RawUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawUdpSocket")
            .field("fd", &self.sock.0)
            .finish()
    }
}

impl RawUdpSocket {
    fn from_owned(sock: OwnedSocketFd, family: i32) -> Self {
        Self {
            sock,
            family,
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

    fn map_io_error(&self, err: i32) -> u32 {
        if err == EAGAIN {
            let flags = unsafe { ffi::fcntl(self.sock.0, F_GETFL, 0i32) };
            if flags >= 0 && (flags & O_NONBLOCK) == 0 {
                return ETIMEDOUT;
            }
            return EAGAIN as u32;
        }
        if err > 0 { err as u32 } else { EIO }
    }

    /// 指定アドレスにバインドされた UDP ソケットを生成します。
    pub fn bind(addr: &SocketAddr, reuse_addr: bool) -> Result<Self, u32> {
        let family = addr_family(addr);
        let raw_sock = open_socket(family, SOCK_DGRAM, IPPROTO_UDP)?;
        let sock = Self::from_owned(raw_sock, family);
        if reuse_addr {
            set_opt_i32(sock.sock.0, SOL_SOCKET, SO_REUSEADDR, 1)?;
        }
        let (raw, raw_len) = socket_addr_to_raw(addr);
        check_rc(unsafe { ffi::bind(sock.sock.0, raw.bytes.as_ptr().cast(), raw_len) })?;
        Ok(sock)
    }

    /// UDP ソケットの既定リモートアドレスを設定します。
    pub fn connect(&self, addr: &SocketAddr) -> Result<(), u32> {
        let (raw, raw_len) = socket_addr_to_raw(addr);
        loop {
            let rc = unsafe { ffi::connect(self.sock.0, raw.bytes.as_ptr().cast(), raw_len) };
            if rc == 0 {
                return Ok(());
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(if err > 0 { err as u32 } else { EIO });
        }
    }

    fn try_send_to_raw(&self, buf: &[u8], target: &SocketAddr, flags: i32) -> Result<usize, i32> {
        let len = buf.len().min(MAX_IO_CHUNK);
        let (raw, raw_len) = socket_addr_to_raw(target);
        let n = unsafe {
            sendto(
                self.sock.0,
                buf.as_ptr().cast(),
                len,
                flags | MSG_NOSIGNAL,
                raw.bytes.as_ptr().cast(),
                raw_len,
            )
        };
        if n < 0 {
            Err(last_errno())
        } else {
            usize::try_from(n).map_err(|_| EIO as i32)
        }
    }

    /// 指定宛先へデータグラムを送信します。
    pub fn send_to(&self, buf: &[u8], target: &SocketAddr) -> Result<usize, u32> {
        loop {
            match self.try_send_to_raw(buf, target, 0) {
                Ok(n) => return Ok(n),
                Err(EINTR) => continue,
                Err(err) => return Err(self.map_io_error(err)),
            }
        }
    }

    fn try_recv_from_raw(
        &self,
        buf: &mut [u8],
        flags: i32,
    ) -> Result<Result<(usize, SocketAddr), u32>, i32> {
        let len = buf.len().min(MAX_IO_CHUNK);
        let mut storage = SockAddrStorage { bytes: [0u8; 128] };
        let mut addr_len = size_of::<SockAddrStorage>() as u32;
        let n = unsafe {
            recvfrom(
                self.sock.0,
                buf.as_mut_ptr().cast(),
                len,
                flags,
                storage.bytes.as_mut_ptr().cast(),
                &mut addr_len,
            )
        };
        if n < 0 {
            return Err(last_errno());
        }
        let Ok(count) = usize::try_from(n) else {
            return Ok(Err(EIO));
        };
        let peer =
            unsafe { sockaddr_ptr_to_socket_addr(storage.bytes.as_ptr(), addr_len as usize) };
        Ok(peer.map(|addr| (count, addr)))
    }

    fn recv_from_flags(&self, buf: &mut [u8], flags: i32) -> Result<(usize, SocketAddr), u32> {
        loop {
            match self.try_recv_from_raw(buf, flags) {
                Ok(res) => return res,
                Err(EINTR) => continue,
                Err(err) => return Err(self.map_io_error(err)),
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

    fn try_send_raw(&self, buf: &[u8], flags: i32) -> Result<usize, i32> {
        let len = buf.len().min(MAX_IO_CHUNK);
        let n = unsafe { ffi::send(self.sock.0, buf.as_ptr().cast(), len, flags | MSG_NOSIGNAL) };
        if n < 0 {
            Err(last_errno())
        } else {
            usize::try_from(n).map_err(|_| EIO as i32)
        }
    }

    /// 接続済みリモートアドレスへデータグラムを送信します。
    pub fn send(&self, buf: &[u8]) -> Result<usize, u32> {
        loop {
            match self.try_send_raw(buf, 0) {
                Ok(n) => return Ok(n),
                Err(EINTR) => continue,
                Err(err) => return Err(self.map_io_error(err)),
            }
        }
    }

    fn try_recv_raw(&self, buf: &mut [u8], flags: i32) -> Result<usize, i32> {
        let len = buf.len().min(MAX_IO_CHUNK);
        let n = unsafe { ffi::recv(self.sock.0, buf.as_mut_ptr().cast(), len, flags) };
        if n < 0 {
            Err(last_errno())
        } else {
            usize::try_from(n).map_err(|_| EIO as i32)
        }
    }

    fn recv_flags(&self, buf: &mut [u8], flags: i32) -> Result<usize, u32> {
        loop {
            match self.try_recv_raw(buf, flags) {
                Ok(n) => return Ok(n),
                Err(EINTR) => continue,
                Err(err) => return Err(self.map_io_error(err)),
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
        events: i16,
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
        mut op: impl FnMut() -> Result<Result<T, u32>, i32>,
    ) -> Result<T, u32> {
        if cancel.is_cancelled() {
            return Err(ECANCELED);
        }
        let slot = if events == POLLIN {
            &self.read_timeout_ms
        } else {
            &self.write_timeout_ms
        };
        let deadline_ns = deadline_from_ms(effective_timeout_ms(timeout_ms, slot));
        loop {
            wait_poll_or_cancel(self.sock.0, events, deadline_ns, Some(cancel))?;
            match op() {
                Ok(res) => return res,
                Err(err) if err == EINTR || err == EAGAIN => continue,
                Err(err) => return Err(if err > 0 { err as u32 } else { EIO }),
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
        self.poll_op(POLLIN, timeout_ms, cancel, || {
            self.try_recv_from_raw(buf, MSG_DONTWAIT)
        })
    }

    /// キャンセル監視付きで接続済み相手からデータグラムを受信します。
    pub fn recv_cancellable(
        &self,
        buf: &mut [u8],
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        self.poll_op(POLLIN, timeout_ms, cancel, || {
            self.try_recv_raw(buf, MSG_DONTWAIT).map(Ok)
        })
    }

    /// キャンセル監視付きで指定宛先へデータグラムを送信します。
    pub fn send_to_cancellable(
        &self,
        buf: &[u8],
        target: &SocketAddr,
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        self.poll_op(POLLOUT, timeout_ms, cancel, || {
            self.try_send_to_raw(buf, target, MSG_DONTWAIT).map(Ok)
        })
    }

    /// キャンセル監視付きで接続済み相手へデータグラムを送信します。
    pub fn send_cancellable(
        &self,
        buf: &[u8],
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        self.poll_op(POLLOUT, timeout_ms, cancel, || {
            self.try_send_raw(buf, MSG_DONTWAIT).map(Ok)
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, u32> {
        query_socket_addr(self.sock.0, ffi::getsockname)
    }

    pub fn peer_addr(&self) -> Result<SocketAddr, u32> {
        query_socket_addr(self.sock.0, ffi::getpeername)
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), u32> {
        let flags = unsafe { ffi::fcntl(self.sock.0, F_GETFL, 0i32) };
        if flags < 0 {
            return Err(last_error());
        }
        let new_flags = if nonblocking {
            flags | O_NONBLOCK
        } else {
            flags & !O_NONBLOCK
        };
        check_rc(unsafe { ffi::fcntl(self.sock.0, F_SETFL, new_flags) })
    }

    fn set_timeout_opt(
        &self,
        opt: i32,
        slot: &AtomicU32,
        timeout_ms: Option<u32>,
    ) -> Result<(), u32> {
        let (tv_sec, tv_usec) = timeout_ms.map_or((0, 0), |ms| {
            ((ms / 1_000) as i64, ((ms % 1_000) * 1_000) as i64)
        });
        let tv = TimeVal { tv_sec, tv_usec };
        set_opt_val(self.sock.0, SOL_SOCKET, opt, &tv)?;
        slot.store(timeout_ms.unwrap_or(0), Ordering::Release);
        Ok(())
    }

    pub fn set_read_timeout(&self, timeout_ms: Option<u32>) -> Result<(), u32> {
        self.set_timeout_opt(SO_RCVTIMEO, &self.read_timeout_ms, timeout_ms)
    }

    pub fn set_write_timeout(&self, timeout_ms: Option<u32>) -> Result<(), u32> {
        self.set_timeout_opt(SO_SNDTIMEO, &self.write_timeout_ms, timeout_ms)
    }

    pub fn take_error(&self) -> Result<Option<u32>, u32> {
        let err = get_opt_int(self.sock.0, SOL_SOCKET, SO_ERROR)?;
        Ok((err != 0).then_some(err as u32))
    }

    pub fn set_broadcast(&self, broadcast: bool) -> Result<(), u32> {
        set_opt_i32(self.sock.0, SOL_SOCKET, SO_BROADCAST, i32::from(broadcast))
    }

    pub fn broadcast(&self) -> Result<bool, u32> {
        get_opt_int(self.sock.0, SOL_SOCKET, SO_BROADCAST).map(|v| v != 0)
    }

    pub fn set_ttl(&self, ttl: u32) -> Result<(), u32> {
        let val = i32::try_from(ttl).map_err(|_| EINVAL)?;
        let (lvl, opt) = self.ttl_opt();
        set_opt_i32(self.sock.0, lvl, opt, val)
    }

    pub fn ttl(&self) -> Result<u32, u32> {
        let (lvl, opt) = self.ttl_opt();
        let val = get_opt_int(self.sock.0, lvl, opt)?;
        u32::try_from(val).map_err(|_| EINVAL)
    }

    pub fn set_multicast_loop_v4(&self, on: bool) -> Result<(), u32> {
        set_opt_i32(self.sock.0, IPPROTO_IP, IP_MULTICAST_LOOP, i32::from(on))
    }

    pub fn multicast_loop_v4(&self) -> Result<bool, u32> {
        get_opt_int(self.sock.0, IPPROTO_IP, IP_MULTICAST_LOOP).map(|v| v != 0)
    }

    pub fn set_multicast_ttl_v4(&self, ttl: u32) -> Result<(), u32> {
        let val = i32::try_from(ttl).map_err(|_| EINVAL)?;
        set_opt_i32(self.sock.0, IPPROTO_IP, IP_MULTICAST_TTL, val)
    }

    pub fn multicast_ttl_v4(&self) -> Result<u32, u32> {
        let val = get_opt_int(self.sock.0, IPPROTO_IP, IP_MULTICAST_TTL)?;
        u32::try_from(val).map_err(|_| EINVAL)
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
        set_opt_i32(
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
        let val = i32::try_from(hops).map_err(|_| EINVAL)?;
        set_opt_i32(self.sock.0, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, val)
    }

    pub fn multicast_hops_v6(&self) -> Result<u32, u32> {
        let val = get_opt_int(self.sock.0, IPPROTO_IPV6, IPV6_MULTICAST_HOPS)?;
        u32::try_from(val).map_err(|_| EINVAL)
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

    let sock = open_socket(addr_family(&target), SOCK_DGRAM, IPPROTO_UDP)?;
    let (raw, raw_len) = socket_addr_to_raw(&target);
    let rc = unsafe { ffi::connect(sock.0, raw.bytes.as_ptr().cast(), raw_len) };
    if rc < 0 {
        return Err(last_error());
    }

    let local = query_socket_addr(sock.0, ffi::getsockname)?;
    let ip = local.ip();
    if ip.is_unspecified() {
        return Err(EADDRNOTAVAIL);
    }
    Ok(ip)
}

/// 既定ルーティングで使われるプライマリ IPv4 ローカルアドレスを取得します。
pub fn primary_local_ipv4() -> Result<Ipv4Addr, u32> {
    let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 80));
    match local_ip_for(&target)? {
        IpAddr::V4(ip) => Ok(ip),
        IpAddr::V6(_) => Err(EADDRNOTAVAIL),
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
        IpAddr::V4(_) => Err(EADDRNOTAVAIL),
    }
}

/// 既定ルーティングで使われるプライマリローカル IP アドレス（IPv4 優先、失敗時は IPv6）を取得します。
pub fn primary_local_ip() -> Result<IpAddr, u32> {
    primary_local_ipv4()
        .map(IpAddr::V4)
        .or_else(|_| primary_local_ipv6().map(IpAddr::V6))
}
