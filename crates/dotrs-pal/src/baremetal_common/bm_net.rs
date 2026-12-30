use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::baremetal_common::vtable::{
    ERR_INVALID_INPUT, ERR_NOT_FOUND, ERR_UNSUPPORTED_PLATFORM, net_driver, runtime_error_to_code,
};
use crate::net::ShutdownMode;
use crate::runtime_ext::BareMetalNetDriver;

fn require_driver() -> Result<&'static dyn BareMetalNetDriver, u32> {
    net_driver().ok_or(ERR_UNSUPPORTED_PLATFORM)
}

/// ネットワーク層初期化（ベアメタル／UEFI ではドライバ登録状態の確認のみ）。
pub fn ensure_initialized() -> Result<(), u32> {
    Ok(())
}

/// キャンセラブル待機用の通知フラグ。
pub struct SocketCancel {
    cancelled: AtomicBool,
}

unsafe impl Send for SocketCancel {}
unsafe impl Sync for SocketCancel {}

impl SocketCancel {
    pub fn new() -> Result<Self, u32> {
        Ok(Self {
            cancelled: AtomicBool::new(false),
        })
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// VTable (`BareMetalNetDriver`) 経由の TCP ソケット／リスナラッパー。
pub struct RawSocket {
    handle: u64,
    is_listener: bool,
    read_timeout_ms: AtomicU32,
    write_timeout_ms: AtomicU32,
}

unsafe impl Send for RawSocket {}
unsafe impl Sync for RawSocket {}

impl fmt::Debug for RawSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawSocket")
            .field("handle", &self.handle)
            .field("is_listener", &self.is_listener)
            .finish()
    }
}

impl Drop for RawSocket {
    fn drop(&mut self) {
        if let Some(drv) = net_driver() {
            if self.is_listener {
                let _ = drv.tcp_listener_close(self.handle);
            } else {
                let _ = drv.tcp_close(self.handle);
            }
        }
    }
}

impl RawSocket {
    fn new_stream(handle: u64) -> Self {
        Self {
            handle,
            is_listener: false,
            read_timeout_ms: AtomicU32::new(0),
            write_timeout_ms: AtomicU32::new(0),
        }
    }

    fn new_listener(handle: u64) -> Self {
        Self {
            handle,
            is_listener: true,
            read_timeout_ms: AtomicU32::new(0),
            write_timeout_ms: AtomicU32::new(0),
        }
    }

    pub fn bind_listener(addr: &SocketAddr, _backlog: i32) -> Result<Self, u32> {
        let drv = require_driver()?;
        let handle = drv.tcp_bind(*addr).map_err(runtime_error_to_code)?;
        Ok(Self::new_listener(handle))
    }

    pub fn bind_listener_with_options(
        addr: &SocketAddr,
        backlog: i32,
        _reuse_addr: bool,
    ) -> Result<Self, u32> {
        Self::bind_listener(addr, backlog)
    }

    pub fn accept(&self) -> Result<(Self, SocketAddr), u32> {
        let drv = require_driver()?;
        let (handle, peer) = drv.tcp_accept(self.handle).map_err(runtime_error_to_code)?;
        Ok((Self::new_stream(handle), peer))
    }

    pub fn accept_cancellable(
        &self,
        _timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<(Self, SocketAddr), u32> {
        if cancel.is_cancelled() {
            return Err(ERR_INVALID_INPUT);
        }
        self.accept()
    }

    pub fn connect(addr: &SocketAddr) -> Result<Self, u32> {
        let drv = require_driver()?;
        let handle = drv
            .tcp_connect(*addr, None)
            .map_err(runtime_error_to_code)?;
        Ok(Self::new_stream(handle))
    }

    pub fn connect_timeout(addr: &SocketAddr, timeout_ms: u64) -> Result<Self, u32> {
        let drv = require_driver()?;
        let handle = drv
            .tcp_connect(*addr, Some(timeout_ms))
            .map_err(runtime_error_to_code)?;
        Ok(Self::new_stream(handle))
    }

    pub fn connect_cancellable(
        addr: &SocketAddr,
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<Self, u32> {
        if cancel.is_cancelled() {
            return Err(ERR_INVALID_INPUT);
        }
        let drv = require_driver()?;
        let handle = drv
            .tcp_connect(*addr, timeout_ms)
            .map_err(runtime_error_to_code)?;
        Ok(Self::new_stream(handle))
    }

    pub fn read(&self, buf: &mut [u8]) -> Result<usize, u32> {
        let drv = require_driver()?;
        drv.tcp_read(self.handle, buf)
            .map_err(runtime_error_to_code)
    }

    pub fn peek(&self, _buf: &mut [u8]) -> Result<usize, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn read_cancellable(
        &self,
        buf: &mut [u8],
        _timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        if cancel.is_cancelled() {
            return Err(ERR_INVALID_INPUT);
        }
        self.read(buf)
    }

    pub fn write(&self, buf: &[u8]) -> Result<usize, u32> {
        let drv = require_driver()?;
        drv.tcp_write(self.handle, buf)
            .map_err(runtime_error_to_code)
    }

    pub fn write_cancellable(
        &self,
        buf: &[u8],
        _timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        if cancel.is_cancelled() {
            return Err(ERR_INVALID_INPUT);
        }
        self.write(buf)
    }

    pub fn shutdown(&self, mode: ShutdownMode) -> Result<(), u32> {
        let drv = require_driver()?;
        let (read, write) = match mode {
            ShutdownMode::Read => (true, false),
            ShutdownMode::Write => (false, true),
            ShutdownMode::Both => (true, true),
        };
        drv.tcp_shutdown(self.handle, read, write)
            .map_err(runtime_error_to_code)
    }

    pub fn set_nodelay(&self, nodelay: bool) -> Result<(), u32> {
        let drv = require_driver()?;
        drv.tcp_set_nodelay(self.handle, nodelay)
            .map_err(runtime_error_to_code)
    }

    pub fn nodelay(&self) -> Result<bool, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn set_ttl(&self, _ttl: u32) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn ttl(&self) -> Result<u32, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn set_keepalive(&self, _enabled: bool) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn keepalive(&self) -> Result<bool, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn set_keepalive_time(&self, _idle_ms: u32, _interval_ms: u32) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), u32> {
        let drv = require_driver()?;
        if self.is_listener {
            drv.tcp_listener_set_nonblocking(self.handle, nonblocking)
                .map_err(runtime_error_to_code)
        } else {
            drv.tcp_set_nonblocking(self.handle, nonblocking)
                .map_err(runtime_error_to_code)
        }
    }

    fn apply_timeouts(&self, read_ms: Option<u32>, write_ms: Option<u32>) -> Result<(), u32> {
        let drv = require_driver()?;
        drv.tcp_set_timeouts(self.handle, read_ms.map(u64::from), write_ms.map(u64::from))
            .map_err(runtime_error_to_code)
    }

    pub fn set_read_timeout(&self, timeout_ms: Option<u32>) -> Result<(), u32> {
        let val = timeout_ms.unwrap_or(0);
        self.read_timeout_ms.store(val, Ordering::Release);
        let write_val = self.write_timeout_ms.load(Ordering::Acquire);
        self.apply_timeouts(timeout_ms, (write_val != 0).then_some(write_val))
    }

    pub fn set_write_timeout(&self, timeout_ms: Option<u32>) -> Result<(), u32> {
        let val = timeout_ms.unwrap_or(0);
        self.write_timeout_ms.store(val, Ordering::Release);
        let read_val = self.read_timeout_ms.load(Ordering::Acquire);
        self.apply_timeouts((read_val != 0).then_some(read_val), timeout_ms)
    }

    pub fn local_addr(&self) -> Result<SocketAddr, u32> {
        let drv = require_driver()?;
        if self.is_listener {
            drv.tcp_listener_local_addr(self.handle)
                .map_err(runtime_error_to_code)
        } else {
            drv.tcp_local_addr(self.handle)
                .map_err(runtime_error_to_code)
        }
    }

    pub fn peer_addr(&self) -> Result<SocketAddr, u32> {
        let drv = require_driver()?;
        drv.tcp_peer_addr(self.handle)
            .map_err(runtime_error_to_code)
    }

    pub fn take_error(&self) -> Result<Option<u32>, u32> {
        Ok(None)
    }

    pub fn raw_handle(&self) -> usize {
        self.handle as usize
    }
}

/// VTable (`BareMetalNetDriver`) 経由の UDP ソケットラッパー。
pub struct RawUdpSocket {
    handle: u64,
    read_timeout_ms: AtomicU32,
    write_timeout_ms: AtomicU32,
}

unsafe impl Send for RawUdpSocket {}
unsafe impl Sync for RawUdpSocket {}

impl fmt::Debug for RawUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawUdpSocket")
            .field("handle", &self.handle)
            .finish()
    }
}

impl Drop for RawUdpSocket {
    fn drop(&mut self) {
        if let Some(drv) = net_driver() {
            let _ = drv.udp_close(self.handle);
        }
    }
}

impl RawUdpSocket {
    pub fn bind(addr: &SocketAddr, _reuse_addr: bool) -> Result<Self, u32> {
        let drv = require_driver()?;
        let handle = drv.udp_bind(*addr).map_err(runtime_error_to_code)?;
        Ok(Self {
            handle,
            read_timeout_ms: AtomicU32::new(0),
            write_timeout_ms: AtomicU32::new(0),
        })
    }

    pub fn connect(&self, addr: &SocketAddr) -> Result<(), u32> {
        let drv = require_driver()?;
        drv.udp_connect(self.handle, *addr)
            .map_err(runtime_error_to_code)
    }

    pub fn send_to(&self, buf: &[u8], target: &SocketAddr) -> Result<usize, u32> {
        let drv = require_driver()?;
        drv.udp_send_to(self.handle, buf, *target)
            .map_err(runtime_error_to_code)
    }

    pub fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), u32> {
        let drv = require_driver()?;
        drv.udp_recv_from(self.handle, buf)
            .map_err(runtime_error_to_code)
    }

    pub fn peek_from(&self, _buf: &mut [u8]) -> Result<(usize, SocketAddr), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn send(&self, buf: &[u8]) -> Result<usize, u32> {
        let drv = require_driver()?;
        drv.udp_send(self.handle, buf)
            .map_err(runtime_error_to_code)
    }

    pub fn recv(&self, buf: &mut [u8]) -> Result<usize, u32> {
        let drv = require_driver()?;
        drv.udp_recv(self.handle, buf)
            .map_err(runtime_error_to_code)
    }

    pub fn peek(&self, _buf: &mut [u8]) -> Result<usize, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn recv_from_cancellable(
        &self,
        buf: &mut [u8],
        _timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<(usize, SocketAddr), u32> {
        if cancel.is_cancelled() {
            return Err(ERR_INVALID_INPUT);
        }
        self.recv_from(buf)
    }

    pub fn recv_cancellable(
        &self,
        buf: &mut [u8],
        _timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        if cancel.is_cancelled() {
            return Err(ERR_INVALID_INPUT);
        }
        self.recv(buf)
    }

    pub fn send_to_cancellable(
        &self,
        buf: &[u8],
        target: &SocketAddr,
        _timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        if cancel.is_cancelled() {
            return Err(ERR_INVALID_INPUT);
        }
        self.send_to(buf, target)
    }

    pub fn send_cancellable(
        &self,
        buf: &[u8],
        _timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        if cancel.is_cancelled() {
            return Err(ERR_INVALID_INPUT);
        }
        self.send(buf)
    }

    pub fn local_addr(&self) -> Result<SocketAddr, u32> {
        let drv = require_driver()?;
        drv.udp_local_addr(self.handle)
            .map_err(runtime_error_to_code)
    }

    pub fn peer_addr(&self) -> Result<SocketAddr, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), u32> {
        let drv = require_driver()?;
        drv.udp_set_nonblocking(self.handle, nonblocking)
            .map_err(runtime_error_to_code)
    }

    fn apply_timeouts(&self, read_ms: Option<u32>, write_ms: Option<u32>) -> Result<(), u32> {
        let drv = require_driver()?;
        drv.udp_set_timeouts(self.handle, read_ms.map(u64::from), write_ms.map(u64::from))
            .map_err(runtime_error_to_code)
    }

    pub fn set_read_timeout(&self, timeout_ms: Option<u32>) -> Result<(), u32> {
        let val = timeout_ms.unwrap_or(0);
        self.read_timeout_ms.store(val, Ordering::Release);
        let write_val = self.write_timeout_ms.load(Ordering::Acquire);
        self.apply_timeouts(timeout_ms, (write_val != 0).then_some(write_val))
    }

    pub fn set_write_timeout(&self, timeout_ms: Option<u32>) -> Result<(), u32> {
        let val = timeout_ms.unwrap_or(0);
        self.write_timeout_ms.store(val, Ordering::Release);
        let read_val = self.read_timeout_ms.load(Ordering::Acquire);
        self.apply_timeouts((read_val != 0).then_some(read_val), timeout_ms)
    }

    pub fn take_error(&self) -> Result<Option<u32>, u32> {
        Ok(None)
    }

    pub fn set_broadcast(&self, broadcast: bool) -> Result<(), u32> {
        let drv = require_driver()?;
        drv.udp_set_broadcast(self.handle, broadcast)
            .map_err(runtime_error_to_code)
    }

    pub fn broadcast(&self) -> Result<bool, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn set_ttl(&self, _ttl: u32) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn ttl(&self) -> Result<u32, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn set_multicast_loop_v4(&self, _on: bool) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn multicast_loop_v4(&self) -> Result<bool, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn set_multicast_ttl_v4(&self, _ttl: u32) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn multicast_ttl_v4(&self) -> Result<u32, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn set_multicast_if_v4(&self, _interface: Ipv4Addr) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn join_multicast_v4(
        &self,
        _multiaddr: &Ipv4Addr,
        _interface: &Ipv4Addr,
    ) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn leave_multicast_v4(
        &self,
        _multiaddr: &Ipv4Addr,
        _interface: &Ipv4Addr,
    ) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn set_multicast_loop_v6(&self, _on: bool) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn multicast_loop_v6(&self) -> Result<bool, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn set_multicast_hops_v6(&self, _hops: u32) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn multicast_hops_v6(&self) -> Result<u32, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn set_multicast_if_v6(&self, _interface: u32) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn join_multicast_v6(&self, _multiaddr: &Ipv6Addr, _interface: u32) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn leave_multicast_v6(&self, _multiaddr: &Ipv6Addr, _interface: u32) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }
}

/// ホスト名を `BareMetalNetDriver::resolve_host` で解決します。
pub fn resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, u32> {
    let drv = require_driver()?;
    let mut ips = [IpAddr::V4(Ipv4Addr::UNSPECIFIED); 16];
    let count = drv
        .resolve_host(host, &mut ips)
        .map_err(runtime_error_to_code)?;
    let mut out = Vec::new();
    for ip in ips.iter().take(count) {
        let sa = SocketAddr::new(*ip, port);
        if !out.contains(&sa) {
            out.push(sa);
        }
    }
    if out.is_empty() {
        Err(ERR_NOT_FOUND)
    } else {
        Ok(out)
    }
}

/// 指定リモートアドレス向けのローカル IP アドレスを取得します。
pub fn local_ip_for(remote: &SocketAddr) -> Result<IpAddr, u32> {
    let drv = require_driver()?;
    drv.local_ip_for(*remote).map_err(runtime_error_to_code)
}

/// プライマリ IPv4 ローカルアドレスを取得します。
pub fn primary_local_ipv4() -> Result<Ipv4Addr, u32> {
    let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 80));
    match local_ip_for(&target)? {
        IpAddr::V4(ip) => Ok(ip),
        IpAddr::V6(_) => Err(ERR_NOT_FOUND),
    }
}

/// プライマリ IPv6 ローカルアドレスを取得します。
pub fn primary_local_ipv6() -> Result<Ipv6Addr, u32> {
    let target = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
        80,
        0,
        0,
    ));
    match local_ip_for(&target)? {
        IpAddr::V6(ip) => Ok(ip),
        IpAddr::V4(_) => Err(ERR_NOT_FOUND),
    }
}

/// プライマリローカル IP アドレス（IPv4 優先、失敗時は IPv6）を取得します。
pub fn primary_local_ip() -> Result<IpAddr, u32> {
    primary_local_ipv4()
        .map(IpAddr::V4)
        .or_else(|_| primary_local_ipv6().map(IpAddr::V6))
}
