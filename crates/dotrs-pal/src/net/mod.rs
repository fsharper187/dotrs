#[cfg(any(target_os = "windows", target_os = "linux"))]
use alloc::vec::Vec;
#[cfg(any(target_os = "windows", target_os = "linux"))]
use core::mem::size_of;
#[cfg(any(target_os = "windows", target_os = "linux"))]
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
#[cfg(any(target_os = "windows", target_os = "linux"))]
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

/// ソケット送受信方向のシャットダウン指定
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownMode {
    Read,
    Write,
    Both,
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
impl ShutdownMode {
    pub(super) const fn to_os_how(self) -> i32 {
        match self {
            Self::Read => 0,
            Self::Write => 1,
            Self::Both => 2,
        }
    }
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct SockAddrIn {
    pub(super) sin_family: u16,
    pub(super) sin_port: u16,
    pub(super) sin_addr: [u8; 4],
    pub(super) sin_zero: [u8; 8],
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct SockAddrIn6 {
    pub(super) sin6_family: u16,
    pub(super) sin6_port: u16,
    pub(super) sin6_flowinfo: u32,
    pub(super) sin6_addr: [u8; 16],
    pub(super) sin6_scope_id: u32,
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
#[repr(C, align(8))]
pub(super) struct SockAddrStorage {
    pub(super) bytes: [u8; 128],
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
#[repr(C, align(4))]
#[derive(Clone, Copy)]
pub(super) struct IpMreq {
    pub(super) imr_multiaddr: [u8; 4],
    pub(super) imr_interface: [u8; 4],
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Ipv6Mreq {
    pub(super) ipv6mr_multiaddr: [u8; 16],
    pub(super) ipv6mr_interface: u32,
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
pub(super) fn run_once_init(
    state: &AtomicU8,
    init: impl FnOnce() -> Result<(), u32>,
) -> Result<(), u32> {
    if state.load(Ordering::Acquire) == 2 {
        return Ok(());
    }
    loop {
        match state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => match init() {
                Ok(()) => {
                    state.store(2, Ordering::Release);
                    return Ok(());
                }
                Err(err) => {
                    state.store(0, Ordering::Release);
                    return Err(err);
                }
            },
            Err(2) => return Ok(()),
            Err(_) => crate::sleep_ms(1),
        }
    }
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
pub(super) fn validate_host(host: &str, err_inval: u32) -> Result<(), u32> {
    if host.is_empty() || host.as_bytes().contains(&0) {
        Err(err_inval)
    } else {
        Ok(())
    }
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
pub(super) fn push_unique_addr(addrs: &mut Vec<SocketAddr>, mut addr: SocketAddr, port: u16) {
    addr.set_port(port);
    if !addrs.contains(&addr) {
        addrs.push(addr);
    }
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
pub(super) fn socket_addr_to_storage(
    addr: &SocketAddr,
    af_inet: u16,
    af_inet6: u16,
) -> (SockAddrStorage, usize) {
    let mut storage = SockAddrStorage { bytes: [0u8; 128] };
    match addr {
        SocketAddr::V4(v4) => {
            let raw = SockAddrIn {
                sin_family: af_inet,
                sin_port: v4.port().to_be(),
                sin_addr: v4.ip().octets(),
                sin_zero: [0u8; 8],
            };
            let len = size_of::<SockAddrIn>();
            unsafe {
                core::ptr::write(storage.bytes.as_mut_ptr() as *mut SockAddrIn, raw);
            }
            (storage, len)
        }
        SocketAddr::V6(v6) => {
            let raw = SockAddrIn6 {
                sin6_family: af_inet6,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo().to_be(),
                sin6_addr: v6.ip().octets(),
                sin6_scope_id: v6.scope_id(),
            };
            let len = size_of::<SockAddrIn6>();
            unsafe {
                core::ptr::write(storage.bytes.as_mut_ptr() as *mut SockAddrIn6, raw);
            }
            (storage, len)
        }
    }
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
pub(super) unsafe fn sockaddr_to_socket_addr(
    ptr: *const u8,
    len: usize,
    af_inet: i32,
    af_inet6: i32,
    err_inval: u32,
) -> Result<SocketAddr, u32> {
    if ptr.is_null() || len < size_of::<u16>() {
        return Err(err_inval);
    }
    let family = unsafe { core::ptr::read_unaligned(ptr as *const u16) } as i32;
    if family == af_inet && len >= size_of::<SockAddrIn>() {
        let sa = unsafe { core::ptr::read_unaligned(ptr as *const SockAddrIn) };
        Ok(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(sa.sin_addr),
            u16::from_be(sa.sin_port),
        )))
    } else if family == af_inet6 && len >= size_of::<SockAddrIn6>() {
        let sa = unsafe { core::ptr::read_unaligned(ptr as *const SockAddrIn6) };
        Ok(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(sa.sin6_addr),
            u16::from_be(sa.sin6_port),
            u32::from_be(sa.sin6_flowinfo),
            sa.sin6_scope_id,
        )))
    } else {
        Err(err_inval)
    }
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
pub(super) fn deadline_from_ms(timeout_ms: Option<u64>) -> Option<u64> {
    timeout_ms.map(|ms| crate::now_nanos().saturating_add(ms.saturating_mul(1_000_000)))
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
pub(super) fn effective_timeout_ms(explicit: Option<u64>, stored: &AtomicU32) -> Option<u64> {
    explicit.or_else(|| match stored.load(Ordering::Acquire) {
        0 => None,
        ms => Some(ms as u64),
    })
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
pub(super) fn remaining_micros(deadline_ns: Option<u64>) -> Option<u64> {
    deadline_ns.map(|dl| {
        let now = crate::now_nanos();
        if now >= dl {
            0
        } else {
            dl.saturating_sub(now).div_ceil(1_000)
        }
    })
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
pub(super) fn addr_family(addr: &SocketAddr, af_inet: i32, af_inet6: i32) -> i32 {
    if addr.is_ipv4() { af_inet } else { af_inet6 }
}

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "windows")]
pub use windows::{
    RawSocket, RawUdpSocket, SocketCancel, ensure_initialized, local_ip_for, primary_local_ip,
    primary_local_ipv4, primary_local_ipv6, resolve_host,
};

#[cfg(target_os = "linux")]
pub use linux::{
    RawSocket, RawUdpSocket, SocketCancel, ensure_initialized, local_ip_for, primary_local_ip,
    primary_local_ipv4, primary_local_ipv6, resolve_host,
};

#[cfg(target_os = "uefi")]
pub use crate::sys::uefi::net::{
    RawSocket, RawUdpSocket, SocketCancel, ensure_initialized, local_ip_for, primary_local_ip,
    primary_local_ipv4, primary_local_ipv6, resolve_host,
};

#[cfg(target_os = "none")]
pub use crate::sys::none::net::{
    RawSocket, RawUdpSocket, SocketCancel, ensure_initialized, local_ip_for, primary_local_ip,
    primary_local_ipv4, primary_local_ipv6, resolve_host,
};
