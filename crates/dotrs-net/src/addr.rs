use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use dotrs_core::System::IO::{IoError, IoErrorKind, IoResult};

use crate::dns::Dns;

/// アドレス解決の事前プラン（非同期接続時に DNS 解決ごと別スレッドへ逃がすために使用）
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddrTarget {
    Ready(Vec<SocketAddr>),
    Lookup { host: String, port: u16 },
}

/// SocketAddr・文字列・(ホスト名, ポート) タプルを統一的に受け取るトレイト
pub trait ToSocketAddrs {
    fn to_addr_target(&self) -> IoResult<AddrTarget>;

    fn to_socket_addrs(&self) -> IoResult<Vec<SocketAddr>> {
        match self.to_addr_target()? {
            AddrTarget::Ready(addrs) => Ok(addrs),
            AddrTarget::Lookup { host, port } => Dns::lookup_host(&host, port),
        }
    }
}

impl<T: ToSocketAddrs + ?Sized> ToSocketAddrs for &T {
    fn to_addr_target(&self) -> IoResult<AddrTarget> {
        (**self).to_addr_target()
    }
}

impl ToSocketAddrs for SocketAddr {
    fn to_addr_target(&self) -> IoResult<AddrTarget> {
        Ok(AddrTarget::Ready(vec![*self]))
    }
}

impl ToSocketAddrs for SocketAddrV4 {
    fn to_addr_target(&self) -> IoResult<AddrTarget> {
        Ok(AddrTarget::Ready(vec![SocketAddr::V4(*self)]))
    }
}

impl ToSocketAddrs for SocketAddrV6 {
    fn to_addr_target(&self) -> IoResult<AddrTarget> {
        Ok(AddrTarget::Ready(vec![SocketAddr::V6(*self)]))
    }
}

impl ToSocketAddrs for [SocketAddr] {
    fn to_addr_target(&self) -> IoResult<AddrTarget> {
        if self.is_empty() {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "接続先アドレス一覧が空です",
            ));
        }
        Ok(AddrTarget::Ready(self.to_vec()))
    }
}

impl ToSocketAddrs for Vec<SocketAddr> {
    fn to_addr_target(&self) -> IoResult<AddrTarget> {
        self.as_slice().to_addr_target()
    }
}

impl ToSocketAddrs for (IpAddr, u16) {
    fn to_addr_target(&self) -> IoResult<AddrTarget> {
        Ok(AddrTarget::Ready(vec![SocketAddr::new(self.0, self.1)]))
    }
}

impl ToSocketAddrs for (Ipv4Addr, u16) {
    fn to_addr_target(&self) -> IoResult<AddrTarget> {
        Ok(AddrTarget::Ready(vec![SocketAddr::V4(SocketAddrV4::new(
            self.0, self.1,
        ))]))
    }
}

impl ToSocketAddrs for (Ipv6Addr, u16) {
    fn to_addr_target(&self) -> IoResult<AddrTarget> {
        Ok(AddrTarget::Ready(vec![SocketAddr::V6(SocketAddrV6::new(
            self.0, self.1, 0, 0,
        ))]))
    }
}

impl ToSocketAddrs for (&str, u16) {
    fn to_addr_target(&self) -> IoResult<AddrTarget> {
        let (raw_host, port) = *self;
        if raw_host.is_empty() {
            return Err(IoError::new(IoErrorKind::InvalidInput, "ホスト名が空です"));
        }
        let clean = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host);
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return Ok(AddrTarget::Ready(vec![SocketAddr::new(ip, port)]));
        }
        Ok(AddrTarget::Lookup {
            host: String::from(clean),
            port,
        })
    }
}

impl ToSocketAddrs for (String, u16) {
    fn to_addr_target(&self) -> IoResult<AddrTarget> {
        (self.0.as_str(), self.1).to_addr_target()
    }
}

impl ToSocketAddrs for str {
    fn to_addr_target(&self) -> IoResult<AddrTarget> {
        if let Ok(addr) = self.parse::<SocketAddr>() {
            return Ok(AddrTarget::Ready(vec![addr]));
        }
        let Some((host, port_str)) = self.rsplit_once(':') else {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "アドレスは host:port 形式で指定してください",
            ));
        };
        if !host.starts_with('[') && host.contains(':') {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "IPv6 アドレスとポートを指定する場合は [addr]:port 形式を使用してください",
            ));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| IoError::new(IoErrorKind::InvalidInput, "ポート番号が不正です"))?;
        (host, port).to_addr_target()
    }
}

impl ToSocketAddrs for String {
    fn to_addr_target(&self) -> IoResult<AddrTarget> {
        self.as_str().to_addr_target()
    }
}
