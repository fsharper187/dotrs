use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use dotrs_core::System::IO::{IoError, IoErrorKind, IoResult};

/// DNS 名前解決（.NET の System.Net.Dns に相当）
pub struct Dns;

impl Dns {
    /// ホスト名とポート番号から接続候補となる SocketAddr 一覧を取得します。
    pub fn lookup_host(host: &str, port: u16) -> IoResult<Vec<SocketAddr>> {
        if host.is_empty() {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "ホスト名が空です",
            ));
        }
        let clean = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        dotrs_pal::net::resolve_host(clean, port).map_err(IoError::from_os_error)
    }

    /// 非同期でホスト名とポート番号から SocketAddr 一覧を取得します。
    pub async fn lookup_host_async(host: &str, port: u16) -> IoResult<Vec<SocketAddr>> {
        let owned = String::from(host);
        dotrs_async::Task::run(move || Self::lookup_host(&owned, port)).await
    }

    /// ホスト名に対応する IP アドレス一覧を取得します（.NET の Dns.GetHostAddresses に相当）。
    pub fn get_host_addresses(host: &str) -> IoResult<Vec<IpAddr>> {
        let addrs = Self::lookup_host(host, 0)?;
        let mut ips = Vec::with_capacity(addrs.len());
        for sa in addrs {
            let ip = sa.ip();
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        Ok(ips)
    }

    /// 非同期でホスト名に対応する IP アドレス一覧を取得します（.NET の Dns.GetHostAddressesAsync に相当）。
    pub async fn get_host_addresses_async(host: &str) -> IoResult<Vec<IpAddr>> {
        let owned = String::from(host);
        dotrs_async::Task::run(move || Self::get_host_addresses(&owned)).await
    }
}
