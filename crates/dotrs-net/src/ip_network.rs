use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

/// CIDR 形式のネットワーク解析・生成時に発生するエラー
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpNetworkError {
    Empty,
    MissingPrefixLength,
    InvalidAddress,
    InvalidPrefixLength,
}

impl fmt::Display for IpNetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Empty => "CIDR 文字列が空です",
            Self::MissingPrefixLength => "CIDR のプレフィックス長 ('/N') が含まれていません",
            Self::InvalidAddress => "CIDR の IP アドレス形式が不正です",
            Self::InvalidPrefixLength => "CIDR のプレフィックス長が不正または範囲外です",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for IpNetworkError {}

const fn ipv4_mask_bits(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        !0u32
    } else {
        (!0u32) << (32 - prefix_len)
    }
}

const fn ipv6_mask_bits(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        !0u128
    } else {
        (!0u128) << (128 - prefix_len)
    }
}

const fn ipv4_to_u32(addr: Ipv4Addr) -> u32 {
    u32::from_be_bytes(addr.octets())
}

const fn u32_to_ipv4(bits: u32) -> Ipv4Addr {
    let [b0, b1, b2, b3] = bits.to_be_bytes();
    Ipv4Addr::new(b0, b1, b2, b3)
}

const fn ipv6_to_u128(addr: Ipv6Addr) -> u128 {
    u128::from_be_bytes(addr.octets())
}

const fn u128_to_ipv6(bits: u128) -> Ipv6Addr {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
    ] = bits.to_be_bytes();
    Ipv6Addr::new(
        u16::from_be_bytes([b0, b1]),
        u16::from_be_bytes([b2, b3]),
        u16::from_be_bytes([b4, b5]),
        u16::from_be_bytes([b6, b7]),
        u16::from_be_bytes([b8, b9]),
        u16::from_be_bytes([b10, b11]),
        u16::from_be_bytes([b12, b13]),
        u16::from_be_bytes([b14, b15]),
    )
}

/// IPv4 / IPv6 の CIDR サブネットを表す値型（.NET の `System.Net.IPNetwork` に相当）
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IPNetwork {
    V4 { network: Ipv4Addr, prefix_len: u8 },
    V6 { network: Ipv6Addr, prefix_len: u8 },
}

impl IPNetwork {
    /// IP アドレスとプレフィックス長から正規化された `IPNetwork` を生成します。
    pub fn create(addr: IpAddr, prefix_len: u8) -> Result<Self, IpNetworkError> {
        match addr {
            IpAddr::V4(v4) => Self::create_v4(v4, prefix_len),
            IpAddr::V6(v6) => Self::create_v6(v6, prefix_len),
        }
    }

    /// IPv4 アドレスとプレフィックス長（`0..=32`）から正規化された `IPNetwork` を生成します。
    pub fn create_v4(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, IpNetworkError> {
        if prefix_len > 32 {
            return Err(IpNetworkError::InvalidPrefixLength);
        }
        let mask = ipv4_mask_bits(prefix_len);
        let normalized = u32_to_ipv4(ipv4_to_u32(addr) & mask);
        Ok(Self::V4 {
            network: normalized,
            prefix_len,
        })
    }

    /// IPv6 アドレスとプレフィックス長（`0..=128`）から正規化された `IPNetwork` を生成します。
    pub fn create_v6(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, IpNetworkError> {
        if prefix_len > 128 {
            return Err(IpNetworkError::InvalidPrefixLength);
        }
        let mask = ipv6_mask_bits(prefix_len);
        let normalized = u128_to_ipv6(ipv6_to_u128(addr) & mask);
        Ok(Self::V6 {
            network: normalized,
            prefix_len,
        })
    }

    /// CIDR 形式文字列（例: `"192.168.1.45/24"`, `"2001:db8::/32"`）を解析・正規化します。
    pub fn parse(cidr: &str) -> Result<Self, IpNetworkError> {
        if cidr.is_empty() {
            return Err(IpNetworkError::Empty);
        }
        let Some((addr_part, prefix_part)) = cidr.split_once('/') else {
            return Err(IpNetworkError::MissingPrefixLength);
        };
        let addr = addr_part
            .parse::<IpAddr>()
            .map_err(|_| IpNetworkError::InvalidAddress)?;
        if prefix_part.is_empty() || !prefix_part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(IpNetworkError::InvalidPrefixLength);
        }
        let prefix_len = prefix_part
            .parse::<u8>()
            .map_err(|_| IpNetworkError::InvalidPrefixLength)?;
        Self::create(addr, prefix_len)
    }

    /// 正規化済みネットワークアドレス（先頭アドレス）を返します。
    pub const fn network_address(&self) -> IpAddr {
        match *self {
            Self::V4 { network, .. } => IpAddr::V4(network),
            Self::V6 { network, .. } => IpAddr::V6(network),
        }
    }

    /// ネットワークの基底アドレスを返します（`network_address` の .NET 親和別名）。
    pub const fn base_address(&self) -> IpAddr {
        self.network_address()
    }

    /// プレフィックス長（IPv4 は `0..=32`、IPv6 は `0..=128`）を返します。
    pub const fn prefix_length(&self) -> u8 {
        match *self {
            Self::V4 { prefix_len, .. } | Self::V6 { prefix_len, .. } => prefix_len,
        }
    }

    pub const fn is_ipv4(&self) -> bool {
        matches!(self, Self::V4 { .. })
    }

    pub const fn is_ipv6(&self) -> bool {
        matches!(self, Self::V6 { .. })
    }

    /// IPv4 サブネットマスクを返します（IPv6 の場合は `None`）。
    pub const fn netmask_v4(&self) -> Option<Ipv4Addr> {
        match *self {
            Self::V4 { prefix_len, .. } => Some(u32_to_ipv4(ipv4_mask_bits(prefix_len))),
            Self::V6 { .. } => None,
        }
    }

    /// IPv4 ブロードキャストアドレスを返します（IPv6 の場合は `None`）。
    pub const fn broadcast_v4(&self) -> Option<Ipv4Addr> {
        match *self {
            Self::V4 {
                network,
                prefix_len,
            } => {
                let mask = ipv4_mask_bits(prefix_len);
                let bcast = (ipv4_to_u32(network) & mask) | !mask;
                Some(u32_to_ipv4(bcast))
            }
            Self::V6 { .. } => None,
        }
    }

    /// サブネット範囲内の最終アドレスを返します。
    pub const fn last_address(&self) -> IpAddr {
        match *self {
            Self::V4 {
                network,
                prefix_len,
            } => {
                let mask = ipv4_mask_bits(prefix_len);
                let last = (ipv4_to_u32(network) & mask) | !mask;
                IpAddr::V4(u32_to_ipv4(last))
            }
            Self::V6 {
                network,
                prefix_len,
            } => {
                let mask = ipv6_mask_bits(prefix_len);
                let last = (ipv6_to_u128(network) & mask) | !mask;
                IpAddr::V6(u128_to_ipv6(last))
            }
        }
    }

    /// 指定された IP アドレスがこのサブネットに含まれるかを判定します（IPv4/IPv6 異ファミリは常に `false`）。
    pub const fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(addr),
            ) => {
                let mask = ipv4_mask_bits(prefix_len);
                (ipv4_to_u32(addr) & mask) == (ipv4_to_u32(network) & mask)
            }
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(addr),
            ) => {
                let mask = ipv6_mask_bits(prefix_len);
                (ipv6_to_u128(addr) & mask) == (ipv6_to_u128(network) & mask)
            }
            _ => false,
        }
    }

    /// 別ネットワーク `other` がこのネットワークに完全に包含されるかを判定します。
    pub const fn contains_network(&self, other: &Self) -> bool {
        match (*self, *other) {
            (Self::V4 { .. }, Self::V4 { .. }) | (Self::V6 { .. }, Self::V6 { .. }) => {
                self.prefix_length() <= other.prefix_length()
                    && self.contains(other.network_address())
            }
            _ => false,
        }
    }
}

impl fmt::Display for IPNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 {
                network,
                prefix_len,
            } => write!(f, "{}/{}", network, prefix_len),
            Self::V6 {
                network,
                prefix_len,
            } => write!(f, "{}/{}", network, prefix_len),
        }
    }
}

impl FromStr for IPNetwork {
    type Err = IpNetworkError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}
