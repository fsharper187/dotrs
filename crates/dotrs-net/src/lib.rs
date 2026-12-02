#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod addr;
mod dns;
mod tcp;
mod tls;

pub mod System {
    pub mod Net {
        pub use crate::addr::{AddrTarget, ToSocketAddrs};
        pub use crate::dns::Dns;
        pub use core::net::{
            AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6,
        };

        pub mod Security {
            pub use crate::tls::{SslProtocols, TlsClientConfig, TlsServerConfig, TlsStream};
        }

        pub mod Sockets {
            pub use crate::tcp::{Incoming, Shutdown, TcpListener, TcpStream};
        }
    }
}
