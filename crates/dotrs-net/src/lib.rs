#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod addr;
mod dns;
mod http;
mod ip_network;
mod sse;
mod tcp;
#[cfg(feature = "tls")]
mod tls;
mod udp;
mod uri;
#[cfg(feature = "ws")]
mod ws;

pub mod System {
    pub use crate::uri::{QueryParams, Uri, UriBuilder, UriError};

    pub mod Net {
        pub use crate::addr::{AddrTarget, ToSocketAddrs};
        pub use crate::dns::Dns;
        pub use crate::ip_network::{IPNetwork, IpNetworkError};
        pub use core::net::{
            AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6,
        };

        pub mod Http {
            pub use crate::http::client::{
                HttpClient, HttpClientBuilder, HttpProxy, HttpResponseStream, HttpRetryPolicy,
            };
            pub use crate::http::http1::{
                Http1Options, read_request_head, read_request_head_async, read_response,
                read_response_async, read_response_head, read_response_head_async, write_request,
                write_request_async, write_response_head, write_response_head_async,
            };
            pub use crate::http::{
                BodyFraming, ContentDecoder, ContentDecoderFactory, HeaderValues, HttpContent,
                HttpError, HttpHeaders, HttpMethod, HttpRequestHead, HttpRequestMessage,
                HttpResponseHead, HttpResponseMessage, HttpResult, HttpStatusCode, HttpVersion,
                MultipartFormDataContent, StreamContent,
            };
        }

        #[cfg(feature = "tls")]
        pub mod Security {
            pub use crate::tls::{
                ClientAuthPolicy, SslProtocols, TlsCertificate, TlsClientConfig, TlsServerConfig,
                TlsStream,
            };
        }

        pub mod ServerSentEvents {
            pub use crate::sse::{SseEvent, SseOptions, SseParser, SseReader};
        }

        pub mod Sockets {
            pub use crate::tcp::{
                Incoming, Shutdown, TcpListener, TcpStream, local_ip_for, primary_local_ip,
                primary_local_ipv4, primary_local_ipv6,
            };
            pub use crate::udp::UdpSocket;
        }

        #[cfg(feature = "ws")]
        pub mod WebSockets {
            pub use crate::ws::{
                ClientWebSocket, ClientWebSocketOptions, WebSocketCloseStatus, WebSocketCodec,
                WebSocketFrameOptions, WebSocketMessage, WebSocketOpcode, WebSocketRole,
                WebSocketState, apply_mask, compute_websocket_accept, generate_websocket_key,
                verify_websocket_accept,
            };
        }
    }
}
