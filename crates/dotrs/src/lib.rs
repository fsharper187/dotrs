#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

#[cfg(all(feature = "compression", feature = "net"))]
mod http_compression;

#[cfg(feature = "json")]
pub use dotrs_core::{impl_json_enum, impl_json_struct, json};

pub mod System {
    #[cfg(feature = "compression")]
    pub use dotrs_compression::System::Formats;
    pub use dotrs_core::System::{
        Buffers, Collections, Console, ConsoleColor, Convert, ConvertError, DateOnly, DayOfWeek,
        Decimal, DecimalParseError, Diagnostics, Environment, Guid, JstDateTime, KeyCode, KeyEvent,
        KeyModifiers, Logging, Math, MathError, MathErrorKind, MathF, MidpointRounding,
        OffsetDateTime, Random, RawModeGuard, SemVer, Stderr, Stdin, Stdout, Threading, TimeOnly,
        TimeSpan, UtcDateTime, Version, VersionParseError, local_utc_offset,
        local_utc_offset_minutes,
    };
    #[cfg(feature = "numerics")]
    pub use dotrs_math::System::Numerics;
    #[cfg(feature = "net")]
    pub use dotrs_net::System::{Net, QueryParams, Uri, UriBuilder, UriError};
    #[cfg(feature = "xml")]
    pub use dotrs_xml::System::Xml;

    pub mod IO {
        pub use dotrs_core::System::IO::*;

        #[cfg(feature = "compression")]
        pub mod Compression {
            #[cfg(feature = "net")]
            pub use crate::http_compression::{
                DeflateContentDecoder, GZipContentDecoder, HttpClientBuilderCompressionExt,
                ZLibContentDecoder, ZstandardContentDecoder, register_all_decoders,
            };
            pub use dotrs_compression::System::IO::Compression::*;
        }
    }

    #[cfg(feature = "crypto")]
    pub mod Security {
        pub mod Cryptography {
            pub use dotrs_crypto::System::Security::Cryptography::*;
            #[cfg(feature = "pqc")]
            pub use dotrs_pqc::System::Security::Cryptography::{
                MLDsa, MLDsaAlgorithm, MLKem, MLKemAlgorithm, PqcPreHashAlgorithm, SlhDsa,
                SlhDsaAlgorithm,
            };
            #[cfg(feature = "rsa")]
            pub use dotrs_rsa::System::Security::Cryptography::{
                Rsa, RsaEncryptionPadding, RsaHashAlgorithm, RsaParameters, RsaSignaturePadding,
            };
        }
    }

    pub mod Text {
        pub use dotrs_core::System::Text::*;
        #[cfg(feature = "toml")]
        pub use dotrs_toml::System::Text::Toml;
        #[cfg(feature = "yaml")]
        pub use dotrs_yaml::System::Text::Yaml;
    }
}

pub mod prelude {
    pub use alloc::boxed::Box;
    pub use alloc::string::{String, ToString};
    pub use alloc::sync::Arc;
    pub use alloc::vec::Vec;
    pub use alloc::{format, vec};

    pub use crate::System::Buffers::ByteSet;
    pub use crate::System::Collections::{
        AsciiIgnoreCase, Dictionary, HashSet, List, OrderedDictionary, PriorityQueue, Queue,
        SortedDictionary,
    };
    #[cfg(feature = "process")]
    pub use crate::System::Diagnostics::{
        Process, ProcessEncoding, ProcessResourceUsage, ProcessStartInfo, Stdio,
    };
    pub use crate::System::Diagnostics::{ShutdownSignal, Stopwatch};
    #[cfg(feature = "fs-watch")]
    pub use crate::System::IO::FileSystemWatcher;
    pub use crate::System::IO::{
        AsPath, AsyncRead, AsyncWrite, BufRead, BufReader, BufWriter, Cursor, IoError, IoErrorKind,
        IoResult, Path, PathBuf, Read, Seek, SeekFrom, SliceCursor, Write,
    };
    #[cfg(feature = "fs")]
    pub use crate::System::IO::{
        Directory, File, FileMetadata, PollingWatcher, TempDir, TempDirectory, TempFile,
    };
    pub use crate::System::Logging::{LogLevel, Logger};
    #[cfg(feature = "net")]
    pub use crate::System::Net::Http::{
        ContentDecoder, HttpClient, HttpClientBuilder, HttpContent, HttpError, HttpHeaders,
        HttpMethod, HttpProxy, HttpRequestMessage, HttpResponseMessage, HttpResponseStream,
        HttpResult, HttpRetryPolicy, HttpStatusCode, HttpVersion, MultipartFormDataContent,
        StreamContent,
    };
    #[cfg(all(feature = "net", feature = "tls"))]
    pub use crate::System::Net::Security::{
        ClientAuthPolicy, SslProtocols, TlsCertificate, TlsClientConfig, TlsServerConfig, TlsStream,
    };
    #[cfg(feature = "net")]
    pub use crate::System::Net::ServerSentEvents::{SseEvent, SseParser, SseReader};
    #[cfg(feature = "net")]
    pub use crate::System::Net::Sockets::{TcpListener, TcpStream, UdpSocket};
    #[cfg(feature = "ws")]
    pub use crate::System::Net::WebSockets::{
        ClientWebSocket, ClientWebSocketOptions, WebSocketCloseStatus, WebSocketMessage,
        WebSocketState,
    };
    #[cfg(feature = "net")]
    pub use crate::System::Net::{IPNetwork, IpNetworkError};
    #[cfg(feature = "crypto")]
    pub use crate::System::Security::Cryptography::{
        Aes128Gcm, Aes256Gcm, ChaCha20Poly1305, CryptoError, CryptoResult, Ed25519SigningKey,
        Ed25519VerifyingKey, HkdfSha256, HmacSha256, HmacSha512, P256SigningKey, P256VerifyingKey,
        PrivateKey, PublicKey, RandomNumberGenerator, Sha256, Sha512, X25519PublicKey,
        X25519SecretKey, Zeroizing,
    };
    #[cfg(feature = "json")]
    pub use crate::System::Text::Json::*;
    #[cfg(feature = "regex")]
    pub use crate::System::Text::RegularExpressions::{
        Regex, RegexError, RegexMatch, RegexOptions,
    };
    pub use crate::System::Text::{AmbiguousWidth, WidthTargets};
    #[cfg(feature = "encoding")]
    pub use crate::System::Text::{Encoding, EncodingError, EncodingReader, EncodingWriter};
    pub use crate::System::Threading::Channels::Channel;
    pub use crate::System::Threading::{
        AsyncMutex, AsyncSemaphore, CancellationToken, CancellationTokenSource, LazyLock, Mutex,
        OnceLock, PeriodicTimer, RwLock, Task, block_on,
    };
    pub use crate::System::{
        Console, ConsoleColor, Convert, DateOnly, DayOfWeek, Decimal, Environment, Guid,
        JstDateTime, MidpointRounding, OffsetDateTime, Random, SemVer, TimeOnly, TimeSpan,
        UtcDateTime, Version,
    };
    #[cfg(feature = "net")]
    pub use crate::System::{QueryParams, Uri, UriBuilder, UriError};
}

pub mod runtime {
    use alloc::format;
    use core::fmt::Display;

    #[cfg(feature = "standalone-runtime")]
    #[doc(hidden)]
    pub use dotrs_pal::pal_define_entry;
    pub use dotrs_pal::{
        BareMetalConfig, BareMetalFileStat, BareMetalFsDriver, BareMetalNetDriver, RuntimeError,
        RuntimeErrorKind, SystemAllocator, UefiContext, exit_process, now_micros,
        try_enter_bare_metal_mode, try_init_bare_metal, try_register_fs_driver,
        try_register_net_driver, uefi_context,
    };

    fn report_exit_error(err: &dyn Display) -> u32 {
        let message = format!("Error: {err}");
        crate::System::Console::write_error_line(&message);
        1
    }

    /// エントリポイント関数の戻り値をプロセス終了コードへ変換するトレイト
    pub trait IntoExitCode {
        fn into_exit_code(self) -> u32;
    }

    impl IntoExitCode for () {
        fn into_exit_code(self) -> u32 {
            0
        }
    }

    impl IntoExitCode for u32 {
        fn into_exit_code(self) -> u32 {
            self
        }
    }

    impl IntoExitCode for i32 {
        fn into_exit_code(self) -> u32 {
            self as u32
        }
    }

    impl<T: IntoExitCode, E: Display> IntoExitCode for Result<T, E> {
        fn into_exit_code(self) -> u32 {
            match self {
                Ok(value) => value.into_exit_code(),
                Err(err) => report_exit_error(&err),
            }
        }
    }
}

/// `#![no_std]` + `#![no_main]` バイナリ用の同期エントリポイント定義マクロ
#[cfg(feature = "standalone-runtime")]
#[macro_export]
macro_rules! entry {
    ($main_fn:path) => {
        #[panic_handler]
        fn __dotrs_panic(_info: &core::panic::PanicInfo) -> ! {
            $crate::runtime::exit_process(101)
        }

        $crate::runtime::pal_define_entry!($crate::runtime::IntoExitCode::into_exit_code(
            $main_fn()
        ));
    };
}

/// `#![no_std]` + `#![no_main]` バイナリ用の非同期 (`async fn`) エントリポイント定義マクロ
#[cfg(feature = "standalone-runtime")]
#[macro_export]
macro_rules! async_entry {
    ($async_main_fn:path) => {
        #[panic_handler]
        fn __dotrs_panic(_info: &core::panic::PanicInfo) -> ! {
            $crate::runtime::exit_process(101)
        }

        $crate::runtime::pal_define_entry!({
            let result = $crate::System::Threading::block_on($async_main_fn());
            $crate::runtime::IntoExitCode::into_exit_code(result)
        });
    };
}
