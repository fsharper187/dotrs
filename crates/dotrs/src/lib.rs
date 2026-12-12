#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

#[cfg(feature = "json")]
pub use dotrs_core::{impl_json_enum, impl_json_struct, json};

pub mod System {
    pub use dotrs_core::System::{
        Console, Convert, ConvertError, DateOnly, DayOfWeek, Decimal, DecimalParseError,
        Environment, Guid, JstDateTime, Math, MathF, MidpointRounding, OffsetDateTime, Random,
        SemVer, Stderr, Stdin, Stdout, TimeOnly, TimeSpan, UtcDateTime, Version, VersionParseError,
        local_utc_offset, local_utc_offset_minutes,
    };
    #[cfg(feature = "net")]
    pub use dotrs_net::System::{Uri, UriError};

    pub use dotrs_core::System::{Buffers, Collections, Diagnostics, IO, Text};
    #[cfg(feature = "net")]
    pub use dotrs_net::System::Net;

    pub mod Threading {
        pub use dotrs_core::System::Threading::*;
        pub use dotrs_pal::{
            Condvar, Mutex, MutexGuard, ThreadHandle, WaitTimeoutResult, sleep_ms, spawn_thread,
        };
    }
}

pub mod runtime {
    use alloc::format;
    use core::fmt::Display;

    #[cfg(feature = "standalone-runtime")]
    #[doc(hidden)]
    pub use dotrs_pal::pal_define_entry;
    pub use dotrs_pal::{SystemAllocator, exit_process, now_micros};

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
    pub use crate::System::Diagnostics::Stopwatch;
    #[cfg(feature = "process")]
    pub use crate::System::Diagnostics::{Process, ProcessEncoding, ProcessStartInfo, Stdio};
    pub use crate::System::IO::{
        AsPath, AsyncRead, AsyncWrite, Cursor, IoError, IoErrorKind, IoResult, Path, PathBuf, Read,
        Seek, SeekFrom, SliceCursor, Write,
    };
    #[cfg(feature = "fs")]
    pub use crate::System::IO::{Directory, File};
    #[cfg(feature = "net")]
    pub use crate::System::Net::Http::{
        HttpClient, HttpClientBuilder, HttpContent, HttpError, HttpHeaders, HttpMethod,
        HttpRequestMessage, HttpResponseMessage, HttpResult, HttpStatusCode, HttpVersion,
    };
    pub use crate::System::Text::{AmbiguousWidth, WidthTargets};
    #[cfg(feature = "encoding")]
    pub use crate::System::Text::{Encoding, EncodingError, EncodingReader, EncodingWriter};
    #[cfg(feature = "json")]
    pub use crate::System::Text::Json::*;
    #[cfg(feature = "regex")]
    pub use crate::System::Text::RegularExpressions::{
        Regex, RegexError, RegexMatch, RegexOptions,
    };
    pub use crate::System::Threading::{
        CancellationToken, CancellationTokenSource, Task, block_on,
    };
    pub use crate::System::{
        Console, Convert, DateOnly, DayOfWeek, Decimal, Environment, Guid, JstDateTime,
        MidpointRounding, OffsetDateTime, Random, SemVer, TimeOnly, TimeSpan, UtcDateTime, Version,
    };
    #[cfg(feature = "net")]
    pub use crate::System::{Uri, UriError};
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
