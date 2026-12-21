#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod buffers;
mod collections;
mod console;
mod convert;
mod decimal;
mod diagnostics;
mod env;
mod guid;
mod io;
mod logging;
mod math;
#[cfg(feature = "process")]
mod process;
mod random;
mod text;
mod threading;
mod time;
mod version;

pub mod System {
    pub use crate::console::{
        Console, ConsoleColor, KeyCode, KeyEvent, KeyModifiers, RawModeGuard,
    };
    pub use crate::convert::{Convert, ConvertError};
    pub use crate::decimal::{Decimal, DecimalParseError};
    pub use crate::env::{Environment, Stderr, Stdin, Stdout};
    pub use crate::guid::Guid;
    pub use crate::random::Random;
    pub use crate::time::{
        DateOnly, DayOfWeek, JstDateTime, OffsetDateTime, TimeOnly, TimeSpan, UtcDateTime,
        local_utc_offset, local_utc_offset_minutes,
    };
    pub use crate::version::{SemVer, Version, VersionParseError};
    pub use dotrs_math::System::{Math, MathError, MathErrorKind, MathF, MidpointRounding};

    pub mod Buffers {
        pub use crate::buffers::ByteSet;
    }

    pub mod Collections {
        pub use crate::collections::*;
    }

    pub mod Diagnostics {
        pub use crate::diagnostics::{ShutdownSignal, Stopwatch};
        #[cfg(feature = "process")]
        pub use crate::process::{
            ChildStderr, ChildStdin, ChildStdout, ExitStatus, Process, ProcessEncoding,
            ProcessOutput, ProcessResourceUsage, ProcessStartInfo, Stdio,
        };

        pub mod Logging {
            pub use crate::logging::*;
        }
    }

    pub mod IO {
        pub use crate::io::*;
    }

    pub mod Logging {
        pub use crate::logging::*;
    }

    pub mod Text {
        #[cfg(feature = "encoding")]
        pub use crate::text::encoding::{
            DecodeMap, DetectedEncoding, EncodeMap, EncodeSink, Encoding, EncodingError,
            EncodingErrorKind, EncodingOptions, EncodingReader, EncodingWriter, FieldPad,
            GlyphStyle, PadDirection, UnmappedBytes, UnmappedChar, normalize_japanese_symbols,
        };
        pub use crate::text::glob::{
            glob_match, glob_match_ignore_ascii_case, path_glob_match,
            path_glob_match_ignore_ascii_case,
        };
        pub use crate::text::key_value::{
            KeyValueDocument, KeyValueError, KeyValueFormat, KeyValueText,
        };
        pub use crate::text::width::{
            AmbiguousWidth, WidthTargets, char_width, char_width_cjk, char_width_with,
            display_width, display_width_cjk, display_width_with, fullwidth_katakana_to_halfwidth,
            halfwidth_katakana_to_fullwidth, hiragana_to_katakana, katakana_to_hiragana,
            to_fullwidth, to_fullwidth_with, to_halfwidth, to_halfwidth_with, truncate_by_width,
        };

        pub mod Csv {
            pub use crate::text::csv::{
                CsvError, CsvErrorKind, CsvOptions, CsvReader, CsvRecord, CsvWriter,
            };
        }

        #[cfg(feature = "json")]
        pub mod Json {
            pub use crate::text::json::*;
            pub use crate::{impl_json_enum, impl_json_struct, json};
        }

        #[cfg(feature = "regex")]
        pub mod RegularExpressions {
            pub use crate::text::regex::{
                Group, Regex, RegexError, RegexErrorKind, RegexMatch, RegexMatches, RegexOptions,
                ValueMatch, ValueMatches,
            };
        }
    }

    pub mod Threading {
        pub use crate::threading::{LazyLock, sleep};
        pub use dotrs_async::*;
        pub use dotrs_pal::{
            Condvar, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard,
            ThreadHandle, WaitTimeoutResult, current_thread_id, sleep_ms, spawn_thread,
        };
    }
}

#[cfg(feature = "json")]
#[doc(hidden)]
pub mod __json_private {
    pub use alloc::vec::Vec;
}
