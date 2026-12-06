#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod collections;
mod console;
mod diagnostics;
mod env;
mod guid;
mod io;
#[cfg(feature = "process")]
mod process;
mod random;
#[cfg(feature = "json")]
mod text_json;
mod time;

#[cfg(feature = "json")]
#[doc(hidden)]
pub mod __json_private {
    pub use alloc::vec::Vec;
}

pub mod System {
    pub use crate::console::Console;
    pub use crate::env::{Environment, Stderr, Stdin, Stdout};
    pub use crate::guid::Guid;
    pub use crate::random::Random;
    pub use crate::time::{TimeSpan, UtcDateTime};

    pub mod Collections {
        pub use crate::collections::*;
    }

    pub mod Diagnostics {
        pub use crate::diagnostics::Stopwatch;
        #[cfg(feature = "process")]
        pub use crate::process::{
            ChildStderr, ChildStdin, ChildStdout, ExitStatus, Process, ProcessEncoding,
            ProcessOutput, ProcessStartInfo, Stdio,
        };
    }

    pub mod IO {
        pub use crate::io::*;
    }

    pub mod Text {
        #[cfg(feature = "json")]
        pub mod Json {
            pub use crate::text_json::*;
            pub use crate::{impl_json_struct, json};
        }
    }

    pub mod Threading {
        pub use dotrs_async::*;
    }
}
