#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod collections;
mod console;
mod diagnostics;
mod guid;
mod io;
mod random;
mod time;

pub mod System {
    pub mod Collections {
        pub use crate::collections::*;
    }

    pub use crate::console::Console;
    pub use crate::guid::Guid;
    pub use crate::random::Random;
    pub use crate::time::{TimeSpan, UtcDateTime};

    pub mod Diagnostics {
        pub use crate::diagnostics::Stopwatch;
    }

    pub mod Threading {
        pub use dotrs_async::*;
    }

    pub mod IO {
        pub use crate::io::*;
    }
}
