#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod ct;
mod error;
mod rng;

pub mod System {
    pub mod Security {
        pub mod Cryptography {
            pub use crate::ct::{Zeroize, Zeroizing, fixed_time_eq, zeroize_bytes};
            pub use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
            pub use crate::rng::RandomNumberGenerator;
        }
    }
}
