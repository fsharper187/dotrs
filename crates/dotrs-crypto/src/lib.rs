#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod aead;
mod ct;
mod ecc;
mod error;
mod hash;
mod mac;
mod rng;

pub mod System {
    pub mod Security {
        pub mod Cryptography {
            pub use crate::aead::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
            pub use crate::ct::{Zeroize, Zeroizing, fixed_time_eq, zeroize_bytes};
            pub use crate::ecc::{
                P256Signature, P256SigningKey, P256VerifyingKey, Secp256k1Signature,
                Secp256k1SigningKey, Secp256k1VerifyingKey, p256_ecdh, secp256k1_ecdh,
            };
            pub use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
            pub use crate::hash::{Ripemd160, Sha1, Sha256, Sha384, Sha512};
            pub use crate::mac::{
                HkdfSha256, HkdfSha384, HkdfSha512, HmacSha1, HmacSha256, HmacSha384, HmacSha512,
                Pbkdf2,
            };
            pub use crate::rng::RandomNumberGenerator;
        }
    }
}
