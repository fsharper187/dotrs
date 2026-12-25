#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod asn1_keys;
mod bigint;
mod montgomery;
mod padding_enc;
mod padding_sig;
mod params;
mod prime;
mod rsa;
mod rsa_ops;

pub use crate::params::{
    RsaEncryptionPadding, RsaHashAlgorithm, RsaParameters, RsaSignaturePadding,
};
pub use crate::rsa::Rsa;

pub mod System {
    pub mod Security {
        pub mod Cryptography {
            pub use crate::params::{
                RsaEncryptionPadding, RsaHashAlgorithm, RsaParameters, RsaSignaturePadding,
            };
            pub use crate::rsa::Rsa;
        }
    }
}

pub mod prelude {
    pub use crate::System::Security::Cryptography::{
        Rsa, RsaEncryptionPadding, RsaHashAlgorithm, RsaParameters, RsaSignaturePadding,
    };
}
