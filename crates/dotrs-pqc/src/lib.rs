#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod asn1_pqc;
mod ct;
mod mldsa;
mod mlkem;
mod prehash;
mod slhdsa;

pub use crate::mldsa::{MLDsa, MLDsaAlgorithm};
pub use crate::mlkem::{MLKem, MLKemAlgorithm};
pub use crate::prehash::PqcPreHashAlgorithm;
pub use crate::slhdsa::{SlhDsa, SlhDsaAlgorithm};

pub mod System {
    pub mod Security {
        pub mod Cryptography {
            pub use crate::mldsa::{MLDsa, MLDsaAlgorithm};
            pub use crate::mlkem::{MLKem, MLKemAlgorithm};
            pub use crate::prehash::PqcPreHashAlgorithm;
            pub use crate::slhdsa::{SlhDsa, SlhDsaAlgorithm};
        }
    }
}

pub mod prelude {
    pub use crate::System::Security::Cryptography::{
        MLDsa, MLDsaAlgorithm, MLKem, MLKemAlgorithm, PqcPreHashAlgorithm, SlhDsa, SlhDsaAlgorithm,
    };
}
