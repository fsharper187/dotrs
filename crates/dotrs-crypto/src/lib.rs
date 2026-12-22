#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod aead;
mod aes_cbc;
mod argon2;
mod ct;
mod ecc;
mod error;
mod hash;
mod mac;
mod pem;
mod rng;

pub mod System {
    pub mod Security {
        pub mod Cryptography {
            pub use crate::aead::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
            pub use crate::aes_cbc::AesCbc;
            pub use crate::argon2::{Argon2Params, Argon2Quota, Argon2id};
            pub use crate::ct::{Zeroize, Zeroizing, fixed_time_eq, zeroize_bytes};
            pub use crate::ecc::{
                Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey, P256Signature,
                P256SigningKey, P256VerifyingKey, Secp256k1Signature, Secp256k1SigningKey,
                Secp256k1VerifyingKey, X25519PublicKey, X25519SecretKey, p256_ecdh, secp256k1_ecdh,
                x25519_diffie_hellman,
            };
            pub use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
            pub use crate::hash::{
                Blake2b, Keccak256, Ripemd160, Sha1, Sha3_256, Sha3_384, Sha3_512, Sha256, Sha384,
                Sha512, Shake128, Shake256,
            };
            pub use crate::mac::{
                HkdfSha256, HkdfSha384, HkdfSha512, HmacSha1, HmacSha3_256, HmacSha3_384,
                HmacSha3_512, HmacSha256, HmacSha384, HmacSha512, Pbkdf2,
            };
            pub use crate::pem::{
                KeyAlgorithm, PrivateKey, PublicKey, decode_pem, decode_pem_secret, encode_pem,
                encode_pem_secret,
            };
            pub use crate::rng::RandomNumberGenerator;
        }
    }
}
