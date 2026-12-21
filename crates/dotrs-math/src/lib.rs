#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod error;
mod hilo;
mod ieee_bits;
mod math_basic;
mod math_exp_log;
mod math_inv_trig;
mod math_pow_hyp;
mod math_trig;
mod mathf_basic;
mod mathf_trans;
#[cfg(feature = "numerics")]
mod num_bigint_arith;
#[cfg(feature = "numerics")]
mod num_bigint_bit_fmt;
#[cfg(feature = "numerics")]
mod num_bigint_core;
#[cfg(feature = "numerics")]
mod num_bigint_div;
#[cfg(feature = "numerics")]
mod num_bitops;
#[cfg(feature = "numerics")]
mod num_complex;
#[cfg(feature = "numerics")]
mod num_complex_trans;
#[cfg(feature = "numerics")]
mod num_mat3x2;
#[cfg(feature = "numerics")]
mod num_mat4x4_build;
#[cfg(feature = "numerics")]
mod num_mat4x4_core;
#[cfg(feature = "numerics")]
mod num_plane;
#[cfg(feature = "numerics")]
mod num_quat;
#[cfg(feature = "numerics")]
mod num_vec2;
#[cfg(feature = "numerics")]
mod num_vec3;
#[cfg(feature = "numerics")]
mod num_vec4;
mod rem_pio2;

pub mod System {
    pub use crate::error::{MathError, MathErrorKind, MidpointRounding};
    pub use crate::math_basic::Math;
    pub use crate::mathf_basic::MathF;

    #[cfg(feature = "numerics")]
    pub mod Numerics {
        pub use crate::num_bigint_core::BigInteger;
        pub use crate::num_bitops::BitOperations;
        pub use crate::num_complex::Complex;
        pub use crate::num_mat3x2::Matrix3x2;
        pub use crate::num_mat4x4_core::Matrix4x4;
        pub use crate::num_plane::Plane;
        pub use crate::num_quat::Quaternion;
        pub use crate::num_vec2::Vector2;
        pub use crate::num_vec3::Vector3;
        pub use crate::num_vec4::Vector4;
    }
}
