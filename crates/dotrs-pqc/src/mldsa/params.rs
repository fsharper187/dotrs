use crate::asn1_pqc::{OID_MLDSA_44, OID_MLDSA_65, OID_MLDSA_87};
use crate::mldsa::MLDsaAlgorithm;

pub(crate) const DSA_N: usize = 256;
pub(crate) const DSA_Q: u32 = 8_380_417;
pub(crate) const DSA_D: u32 = 13;
pub(crate) const PRIVATE_SEED_BYTES: usize = 32;
pub(crate) const MU_BYTES: usize = 64;

/// FIPS 204（ML-DSA）のパラメータセット定義です。
pub(crate) struct MlDsaParams {
    pub(crate) name: &'static str,
    pub(crate) oid_str: &'static str,
    pub(crate) oid_body: &'static [u8],
    pub(crate) k: usize,
    pub(crate) l: usize,
    pub(crate) eta: u32,
    pub(crate) tau: usize,
    pub(crate) beta: u32,
    pub(crate) gamma1: u32,
    pub(crate) gamma2: u32,
    pub(crate) omega: usize,
    pub(crate) c_tilde_bytes: usize,
    pub(crate) pk_len: usize,
    pub(crate) sk_len: usize,
    pub(crate) sig_len: usize,
    pub(crate) s_poly_bytes: usize,
    pub(crate) z_poly_bytes: usize,
    pub(crate) w1_poly_bytes: usize,
    pub(crate) t1_poly_bytes: usize,
    pub(crate) t0_poly_bytes: usize,
}

pub(crate) const PARAMS_44: MlDsaParams = MlDsaParams {
    name: "ML-DSA-44",
    oid_str: "2.16.840.1.101.3.4.3.17",
    oid_body: OID_MLDSA_44,
    k: 4,
    l: 4,
    eta: 2,
    tau: 39,
    beta: 78,
    gamma1: 1 << 17,
    gamma2: (DSA_Q - 1) / 88,
    omega: 80,
    c_tilde_bytes: 32,
    pk_len: 1312,
    sk_len: 2560,
    sig_len: 2420,
    s_poly_bytes: 96,
    z_poly_bytes: 576,
    w1_poly_bytes: 192,
    t1_poly_bytes: 320,
    t0_poly_bytes: 416,
};

pub(crate) const PARAMS_65: MlDsaParams = MlDsaParams {
    name: "ML-DSA-65",
    oid_str: "2.16.840.1.101.3.4.3.18",
    oid_body: OID_MLDSA_65,
    k: 6,
    l: 5,
    eta: 4,
    tau: 49,
    beta: 196,
    gamma1: 1 << 19,
    gamma2: (DSA_Q - 1) / 32,
    omega: 55,
    c_tilde_bytes: 48,
    pk_len: 1952,
    sk_len: 4032,
    sig_len: 3309,
    s_poly_bytes: 128,
    z_poly_bytes: 640,
    w1_poly_bytes: 128,
    t1_poly_bytes: 320,
    t0_poly_bytes: 416,
};

pub(crate) const PARAMS_87: MlDsaParams = MlDsaParams {
    name: "ML-DSA-87",
    oid_str: "2.16.840.1.101.3.4.3.19",
    oid_body: OID_MLDSA_87,
    k: 8,
    l: 7,
    eta: 2,
    tau: 60,
    beta: 120,
    gamma1: 1 << 19,
    gamma2: (DSA_Q - 1) / 32,
    omega: 75,
    c_tilde_bytes: 64,
    pk_len: 2592,
    sk_len: 4896,
    sig_len: 4627,
    s_poly_bytes: 96,
    z_poly_bytes: 640,
    w1_poly_bytes: 128,
    t1_poly_bytes: 320,
    t0_poly_bytes: 416,
};

pub(crate) const fn params_for(alg: MLDsaAlgorithm) -> &'static MlDsaParams {
    match alg {
        MLDsaAlgorithm::MLDsa44 => &PARAMS_44,
        MLDsaAlgorithm::MLDsa65 => &PARAMS_65,
        MLDsaAlgorithm::MLDsa87 => &PARAMS_87,
    }
}

pub(crate) fn alg_from_oid_body(oid_body: &[u8]) -> Option<MLDsaAlgorithm> {
    if oid_body == OID_MLDSA_44 {
        Some(MLDsaAlgorithm::MLDsa44)
    } else if oid_body == OID_MLDSA_65 {
        Some(MLDsaAlgorithm::MLDsa65)
    } else if oid_body == OID_MLDSA_87 {
        Some(MLDsaAlgorithm::MLDsa87)
    } else {
        None
    }
}
