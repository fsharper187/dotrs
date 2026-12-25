use crate::asn1_pqc::{OID_MLKEM_512, OID_MLKEM_768, OID_MLKEM_1024};
use crate::mlkem::MLKemAlgorithm;

pub(crate) const KYBER_N: usize = 256;
pub(crate) const KYBER_Q: u32 = 3329;
pub(crate) const SHARED_SECRET_BYTES: usize = 32;
pub(crate) const PRIVATE_SEED_BYTES: usize = 64;

/// FIPS 203（ML-KEM）のパラメータセット定義です。
pub(crate) struct MlKemParams {
    pub(crate) name: &'static str,
    pub(crate) oid_str: &'static str,
    pub(crate) oid_body: &'static [u8],
    pub(crate) k: usize,
    pub(crate) eta1: usize,
    pub(crate) eta2: usize,
    pub(crate) du: u32,
    pub(crate) dv: u32,
    pub(crate) ek_len: usize,
    pub(crate) dk_pke_len: usize,
    pub(crate) dk_len: usize,
    pub(crate) c1_len: usize,
    pub(crate) ct_len: usize,
}

pub(crate) const PARAMS_512: MlKemParams = MlKemParams {
    name: "ML-KEM-512",
    oid_str: "2.16.840.1.101.3.4.4.1",
    oid_body: OID_MLKEM_512,
    k: 2,
    eta1: 3,
    eta2: 2,
    du: 10,
    dv: 4,
    ek_len: 800,
    dk_pke_len: 768,
    dk_len: 1632,
    c1_len: 640,
    ct_len: 768,
};

pub(crate) const PARAMS_768: MlKemParams = MlKemParams {
    name: "ML-KEM-768",
    oid_str: "2.16.840.1.101.3.4.4.2",
    oid_body: OID_MLKEM_768,
    k: 3,
    eta1: 2,
    eta2: 2,
    du: 10,
    dv: 4,
    ek_len: 1184,
    dk_pke_len: 1152,
    dk_len: 2400,
    c1_len: 960,
    ct_len: 1088,
};

pub(crate) const PARAMS_1024: MlKemParams = MlKemParams {
    name: "ML-KEM-1024",
    oid_str: "2.16.840.1.101.3.4.4.3",
    oid_body: OID_MLKEM_1024,
    k: 4,
    eta1: 2,
    eta2: 2,
    du: 11,
    dv: 5,
    ek_len: 1568,
    dk_pke_len: 1536,
    dk_len: 3168,
    c1_len: 1408,
    ct_len: 1568,
};

pub(crate) const fn params_for(alg: MLKemAlgorithm) -> &'static MlKemParams {
    match alg {
        MLKemAlgorithm::MLKem512 => &PARAMS_512,
        MLKemAlgorithm::MLKem768 => &PARAMS_768,
        MLKemAlgorithm::MLKem1024 => &PARAMS_1024,
    }
}

pub(crate) fn alg_from_oid_body(oid_body: &[u8]) -> Option<MLKemAlgorithm> {
    if oid_body == OID_MLKEM_512 {
        Some(MLKemAlgorithm::MLKem512)
    } else if oid_body == OID_MLKEM_768 {
        Some(MLKemAlgorithm::MLKem768)
    } else if oid_body == OID_MLKEM_1024 {
        Some(MLKemAlgorithm::MLKem1024)
    } else {
        None
    }
}
