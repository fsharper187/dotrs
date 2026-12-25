use crate::asn1_pqc::{
    OID_SLHDSA_SHA2_128F, OID_SLHDSA_SHA2_128S, OID_SLHDSA_SHA2_192F, OID_SLHDSA_SHA2_192S,
    OID_SLHDSA_SHA2_256F, OID_SLHDSA_SHA2_256S, OID_SLHDSA_SHAKE_128F, OID_SLHDSA_SHAKE_128S,
    OID_SLHDSA_SHAKE_192F, OID_SLHDSA_SHAKE_192S, OID_SLHDSA_SHAKE_256F, OID_SLHDSA_SHAKE_256S,
};
use crate::slhdsa::SlhDsaAlgorithm;

pub(crate) const MAX_N: usize = 32;

/// FIPS 205 §11 のハッシュ関数ファミリ区分です。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlhHashFamily {
    /// §11.1 `SLH-DSA-SHAKE-*`（32B 非圧縮 ADRS・全プリミティブ SHAKE256）
    Shake256,
    /// §11.2.1 `SLH-DSA-SHA2-128s/f`（22B 圧縮 ADRS・全プリミティブ SHA-256）
    Sha2Cat1,
    /// §11.2.2 `SLH-DSA-SHA2-192s/f`, `256s/f`（22B 圧縮 ADRS・PRF/F は SHA-256、他は SHA-512）
    Sha2Cat35,
}

/// FIPS 205 Table 2 のパラメータセット定義です。
pub(crate) struct SlhDsaParams {
    pub(crate) name: &'static str,
    pub(crate) oid_str: &'static str,
    pub(crate) oid_body: &'static [u8],
    pub(crate) family: SlhHashFamily,
    pub(crate) n: usize,
    pub(crate) h: usize,
    pub(crate) d: usize,
    pub(crate) h_prime: usize,
    pub(crate) a: usize,
    pub(crate) k: usize,
    pub(crate) m: usize,
    pub(crate) wots_len: usize,
    pub(crate) pk_len: usize,
    pub(crate) sk_len: usize,
    pub(crate) seed_len: usize,
    pub(crate) sig_len: usize,
}

impl SlhDsaParams {
    pub(crate) const fn md_bytes(&self) -> usize {
        self.k.saturating_mul(self.a).div_ceil(8)
    }

    pub(crate) const fn idx_tree_bytes(&self) -> usize {
        self.h.saturating_sub(self.h_prime).div_ceil(8)
    }

    pub(crate) const fn idx_leaf_bytes(&self) -> usize {
        self.h_prime.div_ceil(8)
    }

    pub(crate) const fn fors_sig_bytes(&self) -> usize {
        self.k
            .saturating_mul(self.a.saturating_add(1))
            .saturating_mul(self.n)
    }

    pub(crate) const fn wots_sig_bytes(&self) -> usize {
        self.wots_len.saturating_mul(self.n)
    }

    pub(crate) const fn xmss_sig_bytes(&self) -> usize {
        self.wots_len
            .saturating_add(self.h_prime)
            .saturating_mul(self.n)
    }
}

macro_rules! slh_params {
    (
        $name:expr, $oid_str:expr, $oid_body:expr, $family:expr,
        $n:expr, $h:expr, $d:expr, $hp:expr, $a:expr, $k:expr, $m:expr, $sig:expr
    ) => {
        SlhDsaParams {
            name: $name,
            oid_str: $oid_str,
            oid_body: $oid_body,
            family: $family,
            n: $n,
            h: $h,
            d: $d,
            h_prime: $hp,
            a: $a,
            k: $k,
            m: $m,
            wots_len: 2 * $n + 3,
            pk_len: 2 * $n,
            sk_len: 4 * $n,
            seed_len: 3 * $n,
            sig_len: $sig,
        }
    };
}

pub(crate) const SHA2_128S: SlhDsaParams = slh_params!(
    "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.20",
    OID_SLHDSA_SHA2_128S,
    SlhHashFamily::Sha2Cat1,
    16,
    63,
    7,
    9,
    12,
    14,
    30,
    7856
);
pub(crate) const SHA2_128F: SlhDsaParams = slh_params!(
    "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.21",
    OID_SLHDSA_SHA2_128F,
    SlhHashFamily::Sha2Cat1,
    16,
    66,
    22,
    3,
    6,
    33,
    34,
    17088
);
pub(crate) const SHA2_192S: SlhDsaParams = slh_params!(
    "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.22",
    OID_SLHDSA_SHA2_192S,
    SlhHashFamily::Sha2Cat35,
    24,
    63,
    7,
    9,
    14,
    17,
    39,
    16224
);
pub(crate) const SHA2_192F: SlhDsaParams = slh_params!(
    "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.23",
    OID_SLHDSA_SHA2_192F,
    SlhHashFamily::Sha2Cat35,
    24,
    66,
    22,
    3,
    8,
    33,
    42,
    35664
);
pub(crate) const SHA2_256S: SlhDsaParams = slh_params!(
    "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.24",
    OID_SLHDSA_SHA2_256S,
    SlhHashFamily::Sha2Cat35,
    32,
    64,
    8,
    8,
    14,
    22,
    47,
    29792
);
pub(crate) const SHA2_256F: SlhDsaParams = slh_params!(
    "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.25",
    OID_SLHDSA_SHA2_256F,
    SlhHashFamily::Sha2Cat35,
    32,
    68,
    17,
    4,
    9,
    35,
    49,
    49856
);

pub(crate) const SHAKE_128S: SlhDsaParams = slh_params!(
    "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.26",
    OID_SLHDSA_SHAKE_128S,
    SlhHashFamily::Shake256,
    16,
    63,
    7,
    9,
    12,
    14,
    30,
    7856
);
pub(crate) const SHAKE_128F: SlhDsaParams = slh_params!(
    "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.27",
    OID_SLHDSA_SHAKE_128F,
    SlhHashFamily::Shake256,
    16,
    66,
    22,
    3,
    6,
    33,
    34,
    17088
);
pub(crate) const SHAKE_192S: SlhDsaParams = slh_params!(
    "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.28",
    OID_SLHDSA_SHAKE_192S,
    SlhHashFamily::Shake256,
    24,
    63,
    7,
    9,
    14,
    17,
    39,
    16224
);
pub(crate) const SHAKE_192F: SlhDsaParams = slh_params!(
    "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.29",
    OID_SLHDSA_SHAKE_192F,
    SlhHashFamily::Shake256,
    24,
    66,
    22,
    3,
    8,
    33,
    42,
    35664
);
pub(crate) const SHAKE_256S: SlhDsaParams = slh_params!(
    "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.30",
    OID_SLHDSA_SHAKE_256S,
    SlhHashFamily::Shake256,
    32,
    64,
    8,
    8,
    14,
    22,
    47,
    29792
);
pub(crate) const SHAKE_256F: SlhDsaParams = slh_params!(
    "SLH-DSA-SHAKE-256f",
    "2.16.840.1.101.3.4.3.31",
    OID_SLHDSA_SHAKE_256F,
    SlhHashFamily::Shake256,
    32,
    68,
    17,
    4,
    9,
    35,
    49,
    49856
);

pub(crate) const fn params_for(alg: SlhDsaAlgorithm) -> &'static SlhDsaParams {
    match alg {
        SlhDsaAlgorithm::SlhDsaSha2_128s => &SHA2_128S,
        SlhDsaAlgorithm::SlhDsaSha2_128f => &SHA2_128F,
        SlhDsaAlgorithm::SlhDsaSha2_192s => &SHA2_192S,
        SlhDsaAlgorithm::SlhDsaSha2_192f => &SHA2_192F,
        SlhDsaAlgorithm::SlhDsaSha2_256s => &SHA2_256S,
        SlhDsaAlgorithm::SlhDsaSha2_256f => &SHA2_256F,
        SlhDsaAlgorithm::SlhDsaShake128s => &SHAKE_128S,
        SlhDsaAlgorithm::SlhDsaShake128f => &SHAKE_128F,
        SlhDsaAlgorithm::SlhDsaShake192s => &SHAKE_192S,
        SlhDsaAlgorithm::SlhDsaShake192f => &SHAKE_192F,
        SlhDsaAlgorithm::SlhDsaShake256s => &SHAKE_256S,
        SlhDsaAlgorithm::SlhDsaShake256f => &SHAKE_256F,
    }
}

pub(crate) fn alg_from_oid_body(oid_body: &[u8]) -> Option<SlhDsaAlgorithm> {
    if oid_body == OID_SLHDSA_SHA2_128S {
        Some(SlhDsaAlgorithm::SlhDsaSha2_128s)
    } else if oid_body == OID_SLHDSA_SHA2_128F {
        Some(SlhDsaAlgorithm::SlhDsaSha2_128f)
    } else if oid_body == OID_SLHDSA_SHA2_192S {
        Some(SlhDsaAlgorithm::SlhDsaSha2_192s)
    } else if oid_body == OID_SLHDSA_SHA2_192F {
        Some(SlhDsaAlgorithm::SlhDsaSha2_192f)
    } else if oid_body == OID_SLHDSA_SHA2_256S {
        Some(SlhDsaAlgorithm::SlhDsaSha2_256s)
    } else if oid_body == OID_SLHDSA_SHA2_256F {
        Some(SlhDsaAlgorithm::SlhDsaSha2_256f)
    } else if oid_body == OID_SLHDSA_SHAKE_128S {
        Some(SlhDsaAlgorithm::SlhDsaShake128s)
    } else if oid_body == OID_SLHDSA_SHAKE_128F {
        Some(SlhDsaAlgorithm::SlhDsaShake128f)
    } else if oid_body == OID_SLHDSA_SHAKE_192S {
        Some(SlhDsaAlgorithm::SlhDsaShake192s)
    } else if oid_body == OID_SLHDSA_SHAKE_192F {
        Some(SlhDsaAlgorithm::SlhDsaShake192f)
    } else if oid_body == OID_SLHDSA_SHAKE_256S {
        Some(SlhDsaAlgorithm::SlhDsaShake256s)
    } else if oid_body == OID_SLHDSA_SHAKE_256F {
        Some(SlhDsaAlgorithm::SlhDsaShake256f)
    } else {
        None
    }
}
