use alloc::vec;
use alloc::vec::Vec;

use dotrs_crypto::System::Security::Cryptography::{
    HmacSha256, HmacSha512, Sha256, Sha512, Shake256,
};

use crate::slhdsa::adrs::Adrs;
use crate::slhdsa::params::{MAX_N, SlhDsaParams, SlhHashFamily};

/// 固定上限 `MAX_N = 32` バイトのノード値（先頭 `n` バイトのみ有効）。
#[derive(Clone, Copy)]
pub(crate) struct Node {
    pub(crate) buf: [u8; MAX_N],
}

impl Node {
    pub(crate) const fn zero() -> Self {
        Self { buf: [0u8; MAX_N] }
    }

    pub(crate) fn from_slice(src: &[u8]) -> Self {
        let mut node = Self::zero();
        let len = src.len().min(MAX_N);
        if let (Some(dst), Some(s)) = (node.buf.get_mut(..len), src.get(..len)) {
            dst.copy_from_slice(s);
        }
        node
    }

    pub(crate) fn as_n(&self, n: usize) -> &[u8] {
        self.buf.get(..n).unwrap_or(&[])
    }
}

/// FIPS 205 §11.1 / §11.2 共通のハッシュ実行コンテキストです。
///
/// SHA2 系では `PK.seed || pad(0)` の事前吸収済み midstate を保持して高速化します。
#[derive(Clone)]
pub(crate) struct SlhHashCtx<'a> {
    pub(crate) params: &'a SlhDsaParams,
    pk_seed: Node,
    sha256_pre: Option<Sha256>,
    sha512_pre: Option<Sha512>,
}

fn mgf1_sha256(seed: &[u8], out: &mut [u8]) {
    let mut counter: u32 = 0;
    for chunk in out.chunks_mut(32) {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(&counter.to_be_bytes());
        let digest = h.finalize();
        if let Some(s) = digest.get(..chunk.len()) {
            chunk.copy_from_slice(s);
        }
        counter = counter.wrapping_add(1);
    }
}

fn mgf1_sha512(seed: &[u8], out: &mut [u8]) {
    let mut counter: u32 = 0;
    for chunk in out.chunks_mut(64) {
        let mut h = Sha512::new();
        h.update(seed);
        h.update(&counter.to_be_bytes());
        let digest = h.finalize();
        if let Some(s) = digest.get(..chunk.len()) {
            chunk.copy_from_slice(s);
        }
        counter = counter.wrapping_add(1);
    }
}

impl<'a> SlhHashCtx<'a> {
    pub(crate) fn from_pk_seed(params: &'a SlhDsaParams, pk_seed_slice: &[u8]) -> Self {
        let pk_seed = Node::from_slice(pk_seed_slice);
        let n = params.n;
        let (sha256_pre, sha512_pre) = match params.family {
            SlhHashFamily::Shake256 => (None, None),
            SlhHashFamily::Sha2Cat1 => {
                let mut h256 = Sha256::new();
                h256.update(pk_seed.as_n(n));
                let zeros = [0u8; 64];
                if let Some(pad) = zeros.get(..64usize.saturating_sub(n)) {
                    h256.update(pad);
                }
                (Some(h256), None)
            }
            SlhHashFamily::Sha2Cat35 => {
                let mut h256 = Sha256::new();
                h256.update(pk_seed.as_n(n));
                let zeros64 = [0u8; 64];
                if let Some(pad) = zeros64.get(..64usize.saturating_sub(n)) {
                    h256.update(pad);
                }
                let mut h512 = Sha512::new();
                h512.update(pk_seed.as_n(n));
                let zeros128 = [0u8; 128];
                if let Some(pad) = zeros128.get(..128usize.saturating_sub(n)) {
                    h512.update(pad);
                }
                (Some(h256), Some(h512))
            }
        };
        Self {
            params,
            pk_seed,
            sha256_pre,
            sha512_pre,
        }
    }

    /// `H_msg(R, PK.seed, PK.root, M') -> m` バイト。
    pub(crate) fn h_msg(&self, r: &[u8], pk_root: &[u8], msg_prime: &[u8]) -> Vec<u8> {
        let n = self.params.n;
        let m = self.params.m;
        let mut out = vec![0u8; m];
        match self.params.family {
            SlhHashFamily::Shake256 => {
                let mut xof = Shake256::new();
                xof.update(r);
                xof.update(self.pk_seed.as_n(n));
                xof.update(pk_root);
                xof.update(msg_prime);
                xof.squeeze(&mut out);
            }
            SlhHashFamily::Sha2Cat1 => {
                let mut h = Sha256::new();
                h.update(r);
                h.update(self.pk_seed.as_n(n));
                h.update(pk_root);
                h.update(msg_prime);
                let digest = h.finalize();
                let mut seed = Vec::with_capacity(n.saturating_mul(2).saturating_add(32));
                seed.extend_from_slice(r);
                seed.extend_from_slice(self.pk_seed.as_n(n));
                seed.extend_from_slice(&digest);
                mgf1_sha256(&seed, &mut out);
            }
            SlhHashFamily::Sha2Cat35 => {
                let mut h = Sha512::new();
                h.update(r);
                h.update(self.pk_seed.as_n(n));
                h.update(pk_root);
                h.update(msg_prime);
                let digest = h.finalize();
                let mut seed = Vec::with_capacity(n.saturating_mul(2).saturating_add(64));
                seed.extend_from_slice(r);
                seed.extend_from_slice(self.pk_seed.as_n(n));
                seed.extend_from_slice(&digest);
                mgf1_sha512(&seed, &mut out);
            }
        }
        out
    }

    /// `PRF_msg(SK.prf, opt_rand, M') -> n` バイト。
    pub(crate) fn prf_msg(&self, sk_prf: &[u8], opt_rand: &[u8], msg_prime: &[u8]) -> Node {
        let n = self.params.n;
        match self.params.family {
            SlhHashFamily::Shake256 => {
                let mut xof = Shake256::new();
                xof.update(sk_prf);
                xof.update(opt_rand);
                xof.update(msg_prime);
                let mut out = Node::zero();
                if let Some(dst) = out.buf.get_mut(..n) {
                    xof.squeeze(dst);
                }
                out
            }
            SlhHashFamily::Sha2Cat1 => {
                let mut mac = HmacSha256::new(sk_prf);
                mac.update(opt_rand);
                mac.update(msg_prime);
                let tag = mac.finalize();
                Node::from_slice(tag.get(..n).unwrap_or(&[]))
            }
            SlhHashFamily::Sha2Cat35 => {
                let mut mac = HmacSha512::new(sk_prf);
                mac.update(opt_rand);
                mac.update(msg_prime);
                let tag = mac.finalize();
                Node::from_slice(tag.get(..n).unwrap_or(&[]))
            }
        }
    }

    /// `PRF(PK.seed, SK.seed, ADRS) -> n` バイト。
    pub(crate) fn prf(&self, sk_seed: &[u8], adrs: &Adrs) -> Node {
        let n = self.params.n;
        match self.params.family {
            SlhHashFamily::Shake256 => {
                let mut xof = Shake256::new();
                xof.update(self.pk_seed.as_n(n));
                xof.update(adrs.as_bytes());
                xof.update(sk_seed);
                let mut out = Node::zero();
                if let Some(dst) = out.buf.get_mut(..n) {
                    xof.squeeze(dst);
                }
                out
            }
            SlhHashFamily::Sha2Cat1 | SlhHashFamily::Sha2Cat35 => {
                let mut h = self.sha256_pre.clone().unwrap_or_default();
                let adrs_c = adrs.to_compressed_22();
                h.update(&adrs_c);
                h.update(sk_seed);
                let d = h.finalize();
                Node::from_slice(d.get(..n).unwrap_or(&[]))
            }
        }
    }

    /// `F(PK.seed, ADRS, M_1) -> n` バイト（`M_1` は `n` バイト）。
    pub(crate) fn f(&self, adrs: &Adrs, m1: &[u8]) -> Node {
        let n = self.params.n;
        match self.params.family {
            SlhHashFamily::Shake256 => {
                let mut xof = Shake256::new();
                xof.update(self.pk_seed.as_n(n));
                xof.update(adrs.as_bytes());
                xof.update(m1);
                let mut out = Node::zero();
                if let Some(dst) = out.buf.get_mut(..n) {
                    xof.squeeze(dst);
                }
                out
            }
            SlhHashFamily::Sha2Cat1 | SlhHashFamily::Sha2Cat35 => {
                let mut h = self.sha256_pre.clone().unwrap_or_default();
                let adrs_c = adrs.to_compressed_22();
                h.update(&adrs_c);
                h.update(m1);
                let d = h.finalize();
                Node::from_slice(d.get(..n).unwrap_or(&[]))
            }
        }
    }

    /// `H(PK.seed, ADRS, left || right) -> n` バイト。
    pub(crate) fn h_pair(&self, adrs: &Adrs, left: &[u8], right: &[u8]) -> Node {
        let n = self.params.n;
        match self.params.family {
            SlhHashFamily::Shake256 => {
                let mut xof = Shake256::new();
                xof.update(self.pk_seed.as_n(n));
                xof.update(adrs.as_bytes());
                xof.update(left);
                xof.update(right);
                let mut out = Node::zero();
                if let Some(dst) = out.buf.get_mut(..n) {
                    xof.squeeze(dst);
                }
                out
            }
            SlhHashFamily::Sha2Cat1 => {
                let mut h = self.sha256_pre.clone().unwrap_or_default();
                let adrs_c = adrs.to_compressed_22();
                h.update(&adrs_c);
                h.update(left);
                h.update(right);
                let d = h.finalize();
                Node::from_slice(d.get(..n).unwrap_or(&[]))
            }
            SlhHashFamily::Sha2Cat35 => {
                let mut h = self.sha512_pre.clone().unwrap_or_default();
                let adrs_c = adrs.to_compressed_22();
                h.update(&adrs_c);
                h.update(left);
                h.update(right);
                let d = h.finalize();
                Node::from_slice(d.get(..n).unwrap_or(&[]))
            }
        }
    }

    /// `T_l(PK.seed, ADRS, msg) -> n` バイト（`msg` は `l * n` バイト）。
    pub(crate) fn t_l(&self, adrs: &Adrs, msg: &[u8]) -> Node {
        let n = self.params.n;
        match self.params.family {
            SlhHashFamily::Shake256 => {
                let mut xof = Shake256::new();
                xof.update(self.pk_seed.as_n(n));
                xof.update(adrs.as_bytes());
                xof.update(msg);
                let mut out = Node::zero();
                if let Some(dst) = out.buf.get_mut(..n) {
                    xof.squeeze(dst);
                }
                out
            }
            SlhHashFamily::Sha2Cat1 => {
                let mut h = self.sha256_pre.clone().unwrap_or_default();
                let adrs_c = adrs.to_compressed_22();
                h.update(&adrs_c);
                h.update(msg);
                let d = h.finalize();
                Node::from_slice(d.get(..n).unwrap_or(&[]))
            }
            SlhHashFamily::Sha2Cat35 => {
                let mut h = self.sha512_pre.clone().unwrap_or_default();
                let adrs_c = adrs.to_compressed_22();
                h.update(&adrs_c);
                h.update(msg);
                let d = h.finalize();
                Node::from_slice(d.get(..n).unwrap_or(&[]))
            }
        }
    }
}
