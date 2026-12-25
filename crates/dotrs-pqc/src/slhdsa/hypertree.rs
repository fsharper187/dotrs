use alloc::vec;
use alloc::vec::Vec;

use dotrs_crypto::System::Security::Cryptography::{Zeroizing, fixed_time_eq};

use crate::slhdsa::adrs::{Adrs, FORS_TREE, TREE};
use crate::slhdsa::params::SlhDsaParams;
use crate::slhdsa::thash::{Node, SlhHashCtx};
use crate::slhdsa::wots_fors::{
    fors_pk_from_sig, fors_sign, wots_hash_type, wots_pk_from_sig, wots_pk_gen, wots_sign,
};

/// 非再帰反復スタックで XMSS 木ルート（および任意で認証パス）を 1 パス算出します。
fn xmss_root_and_auth(
    ctx: &SlhHashCtx<'_>,
    sk_seed: &[u8],
    adrs: &Adrs,
    target_leaf: Option<u32>,
    auth_out: Option<&mut Vec<u8>>,
) -> Node {
    let n = ctx.params.n;
    let h_prime = ctx.params.h_prime;
    let leaves = 1u32 << (h_prime as u32);

    let mut auth_nodes = vec![Node::zero(); h_prime];
    let mut stack: Vec<(u32, Node)> = Vec::with_capacity(h_prime.saturating_add(1));

    let mut leaf_adrs = *adrs;
    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(TREE);

    for leaf in 0..leaves {
        leaf_adrs.set_type_and_clear(wots_hash_type());
        leaf_adrs.set_key_pair_address(leaf);
        let mut node = wots_pk_gen(ctx, sk_seed, &leaf_adrs);

        if let Some(target) = target_leaf
            && leaf == (target ^ 1)
            && let Some(slot) = auth_nodes.get_mut(0)
        {
            *slot = node;
        }

        let mut height: u32 = 0;
        let mut cur_idx = leaf;
        while let Some(&(top_h, _)) = stack.last() {
            if top_h != height {
                break;
            }
            let Some((_, left)) = stack.pop() else {
                break;
            };
            cur_idx >>= 1;
            height = height.saturating_add(1);
            tree_adrs.set_tree_height(height);
            tree_adrs.set_tree_index(cur_idx);
            node = ctx.h_pair(&tree_adrs, left.as_n(n), node.as_n(n));

            if let Some(target) = target_leaf {
                let h_usize = height as usize;
                if h_usize < h_prime {
                    let level_idx = leaf >> height;
                    let target_idx = target >> height;
                    if level_idx == (target_idx ^ 1)
                        && let Some(slot) = auth_nodes.get_mut(h_usize)
                    {
                        *slot = node;
                    }
                }
            }
        }
        stack.push((height, node));
    }

    if let Some(out) = auth_out {
        for item in &auth_nodes {
            out.extend_from_slice(item.as_n(n));
        }
    }

    stack.pop().map(|(_, node)| node).unwrap_or_else(Node::zero)
}

/// FIPS 205 Algorithm 10: `xmss_sign(M, SK.seed, idx, PK.seed, ADRS)`。
fn xmss_sign(
    ctx: &SlhHashCtx<'_>,
    msg: &[u8],
    sk_seed: &[u8],
    idx: u32,
    adrs: &Adrs,
    out: &mut Vec<u8>,
) {
    let mut w_adrs = *adrs;
    w_adrs.set_type_and_clear(wots_hash_type());
    w_adrs.set_key_pair_address(idx);
    wots_sign(ctx, msg, sk_seed, &w_adrs, out);
    let _ = xmss_root_and_auth(ctx, sk_seed, adrs, Some(idx), Some(out));
}

/// FIPS 205 Algorithm 11: `xmss_pkFromSig(idx, sig_xmss, M, PK.seed, ADRS)`。
fn xmss_pk_from_sig(
    ctx: &SlhHashCtx<'_>,
    idx: u32,
    sig_xmss: &[u8],
    msg: &[u8],
    adrs: &Adrs,
) -> Node {
    let n = ctx.params.n;
    let wots_bytes = ctx.params.wots_sig_bytes();
    let wots_sig = sig_xmss.get(..wots_bytes).unwrap_or(&[]);
    let auth = sig_xmss.get(wots_bytes..).unwrap_or(&[]);

    let mut w_adrs = *adrs;
    w_adrs.set_type_and_clear(wots_hash_type());
    w_adrs.set_key_pair_address(idx);
    let mut node = wots_pk_from_sig(ctx, wots_sig, msg, &w_adrs);

    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(TREE);
    let mut tree_idx = idx;
    for k in 0..ctx.params.h_prime {
        let off = k.saturating_mul(n);
        let auth_k = Node::from_slice(auth.get(off..off.saturating_add(n)).unwrap_or(&[]));
        tree_adrs.set_tree_height((k as u32).saturating_add(1));
        let is_right = ((idx >> (k as u32)) & 1) == 1;
        tree_idx >>= 1;
        tree_adrs.set_tree_index(tree_idx);
        node = if is_right {
            ctx.h_pair(&tree_adrs, auth_k.as_n(n), node.as_n(n))
        } else {
            ctx.h_pair(&tree_adrs, node.as_n(n), auth_k.as_n(n))
        };
    }
    node
}

fn split_digest(params: &SlhDsaParams, digest: &[u8]) -> (Vec<u8>, u64, u32) {
    let md_len = params.md_bytes();
    let tree_len = params.idx_tree_bytes();
    let leaf_len = params.idx_leaf_bytes();

    let md = digest.get(..md_len).unwrap_or(&[]).to_vec();
    let tmp_tree = digest
        .get(md_len..md_len.saturating_add(tree_len))
        .unwrap_or(&[]);
    let tmp_leaf = digest
        .get(
            md_len.saturating_add(tree_len)
                ..md_len.saturating_add(tree_len).saturating_add(leaf_len),
        )
        .unwrap_or(&[]);

    let mut raw_tree: u64 = 0;
    for &b in tmp_tree {
        raw_tree = (raw_tree << 8) | u64::from(b);
    }
    let tree_bits = params.h.saturating_sub(params.h_prime);
    // 256f では tree_bits == 64 のためシフトオーバーフローを回避する
    let tree_mask = if tree_bits >= 64 {
        u64::MAX
    } else {
        (1u64 << (tree_bits as u32)).wrapping_sub(1)
    };
    let idx_tree = raw_tree & tree_mask;

    let mut raw_leaf: u32 = 0;
    for &b in tmp_leaf {
        raw_leaf = (raw_leaf << 8) | u32::from(b);
    }
    let leaf_mask = (1u32 << (params.h_prime as u32)).wrapping_sub(1);
    let idx_leaf = raw_leaf & leaf_mask;

    (md, idx_tree, idx_leaf)
}

/// トップ層（`layer = d - 1, tree = 0`）の XMSS ルート `PK.root` を算出します。
pub(crate) fn compute_top_root(params: &SlhDsaParams, sk_seed: &[u8], pk_seed: &[u8]) -> Node {
    let ctx = SlhHashCtx::from_pk_seed(params, pk_seed);
    let mut adrs = Adrs::new();
    adrs.set_layer_address(params.d.saturating_sub(1) as u32);
    adrs.set_tree_address(0);
    xmss_root_and_auth(&ctx, sk_seed, &adrs, None, None)
}

/// FIPS 205 Algorithm 18: `slh_keygen_internal(SK.seed, SK.prf, PK.seed)`。
pub(crate) fn slh_keygen_internal(
    params: &SlhDsaParams,
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let n = params.n;
    let pk_root = compute_top_root(params, sk_seed, pk_seed);

    let mut pk = Vec::with_capacity(params.pk_len);
    pk.extend_from_slice(pk_seed);
    pk.extend_from_slice(pk_root.as_n(n));

    let mut sk = Zeroizing::new(Vec::with_capacity(params.sk_len));
    sk.extend_from_slice(sk_seed);
    sk.extend_from_slice(sk_prf);
    sk.extend_from_slice(pk_seed);
    sk.extend_from_slice(pk_root.as_n(n));

    (pk, sk)
}

/// FIPS 205 Algorithm 19: `slh_sign_internal(M', SK, addrnd)`。
pub(crate) fn slh_sign_internal(
    params: &SlhDsaParams,
    sk: &[u8],
    msg_prime: &[u8],
    addrnd: &[u8],
) -> Vec<u8> {
    let n = params.n;
    let sk_seed = sk.get(..n).unwrap_or(&[]);
    let sk_prf = sk.get(n..n.saturating_mul(2)).unwrap_or(&[]);
    let pk_seed = sk
        .get(n.saturating_mul(2)..n.saturating_mul(3))
        .unwrap_or(&[]);
    let pk_root = sk
        .get(n.saturating_mul(3)..n.saturating_mul(4))
        .unwrap_or(&[]);

    let ctx = SlhHashCtx::from_pk_seed(params, pk_seed);
    let r = ctx.prf_msg(sk_prf, addrnd, msg_prime);

    let mut sig = Vec::with_capacity(params.sig_len);
    sig.extend_from_slice(r.as_n(n));

    let digest = ctx.h_msg(r.as_n(n), pk_root, msg_prime);
    let (md, mut idx_tree, mut idx_leaf) = split_digest(params, &digest);

    let mut adrs = Adrs::new();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);

    let fors_start = sig.len();
    fors_sign(&ctx, &md, sk_seed, &adrs, &mut sig);
    let pk_fors = fors_pk_from_sig(&ctx, sig.get(fors_start..).unwrap_or(&[]), &md, &adrs);

    let mut root = pk_fors;
    let leaf_mask = (1u32 << (params.h_prime as u32)).wrapping_sub(1);
    for layer in 0..params.d {
        let mut layer_adrs = Adrs::new();
        layer_adrs.set_layer_address(layer as u32);
        layer_adrs.set_tree_address(idx_tree);
        let xmss_start = sig.len();
        xmss_sign(&ctx, root.as_n(n), sk_seed, idx_leaf, &layer_adrs, &mut sig);
        if layer.saturating_add(1) < params.d {
            root = xmss_pk_from_sig(
                &ctx,
                idx_leaf,
                sig.get(xmss_start..).unwrap_or(&[]),
                root.as_n(n),
                &layer_adrs,
            );
            idx_leaf = (idx_tree as u32) & leaf_mask;
            idx_tree >>= params.h_prime as u32;
        }
    }
    sig
}

/// FIPS 205 Algorithm 20: `slh_verify_internal(M', SIG, PK)`。
pub(crate) fn slh_verify_internal(
    params: &SlhDsaParams,
    pk: &[u8],
    msg_prime: &[u8],
    sig: &[u8],
) -> bool {
    if sig.len() != params.sig_len || pk.len() != params.pk_len {
        return false;
    }
    let n = params.n;
    let pk_seed = pk.get(..n).unwrap_or(&[]);
    let pk_root = pk.get(n..n.saturating_mul(2)).unwrap_or(&[]);
    let r = sig.get(..n).unwrap_or(&[]);

    let fors_len = params.fors_sig_bytes();
    let fors_start = n;
    let fors_end = fors_start.saturating_add(fors_len);
    let sig_fors = sig.get(fors_start..fors_end).unwrap_or(&[]);

    let ctx = SlhHashCtx::from_pk_seed(params, pk_seed);
    let digest = ctx.h_msg(r, pk_root, msg_prime);
    let (md, mut idx_tree, mut idx_leaf) = split_digest(params, &digest);

    let mut adrs = Adrs::new();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);

    let mut node = fors_pk_from_sig(&ctx, sig_fors, &md, &adrs);
    let xmss_len = params.xmss_sig_bytes();
    let leaf_mask = (1u32 << (params.h_prime as u32)).wrapping_sub(1);
    let mut off = fors_end;
    for layer in 0..params.d {
        let end = off.saturating_add(xmss_len);
        let sig_xmss = sig.get(off..end).unwrap_or(&[]);
        let mut layer_adrs = Adrs::new();
        layer_adrs.set_layer_address(layer as u32);
        layer_adrs.set_tree_address(idx_tree);
        node = xmss_pk_from_sig(&ctx, idx_leaf, sig_xmss, node.as_n(n), &layer_adrs);
        idx_leaf = (idx_tree as u32) & leaf_mask;
        idx_tree >>= params.h_prime as u32;
        off = end;
    }

    fixed_time_eq(node.as_n(n), pk_root)
}
