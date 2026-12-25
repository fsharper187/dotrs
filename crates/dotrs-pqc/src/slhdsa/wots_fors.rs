use alloc::vec;
use alloc::vec::Vec;

use crate::slhdsa::adrs::{Adrs, FORS_PRF, FORS_ROOTS, FORS_TREE, WOTS_HASH, WOTS_PK, WOTS_PRF};
use crate::slhdsa::thash::{Node, SlhHashCtx};

/// FIPS 205 Algorithm 4: `base_2b(X, b, out_len)`（MSB-first ビット列展開）。
pub(crate) fn base_2b(input: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(out_len);
    let mut in_idx: usize = 0;
    let mut bits: usize = 0;
    let mut total: u32 = 0;
    let mask = (1u32 << b).wrapping_sub(1);
    for _ in 0..out_len {
        while bits < b {
            let byte = input.get(in_idx).copied().unwrap_or(0);
            in_idx = in_idx.saturating_add(1);
            total = (total << 8) | u32::from(byte);
            bits = bits.saturating_add(8);
        }
        bits = bits.saturating_sub(b);
        out.push((total >> (bits as u32)) & mask);
    }
    out
}

/// WOTS+ チェーン関数 `chain(X, i, s, PK.seed, ADRS)`（FIPS 205 Algorithm 5）。
fn wots_chain(
    ctx: &SlhHashCtx<'_>,
    start_val: &Node,
    start: u32,
    steps: u32,
    adrs: &mut Adrs,
) -> Node {
    let n = ctx.params.n;
    let mut tmp = *start_val;
    let mut idx = start;
    let end = start.saturating_add(steps);
    while idx < end {
        adrs.set_hash_address(idx);
        tmp = ctx.f(adrs, tmp.as_n(n));
        idx = idx.saturating_add(1);
    }
    tmp
}

/// メッセージ（`n` バイト）から WOTS+ `len` 個の基数 16 桁（チェックサム含む）を導出します。
fn wots_message_digits(msg: &[u8], n: usize) -> Vec<u32> {
    let len1 = n.saturating_mul(2);
    let mut digits = base_2b(msg, 4, len1);
    let mut csum: u32 = 0;
    for &d in &digits {
        csum = csum.wrapping_add(15u32.wrapping_sub(d));
    }
    // lg_w = 4, len2 = 3 のため左シフト 4 bit（`8 - ((3 * 4) % 8) = 4`）
    let csum_bytes = ((csum as u16) << 4).to_be_bytes();
    let csum_digits = base_2b(&csum_bytes, 4, 3);
    digits.extend_from_slice(&csum_digits);
    digits
}

/// FIPS 205 Algorithm 6: `wots_pkGen(SK.seed, PK.seed, ADRS)`。
pub(crate) fn wots_pk_gen(ctx: &SlhHashCtx<'_>, sk_seed: &[u8], adrs: &Adrs) -> Node {
    let n = ctx.params.n;
    let wots_len = ctx.params.wots_len;
    let key_pair = adrs.get_key_pair_address();

    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(WOTS_PRF);
    sk_adrs.set_key_pair_address(key_pair);

    let mut chain_adrs = *adrs;
    let mut tmp = Vec::with_capacity(wots_len.saturating_mul(n));
    for i in 0..wots_len {
        sk_adrs.set_chain_address(i as u32);
        let sk_i = ctx.prf(sk_seed, &sk_adrs);
        chain_adrs.set_chain_address(i as u32);
        let pk_i = wots_chain(ctx, &sk_i, 0, 15, &mut chain_adrs);
        tmp.extend_from_slice(pk_i.as_n(n));
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_key_pair_address(key_pair);
    ctx.t_l(&pk_adrs, &tmp)
}

/// FIPS 205 Algorithm 7: `wots_sign(M, SK.seed, PK.seed, ADRS)`。
pub(crate) fn wots_sign(
    ctx: &SlhHashCtx<'_>,
    msg: &[u8],
    sk_seed: &[u8],
    adrs: &Adrs,
    out: &mut Vec<u8>,
) {
    let n = ctx.params.n;
    let digits = wots_message_digits(msg, n);
    let key_pair = adrs.get_key_pair_address();

    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(WOTS_PRF);
    sk_adrs.set_key_pair_address(key_pair);

    let mut chain_adrs = *adrs;
    for (i, &d) in digits.iter().enumerate() {
        sk_adrs.set_chain_address(i as u32);
        let sk_i = ctx.prf(sk_seed, &sk_adrs);
        chain_adrs.set_chain_address(i as u32);
        let sig_i = wots_chain(ctx, &sk_i, 0, d, &mut chain_adrs);
        out.extend_from_slice(sig_i.as_n(n));
    }
}

/// FIPS 205 Algorithm 8: `wots_pkFromSig(sig, M, PK.seed, ADRS)`。
pub(crate) fn wots_pk_from_sig(ctx: &SlhHashCtx<'_>, sig: &[u8], msg: &[u8], adrs: &Adrs) -> Node {
    let n = ctx.params.n;
    let digits = wots_message_digits(msg, n);
    let key_pair = adrs.get_key_pair_address();

    let mut chain_adrs = *adrs;
    let mut tmp = Vec::with_capacity(ctx.params.wots_len.saturating_mul(n));
    for (i, &d) in digits.iter().enumerate() {
        let off = i.saturating_mul(n);
        let sig_i = Node::from_slice(sig.get(off..off.saturating_add(n)).unwrap_or(&[]));
        chain_adrs.set_chain_address(i as u32);
        let pk_i = wots_chain(ctx, &sig_i, d, 15u32.saturating_sub(d), &mut chain_adrs);
        tmp.extend_from_slice(pk_i.as_n(n));
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_key_pair_address(key_pair);
    ctx.t_l(&pk_adrs, &tmp)
}

fn fors_sk_gen(ctx: &SlhHashCtx<'_>, sk_seed: &[u8], adrs: &Adrs, idx: u32) -> Node {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(FORS_PRF);
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address());
    sk_adrs.set_tree_height(0);
    sk_adrs.set_tree_index(idx);
    ctx.prf(sk_seed, &sk_adrs)
}

/// 非再帰反復スタックで FORS 部分木のルートと認証パス（任意）を 1 パス算出します。
fn fors_tree_root_and_auth(
    ctx: &SlhHashCtx<'_>,
    sk_seed: &[u8],
    adrs: &mut Adrs,
    tree_idx: usize,
    target_leaf: Option<u32>,
    auth_out: Option<&mut Vec<u8>>,
) -> Node {
    let n = ctx.params.n;
    let a = ctx.params.a;
    let leaves = 1u32 << (a as u32);
    let offset = (tree_idx as u32).saturating_mul(leaves);

    let mut auth_nodes = vec![Node::zero(); a];
    let mut stack: Vec<(u32, Node)> = Vec::with_capacity(a.saturating_add(1));

    for leaf in 0..leaves {
        let global_idx = offset.wrapping_add(leaf);
        let sk_val = fors_sk_gen(ctx, sk_seed, adrs, global_idx);
        adrs.set_tree_height(0);
        adrs.set_tree_index(global_idx);
        let mut node = ctx.f(adrs, sk_val.as_n(n));

        if let Some(target) = target_leaf
            && leaf == (target ^ 1)
            && let Some(slot) = auth_nodes.get_mut(0)
        {
            *slot = node;
        }

        let mut height: u32 = 0;
        let mut cur_idx = global_idx;
        while let Some(&(top_h, _)) = stack.last() {
            if top_h != height {
                break;
            }
            let Some((_, left)) = stack.pop() else {
                break;
            };
            cur_idx >>= 1;
            height = height.saturating_add(1);
            adrs.set_tree_height(height);
            adrs.set_tree_index(cur_idx);
            node = ctx.h_pair(adrs, left.as_n(n), node.as_n(n));

            if let Some(target) = target_leaf {
                let h_usize = height as usize;
                if h_usize < a {
                    let level_local_idx = leaf >> height;
                    let target_local_idx = target >> height;
                    if level_local_idx == (target_local_idx ^ 1)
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

/// FIPS 205 Algorithm 16: `fors_sign(md, SK.seed, PK.seed, ADRS)`。
pub(crate) fn fors_sign(
    ctx: &SlhHashCtx<'_>,
    md: &[u8],
    sk_seed: &[u8],
    adrs: &Adrs,
    out: &mut Vec<u8>,
) {
    let n = ctx.params.n;
    let a = ctx.params.a;
    let k = ctx.params.k;
    let indices = base_2b(md, a, k);
    let mut work_adrs = *adrs;
    work_adrs.set_type_and_clear(FORS_TREE);
    work_adrs.set_key_pair_address(adrs.get_key_pair_address());

    for (i, &idx) in indices.iter().enumerate() {
        let global_idx = (i as u32)
            .saturating_mul(1u32 << (a as u32))
            .wrapping_add(idx);
        let sk_val = fors_sk_gen(ctx, sk_seed, adrs, global_idx);
        out.extend_from_slice(sk_val.as_n(n));
        let _ = fors_tree_root_and_auth(ctx, sk_seed, &mut work_adrs, i, Some(idx), Some(out));
    }
}

/// FIPS 205 Algorithm 17: `fors_pkFromSig(sig_fors, md, PK.seed, ADRS)`。
pub(crate) fn fors_pk_from_sig(
    ctx: &SlhHashCtx<'_>,
    sig_fors: &[u8],
    md: &[u8],
    adrs: &Adrs,
) -> Node {
    let n = ctx.params.n;
    let a = ctx.params.a;
    let k = ctx.params.k;
    let indices = base_2b(md, a, k);
    let mut work_adrs = *adrs;
    work_adrs.set_type_and_clear(FORS_TREE);
    work_adrs.set_key_pair_address(adrs.get_key_pair_address());

    let stride = a.saturating_add(1).saturating_mul(n);
    let mut roots = Vec::with_capacity(k.saturating_mul(n));

    for (i, &idx) in indices.iter().enumerate() {
        let entry_off = i.saturating_mul(stride);
        let sk_val = Node::from_slice(
            sig_fors
                .get(entry_off..entry_off.saturating_add(n))
                .unwrap_or(&[]),
        );
        let global_idx = (i as u32)
            .saturating_mul(1u32 << (a as u32))
            .wrapping_add(idx);
        work_adrs.set_tree_height(0);
        work_adrs.set_tree_index(global_idx);
        let mut node = ctx.f(&work_adrs, sk_val.as_n(n));

        let mut tree_idx = global_idx;
        let auth_base = entry_off.saturating_add(n);
        for j in 0..a {
            let a_off = auth_base.saturating_add(j.saturating_mul(n));
            let auth_j =
                Node::from_slice(sig_fors.get(a_off..a_off.saturating_add(n)).unwrap_or(&[]));
            work_adrs.set_tree_height((j as u32).saturating_add(1));
            let is_right = ((idx >> (j as u32)) & 1) == 1;
            tree_idx >>= 1;
            work_adrs.set_tree_index(tree_idx);
            node = if is_right {
                ctx.h_pair(&work_adrs, auth_j.as_n(n), node.as_n(n))
            } else {
                ctx.h_pair(&work_adrs, node.as_n(n), auth_j.as_n(n))
            };
        }
        roots.extend_from_slice(node.as_n(n));
    }

    let mut roots_adrs = *adrs;
    roots_adrs.set_type_and_clear(FORS_ROOTS);
    roots_adrs.set_key_pair_address(adrs.get_key_pair_address());
    ctx.t_l(&roots_adrs, &roots)
}

/// リーフのアドレス種別（未使用警告回避用エクスポート）。
pub(crate) const fn wots_hash_type() -> u32 {
    WOTS_HASH
}
