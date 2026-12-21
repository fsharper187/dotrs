use alloc::vec::Vec;

pub(crate) use self::parser::OptimalParser;
use super::enc_bt::{BinaryTreeFinder, compress_block_bt_lazy2};
use super::enc_fast::{FastMatchEngine, RawSequence};
use super::enc_lazy::LazyMatchEngine;
use super::params::{ZstdParams, ZstdStrategy};
use super::tables::{
    LL_DEFAULT_DIST, ML_DEFAULT_DIST, OF_DEFAULT_DIST, encode_ll_code, encode_ml_code,
    encode_of_code,
};

mod parser;

const PRICE_ONE: u32 = 256;

const LOG2_LUT: [u16; 17] = [
    0, 22, 44, 63, 82, 100, 118, 134, 150, 165, 179, 193, 207, 220, 232, 244, 256,
];

#[inline]
fn log2_fp256(x: u32) -> u32 {
    if x <= 1 {
        return 0;
    }
    let msb = 31u32.saturating_sub(x.leading_zeros());
    let frac8 = if msb >= 8 {
        (x >> msb.saturating_sub(8)) & 0xFF
    } else {
        (x << 8u32.saturating_sub(msb)) & 0xFF
    };
    let idx = (frac8 >> 4) as usize;
    let rem = frac8 & 15;
    let v0 = u32::from(LOG2_LUT.get(idx).copied().unwrap_or(0));
    let v1 = u32::from(LOG2_LUT.get(idx.saturating_add(1)).copied().unwrap_or(256));
    let interp = v0.saturating_add((v1.saturating_sub(v0).saturating_mul(rem)) >> 4);
    (msb << 8).saturating_add(interp)
}

/// 1/256 bit 固定小数点単位でリテラル・シーケンスの符号化コストを評価する価格モデル
#[derive(Clone, Debug)]
pub(crate) struct PriceModel {
    lit_cost: [u32; 256],
    ll_cost: [u32; 36],
    of_cost: [u32; 32],
    ml_cost: [u32; 53],
    base_lit_bits: u32,
}

fn fill_default_cost<const N: usize>(dist: &[i16], log_bits: u32) -> [u32; N] {
    let mut out = [log_bits.saturating_mul(PRICE_ONE); N];
    let base = log_bits.saturating_mul(PRICE_ONE);
    for (dst, &w) in out.iter_mut().zip(dist.iter()) {
        let count = if w <= 0 { 1u32 } else { w as u32 };
        *dst = base.saturating_sub(log2_fp256(count)).max(PRICE_ONE / 2);
    }
    out
}

fn build_freq_cost<const N: usize>(
    freq: &[u32; N],
    fallback: &[u32; N],
    min_unseen: u32,
) -> ([u32; N], u32) {
    let mut raw_sum = 0u64;
    let mut non_zero = 0u32;
    for &c in freq.iter() {
        if c > 0 {
            raw_sum = raw_sum.saturating_add(u64::from(c));
            non_zero = non_zero.saturating_add(1);
        }
    }
    if raw_sum == 0 {
        return (*fallback, 8 * PRICE_ONE);
    }
    let mut out = *fallback;
    if non_zero == 1 {
        for (dst, &c) in out.iter_mut().zip(freq.iter()) {
            *dst = if c > 0 { PRICE_ONE / 4 } else { 10 * PRICE_ONE };
        }
        return (out, PRICE_ONE / 2);
    }
    let total = raw_sum
        .saturating_add(u64::from(non_zero))
        .min(u64::from(u32::MAX)) as u32;
    let total_log = log2_fp256(total.max(1));
    for (dst, &c) in out.iter_mut().zip(freq.iter()) {
        *dst = if c > 0 {
            total_log
                .saturating_sub(log2_fp256(c.saturating_add(1)))
                .clamp(PRICE_ONE / 2, 12 * PRICE_ONE)
        } else {
            total_log.clamp(min_unseen, 12 * PRICE_ONE)
        };
    }
    (out, total_log.clamp(6 * PRICE_ONE, 10 * PRICE_ONE))
}

impl PriceModel {
    /// RFC 8878 Predefined 分布に基づく初期価格モデルを構築します。
    pub(crate) fn default_model() -> Self {
        Self {
            lit_cost: [8 * PRICE_ONE; 256],
            ll_cost: fill_default_cost(&LL_DEFAULT_DIST, 6),
            of_cost: fill_default_cost(&OF_DEFAULT_DIST, 5),
            ml_cost: fill_default_cost(&ML_DEFAULT_DIST, 6),
            base_lit_bits: 8 * PRICE_ONE,
        }
    }

    /// 観測されたブロック内シンボル頻度から Shannon エントロピー近似の価格モデルを構築します。
    pub(crate) fn from_frequencies(
        lit_freq: &[u32; 256],
        ll_freq: &[u32; 36],
        of_freq: &[u32; 32],
        ml_freq: &[u32; 53],
    ) -> Self {
        let defaults = Self::default_model();
        let (lit_cost, base_lit_bits) =
            build_freq_cost(lit_freq, &defaults.lit_cost, 8 * PRICE_ONE);
        let (ll_cost, _) = build_freq_cost(ll_freq, &defaults.ll_cost, 6 * PRICE_ONE);
        let (of_cost, _) = build_freq_cost(of_freq, &defaults.of_cost, 6 * PRICE_ONE);
        let (ml_cost, _) = build_freq_cost(ml_freq, &defaults.ml_cost, 6 * PRICE_ONE);
        Self {
            lit_cost,
            ll_cost,
            of_cost,
            ml_cost,
            base_lit_bits,
        }
    }

    /// 1 バイトのリテラル符号化推定コスト（1/256 bit 単位）を返します。
    #[inline]
    pub(crate) fn literal_price(&self, byte: u8) -> u32 {
        self.lit_cost
            .get(usize::from(byte))
            .copied()
            .unwrap_or(self.base_lit_bits)
    }

    /// `ml` に依存しないシーケンス固定コスト（`ll` と `offset_code` 及び追加ビット）を返します。
    #[inline]
    pub(crate) fn fixed_seq_cost(&self, ll: u32, offset_code: u32) -> u32 {
        let (ll_code, _, ll_extra) = encode_ll_code(ll);
        let (of_code, _, of_extra) = encode_of_code(offset_code);
        let ll_c = self
            .ll_cost
            .get(usize::from(ll_code))
            .copied()
            .unwrap_or(8 * PRICE_ONE);
        let of_c = self
            .of_cost
            .get(usize::from(of_code))
            .copied()
            .unwrap_or(8 * PRICE_ONE);
        let extra = u32::from(ll_extra).saturating_add(u32::from(of_extra));
        ll_c.saturating_add(of_c)
            .saturating_add(extra.saturating_mul(PRICE_ONE))
    }

    /// 一致長 `ml`（`>= 3`）に対応する符号化コスト（1/256 bit 単位）を返します。
    #[inline]
    pub(crate) fn ml_price(&self, ml: usize) -> u32 {
        let (ml_code, ml_extra) = if ml < 35 {
            (ml.saturating_sub(3) as u8, 0u8)
        } else {
            let (c, _, e) = encode_ml_code(ml as u32);
            (c, e)
        };
        let ml_c = self
            .ml_cost
            .get(usize::from(ml_code))
            .copied()
            .unwrap_or(8 * PRICE_ONE);
        ml_c.saturating_add(u32::from(ml_extra).saturating_mul(PRICE_ONE))
    }
}

/// 圧縮レベルに応じた全 Zstandard 一致探索エンジンの統合ディスパッチャ
#[derive(Clone, Debug)]
pub(crate) enum MatchEngine {
    Fast(FastMatchEngine),
    Lazy(LazyMatchEngine),
    BtLazy2(BinaryTreeFinder),
    BtOpt {
        finder: BinaryTreeFinder,
        parser: OptimalParser,
    },
}

impl MatchEngine {
    /// 指定された `ZstdParams` と任意の入力サイズヒントに基づく一致探索エンジンを構築します。
    pub(crate) fn from_params(params: &ZstdParams, size_hint: Option<u64>) -> Self {
        let cap_log = size_hint.map_or(22u8, |sz| {
            let needed = 64u32.saturating_sub(sz.max(1024).leading_zeros()) as u8;
            needed.clamp(10, 22)
        });
        let eff_hlog = params.hash_log.min(cap_log);
        let eff_clog = params.chain_log.min(cap_log);
        match params.strategy {
            ZstdStrategy::Fast | ZstdStrategy::DoubleFast => {
                Self::Fast(FastMatchEngine::new(params))
            }
            ZstdStrategy::Greedy | ZstdStrategy::Lazy | ZstdStrategy::Lazy2 => {
                Self::Lazy(LazyMatchEngine::new(params))
            }
            ZstdStrategy::BtLazy2 => {
                let depth = (1u32 << params.search_log.clamp(1, 10)).min(64);
                Self::BtLazy2(BinaryTreeFinder::create(
                    params.window_log,
                    eff_hlog,
                    eff_clog,
                    depth,
                    usize::from(params.min_match),
                ))
            }
            ZstdStrategy::BtOpt | ZstdStrategy::BtUltra => {
                let ultra = params.strategy == ZstdStrategy::BtUltra;
                let max_d = if ultra { 32 } else { 24 };
                let depth = (1u32 << params.search_log.clamp(1, 10)).min(max_d);
                let finder = BinaryTreeFinder::create(
                    params.window_log,
                    eff_hlog,
                    eff_clog,
                    depth,
                    usize::from(params.min_match),
                );
                let parser = OptimalParser::new(ultra);
                Self::BtOpt { finder, parser }
            }
        }
    }

    /// 内部探索テーブルと仮想ベース座標をリセットします。
    pub(crate) fn reset(&mut self) {
        match self {
            Self::Fast(e) => e.reset(),
            Self::Lazy(e) => e.reset(),
            Self::BtLazy2(f) => f.reset(),
            Self::BtOpt { finder, .. } => finder.reset(),
        }
    }

    /// 辞書プレフィックス先頭 `0..up_to` を一致探索テーブルへ事前登録します。
    pub(crate) fn warm_up(&mut self, data: &[u8], up_to: usize) {
        match self {
            Self::Fast(e) => e.warm_up(data, up_to),
            Self::Lazy(_) => {}
            Self::BtLazy2(f) | Self::BtOpt { finder: f, .. } => {
                if up_to > 4 {
                    f.insert_up_to(data, up_to.saturating_sub(4));
                }
            }
        }
    }

    /// 履歴先頭から `drop_len` バイト破棄した際に仮想ベース座標を更新・リベースします。
    pub(crate) fn advance_base(&mut self, drop_len: usize) {
        match self {
            Self::Fast(e) => e.advance_base(drop_len),
            Self::Lazy(e) => e.advance_base(drop_len),
            Self::BtLazy2(f) => f.advance_base(drop_len),
            Self::BtOpt { finder, .. } => finder.advance_base(drop_len),
        }
    }

    /// 1 ブロック分の入力を解析し、リテラル列とシーケンス列を生成します。
    pub(crate) fn find_matches(
        &mut self,
        data: &[u8],
        block_start: usize,
        window_size: usize,
        rep: &mut [u32; 3],
        literals_out: &mut Vec<u8>,
        sequences_out: &mut Vec<RawSequence>,
    ) {
        match self {
            Self::Fast(e) => e.find_matches(
                data,
                block_start,
                window_size,
                rep,
                literals_out,
                sequences_out,
            ),
            Self::Lazy(e) => e.find_matches(
                data,
                block_start,
                window_size,
                rep,
                literals_out,
                sequences_out,
            ),
            Self::BtLazy2(f) => {
                compress_block_bt_lazy2(f, data, block_start, rep, literals_out, sequences_out)
            }
            Self::BtOpt { finder, parser } => parser.compress_block_optimal(
                finder,
                data,
                block_start,
                data.len(),
                rep,
                literals_out,
                sequences_out,
            ),
        }
    }
}
