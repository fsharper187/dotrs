use crate::ieee_bits::{F64_SIGN_MASK, HiLo, fma_f64, unpack_f64_normal};
use crate::math_basic::Math;

/// `2/π` の小数部 1280 bit（Machin 公式で厳密算出した `[u64; 20]`、先頭ビットが `2^-1`）。
pub(crate) const TWO_OVER_PI_1280: [u64; 20] = [
    0xA2F9_836E_4E44_1529,
    0xFC27_57D1_F534_DDC0,
    0xDB62_9599_3C43_9041,
    0xFE51_63AB_DEBB_C561,
    0xB724_6E3A_424D_D2E0,
    0x0649_2EEA_09D1_921C,
    0xFE1D_EB1C_B129_A73E,
    0xE882_35F5_2EBB_4484,
    0xE99C_7026_B45F_7E41,
    0x3991_D639_8353_39F4,
    0x9C84_5F8B_BDF9_283B,
    0x1FF8_97FF_DE05_980F,
    0xEF2F_118B_5A0A_6D1F,
    0x6D36_7ECF_27CB_09B7,
    0x4F46_3F66_9E5F_EA2D,
    0x7527_BAC7_EBE5_F17B,
    0x3D07_39F7_8A52_92EA,
    0x6BFB_5FB1_1F8D_5D08,
    0x5603_3046_FC7B_6BAB,
    0xF0CF_BC20_9AF4_361D,
];

const INV_PI_HALF: f64 = f64::from_bits(0x3FE4_5F30_6DC9_C883);
const PI_HALF_C1: f64 = f64::from_bits(0x3FF9_21FB_5440_0000);
const PI_HALF_C2: f64 = f64::from_bits(0x3DD0_B461_1A60_0000);
const PI_HALF_C3: f64 = f64::from_bits(0x3BA3_198A_2E03_7073);

pub(crate) const PI_HALF_HILO: HiLo = HiLo {
    hi: f64::from_bits(0x3FF9_21FB_5444_2D18),
    lo: f64::from_bits(0x3C91_A626_3314_5C07),
};

const PI_HALF_LO_WORD: f64 = f64::from_bits(0xB91F_1976_B7ED_8FBC);

/// 有限の `x` を `x = q * (π/2) + r`（`|r| <= π/4`）へ区間縮小し、`(q & 3, r)` を返す。
///
/// - `|x| < 2^20`: 多語分割 `π/2` による高精度 Cody-Waite 縮小
/// - `|x| >= 2^20`: Payne-Hanek 多倍長 `2/π` ビットテーブル区間縮小（`f64::MAX` まで有効）
pub(crate) fn rem_pio2(x: f64) -> (i32, HiLo) {
    let abs_x = Math::abs(x);
    if abs_x <= 0.785_398_163_397_448_3 {
        return (0, HiLo::from_f64(x));
    }
    if abs_x < 1_048_576.0 {
        return cody_waite_small(x);
    }
    payne_hanek_large(x)
}

fn cody_waite_small(x: f64) -> (i32, HiLo) {
    let q_f = Math::round(x * INV_PI_HALF);
    let q = (q_f as i64) & 3;
    // x - q * (C1 + C2 + C3 + PI_HALF_LO_WORD) を HiLo で厳密評価
    let t1 = fma_f64(-q_f, PI_HALF_C1, x);
    let t2 = fma_f64(-q_f, PI_HALF_C2, t1);
    let p3 = HiLo::two_prod(-q_f, PI_HALF_C3);
    let r = HiLo::two_sum(t2, p3.hi)
        .add_f64(p3.lo)
        .add_f64(-q_f * PI_HALF_LO_WORD);

    // 境界付近でわずかに |r| > π/4 の場合の補正
    let pi_q = 0.785_398_163_397_448_3;
    if r.hi > pi_q {
        let next_q = (q + 1) & 3;
        return (next_q as i32, r.sub(PI_HALF_HILO));
    }
    if r.hi < -pi_q {
        let prev_q = (q - 1) & 3;
        return (prev_q as i32, r.add(PI_HALF_HILO));
    }
    (q as i32, r)
}

/// 1280 bit `2/π` の先頭から `bit_idx` ビット目（0 始まり = `2^-1` の重み）以降の 64 ビットを取得する。
fn get_two_over_pi_u64(bit_idx: i32) -> u64 {
    if bit_idx < 0 {
        // 小数点より左（`2^0` 以上）はすべて 0
        let left = (-bit_idx) as u32;
        if left >= 64 {
            return 0;
        }
        let first = TWO_OVER_PI_1280.first().copied().unwrap_or(0);
        return first >> left;
    }
    let word_idx = (bit_idx / 64) as usize;
    let bit_off = (bit_idx % 64) as u32;
    let w0 = TWO_OVER_PI_1280.get(word_idx).copied().unwrap_or(0);
    if bit_off == 0 {
        return w0;
    }
    let w1 = TWO_OVER_PI_1280.get(word_idx + 1).copied().unwrap_or(0);
    (w0 << bit_off) | (w1 >> (64 - bit_off))
}

/// Payne-Hanek 法: `|x| = m * 2^(e - 52)` に対し `x * (2/π)` の下位 2 整数ビットと高精度小数部を算出する。
fn payne_hanek_large(x: f64) -> (i32, HiLo) {
    let bits = x.to_bits();
    let neg = (bits & F64_SIGN_MASK) != 0;
    let (_, exp, mant) = unpack_f64_normal(bits);
    // |x| = mant * 2^s (s = exp - 52 >= -32)
    let s = exp - 52;
    // 2/π の k 番目ビット（0 始まり）の重みは 2^(-(k+1))。
    // mant の LSB と掛けたときの重みが 2^2 以下（整数ビット mod 4 の境界より 2 ビット余裕）になる位置は:
    // s - (k + 1) = 2 => k = s - 3（ただし mant の MSB は bit 52 なので、全体として
    // mant * get_bits(k_base) の最上位が 2^52 以上になり得る）。
    // 求める固定小数点値の重み構成:
    // 256 ビット幅（4 つの u64: w3 が整数高位〜2^1..2^0 含む固定位置）で積和する。
    // 具体的には、重み `2^1` がワード境界の上側に来るよう `start_bit = s - 2` から 4 ワード切り出す。
    // ここで `k = start_bit + 64 * i` (i = 0..4) とすると、ワード `t_i` の MSB 重みは `2^(-(k+1))`。
    // `mant * t_i` の 128 ビット積の重みは `2^(s - k - 1) = 2^(1 - 64*i)` (LSB が `2^(1 - 64*i)` ではなく、
    // `t_i` のビット 63 が `2^(-(k+1))` なので `t_i` のビット 0 が `2^(-(k+64))`、
    // よって積のビット 0 の重みは `2^(s - k - 64) = 2^(2 - 64*(i+1))` = `2^(-62 - 64*i)`)。
    // したがって `i = 0` の積のビット 62 が `2^0`、ビット 63 が `2^1`、ビット 61 が `2^-1` となる!
    let start_bit = s - 2;
    let m128 = mant as u128;

    let t3 = get_two_over_pi_u64(start_bit + 192);
    let t2 = get_two_over_pi_u64(start_bit + 128);
    let t1 = get_two_over_pi_u64(start_bit + 64);
    let t0 = get_two_over_pi_u64(start_bit);

    let p3 = m128 * (t3 as u128);
    let p2 = m128 * (t2 as u128) + (p3 >> 64);
    let p1 = m128 * (t1 as u128) + (p2 >> 64);
    let p0 = m128 * (t0 as u128) + (p1 >> 64);

    // 固定小数点 4 ワード（w0 が最上位）:
    // w0 の bit 62 が 2^0, bit 63 が 2^1, bit 61..0 が小数上位 62 bit
    // w1 の 64 bit が小数次の 64 bit (2^-63 .. 2^-126)
    // w2 の 64 bit が小数さらに次の 64 bit (2^-127 .. 2^-190)
    let w0 = p0 as u64;
    let w1 = p1 as u64;
    let w2 = p2 as u64;

    // 整数部下位 2 ビット（象限）と小数部（bit 127 = 2^-1 の 128 ビット固定小数点）
    let mut q = (w0 >> 62) as i32;
    let mut frac_hi = (w0 << 2) | (w1 >> 62);
    let mut frac_lo = (w1 << 2) | (w2 >> 62);

    // frac >= 0.5 なら象限を +1 して [-0.5, 0.5) へ中心化
    let frac_neg = (frac_hi & (1u64 << 63)) != 0;
    if frac_neg {
        q = (q + 1) & 3;
        // 2 の補数で絶対値 (1.0 - frac) を取る
        let (lo_inv, c) = (!frac_lo).overflowing_add(1);
        frac_lo = lo_inv;
        frac_hi = (!frac_hi).wrapping_add(if c { 1 } else { 0 });
    }

    // 符号付き 128 ビット小数 (frac_hi, frac_lo) * 2^-128 を HiLo へ変換
    let f_hilo = fixed_u128_to_hilo(frac_hi, frac_lo);
    let signed_f = if frac_neg { f_hilo.neg() } else { f_hilo };

    // π/2 を乗じてラジアンへ戻し、元の x の符号を反映
    let r = signed_f
        .mul(PI_HALF_HILO)
        .add_f64(signed_f.hi * PI_HALF_LO_WORD);
    if neg {
        let q_neg = if q == 0 { 0 } else { 4 - q };
        (q_neg & 3, r.neg())
    } else {
        (q & 3, r)
    }
}

/// 128 ビット非負固定小数点値 `(hi, lo) * 2^-128` を誤差極小の `HiLo` へ変換する。
fn fixed_u128_to_hilo(hi: u64, lo: u64) -> HiLo {
    if hi == 0 && lo == 0 {
        return HiLo::ZERO;
    }
    let lz = if hi != 0 {
        hi.leading_zeros()
    } else {
        64 + lo.leading_zeros()
    };
    let (n_hi, n_lo) = if lz == 0 {
        (hi, lo)
    } else if lz < 64 {
        ((hi << lz) | (lo >> (64 - lz)), lo << lz)
    } else if lz == 64 {
        (lo, 0)
    } else {
        (lo << (lz - 64), 0)
    };
    // n_hi の MSB は bit 63 で、重みは 2^(-(lz + 1))。
    let scale_exp = -(lz as i32) - 1;
    let hi_f = crate::ieee_bits::scale_b_f64((n_hi as f64) * 1.0, scale_exp - 63);
    // hi_f が表現した上位 53 ビットを正確に減算し、残りの 53+ ビットを lo_f に格納する
    let round_bit = (n_hi >> 10) & 1;
    let sticky = (n_hi & 0x3FF) != 0 || n_lo != 0;
    let top53 = n_hi >> 11;
    let rounded53 = if round_bit != 0 && (sticky || (top53 & 1) != 0) {
        top53 + 1
    } else {
        top53
    };
    let approx_hi = rounded53 << 11;
    if rounded53 >= (1u64 << 53) {
        // 繰り上がり: n_hi - 2^64
        let (lo_inv, c) = (!n_lo).overflowing_add(1);
        let hi_inv = (!n_hi).wrapping_add(if c { 1 } else { 0 });
        let neg_lo = -((hi_inv as f64) + (lo_inv as f64) * f64::from_bits(0x3BF0_0000_0000_0000));
        let lo_f = crate::ieee_bits::scale_b_f64(neg_lo, scale_exp - 63);
        return HiLo::quick_two_sum(hi_f, lo_f);
    }
    if n_hi >= approx_hi {
        let diff_hi = n_hi - approx_hi;
        let lo_val = (diff_hi as f64) + (n_lo as f64) * f64::from_bits(0x3BF0_0000_0000_0000);
        let lo_f = crate::ieee_bits::scale_b_f64(lo_val, scale_exp - 63);
        return HiLo::quick_two_sum(hi_f, lo_f);
    }
    let (lo_inv, c) = (!n_lo).overflowing_add(1);
    let diff_hi_exact = if n_lo == 0 {
        approx_hi - n_hi
    } else {
        approx_hi
            .wrapping_sub(n_hi)
            .wrapping_sub(if c { 0 } else { 1 })
    };
    let lo_val =
        -((diff_hi_exact as f64) + (lo_inv as f64) * f64::from_bits(0x3BF0_0000_0000_0000));
    let lo_f = crate::ieee_bits::scale_b_f64(lo_val, scale_exp - 63);
    HiLo::quick_two_sum(hi_f, lo_f)
}
