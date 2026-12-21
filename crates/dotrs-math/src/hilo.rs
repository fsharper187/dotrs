use crate::ieee_bits::{fma_f64, sqrt_f64_const};

/// 倍精度拡張数（`hi + lo`、非重複 double-double ペア）。
#[derive(Clone, Copy, Debug)]
pub(crate) struct HiLo {
    pub(crate) hi: f64,
    pub(crate) lo: f64,
}

impl HiLo {
    pub(crate) const ZERO: Self = Self { hi: 0.0, lo: 0.0 };

    pub(crate) const fn from_f64(hi: f64) -> Self {
        Self { hi, lo: 0.0 }
    }

    pub(crate) const fn to_f64(self) -> f64 {
        self.hi + self.lo
    }

    pub(crate) const fn neg(self) -> Self {
        Self {
            hi: -self.hi,
            lo: -self.lo,
        }
    }

    /// `|a| >= |b|` を満たす場合の誤差なし加算（FastTwoSum）。
    pub(crate) const fn quick_two_sum(a: f64, b: f64) -> Self {
        let s = a + b;
        let e = b - (s - a);
        Self { hi: s, lo: e }
    }

    /// 任意の有限値に対する誤差なし加算（Knuth TwoSum）。
    pub(crate) const fn two_sum(a: f64, b: f64) -> Self {
        let s = a + b;
        let bb = s - a;
        let e = (a - (s - bb)) + (b - bb);
        Self { hi: s, lo: e }
    }

    /// 誤差なし乗算（厳密 `fma_f64` 利用）。
    pub(crate) const fn two_prod(a: f64, b: f64) -> Self {
        let p = a * b;
        if !p.is_finite() {
            return Self { hi: p, lo: 0.0 };
        }
        let e = fma_f64(a, b, -p);
        Self { hi: p, lo: e }
    }

    pub(crate) const fn add(self, rhs: Self) -> Self {
        let s = Self::two_sum(self.hi, rhs.hi);
        let t = Self::two_sum(self.lo, rhs.lo);
        let c = Self::quick_two_sum(s.hi, s.lo + t.hi);
        Self::quick_two_sum(c.hi, c.lo + t.lo)
    }

    pub(crate) const fn add_f64(self, rhs: f64) -> Self {
        let s = Self::two_sum(self.hi, rhs);
        Self::quick_two_sum(s.hi, s.lo + self.lo)
    }

    pub(crate) const fn sub(self, rhs: Self) -> Self {
        self.add(rhs.neg())
    }

    pub(crate) const fn mul(self, rhs: Self) -> Self {
        let p = Self::two_prod(self.hi, rhs.hi);
        let lo = fma_f64(self.hi, rhs.lo, fma_f64(self.lo, rhs.hi, p.lo));
        Self::quick_two_sum(p.hi, lo)
    }

    pub(crate) const fn mul_f64(self, rhs: f64) -> Self {
        let p = Self::two_prod(self.hi, rhs);
        let lo = fma_f64(self.lo, rhs, p.lo);
        Self::quick_two_sum(p.hi, lo)
    }

    pub(crate) const fn div(self, rhs: Self) -> Self {
        let q1 = self.hi / rhs.hi;
        let r = self.sub(rhs.mul_f64(q1));
        let q2 = r.hi / rhs.hi;
        let r2 = r.sub(rhs.mul_f64(q2));
        let q3 = r2.hi / rhs.hi;
        let out = Self::quick_two_sum(q1, q2);
        out.add_f64(q3)
    }

    pub(crate) const fn sqrt_hilo(self) -> Self {
        if self.hi <= 0.0 {
            return Self::ZERO;
        }
        let s = sqrt_f64_const(self.hi);
        let diff = self.sub(Self::two_prod(s, s));
        let corr = diff.hi / (2.0 * s);
        Self::quick_two_sum(s, corr)
    }
}
