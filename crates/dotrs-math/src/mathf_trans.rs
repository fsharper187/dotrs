use crate::math_basic::Math;
use crate::mathf_basic::MathF;

impl MathF {
    /// 正弦 `sin(x)`（`f64` 中間精度、`<= 1 ULP`）を返します。
    pub fn sin(x: f32) -> f32 {
        if x == 0.0 || !x.is_finite() {
            return if !x.is_finite() { f32::NAN } else { x };
        }
        Math::sin(x as f64) as f32
    }

    /// 余弦 `cos(x)` を返します。
    pub fn cos(x: f32) -> f32 {
        if !x.is_finite() {
            return f32::NAN;
        }
        if x == 0.0 {
            return 1.0;
        }
        Math::cos(x as f64) as f32
    }

    /// 正接 `tan(x)` を返します。
    pub fn tan(x: f32) -> f32 {
        if !x.is_finite() {
            return f32::NAN;
        }
        if x == 0.0 {
            return x;
        }
        Math::tan(x as f64) as f32
    }

    /// 正弦と余弦の組 `(sin(x), cos(x))` を返します。
    pub fn sin_cos(x: f32) -> (f32, f32) {
        if !x.is_finite() {
            return (f32::NAN, f32::NAN);
        }
        if x == 0.0 {
            return (x, 1.0);
        }
        let (s, c) = Math::sin_cos(x as f64);
        (s as f32, c as f32)
    }

    /// `sin(x * π)` を返します（`-0.0` 符号保持）。
    pub fn sin_pi(x: f32) -> f32 {
        if !x.is_finite() {
            return f32::NAN;
        }
        if x == 0.0 {
            return x;
        }
        Math::sin_pi(x as f64) as f32
    }

    /// `cos(x * π)` を返します。
    pub fn cos_pi(x: f32) -> f32 {
        if !x.is_finite() {
            return f32::NAN;
        }
        if x == 0.0 {
            return 1.0;
        }
        Math::cos_pi(x as f64) as f32
    }

    /// `tan(x * π)` を返します（IEEE 754 `tanPi` 準拠）。
    pub fn tan_pi(x: f32) -> f32 {
        if !x.is_finite() {
            return f32::NAN;
        }
        if x == 0.0 {
            return x;
        }
        Math::tan_pi(x as f64) as f32
    }

    /// 逆正弦 `asin(x)` を返します。
    pub fn asin(x: f32) -> f32 {
        if x == 0.0 {
            return x;
        }
        Math::asin(x as f64) as f32
    }

    /// 逆余弦 `acos(x)` を返します。
    pub fn acos(x: f32) -> f32 {
        Math::acos(x as f64) as f32
    }

    /// 逆正接 `atan(x)` を返します。
    pub fn atan(x: f32) -> f32 {
        if x == 0.0 {
            return x;
        }
        Math::atan(x as f64) as f32
    }

    /// 2 引数逆正接 `atan2(y, x)` を返します。
    pub fn atan2(y: f32, x: f32) -> f32 {
        Math::atan2(y as f64, x as f64) as f32
    }

    /// 指数関数 `e^x` を返します。
    pub fn exp(x: f32) -> f32 {
        Math::exp(x as f64) as f32
    }

    /// 2 の累乗 `2^x` を返します。
    pub fn exp2(x: f32) -> f32 {
        Math::exp2(x as f64) as f32
    }

    /// 10 の累乗 `10^x` を返します。
    pub fn exp10(x: f32) -> f32 {
        Math::exp10(x as f64) as f32
    }

    /// `e^x - 1` を微小引数で桁落ちなく返します（`-0.0` 符号保持）。
    pub fn exp_m1(x: f32) -> f32 {
        if x == 0.0 {
            return x;
        }
        Math::exp_m1(x as f64) as f32
    }

    /// 自然対数 `ln(x)` を返します。
    pub fn ln(x: f32) -> f32 {
        Math::ln(x as f64) as f32
    }

    /// 自然対数 `ln(x)` の `.NET` `Log` 互換別名です。
    pub fn log(x: f32) -> f32 {
        Math::ln(x as f64) as f32
    }

    /// 任意の底 `new_base` に対する対数を返します。
    pub fn log_with_base(x: f32, new_base: f32) -> f32 {
        Math::log_with_base(x as f64, new_base as f64) as f32
    }

    /// `ln(1 + x)` を微小引数で桁落ちなく返します（`-0.0` 符号保持）。
    pub fn ln_1p(x: f32) -> f32 {
        if x == 0.0 {
            return x;
        }
        Math::ln_1p(x as f64) as f32
    }

    /// 2 を底とする対数 `log2(x)` を返します。
    pub fn log2(x: f32) -> f32 {
        Math::log2(x as f64) as f32
    }

    /// 10 を底とする対数 `log10(x)` を返します。
    pub fn log10(x: f32) -> f32 {
        Math::log10(x as f64) as f32
    }

    /// べき乗 `x^y` を返します。
    pub fn pow(x: f32, y: f32) -> f32 {
        Math::pow(x as f64, y as f64) as f32
    }

    /// 整数指数によるべき乗 `x^n` を返します。
    pub fn powi(x: f32, n: i32) -> f32 {
        Math::powi(x as f64, n) as f32
    }

    /// 立方根 `cbrt(x)` を返します（`-0.0` 符号保持）。
    pub fn cbrt(x: f32) -> f32 {
        if x == 0.0 {
            return x;
        }
        Math::cbrt(x as f64) as f32
    }

    /// ユークリッドノルム `sqrt(x^2 + y^2)` を返します。
    pub fn hypot(x: f32, y: f32) -> f32 {
        Math::hypot(x as f64, y as f64) as f32
    }

    /// 双曲線正弦 `sinh(x)` を返します（`88.72 <= |x| <= 89.42` の大引数でも有限値を正確に返します）。
    pub fn sinh(x: f32) -> f32 {
        if x == 0.0 {
            return x;
        }
        Math::sinh(x as f64) as f32
    }

    /// 双曲線余弦 `cosh(x)` を返します（`88.72 <= |x| <= 89.42` の大引数でも有限値を正確に返します）。
    pub fn cosh(x: f32) -> f32 {
        Math::cosh(x as f64) as f32
    }

    /// 双曲線正接 `tanh(x)` を返します（`-0.0` 符号保持）。
    pub fn tanh(x: f32) -> f32 {
        if x == 0.0 {
            return x;
        }
        Math::tanh(x as f64) as f32
    }

    /// 逆双曲線正弦 `asinh(x)` を返します（`-0.0` 符号保持）。
    pub fn asinh(x: f32) -> f32 {
        if x == 0.0 {
            return x;
        }
        Math::asinh(x as f64) as f32
    }

    /// 逆双曲線余弦 `acosh(x)` を返します。
    pub fn acosh(x: f32) -> f32 {
        Math::acosh(x as f64) as f32
    }

    /// 逆双曲線正接 `atanh(x)` を返します（`-0.0` 符号保持）。
    pub fn atanh(x: f32) -> f32 {
        if x == 0.0 {
            return x;
        }
        Math::atanh(x as f64) as f32
    }
}
