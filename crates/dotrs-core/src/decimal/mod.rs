use core::convert::TryFrom;

mod arith;
mod format;

pub use format::DecimalParseError;

pub(super) const SIGN_MASK: u32 = 0x8000_0000;
pub(super) const SCALE_SHIFT: u32 = 16;
pub(super) const SCALE_MASK: u32 = 0x00FF_0000;
const RESERVED_FLAGS_MASK: u32 = !(SIGN_MASK | SCALE_MASK);
pub(super) const MAX_MANTISSA: u128 = (1u128 << 96) - 1;

pub(super) const fn flags_from_parts(is_negative: bool, scale: u8) -> u32 {
    let sign = if is_negative { SIGN_MASK } else { 0 };
    sign | ((scale as u32) << SCALE_SHIFT)
}

/// 96 bit 整数仮数＋符号＋10進スケール（0..=28）を持つ 10 進固定小数点型（.NET `System.Decimal` 相当）。
///
/// メモリ表現は `lo`, `mid`, `hi`（96 bit 仮数）と `flags`（bit 31: 符号, bits 16..=23: スケール）の 16 バイトです。
#[derive(Clone, Copy)]
pub struct Decimal {
    pub(super) lo: u32,
    pub(super) mid: u32,
    pub(super) hi: u32,
    pub(super) flags: u32,
}

impl Decimal {
    /// サポートされる最大の 10 進スケール（小数点以下桁数）
    pub const MAX_SCALE: u8 = 28;
    /// `0`
    pub const ZERO: Self = Self::from_raw(0, 0, 0, false, 0);
    /// `1`
    pub const ONE: Self = Self::from_raw(1, 0, 0, false, 0);
    /// `-1`
    pub const MINUS_ONE: Self = Self::from_raw(1, 0, 0, true, 0);
    /// `2`
    pub const TWO: Self = Self::from_raw(2, 0, 0, false, 0);
    /// `10`
    pub const TEN: Self = Self::from_raw(10, 0, 0, false, 0);
    /// `100`
    pub const ONE_HUNDRED: Self = Self::from_raw(100, 0, 0, false, 0);
    /// `1000`
    pub const ONE_THOUSAND: Self = Self::from_raw(1000, 0, 0, false, 0);
    /// 表現可能な最大値（`+79_228_162_514_264_337_593_543_950_335`）
    pub const MAX: Self = Self::from_raw(u32::MAX, u32::MAX, u32::MAX, false, 0);
    /// 表現可能な最小値（`-79_228_162_514_264_337_593_543_950_335`）
    pub const MIN: Self = Self::from_raw(u32::MAX, u32::MAX, u32::MAX, true, 0);

    pub(super) const fn from_raw(lo: u32, mid: u32, hi: u32, is_negative: bool, scale: u8) -> Self {
        Self {
            lo,
            mid,
            hi,
            flags: flags_from_parts(is_negative, scale),
        }
    }

    /// .NET `new decimal(int lo, int mid, int hi, bool isNegative, byte scale)` 相当の構築を行います。
    ///
    /// `scale > 28` の場合は `None` を返します。
    pub const fn from_parts(
        lo: i32,
        mid: i32,
        hi: i32,
        is_negative: bool,
        scale: u8,
    ) -> Option<Self> {
        Self::from_u32_parts(lo as u32, mid as u32, hi as u32, is_negative, scale)
    }

    /// .NET 互換の符号付 32 bit パーツ `(lo, mid, hi, is_negative, scale)` へ分解します。
    pub const fn to_parts(&self) -> (i32, i32, i32, bool, u8) {
        (
            self.lo as i32,
            self.mid as i32,
            self.hi as i32,
            (self.flags & SIGN_MASK) != 0,
            self.scale(),
        )
    }

    /// 符号なし 32 bit 仮数パーツから `Decimal` を構築します（`scale > 28` の場合は `None`）。
    pub const fn from_u32_parts(
        lo: u32,
        mid: u32,
        hi: u32,
        is_negative: bool,
        scale: u8,
    ) -> Option<Self> {
        if scale > Self::MAX_SCALE {
            return None;
        }
        Some(Self::from_raw(lo, mid, hi, is_negative, scale))
    }

    /// 符号なし 32 bit パーツ `(lo, mid, hi, is_negative, scale)` へ分解します。
    pub const fn to_u32_parts(&self) -> (u32, u32, u32, bool, u8) {
        (
            self.lo,
            self.mid,
            self.hi,
            (self.flags & SIGN_MASK) != 0,
            self.scale(),
        )
    }

    /// .NET `decimal.GetBits` 互換の 4 要素配列 `[lo, mid, hi, flags]` から構築します。
    ///
    /// 予約ビットが非ゼロまたは `scale > 28` の場合は `None` を返します。
    pub const fn from_bits(bits: [i32; 4]) -> Option<Self> {
        let [lo, mid, hi, flags_i32] = bits;
        let flags = flags_i32 as u32;
        if (flags & RESERVED_FLAGS_MASK) != 0 {
            return None;
        }
        let scale = ((flags & SCALE_MASK) >> SCALE_SHIFT) as u8;
        if scale > Self::MAX_SCALE {
            return None;
        }
        Some(Self {
            lo: lo as u32,
            mid: mid as u32,
            hi: hi as u32,
            flags,
        })
    }

    /// .NET `decimal.GetBits` 互換の 4 要素配列 `[lo, mid, hi, flags]` を返します。
    pub const fn to_bits(&self) -> [i32; 4] {
        [
            self.lo as i32,
            self.mid as i32,
            self.hi as i32,
            self.flags as i32,
        ]
    }

    /// 符号付 128 bit 整数仮数とスケールから `Decimal` を構築します。
    ///
    /// `scale > 28` または絶対値が 96 bit を超える場合は `None` を返します。
    pub const fn from_i128_with_scale(mantissa: i128, scale: u8) -> Option<Self> {
        Self::from_u128_with_scale(mantissa.unsigned_abs(), mantissa < 0, scale)
    }

    /// 符号なし 128 bit 整数仮数・符号・スケールから `Decimal` を構築します。
    ///
    /// `scale > 28` または `mantissa` が 96 bit を超える場合は `None` を返します。
    pub const fn from_u128_with_scale(
        mantissa: u128,
        is_negative: bool,
        scale: u8,
    ) -> Option<Self> {
        if scale > Self::MAX_SCALE || mantissa > MAX_MANTISSA {
            return None;
        }
        let lo = mantissa as u32;
        let mid = (mantissa >> 32) as u32;
        let hi = (mantissa >> 64) as u32;
        Some(Self::from_raw(lo, mid, hi, is_negative, scale))
    }

    /// 64 bit 整数仮数とスケールから `Decimal` を構築します（`scale > 28` の場合は `None`）。
    pub const fn new(mantissa: i64, scale: u8) -> Option<Self> {
        Self::from_i128_with_scale(mantissa as i128, scale)
    }

    /// `i64` 値からスケール `0` の `Decimal` を構築します。
    pub const fn from_i64(value: i64) -> Self {
        let abs_val = value.unsigned_abs() as u128;
        Self::from_raw(abs_val as u32, (abs_val >> 32) as u32, 0, value < 0, 0)
    }

    /// `u64` 値からスケール `0` の `Decimal` を構築します。
    pub const fn from_u64(value: u64) -> Self {
        Self::from_raw(value as u32, (value >> 32) as u32, 0, false, 0)
    }

    /// 10 進スケール（小数点以下の桁数、`0..=28`）を返します。
    pub const fn scale(&self) -> u8 {
        ((self.flags & SCALE_MASK) >> SCALE_SHIFT) as u8
    }

    /// 値がゼロであるかを返します（スケールや符号ビットの有無は問いません）。
    pub const fn is_zero(&self) -> bool {
        self.lo == 0 && self.mid == 0 && self.hi == 0
    }

    /// 値が厳密に負（`< 0`）であるかを返します。仮数が `0` の場合は常に `false` です。
    pub const fn is_negative(&self) -> bool {
        !self.is_zero() && (self.flags & SIGN_MASK) != 0
    }

    /// 正規化後の値が整数であるか（小数部を持たないか）を返します。
    pub const fn is_integer(&self) -> bool {
        self.normalize().scale() == 0
    }

    /// 符号を表す整数（`-1`, `0`, `1`）を返します。
    pub const fn signum(&self) -> i32 {
        if self.is_zero() {
            0
        } else if (self.flags & SIGN_MASK) != 0 {
            -1
        } else {
            1
        }
    }

    /// 絶対値を返します（負のゼロも正の符号へ揃えます）。
    pub const fn abs(&self) -> Self {
        Self {
            lo: self.lo,
            mid: self.mid,
            hi: self.hi,
            flags: self.flags & !SIGN_MASK,
        }
    }

    /// 符号なし 96 bit 仮数値を `u128` として返します。
    pub const fn mantissa_u128(&self) -> u128 {
        (self.lo as u128) | ((self.mid as u128) << 32) | ((self.hi as u128) << 64)
    }

    /// 符号付仮数値を `i128` として返します（仮数 `0` のときは `0`）。
    pub const fn mantissa_i128(&self) -> i128 {
        let m = self.mantissa_u128() as i128;
        if self.is_negative() { -m } else { m }
    }

    /// 末尾の余分な小数ゼロを除去し、`-0.00` を `ZERO` へ正規化します。
    pub const fn normalize(&self) -> Self {
        if self.is_zero() {
            return Self::ZERO;
        }
        let mut mantissa = self.mantissa_u128();
        let mut scale = self.scale();
        while scale > 0 && (mantissa % 10) == 0 {
            mantissa /= 10;
            scale -= 1;
        }
        Self::from_raw(
            mantissa as u32,
            (mantissa >> 32) as u32,
            (mantissa >> 64) as u32,
            (self.flags & SIGN_MASK) != 0,
            scale,
        )
    }
}

impl Default for Decimal {
    fn default() -> Self {
        Self::ZERO
    }
}

impl From<i8> for Decimal {
    fn from(value: i8) -> Self {
        Self::from_i64(value as i64)
    }
}

impl From<i16> for Decimal {
    fn from(value: i16) -> Self {
        Self::from_i64(value as i64)
    }
}

impl From<i32> for Decimal {
    fn from(value: i32) -> Self {
        Self::from_i64(value as i64)
    }
}

impl From<i64> for Decimal {
    fn from(value: i64) -> Self {
        Self::from_i64(value)
    }
}

impl From<isize> for Decimal {
    fn from(value: isize) -> Self {
        Self::from_i64(value as i64)
    }
}

impl From<u8> for Decimal {
    fn from(value: u8) -> Self {
        Self::from_u64(value as u64)
    }
}

impl From<u16> for Decimal {
    fn from(value: u16) -> Self {
        Self::from_u64(value as u64)
    }
}

impl From<u32> for Decimal {
    fn from(value: u32) -> Self {
        Self::from_u64(value as u64)
    }
}

impl From<u64> for Decimal {
    fn from(value: u64) -> Self {
        Self::from_u64(value)
    }
}

impl From<usize> for Decimal {
    fn from(value: usize) -> Self {
        Self::from_u64(value as u64)
    }
}

impl TryFrom<i128> for Decimal {
    type Error = ();

    fn try_from(value: i128) -> Result<Self, Self::Error> {
        Self::from_i128_with_scale(value, 0).ok_or(())
    }
}

impl TryFrom<u128> for Decimal {
    type Error = ();

    fn try_from(value: u128) -> Result<Self, Self::Error> {
        Self::from_u128_with_scale(value, false, 0).ok_or(())
    }
}
