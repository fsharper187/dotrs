use alloc::vec;
use alloc::vec::Vec;

use crate::ct::zeroize_bytes;
use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};

/// OS の暗号論的擬似乱数生成器（CSPRNG）への安全なラッパーです。
///
/// OS からの乱数取得に失敗した場合、時刻等への安全でないフォールバックは一切行わず、
/// バッファをゼロクリアしたうえで必ずエラーを返します。
pub struct RandomNumberGenerator;

impl RandomNumberGenerator {
    /// OS の暗号論的乱数生成器で `dest` を満たします（失敗時はフォールバックせずエラー返却）。
    pub fn fill_bytes(dest: &mut [u8]) -> CryptoResult<()> {
        if dest.is_empty() {
            return Ok(());
        }
        if !dotrs_pal::fill_random_bytes(dest) {
            zeroize_bytes(dest);
            return Err(CryptoError::new(
                CryptoErrorKind::RandomGenerationFailed,
                "OS の暗号論的乱数生成に失敗しました",
            ));
        }
        Ok(())
    }

    /// 指定バイト長の暗号論的乱数ベクタを生成します。
    pub fn get_bytes(len: usize) -> CryptoResult<Vec<u8>> {
        let mut buf = vec![0u8; len];
        Self::fill_bytes(&mut buf)?;
        Ok(buf)
    }

    /// 固定長 `N` バイトの暗号論的乱数配列を生成します。
    pub fn get_array<const N: usize>() -> CryptoResult<[u8; N]> {
        let mut buf = [0u8; N];
        Self::fill_bytes(&mut buf)?;
        Ok(buf)
    }

    /// `[0, upper_bound)` の範囲でモジュロバイアスのない暗号論的乱数を生成します。
    ///
    /// `upper_bound == 0` の場合は `CryptoErrorKind::InvalidParameter` を返します。
    pub fn get_u32_below(upper_bound: u32) -> CryptoResult<u32> {
        if upper_bound == 0 {
            return Err(CryptoError::new(
                CryptoErrorKind::InvalidParameter,
                "乱数の上限値には 1 以上を指定してください",
            ));
        }
        if upper_bound == 1 {
            return Ok(0);
        }

        let rem = match u32::MAX.checked_rem(upper_bound) {
            Some(r) => r,
            None => 0,
        };
        let zone = u32::MAX.wrapping_sub(rem);

        loop {
            let mut bytes = Self::get_array::<4>()?;
            let val = u32::from_le_bytes(bytes);
            zeroize_bytes(&mut bytes);
            if val < zone {
                let result = match val.checked_rem(upper_bound) {
                    Some(v) => v,
                    None => 0,
                };
                return Ok(result);
            }
        }
    }
}
