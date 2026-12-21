/// ビット操作ユーティリティ群（.NET の `System.Numerics.BitOperations` 相当）。
pub struct BitOperations;

impl BitOperations {
    /// 先頭の連続 0 ビット数を返します（`0` は `32`）。
    pub const fn leading_zero_count_u32(value: u32) -> i32 {
        value.leading_zeros() as i32
    }

    /// 先頭の連続 0 ビット数を返します（`0` は `64`）。
    pub const fn leading_zero_count_u64(value: u64) -> i32 {
        value.leading_zeros() as i32
    }

    /// 先頭の連続 0 ビット数を返します（`0` はポインタ幅ビット数）。
    pub const fn leading_zero_count_usize(value: usize) -> i32 {
        value.leading_zeros() as i32
    }

    /// 末尾の連続 0 ビット数を返します（`0` は `32`）。
    pub const fn trailing_zero_count_u32(value: u32) -> i32 {
        value.trailing_zeros() as i32
    }

    /// 末尾の連続 0 ビット数を返します（`0` は `64`）。
    pub const fn trailing_zero_count_u64(value: u64) -> i32 {
        value.trailing_zeros() as i32
    }

    /// 末尾の連続 0 ビット数を返します（`0` はポインタ幅ビット数）。
    pub const fn trailing_zero_count_usize(value: usize) -> i32 {
        value.trailing_zeros() as i32
    }

    /// 1 が立っているビット数（ハミング重み）を返します。
    pub const fn pop_count_u32(value: u32) -> i32 {
        value.count_ones() as i32
    }

    /// 1 が立っているビット数（ハミング重み）を返します。
    pub const fn pop_count_u64(value: u64) -> i32 {
        value.count_ones() as i32
    }

    /// 1 が立っているビット数（ハミング重み）を返します。
    pub const fn pop_count_usize(value: usize) -> i32 {
        value.count_ones() as i32
    }

    /// 左へ循環シフトします（`.NET` 互換: `offset` はビット幅でマスク）。
    pub const fn rotate_left_u32(value: u32, offset: i32) -> u32 {
        value.rotate_left((offset as u32) & 31)
    }

    /// 左へ循環シフトします（`.NET` 互換: `offset` はビット幅でマスク）。
    pub const fn rotate_left_u64(value: u64, offset: i32) -> u64 {
        value.rotate_left((offset as u32) & 63)
    }

    /// 左へ循環シフトします（`.NET` 互換: `offset` はビット幅でマスク）。
    pub const fn rotate_left_usize(value: usize, offset: i32) -> usize {
        let mask = usize::BITS - 1;
        value.rotate_left((offset as u32) & mask)
    }

    /// 右へ循環シフトします（`.NET` 互換: `offset` はビット幅でマスク）。
    pub const fn rotate_right_u32(value: u32, offset: i32) -> u32 {
        value.rotate_right((offset as u32) & 31)
    }

    /// 右へ循環シフトします（`.NET` 互換: `offset` はビット幅でマスク）。
    pub const fn rotate_right_u64(value: u64, offset: i32) -> u64 {
        value.rotate_right((offset as u32) & 63)
    }

    /// 右へ循環シフトします（`.NET` 互換: `offset` はビット幅でマスク）。
    pub const fn rotate_right_usize(value: usize, offset: i32) -> usize {
        let mask = usize::BITS - 1;
        value.rotate_right((offset as u32) & mask)
    }

    /// `value` が 2 のべき乗かを判定します（`0` は `false`）。
    pub const fn is_pow2_u32(value: u32) -> bool {
        value.is_power_of_two()
    }

    /// `value` が 2 のべき乗かを判定します（`0` は `false`）。
    pub const fn is_pow2_u64(value: u64) -> bool {
        value.is_power_of_two()
    }

    /// `value` が 2 のべき乗かを判定します（`0` は `false`）。
    pub const fn is_pow2_usize(value: usize) -> bool {
        value.is_power_of_two()
    }

    /// `value` が正の 2 のべき乗かを判定します（`<= 0` は `false`）。
    pub const fn is_pow2_i32(value: i32) -> bool {
        value > 0 && (value as u32).is_power_of_two()
    }

    /// `value` が正の 2 のべき乗かを判定します（`<= 0` は `false`）。
    pub const fn is_pow2_i64(value: i64) -> bool {
        value > 0 && (value as u64).is_power_of_two()
    }

    /// `value` が正の 2 のべき乗かを判定します（`<= 0` は `false`）。
    pub const fn is_pow2_isize(value: isize) -> bool {
        value > 0 && (value as usize).is_power_of_two()
    }

    /// `floor(log2(value))` を返します（`.NET` 互換: `0` 入力時は `0`）。
    pub const fn log2_u32(value: u32) -> i32 {
        31 - ((value | 1).leading_zeros() as i32)
    }

    /// `floor(log2(value))` を返します（`.NET` 互換: `0` 入力時は `0`）。
    pub const fn log2_u64(value: u64) -> i32 {
        63 - ((value | 1).leading_zeros() as i32)
    }

    /// `floor(log2(value))` を返します（`.NET` 互換: `0` 入力時は `0`）。
    pub const fn log2_usize(value: usize) -> i32 {
        ((usize::BITS - 1) as i32) - ((value | 1).leading_zeros() as i32)
    }

    /// `value` 以上の最小の 2 のべき乗を返します（`.NET` 互換: `0 -> 0`、上限超過ラップ時は `0`）。
    pub const fn round_up_to_power_of_2_u32(value: u32) -> u32 {
        match Self::checked_round_up_to_power_of_2_u32(value) {
            Some(v) => v,
            None => 0,
        }
    }

    /// `value` 以上の最小の 2 のべき乗を返します（`0 -> Some(0)`、上限超過時は `None`）。
    pub const fn checked_round_up_to_power_of_2_u32(value: u32) -> Option<u32> {
        if value == 0 {
            return Some(0);
        }
        value.checked_next_power_of_two()
    }

    /// `value` 以上の最小の 2 のべき乗を返します（`.NET` 互換: `0 -> 0`、上限超過ラップ時は `0`）。
    pub const fn round_up_to_power_of_2_u64(value: u64) -> u64 {
        match Self::checked_round_up_to_power_of_2_u64(value) {
            Some(v) => v,
            None => 0,
        }
    }

    /// `value` 以上の最小の 2 のべき乗を返します（`0 -> Some(0)`、上限超過時は `None`）。
    pub const fn checked_round_up_to_power_of_2_u64(value: u64) -> Option<u64> {
        if value == 0 {
            return Some(0);
        }
        value.checked_next_power_of_two()
    }

    /// `value` 以上の最小の 2 のべき乗を返します（`.NET` 互換: `0 -> 0`、上限超過ラップ時は `0`）。
    pub const fn round_up_to_power_of_2_usize(value: usize) -> usize {
        match Self::checked_round_up_to_power_of_2_usize(value) {
            Some(v) => v,
            None => 0,
        }
    }

    /// `value` 以上の最小の 2 のべき乗を返します（`0 -> Some(0)`、上限超過時は `None`）。
    pub const fn checked_round_up_to_power_of_2_usize(value: usize) -> Option<usize> {
        if value == 0 {
            return Some(0);
        }
        value.checked_next_power_of_two()
    }
}
