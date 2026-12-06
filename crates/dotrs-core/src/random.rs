/// 擬似乱数および暗号論的乱数ユーティリティ（.NET の System.Random 相当）
#[derive(Clone, Debug)]
pub struct Random {
    state: [u64; 4],
}

impl Default for Random {
    fn default() -> Self {
        Self::new()
    }
}

impl Random {
    /// OS の暗号論的乱数でシード初期化したインスタンスを生成します。
    ///
    /// 万一 OS 乱数取得に失敗した場合でもパニックせず、現在時刻とスタックアドレスを混合した
    /// フォールバックシードで安全に初期化します。暗号用途（鍵・トークン・UUID 生成）には
    /// `Random::fill_secure_bytes` または `Guid::create` を使用してください。
    pub fn new() -> Self {
        let mut raw = [0u8; 32];
        if dotrs_pal::fill_random_bytes(&mut raw) {
            let mut state = [0u64; 4];
            for (dst, chunk) in state.iter_mut().zip(raw.chunks_exact(8)) {
                if let Ok(word) = <[u8; 8]>::try_from(chunk) {
                    *dst = u64::from_le_bytes(word);
                }
            }
            if state == [0, 0, 0, 0] {
                state = [1, 0, 0, 0];
            }
            return Self { state };
        }

        let stack_marker: u64 = 0;
        let stack_addr = core::ptr::from_ref(&stack_marker).addr() as u64;
        let mono = dotrs_pal::now_nanos();
        let utc = dotrs_pal::utc_now_nanos() as u64;
        let seed = mono ^ utc.rotate_left(21) ^ stack_addr.rotate_left(43);
        Self::from_seed(seed)
    }

    /// テスト等の再現性確保のため、固定シードから初期化します。
    pub fn from_seed(seed: u64) -> Self {
        let mut sm = seed;
        let mut state = [
            splitmix64(&mut sm),
            splitmix64(&mut sm),
            splitmix64(&mut sm),
            splitmix64(&mut sm),
        ];
        if state == [0, 0, 0, 0] {
            state = [1, 0, 0, 0];
        }
        Self { state }
    }

    pub fn next_u64(&mut self) -> u64 {
        let [mut s0, mut s1, mut s2, mut s3] = self.state;
        let result = s1.wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s1 << 17;

        s2 ^= s0;
        s3 ^= s1;
        s1 ^= s2;
        s0 ^= s3;

        s2 ^= t;
        s3 = s3.rotate_left(45);
        self.state = [s0, s1, s2, s3];
        result
    }

    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// `[min, max_exclusive)` の範囲で偏りのない乱数を返します（`min >= max_exclusive` の場合は `None`）。
    pub fn try_next_i64(&mut self, min: i64, max_exclusive: i64) -> Option<i64> {
        if min >= max_exclusive {
            return None;
        }
        let span = ((max_exclusive as i128) - (min as i128)) as u64;
        if span == 0 {
            return None;
        }
        let threshold = span.wrapping_neg() % span;
        loop {
            let r = self.next_u64();
            if r >= threshold {
                return Some(((min as i128) + ((r % span) as i128)) as i64);
            }
        }
    }

    /// `[min, max_exclusive)` の範囲で偏りのない 32 ビット乱数を返します（`min >= max_exclusive` の場合は `None`）。
    pub fn try_next_i32(&mut self, min: i32, max_exclusive: i32) -> Option<i32> {
        self.try_next_i64(min as i64, max_exclusive as i64)
            .map(|v| v as i32)
    }

    /// `[min, max_exclusive)` の範囲で偏りのない乱数を返します（`Random.Next(min, max)` 相当）。
    ///
    /// `min >= max_exclusive` の場合はパニックせず `min` を返します。範囲エラーを明示検証したい場合は
    /// `try_next_i64` を使用してください。
    pub fn next_i64(&mut self, min: i64, max_exclusive: i64) -> i64 {
        self.try_next_i64(min, max_exclusive).unwrap_or(min)
    }

    /// `[min, max_exclusive)` の範囲で偏りのない 32 ビット乱数を返します。
    ///
    /// `min >= max_exclusive` の場合はパニックせず `min` を返します。
    pub fn next_i32(&mut self, min: i32, max_exclusive: i32) -> i32 {
        self.try_next_i32(min, max_exclusive).unwrap_or(min)
    }

    /// [0.0, 1.0) の範囲の浮動小数点乱数を返します（Random.NextDouble 相当）。
    pub fn next_f64(&mut self) -> f64 {
        const SCALE: f64 = 1.0 / ((1u64 << 53) as f64);
        ((self.next_u64() >> 11) as f64) * SCALE
    }

    /// 擬似乱数でバイトスライスを高速に埋めます（Random.NextBytes 相当）。
    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            if let Some(src) = bytes.get(..chunk.len()) {
                chunk.copy_from_slice(src);
            }
        }
    }

    /// OS の暗号論的乱数生成器を直接呼び出してバイトスライスを埋めます（RandomNumberGenerator.Fill 相当）。
    pub fn fill_secure_bytes(dest: &mut [u8]) -> bool {
        dotrs_pal::fill_random_bytes(dest)
    }
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
