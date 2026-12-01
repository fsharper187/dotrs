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
    pub fn new() -> Self {
        let mut raw = [0u8; 32];
        let ok = dotrs_pal::fill_random_bytes(&mut raw);
        assert!(ok, "OS乱数生成 (BCryptGenRandom) に失敗しました");

        let mut state = [0u64; 4];
        for i in 0..4 {
            let start = i * 8;
            let mut word = [0u8; 8];
            word.copy_from_slice(&raw[start..start + 8]);
            state[i] = u64::from_le_bytes(word);
        }
        if state == [0, 0, 0, 0] {
            state[0] = 1;
        }
        Self { state }
    }

    /// テスト等の再現性確保のため、固定シードから初期化します。
    pub fn from_seed(seed: u64) -> Self {
        let mut sm = seed;
        let state = [
            splitmix64(&mut sm),
            splitmix64(&mut sm),
            splitmix64(&mut sm),
            splitmix64(&mut sm),
        ];
        Self { state }
    }

    pub fn next_u64(&mut self) -> u64 {
        let result = self.state[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.state[1] << 17;

        self.state[2] ^= self.state[0];
        self.state[3] ^= self.state[1];
        self.state[1] ^= self.state[2];
        self.state[0] ^= self.state[3];

        self.state[2] ^= t;
        self.state[3] = self.state[3].rotate_left(45);
        result
    }

    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// [min, max_exclusive) の範囲で偏りのない乱数を返します（Random.Next(min, max) 相当）。
    pub fn next_i64(&mut self, min: i64, max_exclusive: i64) -> i64 {
        assert!(
            min < max_exclusive,
            "min は max_exclusive より小さい必要があります"
        );
        let span = ((max_exclusive as i128) - (min as i128)) as u64;
        let threshold = span.wrapping_neg() % span;
        loop {
            let r = self.next_u64();
            if r >= threshold {
                return ((min as i128) + ((r % span) as i128)) as i64;
            }
        }
    }

    pub fn next_i32(&mut self, min: i32, max_exclusive: i32) -> i32 {
        self.next_i64(min as i64, max_exclusive as i64) as i32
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
            chunk.copy_from_slice(&bytes[..chunk.len()]);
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
