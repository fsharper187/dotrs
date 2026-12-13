const CRC32_POLY: u32 = 0xEDB8_8320;

const PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut rest: &mut [u32] = &mut table;
    let mut i: u32 = 0;
    while let [slot, tail @ ..] = rest {
        let mut crc = i;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        *slot = crc;
        rest = tail;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = build_crc32_table();

/// IEEE 802.3 多項式（`0xEDB8_8320`）に基づく Pure Safe Rust の CRC-32 計算機
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Crc32 {
    state: u32,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    /// 初期状態の `Crc32` インスタンスを生成します。
    pub const fn new() -> Self {
        Self { state: !0u32 }
    }

    /// 既存の CRC-32 値からチェイン計算を再開する `Crc32` インスタンスを生成します。
    pub const fn with_initial(initial: u32) -> Self {
        Self { state: !initial }
    }

    /// 入力バイト列を追加して内部状態を更新します。
    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            let idx = ((self.state as u8) ^ b) as usize;
            let entry = CRC32_TABLE.get(idx).copied().unwrap_or(0);
            self.state = (self.state >> 8) ^ entry;
        }
    }

    /// 内部状態を初期状態へリセットします。
    pub fn reset(&mut self) {
        self.state = !0u32;
    }

    /// 現在の確定前ハッシュ値を `u32` として取得します。
    pub const fn current_hash_u32(&self) -> u32 {
        !self.state
    }

    /// 計算を確定して CRC-32 ハッシュ値（`u32`）を返します。
    pub const fn finalize(self) -> u32 {
        !self.state
    }

    /// 計算を確定してリトルエンディアンの 4 バイト配列を返します。
    pub const fn finalize_le_bytes(self) -> [u8; 4] {
        self.finalize().to_le_bytes()
    }

    /// 計算を確定してビッグエンディアンの 4 バイト配列を返します。
    pub const fn finalize_be_bytes(self) -> [u8; 4] {
        self.finalize().to_be_bytes()
    }

    /// バイトスライスの CRC-32 ハッシュ値（`u32`）をワンショットで計算します。
    pub fn hash_to_u32(data: &[u8]) -> u32 {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    /// バイトスライスの CRC-32 ハッシュ値をリトルエンディアン 4 バイト配列で返します。
    pub fn hash_le_bytes(data: &[u8]) -> [u8; 4] {
        Self::hash_to_u32(data).to_le_bytes()
    }

    /// バイトスライスの CRC-32 ハッシュ値をビッグエンディアン 4 バイト配列で返します。
    pub fn hash_be_bytes(data: &[u8]) -> [u8; 4] {
        Self::hash_to_u32(data).to_be_bytes()
    }
}

#[inline]
const fn xxh64_round(mut acc: u64, input: u64) -> u64 {
    acc = acc.wrapping_add(input.wrapping_mul(PRIME64_2));
    acc = acc.rotate_left(31);
    acc.wrapping_mul(PRIME64_1)
}

#[inline]
const fn xxh64_merge_round(mut acc: u64, val: u64) -> u64 {
    let val = xxh64_round(0, val);
    acc ^= val;
    acc.wrapping_mul(PRIME64_1).wrapping_add(PRIME64_4)
}

fn process_stripe(v1: &mut u64, v2: &mut u64, v3: &mut u64, v4: &mut u64, stripe: &[u8]) {
    let mut lanes = stripe.chunks_exact(8);
    if let Some(b0) = lanes.next().and_then(|c| <[u8; 8]>::try_from(c).ok()) {
        *v1 = xxh64_round(*v1, u64::from_le_bytes(b0));
    }
    if let Some(b1) = lanes.next().and_then(|c| <[u8; 8]>::try_from(c).ok()) {
        *v2 = xxh64_round(*v2, u64::from_le_bytes(b1));
    }
    if let Some(b2) = lanes.next().and_then(|c| <[u8; 8]>::try_from(c).ok()) {
        *v3 = xxh64_round(*v3, u64::from_le_bytes(b2));
    }
    if let Some(b3) = lanes.next().and_then(|c| <[u8; 8]>::try_from(c).ok()) {
        *v4 = xxh64_round(*v4, u64::from_le_bytes(b3));
    }
}

/// 公式 xxHash64 仕様に準拠した Pure Safe Rust の非暗号 64 bit ハッシュ計算機
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XxHash64 {
    seed: u64,
    total_len: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    v4: u64,
    mem: [u8; 32],
    mem_len: usize,
}

impl Default for XxHash64 {
    fn default() -> Self {
        Self::new()
    }
}

impl XxHash64 {
    /// シード `0` で初期化した `XxHash64` インスタンスを生成します。
    pub const fn new() -> Self {
        Self::with_seed(0)
    }

    /// 指定シード値で初期化した `XxHash64` インスタンスを生成します。
    pub const fn with_seed(seed: u64) -> Self {
        Self {
            seed,
            total_len: 0,
            v1: seed.wrapping_add(PRIME64_1).wrapping_add(PRIME64_2),
            v2: seed.wrapping_add(PRIME64_2),
            v3: seed,
            v4: seed.wrapping_sub(PRIME64_1),
            mem: [0u8; 32],
            mem_len: 0,
        }
    }

    /// 入力バイト列を追加して内部状態を更新します。
    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        let combined = self.mem_len.saturating_add(data.len());
        if combined < 32 {
            if let Some(dst) = self.mem.get_mut(self.mem_len..combined) {
                dst.copy_from_slice(data);
                self.mem_len = combined;
            }
            return;
        }

        let mut rest = data;
        if self.mem_len > 0 {
            let fill = 32usize.saturating_sub(self.mem_len);
            if let (Some(dst), Some(src)) = (self.mem.get_mut(self.mem_len..32), data.get(..fill)) {
                dst.copy_from_slice(src);
                process_stripe(
                    &mut self.v1,
                    &mut self.v2,
                    &mut self.v3,
                    &mut self.v4,
                    &self.mem,
                );
            }
            self.mem_len = 0;
            rest = data.get(fill..).unwrap_or(&[]);
        }

        let chunks = rest.chunks_exact(32);
        let rem = chunks.remainder();
        for stripe in chunks {
            process_stripe(
                &mut self.v1,
                &mut self.v2,
                &mut self.v3,
                &mut self.v4,
                stripe,
            );
        }

        if !rem.is_empty()
            && let Some(dst) = self.mem.get_mut(..rem.len())
        {
            dst.copy_from_slice(rem);
            self.mem_len = rem.len();
        }
    }

    /// 現在のシード値を維持したまま初期状態へリセットします。
    pub fn reset(&mut self) {
        let seed = self.seed;
        *self = Self::with_seed(seed);
    }

    /// 新しいシード値を設定して初期状態へリセットします。
    pub fn reset_with_seed(&mut self, seed: u64) {
        *self = Self::with_seed(seed);
    }

    /// 現在の内部状態から非破壊で xxHash64 ハッシュ値（`u64`）を算出します。
    pub fn current_hash_u64(&self) -> u64 {
        let mut h = if self.total_len >= 32 {
            let mut acc = self
                .v1
                .rotate_left(1)
                .wrapping_add(self.v2.rotate_left(7))
                .wrapping_add(self.v3.rotate_left(12))
                .wrapping_add(self.v4.rotate_left(18));
            acc = xxh64_merge_round(acc, self.v1);
            acc = xxh64_merge_round(acc, self.v2);
            acc = xxh64_merge_round(acc, self.v3);
            xxh64_merge_round(acc, self.v4)
        } else {
            self.seed.wrapping_add(PRIME64_5)
        };

        h = h.wrapping_add(self.total_len);

        let mut rem = self.mem.get(..self.mem_len).unwrap_or(&[]);
        let chunks8 = rem.chunks_exact(8);
        rem = chunks8.remainder();
        for chunk in chunks8 {
            if let Ok(arr) = <[u8; 8]>::try_from(chunk) {
                let k1 = xxh64_round(0, u64::from_le_bytes(arr));
                h ^= k1;
                h = h
                    .rotate_left(27)
                    .wrapping_mul(PRIME64_1)
                    .wrapping_add(PRIME64_4);
            }
        }

        if rem.len() >= 4
            && let Some(head4) = rem.get(..4)
            && let Ok(arr4) = <[u8; 4]>::try_from(head4)
        {
            let lane = u32::from_le_bytes(arr4) as u64;
            h ^= lane.wrapping_mul(PRIME64_1);
            h = h
                .rotate_left(23)
                .wrapping_mul(PRIME64_2)
                .wrapping_add(PRIME64_3);
            rem = rem.get(4..).unwrap_or(&[]);
        }

        for &b in rem {
            h ^= (b as u64).wrapping_mul(PRIME64_5);
            h = h.rotate_left(11).wrapping_mul(PRIME64_1);
        }

        h ^= h >> 33;
        h = h.wrapping_mul(PRIME64_2);
        h ^= h >> 29;
        h = h.wrapping_mul(PRIME64_3);
        h ^ (h >> 32)
    }

    /// 計算を確定して xxHash64 ハッシュ値（`u64`）を返します。
    pub fn finalize(self) -> u64 {
        self.current_hash_u64()
    }

    /// 計算を確定してリトルエンディアンの 8 バイト配列を返します。
    pub fn finalize_le_bytes(self) -> [u8; 8] {
        self.finalize().to_le_bytes()
    }

    /// 計算を確定してビッグエンディアンの 8 バイト配列を返します。
    pub fn finalize_be_bytes(self) -> [u8; 8] {
        self.finalize().to_be_bytes()
    }

    /// シード `0` でバイトスライスの xxHash64 ハッシュ値（`u64`）をワンショット計算します。
    pub fn hash_to_u64(data: &[u8]) -> u64 {
        Self::hash_with_seed_to_u64(data, 0)
    }

    /// 指定シード値でバイトスライスの xxHash64 ハッシュ値（`u64`）をワンショット計算します。
    pub fn hash_with_seed_to_u64(data: &[u8], seed: u64) -> u64 {
        let mut h = Self::with_seed(seed);
        h.update(data);
        h.finalize()
    }
}
