use core::hash::{Hash, Hasher};
use core::sync::atomic::{AtomicU64, Ordering};

// 制御バイト定数（SwissTable 風の1バイトメタデータ）
// 0x00..=0x7F : 使用中スロット（ハッシュ上位7ビット h2 を格納し、キー比較前に高速フィルタリング）
// 0x80        : 未使用スロット（探索の終端）
// 0xFE        : 削除済みトゥームストーン（探索は継続し、挿入時に再利用可能）
pub(super) const CTRL_EMPTY: u8 = 0x80;
pub(super) const CTRL_DELETED: u8 = 0xFE;

#[inline]
pub(super) fn h2(hash: u64) -> u8 {
    ((hash >> 57) as u8) & 0x7F
}

#[inline]
pub(super) fn max_load(cap: usize) -> usize {
    // 負荷率 7/8（87.5%）上限。常に最低1つの CTRL_EMPTY が残ることを保証する
    cap.saturating_sub(cap / 8)
}

#[inline]
pub(super) fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

static SEED_COUNTER: AtomicU64 = AtomicU64::new(0x243F_6A88_85A3_08D3);

/// インスタンスごとに異なる128ビット乱数鍵を生成するシード管理構造体（HashDoS 対策）
#[derive(Clone)]
pub(super) struct RandomState {
    k0: u64,
    k1: u64,
}

impl RandomState {
    pub(super) fn new() -> Self {
        let stack_marker: u64 = 0;
        let stack_addr = core::ptr::from_ref(&stack_marker).addr() as u64;
        let static_addr = core::ptr::from_ref(&SEED_COUNTER).addr() as u64;
        let seq = SEED_COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
        let now = dotrs_pal::now_micros();

        let base = now.wrapping_add(seq) ^ stack_addr.rotate_left(17) ^ static_addr.rotate_left(41);
        Self {
            k0: mix64(base),
            k1: mix64(base.wrapping_add(0xD6E8_FEB8_6659_FD93)),
        }
    }

    #[inline]
    pub(super) fn hash_one<Q: Hash + ?Sized>(&self, key: &Q) -> u64 {
        let mut hasher = SipHasher13::new_with_keys(self.k0, self.k1);
        key.hash(&mut hasher);
        hasher.finish()
    }
}

/// 高速かつ衝突攻撃に強い SipHash-1-3 ハッシャー実装
pub(super) struct SipHasher13 {
    v0: u64,
    v1: u64,
    v2: u64,
    v3: u64,
    tail: u64,
    ntail: usize,
    length: usize,
}

impl SipHasher13 {
    #[inline]
    pub(super) fn new_with_keys(k0: u64, k1: u64) -> Self {
        Self {
            v0: k0 ^ 0x736F_6D65_7073_6575,
            v1: k1 ^ 0x646F_7261_6E64_6F6D,
            v2: k0 ^ 0x6C79_6765_6E65_7261,
            v3: k1 ^ 0x7465_6462_7974_6573,
            tail: 0,
            ntail: 0,
            length: 0,
        }
    }

    #[inline]
    fn compress(&mut self) {
        self.v0 = self.v0.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(13) ^ self.v0;
        self.v0 = self.v0.rotate_left(32);

        self.v2 = self.v2.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(16) ^ self.v2;

        self.v0 = self.v0.wrapping_add(self.v3);
        self.v3 = self.v3.rotate_left(21) ^ self.v0;

        self.v2 = self.v2.wrapping_add(self.v1);
        self.v1 = self.v1.rotate_left(17) ^ self.v2;
        self.v2 = self.v2.rotate_left(32);
    }

    #[inline]
    fn process_word(&mut self, word: u64) {
        self.v3 ^= word;
        self.compress();
        self.v0 ^= word;
    }
}

impl Hasher for SipHasher13 {
    fn write(&mut self, bytes: &[u8]) {
        self.length = self.length.wrapping_add(bytes.len());
        let mut input = bytes;

        if self.ntail != 0 {
            let needed = 8usize.saturating_sub(self.ntail);
            if let (Some(head), Some(rest)) = (input.get(..needed), input.get(needed..)) {
                for &b in head {
                    self.tail |= (b as u64) << (self.ntail * 8);
                    self.ntail += 1;
                }
                self.process_word(self.tail);
                self.tail = 0;
                self.ntail = 0;
                input = rest;
            } else {
                for &b in input {
                    self.tail |= (b as u64) << (self.ntail * 8);
                    self.ntail += 1;
                }
                return;
            }
        }

        let chunks = input.chunks_exact(8);
        let remainder = chunks.remainder();
        for chunk in chunks {
            if let Ok(arr) = <[u8; 8]>::try_from(chunk) {
                self.process_word(u64::from_le_bytes(arr));
            }
        }

        for &b in remainder {
            self.tail |= (b as u64) << (self.ntail * 8);
            self.ntail += 1;
        }
    }

    fn finish(&self) -> u64 {
        let mut state = SipHasher13 {
            v0: self.v0,
            v1: self.v1,
            v2: self.v2,
            v3: self.v3,
            tail: self.tail,
            ntail: self.ntail,
            length: self.length,
        };
        let final_word = state.tail | (((state.length as u64) & 0xFF) << 56);
        state.v3 ^= final_word;
        state.compress();
        state.v0 ^= final_word;

        state.v2 ^= 0xFF;
        state.compress();
        state.compress();
        state.compress();

        state.v0 ^ state.v1 ^ state.v2 ^ state.v3
    }
}
