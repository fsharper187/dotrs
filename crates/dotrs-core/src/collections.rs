use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::iter::FromIterator;
use core::ops::Index;
use core::sync::atomic::{AtomicU64, Ordering};

/// .NET の `List<T>`（F# の `ResizeArray<T>`）に相当する動的配列
pub type List<T> = Vec<T>;

/// .NET の `Queue<T>` に相当するリングバッファキュー
pub type Queue<T> = VecDeque<T>;

/// .NET の `SortedDictionary<TKey, TValue>` に相当するキー昇順マップ
pub type SortedDictionary<K, V> = BTreeMap<K, V>;

/// .NET の `SortedSet<T>` に相当する昇順セット
pub type SortedSet<T> = BTreeSet<T>;

// 制御バイト定数（SwissTable 風の1バイトメタデータ）
// 0x00..=0x7F : 使用中スロット（ハッシュ上位7ビット h2 を格納し、キー比較前に高速フィルタリング）
// 0x80        : 未使用スロット（探索の終端）
// 0xFE        : 削除済みトゥームストーン（探索は継続し、挿入時に再利用可能）
const CTRL_EMPTY: u8 = 0x80;
const CTRL_DELETED: u8 = 0xFE;

#[inline]
fn h2(hash: u64) -> u8 {
    ((hash >> 57) as u8) & 0x7F
}

#[inline]
fn max_load(cap: usize) -> usize {
    // 負荷率 7/8（87.5%）上限。常に最低1つの CTRL_EMPTY が残ることを保証する
    cap - (cap / 8)
}

#[inline]
fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

static SEED_COUNTER: AtomicU64 = AtomicU64::new(0x243F_6A88_85A3_08D3);

/// インスタンスごとに異なる128ビット乱数鍵を生成するシード管理構造体（HashDoS 対策）
#[derive(Clone)]
struct RandomState {
    k0: u64,
    k1: u64,
}

impl RandomState {
    fn new() -> Self {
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
    fn hash_one<Q: Hash + ?Sized>(&self, key: &Q) -> u64 {
        let mut hasher = SipHasher13::new_with_keys(self.k0, self.k1);
        key.hash(&mut hasher);
        hasher.finish()
    }
}

/// 高速かつ衝突攻撃に強い SipHash-1-3 ハッシャー実装
struct SipHasher13 {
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
    fn new_with_keys(k0: u64, k1: u64) -> Self {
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
            let needed = 8 - self.ntail;
            if input.len() < needed {
                for &b in input {
                    self.tail |= (b as u64) << (self.ntail * 8);
                    self.ntail += 1;
                }
                return;
            }
            for &b in &input[..needed] {
                self.tail |= (b as u64) << (self.ntail * 8);
                self.ntail += 1;
            }
            self.process_word(self.tail);
            self.tail = 0;
            self.ntail = 0;
            input = &input[needed..];
        }

        let chunks = input.chunks_exact(8);
        let remainder = chunks.remainder();
        for chunk in chunks {
            let word = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            self.process_word(word);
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

#[derive(Clone)]
struct Slot<K, V> {
    hash: u64,
    key: K,
    value: V,
}

/// オープンアドレス法（制御バイト＋三角数プロービング）による高速連想配列
#[derive(Clone)]
pub struct Dictionary<K, V> {
    ctrl: Vec<u8>,
    slots: Vec<Option<Slot<K, V>>>,
    len: usize,
    growth_left: usize,
    hash_builder: RandomState,
}

impl<K, V> Default for Dictionary<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> Dictionary<K, V> {
    /// 空の `Dictionary` を生成します（最初の要素追加までヒープ確保を行いません）。
    pub fn new() -> Self {
        Self {
            ctrl: Vec::new(),
            slots: Vec::new(),
            len: 0,
            growth_left: 0,
            hash_builder: RandomState::new(),
        }
    }

    /// 指定した要素数を再確保なしで格納できる容量で `Dictionary` を生成します。
    pub fn with_capacity(capacity: usize) -> Self {
        if capacity == 0 {
            return Self::new();
        }
        let needed = capacity.saturating_mul(8).div_ceil(7);
        let cap = needed.next_power_of_two().max(8);

        let mut ctrl = Vec::with_capacity(cap);
        ctrl.resize(cap, CTRL_EMPTY);
        let mut slots = Vec::with_capacity(cap);
        slots.resize_with(cap, || None);

        Self {
            ctrl,
            slots,
            len: 0,
            growth_left: max_load(cap),
            hash_builder: RandomState::new(),
        }
    }

    /// 格納されている要素数を返します（.NET の `Count` プロパティ相当）。
    #[inline]
    pub fn count(&self) -> usize {
        self.len
    }

    /// 格納されている要素数を返します（Rust 標準慣習名）。
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// 要素が空かどうかを返します。
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// 現在の内部スロット容量から再確保なしで保持可能な最大要素数を返します。
    #[inline]
    pub fn capacity(&self) -> usize {
        if self.ctrl.is_empty() {
            0
        } else {
            max_load(self.ctrl.len())
        }
    }

    /// 確保済みメモリを維持したまま全要素を削除します。
    pub fn clear(&mut self) {
        if self.ctrl.is_empty() {
            return;
        }
        for slot in &mut self.slots {
            *slot = None;
        }
        self.ctrl.fill(CTRL_EMPTY);
        self.len = 0;
        self.growth_left = max_load(self.ctrl.len());
    }

    /// 条件 `f` が `true` を返す要素だけを残し、それ以外を削除します。
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        for i in 0..self.slots.len() {
            let keep = match &mut self.slots[i] {
                Some(slot) => f(&slot.key, &mut slot.value),
                None => true,
            };
            if !keep {
                self.slots[i] = None;
                self.ctrl[i] = CTRL_DELETED;
                self.len -= 1;
            }
        }
    }

    /// キーと値のペアを巡回するイテレータを返します。
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter {
            inner: self.slots.iter(),
            remaining: self.len,
        }
    }

    /// 値を可変参照で巡回するイテレータを返します。
    pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
        IterMut {
            inner: self.slots.iter_mut(),
            remaining: self.len,
        }
    }

    /// すべてのキーを巡回するイテレータを返します（.NET の `Keys` 相当）。
    pub fn keys(&self) -> Keys<'_, K, V> {
        Keys { inner: self.iter() }
    }

    /// すべての値を巡回するイテレータを返します（.NET の `Values` 相当）。
    pub fn values(&self) -> Values<'_, K, V> {
        Values { inner: self.iter() }
    }

    fn rehash(&mut self, new_cap: usize) {
        let mut new_ctrl = Vec::with_capacity(new_cap);
        new_ctrl.resize(new_cap, CTRL_EMPTY);

        let mut new_slots: Vec<Option<Slot<K, V>>> = Vec::with_capacity(new_cap);
        new_slots.resize_with(new_cap, || None);

        let mask = new_cap - 1;
        let old_slots = core::mem::take(&mut self.slots);

        // 保存済みのハッシュ値を使うため、再ハッシュ時に K::hash の再計算は不要
        for slot_opt in old_slots {
            if let Some(slot) = slot_opt {
                let tag = h2(slot.hash);
                let mut idx = (slot.hash as usize) & mask;
                for step in 1..=new_cap {
                    if new_ctrl[idx] == CTRL_EMPTY {
                        new_ctrl[idx] = tag;
                        new_slots[idx] = Some(slot);
                        break;
                    }
                    idx = idx.wrapping_add(step) & mask;
                }
            }
        }

        self.ctrl = new_ctrl;
        self.slots = new_slots;
        self.growth_left = max_load(new_cap) - self.len;
    }

    fn ensure_capacity_for_insert(&mut self) {
        if self.ctrl.is_empty() {
            self.rehash(8);
        } else if self.growth_left == 0 {
            let cap = self.ctrl.len();
            // トゥームストーンが多いだけなら同じ容量で掃除し、本当に満杯なら2倍に拡張する
            let next_cap = if self.len * 2 < max_load(cap) {
                cap
            } else {
                cap * 2
            };
            self.rehash(next_cap);
        }
    }
}

impl<K, V> Dictionary<K, V>
where
    K: Eq + Hash,
{
    fn find_slot_index<Q>(&self, hash: u64, key: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let cap = self.ctrl.len();
        if cap == 0 {
            return None;
        }
        let mask = cap - 1;
        let tag = h2(hash);
        let mut idx = (hash as usize) & mask;

        for step in 1..=cap {
            let c = self.ctrl[idx];
            if c == tag {
                if let Some(slot) = &self.slots[idx]
                    && slot.hash == hash
                    && slot.key.borrow() == key
                {
                    return Some(idx);
                }
            } else if c == CTRL_EMPTY {
                return None;
            }
            idx = idx.wrapping_add(step) & mask;
        }
        None
    }

    /// キーと値を挿入または上書きします。既にキーが存在していた場合は古い値を返します。
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.ensure_capacity_for_insert();
        let hash = self.hash_builder.hash_one(&key);
        let tag = h2(hash);
        let cap = self.ctrl.len();
        let mask = cap - 1;

        let mut idx = (hash as usize) & mask;
        let mut first_deleted: Option<usize> = None;

        for step in 1..=cap {
            let c = self.ctrl[idx];
            if c == tag {
                if let Some(slot) = &mut self.slots[idx]
                    && slot.hash == hash
                    && slot.key == key
                {
                    let old = core::mem::replace(&mut slot.value, value);
                    return Some(old);
                }
            } else if c == CTRL_DELETED {
                if first_deleted.is_none() {
                    first_deleted = Some(idx);
                }
            } else if c == CTRL_EMPTY {
                let target = match first_deleted {
                    Some(del_idx) => del_idx,
                    None => {
                        self.growth_left -= 1;
                        idx
                    }
                };
                self.ctrl[target] = tag;
                self.slots[target] = Some(Slot { hash, key, value });
                self.len += 1;
                return None;
            }
            idx = idx.wrapping_add(step) & mask;
        }

        if let Some(del_idx) = first_deleted {
            self.ctrl[del_idx] = tag;
            self.slots[del_idx] = Some(Slot { hash, key, value });
            self.len += 1;
        }
        None
    }

    /// キーが未登録の場合のみ追加して `true` を返し、既に存在する場合は上書きせず `false` を返します（.NET の `TryAdd` 相当）。
    pub fn try_add(&mut self, key: K, value: V) -> bool {
        self.ensure_capacity_for_insert();
        let hash = self.hash_builder.hash_one(&key);
        let tag = h2(hash);
        let cap = self.ctrl.len();
        let mask = cap - 1;

        let mut idx = (hash as usize) & mask;
        let mut first_deleted: Option<usize> = None;

        for step in 1..=cap {
            let c = self.ctrl[idx];
            if c == tag {
                if let Some(slot) = &self.slots[idx]
                    && slot.hash == hash
                    && slot.key == key
                {
                    return false;
                }
            } else if c == CTRL_DELETED {
                if first_deleted.is_none() {
                    first_deleted = Some(idx);
                }
            } else if c == CTRL_EMPTY {
                let target = match first_deleted {
                    Some(del_idx) => del_idx,
                    None => {
                        self.growth_left -= 1;
                        idx
                    }
                };
                self.ctrl[target] = tag;
                self.slots[target] = Some(Slot { hash, key, value });
                self.len += 1;
                return true;
            }
            idx = idx.wrapping_add(step) & mask;
        }
        false
    }

    /// キーが存在すればその可変参照を返し、存在しなければ `value_factory` で初期値を生成・登録して返します。
    pub fn get_or_add<F>(&mut self, key: K, value_factory: F) -> &mut V
    where
        F: FnOnce() -> V,
    {
        self.ensure_capacity_for_insert();
        let hash = self.hash_builder.hash_one(&key);
        if let Some(existing_idx) = self.find_slot_index(hash, &key) {
            return &mut self.slots[existing_idx]
                .as_mut()
                .expect("occupied slot must exist")
                .value;
        }

        let tag = h2(hash);
        let cap = self.ctrl.len();
        let mask = cap - 1;
        let mut idx = (hash as usize) & mask;

        for step in 1..=cap {
            let c = self.ctrl[idx];
            if c == CTRL_DELETED || c == CTRL_EMPTY {
                if c == CTRL_EMPTY {
                    self.growth_left -= 1;
                }
                self.ctrl[idx] = tag;
                self.slots[idx] = Some(Slot {
                    hash,
                    key,
                    value: value_factory(),
                });
                self.len += 1;
                return &mut self.slots[idx]
                    .as_mut()
                    .expect("inserted slot must exist")
                    .value;
            }
            idx = idx.wrapping_add(step) & mask;
        }
        unreachable!()
    }

    /// 指定したキーに対応する値の参照を取得します（`String` キーに対して `&str` で検索可能）。
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = self.hash_builder.hash_one(key);
        let idx = self.find_slot_index(hash, key)?;
        self.slots[idx].as_ref().map(|s| &s.value)
    }

    /// 指定したキーに対応する値の可変参照を取得します。
    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = self.hash_builder.hash_one(key);
        let idx = self.find_slot_index(hash, key)?;
        self.slots[idx].as_mut().map(|s| &mut s.value)
    }

    /// 指定したキーが含まれているかを判定します（.NET の `ContainsKey` 相当）。
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.get(key).is_some()
    }

    /// 指定したキーを削除し、存在していた値を返します。
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = self.hash_builder.hash_one(key);
        let idx = self.find_slot_index(hash, key)?;
        self.ctrl[idx] = CTRL_DELETED;
        self.len -= 1;
        self.slots[idx].take().map(|s| s.value)
    }
}

impl<K, Q, V> Index<&Q> for Dictionary<K, V>
where
    K: Eq + Hash + Borrow<Q>,
    Q: Eq + Hash + ?Sized,
{
    type Output = V;

    fn index(&self, key: &Q) -> &Self::Output {
        self.get(key)
            .expect("指定されたキーが Dictionary 内に存在しません")
    }
}

impl<K, V> PartialEq for Dictionary<K, V>
where
    K: Eq + Hash,
    V: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len {
            return false;
        }
        self.iter()
            .all(|(k, v)| other.get(k).is_some_and(|ov| v == ov))
    }
}

impl<K, V> Eq for Dictionary<K, V>
where
    K: Eq + Hash,
    V: Eq,
{
}

impl<K, V> fmt::Debug for Dictionary<K, V>
where
    K: fmt::Debug,
    V: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<K, V> FromIterator<(K, V)> for Dictionary<K, V>
where
    K: Eq + Hash,
{
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let iter = iter.into_iter();
        let (lower, _) = iter.size_hint();
        let mut dict = Self::with_capacity(lower);
        for (k, v) in iter {
            dict.insert(k, v);
        }
        dict
    }
}

impl<K, V> Extend<(K, V)> for Dictionary<K, V>
where
    K: Eq + Hash,
{
    fn extend<I: IntoIterator<Item = (K, V)>>(&mut self, iter: I) {
        for (k, v) in iter {
            self.insert(k, v);
        }
    }
}

pub struct Iter<'a, K, V> {
    inner: core::slice::Iter<'a, Option<Slot<K, V>>>,
    remaining: usize,
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        for slot_opt in self.inner.by_ref() {
            if let Some(slot) = slot_opt {
                self.remaining -= 1;
                return Some((&slot.key, &slot.value));
            }
        }
        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<K, V> ExactSizeIterator for Iter<'_, K, V> {}

pub struct IterMut<'a, K, V> {
    inner: core::slice::IterMut<'a, Option<Slot<K, V>>>,
    remaining: usize,
}

impl<'a, K, V> Iterator for IterMut<'a, K, V> {
    type Item = (&'a K, &'a mut V);

    fn next(&mut self) -> Option<Self::Item> {
        for slot_opt in self.inner.by_ref() {
            if let Some(slot) = slot_opt {
                self.remaining -= 1;
                return Some((&slot.key, &mut slot.value));
            }
        }
        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<K, V> ExactSizeIterator for IterMut<'_, K, V> {}

pub struct IntoIter<K, V> {
    inner: alloc::vec::IntoIter<Option<Slot<K, V>>>,
    remaining: usize,
}

impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);

    fn next(&mut self) -> Option<Self::Item> {
        for slot_opt in self.inner.by_ref() {
            if let Some(slot) = slot_opt {
                self.remaining -= 1;
                return Some((slot.key, slot.value));
            }
        }
        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<K, V> ExactSizeIterator for IntoIter<K, V> {}

pub struct Keys<'a, K, V> {
    inner: Iter<'a, K, V>,
}

impl<'a, K, V> Iterator for Keys<'a, K, V> {
    type Item = &'a K;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(k, _)| k)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<K, V> ExactSizeIterator for Keys<'_, K, V> {}

pub struct Values<'a, K, V> {
    inner: Iter<'a, K, V>,
}

impl<'a, K, V> Iterator for Values<'a, K, V> {
    type Item = &'a V;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(_, v)| v)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<K, V> ExactSizeIterator for Values<'_, K, V> {}

impl<'a, K, V> IntoIterator for &'a Dictionary<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Iter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, K, V> IntoIterator for &'a mut Dictionary<K, V> {
    type Item = (&'a K, &'a mut V);
    type IntoIter = IterMut<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

impl<K, V> IntoIterator for Dictionary<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;

    fn into_iter(self) -> Self::IntoIter {
        IntoIter {
            inner: self.slots.into_iter(),
            remaining: self.len,
        }
    }
}

/// 重複のない要素集合を高速に管理するハッシュセット（.NET の `HashSet<T>` 相当）
#[derive(Clone)]
pub struct HashSet<T> {
    map: Dictionary<T, ()>,
}

impl<T> Default for HashSet<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> HashSet<T> {
    /// 空の `HashSet` を生成します。
    pub fn new() -> Self {
        Self {
            map: Dictionary::new(),
        }
    }

    /// 指定した要素数を再確保なしで格納できる容量で `HashSet` を生成します。
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            map: Dictionary::with_capacity(capacity),
        }
    }

    /// 格納されている要素数を返します（.NET の `Count` 相当）。
    #[inline]
    pub fn count(&self) -> usize {
        self.map.count()
    }

    /// 格納されている要素数を返します。
    #[inline]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// 要素が空かどうかを返します。
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// 現在確保されている容量を返します。
    #[inline]
    pub fn capacity(&self) -> usize {
        self.map.capacity()
    }

    /// 全要素を削除します。
    pub fn clear(&mut self) {
        self.map.clear();
    }

    /// 条件 `f` が `true` を返す要素だけを残します。
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&T) -> bool,
    {
        self.map.retain(|k, _| f(k));
    }

    /// 全要素を巡回するイテレータを返します。
    pub fn iter(&self) -> SetIter<'_, T> {
        SetIter {
            inner: self.map.keys(),
        }
    }
}

impl<T> HashSet<T>
where
    T: Eq + Hash,
{
    /// 要素を追加します。新規追加された場合は `true`、既に存在していた場合は `false` を返します。
    pub fn insert(&mut self, value: T) -> bool {
        self.map.try_add(value, ())
    }

    /// 要素を追加します（.NET の `HashSet<T>.Add` エイリアス）。
    #[inline]
    pub fn add(&mut self, value: T) -> bool {
        self.insert(value)
    }

    /// 指定した値が含まれているかを判定します（`String` 要素に対して `&str` で検索可能）。
    pub fn contains<Q>(&self, value: &Q) -> bool
    where
        T: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.contains_key(value)
    }

    /// 指定した値を削除し、削除された場合は `true` を返します。
    pub fn remove<Q>(&mut self, value: &Q) -> bool
    where
        T: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.remove(value).is_some()
    }

    /// このセットが `other` の部分集合かどうかを判定します（.NET の `IsSubsetOf` 相当）。
    pub fn is_subset(&self, other: &Self) -> bool {
        if self.len() > other.len() {
            return false;
        }
        self.iter().all(|item| other.contains(item))
    }

    /// このセットが `other` の上位集合かどうかを判定します（.NET の `IsSupersetOf` 相当）。
    pub fn is_superset(&self, other: &Self) -> bool {
        other.is_subset(self)
    }

    /// `other` と共通する要素が1つ以上あるかを判定します（.NET の `Overlaps` 相当）。
    pub fn overlaps(&self, other: &Self) -> bool {
        let (smaller, larger) = if self.len() <= other.len() {
            (self, other)
        } else {
            (other, self)
        };
        smaller.iter().any(|item| larger.contains(item))
    }

    /// 和集合：渡された要素群をすべて自身に追加します（.NET の `UnionWith` 相当）。
    pub fn union_with<I>(&mut self, other: I)
    where
        I: IntoIterator<Item = T>,
    {
        for item in other {
            self.insert(item);
        }
    }

    /// 積集合：`other` にも含まれる要素だけを残します（.NET の `IntersectWith` 相当）。
    pub fn intersect_with(&mut self, other: &Self) {
        self.retain(|item| other.contains(item));
    }

    /// 差集合：`other` に含まれる要素を自身から取り除きます（.NET の `ExceptWith` 相当）。
    pub fn except_with(&mut self, other: &Self) {
        self.retain(|item| !other.contains(item));
    }
}

impl<T> PartialEq for HashSet<T>
where
    T: Eq + Hash,
{
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.is_subset(other)
    }
}

impl<T> Eq for HashSet<T> where T: Eq + Hash {}

impl<T> fmt::Debug for HashSet<T>
where
    T: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl<T> FromIterator<T> for HashSet<T>
where
    T: Eq + Hash,
{
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let iter = iter.into_iter();
        let (lower, _) = iter.size_hint();
        let mut set = Self::with_capacity(lower);
        for item in iter {
            set.insert(item);
        }
        set
    }
}

impl<T> Extend<T> for HashSet<T>
where
    T: Eq + Hash,
{
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        for item in iter {
            self.insert(item);
        }
    }
}

pub struct SetIter<'a, T> {
    inner: Keys<'a, T, ()>,
}

impl<'a, T> Iterator for SetIter<'a, T> {
    type Item = &'a T;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<T> ExactSizeIterator for SetIter<'_, T> {}

pub struct SetIntoIter<T> {
    inner: IntoIter<T, ()>,
}

impl<T> Iterator for SetIntoIter<T> {
    type Item = T;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(k, _)| k)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<T> ExactSizeIterator for SetIntoIter<T> {}

impl<'a, T> IntoIterator for &'a HashSet<T> {
    type Item = &'a T;
    type IntoIter = SetIter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<T> IntoIterator for HashSet<T> {
    type Item = T;
    type IntoIter = SetIntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        SetIntoIter {
            inner: self.map.into_iter(),
        }
    }
}
