use alloc::boxed::Box;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::fmt;
use core::hash::Hash;
use core::iter::FromIterator;

use super::hash::{CTRL_DELETED, CTRL_EMPTY, RandomState, h2, max_load};

#[inline]
fn needed_table_cap(count: usize) -> Option<usize> {
    let needed = count.saturating_mul(8).div_ceil(7);
    needed.checked_next_power_of_two().map(|c| c.max(8))
}

fn alloc_table(cap: usize) -> (Vec<u8>, Vec<Option<IndexSlot>>) {
    let mut ctrl = Vec::with_capacity(cap);
    ctrl.resize(cap, CTRL_EMPTY);
    let mut slots = Vec::with_capacity(cap);
    slots.resize_with(cap, || None);
    (ctrl, slots)
}

fn place_empty_slot(ctrl: &mut [u8], slots: &mut [Option<IndexSlot>], slot: IndexSlot) {
    let cap = ctrl.len();
    if cap == 0 {
        return;
    }
    let mask = cap - 1;
    let tag = h2(slot.hash);
    let mut idx = (slot.hash as usize) & mask;
    for step in 1..=cap {
        if let (Some(ctrl_ref), Some(slot_ref)) = (ctrl.get_mut(idx), slots.get_mut(idx))
            && *ctrl_ref == CTRL_EMPTY
        {
            *ctrl_ref = tag;
            *slot_ref = Some(slot);
            return;
        }
        idx = idx.wrapping_add(step) & mask;
    }
}

#[derive(Clone, Copy)]
struct IndexSlot {
    hash: u64,
    entry_idx: usize,
}

/// 挿入順序を保持しつつ、O(1) キー検索と O(1) インデックス参照を両立する辞書（.NET `OrderedDictionary<TKey, TValue>` 相当）。
///
/// `rules.md` §3-4（パニック要因排除）に従い `core::ops::Index` は実装せず、`try_get` / `get_or` / `get_at` を使用します。
#[derive(Clone)]
pub struct OrderedDictionary<K, V> {
    entries: Vec<Option<(K, V)>>,
    ctrl: Vec<u8>,
    slots: Vec<Option<IndexSlot>>,
    overflow: Option<Box<V>>,
    growth_left: usize,
    hash_builder: RandomState,
}

impl<K, V> Default for OrderedDictionary<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> OrderedDictionary<K, V> {
    /// 空の `OrderedDictionary` を生成します（最初の要素追加までヒープ確保を行いません）。
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            ctrl: Vec::new(),
            slots: Vec::new(),
            overflow: None,
            growth_left: 0,
            hash_builder: RandomState::new(),
        }
    }

    /// 指定した要素数を再確保なしで格納できる容量で `OrderedDictionary` を生成します。
    pub fn with_capacity(capacity: usize) -> Self {
        if capacity == 0 {
            return Self::new();
        }
        let cap = needed_table_cap(capacity).unwrap_or(1usize << (usize::BITS - 1));
        let (ctrl, slots) = alloc_table(cap);

        Self {
            entries: Vec::with_capacity(capacity),
            ctrl,
            slots,
            overflow: None,
            growth_left: max_load(cap),
            hash_builder: RandomState::new(),
        }
    }

    /// 格納されている要素数を返します（.NET の `Count` プロパティ相当）。
    #[inline]
    pub fn count(&self) -> usize {
        self.entries.len()
    }

    /// 格納されている要素数を返します。
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 要素が空かどうかを返します。
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 現在の内部容量から再確保なしで保持可能な要素数の目安を返します。
    #[inline]
    pub fn capacity(&self) -> usize {
        if self.ctrl.is_empty() {
            0
        } else {
            max_load(self.ctrl.len()).min(self.entries.capacity())
        }
    }

    /// 確保済みバッファを維持したまま全要素を削除します。
    pub fn clear(&mut self) {
        self.entries.clear();
        self.overflow = None;
        if self.ctrl.is_empty() {
            self.growth_left = 0;
            return;
        }
        self.slots.fill(None);
        self.ctrl.fill(CTRL_EMPTY);
        self.growth_left = max_load(self.ctrl.len());
    }

    /// 指定インデックス位置のキーと値の参照を返します（範囲外は `None`）。
    pub fn get_at(&self, index: usize) -> Option<(&K, &V)> {
        self.entries
            .get(index)
            .and_then(Option::as_ref)
            .map(|(k, v)| (k, v))
    }

    /// 指定インデックス位置のキー参照と値の可変参照を返します（範囲外は `None`）。
    pub fn get_at_mut(&mut self, index: usize) -> Option<(&K, &mut V)> {
        self.entries
            .get_mut(index)
            .and_then(Option::as_mut)
            .map(|(k, v)| (&*k, v))
    }

    /// 挿入順序どおりにキーと値のペアを巡回するイテレータを返します。
    pub fn iter(&self) -> OrderedIter<'_, K, V> {
        OrderedIter {
            inner: self.entries.iter(),
            remaining: self.entries.len(),
        }
    }

    /// 挿入順序どおりに値の可変参照を巡回するイテレータを返します。
    pub fn iter_mut(&mut self) -> OrderedIterMut<'_, K, V> {
        let len = self.entries.len();
        OrderedIterMut {
            inner: self.entries.iter_mut(),
            remaining: len,
        }
    }

    /// 挿入順序どおりにすべてのキーを巡回するイテレータを返します。
    pub fn keys(&self) -> OrderedKeys<'_, K, V> {
        OrderedKeys { inner: self.iter() }
    }

    /// 挿入順序どおりにすべての値を巡回するイテレータを返します。
    pub fn values(&self) -> OrderedValues<'_, K, V> {
        OrderedValues { inner: self.iter() }
    }

    fn rehash(&mut self, new_cap: usize) {
        let new_cap = new_cap
            .checked_next_power_of_two()
            .unwrap_or(self.ctrl.len().max(8))
            .max(8);
        let (mut new_ctrl, mut new_slots) = alloc_table(new_cap);
        let old_slots = core::mem::take(&mut self.slots);

        for slot in old_slots.into_iter().flatten() {
            place_empty_slot(&mut new_ctrl, &mut new_slots, slot);
        }

        self.ctrl = new_ctrl;
        self.slots = new_slots;
        self.growth_left = max_load(new_cap).saturating_sub(self.entries.len());
    }

    fn ensure_capacity_for_insert(&mut self) {
        if self.ctrl.is_empty() {
            self.rehash(8);
        } else if self.growth_left == 0 {
            let cap = self.ctrl.len();
            let next_cap = if self.entries.len().saturating_mul(2) < max_load(cap) {
                cap
            } else {
                cap.saturating_mul(2)
            };
            self.rehash(next_cap);
        }
    }

    fn insert_index_slot(&mut self, hash: u64, entry_idx: usize) {
        let cap = self.ctrl.len();
        if cap == 0 {
            return;
        }
        let mask = cap - 1;
        let tag = h2(hash);
        let mut idx = (hash as usize) & mask;
        let mut first_deleted: Option<usize> = None;

        for step in 1..=cap {
            let Some(&c) = self.ctrl.get(idx) else {
                break;
            };
            if c == CTRL_DELETED {
                if first_deleted.is_none() {
                    first_deleted = Some(idx);
                }
            } else if c == CTRL_EMPTY {
                let target = match first_deleted {
                    Some(del_idx) => del_idx,
                    None => {
                        self.growth_left = self.growth_left.saturating_sub(1);
                        idx
                    }
                };
                if let (Some(ctrl_ref), Some(slot_ref)) =
                    (self.ctrl.get_mut(target), self.slots.get_mut(target))
                {
                    *ctrl_ref = tag;
                    *slot_ref = Some(IndexSlot { hash, entry_idx });
                }
                return;
            }
            idx = idx.wrapping_add(step) & mask;
        }

        if let Some(del_idx) = first_deleted
            && let (Some(ctrl_ref), Some(slot_ref)) =
                (self.ctrl.get_mut(del_idx), self.slots.get_mut(del_idx))
        {
            *ctrl_ref = tag;
            *slot_ref = Some(IndexSlot { hash, entry_idx });
        }
    }

    fn probe_bucket<F>(&self, hash: u64, mut pred: F) -> Option<(usize, usize)>
    where
        F: FnMut(usize) -> bool,
    {
        let cap = self.ctrl.len();
        if cap == 0 {
            return None;
        }
        let mask = cap - 1;
        let tag = h2(hash);
        let mut idx = (hash as usize) & mask;

        for step in 1..=cap {
            let Some(&c) = self.ctrl.get(idx) else {
                return None;
            };
            if c == tag {
                if let Some(Some(slot)) = self.slots.get(idx)
                    && slot.hash == hash
                    && pred(slot.entry_idx)
                {
                    return Some((idx, slot.entry_idx));
                }
            } else if c == CTRL_EMPTY {
                return None;
            }
            idx = idx.wrapping_add(step) & mask;
        }
        None
    }

    #[inline]
    fn clear_bucket(&mut self, bucket_idx: usize) {
        if let (Some(ctrl_ref), Some(slot_ref)) = (
            self.ctrl.get_mut(bucket_idx),
            self.slots.get_mut(bucket_idx),
        ) {
            *ctrl_ref = CTRL_DELETED;
            *slot_ref = None;
        }
    }

    fn remove_entry_at_index(&mut self, index: usize) -> Option<(K, V)> {
        if index >= self.entries.len() {
            return None;
        }
        let removed = self.entries.remove(index);
        for slot in self.slots.iter_mut().flatten() {
            if slot.entry_idx > index {
                slot.entry_idx = slot.entry_idx.saturating_sub(1);
            }
        }
        removed
    }
}

impl<K: Eq + Hash, V> OrderedDictionary<K, V> {
    fn find_bucket<Q>(&self, hash: u64, key: &Q) -> Option<(usize, usize)>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        self.probe_bucket(hash, |entry_idx| {
            matches!(
                self.entries.get(entry_idx),
                Some(Some((k, _))) if k.borrow() == key
            )
        })
    }

    fn push_entry_and_index(&mut self, hash: u64, entry: Option<(K, V)>) -> usize {
        self.ensure_capacity_for_insert();
        let entry_idx = self.entries.len();
        self.entries.push(entry);
        self.insert_index_slot(hash, entry_idx);
        entry_idx
    }

    fn rebuild_index(&mut self) {
        if self.entries.is_empty() {
            if !self.ctrl.is_empty() {
                self.slots.fill(None);
                self.ctrl.fill(CTRL_EMPTY);
                self.growth_left = max_load(self.ctrl.len());
            }
            return;
        }

        let target_cap = needed_table_cap(self.entries.len()).unwrap_or(self.ctrl.len().max(8));
        let cap = target_cap.max(self.ctrl.len()).max(8);
        let (mut new_ctrl, mut new_slots) = alloc_table(cap);

        for (entry_idx, entry_opt) in self.entries.iter().enumerate() {
            if let Some((key, _)) = entry_opt {
                let hash = self.hash_builder.hash_one(key);
                place_empty_slot(&mut new_ctrl, &mut new_slots, IndexSlot { hash, entry_idx });
            }
        }

        self.ctrl = new_ctrl;
        self.slots = new_slots;
        self.growth_left = max_load(cap).saturating_sub(self.entries.len());
    }

    /// 追加の `additional` 要素を再確保なしで格納できるよう容量を事前確保します。
    pub fn reserve(&mut self, additional: usize) {
        if additional == 0 {
            return;
        }
        self.entries.reserve(additional);
        let target = self.entries.len().saturating_add(additional);
        let Some(next_cap) = needed_table_cap(target) else {
            return;
        };
        if next_cap > self.ctrl.len() || additional > self.growth_left {
            self.rehash(next_cap.max(self.ctrl.len()));
        }
    }

    /// 現在の要素数に合わせて内部バッファを最小容量へ縮小します。
    pub fn shrink_to_fit(&mut self) {
        self.entries.shrink_to_fit();
        if self.entries.is_empty() {
            self.ctrl = Vec::new();
            self.slots = Vec::new();
            self.overflow = None;
            self.growth_left = 0;
            return;
        }
        let Some(min_cap) = needed_table_cap(self.entries.len()) else {
            return;
        };
        if min_cap < self.ctrl.len() {
            self.rehash(min_cap);
        }
    }

    /// 挿入順序を維持したまま、条件 `f` が `true` を返す要素だけを残します。
    pub fn retain<F: FnMut(&K, &mut V) -> bool>(&mut self, mut f: F) {
        let before_len = self.entries.len();
        self.entries.retain_mut(|entry_opt| match entry_opt {
            Some((k, v)) => f(k, v),
            None => false,
        });
        if self.entries.len() != before_len {
            self.rebuild_index();
        }
    }

    /// 既存キーがある場合は挿入順序を維持したまま値を上書きし、古い値を返します。
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        let hash = self.hash_builder.hash_one(&key);
        if let Some((_, entry_idx)) = self.find_bucket(hash, &key)
            && let Some(Some((_, existing_val))) = self.entries.get_mut(entry_idx)
        {
            return Some(core::mem::replace(existing_val, value));
        }
        self.push_entry_and_index(hash, Some((key, value)));
        None
    }

    /// キーが未登録の場合のみ末尾へ追加して `true` を返し、既存時は上書きせず `false` を返します。
    pub fn try_add(&mut self, key: K, value: V) -> bool {
        let hash = self.hash_builder.hash_one(&key);
        if self.find_bucket(hash, &key).is_some() {
            return false;
        }
        self.push_entry_and_index(hash, Some((key, value)));
        true
    }

    /// キーが存在すればその可変参照を返し、存在しなければ末尾へ追加して可変参照を返します。
    pub fn get_or_add<F: FnOnce() -> V>(&mut self, key: K, value_factory: F) -> &mut V {
        let hash = self.hash_builder.hash_one(&key);
        let idx = match self.find_bucket(hash, &key) {
            Some((_, existing_idx)) => existing_idx,
            None => self.push_entry_and_index(hash, None),
        };

        if let Some(entry_opt) = self.entries.get_mut(idx) {
            return match entry_opt {
                Some((_, v)) => v,
                None => &mut entry_opt.insert((key, value_factory())).1,
            };
        }

        self.overflow.insert(Box::new(value_factory()))
    }

    /// 指定したキーに対応する値の参照を取得します（`String` キーに対して `&str` で検索可能）。
    pub fn get<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        self.get_full(key).map(|(_, _, v)| v)
    }

    /// 指定したキーに対応する値の参照を `IoResult` で取得します（不在時は `IoErrorKind::NotFound`）。
    pub fn try_get<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> crate::io::IoResult<&V>
    where
        K: Borrow<Q>,
    {
        self.get(key).ok_or_else(|| {
            crate::io::IoError::new(
                crate::io::IoErrorKind::NotFound,
                "指定されたキーが OrderedDictionary 内に存在しません",
            )
        })
    }

    /// 指定したキーが存在すればその参照を、存在しなければ `default` を返します。
    pub fn get_or<'a, Q: Hash + Eq + ?Sized>(&'a self, key: &Q, default: &'a V) -> &'a V
    where
        K: Borrow<Q>,
    {
        self.get(key).unwrap_or(default)
    }

    /// 指定したキーに対応する値の可変参照を取得します。
    pub fn get_mut<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        let hash = self.hash_builder.hash_one(key);
        let (_, entry_idx) = self.find_bucket(hash, key)?;
        self.entries
            .get_mut(entry_idx)
            .and_then(Option::as_mut)
            .map(|(_, v)| v)
    }

    /// 指定したキーに対応する `(インデックス, キー参照, 値参照)` を返します。
    pub fn get_full<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<(usize, &K, &V)>
    where
        K: Borrow<Q>,
    {
        let hash = self.hash_builder.hash_one(key);
        let (_, entry_idx) = self.find_bucket(hash, key)?;
        self.entries
            .get(entry_idx)
            .and_then(Option::as_ref)
            .map(|(k, v)| (entry_idx, k, v))
    }

    /// 指定したキーの現在インデックスを返します。
    pub fn index_of<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
    {
        let hash = self.hash_builder.hash_one(key);
        self.find_bucket(hash, key).map(|(_, entry_idx)| entry_idx)
    }

    /// 指定したキーが含まれているかを判定します。
    pub fn contains_key<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.get(key).is_some()
    }

    /// 指定位置へ挿入します（既存キーが同じ位置にあれば置換し、別位置にある場合は `AlreadyExists` エラーを返します）。
    pub fn try_insert_at(
        &mut self,
        index: usize,
        key: K,
        value: V,
    ) -> crate::io::IoResult<Option<V>> {
        if index > self.entries.len() {
            return Err(crate::io::IoError::new(
                crate::io::IoErrorKind::InvalidInput,
                "OrderedDictionary の挿入インデックスが範囲外です",
            ));
        }

        let hash = self.hash_builder.hash_one(&key);
        if let Some((_, existing_idx)) = self.find_bucket(hash, &key) {
            if existing_idx == index {
                if let Some(Some((_, existing_val))) = self.entries.get_mut(index) {
                    return Ok(Some(core::mem::replace(existing_val, value)));
                }
            }
            return Err(crate::io::IoError::new(
                crate::io::IoErrorKind::AlreadyExists,
                "指定されたキーは OrderedDictionary 内の別の位置に既に存在します",
            ));
        }

        self.ensure_capacity_for_insert();
        for slot in self.slots.iter_mut().flatten() {
            if slot.entry_idx >= index {
                slot.entry_idx = slot.entry_idx.saturating_add(1);
            }
        }
        if index == self.entries.len() {
            self.entries.push(Some((key, value)));
        } else {
            self.entries.insert(index, Some((key, value)));
        }
        self.insert_index_slot(hash, index);
        Ok(None)
    }

    /// 挿入順序を維持して削除します（後続要素を左詰めし索引を更新）。
    pub fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = self.hash_builder.hash_one(key);
        let (bucket_idx, entry_idx) = self.find_bucket(hash, key)?;
        self.clear_bucket(bucket_idx);
        self.remove_entry_at_index(entry_idx).map(|(_, v)| v)
    }

    /// 末尾要素とスワップして O(1) で削除します（後続の順序は維持されません）。
    pub fn swap_remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = self.hash_builder.hash_one(key);
        let (bucket_idx, entry_idx) = self.find_bucket(hash, key)?;
        self.clear_bucket(bucket_idx);
        let len = self.entries.len();
        if entry_idx >= len {
            return None;
        }
        let last_idx = len - 1;
        if entry_idx == last_idx {
            return self.entries.pop().flatten().map(|(_, v)| v);
        }

        let removed = self.entries.swap_remove(entry_idx);
        if let Some(Some((moved_key, _))) = self.entries.get(entry_idx) {
            let moved_hash = self.hash_builder.hash_one(moved_key);
            if let Some((moved_bucket, _)) = self.probe_bucket(moved_hash, |idx| idx == last_idx)
                && let Some(Some(slot)) = self.slots.get_mut(moved_bucket)
            {
                slot.entry_idx = entry_idx;
            }
        }
        removed.map(|(_, v)| v)
    }

    /// 指定インデックスの要素を挿入順序を維持したまま削除して返します。
    pub fn remove_at(&mut self, index: usize) -> Option<(K, V)> {
        let Some(Some((key, _))) = self.entries.get(index) else {
            return None;
        };
        let hash = self.hash_builder.hash_one(key);
        if let Some((bucket_idx, _)) = self.probe_bucket(hash, |idx| idx == index) {
            self.clear_bucket(bucket_idx);
        }
        self.remove_entry_at_index(index)
    }
}

impl<K: Eq + Hash, V: PartialEq> PartialEq for OrderedDictionary<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len()
            && self
                .iter()
                .zip(other.iter())
                .all(|((lk, lv), (rk, rv))| lk == rk && lv == rv)
    }
}

impl<K: Eq + Hash, V: Eq> Eq for OrderedDictionary<K, V> {}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for OrderedDictionary<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<K: Eq + Hash, V> FromIterator<(K, V)> for OrderedDictionary<K, V> {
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

impl<K: Eq + Hash, V> Extend<(K, V)> for OrderedDictionary<K, V> {
    fn extend<I: IntoIterator<Item = (K, V)>>(&mut self, iter: I) {
        let iter = iter.into_iter();
        let (lower, _) = iter.size_hint();
        self.reserve(lower);
        for (k, v) in iter {
            self.insert(k, v);
        }
    }
}

/// `OrderedDictionary::iter` が返すイテレータ
pub struct OrderedIter<'a, K, V> {
    inner: core::slice::Iter<'a, Option<(K, V)>>,
    remaining: usize,
}

impl<'a, K, V> Iterator for OrderedIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        let (k, v) = self.inner.find_map(|e| e.as_ref())?;
        self.remaining = self.remaining.saturating_sub(1);
        Some((k, v))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<K, V> ExactSizeIterator for OrderedIter<'_, K, V> {}

/// `OrderedDictionary::iter_mut` が返すイテレータ
pub struct OrderedIterMut<'a, K, V> {
    inner: core::slice::IterMut<'a, Option<(K, V)>>,
    remaining: usize,
}

impl<'a, K, V> Iterator for OrderedIterMut<'a, K, V> {
    type Item = (&'a K, &'a mut V);

    fn next(&mut self) -> Option<Self::Item> {
        let (k, v) = self.inner.find_map(|e| e.as_mut())?;
        self.remaining = self.remaining.saturating_sub(1);
        Some((&*k, v))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<K, V> ExactSizeIterator for OrderedIterMut<'_, K, V> {}

/// `OrderedDictionary::into_iter` が返す所有権イテレータ
pub struct OrderedIntoIter<K, V> {
    inner: alloc::vec::IntoIter<Option<(K, V)>>,
    remaining: usize,
}

impl<K, V> Iterator for OrderedIntoIter<K, V> {
    type Item = (K, V);

    fn next(&mut self) -> Option<Self::Item> {
        let pair = self.inner.find_map(|e| e)?;
        self.remaining = self.remaining.saturating_sub(1);
        Some(pair)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<K, V> ExactSizeIterator for OrderedIntoIter<K, V> {}

/// `OrderedDictionary::keys` が返すイテレータ
pub struct OrderedKeys<'a, K, V> {
    inner: OrderedIter<'a, K, V>,
}

impl<'a, K, V> Iterator for OrderedKeys<'a, K, V> {
    type Item = &'a K;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(k, _)| k)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<K, V> ExactSizeIterator for OrderedKeys<'_, K, V> {}

/// `OrderedDictionary::values` が返すイテレータ
pub struct OrderedValues<'a, K, V> {
    inner: OrderedIter<'a, K, V>,
}

impl<'a, K, V> Iterator for OrderedValues<'a, K, V> {
    type Item = &'a V;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(_, v)| v)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<K, V> ExactSizeIterator for OrderedValues<'_, K, V> {}

impl<'a, K, V> IntoIterator for &'a OrderedDictionary<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = OrderedIter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, K, V> IntoIterator for &'a mut OrderedDictionary<K, V> {
    type Item = (&'a K, &'a mut V);
    type IntoIter = OrderedIterMut<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

impl<K, V> IntoIterator for OrderedDictionary<K, V> {
    type Item = (K, V);
    type IntoIter = OrderedIntoIter<K, V>;

    fn into_iter(self) -> Self::IntoIter {
        let remaining = self.entries.len();
        OrderedIntoIter {
            inner: self.entries.into_iter(),
            remaining,
        }
    }
}
