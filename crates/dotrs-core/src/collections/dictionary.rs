use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::fmt;
use core::hash::Hash;
use core::iter::FromIterator;

use super::hash::{CTRL_DELETED, CTRL_EMPTY, RandomState, h2, max_load};

#[derive(Clone)]
pub(super) struct Slot<K, V> {
    pub(super) hash: u64,
    pub(super) key: K,
    pub(super) value: V,
}

#[derive(Clone)]
pub(super) struct RawTable<K, V> {
    pub(super) ctrl: Vec<u8>,
    pub(super) slots: Vec<Option<Slot<K, V>>>,
    pub(super) overflow: Option<Box<Slot<K, V>>>,
    pub(super) len: usize,
    pub(super) growth_left: usize,
    pub(super) hash_builder: RandomState,
}

impl<K, V> RawTable<K, V> {
    pub(super) fn rehash(&mut self, new_cap: usize) {
        let new_cap = new_cap
            .checked_next_power_of_two()
            .unwrap_or(self.ctrl.len().max(8))
            .max(8);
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
                    if let (Some(ctrl_ref), Some(slot_ref)) =
                        (new_ctrl.get_mut(idx), new_slots.get_mut(idx))
                        && *ctrl_ref == CTRL_EMPTY
                    {
                        *ctrl_ref = tag;
                        *slot_ref = Some(slot);
                        break;
                    }
                    idx = idx.wrapping_add(step) & mask;
                }
            }
        }

        self.ctrl = new_ctrl;
        self.slots = new_slots;
        self.growth_left = max_load(new_cap).saturating_sub(self.len);
    }

    pub(super) fn ensure_capacity_for_insert(&mut self) {
        if self.ctrl.is_empty() {
            self.rehash(8);
        } else if self.growth_left == 0 {
            let cap = self.ctrl.len();
            // トゥームストーンが多いだけなら同じ容量で掃除し、本当に満杯なら2倍に拡張する
            let next_cap = if self.len.saturating_mul(2) < max_load(cap) {
                cap
            } else {
                cap.saturating_mul(2)
            };
            self.rehash(next_cap);
        }
    }
}

/// オープンアドレス法（制御バイト＋三角数プロービング）による高速連想配列
#[derive(Clone)]
pub struct Dictionary<K, V> {
    pub(super) table: RawTable<K, V>,
    pub(super) staged_idx: Option<usize>,
    pub(super) staged_map: BTreeMap<u8, Slot<K, V>>,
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
            table: RawTable {
                ctrl: Vec::new(),
                slots: Vec::new(),
                overflow: None,
                len: 0,
                growth_left: 0,
                hash_builder: RandomState::new(),
            },
            staged_idx: None,
            staged_map: BTreeMap::new(),
        }
    }

    /// 指定した要素数を再確保なしで格納できる容量で `Dictionary` を生成します。
    pub fn with_capacity(capacity: usize) -> Self {
        if capacity == 0 {
            return Self::new();
        }
        let needed = capacity.saturating_mul(8).div_ceil(7);
        let cap = needed
            .checked_next_power_of_two()
            .unwrap_or(1usize << (usize::BITS - 1))
            .max(8);

        let mut ctrl = Vec::with_capacity(cap);
        ctrl.resize(cap, CTRL_EMPTY);
        let mut slots = Vec::with_capacity(cap);
        slots.resize_with(cap, || None);

        Self {
            table: RawTable {
                ctrl,
                slots,
                overflow: None,
                len: 0,
                growth_left: max_load(cap),
                hash_builder: RandomState::new(),
            },
            staged_idx: None,
            staged_map: BTreeMap::new(),
        }
    }

    #[inline]
    pub(super) fn flush_staged(&mut self) {
        if let Some(idx) = self.staged_idx.take()
            && let Some(slot) = self.staged_map.remove(&0)
            && let Some(slot_ref) = self.table.slots.get_mut(idx)
        {
            *slot_ref = Some(slot);
        }
    }

    #[inline]
    pub(super) fn slot_at(&self, idx: usize) -> Option<&Slot<K, V>> {
        match self.table.slots.get(idx) {
            Some(Some(slot)) => Some(slot),
            Some(None) if self.staged_idx == Some(idx) => self.staged_map.get(&0),
            _ => None,
        }
    }

    /// 格納されている要素数を返します（.NET の `Count` プロパティ相当）。
    #[inline]
    pub fn count(&self) -> usize {
        self.table.len
    }

    /// 格納されている要素数を返します（Rust 標準慣習名）。
    #[inline]
    pub fn len(&self) -> usize {
        self.table.len
    }

    /// 要素が空かどうかを返します。
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.table.len == 0
    }

    /// 現在の内部スロット容量から再確保なしで保持可能な最大要素数を返します。
    #[inline]
    pub fn capacity(&self) -> usize {
        if self.table.ctrl.is_empty() {
            0
        } else {
            max_load(self.table.ctrl.len())
        }
    }

    /// 追加の `additional` 要素を再ハッシュなしで挿入できるよう容量を事前確保します。
    pub fn reserve(&mut self, additional: usize) {
        self.flush_staged();
        if additional == 0 {
            return;
        }
        let target = self.table.len.saturating_add(additional);
        let needed = target.saturating_mul(8).div_ceil(7);
        let Some(raw_cap) = needed.checked_next_power_of_two() else {
            return;
        };
        let next_cap = raw_cap.max(8);
        if next_cap > self.table.ctrl.len() || additional > self.table.growth_left {
            self.table.rehash(next_cap.max(self.table.ctrl.len()));
        }
    }

    /// 現在の要素数に合わせて内部バッファを最小容量へ縮小します。
    pub fn shrink_to_fit(&mut self) {
        self.flush_staged();
        if self.table.len == 0 {
            self.table.ctrl = Vec::new();
            self.table.slots = Vec::new();
            self.table.overflow = None;
            self.table.growth_left = 0;
            return;
        }
        let needed = self.table.len.saturating_mul(8).div_ceil(7);
        let Some(raw_cap) = needed.checked_next_power_of_two() else {
            return;
        };
        let min_cap = raw_cap.max(8);
        if min_cap < self.table.ctrl.len() {
            self.table.rehash(min_cap);
        }
    }

    /// 確保済みメモリを維持したまま全要素を削除します。
    pub fn clear(&mut self) {
        self.staged_idx = None;
        self.staged_map.clear();
        self.table.overflow = None;
        if self.table.ctrl.is_empty() {
            self.table.len = 0;
            self.table.growth_left = 0;
            return;
        }
        for slot in &mut self.table.slots {
            *slot = None;
        }
        self.table.ctrl.fill(CTRL_EMPTY);
        self.table.len = 0;
        self.table.growth_left = max_load(self.table.ctrl.len());
    }

    /// 条件 `f` が `true` を返す要素だけを残し、それ以外を削除します。
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        self.flush_staged();
        for (slot_opt, ctrl) in self.table.slots.iter_mut().zip(self.table.ctrl.iter_mut()) {
            let keep = match slot_opt {
                Some(slot) => f(&slot.key, &mut slot.value),
                None => true,
            };
            if !keep {
                *slot_opt = None;
                *ctrl = CTRL_DELETED;
                self.table.len = self.table.len.saturating_sub(1);
            }
        }
    }

    /// キーと値のペアを巡回するイテレータを返します。
    pub fn iter(&self) -> Iter<'_, K, V> {
        let staged = if self.staged_idx.is_some() {
            self.staged_map.get(&0)
        } else {
            None
        };
        Iter {
            inner: self.table.slots.iter(),
            staged,
            remaining: self.table.len,
        }
    }

    /// 値を可変参照で巡回するイテレータを返します。
    pub fn iter_mut(&mut self) -> IterMut<'_, K, V> {
        self.flush_staged();
        IterMut {
            inner: self.table.slots.iter_mut(),
            remaining: self.table.len,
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

    pub(super) fn find_slot_by_raw<F>(&self, hash: u64, mut eq: F) -> Option<usize>
    where
        F: FnMut(&K) -> bool,
    {
        let cap = self.table.ctrl.len();
        if cap == 0 {
            return None;
        }
        let mask = cap - 1;
        let tag = h2(hash);
        let mut idx = (hash as usize) & mask;

        for step in 1..=cap {
            let Some(&c) = self.table.ctrl.get(idx) else {
                return None;
            };
            if c == tag {
                if let Some(slot) = self.slot_at(idx)
                    && slot.hash == hash
                    && eq(&slot.key)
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
}

impl<K, V> Dictionary<K, V>
where
    K: Eq + Hash,
{
    pub(super) fn find_slot_index<Q>(&self, hash: u64, key: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        self.find_slot_by_raw(hash, |k| k.borrow() == key)
    }

    /// キーと値を挿入または上書きします。既にキーが存在していた場合は古い値を返します。
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.flush_staged();
        self.table.ensure_capacity_for_insert();
        let hash = self.table.hash_builder.hash_one(&key);
        let tag = h2(hash);
        let cap = self.table.ctrl.len();
        if cap == 0 {
            return None;
        }
        let mask = cap - 1;

        let mut idx = (hash as usize) & mask;
        let mut first_deleted: Option<usize> = None;

        for step in 1..=cap {
            let Some(&c) = self.table.ctrl.get(idx) else {
                break;
            };
            if c == tag {
                if let Some(Some(slot)) = self.table.slots.get_mut(idx)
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
                        self.table.growth_left = self.table.growth_left.saturating_sub(1);
                        idx
                    }
                };
                if let (Some(ctrl_ref), Some(slot_ref)) = (
                    self.table.ctrl.get_mut(target),
                    self.table.slots.get_mut(target),
                ) {
                    *ctrl_ref = tag;
                    *slot_ref = Some(Slot { hash, key, value });
                    self.table.len = self.table.len.saturating_add(1);
                }
                return None;
            }
            idx = idx.wrapping_add(step) & mask;
        }

        if let Some(del_idx) = first_deleted
            && let (Some(ctrl_ref), Some(slot_ref)) = (
                self.table.ctrl.get_mut(del_idx),
                self.table.slots.get_mut(del_idx),
            )
        {
            *ctrl_ref = tag;
            *slot_ref = Some(Slot { hash, key, value });
            self.table.len = self.table.len.saturating_add(1);
        }
        None
    }

    /// キーが未登録の場合のみ追加して `true` を返し、既に存在する場合は上書きせず `false` を返します（.NET の `TryAdd` 相当）。
    pub fn try_add(&mut self, key: K, value: V) -> bool {
        self.flush_staged();
        self.table.ensure_capacity_for_insert();
        let hash = self.table.hash_builder.hash_one(&key);
        let tag = h2(hash);
        let cap = self.table.ctrl.len();
        if cap == 0 {
            return false;
        }
        let mask = cap - 1;

        let mut idx = (hash as usize) & mask;
        let mut first_deleted: Option<usize> = None;

        for step in 1..=cap {
            let Some(&c) = self.table.ctrl.get(idx) else {
                break;
            };
            if c == tag {
                if let Some(Some(slot)) = self.table.slots.get(idx)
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
                        self.table.growth_left = self.table.growth_left.saturating_sub(1);
                        idx
                    }
                };
                if let (Some(ctrl_ref), Some(slot_ref)) = (
                    self.table.ctrl.get_mut(target),
                    self.table.slots.get_mut(target),
                ) {
                    *ctrl_ref = tag;
                    *slot_ref = Some(Slot { hash, key, value });
                    self.table.len = self.table.len.saturating_add(1);
                    return true;
                }
                return false;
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
        self.flush_staged();
        let hash = self.table.hash_builder.hash_one(&key);
        let tag = h2(hash);
        let mut target_idx: Option<usize> = None;

        for attempt in 0..2 {
            self.table.ensure_capacity_for_insert();
            if let Some(existing_idx) = self.find_slot_index(hash, &key) {
                target_idx = Some(existing_idx);
                break;
            }

            let cap = self.table.ctrl.len();
            if cap == 0 {
                continue;
            }
            let mask = cap - 1;
            let mut idx = (hash as usize) & mask;
            let mut free_idx: Option<usize> = None;

            for step in 1..=cap {
                let Some(&c) = self.table.ctrl.get(idx) else {
                    break;
                };
                if c == CTRL_DELETED || c == CTRL_EMPTY {
                    if c == CTRL_EMPTY {
                        self.table.growth_left = self.table.growth_left.saturating_sub(1);
                    }
                    if let Some(ctrl_ref) = self.table.ctrl.get_mut(idx) {
                        *ctrl_ref = tag;
                    }
                    self.table.len = self.table.len.saturating_add(1);
                    free_idx = Some(idx);
                    break;
                }
                idx = idx.wrapping_add(step) & mask;
            }

            if free_idx.is_some() {
                target_idx = free_idx;
                break;
            }

            if attempt == 0 {
                self.table.rehash(cap.saturating_mul(2));
            }
        }

        if let Some(idx) = target_idx
            && let Some(slot_opt) = self.table.slots.get_mut(idx)
        {
            return match slot_opt {
                Some(existing) => &mut existing.value,
                None => {
                    &mut slot_opt
                        .insert(Slot {
                            hash,
                            key,
                            value: value_factory(),
                        })
                        .value
                }
            };
        }

        &mut self
            .table
            .overflow
            .insert(Box::new(Slot {
                hash,
                key,
                value: value_factory(),
            }))
            .value
    }

    /// 指定したキーに対応する値の参照を取得します（`String` キーに対して `&str` で検索可能）。
    pub fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = self.table.hash_builder.hash_one(key);
        let idx = self.find_slot_index(hash, key)?;
        self.slot_at(idx).map(|s| &s.value)
    }

    /// 指定したキーに対応する値の参照を `IoResult` で取得します（不在時は `IoErrorKind::NotFound`）。
    pub fn try_get<Q>(&self, key: &Q) -> crate::io::IoResult<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.get(key).ok_or_else(|| {
            crate::io::IoError::new(
                crate::io::IoErrorKind::NotFound,
                "指定されたキーが Dictionary 内に存在しません",
            )
        })
    }

    /// 指定したキーが存在すればその参照を、存在しなければ `default` を返します。
    pub fn get_or<'a, Q>(&'a self, key: &Q, default: &'a V) -> &'a V
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.get(key).unwrap_or(default)
    }

    /// 指定したキーに対応する値の可変参照を取得します。
    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.flush_staged();
        let hash = self.table.hash_builder.hash_one(key);
        let idx = self.find_slot_index(hash, key)?;
        self.table
            .slots
            .get_mut(idx)
            .and_then(Option::as_mut)
            .map(|s| &mut s.value)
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
        self.flush_staged();
        let hash = self.table.hash_builder.hash_one(key);
        let idx = self.find_slot_index(hash, key)?;
        if let Some(ctrl_ref) = self.table.ctrl.get_mut(idx) {
            *ctrl_ref = CTRL_DELETED;
        }
        self.table.len = self.table.len.saturating_sub(1);
        self.table
            .slots
            .get_mut(idx)
            .and_then(Option::take)
            .map(|s| s.value)
    }
}

impl<K, V> PartialEq for Dictionary<K, V>
where
    K: Eq + Hash,
    V: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        if self.table.len != other.table.len {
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
    staged: Option<&'a Slot<K, V>>,
    remaining: usize,
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        for slot_opt in self.inner.by_ref() {
            if let Some(slot) = slot_opt {
                self.remaining = self.remaining.saturating_sub(1);
                return Some((&slot.key, &slot.value));
            }
        }
        if let Some(slot) = self.staged.take() {
            self.remaining = self.remaining.saturating_sub(1);
            return Some((&slot.key, &slot.value));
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
                self.remaining = self.remaining.saturating_sub(1);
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
                self.remaining = self.remaining.saturating_sub(1);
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

    fn into_iter(mut self) -> Self::IntoIter {
        self.flush_staged();
        IntoIter {
            inner: self.table.slots.into_iter(),
            remaining: self.table.len,
        }
    }
}
