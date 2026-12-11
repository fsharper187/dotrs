use alloc::boxed::Box;
use alloc::collections::btree_map;
use alloc::string::String;
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};

use super::dictionary::{Dictionary, RawTable, Slot};
use super::hash::{CTRL_DELETED, CTRL_EMPTY, h2};

/// `Dictionary` のキー有無に応じた操作を提供するエントリビュー
pub enum Entry<'a, K, V> {
    Occupied(OccupiedEntry<'a, K, V>),
    Vacant(VacantEntry<'a, K, V>),
}

/// 既にキーが存在している状態のエントリビュー
pub struct OccupiedEntry<'a, K, V> {
    inner: btree_map::OccupiedEntry<'a, u8, Slot<K, V>>,
    ctrl_byte: Option<&'a mut u8>,
    len: &'a mut usize,
}

/// キーが存在していない状態のエントリビュー
pub struct VacantEntry<'a, K, V> {
    table: &'a mut RawTable<K, V>,
    hash: u64,
    key: K,
}

impl<'a, K, V> Entry<'a, K, V> {
    /// キーが存在すれば既存値への可変参照を返し、存在しなければ `default` を挿入して可変参照を返します。
    pub fn or_insert(self, default: V) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert(default),
        }
    }

    /// キーが存在すれば既存値への可変参照を返し、存在しなければ `default()` で生成した値を挿入して返します。
    pub fn or_insert_with<F: FnOnce() -> V>(self, default: F) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert(default()),
        }
    }

    /// キーが存在すれば既存値への可変参照を返し、存在しなければキー参照から生成した値を挿入して返します。
    pub fn or_insert_with_key<F: FnOnce(&K) -> V>(self, default: F) -> &'a mut V {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => {
                let value = default(entry.key());
                entry.insert(value)
            }
        }
    }

    /// キーが存在すれば既存値への可変参照を返し、存在しなければ `V::default()` を挿入して返します。
    pub fn or_default(self) -> &'a mut V
    where
        V: Default,
    {
        match self {
            Self::Occupied(entry) => entry.into_mut(),
            Self::Vacant(entry) => entry.insert(V::default()),
        }
    }

    /// キーが既に存在する場合のみ `f` を呼び出して値をインプレース変更します。
    pub fn and_modify<F: FnOnce(&mut V)>(mut self, f: F) -> Self {
        if let Self::Occupied(ref mut entry) = self {
            f(entry.get_mut());
        }
        self
    }

    /// このエントリが指すキーへの参照を返します。
    pub fn key(&self) -> &K {
        match self {
            Self::Occupied(entry) => entry.key(),
            Self::Vacant(entry) => entry.key(),
        }
    }
}

impl<'a, K, V> OccupiedEntry<'a, K, V> {
    /// エントリに格納されているキーへの参照を返します。
    pub fn key(&self) -> &K {
        &self.inner.get().key
    }

    /// エントリに格納されている値への参照を返します。
    pub fn get(&self) -> &V {
        &self.inner.get().value
    }

    /// エントリに格納されている値への可変参照を返します。
    pub fn get_mut(&mut self) -> &mut V {
        &mut self.inner.get_mut().value
    }

    /// エントリを消費し、寿命 `'a` を持つ値への可変参照へ変換します。
    pub fn into_mut(self) -> &'a mut V {
        &mut self.inner.into_mut().value
    }

    /// 値を上書きして古い値を返します。
    pub fn insert(&mut self, value: V) -> V {
        core::mem::replace(&mut self.inner.get_mut().value, value)
    }

    /// エントリを辞書から削除して値を返します。
    pub fn remove(self) -> V {
        self.remove_entry().1
    }

    /// エントリを辞書から削除して `(キー, 値)` の組を返します。
    pub fn remove_entry(self) -> (K, V) {
        if let Some(ctrl_ref) = self.ctrl_byte {
            *ctrl_ref = CTRL_DELETED;
        }
        *self.len = self.len.saturating_sub(1);
        let slot = self.inner.remove();
        (slot.key, slot.value)
    }
}

impl<'a, K, V> VacantEntry<'a, K, V> {
    /// 挿入予定のキーへの参照を返します。
    pub fn key(&self) -> &K {
        &self.key
    }

    /// 挿入予定のキーの所有権を取り出します。
    pub fn into_key(self) -> K {
        self.key
    }

    /// 辞書へ新しいキーと値を挿入し、値への可変参照を返します。
    pub fn insert(self, value: V) -> &'a mut V {
        let tag = h2(self.hash);
        let mut target_idx: Option<usize> = None;

        for attempt in 0..2 {
            self.table.ensure_capacity_for_insert();
            let cap = self.table.ctrl.len();
            if cap == 0 {
                continue;
            }
            let mask = cap - 1;
            let mut idx = (self.hash as usize) & mask;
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
            return &mut slot_opt
                .insert(Slot {
                    hash: self.hash,
                    key: self.key,
                    value,
                })
                .value;
        }

        &mut self
            .table
            .overflow
            .insert(Box::new(Slot {
                hash: self.hash,
                key: self.key,
                value,
            }))
            .value
    }
}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for OccupiedEntry<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OccupiedEntry")
            .field("key", self.key())
            .field("value", self.get())
            .finish()
    }
}

impl<K: fmt::Debug, V> fmt::Debug for VacantEntry<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VacantEntry").field(self.key()).finish()
    }
}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for Entry<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Occupied(entry) => f.debug_tuple("Entry").field(entry).finish(),
            Self::Vacant(entry) => f.debug_tuple("Entry").field(entry).finish(),
        }
    }
}

impl<K, V> Dictionary<K, V>
where
    K: Eq + Hash,
{
    /// 指定したキーに対する `Entry` ビューを返し、インプレース更新や遅延挿入を行えます。
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        self.flush_staged();
        let hash = self.table.hash_builder.hash_one(&key);
        if let Some(idx) = self.find_slot_index(hash, &key)
            && let Some(slot) = self.table.slots.get_mut(idx).and_then(Option::take)
        {
            self.staged_idx = Some(idx);
            self.staged_map.insert(0, slot);
            if let btree_map::Entry::Occupied(inner) = self.staged_map.entry(0) {
                return Entry::Occupied(OccupiedEntry {
                    inner,
                    ctrl_byte: self.table.ctrl.get_mut(idx),
                    len: &mut self.table.len,
                });
            }
        }
        Entry::Vacant(VacantEntry {
            table: &mut self.table,
            hash,
            key,
        })
    }
}

/// ASCII 大文字・小文字を区別せずに比較・ハッシュ化するキーラッパー（`StringComparer.OrdinalIgnoreCase` 相当）。
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AsciiIgnoreCase<S>(pub S);

impl<S> AsciiIgnoreCase<S> {
    /// 文字列をラップした `AsciiIgnoreCase` を生成します。
    #[inline]
    pub const fn new(inner: S) -> Self {
        Self(inner)
    }

    /// 内部の文字列値を取り出します。
    #[inline]
    pub fn into_inner(self) -> S {
        self.0
    }
}

impl<S: AsRef<str>> AsciiIgnoreCase<S> {
    /// 内部文字列の `&str` 参照を返します。
    #[inline]
    pub fn as_str(&self) -> &str {
        self.0.as_ref()
    }
}

impl<S: AsRef<str>, T: AsRef<str>> PartialEq<AsciiIgnoreCase<T>> for AsciiIgnoreCase<S> {
    #[inline]
    fn eq(&self, other: &AsciiIgnoreCase<T>) -> bool {
        self.0.as_ref().eq_ignore_ascii_case(other.0.as_ref())
    }
}

impl<S: AsRef<str>> Eq for AsciiIgnoreCase<S> {}

impl<S: AsRef<str>, T: AsRef<str>> PartialOrd<AsciiIgnoreCase<T>> for AsciiIgnoreCase<S> {
    #[inline]
    fn partial_cmp(&self, other: &AsciiIgnoreCase<T>) -> Option<Ordering> {
        Some(cmp_ascii_ignore_case(self.0.as_ref(), other.0.as_ref()))
    }
}

impl<S: AsRef<str>> Ord for AsciiIgnoreCase<S> {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_ascii_ignore_case(self.0.as_ref(), other.0.as_ref())
    }
}

impl<S: AsRef<str>> Hash for AsciiIgnoreCase<S> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        for &b in self.0.as_ref().as_bytes() {
            b.to_ascii_lowercase().hash(state);
        }
        0xFFu8.hash(state);
    }
}

impl<S: AsRef<str>> AsRef<str> for AsciiIgnoreCase<S> {
    #[inline]
    fn as_ref(&self) -> &str {
        self.0.as_ref()
    }
}

impl<S: AsRef<str>> fmt::Display for AsciiIgnoreCase<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_ref())
    }
}

impl<S> From<S> for AsciiIgnoreCase<S> {
    #[inline]
    fn from(inner: S) -> Self {
        Self(inner)
    }
}

#[inline]
fn cmp_ascii_ignore_case(a: &str, b: &str) -> Ordering {
    a.bytes()
        .map(|x| x.to_ascii_lowercase())
        .cmp(b.bytes().map(|y| y.to_ascii_lowercase()))
}

impl<V> Dictionary<AsciiIgnoreCase<String>, V> {
    /// `&str` キーで挿入または上書きします（既存キー一致時は `String` を再確保しません）。
    pub fn insert_str(&mut self, key: &str, value: V) -> Option<V> {
        self.flush_staged();
        let hash = self.table.hash_builder.hash_one(&AsciiIgnoreCase(key));
        if let Some(idx) = self.find_slot_by_raw(hash, |k| k.0.as_str().eq_ignore_ascii_case(key))
            && let Some(Some(slot)) = self.table.slots.get_mut(idx)
        {
            let old = core::mem::replace(&mut slot.value, value);
            return Some(old);
        }
        self.insert(AsciiIgnoreCase(String::from(key)), value)
    }

    /// `&str` キーが未登録の場合のみ追加して `true` を返します（既存時はヒープ確保なし）。
    pub fn try_add_str(&mut self, key: &str, value: V) -> bool {
        self.flush_staged();
        let hash = self.table.hash_builder.hash_one(&AsciiIgnoreCase(key));
        if self
            .find_slot_by_raw(hash, |k| k.0.as_str().eq_ignore_ascii_case(key))
            .is_some()
        {
            return false;
        }
        self.try_add(AsciiIgnoreCase(String::from(key)), value)
    }

    /// `&str` を用いて ASCII 大文字・小文字を区別せず、ヒープ確保なしで値参照を取得します。
    pub fn get_str(&self, key: &str) -> Option<&V> {
        let hash = self.table.hash_builder.hash_one(&AsciiIgnoreCase(key));
        let idx = self.find_slot_by_raw(hash, |k| k.0.as_str().eq_ignore_ascii_case(key))?;
        self.slot_at(idx).map(|s| &s.value)
    }

    /// `&str` を用いて ASCII 大文字・小文字を区別せず値参照を `IoResult` で取得します。
    pub fn try_get_str(&self, key: &str) -> crate::io::IoResult<&V> {
        self.get_str(key).ok_or_else(|| {
            crate::io::IoError::new(
                crate::io::IoErrorKind::NotFound,
                "指定されたキーが Dictionary 内に存在しません",
            )
        })
    }

    /// `&str` で ASCII 大文字・小文字を区別せず検索し、不在時は `default` を返します。
    pub fn get_or_str<'a>(&'a self, key: &str, default: &'a V) -> &'a V {
        self.get_str(key).unwrap_or(default)
    }

    /// `&str` を用いて ASCII 大文字・小文字を区別せず、ヒープ確保なしで可変参照を取得します。
    pub fn get_mut_str(&mut self, key: &str) -> Option<&mut V> {
        self.flush_staged();
        let hash = self.table.hash_builder.hash_one(&AsciiIgnoreCase(key));
        let idx = self.find_slot_by_raw(hash, |k| k.0.as_str().eq_ignore_ascii_case(key))?;
        self.table
            .slots
            .get_mut(idx)
            .and_then(Option::as_mut)
            .map(|s| &mut s.value)
    }

    /// `&str` でキーが含まれるかをヒープ確保なしで判定します。
    pub fn contains_key_str(&self, key: &str) -> bool {
        self.get_str(key).is_some()
    }

    /// `&str` でキーを検索・削除し、ヒープ確保なしで古い値を返します。
    pub fn remove_str(&mut self, key: &str) -> Option<V> {
        self.flush_staged();
        let hash = self.table.hash_builder.hash_one(&AsciiIgnoreCase(key));
        let idx = self.find_slot_by_raw(hash, |k| k.0.as_str().eq_ignore_ascii_case(key))?;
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
