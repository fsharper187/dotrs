use core::borrow::Borrow;
use core::fmt;
use core::hash::Hash;
use core::iter::FromIterator;

use super::dictionary::{Dictionary, IntoIter, Keys};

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
