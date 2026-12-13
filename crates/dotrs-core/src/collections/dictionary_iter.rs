use super::dictionary::{Dictionary, Slot};

impl<K, V> Dictionary<K, V> {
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
