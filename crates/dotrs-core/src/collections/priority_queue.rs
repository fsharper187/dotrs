use alloc::vec::Vec;
use core::iter::FromIterator;

/// 最小の優先度（`TPriority`）が先頭に取り出される二分ヒープ優先度キュー（.NET `PriorityQueue<TElement, TPriority>` 相当）。
///
/// 要素型 `TElement` は `Ord` / `Eq` を実装している必要がありません。
#[derive(Clone, Debug)]
pub struct PriorityQueue<TElement, TPriority> {
    nodes: Vec<(TElement, TPriority)>,
}

impl<TElement, TPriority> Default for PriorityQueue<TElement, TPriority> {
    fn default() -> Self {
        Self::new()
    }
}

impl<TElement, TPriority> PriorityQueue<TElement, TPriority> {
    /// 空の `PriorityQueue` を生成します。
    pub const fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    /// 指定された初期容量で空の `PriorityQueue` を生成します。
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            nodes: Vec::with_capacity(capacity),
        }
    }

    /// 格納されている要素数を返します（.NET の `Count` プロパティ相当）。
    #[inline]
    pub fn count(&self) -> usize {
        self.nodes.len()
    }

    /// 格納されている要素数を返します。
    #[inline]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// キューが空かどうかを返します。
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// 再確保なしで保持可能な容量を返します。
    #[inline]
    pub fn capacity(&self) -> usize {
        self.nodes.capacity()
    }

    /// 確保済みバッファを保持したまま全要素を削除します。
    pub fn clear(&mut self) {
        self.nodes.clear();
    }

    /// 追加の `additional` 要素を格納できるよう容量を事前確保します。
    pub fn reserve(&mut self, additional: usize) {
        self.nodes.reserve(additional);
    }

    /// 現在の要素数に合わせて余剰容量を解放します。
    pub fn shrink_to_fit(&mut self) {
        self.nodes.shrink_to_fit();
    }

    /// 最小の優先度を持つ要素と優先度への参照を削除せずに返します（空の場合は `None`）。
    pub fn peek(&self) -> Option<(&TElement, &TPriority)> {
        self.nodes.first().map(|(e, p)| (e, p))
    }

    /// ヒープ内部配列の順（優先度順は保証されない）で要素と優先度を巡回するイテレータを返します。
    pub fn unordered_items(&self) -> PriorityQueueIter<'_, TElement, TPriority> {
        PriorityQueueIter {
            inner: self.nodes.iter(),
        }
    }
}

impl<TElement, TPriority: Ord> PriorityQueue<TElement, TPriority> {
    /// 要素と優先度のペアをキューへ追加します。
    pub fn enqueue(&mut self, element: TElement, priority: TPriority) {
        let idx = self.nodes.len();
        self.nodes.push((element, priority));
        self.sift_up(idx);
    }

    /// 最小の優先度を持つ要素を取り出して返します（空の場合は `None`）。
    pub fn dequeue(&mut self) -> Option<TElement> {
        self.dequeue_with_priority().map(|(e, _)| e)
    }

    /// 最小の優先度を持つ要素と優先度のペアを取り出して返します（空の場合は `None`）。
    pub fn dequeue_with_priority(&mut self) -> Option<(TElement, TPriority)> {
        let last = self.nodes.pop()?;
        if let Some(first) = self.nodes.first_mut() {
            let out = core::mem::replace(first, last);
            self.sift_down_range(0, self.nodes.len());
            Some(out)
        } else {
            Some(last)
        }
    }

    /// 新しい要素を挿入して同時に最小要素を取り出します（1 回のヒープ操作で完了）。
    pub fn enqueue_dequeue(
        &mut self,
        element: TElement,
        priority: TPriority,
    ) -> (TElement, TPriority) {
        let should_replace = match self.nodes.first() {
            Some((_, root_p)) => *root_p <= priority,
            None => false,
        };
        if should_replace && let Some(root) = self.nodes.first_mut() {
            let out = core::mem::replace(root, (element, priority));
            self.sift_down_range(0, self.nodes.len());
            return out;
        }
        (element, priority)
    }

    /// 全要素を優先度の昇順に並べた `Vec` へ変換して返します。
    pub fn into_sorted_vec(mut self) -> Vec<(TElement, TPriority)> {
        let mut end = self.nodes.len();
        while end > 1 {
            end -= 1;
            self.nodes.swap(0, end);
            self.sift_down_range(0, end);
        }
        self.nodes.reverse();
        self.nodes
    }

    fn heapify(&mut self) {
        let len = self.nodes.len();
        for idx in (0..len / 2).rev() {
            self.sift_down_range(idx, len);
        }
    }

    fn sift_up(&mut self, mut idx: usize) {
        while idx > 0 {
            let parent = (idx - 1) / 2;
            let should_swap = match (self.nodes.get(idx), self.nodes.get(parent)) {
                (Some((_, child_p)), Some((_, parent_p))) => child_p < parent_p,
                _ => false,
            };
            if !should_swap {
                break;
            }
            self.nodes.swap(idx, parent);
            idx = parent;
        }
    }

    fn sift_down_range(&mut self, mut idx: usize, len: usize) {
        let limit = len.min(self.nodes.len());
        loop {
            let Some(left) = idx.checked_mul(2).and_then(|v| v.checked_add(1)) else {
                break;
            };
            if left >= limit {
                break;
            }
            let right = left.saturating_add(1);
            let smallest = if right < limit
                && let (Some((_, left_p)), Some((_, right_p))) =
                    (self.nodes.get(left), self.nodes.get(right))
                && right_p < left_p
            {
                right
            } else {
                left
            };

            let should_swap = match (self.nodes.get(smallest), self.nodes.get(idx)) {
                (Some((_, child_p)), Some((_, cur_p))) => child_p < cur_p,
                _ => false,
            };
            if !should_swap {
                break;
            }
            self.nodes.swap(idx, smallest);
            idx = smallest;
        }
    }
}

/// `PriorityQueue::unordered_items` が返すイテレータ
pub struct PriorityQueueIter<'a, TElement, TPriority> {
    inner: core::slice::Iter<'a, (TElement, TPriority)>,
}

impl<'a, TElement, TPriority> Iterator for PriorityQueueIter<'a, TElement, TPriority> {
    type Item = (&'a TElement, &'a TPriority);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(e, p)| (e, p))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<TElement, TPriority> ExactSizeIterator for PriorityQueueIter<'_, TElement, TPriority> {}

impl<TElement, TPriority: Ord> FromIterator<(TElement, TPriority)>
    for PriorityQueue<TElement, TPriority>
{
    fn from_iter<I: IntoIterator<Item = (TElement, TPriority)>>(iter: I) -> Self {
        let nodes: Vec<(TElement, TPriority)> = iter.into_iter().collect();
        let mut pq = Self { nodes };
        pq.heapify();
        pq
    }
}

impl<TElement, TPriority: Ord> Extend<(TElement, TPriority)>
    for PriorityQueue<TElement, TPriority>
{
    fn extend<I: IntoIterator<Item = (TElement, TPriority)>>(&mut self, iter: I) {
        if self.nodes.is_empty() {
            self.nodes.extend(iter);
            self.heapify();
            return;
        }
        let iter = iter.into_iter();
        let (lower, _) = iter.size_hint();
        self.reserve(lower);
        for (element, priority) in iter {
            self.enqueue(element, priority);
        }
    }
}

impl<'a, TElement, TPriority> IntoIterator for &'a PriorityQueue<TElement, TPriority> {
    type Item = (&'a TElement, &'a TPriority);
    type IntoIter = PriorityQueueIter<'a, TElement, TPriority>;

    fn into_iter(self) -> Self::IntoIter {
        self.unordered_items()
    }
}

impl<TElement, TPriority> IntoIterator for PriorityQueue<TElement, TPriority> {
    type Item = (TElement, TPriority);
    type IntoIter = alloc::vec::IntoIter<(TElement, TPriority)>;

    fn into_iter(self) -> Self::IntoIter {
        self.nodes.into_iter()
    }
}
