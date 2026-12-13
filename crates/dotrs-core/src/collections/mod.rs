use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

mod dictionary;
mod dictionary_iter;
mod entry;
mod hash;
mod hash_set;
mod ordered_dictionary;
mod priority_queue;

pub use dictionary::Dictionary;
pub use dictionary_iter::{IntoIter, Iter, IterMut, Keys, Values};
pub use entry::{AsciiIgnoreCase, Entry, OccupiedEntry, VacantEntry};
pub use hash_set::{HashSet, SetIntoIter, SetIter};
pub use ordered_dictionary::{
    OrderedDictionary, OrderedIntoIter, OrderedIter, OrderedIterMut, OrderedKeys, OrderedValues,
};
pub use priority_queue::{PriorityQueue, PriorityQueueIter};

/// .NET の `List<T>`（F# の `ResizeArray<T>`）に相当する動的配列
pub type List<T> = Vec<T>;

/// .NET の `Queue<T>` に相当するリングバッファキュー
pub type Queue<T> = VecDeque<T>;

/// .NET の `SortedDictionary<TKey, TValue>` に相当するキー昇順マップ
pub type SortedDictionary<K, V> = BTreeMap<K, V>;

/// .NET の `SortedSet<T>` に相当する昇順セット
pub type SortedSet<T> = BTreeSet<T>;
