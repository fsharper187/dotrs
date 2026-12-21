use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use dotrs_core::System::Collections::Dictionary;

use crate::datetime::YamlDateTime;
use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::value::YamlValue;

/// 挿入順保持・文字列キー O(1) 検索・複合キー無損失対応の YAML マッピング
#[derive(Clone, Default)]
pub struct YamlMapping {
    entries: Vec<(YamlValue, YamlValue)>,
    string_index: Dictionary<String, usize>,
}

impl YamlMapping {
    /// 空のマッピングを生成します。
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            string_index: Dictionary::new(),
        }
    }

    /// 初期容量を指定してマッピングを生成します。
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            string_index: Dictionary::with_capacity(capacity),
        }
    }

    /// 格納エントリ数を返します。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// マッピングが空かを返します。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 全エントリを削除します。
    pub fn clear(&mut self) {
        self.entries.clear();
        self.string_index.clear();
    }

    /// 定義順のエントリ列スライスを返します。
    pub fn entries(&self) -> &[(YamlValue, YamlValue)] {
        self.entries.as_slice()
    }

    /// 定義順の `(key, value)` イテレータを返します。
    pub fn iter(&self) -> core::slice::Iter<'_, (YamlValue, YamlValue)> {
        self.entries.iter()
    }

    /// 定義順の可変イテレータを返します。
    pub fn iter_mut(&mut self) -> core::slice::IterMut<'_, (YamlValue, YamlValue)> {
        self.entries.iter_mut()
    }

    /// 定義順のキーイテレータを返します。
    pub fn keys(&self) -> impl Iterator<Item = &YamlValue> {
        self.entries.iter().map(|(k, _)| k)
    }

    /// 定義順の値イテレータを返します。
    pub fn values(&self) -> impl Iterator<Item = &YamlValue> {
        self.entries.iter().map(|(_, v)| v)
    }

    /// 文字列キーが存在するかを返します。
    pub fn contains_key(&self, key: &str) -> bool {
        self.string_index.contains_key(key)
    }

    /// 文字列キーの値を参照で取得します。
    pub fn get(&self, key: &str) -> Option<&YamlValue> {
        let &idx = self.string_index.get(key)?;
        self.entries.get(idx).map(|(_, v)| v)
    }

    /// 文字列キーの値を `YamlResult` で取得します（不在時は `KeyNotFound`）。
    pub fn try_get(&self, key: &str) -> YamlResult<&YamlValue> {
        self.get(key).ok_or_else(|| {
            YamlError::new(
                YamlErrorKind::KeyNotFound,
                "指定されたキーがマッピング内に存在しません",
            )
            .with_key_path(String::from(key))
        })
    }

    /// 文字列キーの値を可変参照で取得します。
    pub fn get_mut(&mut self, key: &str) -> Option<&mut YamlValue> {
        let &idx = self.string_index.get(key)?;
        self.entries.get_mut(idx).map(|(_, v)| v)
    }

    /// 文字列キーから `&str` 値を取得します。
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(YamlValue::as_str)
    }

    /// 文字列キーから `i64` 値を取得します。
    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(YamlValue::as_i64)
    }

    /// 文字列キーから `u64` 値を取得します。
    pub fn get_u64(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(YamlValue::as_u64)
    }

    /// 文字列キーから `f64` 値を取得します。
    pub fn get_f64(&self, key: &str) -> Option<f64> {
        self.get(key).and_then(YamlValue::as_f64)
    }

    /// 文字列キーから `bool` 値を取得します。
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(YamlValue::as_bool)
    }

    /// 文字列キーから `YamlDateTime` 参照を取得します。
    pub fn get_datetime(&self, key: &str) -> Option<&YamlDateTime> {
        self.get(key).and_then(YamlValue::as_datetime)
    }

    /// 文字列キーからシーケンス参照を取得します。
    pub fn get_sequence(&self, key: &str) -> Option<&[YamlValue]> {
        self.get(key).and_then(YamlValue::as_sequence)
    }

    /// 文字列キーから子マッピング参照を取得します。
    pub fn get_mapping(&self, key: &str) -> Option<&YamlMapping> {
        self.get(key).and_then(YamlValue::as_mapping)
    }

    /// 文字列キーを挿入または上書きします（既存キーは元の挿入位置を保持）。
    pub fn insert(
        &mut self,
        key: impl Into<String>,
        value: impl Into<YamlValue>,
    ) -> Option<YamlValue> {
        let key_str = key.into();
        let val = value.into();
        if let Some(&idx) = self.string_index.get(key_str.as_str())
            && let Some((_, slot)) = self.entries.get_mut(idx)
        {
            return Some(core::mem::replace(slot, val));
        }
        let idx = self.entries.len();
        self.string_index.insert(key_str.clone(), idx);
        self.entries.push((YamlValue::String(key_str), val));
        None
    }

    /// 文字列キーを定義順を維持したまま削除し、元の値を返します。
    pub fn remove(&mut self, key: &str) -> Option<YamlValue> {
        let idx = self.string_index.remove(key)?;
        if idx >= self.entries.len() {
            return None;
        }
        let (_, removed) = self.entries.remove(idx);
        self.reindex_from(idx);
        Some(removed)
    }

    /// 任意の `YamlValue` キー（数値・真偽値・複合キー含む）の存在を `structural_eq` で判定します。
    pub fn contains_yaml_key(&self, key: &YamlValue) -> bool {
        self.find_key_index(key).is_some()
    }

    /// 任意の `YamlValue` キーに対応する値を `structural_eq` で参照します。
    pub fn get_by_key(&self, key: &YamlValue) -> Option<&YamlValue> {
        let idx = self.find_key_index(key)?;
        self.entries.get(idx).map(|(_, v)| v)
    }

    /// 任意の `YamlValue` キーに対応する値を可変参照で取得します。
    pub fn get_by_key_mut(&mut self, key: &YamlValue) -> Option<&mut YamlValue> {
        let idx = self.find_key_index(key)?;
        self.entries.get_mut(idx).map(|(_, v)| v)
    }

    /// 任意の `YamlValue` キーを挿入または上書きします（既存キーは元の挿入位置を保持）。
    pub fn insert_key(&mut self, key: YamlValue, value: YamlValue) -> Option<YamlValue> {
        if let Some(idx) = self.find_key_index(&key)
            && let Some((_, slot)) = self.entries.get_mut(idx)
        {
            return Some(core::mem::replace(slot, value));
        }
        let idx = self.entries.len();
        if let YamlValue::String(ref s) = key {
            self.string_index.insert(s.clone(), idx);
        }
        self.entries.push((key, value));
        None
    }

    /// 任意の `YamlValue` キーを定義順を維持したまま削除します。
    pub fn remove_by_key(&mut self, key: &YamlValue) -> Option<YamlValue> {
        let idx = self.find_key_index(key)?;
        let (removed_key, removed_val) = self.entries.remove(idx);
        if let YamlValue::String(ref s) = removed_key {
            let _ = self.string_index.remove(s.as_str());
        }
        self.reindex_from(idx);
        Some(removed_val)
    }

    /// 定義順インデックスから `(key, value)` を取得します。
    pub fn get_at(&self, index: usize) -> Option<(&YamlValue, &YamlValue)> {
        self.entries.get(index).map(|(k, v)| (k, v))
    }

    /// キー順序に依存しない構造的等価比較を行います。
    pub fn structural_eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        self.entries
            .iter()
            .all(|(k, v)| matches!(other.get_by_key(k), Some(ov) if v.structural_eq(ov)))
    }

    /// キーの定義順も含めた完全一致比較を行います。
    pub fn exact_order_eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        self.entries
            .iter()
            .zip(other.entries.iter())
            .all(|((lk, lv), (rk, rv))| lk.structural_eq(rk) && lv.structural_eq(rv))
    }

    pub(crate) fn find_key_index(&self, key: &YamlValue) -> Option<usize> {
        if let YamlValue::String(s) = key {
            return self.string_index.get(s.as_str()).copied();
        }
        self.entries
            .iter()
            .position(|(existing, _)| existing.structural_eq(key))
    }

    fn reindex_from(&mut self, start: usize) {
        if let Some(tail) = self.entries.get(start..) {
            for (offset, (k, _)) in tail.iter().enumerate() {
                if let YamlValue::String(s) = k {
                    let new_idx = start.saturating_add(offset);
                    self.string_index.insert(s.clone(), new_idx);
                }
            }
        }
    }
}

impl PartialEq for YamlMapping {
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        self.entries.iter().all(|(k, v)| {
            other
                .entries
                .iter()
                .find(|(ok, _)| ok == k)
                .is_some_and(|(_, ov)| v == ov)
        })
    }
}

impl fmt::Debug for YamlMapping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.entries.iter().map(|(k, v)| (k, v)))
            .finish()
    }
}

impl IntoIterator for YamlMapping {
    type Item = (YamlValue, YamlValue);
    type IntoIter = alloc::vec::IntoIter<(YamlValue, YamlValue)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}

impl<'a> IntoIterator for &'a YamlMapping {
    type Item = &'a (YamlValue, YamlValue);
    type IntoIter = core::slice::Iter<'a, (YamlValue, YamlValue)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

impl FromIterator<(YamlValue, YamlValue)> for YamlMapping {
    fn from_iter<I: IntoIterator<Item = (YamlValue, YamlValue)>>(iter: I) -> Self {
        let mut map = Self::new();
        for (k, v) in iter {
            map.insert_key(k, v);
        }
        map
    }
}
