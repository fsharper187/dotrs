use alloc::string::String;
use core::fmt;
use dotrs_core::System::Collections::{
    OrderedDictionary, OrderedIntoIter, OrderedIter, OrderedIterMut, OrderedKeys, OrderedValues,
};

use crate::error::{TomlError, TomlErrorKind, TomlResult};
use crate::path;
use crate::value::TomlValue;

/// キーの定義順（挿入順）を厳密に保持する TOML テーブル
///
/// 内部に `dotrs::System::Collections::OrderedDictionary` を使用し、O(1) 検索と定義順保持を両立します。
#[derive(Clone, Default)]
pub struct TomlTable {
    inner: OrderedDictionary<String, TomlValue>,
}

impl TomlTable {
    /// 空の `TomlTable` を生成します。
    pub fn new() -> Self {
        Self {
            inner: OrderedDictionary::new(),
        }
    }

    /// 指定した要素数分の初期容量を持つ `TomlTable` を生成します。
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: OrderedDictionary::with_capacity(capacity),
        }
    }

    /// 格納されているキー・値ペア数を返します。
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// テーブルが空かどうかを返します。
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// 全要素を削除します。
    pub fn clear(&mut self) {
        self.inner.clear();
    }

    /// キーが存在するかを返します。
    pub fn contains_key(&self, key: &str) -> bool {
        self.inner.contains_key(key)
    }

    /// 指定キーの値を参照で取得します。
    pub fn get(&self, key: &str) -> Option<&TomlValue> {
        self.inner.get(key)
    }

    /// 指定キーの値を `TomlResult` で取得します（不在時は `KeyNotFound`）。
    pub fn try_get(&self, key: &str) -> TomlResult<&TomlValue> {
        self.inner.get(key).ok_or_else(|| {
            TomlError::new(
                TomlErrorKind::KeyNotFound,
                "指定されたキーがテーブル内に存在しません",
            )
            .with_key_path(path::format_key_segment(key))
        })
    }

    /// 指定キーの値を可変参照で取得します。
    pub fn get_mut(&mut self, key: &str) -> Option<&mut TomlValue> {
        self.inner.get_mut(key)
    }

    /// 定義順インデックスからキーと値の参照を取得します。
    pub fn get_at(&self, index: usize) -> Option<(&str, &TomlValue)> {
        self.inner.get_at(index).map(|(k, v)| (k.as_str(), v))
    }

    /// 定義順インデックスからキー参照と値の可変参照を取得します。
    pub fn get_at_mut(&mut self, index: usize) -> Option<(&str, &mut TomlValue)> {
        self.inner.get_at_mut(index).map(|(k, v)| (k.as_str(), v))
    }

    /// キーを挿入または上書きします（既存キーは元の定義位置を維持します）。
    pub fn insert(
        &mut self,
        key: impl Into<String>,
        value: impl Into<TomlValue>,
    ) -> Option<TomlValue> {
        self.inner.insert(key.into(), value.into())
    }

    /// キーが未定義の場合のみ挿入し、重複時は `DuplicateKey` を返します。
    pub fn try_insert(
        &mut self,
        key: impl Into<String>,
        value: impl Into<TomlValue>,
    ) -> TomlResult<()> {
        let key_str = key.into();
        if self.inner.contains_key(key_str.as_str()) {
            return Err(TomlError::new(
                TomlErrorKind::DuplicateKey,
                "同一テーブル内でキーが重複しています",
            )
            .with_key_path(path::format_key_segment(&key_str)));
        }
        self.inner.insert(key_str, value.into());
        Ok(())
    }

    /// 指定キーを定義順を維持したまま削除し、元の値を返します。
    pub fn remove(&mut self, key: &str) -> Option<TomlValue> {
        self.inner.remove(key)
    }

    /// 定義順にキー・値ペアを巡回するイテレータを返します。
    pub fn iter(&self) -> OrderedIter<'_, String, TomlValue> {
        self.inner.iter()
    }

    /// 定義順にキー参照と値可変参照を巡回するイテレータを返します。
    pub fn iter_mut(&mut self) -> OrderedIterMut<'_, String, TomlValue> {
        self.inner.iter_mut()
    }

    /// 定義順にキーを巡回するイテレータを返します。
    pub fn keys(&self) -> OrderedKeys<'_, String, TomlValue> {
        self.inner.keys()
    }

    /// 定義順に値を巡回するイテレータを返します。
    pub fn values(&self) -> OrderedValues<'_, String, TomlValue> {
        self.inner.values()
    }

    /// クォート対応ドットパスで値を取得します。
    pub fn get_path(&self, dotted_path: &str) -> Option<&TomlValue> {
        let segments = path::parse_dotted_path(dotted_path).ok()?;
        path::get_in_table(self, &segments)
    }

    /// クォート対応ドットパスで値の可変参照を取得します。
    pub fn get_path_mut(&mut self, dotted_path: &str) -> Option<&mut TomlValue> {
        let segments = path::parse_dotted_path(dotted_path).ok()?;
        path::get_in_table_mut(self, &segments)
    }

    /// クォート対応ドットパスへ値を設定します（途中の未定義テーブルを自動生成）。
    pub fn set_path(&mut self, dotted_path: &str, value: impl Into<TomlValue>) -> TomlResult<()> {
        let segments = path::parse_dotted_path(dotted_path)?;
        path::set_in_table(self, &segments, value.into())
    }

    /// クォート対応ドットパスのキーを削除し、元の値を返します。
    pub fn remove_path(&mut self, dotted_path: &str) -> TomlResult<Option<TomlValue>> {
        let segments = path::parse_dotted_path(dotted_path)?;
        Ok(path::remove_in_table(self, &segments))
    }

    /// キー順序に依存しない構造的等価比較を行います（`NaN == NaN`、整数と浮動小数点は別型）。
    pub fn structural_eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        for (k, v) in self.iter() {
            match other.get(k) {
                Some(ov) if v.structural_eq(ov) => {}
                _ => return false,
            }
        }
        true
    }

    /// キーの定義順序も含めて完全に一致するかを比較します。
    pub fn exact_order_eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        self.iter()
            .zip(other.iter())
            .all(|((lk, lv), (rk, rv))| lk == rk && lv.structural_eq(rv))
    }
}

impl PartialEq for TomlTable {
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        self.iter()
            .all(|(k, v)| matches!(other.get(k), Some(ov) if v == ov))
    }
}

impl fmt::Debug for TomlTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<'a> IntoIterator for &'a TomlTable {
    type Item = (&'a String, &'a TomlValue);
    type IntoIter = OrderedIter<'a, String, TomlValue>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a> IntoIterator for &'a mut TomlTable {
    type Item = (&'a String, &'a mut TomlValue);
    type IntoIter = OrderedIterMut<'a, String, TomlValue>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter_mut()
    }
}

impl IntoIterator for TomlTable {
    type Item = (String, TomlValue);
    type IntoIter = OrderedIntoIter<String, TomlValue>;

    fn into_iter(self) -> Self::IntoIter {
        self.inner.into_iter()
    }
}

impl FromIterator<(String, TomlValue)> for TomlTable {
    fn from_iter<I: IntoIterator<Item = (String, TomlValue)>>(iter: I) -> Self {
        Self {
            inner: iter.into_iter().collect(),
        }
    }
}
