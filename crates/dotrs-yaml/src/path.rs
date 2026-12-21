use alloc::string::String;
use alloc::vec::Vec;

use crate::datetime::YamlDateTime;
use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::mapping::YamlMapping;
use crate::value::YamlValue;

/// パース済み探索パスをセグメント文字列列へ分解します。
///
/// - ドット区切り（例: `"servers.0.host"`）
/// - バックスラッシュエスケープ（例: `"a\\.b.c"` → `["a.b", "c"]`）
/// - クォートセグメント（例: `"servers.\"api.v1\".'host.name'"`）
pub(crate) fn parse_path(input: &str) -> YamlResult<Vec<String>> {
    if input.is_empty() {
        return Err(YamlError::new(
            YamlErrorKind::InvalidPath,
            "空の探索パスは指定できません",
        ));
    }
    let mut segments: Vec<String> = Vec::new();
    let mut chars = input.char_indices().peekable();

    loop {
        let Some(&(_, first)) = chars.peek() else {
            return Err(YamlError::new(
                YamlErrorKind::InvalidPath,
                "探索パスの末尾に空のセグメントがあります",
            ));
        };
        let seg = match first {
            '"' => parse_quoted_segment(&mut chars, '"')?,
            '\'' => parse_quoted_segment(&mut chars, '\'')?,
            _ => {
                let mut buf = String::new();
                while let Some(&(_, ch)) = chars.peek() {
                    if ch == '.' {
                        break;
                    }
                    if ch == '\\' {
                        let _ = chars.next();
                        let Some((_, esc)) = chars.next() else {
                            return Err(YamlError::new(
                                YamlErrorKind::InvalidPath,
                                "探索パスの末尾に単独のバックスラッシュがあります",
                            ));
                        };
                        buf.push(esc);
                        continue;
                    }
                    let _ = chars.next();
                    buf.push(ch);
                }
                if buf.is_empty() {
                    return Err(YamlError::new(
                        YamlErrorKind::InvalidPath,
                        "探索パスに空のセグメントが含まれています",
                    ));
                }
                buf
            }
        };
        segments.push(seg);

        match chars.peek() {
            None => break,
            Some(&(_, '.')) => {
                let _ = chars.next();
                if chars.peek().is_none() {
                    return Err(YamlError::new(
                        YamlErrorKind::InvalidPath,
                        "探索パスがドット '.' で終了しています",
                    ));
                }
            }
            Some(_) => {
                return Err(YamlError::new(
                    YamlErrorKind::InvalidPath,
                    "探索パスのセグメント間に予期しない文字があります",
                ));
            }
        }
    }

    Ok(segments)
}

fn parse_quoted_segment(
    chars: &mut core::iter::Peekable<core::str::CharIndices<'_>>,
    quote: char,
) -> YamlResult<String> {
    let _ = chars.next();
    let mut out = String::new();
    while let Some((_, ch)) = chars.next() {
        if ch == quote {
            return Ok(out);
        }
        if quote == '"' && ch == '\\' {
            let Some((_, esc)) = chars.next() else {
                return Err(YamlError::new(
                    YamlErrorKind::InvalidPath,
                    "クォートパスセグメントのエスケープが未完結です",
                ));
            };
            out.push(esc);
            continue;
        }
        out.push(ch);
    }
    Err(YamlError::new(
        YamlErrorKind::InvalidPath,
        "クォートパスセグメントの閉じ引用符が見つかりません",
    ))
}

/// セグメント文字列をドットパスエラー表示用にフォーマットします。
pub(crate) fn format_path_segment(seg: &str) -> String {
    if seg.is_empty() || seg.contains(['.', '\\', '"', '\'']) {
        let mut out = String::with_capacity(seg.len().saturating_add(2));
        out.push('"');
        for ch in seg.chars() {
            if matches!(ch, '"' | '\\') {
                out.push('\\');
            }
            out.push(ch);
        }
        out.push('"');
        out
    } else {
        String::from(seg)
    }
}

/// 文字列セグメントを配列インデックスとして解釈（先頭ゼロなし非負整数または `"0"`）。
pub(crate) fn parse_array_index(seg: &str) -> Option<usize> {
    if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    seg.parse::<usize>().ok()
}

/// セグメント列で `YamlValue` を境界安全に探索します。
pub(crate) fn get_by_segments<'a>(root: &'a YamlValue, segments: &[&str]) -> Option<&'a YamlValue> {
    let mut cur = root;
    for &seg in segments {
        cur = match cur {
            YamlValue::Mapping(map) => map.get(seg)?,
            YamlValue::Sequence(seq) => {
                let idx = parse_array_index(seg)?;
                seq.get(idx)?
            }
            _ => return None,
        };
    }
    Some(cur)
}

/// セグメント列で `YamlValue` の可変参照を境界安全に取得します。
pub(crate) fn get_by_segments_mut<'a>(
    root: &'a mut YamlValue,
    segments: &[&str],
) -> Option<&'a mut YamlValue> {
    let mut cur = root;
    for &seg in segments {
        cur = match cur {
            YamlValue::Mapping(map) => map.get_mut(seg)?,
            YamlValue::Sequence(seq) => {
                let idx = parse_array_index(seg)?;
                seq.get_mut(idx)?
            }
            _ => return None,
        };
    }
    Some(cur)
}

/// セグメント列に沿って `YamlValue` を設定します（途中の未定義マッピングは自動生成）。
pub(crate) fn set_by_segments(
    root: &mut YamlValue,
    segments: &[&str],
    value: YamlValue,
) -> YamlResult<()> {
    let last_idx = segments
        .len()
        .checked_sub(1)
        .ok_or_else(|| YamlError::new(YamlErrorKind::InvalidPath, "空のパスには設定できません"))?;
    let mut cur = root;
    for (i, &seg) in segments.iter().enumerate() {
        if i == last_idx {
            return match cur {
                YamlValue::Mapping(map) => {
                    let _ = map.insert(seg, value);
                    Ok(())
                }
                YamlValue::Sequence(seq) => {
                    let Some(idx) = parse_array_index(seg) else {
                        return Err(YamlError::new(
                            YamlErrorKind::InvalidPath,
                            "シーケンス要素の指定には非負整数インデックスが必要です",
                        ));
                    };
                    let Some(slot) = seq.get_mut(idx) else {
                        return Err(YamlError::new(
                            YamlErrorKind::KeyNotFound,
                            "シーケンスのインデックスが範囲外です",
                        ));
                    };
                    *slot = value;
                    Ok(())
                }
                _ => Err(YamlError::new(
                    YamlErrorKind::TypeMismatch,
                    "スカラー値の子要素には値を設定できません",
                )),
            };
        }

        cur = match cur {
            YamlValue::Mapping(map) => {
                if !map.contains_key(seg) {
                    let _ = map.insert(seg, YamlValue::Mapping(YamlMapping::new()));
                }
                map.get_mut(seg).ok_or_else(|| {
                    YamlError::new(
                        YamlErrorKind::KeyNotFound,
                        "中間マッピング参照に失敗しました",
                    )
                })?
            }
            YamlValue::Sequence(seq) => {
                let Some(idx) = parse_array_index(seg) else {
                    return Err(YamlError::new(
                        YamlErrorKind::InvalidPath,
                        "シーケンス要素の指定には非負整数インデックスが必要です",
                    ));
                };
                seq.get_mut(idx).ok_or_else(|| {
                    YamlError::new(
                        YamlErrorKind::KeyNotFound,
                        "シーケンスのインデックスが範囲外です",
                    )
                })?
            }
            _ => {
                return Err(YamlError::new(
                    YamlErrorKind::TypeMismatch,
                    "途中ノードがコレクションではないため子要素を設定できません",
                ));
            }
        };
    }
    Ok(())
}

/// セグメント列で指定されたキーまたはシーケンス要素を削除して返します。
pub(crate) fn remove_by_segments(root: &mut YamlValue, segments: &[&str]) -> Option<YamlValue> {
    let last_idx = segments.len().checked_sub(1)?;
    let mut cur = root;
    for (i, &seg) in segments.iter().enumerate() {
        if i == last_idx {
            return match cur {
                YamlValue::Mapping(map) => map.remove(seg),
                YamlValue::Sequence(seq) => {
                    let idx = parse_array_index(seg)?;
                    if idx < seq.len() {
                        Some(seq.remove(idx))
                    } else {
                        None
                    }
                }
                _ => None,
            };
        }
        cur = match cur {
            YamlValue::Mapping(map) => map.get_mut(seg)?,
            YamlValue::Sequence(seq) => {
                let idx = parse_array_index(seg)?;
                seq.get_mut(idx)?
            }
            _ => return None,
        };
    }
    None
}

impl YamlValue {
    /// ドット＋配列インデックスパスで値を参照します。
    pub fn get_path(&self, path: &str) -> Option<&YamlValue> {
        let owned = parse_path(path).ok()?;
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        get_by_segments(self, &refs)
    }

    /// ドット＋配列インデックスパスで可変参照を取得します。
    pub fn get_path_mut(&mut self, path: &str) -> Option<&mut YamlValue> {
        let owned = parse_path(path).ok()?;
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        get_by_segments_mut(self, &refs)
    }

    /// 明示セグメント配列で値を参照します（ドットを含むキーを安全探索可能）。
    pub fn get_path_segments(&self, segments: &[&str]) -> Option<&YamlValue> {
        get_by_segments(self, segments)
    }

    /// パスから `&str` 値を取得します。
    pub fn get_path_str(&self, path: &str) -> Option<&str> {
        self.get_path(path).and_then(YamlValue::as_str)
    }

    /// パスから `i64` 値を取得します。
    pub fn get_path_i64(&self, path: &str) -> Option<i64> {
        self.get_path(path).and_then(YamlValue::as_i64)
    }

    /// パスから `u64` 値を取得します。
    pub fn get_path_u64(&self, path: &str) -> Option<u64> {
        self.get_path(path).and_then(YamlValue::as_u64)
    }

    /// パスから `f64` 値を取得します。
    pub fn get_path_f64(&self, path: &str) -> Option<f64> {
        self.get_path(path).and_then(YamlValue::as_f64)
    }

    /// パスから `bool` 値を取得します。
    pub fn get_path_bool(&self, path: &str) -> Option<bool> {
        self.get_path(path).and_then(YamlValue::as_bool)
    }

    /// パスから `YamlDateTime` 参照を取得します。
    pub fn get_path_datetime(&self, path: &str) -> Option<&YamlDateTime> {
        self.get_path(path).and_then(YamlValue::as_datetime)
    }

    /// パスからシーケンス参照を取得します。
    pub fn get_path_sequence(&self, path: &str) -> Option<&[YamlValue]> {
        self.get_path(path).and_then(YamlValue::as_sequence)
    }

    /// パスからマッピング参照を取得します。
    pub fn get_path_mapping(&self, path: &str) -> Option<&YamlMapping> {
        self.get_path(path).and_then(YamlValue::as_mapping)
    }

    /// パスに値を設定します（途中の未定義マッピングを自動生成）。
    pub fn set_path(&mut self, path: &str, value: impl Into<YamlValue>) -> YamlResult<()> {
        let owned = parse_path(path)?;
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        set_by_segments(self, &refs, value.into())
    }

    /// パスのキーまたは配列要素を削除して返します。
    pub fn remove_path(&mut self, path: &str) -> YamlResult<Option<YamlValue>> {
        let owned = parse_path(path)?;
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        Ok(remove_by_segments(self, &refs))
    }
}

impl YamlMapping {
    /// ドット＋配列インデックスパスで値を参照します。
    pub fn get_path(&self, path: &str) -> Option<&YamlValue> {
        let owned = parse_path(path).ok()?;
        let (first, rest) = owned.split_first()?;
        let start = self.get(first.as_str())?;
        let refs: Vec<&str> = rest.iter().map(String::as_str).collect();
        get_by_segments(start, &refs)
    }

    /// ドット＋配列インデックスパスで可変参照を取得します。
    pub fn get_path_mut(&mut self, path: &str) -> Option<&mut YamlValue> {
        let owned = parse_path(path).ok()?;
        let (first, rest) = owned.split_first()?;
        let start = self.get_mut(first.as_str())?;
        let refs: Vec<&str> = rest.iter().map(String::as_str).collect();
        get_by_segments_mut(start, &refs)
    }

    /// 明示セグメント配列で値を参照します。
    pub fn get_path_segments(&self, segments: &[&str]) -> Option<&YamlValue> {
        let (&first, rest) = segments.split_first()?;
        let start = self.get(first)?;
        get_by_segments(start, rest)
    }

    /// パスから `&str` 値を取得します。
    pub fn get_path_str(&self, path: &str) -> Option<&str> {
        self.get_path(path).and_then(YamlValue::as_str)
    }

    /// パスから `i64` 値を取得します。
    pub fn get_path_i64(&self, path: &str) -> Option<i64> {
        self.get_path(path).and_then(YamlValue::as_i64)
    }

    /// パスから `u64` 値を取得します。
    pub fn get_path_u64(&self, path: &str) -> Option<u64> {
        self.get_path(path).and_then(YamlValue::as_u64)
    }

    /// パスから `f64` 値を取得します。
    pub fn get_path_f64(&self, path: &str) -> Option<f64> {
        self.get_path(path).and_then(YamlValue::as_f64)
    }

    /// パスから `bool` 値を取得します。
    pub fn get_path_bool(&self, path: &str) -> Option<bool> {
        self.get_path(path).and_then(YamlValue::as_bool)
    }

    /// パスから `YamlDateTime` 参照を取得します。
    pub fn get_path_datetime(&self, path: &str) -> Option<&YamlDateTime> {
        self.get_path(path).and_then(YamlValue::as_datetime)
    }

    /// パスからシーケンス参照を取得します。
    pub fn get_path_sequence(&self, path: &str) -> Option<&[YamlValue]> {
        self.get_path(path).and_then(YamlValue::as_sequence)
    }

    /// パスからマッピング参照を取得します。
    pub fn get_path_mapping(&self, path: &str) -> Option<&YamlMapping> {
        self.get_path(path).and_then(YamlValue::as_mapping)
    }

    /// パスに値を設定します（途中の未定義マッピングを自動生成）。
    pub fn set_path(&mut self, path: &str, value: impl Into<YamlValue>) -> YamlResult<()> {
        let owned = parse_path(path)?;
        let (first, rest) = owned.split_first().ok_or_else(|| {
            YamlError::new(YamlErrorKind::InvalidPath, "空のパスには設定できません")
        })?;
        if rest.is_empty() {
            let _ = self.insert(first.clone(), value.into());
            return Ok(());
        }
        if !self.contains_key(first.as_str()) {
            let _ = self.insert(first.clone(), YamlValue::Mapping(YamlMapping::new()));
        }
        let target = self.get_mut(first.as_str()).ok_or_else(|| {
            YamlError::new(
                YamlErrorKind::KeyNotFound,
                "中間マッピング参照に失敗しました",
            )
        })?;
        let refs: Vec<&str> = rest.iter().map(String::as_str).collect();
        set_by_segments(target, &refs, value.into())
    }

    /// パスのキーまたは配列要素を削除して返します。
    pub fn remove_path(&mut self, path: &str) -> YamlResult<Option<YamlValue>> {
        let owned = parse_path(path)?;
        let (first, rest) = owned.split_first().ok_or_else(|| {
            YamlError::new(YamlErrorKind::InvalidPath, "空のパスは削除できません")
        })?;
        if rest.is_empty() {
            return Ok(self.remove(first.as_str()));
        }
        let Some(target) = self.get_mut(first.as_str()) else {
            return Ok(None);
        };
        let refs: Vec<&str> = rest.iter().map(String::as_str).collect();
        Ok(remove_by_segments(target, &refs))
    }
}
