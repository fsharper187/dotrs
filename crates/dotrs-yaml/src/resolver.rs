use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::mapping::YamlMapping;
use crate::options::{DuplicateKeyPolicy, MergeKeyPolicy, YamlParseOptions, YamlQuota};
use crate::value::YamlValue;

#[derive(Clone, Debug)]
struct AnchorRecord {
    value: YamlValue,
    node_count: usize,
    height: usize,
}

/// マッピング構築前の生エントリ（クォート無し `<<` 判定を保持）
#[derive(Clone, Debug)]
pub(crate) struct RawMapEntry {
    pub(crate) key: YamlValue,
    pub(crate) is_plain_merge_key: bool,
    pub(crate) value: YamlValue,
}

/// 非再帰で `YamlValue` の総ノード数と高さを算出します。
pub(crate) fn value_stats(value: &YamlValue) -> (usize, usize) {
    enum Step<'a> {
        Enter(&'a YamlValue),
        ExitSeq(usize),
        ExitMap(usize),
        ExitTagged,
    }
    let mut stack: Vec<Step<'_>> = vec![Step::Enter(value)];
    let mut results: Vec<(usize, usize)> = Vec::new();
    while let Some(step) = stack.pop() {
        match step {
            Step::Enter(v) => match v {
                YamlValue::Sequence(seq) => {
                    stack.push(Step::ExitSeq(seq.len()));
                    for item in seq {
                        stack.push(Step::Enter(item));
                    }
                }
                YamlValue::Mapping(map) => {
                    stack.push(Step::ExitMap(map.len()));
                    for (k, val) in map.entries() {
                        stack.push(Step::Enter(k));
                        stack.push(Step::Enter(val));
                    }
                }
                YamlValue::Tagged(t) => {
                    stack.push(Step::ExitTagged);
                    stack.push(Step::Enter(&t.value));
                }
                _ => results.push((1, 1)),
            },
            Step::ExitSeq(len) => {
                let mut count: usize = 1;
                let mut max_h: usize = 0;
                for _ in 0..len {
                    if let Some((c, h)) = results.pop() {
                        count = count.saturating_add(c);
                        if h > max_h {
                            max_h = h;
                        }
                    }
                }
                results.push((count, max_h.saturating_add(1)));
            }
            Step::ExitMap(len) => {
                let mut count: usize = 1;
                let mut max_h: usize = 0;
                for _ in 0..len.saturating_mul(2) {
                    if let Some((c, h)) = results.pop() {
                        count = count.saturating_add(c);
                        if h > max_h {
                            max_h = h;
                        }
                    }
                }
                results.push((count, max_h.saturating_add(1)));
            }
            Step::ExitTagged => {
                let (c, h) = results.pop().unwrap_or((0, 0));
                results.push((c.saturating_add(1), h.saturating_add(1)));
            }
        }
    }
    results.pop().unwrap_or((1, 1))
}

/// アンカー・エイリアス・クォータ・循環参照を管理する解決器
#[derive(Debug)]
pub(crate) struct Resolver {
    quota: YamlQuota,
    open_anchors: Vec<String>,
    completed_anchors: BTreeMap<String, AnchorRecord>,
    total_nodes: usize,
    alias_expansions: usize,
}

impl Resolver {
    pub(crate) fn new(quota: YamlQuota) -> Self {
        Self {
            quota,
            open_anchors: Vec::new(),
            completed_anchors: BTreeMap::new(),
            total_nodes: 0,
            alias_expansions: 0,
        }
    }

    /// ドキュメント境界でアンカースコープをリセットします（総ノード/展開カウンタは維持）。
    pub(crate) fn reset_document_scope(&mut self) {
        self.open_anchors.clear();
        self.completed_anchors.clear();
    }

    /// 新規ノード 1 個を計上し、`max_nodes` 超過を即時遮断します。
    pub(crate) fn charge_node(&mut self) -> YamlResult<()> {
        let next = self.total_nodes.checked_add(1).ok_or_else(|| {
            YamlError::new(
                YamlErrorKind::QuotaExceeded,
                "総ノード数が上限を超過しました",
            )
        })?;
        if next > self.quota.max_nodes {
            return Err(YamlError::new(
                YamlErrorKind::QuotaExceeded,
                format!(
                    "総ノード数が max_nodes ({}) を超過しました",
                    self.quota.max_nodes
                ),
            ));
        }
        self.total_nodes = next;
        Ok(())
    }

    /// 深い入れ子深度が `max_depth` を超えないか検査します。
    pub(crate) fn check_depth(&self, depth: usize) -> YamlResult<()> {
        if depth > self.quota.max_depth {
            return Err(YamlError::new(
                YamlErrorKind::QuotaExceeded,
                format!(
                    "ネスト深度 ({depth}) が max_depth ({}) を超過しました",
                    self.quota.max_depth
                ),
            ));
        }
        Ok(())
    }

    /// 構築開始時のアンカーを祖先スタックへ登録します（自己・相互循環参照検出用）。
    pub(crate) fn begin_anchor(&mut self, anchor: Option<&str>) {
        if let Some(name) = anchor {
            self.open_anchors.push(String::from(name));
        }
    }

    /// 構築完了したノードをアンカー辞書へ登録します（同一文書内再束縛に対応）。
    pub(crate) fn finish_anchor(
        &mut self,
        anchor: Option<&str>,
        value: &YamlValue,
        already_opened: bool,
    ) {
        let Some(name) = anchor else {
            return;
        };
        if already_opened {
            if let Some(pos) = self.open_anchors.iter().rposition(|a| a == name) {
                let _ = self.open_anchors.remove(pos);
            }
        }
        let (node_count, height) = value_stats(value);
        self.completed_anchors.insert(
            String::from(name),
            AnchorRecord {
                value: value.clone(),
                node_count,
                height,
            },
        );
    }

    /// エイリアス `*name` を安全に解決・複製します。
    ///
    /// - 構築中の祖先アンカーを参照している場合は `CyclicAlias`
    /// - 未定義アンカーは `UndefinedAlias`
    /// - 複製前ノード数・高さ・展開累計がクォータ超過ならメモリ確保前に `QuotaExceeded`
    pub(crate) fn resolve_alias(
        &mut self,
        name: &str,
        current_depth: usize,
    ) -> YamlResult<YamlValue> {
        if self.open_anchors.iter().any(|a| a == name) {
            return Err(YamlError::new(
                YamlErrorKind::CyclicAlias,
                format!("循環エイリアス参照 '*{name}' が検出されました"),
            ));
        }
        let Some(record) = self.completed_anchors.get(name) else {
            return Err(YamlError::new(
                YamlErrorKind::UndefinedAlias,
                format!("未定義のエイリアス '*{name}' が参照されました"),
            ));
        };
        let next_exp = self
            .alias_expansions
            .checked_add(record.node_count)
            .ok_or_else(|| {
                YamlError::new(
                    YamlErrorKind::QuotaExceeded,
                    "エイリアス展開ノード数がオーバーフローしました",
                )
            })?;
        if next_exp > self.quota.max_alias_expansions {
            return Err(YamlError::new(
                YamlErrorKind::QuotaExceeded,
                format!(
                    "エイリアス展開累計ノード数が max_alias_expansions ({}) を超過しました",
                    self.quota.max_alias_expansions
                ),
            ));
        }
        let next_nodes = self
            .total_nodes
            .checked_add(record.node_count)
            .ok_or_else(|| {
                YamlError::new(
                    YamlErrorKind::QuotaExceeded,
                    "総ノード数がオーバーフローしました",
                )
            })?;
        if next_nodes > self.quota.max_nodes {
            return Err(YamlError::new(
                YamlErrorKind::QuotaExceeded,
                format!(
                    "エイリアス展開後の総ノード数が max_nodes ({}) を超過しました",
                    self.quota.max_nodes
                ),
            ));
        }
        let next_depth = current_depth.saturating_add(record.height);
        if next_depth > self.quota.max_depth {
            return Err(YamlError::new(
                YamlErrorKind::QuotaExceeded,
                format!(
                    "エイリアス展開後の深度が max_depth ({}) を超過しました",
                    self.quota.max_depth
                ),
            ));
        }
        self.alias_expansions = next_exp;
        self.total_nodes = next_nodes;
        Ok(record.value.clone())
    }

    /// マージ展開時の複製前クォータ検証・加算を行います。
    pub(crate) fn charge_merge_copy(&mut self, value: &YamlValue) -> YamlResult<()> {
        let (node_count, _) = value_stats(value);
        let next_exp = self
            .alias_expansions
            .checked_add(node_count)
            .ok_or_else(|| {
                YamlError::new(
                    YamlErrorKind::QuotaExceeded,
                    "マージ展開ノード数がオーバーフローしました",
                )
            })?;
        if next_exp > self.quota.max_alias_expansions {
            return Err(YamlError::new(
                YamlErrorKind::QuotaExceeded,
                format!(
                    "マージ展開を含む累計ノード数が max_alias_expansions ({}) を超過しました",
                    self.quota.max_alias_expansions
                ),
            ));
        }
        let next_nodes = self.total_nodes.checked_add(node_count).ok_or_else(|| {
            YamlError::new(
                YamlErrorKind::QuotaExceeded,
                "総ノード数がオーバーフローしました",
            )
        })?;
        if next_nodes > self.quota.max_nodes {
            return Err(YamlError::new(
                YamlErrorKind::QuotaExceeded,
                format!(
                    "マージ展開後の総ノード数が max_nodes ({}) を超過しました",
                    self.quota.max_nodes
                ),
            ));
        }
        self.alias_expansions = next_exp;
        self.total_nodes = next_nodes;
        Ok(())
    }
}

/// 生マッピングエントリ列から、`DuplicateKeyPolicy` と `MergeKeyPolicy` を適用して `YamlMapping` を構築します。
///
/// 優先順位: ①自マッピングの明示キー最優先（自マッピング内の明示重複のみ検査）→ ② `<<` 配列先頭マッピング優先。
pub(crate) fn build_mapping(
    entries: Vec<RawMapEntry>,
    options: &YamlParseOptions,
    resolver: &mut Resolver,
) -> YamlResult<YamlMapping> {
    let mut map = YamlMapping::new();
    let mut merge_sources: Vec<YamlMapping> = Vec::new();

    for entry in entries {
        if entry.is_plain_merge_key && options.merge_key_policy == MergeKeyPolicy::Enabled {
            match entry.value {
                YamlValue::Mapping(m) => merge_sources.push(m),
                YamlValue::Sequence(seq) => {
                    for item in seq {
                        match item {
                            YamlValue::Mapping(m) => merge_sources.push(m),
                            _ => {
                                return Err(YamlError::new(
                                    YamlErrorKind::InvalidMergeValue,
                                    "マージキー '<<' のシーケンス要素はすべてマッピングでなければなりません",
                                ));
                            }
                        }
                    }
                }
                _ => {
                    return Err(YamlError::new(
                        YamlErrorKind::InvalidMergeValue,
                        "マージキー '<<' の値はマッピングまたはマッピングのシーケンスでなければなりません",
                    ));
                }
            }
            continue;
        }

        if map.contains_yaml_key(&entry.key) {
            match options.duplicate_key_policy {
                DuplicateKeyPolicy::Reject => {
                    let key_desc = match &entry.key {
                        YamlValue::String(s) => format!("キー '{s}'"),
                        other => format!("キー ({})", other.kind().as_jp()),
                    };
                    return Err(YamlError::new(
                        YamlErrorKind::DuplicateKey,
                        format!("同一マッピング内で{key_desc}が重複定義されています"),
                    ));
                }
                DuplicateKeyPolicy::Overwrite => {
                    let _ = map.insert_key(entry.key, entry.value);
                }
                DuplicateKeyPolicy::KeepFirst => {}
            }
        } else {
            let _ = map.insert_key(entry.key, entry.value);
        }
    }

    // 継承元のマージ（明示キーや先行マージソースで定義済みのキーは上書きしない）
    for src in merge_sources {
        for (mk, mv) in src.entries() {
            if !map.contains_yaml_key(mk) {
                resolver.charge_merge_copy(mk)?;
                resolver.charge_merge_copy(mv)?;
                let _ = map.insert_key(mk.clone(), mv.clone());
            }
        }
    }

    Ok(map)
}
