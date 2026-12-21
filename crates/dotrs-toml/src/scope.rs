use alloc::string::String;
use alloc::vec::Vec;
use dotrs_core::System::Collections::OrderedDictionary;

use crate::error::{TomlError, TomlErrorKind, TomlResult};
use crate::lexer::SourcePos;
use crate::options::TomlQuota;
use crate::path;

/// テーブルの 4 状態スコープ定義
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TableState {
    ImplicitByHeader,
    DefinedByHeader(usize),
    DefinedByDottedKey(usize),
    InlineFrozen,
}

#[derive(Clone, Debug)]
pub(crate) enum ScopeEntry {
    Scalar,
    StaticArray,
    Table(ScopeNode),
    ArrayOfTables(Vec<ScopeNode>),
}

#[derive(Clone, Debug)]
pub(crate) struct ScopeNode {
    pub(crate) state: TableState,
    pub(crate) children: OrderedDictionary<String, ScopeEntry>,
}

impl ScopeNode {
    pub(crate) fn new(state: TableState) -> Self {
        Self {
            state,
            children: OrderedDictionary::new(),
        }
    }
}

/// 第 1 層・第 2 層共通の非再帰 4 状態スコープ＆クォータ検査器
pub(crate) struct ScopeTracker {
    root: ScopeNode,
    active_header_path: Vec<String>,
    current_header_id: usize,
    next_header_id: usize,
    key_count: usize,
    quota: TomlQuota,
}

impl ScopeTracker {
    pub(crate) fn new(quota: TomlQuota) -> Self {
        Self {
            root: ScopeNode::new(TableState::DefinedByHeader(0)),
            active_header_path: Vec::new(),
            current_header_id: 0,
            next_header_id: 1,
            key_count: 0,
            quota,
        }
    }

    fn count_key(&mut self, pos: SourcePos) -> TomlResult<()> {
        self.key_count = self.key_count.saturating_add(1);
        if self.key_count > self.quota.max_keys {
            return Err(TomlError::new(
                TomlErrorKind::QuotaExceeded,
                "キー定義数が max_keys 上限を超過しました",
            )
            .with_position(pos.line, pos.column, pos.offset));
        }
        Ok(())
    }

    fn check_depth(&self, depth: usize, pos: SourcePos) -> TomlResult<()> {
        if depth > self.quota.max_depth {
            return Err(TomlError::new(
                TomlErrorKind::QuotaExceeded,
                "ネスト深度が max_depth 上限を超過しました",
            )
            .with_position(pos.line, pos.column, pos.offset));
        }
        Ok(())
    }

    /// `[a.b.c]` または `[[a.b.c]]` 見出しを検証・登録します。
    pub(crate) fn open_header(
        &mut self,
        segments: &[String],
        is_array_table: bool,
        pos: SourcePos,
    ) -> TomlResult<()> {
        self.check_depth(segments.len(), pos)?;
        let last_idx = segments.len().checked_sub(1).ok_or_else(|| {
            TomlError::new(TomlErrorKind::SyntaxError, "空のテーブル見出しです")
                .with_position(pos.line, pos.column, pos.offset)
        })?;
        let new_header_id = self.next_header_id;
        self.next_header_id = self.next_header_id.saturating_add(1);
        self.count_key(pos)?;

        let mut node = &mut self.root;
        for (idx, seg) in segments.iter().enumerate() {
            if idx < last_idx {
                if !node.children.contains_key(seg) {
                    node.children.insert(
                        seg.clone(),
                        ScopeEntry::Table(ScopeNode::new(TableState::ImplicitByHeader)),
                    );
                }
                let Some(entry) = node.children.get_mut(seg) else {
                    return Err(TomlError::new(
                        TomlErrorKind::KeyConflict,
                        "中間テーブル状態を取得できませんでした",
                    )
                    .with_position(pos.line, pos.column, pos.offset));
                };
                node = match entry {
                    ScopeEntry::Table(sub) => {
                        if sub.state == TableState::InlineFrozen {
                            return Err(TomlError::new(
                                TomlErrorKind::InlineTableFrozen,
                                "インラインテーブル配下に見出しを追加できません",
                            )
                            .with_position(pos.line, pos.column, pos.offset)
                            .with_key_path(path::format_dotted_path(segments)));
                        }
                        sub
                    }
                    ScopeEntry::ArrayOfTables(items) => items.last_mut().ok_or_else(|| {
                        TomlError::new(
                            TomlErrorKind::KeyConflict,
                            "テーブル配列が空のため子見出しを開けません",
                        )
                        .with_position(pos.line, pos.column, pos.offset)
                    })?,
                    ScopeEntry::Scalar | ScopeEntry::StaticArray => {
                        return Err(TomlError::new(
                            TomlErrorKind::KeyConflict,
                            "スカラーまたは静的配列をテーブルとして再解釈できません",
                        )
                        .with_position(pos.line, pos.column, pos.offset)
                        .with_key_path(path::format_dotted_path(segments)));
                    }
                };
                continue;
            }

            if is_array_table {
                if !node.children.contains_key(seg) {
                    node.children
                        .insert(seg.clone(), ScopeEntry::ArrayOfTables(Vec::new()));
                }
                let Some(entry) = node.children.get_mut(seg) else {
                    return Err(TomlError::new(
                        TomlErrorKind::KeyConflict,
                        "テーブル配列エントリを取得できませんでした",
                    )
                    .with_position(pos.line, pos.column, pos.offset));
                };
                match entry {
                    ScopeEntry::ArrayOfTables(items) => {
                        let next_len = items.len().saturating_add(1);
                        if next_len > self.quota.max_array_len {
                            return Err(TomlError::new(
                                TomlErrorKind::QuotaExceeded,
                                "テーブル配列の要素数が max_array_len 上限を超過しました",
                            )
                            .with_position(pos.line, pos.column, pos.offset));
                        }
                        items.push(ScopeNode::new(TableState::DefinedByHeader(new_header_id)));
                    }
                    _ => {
                        return Err(TomlError::new(
                            TomlErrorKind::KeyConflict,
                            "既存キーをテーブル配列 [[...]] として再定義できません",
                        )
                        .with_position(pos.line, pos.column, pos.offset)
                        .with_key_path(path::format_dotted_path(segments)));
                    }
                }
            } else if !node.children.contains_key(seg) {
                node.children.insert(
                    seg.clone(),
                    ScopeEntry::Table(ScopeNode::new(TableState::DefinedByHeader(new_header_id))),
                );
            } else {
                let Some(entry) = node.children.get_mut(seg) else {
                    return Err(TomlError::new(
                        TomlErrorKind::TableRedefinition,
                        "テーブル状態を取得できませんでした",
                    )
                    .with_position(pos.line, pos.column, pos.offset));
                };
                match entry {
                    ScopeEntry::Table(sub) => match sub.state {
                        TableState::ImplicitByHeader => {
                            sub.state = TableState::DefinedByHeader(new_header_id);
                        }
                        TableState::InlineFrozen => {
                            return Err(TomlError::new(
                                TomlErrorKind::InlineTableFrozen,
                                "インラインテーブルを見出しで再定義できません",
                            )
                            .with_position(pos.line, pos.column, pos.offset)
                            .with_key_path(path::format_dotted_path(segments)));
                        }
                        TableState::DefinedByHeader(_) | TableState::DefinedByDottedKey(_) => {
                            return Err(TomlError::new(
                                TomlErrorKind::TableRedefinition,
                                "既に定義済みのテーブルを再定義できません",
                            )
                            .with_position(pos.line, pos.column, pos.offset)
                            .with_key_path(path::format_dotted_path(segments)));
                        }
                    },
                    _ => {
                        return Err(TomlError::new(
                            TomlErrorKind::KeyConflict,
                            "既存キーまたは配列をテーブル見出しで再定義できません",
                        )
                        .with_position(pos.line, pos.column, pos.offset)
                        .with_key_path(path::format_dotted_path(segments)));
                    }
                }
            }
        }

        self.active_header_path = segments.to_vec();
        self.current_header_id = new_header_id;
        Ok(())
    }

    /// 現在の見出し配下へキー定義（ドットキー含む）を検証・登録します。
    pub(crate) fn insert_key_in_active_section(
        &mut self,
        segments: &[String],
        is_inline_table: bool,
        is_static_array: bool,
        pos: SourcePos,
    ) -> TomlResult<()> {
        let total_depth = self.active_header_path.len().saturating_add(segments.len());
        self.check_depth(total_depth, pos)?;
        let last_idx = segments.len().checked_sub(1).ok_or_else(|| {
            TomlError::new(TomlErrorKind::SyntaxError, "空のキーです")
                .with_position(pos.line, pos.column, pos.offset)
        })?;
        self.count_key(pos)?;

        let cur_hdr_id = self.current_header_id;
        let mut node = &mut self.root;
        for seg in &self.active_header_path {
            let Some(entry) = node.children.get_mut(seg) else {
                return Err(TomlError::new(
                    TomlErrorKind::TableRedefinition,
                    "現在の見出しスコープが破損しています",
                )
                .with_position(pos.line, pos.column, pos.offset));
            };
            node = match entry {
                ScopeEntry::Table(sub) => sub,
                ScopeEntry::ArrayOfTables(items) => items.last_mut().ok_or_else(|| {
                    TomlError::new(
                        TomlErrorKind::TableRedefinition,
                        "テーブル配列の最新要素が存在しません",
                    )
                    .with_position(pos.line, pos.column, pos.offset)
                })?,
                _ => {
                    return Err(TomlError::new(
                        TomlErrorKind::KeyConflict,
                        "現在の見出しスコープがテーブルではありません",
                    )
                    .with_position(pos.line, pos.column, pos.offset));
                }
            };
        }

        for (idx, seg) in segments.iter().enumerate() {
            if idx < last_idx {
                if !node.children.contains_key(seg) {
                    node.children.insert(
                        seg.clone(),
                        ScopeEntry::Table(ScopeNode::new(TableState::DefinedByDottedKey(
                            cur_hdr_id,
                        ))),
                    );
                }
                let Some(entry) = node.children.get_mut(seg) else {
                    return Err(TomlError::new(
                        TomlErrorKind::KeyConflict,
                        "ドットキーの中間テーブルを取得できませんでした",
                    )
                    .with_position(pos.line, pos.column, pos.offset));
                };
                node = match entry {
                    ScopeEntry::Table(sub) => match sub.state {
                        TableState::ImplicitByHeader => {
                            sub.state = TableState::DefinedByDottedKey(cur_hdr_id);
                            sub
                        }
                        TableState::DefinedByHeader(hid) | TableState::DefinedByDottedKey(hid) => {
                            if hid == cur_hdr_id {
                                sub
                            } else {
                                return Err(TomlError::new(
                                    TomlErrorKind::TableRedefinition,
                                    "別見出しスコープで定義されたテーブルへドットキーを追記できません",
                                )
                                .with_position(pos.line, pos.column, pos.offset)
                                .with_key_path(path::format_dotted_path(segments)));
                            }
                        }
                        TableState::InlineFrozen => {
                            return Err(TomlError::new(
                                TomlErrorKind::InlineTableFrozen,
                                "インラインテーブルへドットキーを追記できません",
                            )
                            .with_position(pos.line, pos.column, pos.offset)
                            .with_key_path(path::format_dotted_path(segments)));
                        }
                    },
                    ScopeEntry::ArrayOfTables(_) => {
                        return Err(TomlError::new(
                            TomlErrorKind::KeyConflict,
                            "テーブル配列へドットキーで直接書き込むことはできません",
                        )
                        .with_position(pos.line, pos.column, pos.offset)
                        .with_key_path(path::format_dotted_path(segments)));
                    }
                    ScopeEntry::Scalar | ScopeEntry::StaticArray => {
                        return Err(TomlError::new(
                            TomlErrorKind::KeyConflict,
                            "既存スカラーまたは配列配下へドットキーを定義できません",
                        )
                        .with_position(pos.line, pos.column, pos.offset)
                        .with_key_path(path::format_dotted_path(segments)));
                    }
                };
                continue;
            }

            if node.children.contains_key(seg) {
                return Err(TomlError::new(
                    TomlErrorKind::DuplicateKey,
                    "同一スコープ内でキーが重複定義されています",
                )
                .with_position(pos.line, pos.column, pos.offset)
                .with_key_path(path::format_dotted_path(segments)));
            }
            let entry = if is_inline_table {
                ScopeEntry::Table(ScopeNode::new(TableState::InlineFrozen))
            } else if is_static_array {
                ScopeEntry::StaticArray
            } else {
                ScopeEntry::Scalar
            };
            node.children.insert(seg.clone(), entry);
        }

        Ok(())
    }
}
