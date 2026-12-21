use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::doc_decor::{
    extract_comment_lines, format_comment_block, remove_in_doc_inline, replace_comment_in_decor,
    set_in_doc_inline, validate_decor_text, validate_inline_comment,
};
use crate::doc_model::{
    DocEntry, DocNewline, DocSection, DocSectionKind, DocValue, LineSuffix, TomlDocument,
};
use crate::error::{TomlError, TomlErrorKind, TomlResult};
use crate::options::{ParseOptions, SerializeOptions};
use crate::path;
use crate::serializer;
use crate::table::TomlTable;
use crate::value::TomlValue;

enum EntryMatch {
    DirectEntry {
        sec_idx: usize,
        entry_idx: usize,
    },
    InlineField {
        sec_idx: usize,
        entry_idx: usize,
        sub_path: Vec<String>,
    },
    ValueSubPath {
        sec_idx: usize,
        entry_idx: usize,
        sub_path: Vec<String>,
    },
}

impl TomlDocument {
    /// ドットパスから値の複製を取得します。
    pub fn get_path(&self, dotted_path: &str) -> Option<TomlValue> {
        let table = self.to_table();
        table.get_path(dotted_path).cloned()
    }

    /// ドットパスから値を取得します（不在時は `KeyNotFound`）。
    pub fn try_get_path(&self, dotted_path: &str) -> TomlResult<TomlValue> {
        let segments = path::parse_dotted_path(dotted_path)?;
        let table = self.to_table();
        path::get_in_table(&table, &segments)
            .cloned()
            .ok_or_else(|| {
                TomlError::new(
                    TomlErrorKind::KeyNotFound,
                    "指定されたパスがドキュメント内に存在しません",
                )
                .with_key_path(path::format_dotted_path(&segments))
            })
    }

    /// 指定ドットパスが存在するかを判定します。
    pub fn contains_path(&self, dotted_path: &str) -> bool {
        self.get_path(dotted_path).is_some()
    }

    /// 既存コメント・他キーの元リテラル表記を破壊せず、ドットパスへ値を設定します。
    pub fn set_path(&mut self, dotted_path: &str, value: impl Into<TomlValue>) -> TomlResult<()> {
        self.set_path_value(dotted_path, value.into())
    }

    fn set_path_value(&mut self, dotted_path: &str, value: TomlValue) -> TomlResult<()> {
        let segments = path::parse_dotted_path(dotted_path)?;

        if let Some(found) = self.find_entry_match(&segments) {
            match found {
                EntryMatch::DirectEntry { sec_idx, entry_idx } => {
                    if let Some(entry) = self
                        .sections
                        .get_mut(sec_idx)
                        .and_then(|s| s.entries.get_mut(entry_idx))
                    {
                        entry.value = DocValue::from_formatted(value);
                    }
                    return Ok(());
                }
                EntryMatch::InlineField {
                    sec_idx,
                    entry_idx,
                    sub_path,
                } => {
                    if let Some(entry) = self
                        .sections
                        .get_mut(sec_idx)
                        .and_then(|s| s.entries.get_mut(entry_idx))
                    {
                        set_in_doc_inline(&mut entry.value, &sub_path, value, self.max_depth)?;
                    }
                    return Ok(());
                }
                EntryMatch::ValueSubPath {
                    sec_idx,
                    entry_idx,
                    sub_path,
                } => {
                    if let Some(entry) = self
                        .sections
                        .get_mut(sec_idx)
                        .and_then(|s| s.entries.get_mut(entry_idx))
                    {
                        let Some(tbl) = entry.value.value.as_table_mut() else {
                            return Err(TomlError::new(
                                TomlErrorKind::KeyConflict,
                                "途中キーがテーブルではないため子キーを設定できません",
                            )
                            .with_key_path(path::format_dotted_path(&segments)));
                        };
                        path::set_in_table(tbl, &sub_path, value)?;
                        entry.value.raw = None;
                        entry.value.inline_table = None;
                    }
                    return Ok(());
                }
            }
        }

        // 途中が非テーブルのスカラー値・配列で衝突していないか検査
        let table_snapshot = self.to_table();
        if let Some(parent_segs) = segments
            .len()
            .checked_sub(1)
            .and_then(|n| segments.get(..n))
        {
            for len in 1..=parent_segs.len() {
                if let Some(prefix) = parent_segs.get(..len)
                    && let Some(existing) = path::get_in_table(&table_snapshot, prefix)
                    && !existing.is_table()
                {
                    return Err(TomlError::new(
                        TomlErrorKind::KeyConflict,
                        "途中キーがテーブルではないため子キーを追加できません",
                    )
                    .with_key_path(path::format_dotted_path(&segments)));
                }
            }
        }

        let last_seg = segments
            .last()
            .cloned()
            .ok_or_else(|| TomlError::new(TomlErrorKind::InvalidPath, "空のパスです"))?;

        // 既存インラインテーブルまたはテーブル値の親エントリがあればそこへ追加
        if segments.len() >= 2 {
            for prefix_len in (1..segments.len()).rev() {
                let prefix = segments.get(..prefix_len).unwrap_or(&[]);
                let suffix = segments.get(prefix_len..).unwrap_or(&[]);
                if let Some(EntryMatch::DirectEntry { sec_idx, entry_idx }) =
                    self.find_entry_match(prefix)
                    && let Some(entry) = self
                        .sections
                        .get_mut(sec_idx)
                        .and_then(|s| s.entries.get_mut(entry_idx))
                {
                    if entry.value.inline_table.is_some() {
                        set_in_doc_inline(&mut entry.value, suffix, value, self.max_depth)?;
                        return Ok(());
                    }
                    if let Some(tbl) = entry.value.value.as_table_mut() {
                        path::set_in_table(tbl, suffix, value)?;
                        entry.value.raw = None;
                        return Ok(());
                    }
                    return Err(TomlError::new(
                        TomlErrorKind::KeyConflict,
                        "親キーがテーブルではないため子キーを追加できません",
                    )
                    .with_key_path(path::format_dotted_path(&segments)));
                }
            }
        }

        // 1 階層キーは Root セクション末尾へ、複数階層キーは対応する既存 [section] 末尾へ追記
        let parent_segs = segments
            .len()
            .checked_sub(1)
            .and_then(|n| segments.get(..n))
            .unwrap_or(&[]);

        if parent_segs.is_empty() {
            let nl = self.preferred_section_newline(0);
            self.append_entry_to_section(
                0,
                DocEntry {
                    leading_decor: String::new(),
                    key_segments: vec![last_seg.clone()],
                    key_raw: path::format_key_segment(&last_seg),
                    eq_raw: String::from(" = "),
                    value: DocValue::from_formatted(value),
                    line_suffix: LineSuffix::default(),
                    newline: nl,
                },
            );
            return Ok(());
        }

        if let Some(sec_idx) = self.find_last_table_section(parent_segs) {
            let nl = self.preferred_section_newline(sec_idx);
            self.append_entry_to_section(
                sec_idx,
                DocEntry {
                    leading_decor: String::new(),
                    key_segments: vec![last_seg.clone()],
                    key_raw: path::format_key_segment(&last_seg),
                    eq_raw: String::from(" = "),
                    value: DocValue::from_formatted(value),
                    line_suffix: LineSuffix::default(),
                    newline: nl,
                },
            );
            return Ok(());
        }

        // 新規 [section] を末尾（trailing_decor 直前）へ追加
        let nl_enum = self.default_newline;
        let nl_doc = DocNewline::from_line_ending(nl_enum);
        let needs_leading_blank = self.ensure_last_has_newline();
        let leading_decor = if needs_leading_blank {
            String::from(nl_enum.as_str())
        } else {
            String::new()
        };
        let header_raw = format!("[{}]", path::format_dotted_path(parent_segs));
        self.sections.push(DocSection {
            kind: DocSectionKind::Table,
            leading_decor,
            header_segments: parent_segs.to_vec(),
            header_raw,
            line_suffix: LineSuffix::default(),
            newline: nl_doc,
            entries: vec![DocEntry {
                leading_decor: String::new(),
                key_segments: vec![last_seg.clone()],
                key_raw: path::format_key_segment(&last_seg),
                eq_raw: String::from(" = "),
                value: DocValue::from_formatted(value),
                line_suffix: LineSuffix::default(),
                newline: nl_doc,
            }],
        });
        Ok(())
    }

    /// 指定ドットパスのキー（またはインラインテーブル内フィールド）を削除し、元の値を返します。
    pub fn remove_path(&mut self, dotted_path: &str) -> TomlResult<Option<TomlValue>> {
        let segments = path::parse_dotted_path(dotted_path)?;
        let Some(found) = self.find_entry_match(&segments) else {
            return Ok(None);
        };
        match found {
            EntryMatch::DirectEntry { sec_idx, entry_idx } => {
                if let Some(sec) = self.sections.get_mut(sec_idx)
                    && entry_idx < sec.entries.len()
                {
                    let removed = sec.entries.remove(entry_idx);
                    return Ok(Some(removed.value.value));
                }
                Ok(None)
            }
            EntryMatch::InlineField {
                sec_idx,
                entry_idx,
                sub_path,
            } => {
                if let Some(entry) = self
                    .sections
                    .get_mut(sec_idx)
                    .and_then(|s| s.entries.get_mut(entry_idx))
                {
                    return Ok(remove_in_doc_inline(&mut entry.value, &sub_path));
                }
                Ok(None)
            }
            EntryMatch::ValueSubPath {
                sec_idx,
                entry_idx,
                sub_path,
            } => {
                if let Some(entry) = self
                    .sections
                    .get_mut(sec_idx)
                    .and_then(|s| s.entries.get_mut(entry_idx))
                    && let Some(tbl) = entry.value.value.as_table_mut()
                {
                    let removed = path::remove_in_table(tbl, &sub_path);
                    if removed.is_some() {
                        entry.value.raw = None;
                        entry.value.inline_table = None;
                    }
                    return Ok(removed);
                }
                Ok(None)
            }
        }
    }

    /// 新しい `[section]` 見出しを追加します（既存なら `Ok(false)`、新規追加なら `Ok(true)`）。
    pub fn add_section(&mut self, section_path: &str) -> TomlResult<bool> {
        let segs = path::parse_dotted_path(section_path)?;
        if self.find_last_table_section(&segs).is_some() {
            return Ok(false);
        }
        let table = self.to_table();
        if path::get_in_table(&table, &segs).is_some() {
            return Err(TomlError::new(
                TomlErrorKind::KeyConflict,
                "同名のキーまたはインラインテーブルが既に存在します",
            )
            .with_key_path(path::format_dotted_path(&segs)));
        }
        let nl_enum = self.default_newline;
        let nl_doc = DocNewline::from_line_ending(nl_enum);
        let needs_blank = self.ensure_last_has_newline();
        let leading_decor = if needs_blank {
            String::from(nl_enum.as_str())
        } else {
            String::new()
        };
        let header_raw = format!("[{}]", path::format_dotted_path(&segs));
        self.sections.push(DocSection {
            kind: DocSectionKind::Table,
            leading_decor,
            header_segments: segs,
            header_raw,
            line_suffix: LineSuffix::default(),
            newline: nl_doc,
            entries: Vec::new(),
        });
        Ok(true)
    }

    /// 指定パス（キーまたは `[section]`）の直前コメントテキストを取得します。
    pub fn leading_comment(&self, dotted_path: &str) -> TomlResult<Option<String>> {
        let decor = self.leading_decor(dotted_path)?;
        Ok(decor.and_then(extract_comment_lines))
    }

    /// 指定パス（キーまたは `[section]`）の直前コメントを設定または削除します（先頭空行は保持）。
    pub fn set_leading_comment(
        &mut self,
        dotted_path: &str,
        comment: Option<&str>,
    ) -> TomlResult<()> {
        let nl = self.default_newline.as_str();
        let formatted_comment = match comment {
            Some(text) => Some(format_comment_block(text, nl)?),
            None => None,
        };
        let segs = path::parse_dotted_path(dotted_path)?;
        if let Some(EntryMatch::DirectEntry { sec_idx, entry_idx }) = self.find_entry_match(&segs)
            && let Some(entry) = self
                .sections
                .get_mut(sec_idx)
                .and_then(|s| s.entries.get_mut(entry_idx))
        {
            entry.leading_decor =
                replace_comment_in_decor(&entry.leading_decor, formatted_comment.as_deref());
            return Ok(());
        }
        if let Some(sec_idx) = self.find_last_table_section(&segs)
            && let Some(sec) = self.sections.get_mut(sec_idx)
        {
            sec.leading_decor =
                replace_comment_in_decor(&sec.leading_decor, formatted_comment.as_deref());
            return Ok(());
        }
        Err(TomlError::new(
            TomlErrorKind::KeyNotFound,
            "コメント対象のキーまたはセクションが見つかりません",
        )
        .with_key_path(path::format_dotted_path(&segs)))
    }

    /// 指定パス（キーまたは `[section]`）の行末インラインコメントを取得します。
    pub fn inline_comment(&self, dotted_path: &str) -> TomlResult<Option<String>> {
        let segs = path::parse_dotted_path(dotted_path)?;
        if let Some(EntryMatch::DirectEntry { sec_idx, entry_idx }) = self.find_entry_match(&segs)
            && let Some(entry) = self
                .sections
                .get(sec_idx)
                .and_then(|s| s.entries.get(entry_idx))
        {
            return Ok(entry.line_suffix.comment_text());
        }
        if let Some(sec_idx) = self.find_last_table_section(&segs)
            && let Some(sec) = self.sections.get(sec_idx)
        {
            return Ok(sec.line_suffix.comment_text());
        }
        Err(TomlError::new(
            TomlErrorKind::KeyNotFound,
            "インラインコメント対象のキーまたはセクションが見つかりません",
        )
        .with_key_path(path::format_dotted_path(&segs)))
    }

    /// 指定パス（キーまたは `[section]`）の行末インラインコメントを設定または削除します。
    pub fn set_inline_comment(
        &mut self,
        dotted_path: &str,
        comment: Option<&str>,
    ) -> TomlResult<()> {
        let new_suffix = match comment {
            None => LineSuffix::default(),
            Some(text) => {
                validate_inline_comment(text)?;
                let c = if text.starts_with('#') {
                    String::from(text)
                } else {
                    format!("# {text}")
                };
                LineSuffix {
                    ws: String::from(" "),
                    comment: Some(c),
                }
            }
        };
        let segs = path::parse_dotted_path(dotted_path)?;
        if let Some(EntryMatch::DirectEntry { sec_idx, entry_idx }) = self.find_entry_match(&segs)
            && let Some(entry) = self
                .sections
                .get_mut(sec_idx)
                .and_then(|s| s.entries.get_mut(entry_idx))
        {
            entry.line_suffix = new_suffix;
            return Ok(());
        }
        if let Some(sec_idx) = self.find_last_table_section(&segs)
            && let Some(sec) = self.sections.get_mut(sec_idx)
        {
            sec.line_suffix = new_suffix;
            return Ok(());
        }
        Err(TomlError::new(
            TomlErrorKind::KeyNotFound,
            "インラインコメント対象のキーまたはセクションが見つかりません",
        )
        .with_key_path(path::format_dotted_path(&segs)))
    }

    /// 指定パス（キーまたは `[section]`）の生 `leading_decor` を取得します。
    pub fn leading_decor(&self, dotted_path: &str) -> TomlResult<Option<&str>> {
        let segs = path::parse_dotted_path(dotted_path)?;
        if let Some(EntryMatch::DirectEntry { sec_idx, entry_idx }) = self.find_entry_match(&segs)
            && let Some(entry) = self
                .sections
                .get(sec_idx)
                .and_then(|s| s.entries.get(entry_idx))
        {
            return Ok(Some(entry.leading_decor.as_str()));
        }
        if let Some(sec_idx) = self.find_last_table_section(&segs)
            && let Some(sec) = self.sections.get(sec_idx)
        {
            return Ok(Some(sec.leading_decor.as_str()));
        }
        Err(TomlError::new(
            TomlErrorKind::KeyNotFound,
            "トリビア対象のキーまたはセクションが見つかりません",
        )
        .with_key_path(path::format_dotted_path(&segs)))
    }

    /// 指定パス（キーまたは `[section]`）の生 `leading_decor` を検証付きで設定します。
    pub fn set_leading_decor(&mut self, dotted_path: &str, decor: &str) -> TomlResult<()> {
        validate_decor_text(decor)?;
        let segs = path::parse_dotted_path(dotted_path)?;
        if let Some(EntryMatch::DirectEntry { sec_idx, entry_idx }) = self.find_entry_match(&segs)
            && let Some(entry) = self
                .sections
                .get_mut(sec_idx)
                .and_then(|s| s.entries.get_mut(entry_idx))
        {
            entry.leading_decor = String::from(decor);
            return Ok(());
        }
        if let Some(sec_idx) = self.find_last_table_section(&segs)
            && let Some(sec) = self.sections.get_mut(sec_idx)
        {
            sec.leading_decor = String::from(decor);
            return Ok(());
        }
        Err(TomlError::new(
            TomlErrorKind::KeyNotFound,
            "トリビア対象のキーまたはセクションが見つかりません",
        )
        .with_key_path(path::format_dotted_path(&segs)))
    }

    /// ファイル末尾のトリビア（コメント・空行）を取得します。
    pub fn trailing_decor(&self) -> &str {
        &self.trailing_decor
    }

    /// ファイル末尾のトリビアを検証付きで設定します。
    pub fn set_trailing_decor(&mut self, decor: &str) -> TomlResult<()> {
        validate_decor_text(decor)?;
        self.trailing_decor = String::from(decor);
        Ok(())
    }

    /// 第 1 層 `TomlTable` へ変換します。
    pub fn to_table(&self) -> TomlTable {
        let mut root = TomlTable::new();
        for sec in &self.sections {
            match sec.kind {
                DocSectionKind::Root => {}
                DocSectionKind::Table => {
                    let _ = ensure_table_path(&mut root, &sec.header_segments, false);
                }
                DocSectionKind::ArrayOfTables => {
                    let _ = ensure_table_path(&mut root, &sec.header_segments, true);
                }
            }
            for entry in &sec.entries {
                if let Some(target) =
                    resolve_section_table_mut(&mut root, &sec.header_segments, sec.kind)
                {
                    let _ =
                        path::set_in_table(target, &entry.key_segments, entry.value.value.clone());
                }
            }
        }
        root
    }

    /// 第 1 層 `TomlTable` から正規シリアライズ形式で `TomlDocument` を構築します。
    pub fn from_table(table: &TomlTable) -> TomlResult<Self> {
        Self::from_table_with(table, &SerializeOptions::default())
    }

    /// オプション付きで第 1 層 `TomlTable` から `TomlDocument` を構築します。
    pub fn from_table_with(table: &TomlTable, options: &SerializeOptions) -> TomlResult<Self> {
        let serialized = serializer::to_string_with(table, options)?;
        let parse_opts = ParseOptions::default();
        Self::parse_with(&serialized, &parse_opts)
    }

    fn find_last_table_section(&self, header_segs: &[String]) -> Option<usize> {
        self.sections
            .iter()
            .enumerate()
            .rev()
            .find(|(_, s)| s.kind == DocSectionKind::Table && s.header_segments == header_segs)
            .map(|(idx, _)| idx)
    }

    fn find_entry_match(&self, target: &[String]) -> Option<EntryMatch> {
        for (sec_idx, sec) in self.sections.iter().enumerate() {
            if sec.kind == DocSectionKind::ArrayOfTables {
                continue;
            }
            let prefix_len = sec.header_segments.len();
            if target.len() <= prefix_len {
                continue;
            }
            if target.get(..prefix_len) != Some(sec.header_segments.as_slice()) {
                continue;
            }
            let rel = target.get(prefix_len..)?;
            for (entry_idx, entry) in sec.entries.iter().enumerate() {
                if entry.key_segments == rel {
                    return Some(EntryMatch::DirectEntry { sec_idx, entry_idx });
                }
                if rel.len() > entry.key_segments.len()
                    && rel.get(..entry.key_segments.len()) == Some(entry.key_segments.as_slice())
                {
                    let sub_path = rel.get(entry.key_segments.len()..)?.to_vec();
                    if entry.value.inline_table.is_some() {
                        return Some(EntryMatch::InlineField {
                            sec_idx,
                            entry_idx,
                            sub_path,
                        });
                    }
                    if entry.value.value.is_table() {
                        return Some(EntryMatch::ValueSubPath {
                            sec_idx,
                            entry_idx,
                            sub_path,
                        });
                    }
                }
            }
        }
        None
    }

    fn preferred_section_newline(&self, sec_idx: usize) -> DocNewline {
        if let Some(sec) = self.sections.get(sec_idx) {
            if let Some(last_entry) = sec.entries.last()
                && last_entry.newline != DocNewline::None
            {
                return last_entry.newline;
            }
            if sec.newline != DocNewline::None {
                return sec.newline;
            }
        }
        DocNewline::from_line_ending(self.default_newline)
    }

    fn append_entry_to_section(&mut self, sec_idx: usize, entry: DocEntry) {
        let fallback_nl = DocNewline::from_line_ending(self.default_newline);
        let Some(sec) = self.sections.get_mut(sec_idx) else {
            return;
        };
        if let Some(last_entry) = sec.entries.last_mut() {
            if last_entry.newline == DocNewline::None {
                last_entry.newline = fallback_nl;
            }
        } else if sec.kind != DocSectionKind::Root && sec.newline == DocNewline::None {
            sec.newline = fallback_nl;
        }
        sec.entries.push(entry);
    }

    fn ensure_last_has_newline(&mut self) -> bool {
        let fallback_nl = DocNewline::from_line_ending(self.default_newline);
        let Some(last_sec) = self.sections.last_mut() else {
            return false;
        };
        let has_content = last_sec.kind != DocSectionKind::Root || !last_sec.entries.is_empty();
        if !has_content {
            return false;
        }
        if !self.trailing_decor.is_empty() {
            if !self.trailing_decor.ends_with('\n') {
                self.trailing_decor.push_str(self.default_newline.as_str());
            }
            return true;
        }
        if let Some(last_entry) = last_sec.entries.last_mut() {
            if last_entry.newline == DocNewline::None {
                last_entry.newline = fallback_nl;
            }
        } else if last_sec.newline == DocNewline::None {
            last_sec.newline = fallback_nl;
        }
        true
    }
}

fn ensure_table_path(root: &mut TomlTable, segs: &[String], is_array: bool) -> Option<()> {
    let last_idx = segs.len().checked_sub(1)?;
    let mut cur = root;
    for (idx, seg) in segs.iter().enumerate() {
        if idx < last_idx {
            if !cur.contains_key(seg) {
                cur.insert(seg.clone(), TomlValue::Table(TomlTable::new()));
            }
            cur = match cur.get_mut(seg)? {
                TomlValue::Table(t) => t,
                TomlValue::Array(arr) => arr.last_mut()?.as_table_mut()?,
                _ => return None,
            };
        } else if is_array {
            if !cur.contains_key(seg) {
                cur.insert(
                    seg.clone(),
                    TomlValue::Array(vec![TomlValue::Table(TomlTable::new())]),
                );
            } else if let Some(TomlValue::Array(arr)) = cur.get_mut(seg) {
                arr.push(TomlValue::Table(TomlTable::new()));
            }
        } else if !cur.contains_key(seg) {
            cur.insert(seg.clone(), TomlValue::Table(TomlTable::new()));
        }
    }
    Some(())
}

fn resolve_section_table_mut<'a>(
    root: &'a mut TomlTable,
    segs: &[String],
    kind: DocSectionKind,
) -> Option<&'a mut TomlTable> {
    let mut cur = root;
    let len = segs.len();
    for (idx, seg) in segs.iter().enumerate() {
        let is_last = idx.saturating_add(1) == len;
        cur = match cur.get_mut(seg)? {
            TomlValue::Table(t) if !(is_last && kind == DocSectionKind::ArrayOfTables) => t,
            TomlValue::Array(arr) => arr.last_mut()?.as_table_mut()?,
            _ => return None,
        };
    }
    Some(cur)
}
