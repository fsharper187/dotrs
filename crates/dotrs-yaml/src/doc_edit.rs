use alloc::string::String;
use alloc::vec::Vec;
#[cfg(feature = "fs")]
use dotrs_core::System::IO::AsPath;
use dotrs_core::System::IO::{Read, Write};

use crate::doc_decor::{
    DocNewline, extract_comment_lines, format_comment_block, replace_comment_in_trivia,
    validate_inline_comment,
};
use crate::doc_emit::{build_doc_value_node, build_entry_shape, format_new_map_key, make_spaces};
use crate::doc_model::{
    DocBlockEntry, DocBlockMap, DocFlowMapEntry, DocNode, DocNodeKind, DocScalarStyle,
    DocValueShape, YamlDocument, YamlDocumentStream,
};
use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::io;
use crate::options::{LineEnding, YamlEmitOptions, YamlParseOptions};
use crate::parser_block;
use crate::path;
use crate::serializer;
use crate::value::YamlValue;

impl YamlDocument {
    /// アンカー・エイリアス・`<<` マージ解決済みの第 1 層 `YamlValue` を生成します。
    pub fn to_value(&self) -> YamlResult<YamlValue> {
        self.to_value_with_options(&YamlParseOptions::default())
    }

    /// オプション付きで解決済みの第 1 層 `YamlValue` を生成します。
    pub fn to_value_with_options(&self, options: &YamlParseOptions) -> YamlResult<YamlValue> {
        let text = self.to_yaml_string();
        parser_block::parse_with_options(&text, options)
    }

    /// パスで解決済みの値コピーを取得します。
    pub fn get_path(&self, path_str: &str) -> Option<YamlValue> {
        let val = self.to_value().ok()?;
        val.get_path(path_str).cloned()
    }

    /// パスが存在するかを返します。
    pub fn contains_path(&self, path_str: &str) -> bool {
        self.get_path(path_str).is_some()
    }

    /// 他箇所のコメント・アンカー・`|` リテラル・改行コードを破壊せずに値を更新・追加します。
    pub fn set_path(&mut self, path_str: &str, value: impl Into<YamlValue>) -> YamlResult<()> {
        let segs = path::parse_path(path_str)?;
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let line_ending = self.default_newline;
        set_in_doc_node(&mut self.root, &refs, value.into(), 0, line_ending, false)
    }

    /// 他箇所のコメント・アンカー・改行を壊さずに指定パスのキーまたは要素を削除します。
    pub fn remove_path(&mut self, path_str: &str) -> YamlResult<bool> {
        let segs = path::parse_path(path_str)?;
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        Ok(remove_in_doc_node(&mut self.root, &refs))
    }

    /// 指定パスの先行コメントテキストを取得します。
    pub fn leading_comment(&self, path_str: &str) -> YamlResult<Option<String>> {
        let segs = path::parse_path(path_str)?;
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        Ok(
            find_entry_ref(&self.root, &refs)
                .and_then(|e| extract_comment_lines(&e.leading_trivia)),
        )
    }

    /// 指定パスの先行コメントを設定または削除します（先頭空行・インデント・改行を保持）。
    pub fn set_leading_comment(&mut self, path_str: &str, comment: Option<&str>) -> YamlResult<()> {
        let segs = path::parse_path(path_str)?;
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let nl = self.default_newline.as_str();
        let Some(entry) = find_entry_mut(&mut self.root, &refs) else {
            return Err(YamlError::new(
                YamlErrorKind::KeyNotFound,
                "コメント設定対象のキーが見つかりません",
            )
            .with_key_path(String::from(path_str)));
        };
        let block = match comment {
            Some(text) => Some(format_comment_block(text, &entry.indent_raw, nl)?),
            None => None,
        };
        entry.leading_trivia = replace_comment_in_trivia(&entry.leading_trivia, block.as_deref());
        Ok(())
    }

    /// 指定パスの行末インラインコメントテキストを取得します。
    pub fn inline_comment(&self, path_str: &str) -> YamlResult<Option<String>> {
        let segs = path::parse_path(path_str)?;
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let Some(entry) = find_entry_ref(&self.root, &refs) else {
            return Ok(None);
        };
        Ok(match &entry.value_shape {
            DocValueShape::Inline { line_suffix, .. } => line_suffix.comment_text(),
            DocValueShape::NextLine { header_suffix, .. } => header_suffix.comment_text(),
        })
    }

    /// 指定パスの行末インラインコメントを設定または削除します。
    pub fn set_inline_comment(&mut self, path_str: &str, comment: Option<&str>) -> YamlResult<()> {
        if let Some(text) = comment {
            validate_inline_comment(text)?;
        }
        let segs = path::parse_path(path_str)?;
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let Some(entry) = find_entry_mut(&mut self.root, &refs) else {
            return Err(YamlError::new(
                YamlErrorKind::KeyNotFound,
                "インラインコメント設定対象のキーが見つかりません",
            )
            .with_key_path(String::from(path_str)));
        };
        match &mut entry.value_shape {
            DocValueShape::Inline { line_suffix, .. } => line_suffix.set_comment_text(comment),
            DocValueShape::NextLine { header_suffix, .. } => {
                header_suffix.set_comment_text(comment)
            }
        }
    }

    /// 任意の `Read` ストリームから無損失 `YamlDocument` を読み込みます。
    pub fn read_from<R: Read>(reader: &mut R) -> YamlResult<Self> {
        Self::read_from_with_options(reader, &YamlParseOptions::default())
    }

    /// オプション付きで `Read` ストリームから無損失 `YamlDocument` を読み込みます。
    pub fn read_from_with_options<R: Read>(
        reader: &mut R,
        options: &YamlParseOptions,
    ) -> YamlResult<Self> {
        let text = io::read_bounded_string(reader, options.quota.max_input_bytes)?;
        Self::parse_with_options(&text, options)
    }

    /// 無損失 `YamlDocument` を任意の `Write` ストリームへ書き出します。
    pub fn write_to<W: Write>(&self, writer: &mut W) -> YamlResult<()> {
        let text = self.to_yaml_string();
        io::write_all_str(writer, &text)
    }

    /// ファイルから無損失 `YamlDocument` を読み込みます。
    #[cfg(feature = "fs")]
    pub fn load_file(path: impl AsPath) -> YamlResult<Self> {
        Self::load_file_with_options(path, &YamlParseOptions::default())
    }

    /// オプション付きでファイルから無損失 `YamlDocument` を読み込みます。
    #[cfg(feature = "fs")]
    pub fn load_file_with_options(
        path: impl AsPath,
        options: &YamlParseOptions,
    ) -> YamlResult<Self> {
        let text = io::read_file_bounded(path.as_path().as_str(), options.quota.max_input_bytes)?;
        Self::parse_with_options(&text, options)
    }

    /// 無損失 `YamlDocument` をファイルへ書き出します。
    #[cfg(feature = "fs")]
    pub fn save_file(&self, path: impl AsPath) -> YamlResult<()> {
        let text = self.to_yaml_string();
        dotrs_core::System::IO::File::write_all_text(path, &text).map_err(YamlError::from)
    }

    /// 無損失 `YamlDocument` を一時ファイル経由で原子的に保存します。
    #[cfg(feature = "fs")]
    pub fn save_atomic_file(&self, path: impl AsPath) -> YamlResult<()> {
        let text = self.to_yaml_string();
        dotrs_core::System::IO::File::write_atomic_text(path, &text).map_err(YamlError::from)
    }
}

impl YamlDocumentStream {
    /// 全ドキュメントをアンカー/`<<` 解決済みの第 1 層 `Vec<YamlValue>` として取得します。
    pub fn to_values(&self) -> YamlResult<Vec<YamlValue>> {
        self.to_values_with_options(&YamlParseOptions::default())
    }

    /// オプション付きで全ドキュメントを解決済み `Vec<YamlValue>` として取得します。
    pub fn to_values_with_options(&self, options: &YamlParseOptions) -> YamlResult<Vec<YamlValue>> {
        let text = self.to_yaml_string();
        parser_block::parse_all_with_options(&text, options)
    }

    /// 任意の `Read` ストリームから無損失 `YamlDocumentStream` を読み込みます。
    pub fn read_from<R: Read>(reader: &mut R) -> YamlResult<Self> {
        Self::read_from_with_options(reader, &YamlParseOptions::default())
    }

    /// オプション付きで `Read` ストリームから読み込みます。
    pub fn read_from_with_options<R: Read>(
        reader: &mut R,
        options: &YamlParseOptions,
    ) -> YamlResult<Self> {
        let text = io::read_bounded_string(reader, options.quota.max_input_bytes)?;
        Self::parse_with_options(&text, options)
    }

    /// 無損失 `YamlDocumentStream` を任意の `Write` ストリームへ書き出します。
    pub fn write_to<W: Write>(&self, writer: &mut W) -> YamlResult<()> {
        let text = self.to_yaml_string();
        io::write_all_str(writer, &text)
    }

    /// ファイルから無損失 `YamlDocumentStream` を読み込みます。
    #[cfg(feature = "fs")]
    pub fn load_file(path: impl AsPath) -> YamlResult<Self> {
        Self::load_file_with_options(path, &YamlParseOptions::default())
    }

    /// オプション付きでファイルから読み込みます。
    #[cfg(feature = "fs")]
    pub fn load_file_with_options(
        path: impl AsPath,
        options: &YamlParseOptions,
    ) -> YamlResult<Self> {
        let text = io::read_file_bounded(path.as_path().as_str(), options.quota.max_input_bytes)?;
        Self::parse_with_options(&text, options)
    }

    /// 無損失 `YamlDocumentStream` をファイルへ書き出します。
    #[cfg(feature = "fs")]
    pub fn save_file(&self, path: impl AsPath) -> YamlResult<()> {
        let text = self.to_yaml_string();
        dotrs_core::System::IO::File::write_all_text(path, &text).map_err(YamlError::from)
    }

    /// 無損失 `YamlDocumentStream` を一時ファイル経由で原子的に保存します。
    #[cfg(feature = "fs")]
    pub fn save_atomic_file(&self, path: impl AsPath) -> YamlResult<()> {
        let text = self.to_yaml_string();
        dotrs_core::System::IO::File::write_atomic_text(path, &text).map_err(YamlError::from)
    }
}

fn ensure_trailing_newline(entry: &mut DocBlockEntry, line_ending: LineEnding) {
    let nl = DocNewline::from_line_ending(line_ending);
    match &mut entry.value_shape {
        DocValueShape::Inline { value, newline, .. } => {
            if !value.is_raw_block_scalar() && *newline == DocNewline::None {
                *newline = nl;
            }
        }
        DocValueShape::NextLine { value, .. } => match &mut value.kind {
            DocNodeKind::BlockMap(m) => {
                if let Some(last) = m.entries.last_mut() {
                    ensure_trailing_newline(last, line_ending);
                }
            }
            DocNodeKind::BlockSeq(s) => {
                if let Some(last_item) = s.items.last_mut() {
                    ensure_seq_item_newline(last_item, line_ending);
                }
            }
            _ => {}
        },
    }
}

fn ensure_seq_item_newline(item: &mut crate::doc_model::DocBlockSeqItem, line_ending: LineEnding) {
    let nl = DocNewline::from_line_ending(line_ending);
    match &mut item.value_shape {
        DocValueShape::Inline { value, newline, .. } => {
            if !value.is_raw_block_scalar() && *newline == DocNewline::None {
                *newline = nl;
            }
        }
        DocValueShape::NextLine { value, .. } => match &mut value.kind {
            DocNodeKind::BlockMap(m) => {
                if let Some(last) = m.entries.last_mut() {
                    ensure_trailing_newline(last, line_ending);
                }
            }
            DocNodeKind::BlockSeq(s) => {
                if let Some(last_item) = s.items.last_mut() {
                    ensure_seq_item_newline(last_item, line_ending);
                }
            }
            _ => {}
        },
    }
}

fn replace_value_in_shape(
    shape: &mut DocValueShape,
    value: YamlValue,
    parent_indent: usize,
    line_ending: LineEnding,
    keep_props: bool,
) -> YamlResult<()> {
    let nl = DocNewline::from_line_ending(line_ending);
    match shape {
        DocValueShape::Inline {
            sep_raw,
            value: slot,
            line_suffix,
            newline,
        } => {
            let old_props = if keep_props {
                core::mem::take(&mut slot.props_raw)
            } else {
                String::new()
            };
            let existing_nl = if *newline == DocNewline::None {
                nl
            } else {
                *newline
            };
            let is_block_val = matches!(
                value,
                YamlValue::Mapping(ref m) if !m.is_empty()
            ) || matches!(
                value,
                YamlValue::Sequence(ref s) if !s.is_empty()
            );
            if is_block_val {
                let mut child = build_doc_value_node(
                    &value,
                    parent_indent.saturating_add(2),
                    line_ending,
                    false,
                )?;
                child.props_raw = old_props;
                let suffix = core::mem::take(line_suffix);
                *shape = DocValueShape::NextLine {
                    header_props_raw: String::new(),
                    header_suffix: suffix,
                    header_newline: existing_nl,
                    value: child,
                };
            } else {
                let mut child = build_doc_value_node(
                    &value,
                    parent_indent.saturating_add(2),
                    line_ending,
                    false,
                )?;
                child.props_raw = old_props;
                if sep_raw.is_empty() {
                    *sep_raw = String::from(" ");
                }
                *slot = child;
            }
        }
        DocValueShape::NextLine {
            header_props_raw,
            header_suffix,
            header_newline,
            value: slot,
        } => {
            let is_block_val = matches!(
                value,
                YamlValue::Mapping(ref m) if !m.is_empty()
            ) || matches!(
                value,
                YamlValue::Sequence(ref s) if !s.is_empty()
            );
            if is_block_val {
                let child_indent = match &slot.kind {
                    DocNodeKind::BlockMap(m) => m.indent,
                    DocNodeKind::BlockSeq(s) => s.indent,
                    _ => parent_indent.saturating_add(2),
                };
                *slot = build_doc_value_node(&value, child_indent, line_ending, false)?;
            } else {
                let suffix = core::mem::take(header_suffix);
                let nl_keep = if *header_newline == DocNewline::None {
                    nl
                } else {
                    *header_newline
                };
                let mut child = build_doc_value_node(
                    &value,
                    parent_indent.saturating_add(2),
                    line_ending,
                    false,
                )?;
                child.props_raw = core::mem::take(header_props_raw);
                *shape = DocValueShape::Inline {
                    sep_raw: String::from(" "),
                    value: child,
                    line_suffix: suffix,
                    newline: nl_keep,
                };
            }
        }
    }
    Ok(())
}

fn shape_value_mut(shape: &mut DocValueShape) -> &mut DocNode {
    match shape {
        DocValueShape::Inline { value, .. } => value,
        DocValueShape::NextLine { value, .. } => value,
    }
}

fn set_in_doc_node(
    node: &mut DocNode,
    segments: &[&str],
    value: YamlValue,
    parent_indent: usize,
    line_ending: LineEnding,
    in_flow: bool,
) -> YamlResult<()> {
    let Some((&seg, rest)) = segments.split_first() else {
        return Err(YamlError::new(
            YamlErrorKind::InvalidPath,
            "空の探索パスは設定できません",
        ));
    };

    if matches!(node.kind, DocNodeKind::Empty) {
        node.kind = DocNodeKind::BlockMap(DocBlockMap {
            indent: parent_indent,
            entries: Vec::new(),
        });
    }

    match &mut node.kind {
        DocNodeKind::BlockMap(map) => {
            if let Some(entry) = map
                .entries
                .iter_mut()
                .find(|e| e.key_text.as_deref() == Some(seg))
            {
                if rest.is_empty() {
                    return replace_value_in_shape(
                        &mut entry.value_shape,
                        value,
                        map.indent,
                        line_ending,
                        true,
                    );
                }
                return set_in_doc_node(
                    shape_value_mut(&mut entry.value_shape),
                    rest,
                    value,
                    map.indent.saturating_add(2),
                    line_ending,
                    false,
                );
            }
            // 新規エントリ追加（直前エントリの改行を保護）
            if let Some(last) = map.entries.last_mut() {
                ensure_trailing_newline(last, line_ending);
            }
            let new_val = if rest.is_empty() {
                value
            } else {
                let mut root_val = YamlValue::Mapping(crate::mapping::YamlMapping::new());
                path::set_by_segments(&mut root_val, rest, value)?;
                root_val
            };
            let nl = DocNewline::from_line_ending(line_ending);
            let shape = build_entry_shape(&new_val, map.indent, line_ending, nl)?;
            let indent_raw = map
                .entries
                .last()
                .map(|e| {
                    if e.indent_raw.is_empty() && map.indent > 0 {
                        make_spaces(map.indent)
                    } else {
                        e.indent_raw.clone()
                    }
                })
                .unwrap_or_else(|| make_spaces(map.indent));
            map.entries.push(DocBlockEntry {
                leading_trivia: String::new(),
                indent_raw,
                key_node: DocNode::scalar(format_new_map_key(seg), DocScalarStyle::Plain),
                key_text: Some(String::from(seg)),
                key_to_colon_raw: String::new(),
                value_shape: shape,
            });
            Ok(())
        }
        DocNodeKind::BlockSeq(seq) => {
            let Some(idx) = path::parse_array_index(seg) else {
                return Err(YamlError::new(
                    YamlErrorKind::InvalidPath,
                    "シーケンス要素の指定には非負整数インデックスが必要です",
                ));
            };
            let Some(item) = seq.items.get_mut(idx) else {
                return Err(YamlError::new(
                    YamlErrorKind::KeyNotFound,
                    "シーケンスのインデックスが範囲外です",
                ));
            };
            if rest.is_empty() {
                replace_value_in_shape(&mut item.value_shape, value, seq.indent, line_ending, true)
            } else {
                set_in_doc_node(
                    shape_value_mut(&mut item.value_shape),
                    rest,
                    value,
                    seq.indent.saturating_add(2),
                    line_ending,
                    false,
                )
            }
        }
        DocNodeKind::FlowMap(map) => {
            if let Some(entry) = map
                .entries
                .iter_mut()
                .find(|e| e.key_text.as_deref() == Some(seg))
            {
                if rest.is_empty() {
                    let old_props = core::mem::take(&mut entry.value.props_raw);
                    let mut nv = build_doc_value_node(&value, parent_indent, line_ending, true)?;
                    nv.props_raw = old_props;
                    entry.value = nv;
                    return Ok(());
                }
                return set_in_doc_node(
                    &mut entry.value,
                    rest,
                    value,
                    parent_indent,
                    line_ending,
                    true,
                );
            }
            let new_val = if rest.is_empty() {
                value
            } else {
                let mut root_val = YamlValue::Mapping(crate::mapping::YamlMapping::new());
                path::set_by_segments(&mut root_val, rest, value)?;
                root_val
            };
            let leading_sep = if map.entries.is_empty() {
                String::new()
            } else {
                String::from(", ")
            };
            map.entries.push(DocFlowMapEntry {
                leading_sep,
                key_node: DocNode::scalar(format_new_map_key(seg), DocScalarStyle::Plain),
                key_text: Some(String::from(seg)),
                key_to_colon_raw: String::new(),
                colon_to_val_raw: String::from(" "),
                value: build_doc_value_node(&new_val, parent_indent, line_ending, true)?,
            });
            let _ = in_flow;
            Ok(())
        }
        DocNodeKind::FlowSeq(seq) => {
            let Some(idx) = path::parse_array_index(seg) else {
                return Err(YamlError::new(
                    YamlErrorKind::InvalidPath,
                    "Flow シーケンス要素の指定には非負整数インデックスが必要です",
                ));
            };
            let Some(item) = seq.items.get_mut(idx) else {
                return Err(YamlError::new(
                    YamlErrorKind::KeyNotFound,
                    "Flow シーケンスのインデックスが範囲外です",
                ));
            };
            if rest.is_empty() {
                item.value = build_doc_value_node(&value, parent_indent, line_ending, true)?;
                Ok(())
            } else {
                set_in_doc_node(
                    &mut item.value,
                    rest,
                    value,
                    parent_indent,
                    line_ending,
                    true,
                )
            }
        }
        _ => {
            let _ = serializer::format_inline_value(&value, &YamlEmitOptions::default());
            Err(YamlError::new(
                YamlErrorKind::TypeMismatch,
                "スカラーまたはエイリアスノードの子要素は編集できません",
            ))
        }
    }
}

fn remove_in_doc_node(node: &mut DocNode, segments: &[&str]) -> bool {
    let Some((&seg, rest)) = segments.split_first() else {
        return false;
    };
    match &mut node.kind {
        DocNodeKind::BlockMap(map) => {
            if rest.is_empty() {
                if let Some(pos) = map
                    .entries
                    .iter()
                    .position(|e| e.key_text.as_deref() == Some(seg))
                {
                    let removed = map.entries.remove(pos);
                    // コンパクトマッピング先頭削除時のインデント保護は次要素で必要時引き継ぎ
                    if pos == 0
                        && removed.indent_raw.is_empty()
                        && let Some(first) = map.entries.first_mut()
                    {
                        first.indent_raw.clear();
                    }
                    return true;
                }
                return false;
            }
            if let Some(entry) = map
                .entries
                .iter_mut()
                .find(|e| e.key_text.as_deref() == Some(seg))
            {
                return remove_in_doc_node(shape_value_mut(&mut entry.value_shape), rest);
            }
            false
        }
        DocNodeKind::BlockSeq(seq) => {
            let Some(idx) = path::parse_array_index(seg) else {
                return false;
            };
            if rest.is_empty() {
                if idx < seq.items.len() {
                    let _ = seq.items.remove(idx);
                    return true;
                }
                return false;
            }
            if let Some(item) = seq.items.get_mut(idx) {
                return remove_in_doc_node(shape_value_mut(&mut item.value_shape), rest);
            }
            false
        }
        DocNodeKind::FlowMap(map) => {
            if rest.is_empty() {
                if let Some(pos) = map
                    .entries
                    .iter()
                    .position(|e| e.key_text.as_deref() == Some(seg))
                {
                    let _ = map.entries.remove(pos);
                    if pos == 0
                        && let Some(first) = map.entries.first_mut()
                        && let Some(stripped) = first.leading_sep.strip_prefix(',')
                    {
                        first.leading_sep = String::from(stripped.trim_start_matches(' '));
                    }
                    return true;
                }
                return false;
            }
            if let Some(entry) = map
                .entries
                .iter_mut()
                .find(|e| e.key_text.as_deref() == Some(seg))
            {
                return remove_in_doc_node(&mut entry.value, rest);
            }
            false
        }
        DocNodeKind::FlowSeq(seq) => {
            let Some(idx) = path::parse_array_index(seg) else {
                return false;
            };
            if rest.is_empty() {
                if idx < seq.items.len() {
                    let _ = seq.items.remove(idx);
                    if idx == 0
                        && let Some(first) = seq.items.first_mut()
                        && let Some(stripped) = first.leading_sep.strip_prefix(',')
                    {
                        first.leading_sep = String::from(stripped.trim_start_matches(' '));
                    }
                    return true;
                }
                return false;
            }
            if let Some(item) = seq.items.get_mut(idx) {
                return remove_in_doc_node(&mut item.value, rest);
            }
            false
        }
        _ => false,
    }
}

fn find_entry_ref<'a>(node: &'a DocNode, segments: &[&str]) -> Option<&'a DocBlockEntry> {
    let (&seg, rest) = segments.split_first()?;
    match &node.kind {
        DocNodeKind::BlockMap(map) => {
            let entry = map
                .entries
                .iter()
                .find(|e| e.key_text.as_deref() == Some(seg))?;
            if rest.is_empty() {
                Some(entry)
            } else {
                let child = match &entry.value_shape {
                    DocValueShape::Inline { value, .. } => value,
                    DocValueShape::NextLine { value, .. } => value,
                };
                find_entry_ref(child, rest)
            }
        }
        DocNodeKind::BlockSeq(seq) => {
            let idx = path::parse_array_index(seg)?;
            let item = seq.items.get(idx)?;
            let child = match &item.value_shape {
                DocValueShape::Inline { value, .. } => value,
                DocValueShape::NextLine { value, .. } => value,
            };
            find_entry_ref(child, rest)
        }
        _ => None,
    }
}

fn find_entry_mut<'a>(node: &'a mut DocNode, segments: &[&str]) -> Option<&'a mut DocBlockEntry> {
    let (&seg, rest) = segments.split_first()?;
    match &mut node.kind {
        DocNodeKind::BlockMap(map) => {
            let entry = map
                .entries
                .iter_mut()
                .find(|e| e.key_text.as_deref() == Some(seg))?;
            if rest.is_empty() {
                Some(entry)
            } else {
                find_entry_mut(shape_value_mut(&mut entry.value_shape), rest)
            }
        }
        DocNodeKind::BlockSeq(seq) => {
            let idx = path::parse_array_index(seg)?;
            let item = seq.items.get_mut(idx)?;
            find_entry_mut(shape_value_mut(&mut item.value_shape), rest)
        }
        _ => None,
    }
}
