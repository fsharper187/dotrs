use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;

use crate::char_rules::{is_yaml_printable, is_yaml_ws};
use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::options::{BomPolicy, YamlParseOptions};

/// 入力文字列の先頭 BOM 検証・制御文字/非文字検査を行い、検証済みスライスと BOM 有無を返します。
pub(crate) fn prepare_input<'a>(
    input: &'a str,
    options: &YamlParseOptions,
) -> YamlResult<(&'a str, bool)> {
    if input.len() > options.quota.max_input_bytes {
        return Err(YamlError::new(
            YamlErrorKind::QuotaExceeded,
            format!(
                "入力サイズ ({} バイト) が max_input_bytes ({} バイト) を超過しました",
                input.len(),
                options.quota.max_input_bytes
            ),
        )
        .with_position(1, 1, 0));
    }

    let (body, had_bom) = if let Some(stripped) = input.strip_prefix('\u{FEFF}') {
        match options.bom_policy {
            BomPolicy::Skip => (stripped, true),
            BomPolicy::Reject => {
                return Err(YamlError::new(
                    YamlErrorKind::UnexpectedBom,
                    "先頭 UTF-8 BOM は BomPolicy::Reject により拒否されました",
                )
                .with_position(1, 1, 0));
            }
        }
    } else {
        (input, false)
    };

    // 生入力中の禁止制御文字・非文字を位置付きで厳格遮断
    let mut line: usize = 1;
    let mut col: usize = 1;
    let mut prev_cr = false;
    for (byte_off, ch) in body.char_indices() {
        if !is_yaml_printable(ch) {
            return Err(YamlError::new(
                YamlErrorKind::InvalidControlChar,
                format!(
                    "YAML 入力に許可されない制御文字または非文字 (U+{:04X}) が含まれています",
                    ch as u32
                ),
            )
            .with_position(line, col, byte_off));
        }
        if ch == '\r' {
            line = line.saturating_add(1);
            col = 1;
            prev_cr = true;
        } else if ch == '\n' {
            if !prev_cr {
                line = line.saturating_add(1);
                col = 1;
            }
            prev_cr = false;
        } else {
            col = col.saturating_add(1);
            prev_cr = false;
        }
    }

    Ok((body, had_bom))
}

/// 添字ゼロ・位置追跡付きの YAML 走査カーソル
#[derive(Clone, Debug)]
pub(crate) struct ScanCursor<'a> {
    pub(crate) input: &'a str,
    pub(crate) pos: usize,
    pub(crate) line: usize,
    pub(crate) col: usize,
}

impl<'a> ScanCursor<'a> {
    pub(crate) fn new(input: &'a str) -> Self {
        Self {
            input,
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    pub(crate) fn is_eof(&self) -> bool {
        self.pos >= self.input.len()
    }

    pub(crate) fn remaining(&self) -> &'a str {
        self.input.get(self.pos..).unwrap_or("")
    }

    pub(crate) fn slice(&self, start: usize, end: usize) -> &'a str {
        self.input.get(start..end).unwrap_or("")
    }

    pub(crate) fn peek(&self) -> Option<char> {
        self.remaining().chars().next()
    }

    pub(crate) fn peek_at(&self, byte_offset: usize) -> Option<char> {
        let target = self.pos.checked_add(byte_offset)?;
        self.input.get(target..)?.chars().next()
    }

    pub(crate) fn starts_with(&self, prefix: &str) -> bool {
        self.remaining().starts_with(prefix)
    }

    pub(crate) fn prev_char(&self) -> Option<char> {
        if self.pos == 0 {
            return None;
        }
        self.input.get(..self.pos)?.chars().next_back()
    }

    pub(crate) fn advance_char(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos = self.pos.saturating_add(ch.len_utf8());
        if ch == '\r' {
            if self.peek() == Some('\n') {
                self.pos = self.pos.saturating_add(1);
            }
            self.line = self.line.saturating_add(1);
            self.col = 1;
        } else if ch == '\n' {
            self.line = self.line.saturating_add(1);
            self.col = 1;
        } else {
            self.col = self.col.saturating_add(1);
        }
        Some(ch)
    }

    /// 改行 1 つ（CRLF / LF / CR）を消費し、消費した場合に `true` を返します。
    pub(crate) fn consume_newline(&mut self) -> bool {
        match self.peek() {
            Some('\r') => {
                self.pos = self.pos.saturating_add(1);
                if self.peek() == Some('\n') {
                    self.pos = self.pos.saturating_add(1);
                }
                self.line = self.line.saturating_add(1);
                self.col = 1;
                true
            }
            Some('\n') => {
                self.pos = self.pos.saturating_add(1);
                self.line = self.line.saturating_add(1);
                self.col = 1;
                true
            }
            _ => false,
        }
    }

    /// 現在位置から行末（改行手前）までを読み進め、改行があれば消費せずに停止します。
    pub(crate) fn skip_to_eol(&mut self) {
        while let Some(ch) = self.peek() {
            if ch == '\n' || ch == '\r' {
                break;
            }
            self.pos = self.pos.saturating_add(ch.len_utf8());
            self.col = self.col.saturating_add(1);
        }
    }

    /// 水平空白（`' '` / `'\t'`）をスキップします。
    pub(crate) fn skip_inline_ws(&mut self) {
        while let Some(ch) = self.peek() {
            if is_yaml_ws(ch) {
                self.pos = self.pos.saturating_add(ch.len_utf8());
                self.col = self.col.saturating_add(1);
            } else {
                break;
            }
        }
    }

    /// 水平空白と、直前が空白/行頭の `# コメント` をスキップします（改行手前で停止）。
    pub(crate) fn skip_ws_and_line_comment(&mut self) {
        self.skip_inline_ws();
        if self.peek() == Some('#') && self.is_comment_boundary() {
            self.skip_to_eol();
        }
    }

    /// 現在位置が `#` コメント開始境界（直前が None / 空白 / 改行）かを判定します。
    pub(crate) fn is_comment_boundary(&self) -> bool {
        match self.prev_char() {
            None => true,
            Some(c) => matches!(c, ' ' | '\t' | '\n' | '\r'),
        }
    }

    /// 現在のカーソル位置をエラーに付与します。
    pub(crate) fn err(&self, kind: YamlErrorKind, msg: impl Into<String>) -> YamlError {
        YamlError::new(kind, msg).with_position(self.line, self.col, self.pos)
    }

    /// 現在位置が行頭であり、`---` または `...` のドキュメント境界マーカーかを判定します。
    pub(crate) fn is_doc_marker(&self, marker: &str) -> bool {
        if self.col != 1 || !self.starts_with(marker) {
            return false;
        }
        match self.peek_at(marker.len()) {
            None => true,
            Some(c) => matches!(c, ' ' | '\t' | '\n' | '\r'),
        }
    }

    /// 現在位置がブロックインジケータ（`-`, `?`, `:`）で直後が空白/改行/EOF かを判定します。
    pub(crate) fn is_block_indicator(&self, ch: char) -> bool {
        if self.peek() != Some(ch) {
            return false;
        }
        match self.peek_at(ch.len_utf8()) {
            None => true,
            Some(c) => matches!(c, ' ' | '\t' | '\n' | '\r'),
        }
    }

    /// 空白行・コメント行を読み飛ばして、次の実コンテンツ行の先頭位置とインデント（スペース数）を返します。
    ///
    /// 非空行の字下げ領域に `\t` が含まれる場合は `InvalidTabIndentation` を返します。
    /// `enforce_block_tab` が `false` の場合はタブを空白として数えます（Flow 内部用）。
    pub(crate) fn skip_blank_and_comment_lines(
        &mut self,
        enforce_block_tab: bool,
    ) -> YamlResult<Option<usize>> {
        loop {
            if self.is_eof() {
                return Ok(None);
            }
            if self.col == 1 {
                let saved = self.clone();
                let mut indent: usize = 0;
                let mut saw_tab = false;
                let mut tab_pos = (self.line, self.col, self.pos);
                while let Some(ch) = self.peek() {
                    if ch == ' ' {
                        self.pos = self.pos.saturating_add(1);
                        self.col = self.col.saturating_add(1);
                        indent = indent.saturating_add(1);
                    } else if ch == '\t' {
                        if !saw_tab {
                            saw_tab = true;
                            tab_pos = (self.line, self.col, self.pos);
                        }
                        self.pos = self.pos.saturating_add(1);
                        self.col = self.col.saturating_add(1);
                        indent = indent.saturating_add(1);
                    } else {
                        break;
                    }
                }
                match self.peek() {
                    None => return Ok(None),
                    Some('\n' | '\r') => {
                        self.consume_newline();
                        continue;
                    }
                    Some('#') => {
                        self.skip_to_eol();
                        let _ = self.consume_newline();
                        continue;
                    }
                    Some(_) => {
                        if saw_tab && enforce_block_tab {
                            // マーカーや空でない行の字下げ領域タブを厳格遮断
                            let _ = saved;
                            return Err(YamlError::new(
                                YamlErrorKind::InvalidTabIndentation,
                                "ブロック構造の字下げ領域にタブ文字 '\\t' は使用できません",
                            )
                            .with_position(tab_pos.0, tab_pos.1, tab_pos.2));
                        }
                        return Ok(Some(indent));
                    }
                }
            } else {
                self.skip_ws_and_line_comment();
                if self.consume_newline() {
                    continue;
                }
                if self.is_eof() {
                    return Ok(None);
                }
                return Ok(Some(self.col.saturating_sub(1)));
            }
        }
    }

    /// インライン位置（`col > 1`）も含め、空白・コメント・改行をスキップします（Flow 内部用）。
    pub(crate) fn skip_flow_trivia(&mut self) {
        loop {
            self.skip_ws_and_line_comment();
            if !self.consume_newline() {
                break;
            }
        }
    }

    /// 指定バイト位置まで安全にカーソルを戻します（同一入力上の保存スナップショット復元）。
    pub(crate) fn restore(&mut self, snapshot: ScanCursor<'a>) {
        *self = snapshot;
    }
}

/// ドキュメント単位の `%YAML` / `%TAG` ディレクティブ状態
#[derive(Clone, Debug, Default)]
pub(crate) struct DirectiveState {
    pub(crate) seen_yaml_directive: bool,
    pub(crate) yaml_version: Option<(u32, u32)>,
    pub(crate) tag_handles: BTreeMap<String, String>,
}

impl DirectiveState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn reset(&mut self) {
        self.seen_yaml_directive = false;
        self.yaml_version = None;
        self.tag_handles.clear();
    }

    /// `%TAG` ハンドル（例: `!e!`, `!`, `!!`）を既定プレフィックス込みで展開します。
    pub(crate) fn resolve_tag(&self, raw_tag: &str) -> String {
        if let Some(inner) = raw_tag.strip_prefix("!<").and_then(|s| s.strip_suffix('>')) {
            return String::from(inner);
        }
        if raw_tag == "!" {
            return String::from("!");
        }
        if let Some(rest) = raw_tag.strip_prefix("!!") {
            if let Some(prefix) = self.tag_handles.get("!!") {
                return format!("{prefix}{rest}");
            }
            return format!("tag:yaml.org,2002:{rest}");
        }
        if let Some(after_bang) = raw_tag.strip_prefix('!') {
            if let Some(second_bang) = after_bang.find('!') {
                let handle = raw_tag.get(..second_bang.saturating_add(2)).unwrap_or("");
                let suffix = after_bang
                    .get(second_bang.saturating_add(1)..)
                    .unwrap_or("");
                if let Some(prefix) = self.tag_handles.get(handle) {
                    return format!("{prefix}{suffix}");
                }
                return String::from(raw_tag);
            }
            if let Some(prefix) = self.tag_handles.get("!") {
                return format!("{prefix}{after_bang}");
            }
        }
        String::from(raw_tag)
    }
}

/// 行頭 `%...` ディレクティブを 1 行解析して `DirectiveState` へ反映します。
pub(crate) fn parse_directive_line(
    cur: &mut ScanCursor<'_>,
    state: &mut DirectiveState,
) -> YamlResult<()> {
    let start = cur.clone();
    let line_start = cur.pos;
    cur.skip_to_eol();
    let full_line = cur.slice(line_start, cur.pos);
    let _ = cur.consume_newline();

    // コメント除去（空白直後の '#'）
    let mut body_end = full_line.len();
    let mut prev_ws = false;
    for (idx, ch) in full_line.char_indices() {
        if ch == '#' && prev_ws {
            body_end = idx;
            break;
        }
        prev_ws = is_yaml_ws(ch);
    }
    let body = full_line.get(..body_end).unwrap_or("").trim();

    if let Some(rest) = body.strip_prefix("%YAML") {
        let rest_ws = match rest.chars().next() {
            Some(c) if is_yaml_ws(c) => rest.trim(),
            _ => {
                return Err(start.err(
                    YamlErrorKind::InvalidDirective,
                    "%YAML ディレクティブの後ろに空白とバージョン番号が必要です",
                ));
            }
        };
        if state.seen_yaml_directive {
            return Err(start.err(
                YamlErrorKind::InvalidDirective,
                "同一ドキュメント内で %YAML ディレクティブが重複しています",
            ));
        }
        let Some((maj_s, min_s)) = rest_ws.split_once('.') else {
            return Err(start.err(
                YamlErrorKind::InvalidDirective,
                "%YAML のバージョン番号は major.minor 形式で指定してください",
            ));
        };
        if maj_s.is_empty()
            || min_s.is_empty()
            || !maj_s.bytes().all(|b| b.is_ascii_digit())
            || !min_s.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(start.err(
                YamlErrorKind::InvalidDirective,
                "%YAML のバージョン番号に不正な文字が含まれています",
            ));
        }
        let maj = maj_s.parse::<u32>().map_err(|_| {
            start.err(
                YamlErrorKind::InvalidDirective,
                "%YAML のメジャーバージョンが範囲外です",
            )
        })?;
        let min = min_s.parse::<u32>().map_err(|_| {
            start.err(
                YamlErrorKind::InvalidDirective,
                "%YAML のマイナーバージョンが範囲外です",
            )
        })?;
        if maj != 1 {
            return Err(start.err(
                YamlErrorKind::InvalidDirective,
                format!("未対応の YAML メジャーバージョン {maj}.{min} です（1.x のみ対応）"),
            ));
        }
        state.seen_yaml_directive = true;
        state.yaml_version = Some((maj, min));
        return Ok(());
    }

    if let Some(rest) = body.strip_prefix("%TAG") {
        let rest_ws = match rest.chars().next() {
            Some(c) if is_yaml_ws(c) => rest.trim(),
            _ => {
                return Err(start.err(
                    YamlErrorKind::InvalidDirective,
                    "%TAG ディレクティブの後ろにハンドルとプレフィックスが必要です",
                ));
            }
        };
        let mut parts = rest_ws.split_whitespace();
        let Some(handle) = parts.next() else {
            return Err(start.err(
                YamlErrorKind::InvalidDirective,
                "%TAG ディレクティブにハンドルがありません",
            ));
        };
        let Some(prefix) = parts.next() else {
            return Err(start.err(
                YamlErrorKind::InvalidDirective,
                "%TAG ディレクティブに URI プレフィックスがありません",
            ));
        };
        if parts.next().is_some() {
            return Err(start.err(
                YamlErrorKind::InvalidDirective,
                "%TAG ディレクティブに余分な引数があります",
            ));
        }
        let valid_handle = handle == "!"
            || handle == "!!"
            || (handle.starts_with('!') && handle.ends_with('!') && handle.len() >= 3);
        if !valid_handle {
            return Err(start.err(
                YamlErrorKind::InvalidDirective,
                format!("不正な %TAG ハンドル '{handle}' です"),
            ));
        }
        if state.tag_handles.contains_key(handle) {
            return Err(start.err(
                YamlErrorKind::InvalidDirective,
                format!("同一ドキュメント内で %TAG ハンドル '{handle}' が重複しています"),
            ));
        }
        state
            .tag_handles
            .insert(String::from(handle), String::from(prefix));
        return Ok(());
    }

    // 未知のディレクティブは YAML 1.2.2 §6.8 に従い警告無視
    if !body.starts_with('%') {
        return Err(start.err(
            YamlErrorKind::InvalidDirective,
            "ディレクティブ行は '%' で始まる必要があります",
        ));
    }
    Ok(())
}
