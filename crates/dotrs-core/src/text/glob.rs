//! 非再帰・追加ヒープ確保ゼロ・Panic-Free のワイルドカードおよびパスグロブ照合

/// 文字列に対する非再帰ワイルドカード照合を行います。
///
/// サポートするパターン構文：
/// - `*`: 任意の 0 文字以上（連続する `***` は単一の `*` として扱います）
/// - `?`: 任意の UTF-8 1 文字（`char`）
/// - `[...]`: 文字クラス（`[abc]`, `[a-z]`, `[あ-ん]`, 先頭 `!` または `^` による否定、先頭 `]`・末尾 `-` のリテラル扱い、未閉じ `[` はリテラル `'['` として安全にフォールバック）
/// - `\`: 直後の 1 文字をエスケープしてリテラル照合（末尾単独の `\` はリテラル `'\'`）
pub fn glob_match(pattern: &str, text: &str) -> bool {
    glob_segment_match(pattern, text, false, true)
}

/// ASCII 大文字・小文字を区別しない `glob_match` です（ファイル拡張子・識別子照合向け）。
pub fn glob_match_ignore_ascii_case(pattern: &str, text: &str) -> bool {
    glob_segment_match(pattern, text, true, true)
}

/// パス区切り（`/` と `\` の双方を統一区切りとして扱う）を意識した非再帰パスグロブ照合を行います。
///
/// 単一の `*` / `?` / `[...]` はパス区切りを跨がず、独立セグメント `**` が 0 個以上のディレクトリ階層に一致します。
/// パス区切り `\` と混同しないよう、この関数では `\` によるエスケープは行いません。
pub fn path_glob_match(pattern: &str, path: &str) -> bool {
    path_glob_match_impl(pattern, path, false)
}

/// ASCII 大文字・小文字を区別しない `path_glob_match` です（Windows・大文字小文字混在パス向け）。
pub fn path_glob_match_ignore_ascii_case(pattern: &str, path: &str) -> bool {
    path_glob_match_impl(pattern, path, true)
}

#[inline]
fn next_char(s: &str, idx: usize) -> Option<(char, usize)> {
    let rest = s.get(idx..)?;
    let ch = rest.chars().next()?;
    Some((ch, idx.saturating_add(ch.len_utf8())))
}

#[inline]
const fn chars_eq(a: char, b: char, ignore_ascii_case: bool) -> bool {
    if ignore_ascii_case {
        a.eq_ignore_ascii_case(&b)
    } else {
        a == b
    }
}

#[inline]
const fn char_in_range(ch: char, start: char, end: char, ignore_ascii_case: bool) -> bool {
    if !ignore_ascii_case {
        start <= ch && ch <= end
    } else {
        let lo = ch.to_ascii_lowercase();
        let hi = ch.to_ascii_uppercase();
        (start <= lo && lo <= end) || (start <= hi && hi <= end)
    }
}

#[inline]
fn read_class_item(pattern: &str, idx: usize, allow_escape: bool) -> Option<(char, usize, bool)> {
    let (ch, next_idx) = next_char(pattern, idx)?;
    if allow_escape
        && ch == '\\'
        && let Some((esc_ch, after_esc)) = next_char(pattern, next_idx)
    {
        return Some((esc_ch, after_esc, true));
    }
    Some((ch, next_idx, false))
}

fn match_char_class(
    pattern: &str,
    after_open_idx: usize,
    t_ch: char,
    ignore_ascii_case: bool,
    allow_escape: bool,
) -> Option<(bool, usize)> {
    let mut idx = after_open_idx;
    let mut negated = false;
    if let Some((prefix, next_idx)) = next_char(pattern, idx)
        && (prefix == '!' || prefix == '^')
    {
        negated = true;
        idx = next_idx;
    }

    let mut matched = false;
    let mut first = true;

    loop {
        let (ch, next_idx, escaped) = read_class_item(pattern, idx, allow_escape)?;
        if !escaped && ch == ']' && !first {
            let result = if negated { !matched } else { matched };
            return Some((result, next_idx));
        }
        first = false;

        if let Some(('-', after_dash)) = next_char(pattern, next_idx)
            && !matches!(next_char(pattern, after_dash), Some((']', _)))
        {
            let (end_ch, after_end, _) = read_class_item(pattern, after_dash, allow_escape)?;
            if char_in_range(t_ch, ch, end_ch, ignore_ascii_case) {
                matched = true;
            }
            idx = after_end;
            continue;
        }

        if chars_eq(ch, t_ch, ignore_ascii_case) {
            matched = true;
        }
        idx = next_idx;
    }
}

fn glob_segment_match(
    pattern: &str,
    text: &str,
    ignore_ascii_case: bool,
    allow_escape: bool,
) -> bool {
    let mut p_idx = 0usize;
    let mut t_idx = 0usize;
    let mut star_p: Option<usize> = None;
    let mut star_t = 0usize;

    loop {
        if let Some((p_ch, next_p)) = next_char(pattern, p_idx) {
            if p_ch == '*' {
                let mut after_stars = next_p;
                while let Some(('*', np)) = next_char(pattern, after_stars) {
                    after_stars = np;
                }
                star_p = Some(after_stars);
                star_t = t_idx;
                p_idx = after_stars;
                continue;
            }

            if let Some((t_ch, next_t)) = next_char(text, t_idx) {
                if p_ch == '?' {
                    p_idx = next_p;
                    t_idx = next_t;
                    continue;
                }

                if p_ch == '[' {
                    match match_char_class(
                        pattern,
                        next_p,
                        t_ch,
                        ignore_ascii_case,
                        allow_escape,
                    ) {
                        Some((true, after_class)) => {
                            p_idx = after_class;
                            t_idx = next_t;
                            continue;
                        }
                        Some((false, _)) => {}
                        None => {
                            if chars_eq('[', t_ch, ignore_ascii_case) {
                                p_idx = next_p;
                                t_idx = next_t;
                                continue;
                            }
                        }
                    }
                } else if allow_escape && p_ch == '\\' {
                    let (expected, after_esc) = match next_char(pattern, next_p) {
                        Some((esc_ch, next_after)) => (esc_ch, next_after),
                        None => ('\\', next_p),
                    };
                    if chars_eq(expected, t_ch, ignore_ascii_case) {
                        p_idx = after_esc;
                        t_idx = next_t;
                        continue;
                    }
                } else if chars_eq(p_ch, t_ch, ignore_ascii_case) {
                    p_idx = next_p;
                    t_idx = next_t;
                    continue;
                }
            }
        } else if t_idx == text.len() {
            return true;
        }

        if let Some(sp) = star_p
            && let Some((_, next_star_t)) = next_char(text, star_t)
        {
            star_t = next_star_t;
            t_idx = star_t;
            p_idx = sp;
        } else {
            return false;
        }
    }
}

#[inline]
const fn is_path_sep(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

fn next_raw_segment(s: &str, mut cursor: usize) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    while let Some(&b) = bytes.get(cursor) {
        if is_path_sep(b) {
            cursor = cursor.saturating_add(1);
        } else {
            break;
        }
    }
    let start = cursor;
    while let Some(&b) = bytes.get(cursor) {
        if is_path_sep(b) {
            break;
        }
        cursor = cursor.saturating_add(1);
    }
    if start == cursor {
        return None;
    }
    let seg = s.get(start..cursor)?;
    Some((seg, cursor))
}

fn has_non_dot_segment(s: &str, mut cursor: usize) -> bool {
    while let Some((seg, next)) = next_raw_segment(s, cursor) {
        if seg != "." {
            return true;
        }
        cursor = next;
    }
    false
}

fn next_path_segment(s: &str, mut cursor: usize) -> Option<(&str, usize)> {
    let initial = cursor;
    loop {
        let (seg, next) = next_raw_segment(s, cursor)?;
        if seg == "." {
            if initial > 0 || has_non_dot_segment(s, next) {
                cursor = next;
                continue;
            }
            let mut end = next;
            while let Some((_, after)) = next_raw_segment(s, end) {
                end = after;
            }
            return Some((".", end));
        }
        return Some((seg, next));
    }
}

fn path_glob_match_impl(pattern: &str, path: &str, ignore_ascii_case: bool) -> bool {
    if pattern.is_empty() {
        return path.is_empty();
    }

    let pat_has_seg = next_path_segment(pattern, 0).is_some();
    let path_has_seg = next_path_segment(path, 0).is_some();
    if !pat_has_seg {
        return !path.is_empty() && !path_has_seg;
    }

    let mut p_cur = 0usize;
    let mut t_cur = 0usize;
    let mut star_p: Option<usize> = None;
    let mut star_t = 0usize;

    loop {
        match next_path_segment(pattern, p_cur) {
            Some((p_seg, next_p)) if p_seg == "**" => {
                let mut after_stars = next_p;
                while let Some((seg, np)) = next_path_segment(pattern, after_stars) {
                    if seg == "**" {
                        after_stars = np;
                    } else {
                        break;
                    }
                }
                star_p = Some(after_stars);
                star_t = t_cur;
                p_cur = after_stars;
            }
            Some((p_seg, next_p)) => {
                if let Some((t_seg, next_t)) = next_path_segment(path, t_cur)
                    && glob_segment_match(p_seg, t_seg, ignore_ascii_case, false)
                {
                    p_cur = next_p;
                    t_cur = next_t;
                    continue;
                }
                if let Some(sp) = star_p
                    && let Some((_, next_star_t)) = next_path_segment(path, star_t)
                {
                    star_t = next_star_t;
                    t_cur = star_t;
                    p_cur = sp;
                } else {
                    return false;
                }
            }
            None => {
                if next_path_segment(path, t_cur).is_none() {
                    return true;
                }
                if let Some(sp) = star_p
                    && let Some((_, next_star_t)) = next_path_segment(path, star_t)
                {
                    star_t = next_star_t;
                    t_cur = star_t;
                    p_cur = sp;
                } else {
                    return false;
                }
            }
        }
    }
}
