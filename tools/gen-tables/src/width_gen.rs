use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt::Write as _;
use dotrs::prelude::*;

const UNICODE_LEN: usize = 0x11_0000;
const MAX_TABLE_LINES: usize = 750;

const EAW_OTHER: u8 = 0;
const EAW_WIDE: u8 = 1;
const EAW_AMBIGUOUS: u8 = 2;

pub(crate) struct WidthTables {
    pub(crate) zero_width_ranges: Vec<(u32, u32)>,
    pub(crate) wide_ranges: Vec<(u32, u32)>,
    pub(crate) ambiguous_ranges: Vec<(u32, u32)>,
}

fn parse_hex_scalar(token: &str) -> Result<u32, String> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err(String::from("空の 16 進数トークンです"));
    }
    let val = u32::from_str_radix(trimmed, 16)
        .map_err(|_| format!("16 進コードポイントの解析に失敗しました: {trimmed}"))?;
    if val >= UNICODE_LEN as u32 {
        return Err(format!("Unicode 範囲外のコードポイントです: 0x{val:X}"));
    }
    Ok(val)
}

fn parse_range(token: &str) -> Result<(u32, u32), String> {
    let trimmed = token.trim();
    if let Some((lo_str, hi_str)) = trimmed.split_once("..") {
        let lo = parse_hex_scalar(lo_str)?;
        let hi = parse_hex_scalar(hi_str)?;
        if lo > hi {
            return Err(format!("逆転したコードポイント範囲です: {trimmed}"));
        }
        Ok((lo, hi))
    } else {
        let cp = parse_hex_scalar(trimmed)?;
        Ok((cp, cp))
    }
}

fn parse_eaw_prop(prop: &str) -> Result<u8, String> {
    match prop.trim() {
        "W" | "F" => Ok(EAW_WIDE),
        "A" => Ok(EAW_AMBIGUOUS),
        "N" | "Na" | "H" => Ok(EAW_OTHER),
        other => Err(format!("未知の EastAsianWidth プロパティ値です: {other}")),
    }
}

fn fill_eaw_range(eaw: &mut [u8], lo: u32, hi: u32, val: u8) -> Result<(), String> {
    let start = lo as usize;
    let end = hi as usize;
    let Some(slice) = eaw.get_mut(start..=end) else {
        return Err(format!(
            "EastAsianWidth 範囲が範囲外です: 0x{lo:04X}..=0x{hi:04X}"
        ));
    };
    slice.fill(val);
    Ok(())
}

fn parse_east_asian_width(text: &str, eaw: &mut [u8]) -> Result<(), String> {
    // 第 1 パス: # @missing: 既定値（未割当 CJK 統合漢字等の Wide 領域）を先に適用する
    for raw in text.lines() {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("# @missing:") {
            let body = rest.trim();
            if let Some((range_part, prop_part)) = body.split_once(';') {
                let (lo, hi) = parse_range(range_part)?;
                let prop = parse_eaw_prop(prop_part)?;
                fill_eaw_range(eaw, lo, hi, prop)?;
            }
        }
    }

    // 第 2 パス: 明示エントリで上書きする
    let mut entry_count = 0usize;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((range_part, prop_part)) = line.split_once(';') else {
            return Err(format!("EastAsianWidth.txt の構文が不正です: {line}"));
        };
        let (lo, hi) = parse_range(range_part)?;
        let prop = parse_eaw_prop(prop_part)?;
        fill_eaw_range(eaw, lo, hi, prop)?;
        entry_count = entry_count.saturating_add(1);
    }

    if entry_count < 1000 {
        return Err(format!(
            "EastAsianWidth.txt の有効エントリ数が少なすぎます ({entry_count} 件)"
        ));
    }
    Ok(())
}

fn is_zero_width_category(gc: &str) -> bool {
    matches!(gc, "Cc" | "Mn" | "Me" | "Cf")
}

fn fill_zero_width_range(zw: &mut [bool], lo: u32, hi: u32, val: bool) -> Result<(), String> {
    let start = lo as usize;
    let end = hi as usize;
    let Some(slice) = zw.get_mut(start..=end) else {
        return Err(format!(
            "UnicodeData 範囲が範囲外です: 0x{lo:04X}..=0x{hi:04X}"
        ));
    };
    slice.fill(val);
    Ok(())
}

fn parse_unicode_data(text: &str, zw: &mut [bool]) -> Result<(), String> {
    let mut range_first: Option<(u32, bool)> = None;
    let mut entry_count = 0usize;

    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut fields = trimmed.split(';');
        let Some(code_hex) = fields.next() else {
            continue;
        };
        let Some(name) = fields.next() else {
            return Err(format!(
                "UnicodeData.txt の名前列が不足しています: {trimmed}"
            ));
        };
        let Some(gc) = fields.next() else {
            return Err(format!(
                "UnicodeData.txt の General_Category 列が不足しています: {trimmed}"
            ));
        };

        let cp = parse_hex_scalar(code_hex)?;
        let zero = is_zero_width_category(gc.trim());

        if name.starts_with('<') && name.ends_with(", First>") {
            if range_first.is_some() {
                return Err(format!(
                    "UnicodeData.txt の First/Last 範囲が重複しています: {trimmed}"
                ));
            }
            range_first = Some((cp, zero));
        } else if name.starts_with('<') && name.ends_with(", Last>") {
            let Some((first_cp, first_zero)) = range_first.take() else {
                return Err(format!(
                    "UnicodeData.txt の Last に対応する First がありません: {trimmed}"
                ));
            };
            if first_cp > cp {
                return Err(format!(
                    "UnicodeData.txt の範囲が逆転しています: 0x{first_cp:04X}..=0x{cp:04X}"
                ));
            }
            fill_zero_width_range(zw, first_cp, cp, first_zero || zero)?;
        } else {
            if range_first.is_some() {
                return Err(format!(
                    "UnicodeData.txt の First 直後に Last 以外が出現しました: {trimmed}"
                ));
            }
            if let Some(slot) = zw.get_mut(cp as usize) {
                *slot = zero;
            }
        }
        entry_count = entry_count.saturating_add(1);
    }

    if range_first.is_some() {
        return Err(String::from(
            "UnicodeData.txt の末尾で First 範囲が閉じられていません",
        ));
    }
    if entry_count < 10_000 {
        return Err(format!(
            "UnicodeData.txt のエントリ数が少なすぎます ({entry_count} 件)"
        ));
    }
    Ok(())
}

fn collect_ranges<F>(pred: F) -> Vec<(u32, u32)>
where
    F: Fn(u32) -> bool,
{
    let mut out = Vec::new();
    let mut current: Option<(u32, u32)> = None;

    // 0x0000..=0x009F は char_width_with 先頭の ASCII / 制御文字高速パスで処理する
    for cp in 0x00A0u32..=0x10_FFFFu32 {
        if (0xD800..=0xDFFF).contains(&cp) {
            if let Some(range) = current.take() {
                out.push(range);
            }
            continue;
        }
        if pred(cp) {
            match current {
                Some((lo, hi)) if hi.saturating_add(1) == cp => {
                    current = Some((lo, cp));
                }
                Some(range) => {
                    out.push(range);
                    current = Some((cp, cp));
                }
                None => {
                    current = Some((cp, cp));
                }
            }
        } else if let Some(range) = current.take() {
            out.push(range);
        }
    }

    if let Some(range) = current {
        out.push(range);
    }
    out
}

fn in_ranges(cp: u32, ranges: &[(u32, u32)]) -> bool {
    ranges
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                Ordering::Greater
            } else if cp > hi {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

fn verify_sorted_non_overlapping(name: &str, ranges: &[(u32, u32)]) -> Result<(), String> {
    if ranges.is_empty() {
        return Err(format!("{name} が空です"));
    }
    let mut prev_hi: Option<u32> = None;
    for &(lo, hi) in ranges {
        if lo > hi {
            return Err(format!(
                "{name} に不正範囲があります: 0x{lo:04X}..=0x{hi:04X}"
            ));
        }
        if lo <= 0xDFFF && hi >= 0xD800 {
            return Err(format!(
                "{name} がサロゲート範囲と重なっています: 0x{lo:04X}..=0x{hi:04X}"
            ));
        }
        if let Some(phi) = prev_hi
            && phi.saturating_add(1) >= lo
        {
            return Err(format!(
                "{name} が昇順・非隣接になっていません: prev_hi=0x{phi:04X}, next_lo=0x{lo:04X}"
            ));
        }
        prev_hi = Some(hi);
    }
    Ok(())
}

fn verify_tables(tables: &WidthTables) -> Result<(), String> {
    verify_sorted_non_overlapping("ZERO_WIDTH_RANGES", &tables.zero_width_ranges)?;
    verify_sorted_non_overlapping("WIDE_RANGES", &tables.wide_ranges)?;
    verify_sorted_non_overlapping("AMBIGUOUS_RANGES", &tables.ambiguous_ranges)?;

    let must_zero: &[u32] = &[
        0x00AD, 0x0301, 0x200B, 0x200D, 0x2060, 0x3099, 0x309A, 0xFE0F, 0xFE20, 0xFEFF, 0xE0100,
    ];
    for &cp in must_zero {
        if !in_ranges(cp, &tables.zero_width_ranges)
            || in_ranges(cp, &tables.wide_ranges)
            || in_ranges(cp, &tables.ambiguous_ranges)
        {
            return Err(format!("ゼロ幅文字 U+{cp:04X} の分類検証に失敗しました"));
        }
    }

    let must_wide: &[u32] = &[
        0x3000, 0x3042, 0x30A2, 0x4E00, 0xFF01, 0xFF21, 0x1F600, 0x3FFFD,
    ];
    for &cp in must_wide {
        if !in_ranges(cp, &tables.wide_ranges)
            || in_ranges(cp, &tables.zero_width_ranges)
            || in_ranges(cp, &tables.ambiguous_ranges)
        {
            return Err(format!(
                "全角幅 (Wide) 文字 U+{cp:04X} の分類検証に失敗しました"
            ));
        }
    }

    let must_ambiguous: &[u32] = &[0x00A7, 0x00E9, 0x03A9, 0x2460, 0x2500, 0x25CB, 0x2606];
    for &cp in must_ambiguous {
        if !in_ranges(cp, &tables.ambiguous_ranges)
            || in_ranges(cp, &tables.zero_width_ranges)
            || in_ranges(cp, &tables.wide_ranges)
        {
            return Err(format!(
                "曖昧幅 (Ambiguous) 文字 U+{cp:04X} の分類検証に失敗しました"
            ));
        }
    }

    let must_narrow: &[u32] = &[0x00A0, 0x00E7, 0xFF61, 0xFF71, 0xFF9F];
    for &cp in must_narrow {
        if in_ranges(cp, &tables.zero_width_ranges)
            || in_ranges(cp, &tables.wide_ranges)
            || in_ranges(cp, &tables.ambiguous_ranges)
        {
            return Err(format!(
                "半角幅 (Narrow/Halfwidth) 文字 U+{cp:04X} の分類検証に失敗しました"
            ));
        }
    }

    Ok(())
}

pub(crate) fn build_and_verify(
    eaw_txt: &str,
    unicode_data_txt: &str,
) -> Result<WidthTables, String> {
    let mut eaw = vec![EAW_OTHER; UNICODE_LEN];
    let mut zw = vec![false; UNICODE_LEN];

    parse_east_asian_width(eaw_txt, &mut eaw)?;
    parse_unicode_data(unicode_data_txt, &mut zw)?;

    let zero_width_ranges = collect_ranges(|cp| zw.get(cp as usize).copied().unwrap_or(false));
    let wide_ranges = collect_ranges(|cp| {
        let is_zw = zw.get(cp as usize).copied().unwrap_or(false);
        let prop = eaw.get(cp as usize).copied().unwrap_or(EAW_OTHER);
        !is_zw && prop == EAW_WIDE
    });
    let ambiguous_ranges = collect_ranges(|cp| {
        let is_zw = zw.get(cp as usize).copied().unwrap_or(false);
        let prop = eaw.get(cp as usize).copied().unwrap_or(EAW_OTHER);
        !is_zw && prop == EAW_AMBIGUOUS
    });

    let tables = WidthTables {
        zero_width_ranges,
        wide_ranges,
        ambiguous_ranges,
    };
    verify_tables(&tables)?;
    Ok(tables)
}

fn push_range_slice(out: &mut String, doc: &str, name: &str, ranges: &[(u32, u32)]) {
    let _ = writeln!(out, "/// {doc}（{} 区間）", ranges.len());
    out.push_str("#[rustfmt::skip]\n");
    let _ = writeln!(out, "pub(super) static {name}: &[(u32, u32)] = &[");
    for chunk in ranges.chunks(5) {
        out.push_str("    ");
        for (idx, &(lo, hi)) in chunk.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            let _ = write!(out, "(0x{lo:04X}, 0x{hi:04X}),");
        }
        out.push('\n');
    }
    out.push_str("];\n");
}

fn emit_tables_rs(tables: &WidthTables) -> String {
    let mut out = String::with_capacity(32 * 1024);
    out.push_str("// 本ファイルは Unicode Character Database 公式データ (EastAsianWidth.txt / UnicodeData.txt) から機械生成されています。\n");
    out.push_str("// 手動編集を行わず、cargo gen-tables width で再生成してください。\n\n");

    push_range_slice(
        &mut out,
        "ゼロ幅文字範囲 (General_Category: Cc / Mn / Me / Cf、U+00A0 以上)",
        "ZERO_WIDTH_RANGES",
        &tables.zero_width_ranges,
    );
    out.push('\n');
    push_range_slice(
        &mut out,
        "東アジア全角幅範囲 (UAX #11 East_Asian_Width: W / F、ゼロ幅優先除外済み)",
        "WIDE_RANGES",
        &tables.wide_ranges,
    );
    out.push('\n');
    push_range_slice(
        &mut out,
        "東アジア曖昧幅範囲 (UAX #11 East_Asian_Width: A、ゼロ幅優先除外済み)",
        "AMBIGUOUS_RANGES",
        &tables.ambiguous_ranges,
    );
    out
}

pub(crate) fn emit_or_check(
    tables: &WidthTables,
    output_dir: &PathBuf,
    check_only: bool,
) -> Result<(), String> {
    let name = "tables.rs";
    let generated = emit_tables_rs(tables);
    if generated.contains('\r') {
        return Err(format!("{name} に CR (\\r) が含まれています"));
    }
    let lines = generated.lines().count();
    if lines > MAX_TABLE_LINES {
        return Err(format!(
            "{name} の行数が上限 {MAX_TABLE_LINES} 行を超過しています: {lines} 行"
        ));
    }

    if !check_only {
        Directory::create_all(output_dir).map_err(|e| {
            format!(
                "出力ディレクトリ {} の作成に失敗しました: {e}",
                output_dir.as_str()
            )
        })?;
    }

    let target_path = output_dir.join(name);
    if check_only {
        let existing = File::read_all_text(&target_path).map_err(|e| {
            format!(
                "--check: 既存ファイル {} の読込に失敗しました: {e}",
                target_path.as_str()
            )
        })?;
        if existing != generated {
            return Err(format!(
                "--check 不一致: {} が最新の生成結果と一致しません（cargo gen-tables width を実行してください）",
                target_path.as_str()
            ));
        }
        Console::write_line(&format!("OK (--check 一致): {name} ({lines} 行)"));
    } else {
        File::write_all_text(&target_path, &generated).map_err(|e| {
            format!(
                "ファイル {} の書き込みに失敗しました: {e}",
                target_path.as_str()
            )
        })?;
        Console::write_line(&format!("生成完了: {} ({lines} 行)", target_path.as_str()));
    }

    Ok(())
}
