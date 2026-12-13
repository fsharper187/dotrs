use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;
use dotrs::prelude::*;

use crate::ebcdic_parse::{EbcdicTables, EncPage};

const MAX_TABLE_LINES: usize = 750;

fn push_u8_grid(out: &mut String, arr: &[u8], per_line: usize, indent: &str) {
    for chunk in arr.chunks(per_line) {
        out.push_str(indent);
        for (idx, &v) in chunk.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            let _ = write!(out, "{v},");
        }
        out.push('\n');
    }
}

fn push_u16_grid(out: &mut String, arr: &[u16], per_line: usize, indent: &str) {
    for chunk in arr.chunks(per_line) {
        out.push_str(indent);
        for (idx, &v) in chunk.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            if v == 0 {
                out.push_str("0,");
            } else {
                let _ = write!(out, "0x{v:04X},");
            }
        }
        out.push('\n');
    }
}

fn push_compact_u16_elem(out: &mut String, arr: &[u16], per_line: usize, indent: &str) {
    let chunks: alloc::vec::Vec<&[u16]> = arr.chunks(per_line).collect();
    let last_idx = chunks.len().saturating_sub(1);
    for (ci, chunk) in chunks.iter().enumerate() {
        if ci == 0 {
            out.push_str(indent);
            out.push('[');
        } else {
            out.push_str(indent);
            out.push(' ');
        }
        for (idx, &v) in chunk.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            if v == 0 {
                out.push_str("0,");
            } else {
                let _ = write!(out, "0x{v:04X},");
            }
        }
        if ci == last_idx {
            out.push_str("],");
        }
        out.push('\n');
    }
}

fn emit_enc_pages(
    out: &mut String,
    l1_name: &str,
    pages_name: &str,
    l1: &[u8; 256],
    pages: &[EncPage],
    doc: &str,
) {
    let _ = writeln!(
        out,
        "/// {doc} L1 インデックス (0 = 空ページ, 1..={} = 有効ページ)",
        pages.len()
    );
    out.push_str("#[rustfmt::skip]\n");
    let _ = writeln!(out, "pub(super) static {l1_name}: [u8; 256] = [");
    push_u8_grid(out, l1, 32, "    ");
    out.push_str("];\n\n");

    let count = pages.len();
    let _ = writeln!(out, "/// {doc} 有効 BMP ページ ({count} ページ)");
    out.push_str("#[rustfmt::skip]\n");
    let _ = writeln!(
        out,
        "pub(super) static {pages_name}: [[u16; 256]; {count}] = ["
    );
    for page in pages {
        let _ = writeln!(out, "    // Page 0x{:02X}", page.hi_byte);
        push_compact_u16_elem(out, &page.slots, 64, "    ");
    }
    out.push_str("];\n\n");
}

fn emit_ebcdic_sbcs(t: &EbcdicTables) -> String {
    let mut out = String::with_capacity(32 * 1024);
    out.push_str("// 本ファイルは ICU 公式データ (ibm-930_P120-1999.ucm / ibm-939_P120-1999.ucm) から機械生成されています。\n");
    out.push_str("// 手動編集を行わず、cargo gen-tables ebcdic で再生成してください。\n\n");

    out.push_str(
        "/// CP290 (Cp930 用 SBCS：半角カナ収録) デコード表（0xFFFF は未定義または SO/SI 予約）\n",
    );
    out.push_str("#[rustfmt::skip]\n");
    out.push_str("pub(super) static CP290_DEC: [u16; 256] = [\n");
    push_u16_grid(&mut out, &t.cp290_dec, 16, "    ");
    out.push_str("];\n\n");

    out.push_str(
        "/// CP1027 (Cp939 用 SBCS：英小文字収録) デコード表（0xFFFF は未定義または SO/SI 予約）\n",
    );
    out.push_str("#[rustfmt::skip]\n");
    out.push_str("pub(super) static CP1027_DEC: [u16; 256] = [\n");
    push_u16_grid(&mut out, &t.cp1027_dec, 16, "    ");
    out.push_str("];\n\n");

    emit_enc_pages(
        &mut out,
        "CP290_ENC_L1",
        "CP290_ENC_PAGES",
        &t.cp290_enc_l1,
        &t.cp290_enc_pages,
        "CP290 (Cp930 SBCS) エンコード 2 段表 (0x0100=|0, 0x0200=|1)",
    );
    emit_enc_pages(
        &mut out,
        "CP1027_ENC_L1",
        "CP1027_ENC_PAGES",
        &t.cp1027_enc_l1,
        &t.cp1027_enc_pages,
        "CP1027 (Cp939 SBCS) エンコード 2 段表 (0x0100=|0, 0x0200=|1)",
    );

    out
}

fn push_escaped_byte(out: &mut String, b: u8) {
    if b == 0 {
        out.push_str("\\0");
    } else {
        let _ = write!(out, "\\x{b:02X}");
    }
}

fn push_byte_literal_u16_le(
    out: &mut String,
    rows: &[&[u16]],
    pairs_per_line: usize,
    indent: &str,
) {
    out.push_str("b\"\\\n");
    out.push_str(indent);
    let mut col_pairs = 0usize;
    for row in rows {
        for &v in *row {
            if col_pairs > 0 && col_pairs >= pairs_per_line {
                out.push_str("\\\n");
                out.push_str(indent);
                col_pairs = 0;
            }
            let [lo, hi] = v.to_le_bytes();
            push_escaped_byte(out, lo);
            push_escaped_byte(out, hi);
            col_pairs += 1;
        }
    }
    out.push_str("\";\n");
}

fn push_byte_literal_u16_be(
    out: &mut String,
    pages: &[&[u16]],
    pairs_per_line: usize,
    indent: &str,
) {
    out.push_str("b\"\\\n");
    out.push_str(indent);
    let mut col_pairs = 0usize;
    for page in pages {
        for &v in *page {
            if col_pairs > 0 && col_pairs >= pairs_per_line {
                out.push_str("\\\n");
                out.push_str(indent);
                col_pairs = 0;
            }
            push_escaped_byte(out, (v >> 8) as u8);
            push_escaped_byte(out, (v & 0xFF) as u8);
            col_pairs += 1;
        }
    }
    out.push_str("\";\n");
}

fn emit_ebcdic_dbcs_dec(t: &EbcdicTables) -> String {
    let mut out = String::with_capacity(96 * 1024);
    out.push_str("// 本ファイルは ICU 公式データ (ibm-930_P120-1999.ucm / ibm-939_P120-1999.ucm) から機械生成されています。\n");
    out.push_str("// 手動編集を行わず、cargo gen-tables ebcdic で再生成してください。\n\n");

    out.push_str("/// CCSID 300 DBCS 第 1 バイト L1 インデックス (0 = 空行, 1..=R = 行番号)\n");
    out.push_str("#[rustfmt::skip]\n");
    out.push_str("pub(super) static EBCDIC_DBCS_DEC_L1: [u8; 256] = [\n");
    push_u8_grid(&mut out, &t.dbcs_dec_l1, 32, "    ");
    out.push_str("];\n\n");

    let row_count = t.dbcs_dec_rows.len();
    let total_bytes = row_count * 190 * 2;
    let _ = writeln!(
        out,
        "/// CCSID 300 共有 DBCS → Unicode デコード 2 段表 ({row_count} 行 x 190 列 x LE 2B)"
    );
    out.push_str("#[rustfmt::skip]\n");
    let _ = write!(
        out,
        "pub(super) static EBCDIC_DBCS_DEC_BYTES: &[u8; {total_bytes}] = "
    );
    let row_slices: alloc::vec::Vec<&[u16]> =
        t.dbcs_dec_rows.iter().map(|r| r.slots.as_slice()).collect();
    push_byte_literal_u16_le(&mut out, &row_slices, 64, "    ");
    out
}

fn emit_ebcdic_dbcs_enc(t: &EbcdicTables) -> String {
    let mut out = String::with_capacity(240 * 1024);
    out.push_str("// 本ファイルは ICU 公式データ (ibm-930_P120-1999.ucm / ibm-939_P120-1999.ucm) から機械生成されています。\n");
    out.push_str("// 手動編集を行わず、cargo gen-tables ebcdic で再生成してください。\n\n");

    out.push_str("/// Unicode BMP → CCSID 300 共有 DBCS エンコード L1 インデックス\n");
    out.push_str("#[rustfmt::skip]\n");
    out.push_str("pub(super) static EBCDIC_DBCS_ENC_L1: [u8; 256] = [\n");
    push_u8_grid(&mut out, &t.dbcs_enc_l1, 32, "    ");
    out.push_str("];\n\n");

    let page_count = t.dbcs_enc_pages.len();
    let total_bytes = page_count * 256 * 2;
    let _ = writeln!(
        out,
        "/// Unicode BMP 有効ページ ({page_count} ページ x 256 スロット x [b1, b2])"
    );
    out.push_str("#[rustfmt::skip]\n");
    let _ = write!(
        out,
        "pub(super) static EBCDIC_DBCS_ENC_BYTES: &[u8; {total_bytes}] = "
    );
    let page_slices: alloc::vec::Vec<&[u16]> = t
        .dbcs_enc_pages
        .iter()
        .map(|p| p.slots.as_slice())
        .collect();
    push_byte_literal_u16_be(&mut out, &page_slices, 64, "    ");
    out
}

fn validate_generated(name: &str, content: &str) -> Result<usize, String> {
    if content.contains('\r') {
        return Err(format!("{name} に CR (\\r) が含まれています"));
    }
    let lines = content.lines().count();
    if lines > MAX_TABLE_LINES {
        return Err(format!(
            "{name} の行数が上限 {MAX_TABLE_LINES} 行を超過しています: {lines} 行"
        ));
    }
    Ok(lines)
}

pub(crate) fn emit_or_check(
    t: &EbcdicTables,
    output_dir: &PathBuf,
    check_only: bool,
) -> Result<(), String> {
    let files = [
        ("ebcdic_sbcs.rs", emit_ebcdic_sbcs(t)),
        ("ebcdic_dbcs_dec.rs", emit_ebcdic_dbcs_dec(t)),
        ("ebcdic_dbcs_enc.rs", emit_ebcdic_dbcs_enc(t)),
    ];

    if !check_only {
        Directory::create_all(output_dir).map_err(|e| {
            format!(
                "出力ディレクトリ {} の作成に失敗しました: {e}",
                output_dir.as_str()
            )
        })?;
    }

    for (name, generated) in &files {
        let lines = validate_generated(name, generated)?;
        let target_path = output_dir.join(*name);
        if check_only {
            let existing = File::read_all_text(&target_path).map_err(|e| {
                format!(
                    "--check: 既存ファイル {} の読込に失敗しました: {e}",
                    target_path.as_str()
                )
            })?;
            if existing != *generated {
                return Err(format!(
                    "--check 不一致: {} が最新の生成結果と一致しません（cargo gen-tables ebcdic を実行してください）",
                    target_path.as_str()
                ));
            }
            Console::write_line(&format!("OK (--check 一致): {name} ({lines} 行)"));
        } else {
            File::write_all_text(&target_path, generated).map_err(|e| {
                format!(
                    "ファイル {} の書き込みに失敗しました: {e}",
                    target_path.as_str()
                )
            })?;
            Console::write_line(&format!("生成完了: {} ({lines} 行)", target_path.as_str()));
        }
    }

    Ok(())
}
