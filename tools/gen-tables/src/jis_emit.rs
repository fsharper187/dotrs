use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;
use dotrs::prelude::*;

use crate::jis_parse::JisTables;

const MAX_TABLE_LINES: usize = 750;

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

fn emit_jis_dec(t: &JisTables) -> String {
    let mut out = String::with_capacity(64 * 1024);
    out.push_str("// 本ファイルは公開標準データ (Unicode CP932.TXT / WHATWG index-jis0208.txt / index-jis0212.txt) から機械生成されています。\n");
    out.push_str("// 手動編集を行わず、cargo gen-tables jis で再生成してください。\n\n");

    out.push_str("/// JIS X 0208 (94x94 = 8,836 区点) デコード表（区点 1..=8, 16..=84 のみ定義、0 は未定義）\n");
    out.push_str("#[rustfmt::skip]\n");
    out.push_str("pub(super) static JIS0208_DEC: [u16; 8836] = [\n");
    push_u16_grid(&mut out, &t.jis0208_dec, 32, "    ");
    out.push_str("];\n\n");

    out.push_str("/// CP932 13区 (NEC 特殊文字: 0x8740..=0x879E, ptr 1128..=1221) デコード表\n");
    out.push_str("#[rustfmt::skip]\n");
    out.push_str("pub(super) static CP932_NEC_ROW13_DEC: [u16; 94] = [\n");
    push_u16_grid(&mut out, &t.nec_row13_dec, 16, "    ");
    out.push_str("];\n\n");

    out.push_str(
        "/// CP932 89〜92区 (NEC 選定 IBM 拡張: 0xED40..=0xEEFC, ptr 8272..=8647) デコード表\n",
    );
    out.push_str("#[rustfmt::skip]\n");
    out.push_str("pub(super) static CP932_NEC_IBM_DEC: [u16; 376] = [\n");
    push_u16_grid(&mut out, &t.nec_ibm_dec, 24, "    ");
    out.push_str("];\n\n");

    out.push_str(
        "/// CP932 115〜119区 (IBM 拡張: 0xFA40..=0xFC4B, ptr 10716..=11103) デコード表\n",
    );
    out.push_str("#[rustfmt::skip]\n");
    out.push_str("pub(super) static CP932_IBM_EXT_DEC: [u16; 388] = [\n");
    push_u16_grid(&mut out, &t.ibm_ext_dec, 24, "    ");
    out.push_str("];\n\n");

    out.push_str("/// JIS X 0212 区インデックス (0 = 空区, 1..=K = JIS0212_DEC_ROWS の 1-based インデックス)\n");
    out.push_str("#[rustfmt::skip]\n");
    out.push_str("pub(super) static JIS0212_ROW_L1: [u8; 94] = [\n");
    push_u8_grid(&mut out, &t.jis0212_row_l1, 32, "    ");
    out.push_str("];\n\n");

    let row_count = t.jis0212_rows.len();
    let _ = writeln!(
        out,
        "/// JIS X 0212 有効区 ({row_count} 区 x 94 点) デコード表"
    );
    out.push_str("#[rustfmt::skip]\n");
    let _ = writeln!(
        out,
        "pub(super) static JIS0212_DEC_ROWS: [[u16; 94]; {row_count}] = ["
    );
    for row in &t.jis0212_rows {
        out.push_str("    [\n");
        push_u16_grid(&mut out, row, 32, "        ");
        out.push_str("    ],\n");
    }
    out.push_str("];\n");
    out
}

fn emit_jis_enc_lo(t: &JisTables) -> String {
    let mut out = String::with_capacity(64 * 1024);
    out.push_str("// 本ファイルは公開標準データ (Unicode CP932.TXT / WHATWG index-jis0208.txt) から機械生成されています。\n");
    out.push_str("// 手動編集を行わず、cargo gen-tables jis で再生成してください。\n\n");

    out.push_str("/// Unicode BMP 256 ページの L1 インデックス (0 = 空ページ, 1..=K_LO = 前半, K_LO+1.. = 後半)\n");
    out.push_str("#[rustfmt::skip]\n");
    out.push_str("pub(super) static JIS_ENC_L1: [u8; 256] = [\n");
    push_u8_grid(&mut out, &t.enc_l1, 32, "    ");
    out.push_str("];\n\n");

    let lo_count = t.lo_pages.len();
    let _ = writeln!(
        out,
        "pub(super) const JIS_ENC_LO_COUNT: usize = {lo_count};\n"
    );
    let _ = writeln!(
        out,
        "/// Unicode BMP 前半有効ページ ({lo_count} ページ) → JIS/CP932 エンコード 2 段表"
    );
    out.push_str("#[rustfmt::skip]\n");
    let _ = writeln!(
        out,
        "pub(super) static JIS_ENC_LO_PAGES: [[u16; 256]; {lo_count}] = ["
    );
    for page in &t.lo_pages {
        let _ = writeln!(out, "    // Page 0x{:02X}", page.hi_byte);
        out.push_str("    [\n");
        push_u16_grid(&mut out, &page.slots, 32, "        ");
        out.push_str("    ],\n");
    }
    out.push_str("];\n");
    out
}

fn emit_jis_enc_hi(t: &JisTables) -> String {
    let mut out = String::with_capacity(64 * 1024);
    out.push_str("// 本ファイルは公開標準データ (Unicode CP932.TXT / WHATWG index-jis0208.txt) から機械生成されています。\n");
    out.push_str("// 手動編集を行わず、cargo gen-tables jis で再生成してください。\n\n");

    let hi_count = t.hi_pages.len();
    let _ = writeln!(
        out,
        "/// Unicode BMP 後半有効ページ ({hi_count} ページ) → JIS/CP932 エンコード 2 段表"
    );
    out.push_str("#[rustfmt::skip]\n");
    let _ = writeln!(
        out,
        "pub(super) static JIS_ENC_HI_PAGES: [[u16; 256]; {hi_count}] = ["
    );
    for page in &t.hi_pages {
        let _ = writeln!(out, "    // Page 0x{:02X}", page.hi_byte);
        out.push_str("    [\n");
        push_u16_grid(&mut out, &page.slots, 32, "        ");
        out.push_str("    ],\n");
    }
    out.push_str("];\n");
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
    t: &JisTables,
    output_dir: &PathBuf,
    check_only: bool,
) -> Result<(), String> {
    let files = [
        ("jis_dec.rs", emit_jis_dec(t)),
        ("jis_enc_lo.rs", emit_jis_enc_lo(t)),
        ("jis_enc_hi.rs", emit_jis_enc_hi(t)),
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
                    "--check 不一致: {} が最新の生成結果と一致しません（cargo gen-tables jis を実行してください）",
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
