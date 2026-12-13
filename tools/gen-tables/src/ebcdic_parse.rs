use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Diagnostics::{ProcessEncoding, ProcessStartInfo, Stdio};
use dotrs::System::IO::Write;
use dotrs::prelude::*;

pub(crate) struct EncPage {
    pub(crate) hi_byte: u8,
    pub(crate) slots: [u16; 256],
}

pub(crate) struct DbcsDecRow {
    pub(crate) slots: [u16; 190],
}

pub(crate) struct EbcdicTables {
    pub(crate) cp290_dec: [u16; 256],
    pub(crate) cp1027_dec: [u16; 256],
    pub(crate) cp290_enc_l1: [u8; 256],
    pub(crate) cp290_enc_pages: Vec<EncPage>,
    pub(crate) cp1027_enc_l1: [u8; 256],
    pub(crate) cp1027_enc_pages: Vec<EncPage>,
    pub(crate) dbcs_dec_l1: [u8; 256],
    pub(crate) dbcs_dec_rows: Vec<DbcsDecRow>,
    pub(crate) dbcs_enc_l1: [u8; 256],
    pub(crate) dbcs_enc_pages: Vec<EncPage>,
}

#[derive(Clone, Copy)]
enum UcmBytes {
    Sbcs(u8),
    Dbcs(u8, u8),
}

#[derive(Clone, Copy)]
struct UcmEntry {
    uni: u16,
    bytes: UcmBytes,
    precision: u8,
}

struct VariantRaw {
    sbcs_dec: [u16; 256],
    sbcs_enc: Vec<u16>,
    dbcs_dec: Vec<u16>,
    dbcs_enc: Vec<u16>,
    dbcs_enc_rt: Vec<bool>,
}

const SBCS_UNDEF: u16 = 0xFFFF;
const SBCS_FLAG_RT: u16 = 0x0100;
const SBCS_FLAG_FB: u16 = 0x0200;
const DBCS_GRID_DIM: usize = 190; // 0x41..=0xFE
const DBCS_GRID_LEN: usize = DBCS_GRID_DIM * DBCS_GRID_DIM;

fn dbcs_idx(b1: u8, b2: u8) -> Option<usize> {
    if (0x41..=0xFE).contains(&b1) && (0x41..=0xFE).contains(&b2) {
        Some(((b1 - 0x41) as usize) * DBCS_GRID_DIM + ((b2 - 0x41) as usize))
    } else {
        None
    }
}

fn parse_ucm_uni(token: &str, name: &str, line_no: usize) -> Result<u16, String> {
    let Some(inner) = token.strip_prefix("<U").and_then(|s| s.strip_suffix('>')) else {
        return Err(format!(
            "{name} {line_no} 行目の Unicode 列が <UXXXX> 形式ではありません: {token}"
        ));
    };
    let val = u32::from_str_radix(inner, 16)
        .map_err(|_| format!("{name} {line_no} 行目の Unicode 16進数が不正です: {token}"))?;
    if val > 0xFFFF || (0xD800..=0xDFFF).contains(&val) {
        return Err(format!(
            "{name} {line_no} 行目に BMP 外またはサロゲートの文字があります: {token}"
        ));
    }
    Ok(val as u16)
}

fn parse_ucm_bytes(token: &str, name: &str, line_no: usize) -> Result<UcmBytes, String> {
    let mut rest = token;
    let mut buf = [0u8; 4];
    let mut count = 0usize;
    while !rest.is_empty() {
        let Some(after_prefix) = rest
            .strip_prefix("\\x")
            .or_else(|| rest.strip_prefix("\\X"))
        else {
            return Err(format!(
                "{name} {line_no} 行目のバイト列形式が不正です: {token}"
            ));
        };
        let Some(hex) = after_prefix.get(..2) else {
            return Err(format!(
                "{name} {line_no} 行目のバイト列が短すぎます: {token}"
            ));
        };
        let b = u8::from_str_radix(hex, 16)
            .map_err(|_| format!("{name} {line_no} 行目のバイト 16進数が不正です: {token}"))?;
        let Some(slot) = buf.get_mut(count) else {
            return Err(format!(
                "{name} {line_no} 行目に 3 バイト以上のシーケンスがあります: {token}"
            ));
        };
        *slot = b;
        count += 1;
        rest = after_prefix.get(2..).unwrap_or("");
    }
    match (count, buf.first().copied(), buf.get(1).copied()) {
        (1, Some(b), _) => Ok(UcmBytes::Sbcs(b)),
        (2, Some(b1), Some(b2)) => Ok(UcmBytes::Dbcs(b1, b2)),
        _ => Err(format!(
            "{name} {line_no} 行目のバイト長 ({count}) が対象外です: {token}"
        )),
    }
}

fn parse_ucm(text: &str, name: &str) -> Result<(Vec<UcmEntry>, Vec<UcmEntry>), String> {
    let mut entries = Vec::new();
    let mut subchars = Vec::new();
    let mut in_charmap = false;

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx.saturating_add(1);
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "CHARMAP" {
            in_charmap = true;
            continue;
        }
        if line == "END CHARMAP" {
            in_charmap = false;
            continue;
        }
        if !in_charmap {
            continue;
        }

        let Some(bar_pos) = line.rfind('|') else {
            return Err(format!(
                "{name} {line_no} 行目に精度タグ (|0..|3) がありません: {line}"
            ));
        };
        let left = line.get(..bar_pos).unwrap_or("").trim();
        let prec_str = line.get(bar_pos + 1..).unwrap_or("").trim();
        let precision = match prec_str {
            "0" => 0u8,
            "1" => 1u8,
            "2" => 2u8,
            "3" => 3u8,
            _ => {
                return Err(format!(
                    "{name} {line_no} 行目に未知の精度タグがあります: |{prec_str}"
                ));
            }
        };

        let mut cols = left.split_whitespace();
        let Some(uni_tok) = cols.next() else {
            return Err(format!(
                "{name} {line_no} 行目の Unicode 列が欠落しています"
            ));
        };
        let Some(bytes_tok) = cols.next() else {
            return Err(format!("{name} {line_no} 行目のバイト列が欠落しています"));
        };

        let uni = parse_ucm_uni(uni_tok, name, line_no)?;
        let bytes = parse_ucm_bytes(bytes_tok, name, line_no)?;

        match bytes {
            UcmBytes::Sbcs(b) => {
                if b == 0x0E || b == 0x0F {
                    continue;
                }
            }
            UcmBytes::Dbcs(b1, b2) => {
                if uni == 0 {
                    return Err(format!(
                        "{name} {line_no} 行目の DBCS が U+0000 へマップされています"
                    ));
                }
                let valid = (b1 == 0x40 && b2 == 0x40)
                    || ((0x41..=0xFE).contains(&b1) && (0x41..=0xFE).contains(&b2));
                if !valid {
                    return Err(format!(
                        "{name} {line_no} 行目の DBCS バイト範囲が不正です: 0x{b1:02X}{b2:02X}"
                    ));
                }
            }
        }

        let entry = UcmEntry {
            uni,
            bytes,
            precision,
        };
        if precision == 2 {
            subchars.push(entry);
        } else {
            entries.push(entry);
        }
    }

    if entries.is_empty() {
        return Err(format!(
            "{name} から有効な CHARMAP エントリが読み込めませんでした"
        ));
    }
    Ok((entries, subchars))
}

fn build_variant_raw(entries: &[UcmEntry], name: &str) -> Result<VariantRaw, String> {
    let mut sbcs_dec = [SBCS_UNDEF; 256];
    let mut sbcs_enc = vec![0u16; 65536];
    let mut dbcs_dec = vec![0u16; DBCS_GRID_LEN];
    let mut dbcs_enc = vec![0u16; 65536];
    let mut dbcs_enc_rt = vec![false; 65536];
    let mut space_4040 = None;

    // Pass 1: |0 (双方向完全往復)
    for &e in entries {
        if e.precision != 0 {
            continue;
        }
        match e.bytes {
            UcmBytes::Sbcs(b) => {
                if let Some(slot) = sbcs_dec.get_mut(b as usize) {
                    if *slot != SBCS_UNDEF {
                        return Err(format!("{name} SBCS |0 デコード衝突: 0x{b:02X}"));
                    }
                    *slot = e.uni;
                }
                if let Some(slot) = sbcs_enc.get_mut(e.uni as usize) {
                    if *slot != 0 || dbcs_enc.get(e.uni as usize).copied().unwrap_or(0) != 0 {
                        return Err(format!("{name} |0 エンコード衝突: U+{:04X}", e.uni));
                    }
                    *slot = SBCS_FLAG_RT | (b as u16);
                }
            }
            UcmBytes::Dbcs(b1, b2) => {
                if b1 == 0x40 && b2 == 0x40 {
                    if space_4040.is_some() {
                        return Err(format!("{name} DBCS 0x4040 重複"));
                    }
                    space_4040 = Some(e.uni);
                } else {
                    let idx = dbcs_idx(b1, b2).ok_or_else(|| {
                        format!("{name} DBCS インデックス範囲外: 0x{b1:02X}{b2:02X}")
                    })?;
                    if let Some(slot) = dbcs_dec.get_mut(idx) {
                        if *slot != 0 {
                            return Err(format!("{name} DBCS |0 デコード衝突: 0x{b1:02X}{b2:02X}"));
                        }
                        *slot = e.uni;
                    }
                }
                if let Some(slot) = dbcs_enc.get_mut(e.uni as usize) {
                    if *slot != 0 || sbcs_enc.get(e.uni as usize).copied().unwrap_or(0) != 0 {
                        return Err(format!("{name} |0 エンコード衝突: U+{:04X}", e.uni));
                    }
                    *slot = ((b1 as u16) << 8) | (b2 as u16);
                    if let Some(rt) = dbcs_enc_rt.get_mut(e.uni as usize) {
                        *rt = true;
                    }
                }
            }
        }
    }

    if space_4040 != Some(0x3000) {
        return Err(format!(
            "{name} の DBCS 0x4040 が U+3000 (|0) ではありません: {space_4040:?}"
        ));
    }

    // Pass 2: |1 (U->E フォールバック、空きスロットのみ)
    for &e in entries {
        if e.precision != 1 {
            continue;
        }
        let u = e.uni as usize;
        if sbcs_enc.get(u).copied().unwrap_or(0) != 0 || dbcs_enc.get(u).copied().unwrap_or(0) != 0
        {
            continue;
        }
        match e.bytes {
            UcmBytes::Sbcs(b) => {
                if let Some(slot) = sbcs_enc.get_mut(u) {
                    *slot = SBCS_FLAG_FB | (b as u16);
                }
            }
            UcmBytes::Dbcs(b1, b2) => {
                if let Some(slot) = dbcs_enc.get_mut(u) {
                    *slot = ((b1 as u16) << 8) | (b2 as u16);
                }
            }
        }
    }

    // Pass 3: |3 (E->U フォールバック、デコード空きスロットのみ)
    for &e in entries {
        if e.precision != 3 {
            continue;
        }
        match e.bytes {
            UcmBytes::Sbcs(b) => {
                if let Some(slot) = sbcs_dec.get_mut(b as usize)
                    && *slot == SBCS_UNDEF
                {
                    *slot = e.uni;
                }
            }
            UcmBytes::Dbcs(b1, b2) => {
                if b1 == 0x40 && b2 == 0x40 {
                    continue;
                }
                if let Some(idx) = dbcs_idx(b1, b2)
                    && let Some(slot) = dbcs_dec.get_mut(idx)
                    && *slot == 0
                {
                    *slot = e.uni;
                }
            }
        }
    }

    Ok(VariantRaw {
        sbcs_dec,
        sbcs_enc,
        dbcs_dec,
        dbcs_enc,
        dbcs_enc_rt,
    })
}

fn build_enc_pages(map: &[u16]) -> ([u8; 256], Vec<EncPage>) {
    let mut l1 = [0u8; 256];
    let mut pages = Vec::new();
    for hi in 0usize..256usize {
        let start = hi * 256;
        let end = start + 256;
        let Some(slice) = map.get(start..end) else {
            continue;
        };
        if slice.iter().any(|&v| v != 0) {
            let mut slots = [0u16; 256];
            slots.copy_from_slice(slice);
            pages.push(EncPage {
                hi_byte: hi as u8,
                slots,
            });
            if let Some(l1_slot) = l1.get_mut(hi) {
                *l1_slot = pages.len() as u8;
            }
        }
    }
    (l1, pages)
}

fn lookup_page(l1: &[u8; 256], pages: &[EncPage], u: u16) -> u16 {
    let hi = ((u >> 8) & 0xFF) as usize;
    let lo = (u & 0xFF) as usize;
    let page_id = l1.get(hi).copied().unwrap_or(0) as usize;
    if page_id == 0 {
        return 0;
    }
    pages
        .get(page_id - 1)
        .and_then(|p| p.slots.get(lo).copied())
        .unwrap_or(0)
}

fn sim_decode_sbcs(t: &EbcdicTables, is_cp939: bool, b: u8) -> Option<u16> {
    let dec = if is_cp939 {
        &t.cp1027_dec
    } else {
        &t.cp290_dec
    };
    let v = dec.get(b as usize).copied().unwrap_or(SBCS_UNDEF);
    if v == SBCS_UNDEF { None } else { Some(v) }
}

fn sim_encode_sbcs(t: &EbcdicTables, is_cp939: bool, u: u16, accept_fb: bool) -> Option<u8> {
    let entry = if is_cp939 {
        lookup_page(&t.cp1027_enc_l1, &t.cp1027_enc_pages, u)
    } else {
        lookup_page(&t.cp290_enc_l1, &t.cp290_enc_pages, u)
    };
    if entry == 0 {
        return None;
    }
    if (entry & SBCS_FLAG_RT) != 0 || (accept_fb && (entry & SBCS_FLAG_FB) != 0) {
        Some((entry & 0xFF) as u8)
    } else {
        None
    }
}

fn sim_decode_dbcs(t: &EbcdicTables, b1: u8, b2: u8) -> Option<u16> {
    if b1 == 0x40 && b2 == 0x40 {
        return Some(0x3000);
    }
    if !(0x41..=0xFE).contains(&b1) || !(0x41..=0xFE).contains(&b2) {
        return None;
    }
    let row_id = t.dbcs_dec_l1.get(b1 as usize).copied().unwrap_or(0) as usize;
    if row_id == 0 {
        return None;
    }
    let v = t
        .dbcs_dec_rows
        .get(row_id - 1)
        .and_then(|r| r.slots.get((b2 - 0x41) as usize).copied())
        .unwrap_or(0);
    if v == 0 { None } else { Some(v) }
}

fn sim_encode_dbcs(t: &EbcdicTables, u: u16, accept_fb: bool) -> Option<(u8, u8)> {
    let raw = lookup_page(&t.dbcs_enc_l1, &t.dbcs_enc_pages, u);
    if raw == 0 {
        return None;
    }
    let b1 = (raw >> 8) as u8;
    let b2 = (raw & 0xFF) as u8;
    if !accept_fb && sim_decode_dbcs(t, b1, b2) != Some(u) {
        return None;
    }
    Some((b1, b2))
}

fn sim_encode_any(t: &EbcdicTables, is_cp939: bool, u: u16, accept_fb: bool) -> Option<UcmBytes> {
    if let Some(b) = sim_encode_sbcs(t, is_cp939, u, accept_fb) {
        Some(UcmBytes::Sbcs(b))
    } else if let Some((b1, b2)) = sim_encode_dbcs(t, u, accept_fb) {
        Some(UcmBytes::Dbcs(b1, b2))
    } else {
        None
    }
}

fn verify_variant_entries(
    t: &EbcdicTables,
    is_cp939: bool,
    entries: &[UcmEntry],
    subchars: &[UcmEntry],
    raw: &VariantRaw,
    name: &str,
) -> Result<(), String> {
    let mut rt_count = 0usize;
    let mut fb_enc_count = 0usize;
    let mut fb_dec_count = 0usize;

    // 1. DBCS |0 判定とテーブル整合の検証
    for u in 0usize..65536usize {
        let code = raw.dbcs_enc.get(u).copied().unwrap_or(0);
        if code != 0 {
            let b1 = (code >> 8) as u8;
            let b2 = (code & 0xFF) as u8;
            let is_rt = raw.dbcs_enc_rt.get(u).copied().unwrap_or(false);
            let dec_matches = sim_decode_dbcs(t, b1, b2) == Some(u as u16);
            if is_rt != dec_matches {
                return Err(format!(
                    "{name}: DBCS |0 判定の整合性エラー U+{u:04X} -> 0x{b1:02X}{b2:02X} (rt={is_rt}, dec={dec_matches})"
                ));
            }
        }
    }

    // 2. 全エントリ 3 段階検証 (|0, |1, |3)
    for &e in entries {
        match e.precision {
            0 => {
                rt_count += 1;
                match e.bytes {
                    UcmBytes::Sbcs(b) => {
                        if sim_decode_sbcs(t, is_cp939, b) != Some(e.uni)
                            || sim_encode_sbcs(t, is_cp939, e.uni, false) != Some(b)
                        {
                            return Err(format!(
                                "{name}: SBCS |0 往復不一致 0x{b:02X} <-> U+{:04X}",
                                e.uni
                            ));
                        }
                    }
                    UcmBytes::Dbcs(b1, b2) => {
                        if sim_decode_dbcs(t, b1, b2) != Some(e.uni)
                            || sim_encode_dbcs(t, e.uni, false) != Some((b1, b2))
                        {
                            return Err(format!(
                                "{name}: DBCS |0 往復不一致 0x{b1:02X}{b2:02X} <-> U+{:04X}",
                                e.uni
                            ));
                        }
                    }
                }
            }
            1 => {
                fb_enc_count += 1;
                let got = sim_encode_any(t, is_cp939, e.uni, true);
                let ok_first = match (got, e.bytes) {
                    (Some(UcmBytes::Sbcs(gb)), UcmBytes::Sbcs(eb)) => gb == eb,
                    (Some(UcmBytes::Dbcs(gb1, gb2)), UcmBytes::Dbcs(eb1, eb2)) => {
                        gb1 == eb1 && gb2 == eb2
                    }
                    _ => true, // 既に |0 等でエンコード済みの場合も許容し、下で冪等性検査
                };
                if !ok_first && raw.sbcs_enc.get(e.uni as usize).copied().unwrap_or(0) == 0 {
                    // DBCS スロットに既に先着があったか確認
                    let expected_code = match e.bytes {
                        UcmBytes::Dbcs(b1, b2) => ((b1 as u16) << 8) | (b2 as u16),
                        UcmBytes::Sbcs(_) => 0,
                    };
                    if raw.dbcs_enc.get(e.uni as usize).copied().unwrap_or(0) == expected_code {
                        return Err(format!("{name}: |1 エンコード不一致 U+{:04X}", e.uni));
                    }
                }
                let Some(enc_bytes) = got else {
                    return Err(format!(
                        "{name}: |1 文字 U+{:04X} がエンコード不能です",
                        e.uni
                    ));
                };
                let dec_u = match enc_bytes {
                    UcmBytes::Sbcs(b) => sim_decode_sbcs(t, is_cp939, b),
                    UcmBytes::Dbcs(b1, b2) => sim_decode_dbcs(t, b1, b2),
                };
                let Some(du) = dec_u else {
                    return Err(format!("{name}: |1 デコード後が未定義です U+{:04X}", e.uni));
                };
                let re_enc = sim_encode_any(t, is_cp939, du, true);
                let idem = match (enc_bytes, re_enc) {
                    (UcmBytes::Sbcs(a), Some(UcmBytes::Sbcs(b))) => a == b,
                    (UcmBytes::Dbcs(a1, a2), Some(UcmBytes::Dbcs(b1, b2))) => a1 == b1 && a2 == b2,
                    _ => false,
                };
                if !idem {
                    return Err(format!(
                        "{name}: |1 冪等性検証に失敗しました U+{:04X}",
                        e.uni
                    ));
                }
            }
            3 => {
                fb_dec_count += 1;
                let dec = match e.bytes {
                    UcmBytes::Sbcs(b) => sim_decode_sbcs(t, is_cp939, b),
                    UcmBytes::Dbcs(b1, b2) => sim_decode_dbcs(t, b1, b2),
                };
                if dec != Some(e.uni) {
                    return Err(format!("{name}: |3 デコード不一致 U+{:04X}", e.uni));
                }
                if let Some(enc_bytes) = sim_encode_any(t, is_cp939, e.uni, true) {
                    let re_dec = match enc_bytes {
                        UcmBytes::Sbcs(b) => sim_decode_sbcs(t, is_cp939, b),
                        UcmBytes::Dbcs(b1, b2) => sim_decode_dbcs(t, b1, b2),
                    };
                    if re_dec != Some(e.uni) {
                        return Err(format!("{name}: |3 再デコード冪等性不一致 U+{:04X}", e.uni));
                    }
                }
            }
            _ => {}
        }
    }

    // 3. |2 (Subchar) 除外検証
    for &s in subchars {
        let has_rt_dec = match s.bytes {
            UcmBytes::Sbcs(b) => entries
                .iter()
                .any(|e| matches!(e.bytes, UcmBytes::Sbcs(eb) if eb == b)),
            UcmBytes::Dbcs(b1, b2) => entries
                .iter()
                .any(|e| matches!(e.bytes, UcmBytes::Dbcs(eb1, eb2) if eb1 == b1 && eb2 == b2)),
        };
        if !has_rt_dec {
            let dec = match s.bytes {
                UcmBytes::Sbcs(b) => sim_decode_sbcs(t, is_cp939, b),
                UcmBytes::Dbcs(b1, b2) => sim_decode_dbcs(t, b1, b2),
            };
            if dec.is_some() {
                return Err(format!("{name}: |2 専用コードが誤登録されています"));
            }
        }
        if !entries.iter().any(|e| e.uni == s.uni)
            && sim_encode_any(t, is_cp939, s.uni, true).is_some()
        {
            return Err(format!(
                "{name}: |2 専用文字 U+{:04X} が誤登録されています",
                s.uni
            ));
        }
    }

    Console::write_line(&format!(
        "  {name} 検証完了: |0={rt_count}件, |1={fb_enc_count}件, |3={fb_dec_count}件, |2除外={}件",
        subchars.len()
    ));
    Ok(())
}

fn sim_encode_bytes(t: &EbcdicTables, is_cp939: bool, text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut in_dbcs = false;
    for ch in text.chars() {
        let u = ch as u32;
        if u > 0xFFFF {
            return Err(format!("BMP 外文字は非対応です: U+{u:04X}"));
        }
        let u16_ch = u as u16;
        if let Some(b) = sim_encode_sbcs(t, is_cp939, u16_ch, true) {
            if in_dbcs {
                out.push(0x0F);
                in_dbcs = false;
            }
            out.push(b);
        } else if let Some((b1, b2)) = sim_encode_dbcs(t, u16_ch, true) {
            if !in_dbcs {
                out.push(0x0E);
                in_dbcs = true;
            }
            out.push(b1);
            out.push(b2);
        } else {
            return Err(format!("EBCDIC で表現できない文字です: U+{u:04X}"));
        }
    }
    if in_dbcs {
        out.push(0x0F);
    }
    Ok(out)
}

fn run_linux_iconv(from: &str, to: &str, input: &[u8]) -> Option<Vec<u8>> {
    let mut child = ProcessStartInfo::new("iconv")
        .args(["-f", from, "-t", to])
        .stdin(Stdio::Piped)
        .stdout(Stdio::Piped)
        .stderr(Stdio::Piped)
        .start()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input);
    }
    let output = child.wait_with_output().ok()?;
    if output.success() {
        Some(output.stdout)
    } else {
        None
    }
}

fn verify_os_ebcdic(t: &EbcdicTables) -> Result<(), String> {
    let sample = "ABCabc123ｱｲｳｴｵ日本語漢字　、。「」";
    let bytes_930 = sim_encode_bytes(t, false, sample)?;
    let bytes_939 = sim_encode_bytes(t, true, sample)?;

    if Environment::is_windows() {
        let res_930 = ProcessEncoding::CodePage(50930).decode(&bytes_930);
        let res_939 = ProcessEncoding::CodePage(50939).decode(&bytes_939);
        if let (Ok(d930), Ok(d939)) = (res_930, res_939) {
            if d930 != sample || d939 != sample {
                return Err(format!(
                    "Windows NLS (50930/50939) 突合が不一致です: 930={d930:?}, 939={d939:?}"
                ));
            }
            Console::write_line("OS 突合完了: Windows NLS (50930/50939) と完全一致しました");
        } else {
            Console::write_line(
                "OS 突合: 本 Windows 環境には NLS コードページ 50930/50939 が未導入のためスキップしました",
            );
        }
        return Ok(());
    }

    if let (Some(dec_930), Some(dec_939)) = (
        run_linux_iconv("IBM930", "UTF-8", &bytes_930),
        run_linux_iconv("IBM939", "UTF-8", &bytes_939),
    ) {
        if dec_930.as_slice() != sample.as_bytes() || dec_939.as_slice() != sample.as_bytes() {
            return Err(String::from(
                "Linux iconv (IBM930/IBM939 -> UTF-8) 突合が不一致です",
            ));
        }
        let Some(enc_930) = run_linux_iconv("UTF-8", "IBM930", sample.as_bytes()) else {
            return Err(String::from(
                "Linux iconv (UTF-8 -> IBM930) の実行に失敗しました",
            ));
        };
        let Some(enc_939) = run_linux_iconv("UTF-8", "IBM939", sample.as_bytes()) else {
            return Err(String::from(
                "Linux iconv (UTF-8 -> IBM939) の実行に失敗しました",
            ));
        };
        if enc_930 != bytes_930 || enc_939 != bytes_939 {
            return Err(String::from(
                "Linux iconv (UTF-8 -> IBM930/IBM939) バイト列突合が不一致です",
            ));
        }
        Console::write_line("OS 突合完了: Linux iconv (IBM930/IBM939) 双方向と 100% 一致しました");
    } else {
        Console::write_line(
            "OS 突合: 本環境 (Alpine musl 等) では iconv IBM930/IBM939 が非対応のためスキップしました",
        );
    }
    Ok(())
}

pub(crate) fn build_and_verify(
    ucm930_txt: &str,
    ucm939_txt: &str,
    run_os_check: bool,
) -> Result<EbcdicTables, String> {
    let (entries_930, subs_930) = parse_ucm(ucm930_txt, "ibm-930_P120-1999.ucm")?;
    let (entries_939, subs_939) = parse_ucm(ucm939_txt, "ibm-939_P120-1999.ucm")?;

    let raw_930 = build_variant_raw(&entries_930, "ibm-930")?;
    let raw_939 = build_variant_raw(&entries_939, "ibm-939")?;

    let mut dbcs_dec_l1 = [0u8; 256];
    let mut dbcs_dec_rows = Vec::new();

    for b1 in 0x41u8..=0xFEu8 {
        let row_base = ((b1 - 0x41) as usize) * DBCS_GRID_DIM;
        let mut row = [0u16; DBCS_GRID_DIM];
        let mut has_any = false;
        for b2 in 0x41u8..=0xFEu8 {
            let col = (b2 - 0x41) as usize;
            let idx = row_base + col;
            let u930 = raw_930.dbcs_dec.get(idx).copied().unwrap_or(0);
            let u939 = raw_939.dbcs_dec.get(idx).copied().unwrap_or(0);
            if u930 != u939 {
                return Err(format!(
                    "DBCS デコードが 930/939 間で不一致です: 0x{b1:02X}{b2:02X} (0x{u930:04X} != 0x{u939:04X})"
                ));
            }
            if u930 != 0 {
                if let Some(cell) = row.get_mut(col) {
                    *cell = u930;
                }
                has_any = true;
            }
        }
        if has_any {
            dbcs_dec_rows.push(DbcsDecRow { slots: row });
            if let Some(l1_slot) = dbcs_dec_l1.get_mut(b1 as usize) {
                *l1_slot = dbcs_dec_rows.len() as u8;
            }
        }
    }

    let mut shared_dbcs_enc = vec![0u16; 65536];
    for u in 0usize..65536usize {
        let e930 = raw_930.dbcs_enc.get(u).copied().unwrap_or(0);
        let e939 = raw_939.dbcs_enc.get(u).copied().unwrap_or(0);
        if e930 != e939 {
            return Err(format!(
                "DBCS エンコードが 930/939 間で不一致です: U+{u:04X} (0x{e930:04X} != 0x{e939:04X})"
            ));
        }
        if let Some(slot) = shared_dbcs_enc.get_mut(u) {
            *slot = e930;
        }
    }

    let (cp290_enc_l1, cp290_enc_pages) = build_enc_pages(&raw_930.sbcs_enc);
    let (cp1027_enc_l1, cp1027_enc_pages) = build_enc_pages(&raw_939.sbcs_enc);
    let (dbcs_enc_l1, dbcs_enc_pages) = build_enc_pages(&shared_dbcs_enc);

    let tables = EbcdicTables {
        cp290_dec: raw_930.sbcs_dec,
        cp1027_dec: raw_939.sbcs_dec,
        cp290_enc_l1,
        cp290_enc_pages,
        cp1027_enc_l1,
        cp1027_enc_pages,
        dbcs_dec_l1,
        dbcs_dec_rows,
        dbcs_enc_l1,
        dbcs_enc_pages,
    };

    verify_variant_entries(&tables, false, &entries_930, &subs_930, &raw_930, "ibm-930")?;
    verify_variant_entries(&tables, true, &entries_939, &subs_939, &raw_939, "ibm-939")?;
    Console::write_line(&format!(
        "共有 CCSID 300 集計: dec行={}, encページ={}",
        tables.dbcs_dec_rows.len(),
        tables.dbcs_enc_pages.len(),
    ));

    if run_os_check {
        verify_os_ebcdic(&tables)?;
    }
    Ok(tables)
}
