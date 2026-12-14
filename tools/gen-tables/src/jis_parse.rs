use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::Diagnostics::ProcessEncoding;
use dotrs::prelude::*;

const FLAG_JIS0208: u16 = 0x4000;
const FLAG_CP932_EXT: u16 = 0x8000;
const PTR_MASK: u16 = 0x3FFF;

/// 7 組の記号揺れ対象: `(pointer, JIS 標準 UTF-16, CP932 UTF-16)`
const COMPAT_7: [(usize, u16, u16); 7] = [
    (28, 0x2014, 0x2015),  // (1, 29) 0x815C ダッシュ / ホリゾンタルバー
    (32, 0x301C, 0xFF5E),  // (1, 33) 0x8160 波ダッシュ / 全角チルダ
    (33, 0x2016, 0x2225),  // (1, 34) 0x8161 平行記号
    (60, 0x2212, 0xFF0D),  // (1, 61) 0x817C 負号 / 全角ハイフンマイナス
    (80, 0x00A2, 0xFFE0),  // (1, 81) 0x8191 セント記号
    (81, 0x00A3, 0xFFE1),  // (1, 82) 0x8192 ポンド記号
    (137, 0x00AC, 0xFFE2), // (2, 44) 0x81CA 否定記号
];

pub(crate) struct EncPage {
    pub(crate) hi_byte: u8,
    pub(crate) slots: [u16; 256],
}

pub(crate) struct JisTables {
    pub(crate) jis0208_dec: Vec<u16>,
    pub(crate) nec_row13_dec: Vec<u16>,
    pub(crate) nec_ibm_dec: Vec<u16>,
    pub(crate) ibm_ext_dec: Vec<u16>,
    pub(crate) jis0212_row_l1: [u8; 94],
    pub(crate) jis0212_rows: Vec<[u16; 94]>,
    pub(crate) enc_l1: [u8; 256],
    pub(crate) lo_pages: Vec<EncPage>,
    pub(crate) hi_pages: Vec<EncPage>,
}

fn sjis_pair_to_pointer(b1: u8, b2: u8) -> Option<usize> {
    let row_pair = match b1 {
        0x81..=0x9F => (b1 - 0x81) as usize,
        0xE0..=0xFC => (b1 - 0xE0 + 31) as usize,
        _ => return None,
    };
    let t = match b2 {
        0x40..=0x7E => (b2 - 0x40) as usize,
        0x80..=0xFC => (b2 - 0x41) as usize,
        _ => return None,
    };
    Some(row_pair * 188 + t)
}

fn pointer_to_sjis_pair(pointer: usize) -> Option<(u8, u8)> {
    if pointer >= 11280 {
        return None;
    }
    let row_pair = pointer / 188;
    let t = pointer % 188;
    let b1 = if row_pair < 31 {
        (0x81 + row_pair) as u8
    } else {
        (0xE0 + row_pair - 31) as u8
    };
    let b2 = if t < 63 {
        (0x40 + t) as u8
    } else {
        (0x41 + t) as u8
    };
    Some((b1, b2))
}

fn parse_hex_u32(token: &str) -> Result<u32, String> {
    let hex = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .ok_or_else(|| format!("16 進数プレフィックス 0x がありません: {token}"))?;
    u32::from_str_radix(hex, 16).map_err(|_| format!("16 進数の解析に失敗しました: {token}"))
}

fn parse_cp932(text: &str) -> Result<Vec<u16>, String> {
    let mut sbcs_seen = [false; 256];
    let mut sbcs_count = 0usize;
    let mut dbcs = vec![0u16; 11280];

    for (line_no, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut cols = line.split_whitespace();
        let Some(col1) = cols.next() else {
            continue;
        };
        let Some(col2) = cols.next() else {
            // 先行バイト宣言行 (0x81 等) はスキップ
            continue;
        };

        let code = parse_hex_u32(col1)?;
        let uni = parse_hex_u32(col2)?;
        if uni > 0xFFFF {
            return Err(format!(
                "CP932.TXT {} 行目に BMP 外コードが含まれています: {col2}",
                line_no.saturating_add(1)
            ));
        }

        if code <= 0xFF {
            let b = code as u8;
            let expected = if b <= 0x7F {
                Some(b as u32)
            } else if (0xA1..=0xDF).contains(&b) {
                Some(0xFF61u32.saturating_add((b - 0xA1) as u32))
            } else {
                None
            };
            if expected != Some(uni) {
                return Err(format!(
                    "CP932.TXT 1 バイト領域が標準仕様と不一致です: code=0x{b:02X}, uni=0x{uni:04X}"
                ));
            }
            if let Some(slot) = sbcs_seen.get_mut(b as usize)
                && !*slot
            {
                *slot = true;
                sbcs_count = sbcs_count.saturating_add(1);
            }
        } else {
            let b1 = ((code >> 8) & 0xFF) as u8;
            let b2 = (code & 0xFF) as u8;
            let Some(ptr) = sjis_pair_to_pointer(b1, b2) else {
                return Err(format!(
                    "CP932.TXT に不正な 2 バイトコードがあります: {col1}"
                ));
            };
            if let Some(slot) = dbcs.get_mut(ptr) {
                *slot = uni as u16;
            }
        }
    }

    if sbcs_count != 191 {
        return Err(format!(
            "CP932.TXT 1 バイト領域の定義件数が不正です (期待=191, 実際={sbcs_count})"
        ));
    }

    Ok(dbcs)
}

fn parse_whatwg_index(text: &str, name: &str, max_ptr: usize) -> Result<Vec<u16>, String> {
    let mut table = vec![0u16; max_ptr];
    for (line_no, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split('\t');
        let Some(col1) = parts.next() else {
            return Err(format!(
                "{name} {} 行目の列が不足しています",
                line_no.saturating_add(1)
            ));
        };
        let Some(col2) = parts.next() else {
            return Err(format!(
                "{name} {} 行目の 2 列目が不足しています",
                line_no.saturating_add(1)
            ));
        };
        let ptr = usize::from_str_radix(col1.trim(), 10).map_err(|_| {
            format!(
                "{name} {} 行目のポインタ値が不正です: {col1}",
                line_no.saturating_add(1)
            )
        })?;
        let uni = parse_hex_u32(col2.trim())?;
        if uni == 0 || uni > 0xFFFF {
            return Err(format!(
                "{name} {} 行目の Unicode 値が範囲外です: {col2}",
                line_no.saturating_add(1)
            ));
        }
        let Some(slot) = table.get_mut(ptr) else {
            return Err(format!(
                "{name} ポインタ {ptr} が上限 {max_ptr} を超過しています"
            ));
        };
        *slot = uni as u16;
    }
    Ok(table)
}

fn compat_jis_override(ptr: usize) -> Option<u16> {
    for &(p, jis_u, _) in &COMPAT_7 {
        if p == ptr {
            return Some(jis_u);
        }
    }
    None
}

fn is_compat_symbol(u: u16) -> bool {
    for &(_, jis_u, cp_u) in &COMPAT_7 {
        if u == jis_u || u == cp_u {
            return true;
        }
    }
    false
}

fn should_skip_enc_table(u: u16) -> bool {
    u == 0
        || u <= 0x7F
        || (0xFF61..=0xFF9F).contains(&u)
        || (0xE000..=0xE757).contains(&u)
        || is_compat_symbol(u)
}

fn register_enc_slice(enc_map: &mut [u16], dec_slice: &[u16], base_ptr: usize, flag: u16) {
    for (idx, &u) in dec_slice.iter().enumerate() {
        if should_skip_enc_table(u) {
            continue;
        }
        if let Some(slot) = enc_map.get_mut(u as usize)
            && *slot == 0
        {
            let ptr = base_ptr.saturating_add(idx);
            *slot = flag | ((ptr.saturating_add(1)) as u16);
        }
    }
}

fn sim_decode_cp932(t: &JisTables, ptr: usize) -> u16 {
    let raw = if (8836..=10715).contains(&ptr) {
        0xE000u16.saturating_add((ptr - 8836) as u16)
    } else if (1128..=1221).contains(&ptr) {
        t.nec_row13_dec.get(ptr - 1128).copied().unwrap_or(0)
    } else if (8272..=8647).contains(&ptr) {
        t.nec_ibm_dec.get(ptr - 8272).copied().unwrap_or(0)
    } else if (10716..=11103).contains(&ptr) {
        t.ibm_ext_dec.get(ptr - 10716).copied().unwrap_or(0)
    } else if ptr < 8836 {
        t.jis0208_dec.get(ptr).copied().unwrap_or(0)
    } else {
        0
    };
    for &(_, jis_u, cp_u) in &COMPAT_7 {
        if raw == jis_u {
            return cp_u;
        }
    }
    raw
}

fn lookup_enc_entry(t: &JisTables, u: u16) -> u16 {
    let hi = ((u >> 8) & 0xFF) as usize;
    let lo = (u & 0xFF) as usize;
    let page_id = t.enc_l1.get(hi).copied().unwrap_or(0) as usize;
    if page_id == 0 {
        return 0;
    }
    let lo_count = t.lo_pages.len();
    let page = if page_id <= lo_count {
        t.lo_pages.get(page_id - 1)
    } else {
        t.hi_pages.get(page_id - 1 - lo_count)
    };
    page.and_then(|p| p.slots.get(lo).copied()).unwrap_or(0)
}

fn sim_encode_cp932(t: &JisTables, u: u16) -> Option<usize> {
    if u <= 0x7F || (0xFF61..=0xFF9F).contains(&u) {
        return None;
    }
    if (0xE000..=0xE757).contains(&u) {
        return Some(8836usize.saturating_add((u - 0xE000) as usize));
    }
    for &(ptr, jis_u, cp_u) in &COMPAT_7 {
        if u == jis_u || u == cp_u {
            return Some(ptr);
        }
    }
    let entry = lookup_enc_entry(t, u);
    if entry == 0 {
        return None;
    }
    ((entry & PTR_MASK) as usize).checked_sub(1)
}

fn sim_encode_jis0208(t: &JisTables, u: u16) -> Option<usize> {
    for &(ptr, jis_u, cp_u) in &COMPAT_7 {
        if u == jis_u || u == cp_u {
            return Some(ptr);
        }
    }
    let entry = lookup_enc_entry(t, u);
    if (entry & FLAG_JIS0208) == 0 {
        return None;
    }
    ((entry & PTR_MASK) as usize).checked_sub(1)
}

fn verify_self_roundtrip(t: &JisTables) -> Result<(), String> {
    // 1. JIS X 0208 全 6,879 文字往復検証
    for (ptr, &u) in t.jis0208_dec.iter().enumerate() {
        if u == 0 {
            continue;
        }
        let enc_ptr = sim_encode_jis0208(t, u);
        if enc_ptr != Some(ptr) {
            return Err(format!(
                "JIS X 0208 往復検証に失敗しました: ptr={ptr}, u=0x{u:04X}, got={enc_ptr:?}"
            ));
        }
    }

    // 2. CP932 全 65,536 通り 2 バイト候補走査
    let mut valid_2byte_count = 0usize;
    for code in 0u32..=0xFFFFu32 {
        let b1 = (code >> 8) as u8;
        let b2 = (code & 0xFF) as u8;
        let Some(ptr) = sjis_pair_to_pointer(b1, b2) else {
            continue;
        };
        let u = sim_decode_cp932(t, ptr);
        if u == 0 {
            continue;
        }
        valid_2byte_count = valid_2byte_count.saturating_add(1);
        let Some(re_ptr) = sim_encode_cp932(t, u) else {
            return Err(format!(
                "CP932 再エンコード失敗: bytes=[0x{b1:02X}, 0x{b2:02X}], u=0x{u:04X}"
            ));
        };
        let re_u = sim_decode_cp932(t, re_ptr);
        if re_u != u {
            return Err(format!(
                "CP932 往復不一致: u=0x{u:04X} -> re_u=0x{re_u:04X}"
            ));
        }
    }
    if valid_2byte_count != 9604 {
        return Err(format!(
            "CP932 有効 2 バイト文字数が期待値 9604 と一致しません: {valid_2byte_count}"
        ));
    }

    // 3. 代表文字の正規コード確認
    let checks: [(char, (u8, u8)); 6] = [
        ('髙', (0xFB, 0xFC)),
        ('﨑', (0xFA, 0xB1)),
        ('①', (0x87, 0x40)),
        ('Ⅰ', (0x87, 0x54)),
        ('㈱', (0x87, 0x8A)),
        ('－', (0x81, 0x7C)),
    ];
    for (ch, expected) in checks {
        let got = sim_encode_cp932(t, ch as u16).and_then(pointer_to_sjis_pair);
        if got != Some(expected) {
            return Err(format!(
                "代表文字 '{ch}' の正規 CP932 コードが不一致です: expected={expected:?}, got={got:?}"
            ));
        }
    }
    if sim_encode_jis0208(t, '髙' as u16).is_some() || sim_encode_jis0208(t, '①' as u16).is_some()
    {
        return Err(String::from(
            "CP932 専用拡張文字が JIS X 0208 エンコード表へ混入しています",
        ));
    }

    Console::write_line(&format!(
        "機械検証完了: JIS0208=6879文字往復, CP932=9604文字(全65536候補)往復, 有効BMPページ={}+{}",
        t.lo_pages.len(),
        t.hi_pages.len()
    ));
    Ok(())
}

fn verify_os_shift_jis(t: &JisTables) -> Result<(), String> {
    let ext_probe = ProcessEncoding::SHIFT_JIS.decode(&[0x87, 0x40]);
    if ext_probe.as_deref() != Ok("①") {
        if Environment::is_windows() {
            return Err(format!(
                "Windows OS 側 CP932 突合プローブ (0x8740 -> ①) に失敗しました: {ext_probe:?}"
            ));
        }
        // Alpine musl 等の簡易 shiftjis 環境では標準 JIS X 0208 代表文字列のみ一致確認
        let basic = ProcessEncoding::SHIFT_JIS
            .decode(&[0x93, 0xFA, 0x96, 0x7B, 0x8C, 0xEA])
            .map_err(|e| format!("OS 側 SHIFT_JIS 標準文字列突合に失敗しました: {e}"))?;
        if basic != "日本語" {
            return Err(format!(
                "OS 側 SHIFT_JIS 標準文字列突合が不一致です: {basic}"
            ));
        }
        Console::write_line(
            "OS 突合: 本環境 (musl iconv 等) は CP932 拡張領域非対応のため標準文字のみ検証し全件突合をスキップしました",
        );
        return Ok(());
    }

    let pua_supported =
        ProcessEncoding::SHIFT_JIS.decode(&[0xF0, 0x40]).as_deref() == Ok("\u{E000}");
    let mut checked = 0usize;

    for b1 in 0x81u8..=0xFCu8 {
        if !((0x81..=0x9F).contains(&b1) || (0xE0..=0xFC).contains(&b1)) {
            continue;
        }
        for b2 in 0x00u8..=0xFFu8 {
            let ptr_opt = sjis_pair_to_pointer(b1, b2);
            let is_pua = matches!(ptr_opt, Some(p) if (8836..=10715).contains(&p));
            if is_pua && !pua_supported {
                continue;
            }
            let our_u = ptr_opt.map(|p| sim_decode_cp932(t, p)).unwrap_or(0);
            let os_res = ProcessEncoding::SHIFT_JIS.decode(&[b1, b2]);
            match os_res {
                Ok(s) => {
                    let mut chars = s.chars();
                    let os_ch = chars.next();
                    if chars.next().is_some() || os_ch.map(|c| c as u32) != Some(our_u as u32) {
                        return Err(format!(
                            "OS CP932 突合不一致 [0x{b1:02X}, 0x{b2:02X}]: OS={s:?}, 生成表=0x{our_u:04X}"
                        ));
                    }
                    checked = checked.saturating_add(1);
                }
                Err(_) => {
                    if our_u != 0 {
                        return Err(format!(
                            "OS CP932 は未定義ですが生成表が有効値を持っています [0x{b1:02X}, 0x{b2:02X}]: 0x{our_u:04X}"
                        ));
                    }
                }
            }
        }
    }

    Console::write_line(&format!(
        "OS CP932 全件突合完了: {checked} 文字が 100% 一致しました (PUA外字検証={pua_supported})"
    ));
    Ok(())
}

pub(crate) fn build_and_verify(
    cp932_txt: &str,
    jis0208_txt: &str,
    jis0212_txt: &str,
    run_os_check: bool,
) -> Result<JisTables, String> {
    let cp932_dbcs = parse_cp932(cp932_txt)?;
    let whatwg_0208 = parse_whatwg_index(jis0208_txt, "index-jis0208.txt", 11280)?;
    let whatwg_0212 = parse_whatwg_index(jis0212_txt, "index-jis0212.txt", 8836)?;

    if cp932_dbcs != whatwg_0208 {
        return Err(String::from(
            "CP932.TXT (2バイト領域) と WHATWG index-jis0208.txt が一致しません",
        ));
    }
    let cp932_count = whatwg_0208.iter().filter(|&&u| u != 0).count();
    Console::write_line(&format!(
        "標準データ突合完了: CP932.TXT == index-jis0208.txt ({cp932_count} 件)"
    ));

    let mut jis0208_dec = vec![0u16; 8836];
    let mut defined_0208 = 0usize;
    let mut seen_uni = [false; 65536];
    for ku in 1usize..=94usize {
        if !((1..=8).contains(&ku) || (16..=84).contains(&ku)) {
            continue;
        }
        for ten in 1usize..=94usize {
            let ptr = (ku - 1) * 94 + (ten - 1);
            let mut u = whatwg_0208.get(ptr).copied().unwrap_or(0);
            if u != 0 {
                if let Some(jis_u) = compat_jis_override(ptr) {
                    u = jis_u;
                }
                if let Some(slot) = jis0208_dec.get_mut(ptr) {
                    *slot = u;
                }
                if let Some(seen) = seen_uni.get_mut(u as usize) {
                    if *seen {
                        return Err(format!(
                            "JIS0208_DEC 内で Unicode 値が重複しています: 0x{u:04X}"
                        ));
                    }
                    *seen = true;
                }
                defined_0208 = defined_0208.saturating_add(1);
            }
        }
    }
    if defined_0208 != 6879 {
        return Err(format!(
            "JIS X 0208 定義文字数が期待値 6879 と一致しません: {defined_0208}"
        ));
    }

    let nec_row13_dec = whatwg_0208.get(1128..1222).unwrap_or(&[]).to_vec();
    let nec_ibm_dec = whatwg_0208.get(8272..8648).unwrap_or(&[]).to_vec();
    let ibm_ext_dec = whatwg_0208.get(10716..11104).unwrap_or(&[]).to_vec();
    if nec_row13_dec.len() != 94 || nec_ibm_dec.len() != 376 || ibm_ext_dec.len() != 388 {
        return Err(String::from(
            "CP932 拡張領域のスライス長が想定と一致しません",
        ));
    }

    let mut jis0212_row_l1 = [0u8; 94];
    let mut jis0212_rows: Vec<[u16; 94]> = Vec::new();
    let mut total_0212 = 0usize;
    for ku in 1usize..=94usize {
        let mut row = [0u16; 94];
        let mut has_any = false;
        for ten in 1usize..=94usize {
            let ptr = (ku - 1) * 94 + (ten - 1);
            let u = whatwg_0212.get(ptr).copied().unwrap_or(0);
            if u != 0 {
                if let Some(cell) = row.get_mut(ten - 1) {
                    *cell = u;
                }
                has_any = true;
                total_0212 = total_0212.saturating_add(1);
            }
        }
        if has_any {
            jis0212_rows.push(row);
            if let Some(slot) = jis0212_row_l1.get_mut(ku - 1) {
                *slot = jis0212_rows.len() as u8;
            }
        }
    }
    if total_0212 != 6067 {
        return Err(format!(
            "JIS X 0212 定義文字数が期待値 6067 と一致しません: {total_0212}"
        ));
    }

    // 優先順: JIS0208 > NEC13 > IBM_EXT > NEC_IBM
    let mut enc_map = vec![0u16; 65536];
    register_enc_slice(&mut enc_map, &jis0208_dec, 0, FLAG_JIS0208);
    register_enc_slice(&mut enc_map, &nec_row13_dec, 1128, FLAG_CP932_EXT);
    register_enc_slice(&mut enc_map, &ibm_ext_dec, 10716, FLAG_CP932_EXT);
    register_enc_slice(&mut enc_map, &nec_ibm_dec, 8272, FLAG_CP932_EXT);

    let mut active_pages: Vec<EncPage> = Vec::new();
    for hi in 0usize..256usize {
        let start = hi * 256;
        let end = start + 256;
        let Some(slice) = enc_map.get(start..end) else {
            continue;
        };
        if slice.iter().any(|&v| v != 0) {
            let mut slots = [0u16; 256];
            slots.copy_from_slice(slice);
            active_pages.push(EncPage {
                hi_byte: hi as u8,
                slots,
            });
        }
    }

    let mut enc_l1 = [0u8; 256];
    for (idx, page) in active_pages.iter().enumerate() {
        if let Some(slot) = enc_l1.get_mut(page.hi_byte as usize) {
            *slot = (idx + 1) as u8;
        }
    }
    let split_idx = active_pages.len() / 2;
    let mut pages_iter = active_pages.into_iter();
    let lo_pages: Vec<EncPage> = pages_iter.by_ref().take(split_idx).collect();
    let hi_pages: Vec<EncPage> = pages_iter.collect();

    let tables = JisTables {
        jis0208_dec,
        nec_row13_dec,
        nec_ibm_dec,
        ibm_ext_dec,
        jis0212_row_l1,
        jis0212_rows,
        enc_l1,
        lo_pages,
        hi_pages,
    };

    verify_self_roundtrip(&tables)?;
    if run_os_check {
        verify_os_shift_jis(&tables)?;
    }
    Ok(tables)
}
