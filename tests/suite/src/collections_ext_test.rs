use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use dotrs_core::System::Buffers::ByteSet;
use dotrs_core::System::Collections::{AsciiIgnoreCase, Dictionary, Entry, HashSet};
use dotrs_core::System::Console;
use dotrs_core::System::IO::{IoErrorKind, Read, SliceCursor};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

fn test_byte_set() {
    const PUNCT: ByteSet = ByteSet::from_ascii_str(",;:")
        .insert(0)
        .insert(63)
        .insert(64)
        .insert(127)
        .insert(128)
        .insert(191)
        .insert(192)
        .insert(255)
        .remove(b':');

    let empty_ok = ByteSet::EMPTY.is_empty() && ByteSet::empty().is_empty();
    let const_ok = ByteSet::ASCII_WHITESPACE.contains(b' ')
        && ByteSet::ASCII_WHITESPACE.contains(b'\t')
        && ByteSet::ASCII_WHITESPACE.contains(b'\r')
        && ByteSet::ASCII_WHITESPACE.contains(b'\n')
        && !ByteSet::ASCII_WHITESPACE.contains(b'a')
        && ByteSet::ASCII_DIGITS.contains(b'0')
        && ByteSet::ASCII_DIGITS.contains(b'9')
        && !ByteSet::ASCII_DIGITS.contains(b'a')
        && ByteSet::ASCII_HEX_DIGITS.contains(b'f')
        && ByteSet::ASCII_HEX_DIGITS.contains(b'F')
        && ByteSet::ASCII_ALPHANUMERIC.contains(b'Z')
        && !ByteSet::ASCII_ALPHANUMERIC.contains(b'_');

    let boundary_ok = PUNCT.contains(b',')
        && PUNCT.contains(b';')
        && !PUNCT.contains(b':')
        && PUNCT.contains(0)
        && PUNCT.contains(63)
        && PUNCT.contains(64)
        && PUNCT.contains(127)
        && PUNCT.contains(128)
        && PUNCT.contains(191)
        && PUNCT.contains(192)
        && PUNCT.contains(255)
        && ByteSet::from_range(200, 100).is_empty()
        && ByteSet::from_range(250, 255).contains(255);

    let set_a = ByteSet::from_bytes(b"abc");
    let set_b = ByteSet::from_bytes(b"bcd");
    let ops_ok = set_a.union(set_b) == ByteSet::from_bytes(b"abcd")
        && set_a.intersection(set_b) == ByteSet::from_bytes(b"bc")
        && !set_a.complement().contains(b'a')
        && set_a.complement().contains(b'z');

    let hay = b"123abc456def";
    let search_ok = ByteSet::ASCII_DIGITS.index_of_any(hay) == Some(0)
        && ByteSet::ASCII_DIGITS.index_of_any_except(hay) == Some(3)
        && ByteSet::ASCII_DIGITS.last_index_of_any(hay) == Some(8)
        && ByteSet::ASCII_DIGITS.contains_any(hay)
        && !ByteSet::from_bytes(b"@#").contains_any(hay)
        && ByteSet::from_ascii_str("de").index_of_any_str("123abc456def") == Some(9)
        && ByteSet::from_ascii_str("de").contains_any_str("123abc456def")
        && !ByteSet::from_ascii_str("xy").contains_any_str("123abc");

    check(
        empty_ok && const_ok && boundary_ok && ops_ok && search_ok,
        "System::Buffers::ByteSet (const構築・全境界・集合演算・検索)",
    );
}

fn test_slice_cursor() {
    let mut payload = Vec::new();
    payload.push(0xFEu8);
    payload.push((-12i8) as u8);
    payload.extend_from_slice(&0x1234u16.to_le_bytes());
    payload.extend_from_slice(&0x5678u16.to_be_bytes());
    payload.extend_from_slice(&(-1234i16).to_le_bytes());
    payload.extend_from_slice(&(-5678i16).to_be_bytes());
    payload.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    payload.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    payload.extend_from_slice(&(-123_456i32).to_le_bytes());
    payload.extend_from_slice(&(-654_321i32).to_be_bytes());
    payload.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
    payload.extend_from_slice(&0x1112_1314_1516_1718u64.to_be_bytes());
    payload.extend_from_slice(&(-9_876_543_210i64).to_le_bytes());
    payload.extend_from_slice(&(-1_234_567_890i64).to_be_bytes());
    payload.extend_from_slice(&0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210u128.to_le_bytes());
    payload.extend_from_slice(&0xFEDC_BA98_7654_3210_0123_4567_89AB_CDEFu128.to_be_bytes());
    payload.extend_from_slice(&(-987_654_321_012_345i128).to_le_bytes());
    payload.extend_from_slice(&(-123_456_789_012_345i128).to_be_bytes());
    payload.extend_from_slice(&1.5f32.to_le_bytes());
    payload.extend_from_slice(&(-2.25f32).to_be_bytes());
    payload.extend_from_slice(&3.5f64.to_le_bytes());
    payload.extend_from_slice(&(-4.75f64).to_be_bytes());
    payload.extend_from_slice(b"HEAD:body");

    let mut cur = SliceCursor::new(&payload);
    let numbers_ok = cur.len() == payload.len()
        && cur.remaining() == payload.len()
        && !cur.is_empty()
        && cur.peek_u8() == Some(0xFE)
        && cur.peek_slice(2) == Some(&[0xFE, (-12i8) as u8])
        && cur.read_u8() == Ok(0xFE)
        && cur.read_i8() == Ok(-12)
        && cur.read_u16_le() == Ok(0x1234)
        && cur.read_u16_be() == Ok(0x5678)
        && cur.read_i16_le() == Ok(-1234)
        && cur.read_i16_be() == Ok(-5678)
        && cur.read_u32_le() == Ok(0xDEAD_BEEF)
        && cur.read_u32_be() == Ok(0xCAFE_BABE)
        && cur.read_i32_le() == Ok(-123_456)
        && cur.read_i32_be() == Ok(-654_321)
        && cur.read_u64_le() == Ok(0x0102_0304_0506_0708)
        && cur.read_u64_be() == Ok(0x1112_1314_1516_1718)
        && cur.read_i64_le() == Ok(-9_876_543_210)
        && cur.read_i64_be() == Ok(-1_234_567_890)
        && cur.read_u128_le() == Ok(0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210)
        && cur.read_u128_be() == Ok(0xFEDC_BA98_7654_3210_0123_4567_89AB_CDEF)
        && cur.read_i128_le() == Ok(-987_654_321_012_345)
        && cur.read_i128_be() == Ok(-123_456_789_012_345)
        && cur.read_f32_le() == Ok(1.5)
        && cur.read_f32_be() == Ok(-2.25)
        && cur.read_f64_le() == Ok(3.5)
        && cur.read_f64_be() == Ok(-4.75);

    let zero_copy_ok = cur.read_until(b';').is_none()
        && cur.read_until(b':') == Some(b"HEAD")
        && cur.remaining_slice() == b"body"
        && cur.read_exact_slice(2) == Ok(&b"bo"[..])
        && cur.skip(1).is_ok()
        && cur.remaining() == 1
        && cur.read_exact_slice(2).err().map(|e| e.kind()) == Some(IoErrorKind::UnexpectedEof)
        && cur.remaining() == 1;

    let pos_saved = cur.position();
    let set_pos_ok = cur.set_position(payload.len() + 1).err().map(|e| e.kind())
        == Some(IoErrorKind::InvalidInput)
        && cur.position() == pos_saved
        && cur.set_position(payload.len() - 4).is_ok();

    let mut read_out = Vec::new();
    let read_ok = cur.read_to_end(&mut read_out) == Ok(4)
        && read_out == b"body"
        && cur.is_empty()
        && cur.remaining_slice().is_empty();

    check(
        numbers_ok && zero_copy_ok && set_pos_ok && read_ok,
        "System::IO::SliceCursor (LE/BE全整数・浮動小数・ゼロコピー・EOF保護)",
    );
}

fn test_dictionary_entry_and_capacity() {
    let mut dict: Dictionary<String, i32> = Dictionary::new();
    dict.reserve(40);
    let cap_after_reserve = dict.capacity();
    for i in 0..40 {
        dict.insert(format!("k{i}"), i);
    }
    let no_realloc_needed = dict.capacity() >= 40 && cap_after_reserve >= 40;

    // 要素を大部分削除したあと shrink_to_fit で縮小・全削除時は容量 0 解放
    for i in 5..40 {
        dict.remove(&format!("k{i}"));
    }
    dict.shrink_to_fit();
    let shrunk_cap = dict.capacity();
    let shrink_ok = shrunk_cap < cap_after_reserve && dict.len() == 5;

    let mut empty_dict: Dictionary<i32, i32> = Dictionary::with_capacity(64);
    empty_dict.shrink_to_fit();
    let empty_shrink_ok = empty_dict.capacity() == 0;

    // Entry API（Vacant / Occupied / and_modify 単独ドロップ直後の整合）
    let mut counts: Dictionary<String, i32> = Dictionary::new();
    let v1 = counts.entry(String::from("alpha")).or_insert(10);
    *v1 += 5;

    let v2 = counts.entry(String::from("beta")).or_insert_with(|| 20);
    let _ = v2;

    counts
        .entry(String::from("gamma"))
        .or_insert_with_key(|k| k.len() as i32);
    let def_val = *counts.entry(String::from("delta")).or_default();

    // and_modify のみ呼んでそのまま Entry をドロップした場合の整合確認
    {
        let e = counts.entry(String::from("alpha")).and_modify(|v| *v += 1);
        let _ = e.key();
    }
    let cloned = counts.clone();
    let staged_visible_ok = counts.get("alpha") == Some(&16) && cloned == counts;
    let iter_sum: i32 = counts.iter().map(|(_, v)| *v).sum();

    let occupied_ops_ok = match counts.entry(String::from("beta")) {
        Entry::Occupied(mut occ) => {
            let old = occ.insert(99);
            let removed = occ.remove();
            old == 20 && removed == 99
        }
        Entry::Vacant(_) => false,
    };

    let vacant_key_ok = match counts.entry(String::from("omega")) {
        Entry::Vacant(vac) => {
            let k_ref = vac.key().clone();
            let owned = vac.into_key();
            k_ref == "omega" && owned == "omega"
        }
        Entry::Occupied(_) => false,
    };

    let remove_entry_ok = match counts.entry(String::from("gamma")) {
        Entry::Occupied(occ) => occ.remove_entry() == (String::from("gamma"), 5),
        Entry::Vacant(_) => false,
    };

    check(
        no_realloc_needed
            && shrink_ok
            && empty_shrink_ok
            && def_val == 0
            && staged_visible_ok
            && counts.get("alpha") == Some(&16)
            && iter_sum == 16 + 20 + 5
            && occupied_ops_ok
            && vacant_key_ok
            && remove_entry_ok
            && counts.len() == 2
            && !counts.contains_key("beta")
            && !counts.contains_key("gamma"),
        "Dictionary::entry / reserve / shrink_to_fit",
    );
}

fn test_hash_set_extensions() {
    let mut s1: HashSet<i32> = [1, 2].into_iter().collect();
    let s2: HashSet<i32> = [1, 2, 3].into_iter().collect();
    let s3: HashSet<i32> = [4, 5].into_iter().collect();

    let rel_ok = s1.is_proper_subset(&s2)
        && !s1.is_proper_subset(&s1)
        && s2.is_proper_superset(&s1)
        && !s1.is_proper_superset(&s1)
        && s1.is_disjoint(&s3)
        && !s1.is_disjoint(&s2);

    // 重複入力を含む symmetric_difference_with が数学的対称差 (A △ B) になること
    let mut sym: HashSet<i32> = [1, 2, 3].into_iter().collect();
    sym.symmetric_difference_with([2, 2, 3, 3, 4, 4]);
    let expected: HashSet<i32> = [1, 4].into_iter().collect();

    s1.reserve(32);
    let reserved_ok = s1.capacity() >= 32;
    s1.shrink_to_fit();
    let shrunk_ok = s1.capacity() < 32 && s1.len() == 2;

    check(
        rel_ok && sym == expected && reserved_ok && shrunk_ok,
        "HashSet 集合関係・重複入力耐性 symmetric_difference_with・reserve/shrink_to_fit",
    );
}

fn test_ascii_ignore_case_and_facade() {
    let k1 = AsciiIgnoreCase::new("Content-Type");
    let k2 = AsciiIgnoreCase::new("content-type");
    let k3 = AsciiIgnoreCase::new("Host");
    let cmp_ok = k1 == k2 && k1.cmp(&k3) == Ordering::Less;

    let mut headers: Dictionary<AsciiIgnoreCase<String>, i32> = Dictionary::new();
    headers.insert(AsciiIgnoreCase::new(String::from("Content-Type")), 1);
    let added_dup = headers.try_add_str("content-type", 999);
    let added_new = headers.try_add_str("X-Request-Id", 7);

    let fallback = -1;
    let get_ok = headers.get_str("content-type") == Some(&1)
        && headers.get_str("CONTENT-TYPE") == Some(&1)
        && headers.try_get_str("Content-Type") == Ok(&1)
        && headers.try_get_str("Missing").err().map(|e| e.kind()) == Some(IoErrorKind::NotFound)
        && *headers.get_or_str("CONTENT-TYPE", &fallback) == 1
        && *headers.get_or_str("Missing", &fallback) == -1
        && headers.contains_key_str("x-request-id");

    if let Some(v) = headers.get_mut_str("CONTENT-TYPE") {
        *v += 41;
    }
    let old = headers.insert_str("content-type", 100);
    let removed = headers.remove_str("Content-Type");

    let mut set: HashSet<AsciiIgnoreCase<String>> = HashSet::new();
    let s_ins1 = set.insert_str("Accept");
    let s_ins2 = set.insert_str("ACCEPT");
    let s_has = set.contains_str("accept");
    let s_rem = set.remove_str("AcCePt");

    // dotrs ファサードと prelude の型解決確認
    let bs: dotrs::prelude::ByteSet = dotrs::System::Buffers::ByteSet::ASCII_DIGITS;
    let sc = dotrs::prelude::SliceCursor::new(b"42");
    let ic: dotrs::prelude::AsciiIgnoreCase<&str> = dotrs::prelude::AsciiIgnoreCase::new("OK");

    check(
        cmp_ok
            && !added_dup
            && added_new
            && get_ok
            && old == Some(42)
            && removed == Some(100)
            && !headers.contains_key_str("content-type")
            && s_ins1
            && !s_ins2
            && s_has
            && s_rem
            && set.is_empty()
            && bs.contains_any(sc.as_slice())
            && ic.as_str() == "OK",
        "AsciiIgnoreCase (Dictionary/HashSet ゼロ確保検索) と dotrs 再公開",
    );
}

pub fn run() {
    test_byte_set();
    test_slice_cursor();
    test_dictionary_entry_and_capacity();
    test_hash_set_extensions();
    test_ascii_ignore_case_and_facade();
}
