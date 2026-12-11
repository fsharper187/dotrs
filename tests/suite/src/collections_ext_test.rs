use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use dotrs_core::System::Buffers::ByteSet;
use dotrs_core::System::Collections::{
    AsciiIgnoreCase, Dictionary, Entry, HashSet, OrderedDictionary, PriorityQueue,
};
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

fn test_priority_queue() {
    // TElement は Eq / Ord を実装しない独自構造体
    #[derive(Clone)]
    struct JobItem {
        id: u32,
        tag: &'static str,
    }

    const EMPTY_PQ: PriorityQueue<JobItem, i32> = PriorityQueue::new();
    let empty_ok = EMPTY_PQ.is_empty() && EMPTY_PQ.len() == 0 && EMPTY_PQ.count() == 0;

    let mut pq: PriorityQueue<JobItem, i32> = PriorityQueue::with_capacity(8);
    let empty_ops_ok = pq.peek().is_none() && pq.dequeue().is_none() && pq.capacity() >= 8;
    let ed_empty = pq.enqueue_dequeue(
        JobItem {
            id: 99,
            tag: "empty",
        },
        10,
    );
    let ed_empty_ok =
        ed_empty.0.id == 99 && ed_empty.0.tag == "empty" && ed_empty.1 == 10 && pq.is_empty();

    pq.enqueue(JobItem { id: 1, tag: "low" }, 30);
    pq.enqueue(JobItem { id: 2, tag: "high" }, 5);
    pq.enqueue(JobItem { id: 3, tag: "mid" }, 15);
    pq.enqueue(
        JobItem {
            id: 4,
            tag: "urgent",
        },
        1,
    );
    pq.enqueue(
        JobItem {
            id: 5,
            tag: "normal",
        },
        20,
    );

    let peek_ok = match pq.peek() {
        Some((item, prio)) => item.id == 4 && item.tag == "urgent" && *prio == 1,
        None => false,
    };

    // 先頭 (1) より小さい優先度 (0) はキューを変更せず即返却
    let ed_smaller = pq.enqueue_dequeue(
        JobItem {
            id: 6,
            tag: "bypass",
        },
        0,
    );
    let ed_smaller_ok = ed_smaller.0.id == 6 && ed_smaller.1 == 0 && pq.len() == 5;

    // 先頭 (1) 以上 (12) は最小要素 (1) を取り出し (12) を挿入
    let ed_replace = pq.enqueue_dequeue(
        JobItem {
            id: 7,
            tag: "medium",
        },
        12,
    );
    let ed_replace_ok = ed_replace.0.id == 4
        && ed_replace.1 == 1
        && pq.len() == 5
        && pq.peek().is_some_and(|(it, p)| it.id == 2 && *p == 5);

    let mut popped_ids = Vec::new();
    let mut popped_prios = Vec::new();
    while let Some((item, prio)) = pq.dequeue_with_priority() {
        popped_ids.push(item.id);
        popped_prios.push(prio);
    }
    let pop_order_ok = popped_ids.iter().copied().eq([2, 7, 3, 5, 1])
        && popped_prios.iter().copied().eq([5, 12, 15, 20, 30]);

    // FromIterator (O(N) Floyd ボトムアップ構築) + Extend + into_sorted_vec
    let mut built: PriorityQueue<JobItem, i32> = [
        (JobItem { id: 10, tag: "d" }, 40),
        (JobItem { id: 11, tag: "a" }, 10),
        (JobItem { id: 12, tag: "c" }, 30),
        (JobItem { id: 13, tag: "b" }, 20),
    ]
    .into_iter()
    .collect();
    built.reserve(16);
    let reserved_ok = built.capacity() >= 16;
    built.extend([
        (JobItem { id: 14, tag: "z" }, 5),
        (JobItem { id: 15, tag: "e" }, 25),
    ]);
    let unordered_sum: u32 = built.unordered_items().map(|(it, _)| it.id).sum();
    let sorted = built.into_sorted_vec();
    let sorted_ok = sorted.iter().map(|(it, p)| (it.id, *p)).eq([
        (14, 5),
        (11, 10),
        (13, 20),
        (15, 25),
        (12, 30),
        (10, 40),
    ]);

    let mut prelude_pq: dotrs::prelude::PriorityQueue<&str, u32> =
        dotrs::prelude::PriorityQueue::new();
    prelude_pq.enqueue("task", 2);
    prelude_pq.shrink_to_fit();
    let facade_ok = prelude_pq.dequeue() == Some("task") && prelude_pq.is_empty();

    check(
        empty_ok
            && empty_ops_ok
            && ed_empty_ok
            && peek_ok
            && ed_smaller_ok
            && ed_replace_ok
            && pop_order_ok
            && reserved_ok
            && unordered_sum == 10 + 11 + 12 + 13 + 14 + 15
            && sorted_ok
            && facade_ok,
        "System::Collections::PriorityQueue (非Ord要素・Min-Heap・FromIterator・enqueue_dequeue・into_sorted_vec)",
    );
}

fn test_ordered_dictionary() {
    let mut od: OrderedDictionary<String, i32> = OrderedDictionary::new();
    let init_ok = od.is_empty() && od.len() == 0 && od.count() == 0 && od.capacity() == 0;

    let ins1 = od.insert(String::from("first"), 10);
    let ins2 = od.insert(String::from("second"), 20);
    let ins3 = od.insert(String::from("third"), 30);
    // 既存キー更新時は挿入順序を維持する
    let ins_upd = od.insert(String::from("second"), 200);
    let add_dup = od.try_add(String::from("first"), 999);
    let add_new = od.try_add(String::from("fourth"), 40);
    *od.get_or_add(String::from("fifth"), || 50) += 5;

    let order_after_insert_ok = ins1.is_none()
        && ins2.is_none()
        && ins3.is_none()
        && ins_upd == Some(20)
        && !add_dup
        && add_new
        && od.iter().map(|(k, v)| (k.as_str(), *v)).eq([
            ("first", 10),
            ("second", 200),
            ("third", 30),
            ("fourth", 40),
            ("fifth", 55),
        ]);

    // &str ゼロアロケーション検索と try_get / get_or / get_at / index_of / get_full
    let fallback = -1;
    let lookup_ok = od.get("second") == Some(&200)
        && od.try_get("third") == Ok(&30)
        && od.try_get("missing").err().map(|e| e.kind()) == Some(IoErrorKind::NotFound)
        && *od.get_or("fourth", &fallback) == 40
        && *od.get_or("missing", &fallback) == -1
        && od.contains_key("fifth")
        && !od.contains_key("missing")
        && od.index_of("third") == Some(2)
        && od.get_full("fourth").map(|(i, k, v)| (i, k.as_str(), *v)) == Some((3, "fourth", 40))
        && od.get_at(1).map(|(k, v)| (k.as_str(), *v)) == Some(("second", 200))
        && od.get_at(99).is_none();

    if let Some(v) = od.get_mut("first") {
        *v += 1;
    }
    if let Some((_, v)) = od.get_at_mut(2) {
        *v += 2;
    }
    for (k, v) in &mut od {
        if k == "fifth" {
            *v += 0;
        }
    }

    // try_insert_at の全分岐（先頭・中間・末尾・同一位置置換・別位置衝突・範囲外）
    let ti_head = od.try_insert_at(0, String::from("zero"), 0);
    let ti_mid = od.try_insert_at(2, String::from("between"), 15);
    let ti_tail = od.try_insert_at(od.len(), String::from("tail"), 60);
    let ti_same = od.try_insert_at(0, String::from("zero"), 5);
    let ti_conflict = od.try_insert_at(1, String::from("zero"), 99);
    let ti_oob = od.try_insert_at(od.len() + 1, String::from("oob"), 1);

    let try_insert_ok = ti_head == Ok(None)
        && ti_mid == Ok(None)
        && ti_tail == Ok(None)
        && ti_same == Ok(Some(0))
        && ti_conflict.err().map(|e| e.kind()) == Some(IoErrorKind::AlreadyExists)
        && ti_oob.err().map(|e| e.kind()) == Some(IoErrorKind::InvalidInput)
        && od.get_at(0).map(|(k, v)| (k.as_str(), *v)) == Some(("zero", 5))
        && od.get_at(1).map(|(k, v)| (k.as_str(), *v)) == Some(("first", 11))
        && od.get_at(2).map(|(k, v)| (k.as_str(), *v)) == Some(("between", 15))
        && od.get_at(4).map(|(k, v)| (k.as_str(), *v)) == Some(("third", 32));

    // 大量挿入 + remove (順序維持) + swap_remove (O(1)) + remove_at + try_insert_at + retain
    let mut bulk: OrderedDictionary<String, i32> = OrderedDictionary::with_capacity(32);
    bulk.reserve(100);
    for i in 0..120 {
        bulk.insert(format!("k{i:03}"), i);
    }

    // remove は順序維持
    let rem_mid = bulk.remove("k050");
    let rem_head = bulk.remove("k000");
    // remove_at も順序維持
    let rem_at = bulk.remove_at(10); // "k011"
    // swap_remove は末尾要素と入れ替え（先頭・中間・末尾）
    let swap_head = bulk.swap_remove("k001"); // "k119" が index 0 へ移動
    let swap_mid = bulk.swap_remove("k040"); // "k118" が移動
    let swap_tail = bulk.swap_remove("k117"); // 末尾削除
    let ins_at_5 = bulk.try_insert_at(5, String::from("injected"), 7777);

    // 偶数値を残す（k119 など奇数削除＋一部維持）
    bulk.retain(|k, v| k == "injected" || *v % 3 != 0);
    bulk.shrink_to_fit();

    let mut consistency_ok = rem_mid == Some(50)
        && rem_head == Some(0)
        && rem_at == Some((String::from("k011"), 11))
        && swap_head == Some(1)
        && swap_mid == Some(40)
        && swap_tail == Some(117)
        && ins_at_5 == Ok(None)
        && bulk.get("k050").is_none()
        && bulk.get("k000").is_none()
        && bulk.get("k011").is_none()
        && bulk.get("k001").is_none()
        && bulk.get("k040").is_none()
        && bulk.get("k117").is_none()
        && bulk.get("injected") == Some(&7777);

    for (idx, (k, v)) in bulk.iter().enumerate() {
        let at_match = bulk.get_at(idx) == Some((k, v));
        let idx_match = bulk.index_of(k.as_str()) == Some(idx);
        let get_match = bulk.get(k.as_str()) == Some(v);
        let full_match = bulk.get_full(k.as_str()) == Some((idx, k, v));
        if !(at_match && idx_match && get_match && full_match) {
            consistency_ok = false;
        }
    }

    // Clone / PartialEq / FromIterator / Extend / IntoIterator / prelude 公開確認
    let cloned = od.clone();
    let mut from_iter_od: dotrs::prelude::OrderedDictionary<String, i32> =
        od.keys().cloned().zip(od.values().copied()).collect();
    from_iter_od.extend([(String::from("extra"), 999)]);
    let into_vec: Vec<(String, i32)> = from_iter_od.into_iter().collect();

    check(
        init_ok
            && order_after_insert_ok
            && lookup_ok
            && try_insert_ok
            && consistency_ok
            && cloned == od
            && into_vec.last().map(|(k, v)| (k.as_str(), *v)) == Some(("extra", 999)),
        "System::Collections::OrderedDictionary (挿入順序保持・O(1)検索・swap_remove・try_insert_at・索引整合性)",
    );
}

pub fn run() {
    test_byte_set();
    test_slice_cursor();
    test_dictionary_entry_and_capacity();
    test_hash_set_extensions();
    test_ascii_ignore_case_and_facade();
    test_priority_queue();
    test_ordered_dictionary();
}
