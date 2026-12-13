use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Text as FacadeText;
use dotrs_core::System::Console;
use dotrs_core::System::Diagnostics::{ProcessStartInfo, Stdio};
use dotrs_core::System::Environment;
use dotrs_core::System::IO::{IoError, IoErrorKind, IoResult, Read, Write};
use dotrs_core::System::Text::{
    DecodeMap, DetectedEncoding, EncodeMap, Encoding, EncodingErrorKind, EncodingOptions,
    EncodingReader, EncodingWriter, FieldPad, GlyphStyle, PadDirection, normalize_japanese_symbols,
};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

fn test_metadata_and_unconnected() {
    let all = [
        Encoding::Utf8,
        Encoding::Utf8Bom,
        Encoding::Utf16Le,
        Encoding::Utf16Be,
        Encoding::Utf32Le,
        Encoding::Utf32Be,
        Encoding::Ascii,
        Encoding::Latin1,
        Encoding::ShiftJis,
        Encoding::EucJp,
        Encoding::Iso2022Jp,
        Encoding::Cp930,
        Encoding::Cp939,
    ];
    let all_have_name_and_cp = all
        .iter()
        .all(|&e| !e.name().is_empty() && e.code_page().is_some());

    let names_ok = Encoding::from_name("  UTF-8 ") == Some(Encoding::Utf8)
        && Encoding::from_name("utf-8-bom") == Some(Encoding::Utf8Bom)
        && Encoding::from_name("utf-16le") == Some(Encoding::Utf16Le)
        && Encoding::from_name("UTF-16BE") == Some(Encoding::Utf16Be)
        && Encoding::from_name("utf-32le") == Some(Encoding::Utf32Le)
        && Encoding::from_name("utf-32be") == Some(Encoding::Utf32Be)
        && Encoding::from_name("US-ASCII") == Some(Encoding::Ascii)
        && Encoding::from_name("latin1") == Some(Encoding::Latin1)
        && Encoding::from_name("cp932") == Some(Encoding::ShiftJis)
        && Encoding::from_name("windows-31j") == Some(Encoding::ShiftJis)
        && Encoding::from_name("ms932") == Some(Encoding::ShiftJis)
        && Encoding::from_name("euc-jp") == Some(Encoding::EucJp)
        && Encoding::from_name("iso-2022-jp") == Some(Encoding::Iso2022Jp)
        && Encoding::from_name("IBM930") == Some(Encoding::Cp930)
        && Encoding::from_name("cp939") == Some(Encoding::Cp939)
        && Encoding::from_name("unknown-enc").is_none()
        && Encoding::from_name("日本語").is_none();

    let cp_ok = Encoding::from_code_page(65001) == Some(Encoding::Utf8)
        && Encoding::Utf8Bom.code_page() == Some(65001)
        && Encoding::from_code_page(1200) == Some(Encoding::Utf16Le)
        && Encoding::from_code_page(1201) == Some(Encoding::Utf16Be)
        && Encoding::from_code_page(12000) == Some(Encoding::Utf32Le)
        && Encoding::from_code_page(12001) == Some(Encoding::Utf32Be)
        && Encoding::from_code_page(20127) == Some(Encoding::Ascii)
        && Encoding::from_code_page(28591) == Some(Encoding::Latin1)
        && Encoding::from_code_page(932) == Some(Encoding::ShiftJis)
        && Encoding::from_code_page(51932) == Some(Encoding::EucJp)
        && Encoding::from_code_page(50220) == Some(Encoding::Iso2022Jp)
        && Encoding::from_code_page(930) == Some(Encoding::Cp930)
        && Encoding::from_code_page(50930) == Some(Encoding::Cp930)
        && Encoding::from_code_page(939) == Some(Encoding::Cp939)
        && Encoding::from_code_page(50939) == Some(Encoding::Cp939);

    let bom_ok = Encoding::Utf8.bom_bytes().is_empty()
        && Encoding::Utf8Bom.bom_bytes() == b"\xEF\xBB\xBF"
        && Encoding::Utf16Le.bom_bytes() == b"\xFF\xFE"
        && Encoding::Utf16Be.bom_bytes() == b"\xFE\xFF"
        && Encoding::Utf32Le.bom_bytes() == b"\xFF\xFE\x00\x00"
        && Encoding::Utf32Be.bom_bytes() == b"\x00\x00\xFE\xFF";

    let flags_ok = Encoding::Ascii.is_single_byte()
        && Encoding::Latin1.is_single_byte()
        && !Encoding::Utf8.is_single_byte()
        && Encoding::Cp930.is_ebcdic()
        && Encoding::Cp939.is_ebcdic()
        && !Encoding::ShiftJis.is_ebcdic();

    let connected_ok = all.iter().all(|&enc| {
        enc.encode_strict("A")
            .and_then(|b| enc.decode_strict(&b))
            .as_deref()
            == Ok("A")
    });

    check(
        all_have_name_and_cp && names_ok && cp_ok && bom_ok && flags_ok && connected_ok,
        "Encoding 全13種メタデータ・コードページ・BOM・全13種開通",
    );
}

fn test_roundtrip_unicode_and_sbcs() {
    let sample = "Hello, 日本語と絵文字😀!";
    let unicode_encs = [
        Encoding::Utf8,
        Encoding::Utf8Bom,
        Encoding::Utf16Le,
        Encoding::Utf16Be,
        Encoding::Utf32Le,
        Encoding::Utf32Be,
    ];
    let rt_ok = unicode_encs
        .iter()
        .all(|&enc| enc.encode(sample).and_then(|b| enc.decode(&b)).as_deref() == Ok(sample));

    let utf8_bom_bytes = Encoding::Utf8Bom.encode("ABC").unwrap();
    let keep_bom_opt = EncodingOptions::new().with_strip_bom_on_decode(false);
    let kept_utf8 = Encoding::Utf8Bom
        .decode_with_options(&utf8_bom_bytes, keep_bom_opt)
        .unwrap();

    let mut utf16le_with_bom = Vec::from(Encoding::Utf16Le.bom_bytes());
    utf16le_with_bom.extend_from_slice(&Encoding::Utf16Le.encode("あ😀").unwrap());
    let stripped_16le = Encoding::Utf16Le.decode(&utf16le_with_bom).unwrap();
    let kept_16le = Encoding::Utf16Le
        .decode_with_options(&utf16le_with_bom, keep_bom_opt)
        .unwrap();

    let ascii_bytes = Encoding::Ascii.encode("ASCII-0123!").unwrap();
    let ascii_rt = Encoding::Ascii.decode(&ascii_bytes).unwrap();
    let all_latin1_bytes: Vec<u8> = (0u8..=255u8).collect();
    let latin1_str = Encoding::Latin1.decode(&all_latin1_bytes).unwrap();
    let latin1_reencoded = Encoding::Latin1.encode(&latin1_str).unwrap();
    let facade_rt = FacadeText::Encoding::Utf8
        .decode(&FacadeText::Encoding::Utf8.encode("ファサード😀").unwrap())
        .unwrap();

    check(
        rt_ok
            && utf8_bom_bytes.starts_with(b"\xEF\xBB\xBF")
            && kept_utf8 == "\u{FEFF}ABC"
            && stripped_16le == "あ😀"
            && kept_16le == "\u{FEFF}あ😀"
            && ascii_rt == "ASCII-0123!"
            && latin1_reencoded == all_latin1_bytes
            && facade_rt == "ファサード😀",
        "Encoding Unicode 6種・Ascii・Latin1 (256B全往復)・BOM制御・ファサード",
    );
}

fn test_strict_errors() {
    let bad_utf8 = [0xEF, 0xBB, 0xBF, b'A', b'B', 0xFF, b'C'];
    let utf8_err = Encoding::Utf8Bom.decode_strict(&bad_utf8).unwrap_err();
    let io_utf8: IoError = utf8_err.clone().into();
    let trunc_err = Encoding::Utf8
        .decode_strict(&[b'A', 0xE3, 0x81])
        .unwrap_err();
    let lone_hi_err = Encoding::Utf16Le
        .decode_strict(&[0x41, 0x00, 0x00, 0xD8, 0x42, 0x00])
        .unwrap_err();
    let lone_lo_err = Encoding::Utf16Le.decode_strict(&[0x00, 0xDC]).unwrap_err();
    let odd_16_err = Encoding::Utf16Le
        .decode_strict(&[0x41, 0x00, 0x42])
        .unwrap_err();
    let bad_32_err = Encoding::Utf32Be
        .decode_strict(&[0x00, 0x11, 0x00, 0x00])
        .unwrap_err();
    let trunc_32_err = Encoding::Utf32Be
        .decode_strict(&[0x00, 0x00, 0x00])
        .unwrap_err();
    let ascii_dec_err = Encoding::Ascii.decode_strict(&[b'A', 0x80]).unwrap_err();
    let ascii_enc_err = Encoding::Ascii.encode_strict("ABあ").unwrap_err();
    let latin1_enc_err = Encoding::Latin1.encode_strict("é😀").unwrap_err();
    let io_data: IoError = latin1_enc_err.clone().into();

    check(
        utf8_err.kind() == EncodingErrorKind::InvalidByteSequence
            && utf8_err.offset() == 5
            && utf8_err.length() == 1
            && io_utf8.kind() == IoErrorKind::InvalidUtf8
            && trunc_err.kind() == EncodingErrorKind::UnexpectedEof
            && trunc_err.offset() == 1
            && trunc_err.length() == 2
            && lone_hi_err.kind() == EncodingErrorKind::InvalidByteSequence
            && lone_hi_err.offset() == 2
            && lone_hi_err.length() == 2
            && lone_lo_err.kind() == EncodingErrorKind::InvalidByteSequence
            && odd_16_err.kind() == EncodingErrorKind::UnexpectedEof
            && odd_16_err.offset() == 2
            && bad_32_err.kind() == EncodingErrorKind::InvalidByteSequence
            && trunc_32_err.kind() == EncodingErrorKind::UnexpectedEof
            && ascii_dec_err.kind() == EncodingErrorKind::InvalidByteSequence
            && ascii_dec_err.offset() == 1
            && ascii_enc_err.kind() == EncodingErrorKind::UnmappableChar('あ')
            && ascii_enc_err.offset() == 2
            && latin1_enc_err.kind() == EncodingErrorKind::UnmappableChar('😀')
            && io_data.kind() == IoErrorKind::InvalidData,
        "Encoding strict モード・正確な offset/length・IoError 変換",
    );
}

fn test_lossy_and_replace() {
    let utf8_lossy = Encoding::Utf8.decode_lossy(&[b'X', 0xFF, 0xFE, b'Y']);
    let utf16_lossy = Encoding::Utf16Le.decode_lossy(&[0x41, 0x00, 0x00, 0xD8, 0x42, 0x00, 0x43]);
    let utf32_rep = Encoding::Utf32Le.decode_replace(
        &[0x41, 0x00, 0x00, 0x00, 0x00, 0xD8, 0x00, 0x00, 0x42, 0x00],
        "?",
    );
    let ascii_lossy_dec = Encoding::Ascii.decode_lossy(&[b'A', 0x9F, b'B']);
    let ascii_lossy_enc = Encoding::Ascii.encode_lossy("AあB");
    let latin1_rep_ok = Encoding::Latin1.encode_replace("café😀", "[?]");
    let ascii_rep_err = Encoding::Ascii.encode_replace("Aあ", "□");

    check(
        utf8_lossy == "X\u{FFFD}\u{FFFD}Y"
            && utf16_lossy == "A\u{FFFD}B\u{FFFD}"
            && utf32_rep == "A??"
            && ascii_lossy_dec == "A\u{FFFD}B"
            && ascii_lossy_enc == b"A?B"
            && latin1_rep_ok.as_deref() == Ok(b"caf\xE9[?]".as_slice())
            && matches!(ascii_rep_err, Err(ref e) if e.kind() == EncodingErrorKind::UnmappableChar('□')),
        "Encoding lossy / replace モード・サロゲート後続回復・端数処理",
    );
}

fn test_map_and_hook() {
    static DEC_SORTED: &[(&[u8], &str)] = &[(b"\x80", "<EUR>"), (b"\xFF", "<FF>")];
    let dec_map_sorted = DecodeMap::from_sorted_slice(DEC_SORTED);
    let dec_unsorted = [(b"\xFE".as_slice(), "<FE>"), (b"\x80".as_slice(), "<80>")];
    let dec_map_unsorted = DecodeMap::from_entries(&dec_unsorted);

    let mapped_dec1 = Encoding::Ascii
        .decode_with_map(&[b'A', 0x80, b'B', 0xFF], &dec_map_sorted)
        .unwrap();
    let mapped_dec2 = Encoding::Ascii
        .decode_with_map(&[0xFE, 0x80], &dec_map_unsorted)
        .unwrap();
    let unmapped_dec_err = Encoding::Ascii
        .decode_with_map(&[0x81], &dec_map_sorted)
        .unwrap_err();

    static ENC_SORTED: &[(char, &str)] = &[('あ', "[A]"), ('漢', "[KAN]")];
    let enc_map_sorted = EncodeMap::from_sorted_slice(ENC_SORTED);
    let enc_unsorted = [('😀', ":grin:"), ('あ', "a")];
    let enc_map_unsorted = EncodeMap::from_entries(&enc_unsorted);

    let mapped_enc1 = Encoding::Ascii
        .encode_with_map("あX漢", &enc_map_sorted)
        .unwrap();
    let mapped_enc2 = Encoding::Latin1
        .encode_with_map("é😀あ", &enc_map_unsorted)
        .unwrap();
    let unmapped_enc_err = Encoding::Ascii
        .encode_with_map("い", &enc_map_sorted)
        .unwrap_err();

    let hook_dec = Encoding::Utf8
        .decode_with_hook(&[b'X', 0xFF, b'Y'], |info| {
            let mut s = String::new();
            for &b in info.bytes {
                s.push_str(&format!("\\x{:02X}", b));
            }
            Ok(s)
        })
        .unwrap();

    let hook_enc = Encoding::Ascii
        .encode_with_hook("A😀B", |info, sink| {
            if info.ch == '😀' {
                sink.write_replacement_str(&format!("\\u{{{:X}}}", info.ch as u32))
            } else {
                sink.write_raw_sbcs(b"?")
            }
        })
        .unwrap();

    let hook_raw = Encoding::Latin1
        .encode_with_hook("Aあ漢", |info, sink| {
            if info.ch == 'あ' {
                sink.write_raw_sbcs(&[0xA4, 0xA2])
            } else {
                sink.write_raw_dbcs_pair(0x8A, 0xBF)
            }
        })
        .unwrap();

    check(
        mapped_dec1 == "A<EUR>B<FF>"
            && mapped_dec2 == "<FE><80>"
            && unmapped_dec_err.kind() == EncodingErrorKind::InvalidByteSequence
            && mapped_enc1 == b"[A]X[KAN]"
            && mapped_enc2 == b"\xE9:grin:a"
            && unmapped_enc_err.kind() == EncodingErrorKind::UnmappableChar('い')
            && hook_dec == "X\\xFFY"
            && hook_enc == b"A\\u{1F600}B"
            && hook_raw == [b'A', 0xA4, 0xA2, 0x8A, 0xBF],
        "Encoding with_map / with_hook (動的エスケープ・EncodeSink 生バイト書き込み)",
    );
}

fn test_shift_jis_all_bytes_roundtrip() {
    let mut single_ok = true;
    for b in 0u8..=255u8 {
        if Encoding::ShiftJis.decode_lossy(&[b]).is_empty() {
            single_ok = false;
        }
        if b <= 0x7F || (0xA1..=0xDF).contains(&b) {
            if let Ok(s) = Encoding::ShiftJis.decode_strict(&[b]) {
                if Encoding::ShiftJis.encode_strict(&s).as_deref() != Ok(&[b][..]) {
                    single_ok = false;
                }
            } else {
                single_ok = false;
            }
        } else if Encoding::ShiftJis.decode_strict(&[b]).is_ok() {
            single_ok = false;
        }
    }

    let mut all_pairs_ok = true;
    let mut valid_2byte_count = 0usize;
    for code in 0u32..=0xFFFFu32 {
        let (b1, b2) = ((code >> 8) as u8, (code & 0xFF) as u8);
        let pair = [b1, b2];
        let _ = Encoding::ShiftJis.decode_lossy(&pair);
        if let Ok(s) = Encoding::ShiftJis.decode_strict(&pair) {
            let Ok(re) = Encoding::ShiftJis.encode_strict(&s) else {
                all_pairs_ok = false;
                break;
            };
            if Encoding::ShiftJis.decode_strict(&re).as_ref() != Ok(&s) {
                all_pairs_ok = false;
                break;
            }
            if (0x81..=0x9F).contains(&b1) || (0xE0..=0xFC).contains(&b1) {
                valid_2byte_count += 1;
            }
        }
    }

    let mut pua_ok = true;
    for cp in 0xE000u32..=0xE757u32 {
        let mut s = String::new();
        s.push(char::from_u32(cp).unwrap());
        let Ok(enc) = Encoding::ShiftJis.encode_strict(&s) else {
            pua_ok = false;
            break;
        };
        if enc.len() != 2 || Encoding::ShiftJis.decode_strict(&enc).as_ref() != Ok(&s) {
            pua_ok = false;
            break;
        }
    }

    check(
        single_ok && all_pairs_ok && pua_ok && valid_2byte_count == 9604,
        "ShiftJis (CP932) 全1B/全65,536候補2B走査・PUA1,880文字完全往復",
    );
}

fn test_euc_jp_and_iso2022_jp_all_jis0208() {
    let mut defined_count = 0usize;
    let mut undefined_count = 0usize;
    let mut kuten_ok = true;
    for ku in 1u8..=94u8 {
        for ten in 1u8..=94u8 {
            let euc_pair = [0xA0 + ku, 0xA0 + ten];
            let iso_seq = [0x1B, b'$', b'B', 0x20 + ku, 0x20 + ten, 0x1B, b'(', b'B'];
            match (
                Encoding::EucJp.decode_strict(&euc_pair),
                Encoding::Iso2022Jp.decode_strict(&iso_seq),
            ) {
                (Ok(es), Ok(is)) if es == is => {
                    defined_count += 1;
                    let Ok(euc_re) = Encoding::EucJp.encode_strict(&es) else {
                        kuten_ok = false;
                        break;
                    };
                    let Ok(iso_re) = Encoding::Iso2022Jp.encode_strict(&is) else {
                        kuten_ok = false;
                        break;
                    };
                    if euc_re.as_slice() != euc_pair || iso_re.as_slice() != iso_seq {
                        kuten_ok = false;
                        break;
                    }
                }
                (Err(ee), Err(ie))
                    if ee.kind() == EncodingErrorKind::UndefinedCode
                        && ie.kind() == EncodingErrorKind::UndefinedCode =>
                {
                    undefined_count += 1
                }
                _ => {
                    kuten_ok = false;
                    break;
                }
            }
        }
    }

    let mut half_kana = String::new();
    for cp in 0xFF61u32..=0xFF9Fu32 {
        half_kana.push(char::from_u32(cp).unwrap());
    }
    let euc_kana = Encoding::EucJp.encode_strict(&half_kana).unwrap();
    let euc_kana_rt = Encoding::EucJp.decode_strict(&euc_kana).unwrap();
    let euc_jis0212_copy = Encoding::EucJp.decode_strict(&[0x8F, 0xA2, 0xED]).unwrap();
    let euc_jis0212_num = Encoding::EucJp.decode_strict(&[0x8F, 0xA2, 0xF1]).unwrap();
    let euc_jis0212_undef = Encoding::EucJp
        .decode_strict(&[0x8F, 0xA1, 0xA1])
        .unwrap_err();
    let euc_rejects_cp932 = matches!(Encoding::EucJp.encode_strict("①"), Err(ref e) if e.kind() == EncodingErrorKind::UnmappableChar('①'))
        && matches!(Encoding::EucJp.encode_strict("髙"), Err(ref e) if e.kind() == EncodingErrorKind::UnmappableChar('髙'))
        && matches!(Encoding::EucJp.encode_strict("\u{E000}"), Err(ref e) if e.kind() == EncodingErrorKind::UnmappableChar('\u{E000}'));

    let iso_mix = "ABC日本語ｱｲｳ¥‾Z";
    let iso_enc = Encoding::Iso2022Jp.encode_strict(iso_mix).unwrap();
    let iso_dec = Encoding::Iso2022Jp.decode_strict(&iso_enc).unwrap();
    let iso_old_jis = Encoding::Iso2022Jp
        .decode_strict(b"\x1B$@\x24\x22\x1B(B")
        .unwrap();
    let iso_ends_ascii = Encoding::Iso2022Jp
        .encode_strict("あ")
        .unwrap()
        .ends_with(b"\x1B(B");
    let iso_rejects_esc = matches!(Encoding::Iso2022Jp.encode_strict("A\x1BB"), Err(ref e) if e.kind() == EncodingErrorKind::UnmappableChar('\x1B') && e.offset() == 1);

    check(
        kuten_ok
            && defined_count == 6879
            && undefined_count == 8836 - 6879
            && euc_kana_rt == half_kana
            && euc_jis0212_copy == "©"
            && euc_jis0212_num == "№"
            && euc_jis0212_undef.kind() == EncodingErrorKind::UndefinedCode
            && euc_rejects_cp932
            && iso_dec == iso_mix
            && iso_old_jis == "あ"
            && iso_ends_ascii
            && iso_rejects_esc,
        "EucJp / Iso2022Jp JIS X 0208全6,879文字往復・JIS X 0212・ESC(J/I/B)検証",
    );
}

fn test_japanese_os_cross_check() {
    let basic = "日本語ABC123ｱｲｳｴｵ漢字テスト、。「」";
    let sjis_basic = Encoding::ShiftJis.encode_strict(basic).unwrap();
    let os_sjis_basic = dotrs_pal::process::decode_code_page(932, &sjis_basic, true);
    let ext = "①Ⅰ㈱№㎜髙﨑～－∥￠￡￢―";
    let sjis_ext = Encoding::ShiftJis.encode_strict(ext).unwrap();
    let os_sjis_ext = dotrs_pal::process::decode_code_page(932, &sjis_ext, true);

    let canonical_bytes_ok = Encoding::ShiftJis.encode_strict("①").unwrap() == [0x87, 0x40]
        && Encoding::ShiftJis.encode_strict("Ⅰ").unwrap() == [0x87, 0x54]
        && Encoding::ShiftJis.encode_strict("㈱").unwrap() == [0x87, 0x8A]
        && Encoding::ShiftJis.encode_strict("髙").unwrap() == [0xFB, 0xFC];
    let sjis_basic_ok = os_sjis_basic.as_deref() == Ok(basic);
    let sjis_ext_ok = if Environment::is_windows() {
        os_sjis_ext.as_deref() == Ok(ext)
    } else {
        os_sjis_ext
            .as_deref()
            .map_or(true, |decoded| decoded == ext)
    };

    let jis_sample = "日本語ABC123漢字テスト、。「」";
    let euc_bytes = Encoding::EucJp.encode_strict(jis_sample).unwrap();
    let iso_bytes = Encoding::Iso2022Jp.encode_strict(jis_sample).unwrap();
    let euc_os_ok = match dotrs_pal::process::decode_code_page(51932, &euc_bytes, true) {
        Ok(ref s) => s == jis_sample,
        Err(_) => !Environment::is_linux(),
    };
    let iso_os_ok = match dotrs_pal::process::decode_code_page(50220, &iso_bytes, true) {
        Ok(ref s) => s == jis_sample,
        Err(_) => true,
    };

    check(
        canonical_bytes_ok && sjis_basic_ok && sjis_ext_ok && euc_os_ok && iso_os_ok,
        "日本語3種 OSネイティブ変換 (MultiByteToWideChar / iconv) 実機突合",
    );
}

fn test_japanese_symbol_variants_and_hooks() {
    let (jis_syms, cp932_syms) = ("〜−‖¢£¬—", "～－∥￠￡￢―");
    let compat_enc_ok = [Encoding::ShiftJis, Encoding::EucJp, Encoding::Iso2022Jp]
        .iter()
        .all(|&enc| enc.encode_strict(jis_syms) == enc.encode_strict(cp932_syms));

    let strict_opt = EncodingOptions::new().with_accept_compat_variants_on_encode(false);
    let strict_reject_ok = jis_syms.chars().all(|ch| {
        let s: String = [ch].into_iter().collect();
        matches!(Encoding::ShiftJis.encode_with_options(&s, strict_opt), Err(ref e) if e.kind() == EncodingErrorKind::UnmappableChar(ch))
    }) && cp932_syms.chars().all(|ch| {
        let s: String = [ch].into_iter().collect();
        matches!(Encoding::EucJp.encode_with_options(&s, strict_opt), Err(ref e) if e.kind() == EncodingErrorKind::UnmappableChar(ch))
            && matches!(Encoding::Iso2022Jp.encode_with_options(&s, strict_opt), Err(ref e) if e.kind() == EncodingErrorKind::UnmappableChar(ch))
    }) && Encoding::ShiftJis.encode_with_options(cp932_syms, strict_opt).is_ok()
        && Encoding::EucJp.encode_with_options(jis_syms, strict_opt).is_ok()
        && Encoding::Iso2022Jp.encode_with_options(jis_syms, strict_opt).is_ok();

    let sjis_bytes = Encoding::ShiftJis.encode_strict(cp932_syms).unwrap();
    let euc_bytes = Encoding::EucJp.encode_strict(jis_syms).unwrap();
    let iso_bytes = Encoding::Iso2022Jp.encode_strict(jis_syms).unwrap();
    let opt_win = EncodingOptions::new().with_decode_glyph_style(GlyphStyle::PreferWindows31J);
    let opt_jis = EncodingOptions::new().with_decode_glyph_style(GlyphStyle::PreferJisStandard);
    let style_ok = Encoding::ShiftJis.decode_strict(&sjis_bytes).as_deref() == Ok(cp932_syms)
        && Encoding::EucJp.decode_strict(&euc_bytes).as_deref() == Ok(jis_syms)
        && Encoding::Iso2022Jp.decode_strict(&iso_bytes).as_deref() == Ok(jis_syms)
        && Encoding::EucJp
            .decode_with_options(&euc_bytes, opt_win)
            .as_deref()
            == Ok(cp932_syms)
        && Encoding::Iso2022Jp
            .decode_with_options(&iso_bytes, opt_win)
            .as_deref()
            == Ok(cp932_syms)
        && Encoding::ShiftJis
            .decode_with_options(&sjis_bytes, opt_jis)
            .as_deref()
            == Ok(jis_syms)
        && normalize_japanese_symbols(jis_syms, GlyphStyle::PreferWindows31J) == cp932_syms
        && FacadeText::normalize_japanese_symbols(cp932_syms, GlyphStyle::PreferJisStandard)
            == jis_syms;

    static JP_ENC_MAP: &[(char, &str)] = &[('髙', "高")];
    let enc_map = EncodeMap::from_sorted_slice(JP_ENC_MAP);
    let mapped_euc = Encoding::EucJp.encode_with_map("髙橋", &enc_map).unwrap();
    let mapped_iso = Encoding::Iso2022Jp
        .encode_with_map("髙橋", &enc_map)
        .unwrap();
    let mapped_ok = Encoding::EucJp.decode(&mapped_euc).as_deref() == Ok("高橋")
        && Encoding::Iso2022Jp.decode(&mapped_iso).as_deref() == Ok("高橋");

    static PUA_DEC_MAP: &[(&[u8], &str)] = &[(b"\xF0\x40", "[GAIJI]")];
    let dec_map = DecodeMap::from_sorted_slice(PUA_DEC_MAP);
    let pua_bytes = Encoding::ShiftJis.encode_strict("A\u{E000}B").unwrap();
    let pua_mapped = Encoding::ShiftJis
        .decode_with_map(&pua_bytes, &dec_map)
        .unwrap();

    let hook_iso = Encoding::Iso2022Jp
        .encode_with_hook("あ\u{E000}い", |_info, sink| {
            sink.write_raw_sbcs(b"[X]")?;
            sink.write_raw_dbcs_pair(0x24, 0x26)
        })
        .unwrap();
    let hook_iso_dec = Encoding::Iso2022Jp.decode_strict(&hook_iso).unwrap();

    let sjis_err = Encoding::ShiftJis
        .decode_strict(&[b'A', 0x81, b'1'])
        .unwrap_err();
    let sjis_eof = Encoding::ShiftJis.decode_strict(&[b'A', 0x81]).unwrap_err();
    let sjis_rec = Encoding::ShiftJis.decode_lossy(&[b'A', 0x81, b'1']);
    let euc_err = Encoding::EucJp
        .decode_strict(&[b'A', 0x8F, 0xA1])
        .unwrap_err();
    let iso_err = Encoding::Iso2022Jp.decode_strict(b"A\x1B(Z").unwrap_err();

    let err_ok = sjis_err.kind() == EncodingErrorKind::InvalidByteSequence
        && sjis_err.offset() == 1
        && sjis_err.length() == 1
        && sjis_eof.kind() == EncodingErrorKind::UnexpectedEof
        && sjis_eof.offset() == 1
        && sjis_rec == "A\u{FFFD}1"
        && euc_err.kind() == EncodingErrorKind::UnexpectedEof
        && euc_err.offset() == 1
        && iso_err.kind() == EncodingErrorKind::InvalidByteSequence
        && iso_err.offset() == 1
        && iso_err.length() == 3;

    check(
        compat_enc_ok
            && strict_reject_ok
            && style_ok
            && mapped_ok
            && pua_mapped == "A[GAIJI]B"
            && hook_iso_dec == "あ[X]うい"
            && hook_iso.ends_with(b"\x1B(B")
            && err_ok,
        "日本語 7組記号揺れ吸収・GlyphStyle・外字マップ/フック・正確なエラー位置",
    );
}

fn test_ebcdic_4way_and_shift_minimality() {
    let u2c930 = Encoding::Cp930.encode_strict("ｱｲｳｴｵ").as_deref()
        == Ok(&[0x81, 0x82, 0x83, 0x84, 0x85][..])
        && Encoding::Cp930.encode_strict("abc").as_deref() == Ok(&[0x62, 0x63, 0x64][..])
        && Encoding::Cp930.encode_strict("$¥").as_deref() == Ok(&[0xE0, 0x5B][..])
        && Encoding::Cp930.encode_strict(" A\u{3000}B").as_deref()
            == Ok(&[0x40, 0xC1, 0x0E, 0x40, 0x40, 0x0F, 0xC2][..]);
    let u2c939 = Encoding::Cp939.encode_strict("abc").as_deref() == Ok(&[0x81, 0x82, 0x83][..])
        && Encoding::Cp939.encode_strict("ｱｲｳｴｵ").as_deref()
            == Ok(&[0x59, 0x62, 0x63, 0x64, 0x65][..])
        && Encoding::Cp939.encode_strict("$¥").as_deref() == Ok(&[0x5B, 0xB2][..])
        && Encoding::Cp939.encode_strict(" A\u{3000}B").as_deref()
            == Ok(&[0x40, 0xC1, 0x0E, 0x40, 0x40, 0x0F, 0xC2][..]);
    let c930_2u = Encoding::Cp930
        .decode_strict(&[0x81, 0x82, 0x83])
        .as_deref()
        == Ok("ｱｲｳ")
        && Encoding::Cp930
            .decode_strict(&[0x62, 0x63, 0x64])
            .as_deref()
            == Ok("abc")
        && Encoding::Cp930.decode_strict(&[0x00, 0x41]).as_deref() == Ok("\0｡")
        && Encoding::Cp930.decode_strict(&[0x57]).unwrap_err().kind()
            == EncodingErrorKind::UndefinedCode
        && Encoding::Cp930.decode_strict(&[0x9C]).unwrap_err().kind()
            == EncodingErrorKind::UndefinedCode;
    let c939_2u = Encoding::Cp939
        .decode_strict(&[0x81, 0x82, 0x83])
        .as_deref()
        == Ok("abc")
        && Encoding::Cp939
            .decode_strict(&[0x59, 0x62, 0x63])
            .as_deref()
            == Ok("ｱｲｳ")
        && Encoding::Cp939.decode_strict(&[0x00, 0x57]).as_deref() == Ok("\0ｯ")
        && Encoding::Cp939.decode_strict(&[0x41]).unwrap_err().kind()
            == EncodingErrorKind::UndefinedCode
        && Encoding::Cp939.decode_strict(&[0x80]).unwrap_err().kind()
            == EncodingErrorKind::UndefinedCode;
    let mix = "ABC日本語123漢字XYZ";
    let mix_bytes = Encoding::Cp939.encode_strict(mix).unwrap();
    let so_cnt = mix_bytes.iter().filter(|&&b| b == 0x0E).count();
    let si_cnt = mix_bytes.iter().filter(|&&b| b == 0x0F).count();
    let shift_ok = mix_bytes.len() == 23 && so_cnt == 2 && si_cnt == 2
        && Encoding::Cp939.decode_strict(&mix_bytes).as_deref() == Ok(mix)
        && Encoding::Cp939.encode_strict("ABC日本語").unwrap().ends_with(&[0x0F])
        && [Encoding::Cp930, Encoding::Cp939].iter().all(|&e| {
            matches!(e.encode_strict("\x0E"), Err(ref err) if err.kind() == EncodingErrorKind::UnmappableChar('\x0E'))
                && matches!(e.encode_strict("\x0F"), Err(ref err) if err.kind() == EncodingErrorKind::UnmappableChar('\x0F'))
        });
    check(
        u2c930 && u2c939 && c930_2u && c939_2u && shift_ok,
        "EBCDIC Cp930/Cp939 4方向バイナリ一致・未定義SBCS逆転・最小SO/SI制御",
    );
}

fn test_ebcdic_full_bmp_and_all_2byte_scan() {
    let rt_opt = EncodingOptions::new().with_accept_compat_variants_on_encode(false);
    let mut all_ok = true;
    for enc in [Encoding::Cp930, Encoding::Cp939] {
        let mut rt_count = 0usize;
        for cp in 0u32..=0xFFFFu32 {
            let Some(ch) = char::from_u32(cp) else {
                continue;
            };
            let mut s = String::new();
            s.push(ch);
            let _ = enc.encode_lossy(&s);
            if let Ok(rt_b) = enc.encode_with_options(&s, rt_opt) {
                rt_count += 1;
                if enc.decode_strict(&rt_b).as_ref() != Ok(&s) {
                    all_ok = false;
                    break;
                }
            }
            if let Ok(enc_b) = enc.encode_strict(&s) {
                let Ok(dec_s) = enc.decode_strict(&enc_b) else {
                    all_ok = false;
                    break;
                };
                if enc.encode_strict(&dec_s).as_ref() != Ok(&enc_b) {
                    all_ok = false;
                    break;
                }
            }
        }
        if rt_count != 11861 {
            all_ok = false;
        }
        for b in 0u8..=255u8 {
            let _ = enc.decode_lossy(&[b]);
            if let Ok(s) = enc.decode_strict(&[b])
                && enc
                    .encode_strict(&s)
                    .and_then(|re| enc.decode_strict(&re))
                    .as_ref()
                    != Ok(&s)
            {
                all_ok = false;
                break;
            }
        }
        for code in 0u32..=0xFFFFu32 {
            let seq = [0x0E, (code >> 8) as u8, (code & 0xFF) as u8, 0x0F];
            let _ = enc.decode_lossy(&seq);
            if let Ok(s) = enc.decode_strict(&seq)
                && enc
                    .encode_strict(&s)
                    .and_then(|re| enc.decode_strict(&re))
                    .as_ref()
                    != Ok(&s)
            {
                all_ok = false;
                break;
            }
        }
    }
    check(
        all_ok,
        "EBCDIC 全BMP (11,861件|0往復)・全1B・全65,536候補2B走査＆冪等性",
    );
}

fn run_linux_iconv_ebcdic(from: &str, to: &str, input: &[u8]) -> Option<Vec<u8>> {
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
    let out = child.wait_with_output().ok()?;
    if out.success() {
        Some(out.stdout)
    } else {
        None
    }
}

fn test_ebcdic_errors_compat_hooks_and_os_check() {
    let cases: [(&[u8], EncodingErrorKind, usize, usize, &str); 6] = [
        (
            &[0xC1, 0x0F, 0xC2],
            EncodingErrorKind::InvalidByteSequence,
            1,
            1,
            "A\u{FFFD}B",
        ),
        (
            &[0x0E, 0x0E, 0x40, 0x40, 0x0F],
            EncodingErrorKind::InvalidByteSequence,
            1,
            1,
            "\u{FFFD}\u{3000}",
        ),
        (
            &[0x0E, 0x45, 0x0F, 0xC1],
            EncodingErrorKind::InvalidByteSequence,
            1,
            1,
            "\u{FFFD}A",
        ),
        (
            &[0x0E, 0x45, 0x0E, 0x40, 0x40, 0x0F],
            EncodingErrorKind::InvalidByteSequence,
            1,
            2,
            "\u{FFFD}\u{3000}",
        ),
        (
            &[0xC1, 0x0E, 0x45],
            EncodingErrorKind::UnexpectedEof,
            2,
            1,
            "A\u{FFFD}",
        ),
        (
            &[0x0E, 0x40, 0x40],
            EncodingErrorKind::UnexpectedEof,
            3,
            0,
            "\u{3000}\u{FFFD}",
        ),
    ];
    let shift_err_ok = cases.iter().all(|&(seq, kind, off, len, lossy)| {
        let err = Encoding::Cp939.decode_strict(seq).unwrap_err();
        err.kind() == kind
            && err.offset() == off
            && err.length() == len
            && Encoding::Cp939.decode_lossy(seq) == lossy
    });
    let (jis_dbcs, cp_dbcs) = ("〜−‖—", "～－∥―");
    let no_compat = EncodingOptions::new().with_accept_compat_variants_on_encode(false);
    let compat_ok = [Encoding::Cp930, Encoding::Cp939].iter().all(|&e| {
        e.encode_strict(jis_dbcs) == e.encode_strict(cp_dbcs)
            && e.encode_strict(jis_dbcs).is_ok()
            && e.encode_strict("¢£¬")
                .and_then(|b| e.decode_strict(&b))
                .as_deref()
                == Ok("¢£¬")
            && e.encode_strict("￠￡￢")
                .and_then(|b| e.decode_strict(&b))
                .as_deref()
                == Ok("￠￡￢")
            && e.encode_with_options("～", no_compat).is_err()
            && e.encode_with_options(jis_dbcs, no_compat).is_ok()
    });
    let wave = Encoding::Cp939.encode_strict("〜").unwrap();
    let style_ok = Encoding::Cp939
        .decode_with_options(
            &wave,
            EncodingOptions::new().with_decode_glyph_style(GlyphStyle::PreferWindows31J),
        )
        .as_deref()
        == Ok("～")
        && Encoding::Cp939
            .decode_with_options(
                &wave,
                EncodingOptions::new().with_decode_glyph_style(GlyphStyle::PreferJisStandard),
            )
            .as_deref()
            == Ok("〜");
    let hook_mid = Encoding::Cp939
        .encode_with_hook("A😀B", |_, sink| sink.write_raw_dbcs_pair(0x40, 0x40))
        .unwrap();
    let hook_end = Encoding::Cp939
        .encode_with_hook("A😀", |_, sink| sink.write_raw_dbcs_pair(0x40, 0x40))
        .unwrap();
    let hook_bad = Encoding::Cp939
        .encode_with_hook("😀", |_, sink| sink.write_raw_dbcs_pair(0x0E, 0x41))
        .unwrap_err();
    let hook_sbcs_bad = Encoding::Cp939
        .encode_with_hook("😀", |_, sink| sink.write_raw_sbcs(&[0x0F]))
        .unwrap_err();
    let hook_ok = hook_mid == [0xC1, 0x0E, 0x40, 0x40, 0x0F, 0xC2]
        && hook_end == [0xC1, 0x0E, 0x40, 0x40, 0x0F]
        && hook_bad.kind() == EncodingErrorKind::InvalidByteSequence
        && hook_sbcs_bad.kind() == EncodingErrorKind::InvalidByteSequence;
    let sample = "ABCabc123ｱｲｳｴｵ日本語漢字　、。「」";
    let b930 = Encoding::Cp930.encode_strict(sample).unwrap();
    let b939 = Encoding::Cp939.encode_strict(sample).unwrap();
    let os_ok = if Environment::is_windows() {
        match (
            dotrs_pal::process::decode_code_page(50930, &b930, true),
            dotrs_pal::process::decode_code_page(50939, &b939, true),
        ) {
            (Ok(d1), Ok(d2)) => d1 == sample && d2 == sample,
            _ => true,
        }
    } else if let (Some(d1), Some(d2), Some(e1), Some(e2)) = (
        run_linux_iconv_ebcdic("IBM930", "UTF-8", &b930),
        run_linux_iconv_ebcdic("IBM939", "UTF-8", &b939),
        run_linux_iconv_ebcdic("UTF-8", "IBM930", sample.as_bytes()),
        run_linux_iconv_ebcdic("UTF-8", "IBM939", sample.as_bytes()),
    ) {
        d1.as_slice() == sample.as_bytes()
            && d2.as_slice() == sample.as_bytes()
            && e1 == b930
            && e2 == b939
    } else {
        true
    };
    check(
        shift_err_ok && compat_ok && style_ok && hook_ok && os_ok,
        "EBCDIC 異常シフト6種・7組揺れ・EncodeSink外字フック・OS突合",
    );
}

fn test_fixed_record_and_padding() {
    // 1. ShiftJis 境界切り詰め＆固定長パディング
    let sjis_src = Encoding::ShiftJis.encode_strict("あいうえお").unwrap();
    let sjis_t7 = Encoding::ShiftJis
        .truncate_encoded_bytes(&sjis_src, 7)
        .unwrap();
    let sjis_f7 = Encoding::ShiftJis
        .encode_fixed_field("あいうえお", 7, PadDirection::Right, FieldPad::Space)
        .unwrap();
    let sjis_zero = Encoding::ShiftJis
        .encode_fixed_field("12", 5, PadDirection::Left, FieldPad::Zero)
        .unwrap();
    let sjis_fw = Encoding::ShiftJis
        .encode_fixed_field("A", 4, PadDirection::Right, FieldPad::FullwidthSpace)
        .unwrap();
    let sjis_ok = Encoding::ShiftJis.valid_truncate_len(&sjis_src, 7) == Ok(6)
        && sjis_t7.len() == 6
        && Encoding::ShiftJis.decode_strict(&sjis_t7).as_deref() == Ok("あいう")
        && sjis_f7.len() == 7
        && Encoding::ShiftJis.decode_strict(&sjis_f7).as_deref() == Ok("あいう ")
        && sjis_zero == b"00012"
        && sjis_fw == [b'A', 0x81, 0x40, 0x20];

    // 2. UTF-8 / Utf8Bom / UTF-16 / UTF-32 境界＆端数チェック
    let utf8_src = Encoding::Utf8.encode_strict("😀A").unwrap();
    let utf8_t3 = Encoding::Utf8.truncate_encoded_bytes(&utf8_src, 3).unwrap();
    let utf8_t4 = Encoding::Utf8.truncate_encoded_bytes(&utf8_src, 4).unwrap();
    let utf8_bom_src = Encoding::Utf8Bom.encode_strict("A").unwrap();
    let utf8_bom_t2 = Encoding::Utf8Bom
        .truncate_encoded_bytes(&utf8_bom_src, 2)
        .unwrap();
    let utf8_bom_left = Encoding::Utf8Bom
        .encode_fixed_field("A", 6, PadDirection::Left, FieldPad::Zero)
        .unwrap();
    let utf16_src = Encoding::Utf16Le.encode_strict("A😀B").unwrap();
    let utf16_t5 = Encoding::Utf16Le
        .truncate_encoded_bytes(&utf16_src, 5)
        .unwrap();
    let utf16_odd_err = Encoding::Utf16Le
        .encode_fixed_field("A", 5, PadDirection::Right, FieldPad::Space)
        .unwrap_err();
    let utf16_odd_lossy =
        Encoding::Utf16Le.encode_fixed_field_lossy("A", 5, PadDirection::Right, FieldPad::Space);
    let utf32_bad_err = Encoding::Utf32Le
        .encode_fixed_field("A", 6, PadDirection::Right, FieldPad::Space)
        .unwrap_err();
    let utf32_bad_lossy =
        Encoding::Utf32Le.encode_fixed_field_lossy("A", 6, PadDirection::Right, FieldPad::Space);
    let utf_ok = utf8_t3.is_empty()
        && utf8_t4 == "😀".as_bytes()
        && utf8_bom_t2.is_empty()
        && utf8_bom_left == b"\xEF\xBB\xBF00A"
        && utf16_t5.len() == 2
        && Encoding::Utf16Le.decode_strict(&utf16_t5).as_deref() == Ok("A")
        && utf16_odd_err.kind() == EncodingErrorKind::InvalidConfiguration
        && utf16_odd_lossy == [b'A', 0x00, 0x20, 0x00, 0x00]
        && utf32_bad_err.kind() == EncodingErrorKind::InvalidConfiguration
        && utf32_bad_lossy == [b'A', 0x00, 0x00, 0x00, 0x00, 0x00];

    // 3. Cp930 / Cp939 SO/SI 保護（空シフト対抑止含む）＆固定長パディング
    let cp939_src = Encoding::Cp939.encode_strict("A漢字B").unwrap();
    let cp939_t6 = Encoding::Cp939
        .truncate_encoded_bytes(&cp939_src, 6)
        .unwrap();
    let cp939_t4 = Encoding::Cp939
        .truncate_encoded_bytes(&cp939_src, 4)
        .unwrap();
    let cp939_pad_r = Encoding::Cp939
        .encode_fixed_field("A漢", 8, PadDirection::Right, FieldPad::Space)
        .unwrap();
    let cp939_pad_l = Encoding::Cp939
        .encode_fixed_field("12", 5, PadDirection::Left, FieldPad::Zero)
        .unwrap();
    let cp930_fw = Encoding::Cp930
        .encode_fixed_field("A", 8, PadDirection::Right, FieldPad::FullwidthSpace)
        .unwrap();
    let cp930_fw_small = Encoding::Cp930
        .encode_fixed_field("A", 4, PadDirection::Right, FieldPad::FullwidthSpace)
        .unwrap();
    let cp930_bad_sbcs = Encoding::Cp930
        .encode_fixed_field("A", 4, PadDirection::Right, FieldPad::CustomSbcs(0x0E))
        .unwrap_err();
    let ebcdic_ok = cp939_src.len() == 8
        && Encoding::Cp939.valid_truncate_len(&cp939_src, 6) == Ok(1)
        && cp939_t6.len() == 5
        && cp939_t6.ends_with(&[0x0F])
        && Encoding::Cp939.decode_strict(&cp939_t6).as_deref() == Ok("A漢")
        && cp939_t4 == [0xC1]
        && Encoding::Cp939.decode_strict(&cp939_t4).as_deref() == Ok("A")
        && cp939_pad_r.len() == 8
        && cp939_pad_r.ends_with(&[0x40, 0x40, 0x40])
        && Encoding::Cp939.decode_strict(&cp939_pad_r).as_deref() == Ok("A漢   ")
        && cp939_pad_l == [0xF0, 0xF0, 0xF0, 0xF1, 0xF2]
        && cp930_fw == [0xC1, 0x0E, 0x40, 0x40, 0x40, 0x40, 0x0F, 0x40]
        && Encoding::Cp930.decode_strict(&cp930_fw).as_deref() == Ok("A\u{3000}\u{3000} ")
        && cp930_fw_small == [0xC1, 0x40, 0x40, 0x40]
        && cp930_bad_sbcs.kind() == EncodingErrorKind::InvalidConfiguration;

    // 4. Iso2022Jp ESC ( B 保護
    let iso_src = Encoding::Iso2022Jp.encode_strict("A漢字B").unwrap();
    let iso_t10 = Encoding::Iso2022Jp
        .truncate_encoded_bytes(&iso_src, 10)
        .unwrap();
    let iso_t8 = Encoding::Iso2022Jp
        .truncate_encoded_bytes(&iso_src, 8)
        .unwrap();
    let iso_ok = iso_t10.ends_with(b"\x1B(B")
        && Encoding::Iso2022Jp.decode_strict(&iso_t10).as_deref() == Ok("A漢")
        && iso_t8 == b"A";

    check(
        sjis_ok && utf_ok && ebcdic_ok && iso_ok,
        "Encoding 固定長切り詰め・境界/SO-SI/ESC(B)保護・パディング検証",
    );
}

fn test_encoding_detect() {
    let mut b_32le = Vec::from(Encoding::Utf32Le.bom_bytes());
    b_32le.extend_from_slice(&Encoding::Utf32Le.encode_strict("A").unwrap());
    let mut b_32be = Vec::from(Encoding::Utf32Be.bom_bytes());
    b_32be.extend_from_slice(&Encoding::Utf32Be.encode_strict("A").unwrap());
    let b_u8bom = Encoding::Utf8Bom.encode_strict("ABC").unwrap();
    let mut b_16le = Vec::from(Encoding::Utf16Le.bom_bytes());
    b_16le.extend_from_slice(&Encoding::Utf16Le.encode_strict("A").unwrap());
    let mut b_16be = Vec::from(Encoding::Utf16Be.bom_bytes());
    b_16be.extend_from_slice(&Encoding::Utf16Be.encode_strict("A").unwrap());

    let d_32le = Encoding::detect_detailed(&b_32le);
    let d_16le = Encoding::detect_detailed(&b_16le);
    let bom_ok = d_32le
        == DetectedEncoding {
            encoding: Encoding::Utf32Le,
            confidence: 100,
            has_bom: true,
        }
        && Encoding::detect(&b_32be) == Encoding::Utf32Be
        && Encoding::detect(&b_u8bom) == Encoding::Utf8Bom
        && d_16le
            == DetectedEncoding {
                encoding: Encoding::Utf16Le,
                confidence: 100,
                has_bom: true,
            }
        && Encoding::detect(&b_16be) == Encoding::Utf16Be;

    let d_empty = Encoding::detect_detailed(&[]);
    let ascii_bytes = b"Hello, dotrs 123!\n";
    let iso_bytes = Encoding::Iso2022Jp
        .encode_strict("日本語テストABC")
        .unwrap();
    let utf8_bytes = "日本語と絵文字😀".as_bytes();
    let sjis_bytes = Encoding::ShiftJis
        .encode_strict("日本語シフトJISテストひらがなカタカナ")
        .unwrap();
    let euc_bytes = Encoding::EucJp
        .encode_strict("日本語EUC-JPテストひらがなカタカナ")
        .unwrap();
    let euc_kana = Encoding::EucJp.encode_strict("ｱｲｳｴｵｶｷｸ").unwrap();
    let u16le_mix = Encoding::Utf16Le.encode_strict("ABC日本語123").unwrap();
    let u16le_jp = Encoding::Utf16Le.encode_strict("こんにちは世界").unwrap();
    let u16be_mix = Encoding::Utf16Be.encode_strict("ABC日本語123").unwrap();
    let u32le_nobom = Encoding::Utf32Le.encode_strict("ABCあ").unwrap();
    let latin_fallback = Encoding::detect_detailed(&[0x80, 0xFF, 0xA0]);

    let detect_ok = d_empty
        == DetectedEncoding {
            encoding: Encoding::Utf8,
            confidence: 50,
            has_bom: false,
        }
        && Encoding::detect(ascii_bytes) == Encoding::Ascii
        && Encoding::detect(&iso_bytes) == Encoding::Iso2022Jp
        && Encoding::detect(utf8_bytes) == Encoding::Utf8
        && Encoding::detect(&sjis_bytes) == Encoding::ShiftJis
        && Encoding::detect(&euc_bytes) == Encoding::EucJp
        && Encoding::detect(&euc_kana) == Encoding::EucJp
        && Encoding::detect(&u16le_mix) == Encoding::Utf16Le
        && Encoding::detect(&u16le_jp) == Encoding::Utf16Le
        && Encoding::detect(&u16be_mix) == Encoding::Utf16Be
        && Encoding::detect(&u32le_nobom) == Encoding::Utf32Le
        && latin_fallback
            == DetectedEncoding {
                encoding: Encoding::Latin1,
                confidence: 40,
                has_bom: false,
            };

    let facade_pad: FacadeText::FieldPad = FieldPad::Space;
    let facade_dir: FacadeText::PadDirection = PadDirection::Right;
    let facade_det: FacadeText::DetectedEncoding =
        FacadeText::Encoding::detect_detailed(utf8_bytes);
    let facade_ok = facade_pad == FieldPad::Space
        && facade_dir == PadDirection::Right
        && facade_det.encoding == Encoding::Utf8
        && FacadeText::Encoding::detect(&sjis_bytes) == Encoding::ShiftJis;

    check(
        bom_ok && detect_ok && facade_ok,
        "Encoding::detect (BOM 4B優先・UTF/SJIS/EUC/JIS/ASCII/UTF-16/32・ファサード)",
    );
}

pub fn run() {
    test_metadata_and_unconnected();
    test_roundtrip_unicode_and_sbcs();
    test_strict_errors();
    test_lossy_and_replace();
    test_map_and_hook();
    test_shift_jis_all_bytes_roundtrip();
    test_euc_jp_and_iso2022_jp_all_jis0208();
    test_japanese_os_cross_check();
    test_japanese_symbol_variants_and_hooks();
    test_ebcdic_4way_and_shift_minimality();
    test_ebcdic_full_bmp_and_all_2byte_scan();
    test_ebcdic_errors_compat_hooks_and_os_check();
    test_fixed_record_and_padding();
    test_encoding_detect();
    test_streaming_reader_and_writer();
}

struct ChunkedReader<'a> {
    data: &'a [u8],
    step: usize,
}
impl Read for ChunkedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        let amt = buf.len().min(self.data.len()).min(self.step.max(1));
        if amt == 0 {
            return Ok(0);
        }
        buf[..amt].copy_from_slice(&self.data[..amt]);
        self.data = &self.data[amt..];
        Ok(amt)
    }
}

struct TinyWriter {
    out: Vec<u8>,
    step: usize,
}
impl Write for TinyWriter {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        let amt = buf.len().min(self.step.max(1));
        self.out.extend_from_slice(&buf[..amt]);
        Ok(amt)
    }
    fn flush(&mut self) -> IoResult<()> {
        Ok(())
    }
}

fn stream_roundtrip(enc: Encoding, txt: &str, step: usize, read_loop: bool) -> bool {
    let mut w = EncodingWriter::new(
        TinyWriter {
            out: Vec::new(),
            step: (step % 2) + 1,
        },
        enc,
    );
    for b in txt.as_bytes().chunks(step) {
        if w.write_all(b).is_err() {
            return false;
        }
    }
    let Ok(tw) = w.finish() else { return false };
    if tw.out != enc.encode_strict(txt).unwrap() {
        return false;
    }
    let mut r = EncodingReader::new(
        ChunkedReader {
            data: &tw.out,
            step,
        },
        enc,
    );
    let mut out = String::new();
    if read_loop {
        let (mut raw, mut buf) = (Vec::new(), [0u8; 5]);
        while let Ok(n) = r.read(&mut buf) {
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        return core::str::from_utf8(&raw).ok() == Some(txt);
    }
    r.read_to_string(&mut out).is_ok() && out == txt
}

fn test_streaming_reader_and_writer() {
    let cases: &[(Encoding, &str, bool)] = &[
        (Encoding::Utf8, "Hello😀日本語🎉テスト", false),
        (Encoding::Utf8Bom, "Hello😀日本語🎉テスト", false),
        (Encoding::Utf16Le, "Hello😀日本語🎉テスト", false),
        (Encoding::Utf16Be, "Hello😀日本語🎉テスト", false),
        (Encoding::Utf32Le, "Hello😀日本語🎉テスト", false),
        (Encoding::Utf32Be, "Hello😀日本語🎉テスト", false),
        (Encoding::ShiftJis, "ABC日本語ｱｲｳ①髙～XYZ", true),
        (Encoding::EucJp, "ABC日本語ｱｲｳ漢字テストXYZ", true),
        (Encoding::Iso2022Jp, "ABC日本語ｱｲｳ¥‾漢字XYZ", true),
        (Encoding::Cp930, "ABCabc123ｱｲｳ日本語漢字XYZ", true),
        (Encoding::Cp939, "ABCabc123ｱｲｳ日本語漢字XYZ", true),
    ];
    let rt_ok = cases.iter().all(|&(enc, txt, lp)| {
        [1usize, 2, 3]
            .iter()
            .all(|&s| stream_roundtrip(enc, txt, s, lp))
    });
    let mut euc_0212 = String::new();
    let euc_0212_ok = EncodingReader::new(
        ChunkedReader {
            data: &[0x8F, 0xA2, 0xED],
            step: 1,
        },
        Encoding::EucJp,
    )
    .read_to_string(&mut euc_0212)
    .is_ok()
        && euc_0212 == "©";
    let (mut w_iso, mut w_cp) = (
        EncodingWriter::new(Vec::new(), Encoding::Iso2022Jp),
        EncodingWriter::new(Vec::new(), Encoding::Cp939),
    );
    let _ = (
        w_iso.write_str("あ"),
        w_iso.write_str("い"),
        w_iso.flush_shift_state(),
        w_cp.write_str("漢"),
        w_cp.write_str("字"),
    );
    let (iso_b, cp_b) = (w_iso.finish().unwrap(), w_cp.finish().unwrap());
    let empty_bom = EncodingWriter::new(Vec::new(), Encoding::Utf8Bom)
        .finish()
        .unwrap();
    let (mut w_bad, mut w_bad_l, mut w_bad_u) = (
        EncodingWriter::new(Vec::new(), Encoding::Utf8),
        EncodingWriter::new_lossy(Vec::new(), Encoding::ShiftJis),
        EncodingWriter::new_lossy(Vec::new(), Encoding::Utf8),
    );
    let _ = (
        w_bad.write_all(&[b'A', 0xE3, 0x81]),
        w_bad_l.write_all(&[b'A', 0xE3, 0x81]),
        w_bad_u.write_all(&[b'A', 0xE3, 0x81]),
    );
    let eof_ok = [
        (Encoding::Cp939, &[0x0E, 0x40, 0x40][..], "\u{3000}\u{FFFD}"),
        (Encoding::Iso2022Jp, b"A\x1B$", "A\u{FFFD}"),
        (Encoding::Utf16Le, &[0x3D, 0xD8], "\u{FFFD}"),
    ]
    .iter()
    .all(|&(e, r, exp)| {
        let mut s = String::new();
        EncodingReader::new(ChunkedReader { data: r, step: 1 }, e)
            .read_to_string(&mut String::new())
            .err()
            .map(|x| x.kind())
            == Some(IoErrorKind::InvalidData)
            && EncodingReader::new_lossy(ChunkedReader { data: r, step: 1 }, e)
                .read_to_string(&mut s)
                .is_ok()
            && s == exp
    });
    let mut fac_s = String::new();
    let fac_buf = FacadeText::EncodingWriter::new(Vec::new(), Encoding::Utf8)
        .finish()
        .unwrap();
    let _ = FacadeText::EncodingReader::new(
        ChunkedReader {
            data: b"OK",
            step: 1,
        },
        Encoding::Utf8,
    )
    .read_to_string(&mut fac_s);
    check(
        rt_ok
            && euc_0212_ok
            && iso_b == Encoding::Iso2022Jp.encode_strict("あい").unwrap()
            && cp_b == Encoding::Cp939.encode_strict("漢字").unwrap()
            && empty_bom == b"\xEF\xBB\xBF"
            && w_bad.finish().err().map(|e| e.kind()) == Some(IoErrorKind::InvalidUtf8)
            && w_bad_l.finish().as_deref() == Ok(b"A?".as_slice())
            && w_bad_u.finish().as_deref() == Ok("A\u{FFFD}".as_bytes())
            && eof_ok
            && fac_buf.is_empty()
            && fac_s == "OK",
        "EncodingReader / EncodingWriter (1〜3B細切れI/O・サロゲート/シフト跨ぎ・finish)",
    );
}
