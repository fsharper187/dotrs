use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Text as FacadeText;
use dotrs_core::System::Console;
use dotrs_core::System::IO::{IoError, IoErrorKind};
use dotrs_core::System::Text::{
    DecodeMap, EncodeMap, Encoding, EncodingErrorKind, EncodingOptions,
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
    let mut all_have_name_and_cp = true;
    for enc in all {
        if enc.name().is_empty() || enc.code_page().is_none() {
            all_have_name_and_cp = false;
        }
    }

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

    let unconnected_ok = [
        Encoding::ShiftJis,
        Encoding::EucJp,
        Encoding::Iso2022Jp,
        Encoding::Cp930,
        Encoding::Cp939,
    ]
    .iter()
    .all(|&enc| {
        matches!(
            enc.decode(b"A"),
            Err(ref e) if e.kind() == EncodingErrorKind::InvalidConfiguration && e.encoding() == enc
        ) && matches!(
            enc.encode("A"),
            Err(ref e) if e.kind() == EncodingErrorKind::InvalidConfiguration && e.encoding() == enc
        )
    });

    check(
        all_have_name_and_cp && names_ok && cp_ok && bom_ok && flags_ok && unconnected_ok,
        "Encoding 全13種メタデータ・コードページ・BOM・未接続エラー",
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
    let mut rt_ok = true;
    for enc in unicode_encs {
        let encoded = match enc.encode(sample) {
            Ok(b) => b,
            Err(_) => {
                rt_ok = false;
                break;
            }
        };
        let decoded = match enc.decode(&encoded) {
            Ok(s) => s,
            Err(_) => {
                rt_ok = false;
                break;
            }
        };
        if decoded != sample {
            rt_ok = false;
        }
    }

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
    // BOM 除去後の正確なバイトオフセット (3 + 2 = 5)
    let bad_utf8 = [0xEF, 0xBB, 0xBF, b'A', b'B', 0xFF, b'C'];
    let utf8_err = Encoding::Utf8Bom.decode_strict(&bad_utf8).unwrap_err();
    let io_utf8: IoError = utf8_err.clone().into();

    // 途切れ UTF-8 (UnexpectedEof)
    let trunc_utf8 = [b'A', 0xE3, 0x81];
    let trunc_err = Encoding::Utf8.decode_strict(&trunc_utf8).unwrap_err();

    // UTF-16LE 孤立上位サロゲート・孤立下位サロゲート・奇数バイト端数
    let lone_hi = [0x41, 0x00, 0x00, 0xD8, 0x42, 0x00];
    let lone_hi_err = Encoding::Utf16Le.decode_strict(&lone_hi).unwrap_err();
    let lone_lo = [0x00, 0xDC];
    let lone_lo_err = Encoding::Utf16Le.decode_strict(&lone_lo).unwrap_err();
    let odd_16 = [0x41, 0x00, 0x42];
    let odd_16_err = Encoding::Utf16Le.decode_strict(&odd_16).unwrap_err();

    // UTF-32BE 範囲外 (0x110000) / サロゲート / 3バイト端数
    let bad_32 = [0x00, 0x11, 0x00, 0x00];
    let bad_32_err = Encoding::Utf32Be.decode_strict(&bad_32).unwrap_err();
    let trunc_32 = [0x00, 0x00, 0x00];
    let trunc_32_err = Encoding::Utf32Be.decode_strict(&trunc_32).unwrap_err();

    // Ascii / Latin1 UnmappableChar & IoError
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
            && matches!(
                ascii_rep_err,
                Err(ref e) if e.kind() == EncodingErrorKind::UnmappableChar('□')
            ),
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
                let esc = format!("\\u{{{:X}}}", info.ch as u32);
                sink.write_replacement_str(&esc)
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

pub fn run() {
    test_metadata_and_unconnected();
    test_roundtrip_unicode_and_sbcs();
    test_strict_errors();
    test_lossy_and_replace();
    test_map_and_hook();
}
