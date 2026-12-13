use alloc::string::String;
use alloc::vec::Vec;
use dotrs::System::Text as FacadeText;
use dotrs_core::System::Diagnostics::{ProcessStartInfo, Stdio};
use dotrs_core::System::Environment;
use dotrs_core::System::IO::{IoErrorKind, IoResult, Read, Write};
use dotrs_core::System::Text::{
    DetectedEncoding, Encoding, EncodingErrorKind, EncodingOptions, EncodingReader, EncodingWriter,
    FieldPad, GlyphStyle, PadDirection,
};

use super::encoding_test::check;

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

pub(super) fn run() {
    test_ebcdic_4way_and_shift_minimality();
    test_ebcdic_full_bmp_and_all_2byte_scan();
    test_ebcdic_errors_compat_hooks_and_os_check();
    test_fixed_record_and_padding();
    test_encoding_detect();
    test_streaming_reader_and_writer();
}
