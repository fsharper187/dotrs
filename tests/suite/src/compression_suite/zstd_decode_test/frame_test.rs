use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::Compression::{
    CompressionErrorKind, ZstdDecoder, ZstdDecoderOptions, zstd_decompress,
};
use dotrs::System::IO::Hashing::XxHash64;
use dotrs_compression::__internal::{
    BackwardBitWriter, FseEncodeTable, LL_DEFAULT_DIST, ML_DEFAULT_DIST, OF_DEFAULT_DIST,
    ZSTD_HUFF_MAX_BITS, ZstdHuffEncoder, encode_ll_code, encode_ml_code, encode_of_code,
};

fn push_zstd_frame(
    out: &mut Vec<u8>,
    fcs: Option<u8>,
    single_seg: bool,
    win_desc: u8,
    checksum: bool,
    blocks: &[(bool, u8, u32, &[u8])],
    plain_for_checksum: &[u8],
) {
    out.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
    let fcs_flag = if fcs.is_some() && !single_seg {
        2u8
    } else {
        0u8
    };
    out.push((fcs_flag << 6) | (u8::from(single_seg) * 0x20) | (u8::from(checksum) * 0x04));
    if !single_seg {
        out.push(win_desc);
    }
    if let Some(v) = fcs {
        if single_seg {
            out.push(v);
        } else {
            out.extend_from_slice(&u32::from(v).to_le_bytes());
        }
    }
    for &(last, btype, bsize, payload) in blocks {
        let raw = (bsize << 3) | (u32::from(btype) << 1) | u32::from(last);
        let [b0, b1, b2, _] = raw.to_le_bytes();
        out.extend_from_slice(&[b0, b1, b2]);
        out.extend_from_slice(payload);
    }
    if checksum {
        let mut h = XxHash64::with_seed(0);
        h.update(plain_for_checksum);
        out.extend_from_slice(&(h.current_hash_u64() as u32).to_le_bytes());
    }
}

fn encode_predefined_sequences(seqs: &[(u32, u32, u32)], repeat_mode: bool) -> Vec<u8> {
    let mut out = vec![seqs.len() as u8];
    let (Ok(ll_enc), Ok(of_enc), Ok(ml_enc), Some(&(last_ll, last_of, last_ml))) = (
        FseEncodeTable::from_normalized(&LL_DEFAULT_DIST, 6),
        FseEncodeTable::from_normalized(&OF_DEFAULT_DIST, 5),
        FseEncodeTable::from_normalized(&ML_DEFAULT_DIST, 6),
        seqs.last(),
    ) else {
        return out;
    };
    out.push(if repeat_mode { 0xFC } else { 0x00 });
    let ((llc, lle, llb), (ofc, ofe, ofb), (mlc, mle, mlb)) = (
        encode_ll_code(last_ll),
        encode_of_code(last_of),
        encode_ml_code(last_ml),
    );
    let (mut ll_s, mut of_s, mut ml_s) = (
        ll_enc.init_state_for_first(llc),
        of_enc.init_state_for_first(ofc),
        ml_enc.init_state_for_first(mlc),
    );
    let mut bw = BackwardBitWriter::with_capacity(64);
    bw.write_bits(lle, llb);
    bw.write_bits(mle, mlb);
    bw.write_bits(ofe, ofb);
    for &(ll, of, ml) in seqs.iter().rev().skip(1) {
        let ((llc, lle, llb), (ofc, ofe, ofb), (mlc, mle, mlb)) =
            (encode_ll_code(ll), encode_of_code(of), encode_ml_code(ml));
        let _ = of_enc.encode_symbol(&mut of_s, ofc, &mut bw);
        let _ = ml_enc.encode_symbol(&mut ml_s, mlc, &mut bw);
        let _ = ll_enc.encode_symbol(&mut ll_s, llc, &mut bw);
        bw.write_bits(lle, llb);
        bw.write_bits(mle, mlb);
        bw.write_bits(ofe, ofb);
    }
    ml_enc.flush_state(ml_s, &mut bw);
    of_enc.flush_state(of_s, &mut bw);
    ll_enc.flush_state(ll_s, &mut bw);
    out.extend_from_slice(&bw.finish());
    out
}

fn build_huff_literals_section(
    enc: &ZstdHuffEncoder,
    literals: &[u8],
    treeless: bool,
    four_streams: bool,
) -> Vec<u8> {
    let mut comp = Vec::new();
    if !treeless {
        let _ = enc.serialize_header(&mut comp);
    }
    let s = if four_streams {
        enc.encode_4streams(literals)
    } else {
        enc.encode_1stream(literals)
    };
    if let Ok(bytes) = s {
        comp.extend_from_slice(&bytes);
    }
    let hdr = if treeless { 3u32 } else { 2u32 }
        | ((if four_streams { 1u32 } else { 0u32 }) << 2)
        | ((literals.len() as u32) << 4)
        | ((comp.len() as u32) << 14);
    let [b0, b1, b2, _] = hdr.to_le_bytes();
    let mut out = vec![b0, b1, b2];
    out.extend_from_slice(&comp);
    out
}

fn test_zstd_frame_blocks_and_multiframe() {
    let (mut empty_no_chk, mut empty_chk) = (Vec::new(), Vec::new());
    push_zstd_frame(
        &mut empty_no_chk,
        Some(0),
        true,
        0,
        false,
        &[(true, 0, 0, &[])],
        &[],
    );
    push_zstd_frame(
        &mut empty_chk,
        Some(0),
        true,
        0,
        true,
        &[(true, 0, 0, &[])],
        &[],
    );
    let empty_ok = zstd_decompress(&empty_no_chk) == Ok(Vec::new())
        && zstd_decompress(&empty_chk) == Ok(Vec::new());

    let mut expected_raw_rle = b"HelloZstd".to_vec();
    expected_raw_rle.extend_from_slice(&[b'X'; 40]);
    let mut raw_rle_frame = Vec::new();
    push_zstd_frame(
        &mut raw_rle_frame,
        Some(expected_raw_rle.len() as u8),
        false,
        0,
        true,
        &[(false, 0, 9, b"HelloZstd"), (true, 1, 40, &[b'X'])],
        &expected_raw_rle,
    );

    let (lits1, lits2) = (b"ABCDABCD", b"EFGH_EFGH_EFGH");
    let mut counts = [0u32; 256];
    for &b in lits1.iter().chain(lits2.iter()) {
        if let Some(s) = counts.get_mut(usize::from(b)) {
            *s = s.saturating_add(1);
        }
    }
    let Ok(h_enc) = ZstdHuffEncoder::from_counts(&counts, ZSTD_HUFF_MAX_BITS) else {
        crate::assert_true(false, "Zstd フレーム復号テスト用 Huffman 構築");
        return;
    };
    let mut blk1 = build_huff_literals_section(&h_enc, lits1, false, false);
    blk1.extend_from_slice(&encode_predefined_sequences(&[(8, 7, 4)], false));
    let mut blk2 = build_huff_literals_section(&h_enc, lits2, true, true);
    blk2.extend_from_slice(&encode_predefined_sequences(&[(14, 4, 4)], true));

    let mut expected_comp = b"ABCDABCDABCD".to_vec();
    expected_comp.extend_from_slice(lits2);
    expected_comp.extend_from_slice(b"HHHH");
    let mut comp_frame = Vec::new();
    push_zstd_frame(
        &mut comp_frame,
        Some(expected_comp.len() as u8),
        false,
        0,
        true,
        &[
            (false, 2, blk1.len() as u32, &blk1),
            (true, 2, blk2.len() as u32, &blk2),
        ],
        &expected_comp,
    );

    let mut combined = Vec::new();
    combined.extend_from_slice(&0x184D_2A55u32.to_le_bytes());
    combined.extend_from_slice(&5u32.to_le_bytes());
    combined.extend_from_slice(b"SKIP!");
    combined.extend_from_slice(&raw_rle_frame);
    combined.extend_from_slice(&comp_frame);

    let mut expected_all = expected_raw_rle;
    expected_all.extend_from_slice(&expected_comp);
    let bulk_ok = zstd_decompress(&combined).as_ref() == Ok(&expected_all);

    let (mut dec, mut streamed_out, mut stream_ok) = (ZstdDecoder::new(), Vec::new(), true);
    for byte in &combined {
        if !matches!(
            dec.decode_step(core::slice::from_ref(byte), &mut streamed_out, false),
            Ok((1, false))
        ) {
            stream_ok = false;
        }
    }
    let end_ok = matches!(dec.decode_step(&[], &mut streamed_out, true), Ok((0, true)));
    crate::assert_true(
        empty_ok
            && bulk_ok
            && stream_ok
            && end_ok
            && streamed_out == expected_all
            && dec.frame_count() == 3,
        "Zstd 空フレーム・Raw/RLE・1/4ストリーム/Treeless/Repeat・Skippable連結・1B分割復号",
    );
}

fn test_zstd_ll0_repeated_offset_rules() {
    let mut blk = vec![(10u8 << 3)];
    blk.extend_from_slice(b"0123456789");
    blk.extend_from_slice(&encode_predefined_sequences(
        &[(10, 11, 3), (0, 2, 3), (0, 1, 3), (0, 3, 3)],
        false,
    ));

    let mut frame = Vec::new();
    push_zstd_frame(
        &mut frame,
        None,
        false,
        0,
        false,
        &[(true, 2, blk.len() as u32, &blk)],
        &[],
    );
    let ok_seq = zstd_decompress(&frame).as_ref() == Ok(&b"0123456789234923892492".to_vec());

    let mut bad_blk = vec![(4u8 << 3)];
    bad_blk.extend_from_slice(b"ABCD");
    bad_blk.extend_from_slice(&encode_predefined_sequences(&[(4, 4, 3), (0, 3, 3)], false));
    let mut bad_frame = Vec::new();
    push_zstd_frame(
        &mut bad_frame,
        None,
        false,
        0,
        false,
        &[(true, 2, bad_blk.len() as u32, &bad_blk)],
        &[],
    );
    let reject_ok = matches!(zstd_decompress(&bad_frame), Err(ref e) if e.kind() == CompressionErrorKind::CorruptData);

    crate::assert_true(
        ok_seq && reject_ok,
        "Zstd ll == 0 特殊 Repeated_Offset 遷移規則および 0 オフセット化拒否",
    );
}

fn test_zstd_decoder_security_and_errors() {
    let mut big_win_frame = Vec::new();
    push_zstd_frame(
        &mut big_win_frame,
        None,
        false,
        20 << 3,
        false,
        &[(true, 0, 0, &[])],
        &[],
    );
    let mut limited_dec =
        ZstdDecoder::with_options(ZstdDecoderOptions::new().with_max_window_size(1024 * 1024));
    let win_ok = matches!(
        limited_dec.decode_step(&big_win_frame, &mut Vec::new(), true),
        Err(ref e) if e.kind() == CompressionErrorKind::WindowLimitExceeded
    );

    let mut chk_frame = Vec::new();
    push_zstd_frame(
        &mut chk_frame,
        Some(4),
        true,
        0,
        true,
        &[(true, 0, 4, b"TEST")],
        b"TEST",
    );
    if let Some(last) = chk_frame.last_mut() {
        *last ^= 1;
    }
    let chk_ok = matches!(zstd_decompress(&chk_frame), Err(ref e) if e.kind() == CompressionErrorKind::ChecksumMismatch);
    let empty_eof_ok = matches!(zstd_decompress(&[]), Err(ref e) if e.kind() == CompressionErrorKind::UnexpectedEof);
    let bad_magic_ok = matches!(zstd_decompress(&[0, 1, 2, 3]), Err(ref e) if e.kind() == CompressionErrorKind::CorruptData);
    let reserved_ok = matches!(zstd_decompress(&[0x28, 0xB5, 0x2F, 0xFD, 0x08, 0x00]), Err(ref e) if e.kind() == CompressionErrorKind::CorruptData);
    let dict_ok = matches!(zstd_decompress(&[0x28, 0xB5, 0x2F, 0xFD, 0x01, 0x00, 0x2A]), Err(ref e) if e.kind() == CompressionErrorKind::DictionaryMismatch);

    let mut quota_frame = Vec::new();
    push_zstd_frame(
        &mut quota_frame,
        Some(8),
        true,
        0,
        false,
        &[(true, 1, 8, &[b'Q'])],
        &[],
    );
    let mut quota_dec =
        ZstdDecoder::with_options(ZstdDecoderOptions::new().with_max_output_size(Some(4)));
    let quota_ok = matches!(
        quota_dec.decode_step(&quota_frame, &mut Vec::new(), true),
        Err(ref e) if e.kind() == CompressionErrorKind::QuotaExceeded
    );

    crate::assert_true(
        win_ok && chk_ok && empty_eof_ok && bad_magic_ok && reserved_ok && dict_ok && quota_ok,
        "Zstd WindowLimitExceeded・ChecksumMismatch・QuotaExceeded・不正ヘッダ各種拒否",
    );
}

pub(super) fn run() {
    test_zstd_frame_blocks_and_multiframe();
    test_zstd_ll0_repeated_offset_rules();
    test_zstd_decoder_security_and_errors();
}
