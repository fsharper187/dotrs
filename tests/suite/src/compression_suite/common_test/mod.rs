use alloc::vec::Vec;
use dotrs::System::IO::Compression::{
    CompressionError, CompressionErrorKind, CompressionResult, FlushMode,
};
use dotrs::System::IO::{Cursor, IoErrorKind, Read};
use dotrs_compression::__internal::{
    BackwardBitReader, BackwardBitWriter, BitReader, BitWriter, DecodeDriver, EncodeDriver,
    RingWindow, SansIoDecoder, SansIoEncoder,
};

mod archive_test;

fn test_forward_bitstream() {
    let items: [(u32, u8); 10] = [
        (0, 0),
        (1, 1),
        (0b101, 3),
        (0b110_0101, 7),
        (0xA5, 8),
        (0x1AB, 9),
        (0xBEEF, 16),
        (0x0155_AA55, 25),
        (0b11, 2),
        (0x0F_FFFF, 20),
    ];

    let mut writer = BitWriter::with_capacity(16);
    for &(val, bits) in items.iter() {
        writer.write_bits(val, bits);
    }
    let expected_bit_len: usize = items.iter().map(|&(_, b)| usize::from(b)).sum();
    let bit_len_ok = writer.bit_len() == expected_bit_len;

    writer.write_bits_u64(0x00AB_CDEF_1234_5678, 40);
    let partial_bytes = writer.take_bytes();
    let take_ok = !partial_bytes.is_empty();

    let mut writer2 = BitWriter::with_capacity(16);
    for &(val, bits) in items.iter() {
        writer2.write_bits(val, bits);
    }
    writer2.write_bits_u64(0x00AB_CDEF_1234_5678, 40);
    writer2.write_aligned_bytes(&[0x34, 0x12, 0xDE, 0xAD]);
    let encoded = writer2.finish();

    let mut reader = BitReader::new(&encoded);
    let mut roundtrip_ok = true;
    for &(expected_val, bits) in items.iter() {
        if bits == 0 {
            if reader.read_bits(0) != Ok(0) {
                roundtrip_ok = false;
            }
            continue;
        }
        match reader.peek_bits(bits) {
            Ok(peeked) if peeked == expected_val => {}
            _ => roundtrip_ok = false,
        }
        if reader.drop_bits(bits).is_err() {
            roundtrip_ok = false;
        }
    }

    let u64_lo = reader.read_bits(20);
    let u64_hi = reader.read_bits(20);
    let u64_ok = match (u64_lo, u64_hi) {
        (Ok(lo), Ok(hi)) => {
            let reconstructed = u64::from(lo) | (u64::from(hi) << 20);
            reconstructed == (0x00AB_CDEF_1234_5678 & ((1u64 << 40) - 1))
        }
        _ => false,
    };

    let aligned_u16 = reader.read_aligned_u16_le();
    let u16_ok = aligned_u16 == Ok(0x1234);
    let consumed_before_rest = reader.bytes_consumed();
    let rest_slice = reader.remaining_aligned_slice();
    let rest_ok = rest_slice == [0xDE, 0xAD] && consumed_before_rest + 2 == encoded.len();

    let mut short_reader = BitReader::new(&[0b0000_0101]);
    let avail_ok = short_reader.available_bits() == 8;
    let first_3 = short_reader.read_bits(3);
    let consumed_1 = short_reader.bytes_consumed();
    short_reader.align_to_byte();
    let consumed_after_align = short_reader.bytes_consumed();
    let eof_err = short_reader.read_bits(1);
    let invalid_err = short_reader.read_bits(33);

    let err_ok = first_3 == Ok(0b101)
        && consumed_1 == 1
        && consumed_after_align == 1
        && matches!(eof_err, Err(ref e) if e.kind() == CompressionErrorKind::UnexpectedEof)
        && matches!(invalid_err, Err(ref e) if e.kind() == CompressionErrorKind::InvalidParameter);

    crate::assert_true(
        bit_len_ok && take_ok && roundtrip_ok && u64_ok && u16_ok && rest_ok && avail_ok && err_ok,
        "前方 BitReader / BitWriter 任意ビット幅往復・align_to_byte・bytes_consumed・境界エラー検証",
    );
}

fn verify_backward_roundtrip(pairs: &[(u32, u8)]) -> bool {
    let mut writer = BackwardBitWriter::with_capacity(16);
    for &(val, n) in pairs.iter() {
        writer.write_bits(val, n);
    }
    let bytes = writer.finish();
    let Ok(mut reader) = BackwardBitReader::create(&bytes) else {
        return false;
    };
    for &(expected, n) in pairs.iter().rev() {
        let masked = if n == 0 {
            0
        } else {
            expected & ((1u32 << n) - 1)
        };
        match reader.read_bits(n) {
            Ok(got) if got == masked => {}
            _ => return false,
        }
    }
    reader.is_exhausted_clean()
}

fn test_backward_bitstream() {
    let empty_err = BackwardBitReader::create(&[]);
    let zero_err1 = BackwardBitReader::create(&[0x00]);
    let zero_err2 = BackwardBitReader::create(&[0x12, 0x34, 0x00]);
    let reject_ok = matches!(empty_err, Err(ref e) if e.kind() == CompressionErrorKind::CorruptData)
        && matches!(zero_err1, Err(ref e) if e.kind() == CompressionErrorKind::CorruptData)
        && matches!(zero_err2, Err(ref e) if e.kind() == CompressionErrorKind::CorruptData);

    let empty_writer = BackwardBitWriter::with_capacity(4).finish();
    let empty_clean = match BackwardBitReader::create(&empty_writer) {
        Ok(r) => empty_writer == [0x01] && r.is_exhausted_clean(),
        Err(_) => false,
    };

    // 合計 8 bit（ちょうどバイト境界：終端バイト 0x01）
    let lifo_8 = verify_backward_roundtrip(&[(0b101, 3), (0b11010, 5)]);
    // 合計 16 bit（ちょうどバイト境界）
    let bound_16 = verify_backward_roundtrip(&[(0b1, 1), (0b101101, 6), (0b1111_0001_1, 9)]);
    // 合計 24 bit（ちょうどバイト境界）
    let bound_24 = verify_backward_roundtrip(&[(0x5A, 8), (0xC3, 8), (0x7E, 8)]);
    // 合計 7 bit（最終バイト 1 バイトのみで最上位 1 ビットパディング）
    let pad_7 = verify_backward_roundtrip(&[(0b10, 2), (0b10110, 5)]);
    // 1, 3, 7, 16, 25 bit 混合 + 0 bit 読み取り
    let mixed_ok = verify_backward_roundtrip(&[
        (0, 0),
        (1, 1),
        (0b110, 3),
        (0b101_0101, 7),
        (0xDEAD, 16),
        (0x01AB_CDEF, 25),
        (0b010, 3),
        (0x123_4567 & ((1 << 25) - 1), 25),
    ]);

    // 末尾センチネル位置 0..=7 の各パターンを直接検証
    let mut sentinel_ok = true;
    for top in 0u8..8 {
        let sentinel = 1u8 << top;
        let payload = if top == 0 { 0 } else { (1u8 << top) - 1 };
        let byte = sentinel | payload;
        match BackwardBitReader::create(&[byte]) {
            Ok(mut r) => {
                if r.read_bits(top) != Ok(u32::from(payload)) || !r.is_exhausted_clean() {
                    sentinel_ok = false;
                }
            }
            Err(_) => sentinel_ok = false,
        }
    }

    // read_bits_fast + reload + invalid parameter + overflow 検査
    let mut w_fast = BackwardBitWriter::with_capacity(8);
    w_fast.write_bits(0x12_3456, 21);
    w_fast.write_bits(0x789A, 15);
    let fast_bytes = w_fast.finish();
    let fast_ok = match BackwardBitReader::create(&fast_bytes) {
        Ok(mut r) => {
            r.reload();
            let a = r.read_bits_fast(15);
            let b = r.read_bits_fast(21);
            let zero = r.read_bits(0);
            let too_wide = r.read_bits(26);
            let clean_before_over = r.is_exhausted_clean();
            let over_1 = r.read_bits(1);
            let dirty_after_over = !r.is_exhausted_clean();
            let over_err1 = r.read_bits(25);
            let over_err2 = r.read_bits(25);
            let over_err3 = r.read_bits(25);
            a == Ok(0x789A)
                && b == Ok(0x12_3456)
                && zero == Ok(0)
                && matches!(too_wide, Err(ref e) if e.kind() == CompressionErrorKind::InvalidParameter)
                && clean_before_over
                && over_1 == Ok(0)
                && dirty_after_over
                && over_err1.is_ok()
                && over_err2.is_ok()
                && matches!(over_err3, Err(ref e) if e.kind() == CompressionErrorKind::UnexpectedEof)
        }
        Err(_) => false,
    };

    crate::assert_true(
        reject_ok
            && empty_clean
            && lifo_8
            && bound_16
            && bound_24
            && pad_7
            && mixed_ok
            && sentinel_ok
            && fast_ok,
        "逆方向 BackwardBitReader / BackwardBitWriter 往復・RFC 8878 終端パディング・異常系検証",
    );
}

fn test_ring_window() {
    let invalid_log = RingWindow::create(31, 64);
    let invalid_log_ok =
        matches!(invalid_log, Err(ref e) if e.kind() == CompressionErrorKind::InvalidParameter);

    let Ok(mut win) = RingWindow::create(8, 16) else {
        crate::assert_true(false, "RingWindow::create(8, 16) 構築");
        return;
    };

    let zero_dist = win.copy_match(0, 1, &mut Vec::new());
    let over_dist = win.copy_match(1, 1, &mut Vec::new());
    let empty_err_ok = matches!(zero_dist, Err(ref e) if e.kind() == CompressionErrorKind::CorruptData)
        && matches!(over_dist, Err(ref e) if e.kind() == CompressionErrorKind::CorruptData);

    // distance == 1 RLE コピー
    win.push_literal(b'A');
    let mut out = Vec::new();
    out.push(b'A');
    let rle_res = win.copy_match(1, 19, &mut out);
    let rle_ok = rle_res.is_ok() && out.len() == 20 && out.iter().all(|&b| b == b'A');

    // オーバーラップコピー (length > distance)
    win.push_slice(b"XYZ");
    out.extend_from_slice(b"XYZ");
    let overlap_res = win.copy_match(3, 11, &mut out);
    let overlap_ok = overlap_res.is_ok() && out.get(20..) == Some(b"XYZXYZXYZXYZXY".as_slice());

    // ラップアラウンド境界跨ぎテスト（256 バイト窓を超過させる）
    let mut filler = Vec::new();
    for i in 0..240usize {
        filler.push((i % 251) as u8);
    }
    win.push_slice(&filler);
    out.extend_from_slice(&filler);
    let dist = 120usize;
    let len = 80usize;
    let expected_start = out.len().saturating_sub(dist);
    let mut expected_wrap = Vec::new();
    if let Some(slice) = out.get(expected_start..expected_start + len) {
        expected_wrap.extend_from_slice(slice);
    }
    let wrap_before = out.len();
    let wrap_res = win.copy_match(dist, len, &mut out);
    let wrap_ok = wrap_res.is_ok()
        && win.max_distance() == 256
        && out.get(wrap_before..) == Some(expected_wrap.as_slice());
    let exceed_after_wrap = win.copy_match(257, 1, &mut out);
    let exceed_ok =
        matches!(exceed_after_wrap, Err(ref e) if e.kind() == CompressionErrorKind::CorruptData);

    // 辞書プレフィックス跨ぎ + オーバーラップ検証
    win.reset();
    win.set_prefix(b"0123456789ABCDEF");
    win.push_slice(b"gh");
    let mut dict_out = Vec::new();
    dict_out.extend_from_slice(b"gh");
    let dict_match = win.copy_match(6, 10, &mut dict_out);
    let dict_ok =
        dict_match.is_ok() && dict_out.as_slice() == b"ghCDEFghCDEF" && win.total_written() == 12;

    let dict_over = win.copy_match(100, 1, &mut dict_out);
    let dict_over_ok =
        matches!(dict_over, Err(ref e) if e.kind() == CompressionErrorKind::CorruptData);

    crate::assert_true(
        invalid_log_ok
            && empty_err_ok
            && rle_ok
            && overlap_ok
            && wrap_ok
            && exceed_ok
            && dict_ok
            && dict_over_ok,
        "RingWindow 遅延拡張・RLE・オーバーラップ・ラップアラウンド・辞書プレフィックス跨ぎ検証",
    );
}

struct XorFrameCodec {
    header_done: bool,
    finished: bool,
}

impl XorFrameCodec {
    fn new() -> Self {
        Self {
            header_done: false,
            finished: false,
        }
    }
}

impl SansIoEncoder for XorFrameCodec {
    fn encode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        flush: FlushMode,
    ) -> CompressionResult<(usize, bool)> {
        if self.finished {
            return Ok((0, true));
        }
        if !self.header_done {
            output.push(0xA5);
            self.header_done = true;
        }
        for &b in input {
            output.push(b ^ 0x55);
        }
        if flush == FlushMode::Finish {
            output.push(0xFF);
            self.finished = true;
            return Ok((input.len(), true));
        }
        Ok((input.len(), false))
    }
}

impl SansIoDecoder for XorFrameCodec {
    fn decode_chunk(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        eof: bool,
    ) -> CompressionResult<(usize, bool)> {
        if self.finished {
            return Ok((0, true));
        }
        let mut pos = 0usize;
        if !self.header_done {
            let Some(&magic) = input.get(pos) else {
                if eof {
                    return Err(CompressionError::new(
                        CompressionErrorKind::UnexpectedEof,
                        "ヘッダ前に終端へ到達しました",
                    ));
                }
                return Ok((0, false));
            };
            if magic != 0xA5 {
                return Err(CompressionError::new(
                    CompressionErrorKind::CorruptData,
                    "ダミーコーデックのマジックバイトが不正です",
                ));
            }
            pos = 1;
            self.header_done = true;
        }

        while let Some(&b) = input.get(pos) {
            pos = pos.saturating_add(1);
            if b == 0xFF {
                self.finished = true;
                return Ok((pos, true));
            }
            output.push(b ^ 0x55);
        }

        Ok((pos, false))
    }
}

struct StallingDecoder;

impl SansIoDecoder for StallingDecoder {
    fn decode_chunk(
        &mut self,
        _input: &[u8],
        _output: &mut Vec<u8>,
        _eof: bool,
    ) -> CompressionResult<(usize, bool)> {
        Ok((0, false))
    }
}

struct InfiniteZeroReader;

impl Read for InfiniteZeroReader {
    fn read(&mut self, buf: &mut [u8]) -> dotrs::System::IO::IoResult<usize> {
        buf.fill(0);
        Ok(buf.len())
    }
}

fn test_stream_drivers() {
    let mut payload = Vec::new();
    for i in 0..300usize {
        let byte = (i % 251) as u8;
        if byte == 0xAA {
            payload.push(0x42);
        } else {
            payload.push(byte);
        }
    }

    let mut enc_codec = XorFrameCodec::new();
    let mut enc_driver = EncodeDriver::new();
    let mut encoded_cursor = Cursor::new(Vec::new());

    let w1 = enc_driver.write_sync(
        &mut encoded_cursor,
        &mut enc_codec,
        payload.get(..100).unwrap_or(&[]),
    );
    let f1 = enc_driver.flush_sync(&mut encoded_cursor, &mut enc_codec, false);
    let w2 = enc_driver.write_sync(
        &mut encoded_cursor,
        &mut enc_codec,
        payload.get(100..).unwrap_or(&[]),
    );
    let f2 = enc_driver.flush_sync(&mut encoded_cursor, &mut enc_codec, true);
    let post_finish_write = enc_driver.write_sync(&mut encoded_cursor, &mut enc_codec, b"x");

    let encode_ok = w1 == Ok(100)
        && f1.is_ok()
        && w2 == Ok(200)
        && f2.is_ok()
        && enc_driver.is_finished()
        && matches!(post_finish_write, Err(ref e) if e.kind() == IoErrorKind::InvalidInput);

    let encoded_bytes = encoded_cursor.into_inner();
    let mut dec_codec = XorFrameCodec::new();
    let mut dec_driver = DecodeDriver::new();
    let mut dec_cursor = Cursor::new(encoded_bytes.clone());
    let mut decoded = Vec::new();
    let mut small_dst = [0u8; 7];
    let mut read_loop_ok = true;
    loop {
        match dec_driver.read_sync(&mut dec_cursor, &mut dec_codec, &mut small_dst) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(chunk) = small_dst.get(..n) {
                    decoded.extend_from_slice(chunk);
                }
            }
            Err(_) => {
                read_loop_ok = false;
                break;
            }
        }
    }
    let decode_sync_ok = read_loop_ok && decoded == payload && dec_driver.is_finished();

    // 非同期補助 API による段階駆動テスト
    let mut stage_codec = XorFrameCodec::new();
    let mut stage_driver = DecodeDriver::new();
    let mut staged_out = Vec::new();
    let mut src_pos = 0usize;
    let mut stage_ok = true;
    while !stage_driver.is_finished() {
        let free = stage_driver.pending_input_free_slice();
        let remain = encoded_bytes.len().saturating_sub(src_pos);
        let take = remain.min(13).min(free.len());
        if take > 0 {
            if let (Some(dst_s), Some(src_s)) = (
                free.get_mut(..take),
                encoded_bytes.get(src_pos..src_pos + take),
            ) {
                dst_s.copy_from_slice(src_s);
            }
            src_pos = src_pos.saturating_add(take);
            stage_driver.commit_input(take);
        } else {
            stage_driver.commit_input(0);
        }
        if stage_driver.step_codec(&mut stage_codec).is_err() {
            stage_ok = false;
            break;
        }
        let mut out_tmp = [0u8; 11];
        loop {
            let n = stage_driver.take_output(&mut out_tmp);
            if n == 0 {
                break;
            }
            if let Some(chunk) = out_tmp.get(..n) {
                staged_out.extend_from_slice(chunk);
            }
        }
    }
    let staged_match = stage_ok && staged_out == payload && !stage_driver.has_pending_output();

    // 途中 EOF 時の UnexpectedEof と無進捗 1 MiB 超過デッドロック防御テスト
    let truncated_len = encoded_bytes.len().saturating_sub(1);
    let truncated = encoded_bytes.get(..truncated_len).unwrap_or(&[]).to_vec();
    let mut trunc_cursor = Cursor::new(truncated);
    let mut trunc_codec = XorFrameCodec::new();
    let mut trunc_driver = DecodeDriver::new();
    let mut tmp = [0u8; 64];
    let mut trunc_err_kind = None;
    loop {
        match trunc_driver.read_sync(&mut trunc_cursor, &mut trunc_codec, &mut tmp) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                trunc_err_kind = Some(e.kind());
                break;
            }
        }
    }
    let trunc_ok = trunc_err_kind == Some(IoErrorKind::UnexpectedEof);

    let mut stall_reader = InfiniteZeroReader;
    let mut stall_codec = StallingDecoder;
    let mut stall_driver = DecodeDriver::new();
    let stall_res = stall_driver.read_sync(&mut stall_reader, &mut stall_codec, &mut tmp);
    let stall_ok = matches!(stall_res, Err(ref e) if e.kind() == IoErrorKind::InvalidData);

    crate::assert_true(
        encode_ok && decode_sync_ok && staged_match && trunc_ok && stall_ok,
        "DecodeDriver / EncodeDriver 同期駆動・段階駆動・EOF/デッドロック防御検証",
    );
}

pub fn run() {
    test_forward_bitstream();
    test_backward_bitstream();
    test_ring_window();
    test_stream_drivers();
    archive_test::run();
}
