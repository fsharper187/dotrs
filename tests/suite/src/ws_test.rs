use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use dotrs_core::System::IO::IoErrorKind;
use dotrs_core::System::{Console, Convert};
use dotrs_net::System::Net::WebSockets::{
    WebSocketCloseStatus, WebSocketCodec, WebSocketFrameOptions, WebSocketMessage, WebSocketOpcode,
    WebSocketRole, apply_mask, compute_websocket_accept, generate_websocket_key,
    verify_websocket_accept,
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

fn push_chunked_and_decode(codec: &mut WebSocketCodec, wire: &[u8]) -> Vec<WebSocketMessage> {
    let mut decoded = Vec::new();
    let mut pos = 0usize;
    let mut step = 1usize;
    while pos < wire.len() {
        let end = pos.saturating_add(step).min(wire.len());
        codec.push_bytes(&wire[pos..end]).unwrap();
        while let Some(msg) = codec.try_decode_message().unwrap() {
            decoded.push(msg);
        }
        pos = end;
        step = (step % 7) + 1;
    }
    decoded
}

fn make_raw_frame(
    fin: bool,
    rsv: u8,
    opcode_raw: u8,
    mask_key: Option<[u8; 4]>,
    len7: u8,
    ext_len: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::new();
    let b0 = (if fin { 0x80 } else { 0x00 }) | ((rsv & 0x07) << 4) | (opcode_raw & 0x0F);
    let b1 = (if mask_key.is_some() { 0x80 } else { 0x00 }) | (len7 & 0x7F);
    frame.push(b0);
    frame.push(b1);
    frame.extend_from_slice(ext_len);
    if let Some(key) = mask_key {
        frame.extend_from_slice(&key);
    }
    let start = frame.len();
    frame.extend_from_slice(payload);
    if let Some(key) = mask_key {
        apply_mask(&mut frame[start..], key);
    }
    frame
}

fn test_handshake_keys() {
    let rfc_accept = compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ==");
    let trimmed_accept = compute_websocket_accept("  dGhlIHNhbXBsZSBub25jZQ== \t");
    let facade_accept =
        dotrs::System::Net::WebSockets::compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ==");

    let key1 = generate_websocket_key().unwrap();
    let key2 = generate_websocket_key().unwrap();
    let raw1 = Convert::from_base64(&key1).unwrap();
    let raw2 = Convert::from_base64(&key2).unwrap();

    let accept1 = compute_websocket_accept(&key1);
    let mut tampered = accept1.clone().into_bytes();
    if let Some(first) = tampered.first_mut() {
        *first = if *first == b'A' { b'B' } else { b'A' };
    }
    let tampered_str = String::from_utf8(tampered).unwrap();

    check(
        rfc_accept == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
            && trimmed_accept == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
            && facade_accept == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
            && key1.len() == 24
            && key1.ends_with("==")
            && raw1.len() == 16
            && raw2.len() == 16
            && key1 != key2
            && verify_websocket_accept(&key1, &accept1)
            && verify_websocket_accept(&key1, &alloc::format!(" {accept1} "))
            && !verify_websocket_accept(&key1, &tampered_str)
            && !verify_websocket_accept(&key1, "short"),
        "System::Net::WebSockets ハンドシェイク鍵計算 (RFC 6455 §1.3)・CSPRNG生成・定数時間検証",
    );
}

fn test_bidirectional_frames_and_chunked_decode() {
    let client_codec = WebSocketCodec::new(WebSocketRole::Client);
    let server_codec = WebSocketCodec::new(WebSocketRole::Server);

    let bin_125: Vec<u8> = (0..125u8).collect();
    let bin_126: Vec<u8> = (0..126usize).map(|i| (i & 0xFF) as u8).collect();
    let text_300: String = "日本語フレーム検証".repeat(12); // 324B (>126B, <=65535B)
    let bin_20k: Vec<u8> = (0..20_000usize).map(|i| ((i * 7) & 0xFF) as u8).collect();
    let bin_65535: Vec<u8> = (0..65_535usize).map(|i| (i & 0xFF) as u8).collect();
    let bin_65536: Vec<u8> = (0..65_536usize).map(|i| ((i * 3) & 0xFF) as u8).collect();
    let bin_70000: Vec<u8> = (0..70_000usize).map(|i| ((i * 11) & 0xFF) as u8).collect();

    let expected = vec![
        WebSocketMessage::Text(String::new()),
        WebSocketMessage::Text(String::from("こんにちは WebSocket 世界！")),
        WebSocketMessage::Binary(bin_125.clone()),
        WebSocketMessage::Binary(bin_126.clone()),
        WebSocketMessage::Text(text_300.clone()),
        WebSocketMessage::Binary(bin_20k.clone()),
        WebSocketMessage::Binary(bin_65535.clone()),
        WebSocketMessage::Binary(bin_65536.clone()),
        WebSocketMessage::Binary(bin_70000.clone()),
        WebSocketMessage::Ping(b"hb-ping".to_vec()),
        WebSocketMessage::Pong(b"hb-pong".to_vec()),
        WebSocketMessage::Close(None),
        WebSocketMessage::Close(Some((
            WebSocketCloseStatus::NormalClosure,
            String::from("正常終了"),
        ))),
        WebSocketMessage::Close(Some((
            WebSocketCloseStatus::Custom(4001),
            String::from("カスタム終了"),
        ))),
    ];

    // 1) Client -> Server (MASK = 1 必須・平文非露出確認)
    let mut c2s_sample = Vec::new();
    client_codec
        .encode_text("SECRET_TEXT", &mut c2s_sample)
        .unwrap();
    let c2s_masked =
        (c2s_sample[1] & 0x80) != 0 && !c2s_sample.windows(11).any(|w| w == b"SECRET_TEXT");

    let mut c2s_wire = Vec::new();
    for msg in &expected {
        match msg {
            WebSocketMessage::Text(t) => client_codec.encode_text(t, &mut c2s_wire).unwrap(),
            WebSocketMessage::Binary(b) => client_codec.encode_binary(b, &mut c2s_wire).unwrap(),
            WebSocketMessage::Ping(p) => client_codec.encode_ping(p, &mut c2s_wire).unwrap(),
            WebSocketMessage::Pong(p) => client_codec.encode_pong(p, &mut c2s_wire).unwrap(),
            WebSocketMessage::Close(None) => {
                client_codec.encode_close(None, &mut c2s_wire).unwrap()
            }
            WebSocketMessage::Close(Some((st, r))) => client_codec
                .encode_close(Some((*st, r)), &mut c2s_wire)
                .unwrap(),
        }
    }

    let mut srv_decoder = WebSocketCodec::new(WebSocketRole::Server);
    let srv_decoded = push_chunked_and_decode(&mut srv_decoder, &c2s_wire);

    // 2) Server -> Client (MASK = 0 必須)
    let mut s2c_sample = Vec::new();
    server_codec
        .encode_text("PLAIN_SERVER", &mut s2c_sample)
        .unwrap();
    let s2c_unmasked = (s2c_sample[1] & 0x80) == 0;

    let mut s2c_wire = Vec::new();
    for msg in &expected {
        match msg {
            WebSocketMessage::Text(t) => server_codec.encode_text(t, &mut s2c_wire).unwrap(),
            WebSocketMessage::Binary(b) => server_codec.encode_binary(b, &mut s2c_wire).unwrap(),
            WebSocketMessage::Ping(p) => server_codec.encode_ping(p, &mut s2c_wire).unwrap(),
            WebSocketMessage::Pong(p) => server_codec.encode_pong(p, &mut s2c_wire).unwrap(),
            WebSocketMessage::Close(None) => {
                server_codec.encode_close(None, &mut s2c_wire).unwrap()
            }
            WebSocketMessage::Close(Some((st, r))) => server_codec
                .encode_close(Some((*st, r)), &mut s2c_wire)
                .unwrap(),
        }
    }

    let mut cli_decoder = WebSocketCodec::new(WebSocketRole::Client);
    let cli_decoded = push_chunked_and_decode(&mut cli_decoder, &s2c_wire);

    // 3) with_initial_buffer による HTTP 101 先読み引き継ぎ復元
    let mut initial = Vec::new();
    server_codec
        .encode_text("先読みHello", &mut initial)
        .unwrap();
    let mut prebuf_decoder = WebSocketCodec::with_initial_buffer(
        WebSocketRole::Client,
        WebSocketFrameOptions::new(),
        initial,
    );
    let prebuf_msg = prebuf_decoder.try_decode_message().unwrap();

    check(
        c2s_masked
            && s2c_unmasked
            && srv_decoded == expected
            && srv_decoder.buffered_len() == 0
            && cli_decoded == expected
            && cli_decoder.buffered_len() == 0
            && prebuf_msg == Some(WebSocketMessage::Text(String::from("先読みHello")))
            && prebuf_decoder.buffered_len() == 0,
        "System::Net::WebSockets::WebSocketCodec 双方向往復 (<=125B/126..=65535B/64bit長・細切れ分割復元)",
    );
}

fn test_fragmentation_and_control_interleave() {
    let text = "日本語マルチバイト文字のUTF-8境界途中分割テスト";
    let bytes = text.as_bytes();
    // 3 バイト文字の途中で必ず切れる位置（7B・13B）で 3 分割
    let part1 = &bytes[..7];
    let part2 = &bytes[7..13];
    let part3 = &bytes[13..];
    let split_mid_utf8 = core::str::from_utf8(part1).is_err()
        && core::str::from_utf8(part2).is_err()
        && core::str::from_utf8(part3).is_err();

    let client_codec = WebSocketCodec::new(WebSocketRole::Client);
    let mut wire = Vec::new();
    client_codec
        .encode_frame(false, WebSocketOpcode::Text, part1, &mut wire)
        .unwrap();
    client_codec.encode_ping(b"ping-mid", &mut wire).unwrap();
    client_codec
        .encode_frame(false, WebSocketOpcode::Continuation, part2, &mut wire)
        .unwrap();
    client_codec.encode_pong(b"pong-mid", &mut wire).unwrap();
    client_codec
        .encode_frame(true, WebSocketOpcode::Continuation, part3, &mut wire)
        .unwrap();
    // 分割 Binary 途中の Close 割り込みも検証
    client_codec
        .encode_frame(false, WebSocketOpcode::Binary, &[1, 2, 3], &mut wire)
        .unwrap();
    client_codec
        .encode_close(
            Some((WebSocketCloseStatus::NormalClosure, "mid-close")),
            &mut wire,
        )
        .unwrap();
    client_codec
        .encode_frame(true, WebSocketOpcode::Continuation, &[4, 5], &mut wire)
        .unwrap();

    let mut server_decoder = WebSocketCodec::new(WebSocketRole::Server);
    let decoded = push_chunked_and_decode(&mut server_decoder, &wire);

    check(
        split_mid_utf8
            && decoded
                == vec![
                    WebSocketMessage::Ping(b"ping-mid".to_vec()),
                    WebSocketMessage::Pong(b"pong-mid".to_vec()),
                    WebSocketMessage::Text(String::from(text)),
                    WebSocketMessage::Close(Some((
                        WebSocketCloseStatus::NormalClosure,
                        String::from("mid-close"),
                    ))),
                    WebSocketMessage::Binary(vec![1, 2, 3, 4, 5]),
                ],
        "System::Net::WebSockets::WebSocketCodec UTF-8途中境界3分割フラグメント＋Ping/Pong/Close割り込み再構成",
    );
}

fn test_protocol_errors_and_oom_protection() {
    // 1. Close コード有効性判定 (RFC 6455 §7.4) & encode 入力検証
    let wire_code_ok = WebSocketCloseStatus::is_valid_wire_code(1000)
        && WebSocketCloseStatus::is_valid_wire_code(1003)
        && WebSocketCloseStatus::is_valid_wire_code(1007)
        && WebSocketCloseStatus::is_valid_wire_code(1011)
        && WebSocketCloseStatus::is_valid_wire_code(3000)
        && WebSocketCloseStatus::is_valid_wire_code(4999)
        && !WebSocketCloseStatus::is_valid_wire_code(0)
        && !WebSocketCloseStatus::is_valid_wire_code(999)
        && !WebSocketCloseStatus::is_valid_wire_code(1004)
        && !WebSocketCloseStatus::is_valid_wire_code(1005)
        && !WebSocketCloseStatus::is_valid_wire_code(1006)
        && !WebSocketCloseStatus::is_valid_wire_code(1012)
        && !WebSocketCloseStatus::is_valid_wire_code(1015)
        && !WebSocketCloseStatus::is_valid_wire_code(2999)
        && !WebSocketCloseStatus::is_valid_wire_code(5000);

    let client = WebSocketCodec::new(WebSocketRole::Client);
    let mut tmp = Vec::new();
    let enc_empty_close_err = client
        .encode_close(Some((WebSocketCloseStatus::Empty, "")), &mut tmp)
        .err()
        .map(|e| e.kind());
    let enc_1006_err = client
        .encode_close(Some((WebSocketCloseStatus::Custom(1006), "")), &mut tmp)
        .err()
        .map(|e| e.kind());
    let long_reason = "a".repeat(124); // 2 + 124 = 126 > 125
    let enc_long_close_err = client
        .encode_close(
            Some((WebSocketCloseStatus::NormalClosure, &long_reason)),
            &mut tmp,
        )
        .err()
        .map(|e| e.kind());
    let enc_long_ping_err = client
        .encode_ping(&[0u8; 126], &mut tmp)
        .err()
        .map(|e| e.kind());

    // 2. 不正フレーム群（デコード拒否）
    let mut cases: Vec<(WebSocketRole, Vec<u8>, IoErrorKind)> = Vec::new();
    let key = [0x11, 0x22, 0x33, 0x44];
    // RSV1 != 0
    cases.push((
        WebSocketRole::Client,
        make_raw_frame(true, 0x04, 0x01, None, 2, &[], b"hi"),
        IoErrorKind::InvalidData,
    ));
    // 未定義 opcode (0x3, 0xB)
    cases.push((
        WebSocketRole::Client,
        make_raw_frame(true, 0, 0x03, None, 0, &[], &[]),
        IoErrorKind::InvalidData,
    ));
    cases.push((
        WebSocketRole::Client,
        make_raw_frame(true, 0, 0x0B, None, 0, &[], &[]),
        IoErrorKind::InvalidData,
    ));
    // 未マスクのクライアントフレーム (Server が拒否)
    cases.push((
        WebSocketRole::Server,
        make_raw_frame(true, 0, 0x01, None, 2, &[], b"hi"),
        IoErrorKind::InvalidData,
    ));
    // マスク付きサーバーフレーム (Client が拒否)
    cases.push((
        WebSocketRole::Client,
        make_raw_frame(true, 0, 0x01, Some(key), 2, &[], b"hi"),
        IoErrorKind::InvalidData,
    ));
    // 非最小長エンコード (16-bit で 125 / 64-bit で 65535 / 64-bit MSB=1)
    cases.push((
        WebSocketRole::Client,
        make_raw_frame(true, 0, 0x02, None, 126, &125u16.to_be_bytes(), &[0u8; 125]),
        IoErrorKind::InvalidData,
    ));
    cases.push((
        WebSocketRole::Client,
        make_raw_frame(true, 0, 0x02, None, 127, &65535u64.to_be_bytes(), &[]),
        IoErrorKind::InvalidData,
    ));
    cases.push((
        WebSocketRole::Client,
        make_raw_frame(
            true,
            0,
            0x02,
            None,
            127,
            &0x8000_0000_0001_0000u64.to_be_bytes(),
            &[],
        ),
        IoErrorKind::InvalidData,
    ));
    // コントロールフレームの分割 & 126B 超過
    cases.push((
        WebSocketRole::Client,
        make_raw_frame(false, 0, 0x09, None, 0, &[], &[]),
        IoErrorKind::InvalidData,
    ));
    cases.push((
        WebSocketRole::Client,
        make_raw_frame(true, 0, 0x09, None, 126, &126u16.to_be_bytes(), &[]),
        IoErrorKind::InvalidData,
    ));
    // 1B Close & 無効 Close コード 1005 & 不正 UTF-8 Close 理由
    cases.push((
        WebSocketRole::Client,
        make_raw_frame(true, 0, 0x08, None, 1, &[], &[0x03]),
        IoErrorKind::InvalidData,
    ));
    cases.push((
        WebSocketRole::Client,
        make_raw_frame(true, 0, 0x08, None, 2, &[], &1005u16.to_be_bytes()),
        IoErrorKind::InvalidData,
    ));
    cases.push((
        WebSocketRole::Client,
        make_raw_frame(true, 0, 0x08, None, 4, &[], &[0x03, 0xE8, 0xFF, 0xFE]),
        IoErrorKind::InvalidUtf8,
    ));
    // 単一不正 UTF-8 Text
    cases.push((
        WebSocketRole::Client,
        make_raw_frame(true, 0, 0x01, None, 2, &[], &[0xFF, 0x80]),
        IoErrorKind::InvalidUtf8,
    ));
    // 孤立 Continuation
    cases.push((
        WebSocketRole::Client,
        make_raw_frame(true, 0, 0x00, None, 2, &[], b"ab"),
        IoErrorKind::InvalidData,
    ));
    // 1 TiB 巨大長ヘッダのみ（ペイロード 0 バイト到着時点で即時 OOM 遮断）
    cases.push((
        WebSocketRole::Server,
        make_raw_frame(
            true,
            0,
            0x02,
            Some(key),
            127,
            &(1u64 << 40).to_be_bytes(),
            &[],
        ),
        IoErrorKind::InvalidData,
    ));

    let mut all_cases_ok = true;
    for (role, raw, expected_kind) in cases {
        let mut dec = WebSocketCodec::new(role);
        dec.push_bytes(&raw).unwrap();
        let got = dec.try_decode_message().err().map(|e| e.kind());
        if got != Some(expected_kind) {
            all_cases_ok = false;
        }
    }

    // 3. 分割中の新規データフレーム割り込み & 分割結合時の不正 UTF-8
    let mut mid_new_dec = WebSocketCodec::new(WebSocketRole::Client);
    let f1 = make_raw_frame(false, 0, 0x01, None, 2, &[], b"hi");
    let f2 = make_raw_frame(true, 0, 0x01, None, 2, &[], b"no");
    mid_new_dec.push_bytes(&f1).unwrap();
    mid_new_dec.push_bytes(&f2).unwrap();
    let mid_new_err = mid_new_dec.try_decode_message().err().map(|e| e.kind());

    let mut frag_utf8_dec = WebSocketCodec::new(WebSocketRole::Client);
    let u1 = make_raw_frame(false, 0, 0x01, None, 1, &[], &[0xE6]);
    let u2 = make_raw_frame(true, 0, 0x00, None, 1, &[], &[0x20]); // 途中切れ UTF-8
    frag_utf8_dec.push_bytes(&u1).unwrap();
    frag_utf8_dec.push_bytes(&u2).unwrap();
    let frag_utf8_err = frag_utf8_dec.try_decode_message().err().map(|e| e.kind());

    // 4. max_frame_payload_bytes / max_message_bytes ヘッダ時点即時 OOM 遮断（本体未到着）
    let small_opts = WebSocketFrameOptions::new()
        .with_max_frame_payload_bytes(64)
        .with_max_message_bytes(100);

    let mut frame_limit_dec = WebSocketCodec::with_options(WebSocketRole::Server, small_opts);
    // マスク付 65B のヘッダ 6B のみ投入（ペイロード本体なし）
    frame_limit_dec
        .push_bytes(&[0x82, 0x80 | 65, 1, 2, 3, 4])
        .unwrap();
    let frame_limit_err = frame_limit_dec.try_decode_message().err().map(|e| e.kind());

    let mut msg_limit_dec = WebSocketCodec::with_options(WebSocketRole::Client, small_opts);
    let p60 = make_raw_frame(false, 0, 0x02, None, 60, &[], &[0xAA; 60]);
    msg_limit_dec.push_bytes(&p60).unwrap();
    // 60 + 41 = 101 > 100 の Continuation ヘッダ 2B のみ投入（ペイロード本体なし）
    msg_limit_dec.push_bytes(&[0x80, 41]).unwrap();
    let msg_limit_err = msg_limit_dec.try_decode_message().err().map(|e| e.kind());

    check(
        wire_code_ok
            && enc_empty_close_err == Some(IoErrorKind::InvalidInput)
            && enc_1006_err == Some(IoErrorKind::InvalidInput)
            && enc_long_close_err == Some(IoErrorKind::InvalidInput)
            && enc_long_ping_err == Some(IoErrorKind::InvalidInput)
            && all_cases_ok
            && mid_new_err == Some(IoErrorKind::InvalidData)
            && frag_utf8_err == Some(IoErrorKind::InvalidUtf8)
            && frame_limit_err == Some(IoErrorKind::InvalidData)
            && msg_limit_err == Some(IoErrorKind::InvalidData),
        "System::Net::WebSockets プロトコル違反 (RSV/マスク/非最小長/1B Close/無効コード/不正UTF-8/孤立Continuation) ＆ 即時OOM遮断",
    );
}

pub fn run() {
    test_handshake_keys();
    test_bidirectional_frames_and_chunked_decode();
    test_fragmentation_and_control_interleave();
    test_protocol_errors_and_oom_protection();
}
