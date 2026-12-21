use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;

use dotrs_async::{CancellationToken, CancellationTokenSource, Task, block_on};
use dotrs_core::System::Console;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, Cursor, IoErrorKind};
use dotrs_core::System::Text::Json::impl_json_struct;
use dotrs_net::System::Net::Http::HttpClient;
use dotrs_net::System::Net::ServerSentEvents::{SseEvent, SseOptions, SseParser, SseReader};
use dotrs_net::System::Net::Sockets::TcpListener;

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SseChatChunk {
    seq: u32,
    text: String,
}

impl_json_struct!(SseChatChunk {
    seq: u32,
    text: String,
});

async fn read_http_head_async(stream: &mut impl AsyncRead) -> Option<String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Some(String::from_utf8_lossy(&buf[..pos + 4]).into_owned());
        }
        match stream.read_async(&mut tmp).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
}

async fn write_http_chunk_async(stream: &mut impl AsyncWrite, payload: &[u8]) -> bool {
    let hdr = format!("{:X}\r\n", payload.len());
    stream.write_all_async(hdr.as_bytes()).await.is_ok()
        && stream.write_all_async(payload).await.is_ok()
        && stream.write_all_async(b"\r\n").await.is_ok()
        && stream.flush_async().await.is_ok()
}

fn collect_all_events(parser: &mut SseParser) -> Vec<SseEvent> {
    let mut out = Vec::new();
    while let Some(ev) = parser.pop_event() {
        out.push(ev);
    }
    out
}

fn test_parser_byte_by_byte_and_sync_reader() {
    // 1. UTF-8 BOM + CRLF/CR/LF混在 + コメント + 複数行日本語 + 先頭空白規則 + id(\0/空) + retry + 空行未発火 + 未完EOF
    let mut stream_bytes = Vec::new();
    stream_bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    stream_bytes.extend_from_slice(
        b":heartbeat\r\nretry: 1500\r\nid: evt-1\nevent: delta\rdata:  \xE3\x82\xA4\xE3\x83\xB3\xE3\x83\x87\xE3\x83\xB3\xE3\x83\x88\xE4\xBF\x9D\xE6\x8C\x81\r\ndata: 2\xE8\xA1\x8C\xE7\x9B\xAE\r\r",
    );
    // 空の data なし空行の前に event: leaked を挟み、発火せず次イベントへ漏れないことを検証
    stream_bytes.extend_from_slice(b"event: leaked\n\n");
    // \0 を含む id は無視、不正 retry も無視、空 data: は空文字イベントとして発火
    stream_bytes.extend_from_slice(b"id: bad\0id\r\nretry: abc\rretry: +999\ndata:\n\n");
    // 空 id: で空文字へリセット
    stream_bytes.extend_from_slice(b"id:\ndata: reset-id\n\n");
    // EOF 前に空行がない未確定イベントは finish() で破棄される
    stream_bytes.extend_from_slice(b"event: incomplete\ndata: dropped-at-eof");

    let mut parser = SseParser::new();
    for &b in &stream_bytes {
        parser.push_bytes(&[b]).unwrap();
    }
    parser.finish().unwrap();

    let events = collect_all_events(&mut parser);
    let ev0_ok = events.first().is_some_and(|e| {
        e.event_type() == "delta"
            && e.data() == " インデント保持\n2行目"
            && e.last_event_id() == Some("evt-1")
            && e.retry() == Some(Duration::from_millis(1500))
    });
    let ev1_ok = events.get(1).is_some_and(|e| {
        e.event_type() == "message"
            && e.data().is_empty()
            && e.last_event_id() == Some("evt-1")
            && e.retry() == Some(Duration::from_millis(1500))
    });
    let ev2_ok = events.get(2).is_some_and(|e| {
        e.event_type() == "message"
            && e.data() == "reset-id"
            && e.last_event_id() == Some("")
            && e.retry() == Some(Duration::from_millis(1500))
    });
    let parser_state_ok = events.len() == 3
        && parser.last_event_id() == Some("")
        && parser.reconnection_time() == Some(Duration::from_millis(1500));

    // 非 BOM で先頭 2 バイトが EF BB と一致し 3 バイト目で不一致 (EF BB BE = U+FEFE) のケース
    let mut non_bom_parser = SseParser::new();
    for &b in "\u{FEFE}hdr: ignored\ndata: non-bom\n\n".as_bytes() {
        non_bom_parser.push_bytes(&[b]).unwrap();
    }
    non_bom_parser.finish().unwrap();
    let non_bom_ev = non_bom_parser.pop_event();
    let non_bom_ok = non_bom_ev
        .as_ref()
        .is_some_and(|e| e.event_type() == "message" && e.data() == "non-bom")
        && non_bom_parser.pop_event().is_none();

    // 不正 UTF-8 バイト列の厳密拒否
    let mut bad_utf8_parser = SseParser::new();
    let bad_utf8_err = bad_utf8_parser
        .push_bytes(b"data: \xFF\xFE\n\n")
        .err()
        .map(|e| e.kind());

    // 同期 SseReader での複数イベント連続取得・parser()/into_inner()
    let sync_raw = b"data: one\n\nevent: two\ndata: second\n\n";
    let mut sync_reader = SseReader::new(Cursor::new(sync_raw.as_slice()));
    let s1 = sync_reader.next_event().unwrap();
    let s2 = sync_reader.next_event().unwrap();
    let s3 = sync_reader.next_event().unwrap();
    let s_extra_eof = sync_reader.next_event().unwrap();
    let _ = sync_reader.parser().last_event_id();
    let inner_cursor = sync_reader.into_inner();
    let sync_ok = s1.is_some_and(|e| e.data() == "one")
        && s2.is_some_and(|e| e.event_type() == "two" && e.data() == "second")
        && s3.is_none()
        && s_extra_eof.is_none()
        && inner_cursor.position() == sync_raw.len() as u64;

    check(
        ev0_ok
            && ev1_ok
            && ev2_ok
            && parser_state_ok
            && non_bom_ok
            && bad_utf8_err == Some(IoErrorKind::InvalidUtf8)
            && sync_ok,
        "System::Net::ServerSentEvents::SseParser (1B分割・BOM・改行正規化・WHATWG規則・UTF-8厳密検証・同期SseReader)",
    );
}

fn test_oom_limits() {
    let line_opts = SseOptions::new().with_max_line_bytes(64);
    let mut line_parser = SseParser::with_options(line_opts);
    let over_line = format!("data: {}\n\n", "a".repeat(65));
    let line_err = line_parser
        .push_bytes(over_line.as_bytes())
        .err()
        .map(|e| e.kind());

    let mut split_line_parser = SseParser::with_options(line_opts);
    split_line_parser.push_bytes(b"data: ").unwrap();
    split_line_parser.push_bytes(&[b'x'; 58]).unwrap();
    let split_line_err = split_line_parser.push_bytes(b"y\n").err().map(|e| e.kind());

    let data_opts = SseOptions::new().with_max_event_data_bytes(128);
    let mut data_parser = SseParser::with_options(data_opts);
    let part1 = format!("data: {}\n", "b".repeat(80));
    let part2 = format!("data: {}\n\n", "c".repeat(48));
    data_parser.push_bytes(part1.as_bytes()).unwrap();
    let data_err = data_parser
        .push_bytes(part2.as_bytes())
        .err()
        .map(|e| e.kind());

    check(
        line_err == Some(IoErrorKind::InvalidData)
            && split_line_err == Some(IoErrorKind::InvalidData)
            && data_err == Some(IoErrorKind::InvalidData),
        "System::Net::ServerSentEvents::SseOptions (max_line_bytes / max_event_data_bytes OOM防御)",
    );
}

fn test_http_streaming_and_cancellation() {
    block_on(async {
        let listener = TcpListener::bind_async("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = Task::run(move || {
            block_on(async move {
                // 1本目: 3 件の JSON イベントを chunked で送信 (2件目・3件目は同一チャンクに同梱)
                let (mut tcp1, _) = listener.accept_async().await.unwrap();
                let req1 = read_http_head_async(&mut tcp1).await.unwrap_or_default();
                if req1.starts_with("GET /sse/stream ") {
                    let _ = tcp1
                        .write_all_async(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n",
                        )
                        .await;
                    let _ = tcp1.flush_async().await;
                    let _ = write_http_chunk_async(
                        &mut tcp1,
                        b"id: 1\nevent: token\ndata: {\"seq\":1,\"text\":\"hello\"}\n\n",
                    )
                    .await;
                    Task::delay(10).await;
                    let _ = write_http_chunk_async(
                        &mut tcp1,
                        concat!(
                            "id: 2\nevent: token\ndata: {\"seq\":2,\"text\":\"\u{65e5}\u{672c}\u{8a9e}\"}\n\n",
                            "id: 3\nevent: done\ndata: {\"seq\":3,\"text\":\"bye\"}\n\n",
                        )
                        .as_bytes(),
                    )
                    .await;
                    let _ = tcp1.write_all_async(b"0\r\n\r\n").await;
                    let _ = tcp1.flush_async().await;
                    let _ = tcp1.read_async(&mut [0u8; 1]).await;
                }

                // 2本目: 同一チャンクに 2 件同梱して送った直後にストールし、3件目待ちをキャンセルさせる
                let (mut tcp2, _) = listener.accept_async().await.unwrap();
                let req2 = read_http_head_async(&mut tcp2).await.unwrap_or_default();
                if req2.starts_with("GET /sse/stall ") {
                    let _ = tcp2
                        .write_all_async(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                        )
                        .await;
                    let _ = write_http_chunk_async(
                        &mut tcp2,
                        b"data: {\"seq\":10,\"text\":\"first\"}\n\ndata: {\"seq\":11,\"text\":\"second\"}\n\n",
                    )
                    .await;
                    let _ = tcp2.read_async(&mut [0u8; 1]).await;
                }
            });
        });

        let client = HttpClient::builder()
            .base_address(&format!("http://127.0.0.1:{}", addr.port()))
            .unwrap()
            .build();

        let stream1 = client.get_stream_async("/sse/stream").await.unwrap();
        let mut reader1 = SseReader::new(stream1);
        let ev1 = reader1
            .next_event_with_token_async(&CancellationToken::none())
            .await
            .unwrap()
            .unwrap();
        let ev2 = reader1
            .next_event_with_token_async(&CancellationToken::none())
            .await
            .unwrap()
            .unwrap();
        let ev3 = reader1
            .next_event_with_token_async(&CancellationToken::none())
            .await
            .unwrap()
            .unwrap();
        let eof_ev = reader1
            .next_event_with_token_async(&CancellationToken::none())
            .await
            .unwrap();
        let idle_after_stream = client.idle_connection_count();
        drop(reader1);
        client.clear_idle_connections();

        let c1_json = ev1.parse_json().unwrap();
        let c1: SseChatChunk = ev1.deserialize_json().unwrap();
        let c2: SseChatChunk = ev2.deserialize_json().unwrap();
        let c3: SseChatChunk = ev3.deserialize_json().unwrap();

        let stream2 = client.get_stream_async("/sse/stall").await.unwrap();
        let mut reader2 = SseReader::new(stream2);
        let cts = CancellationTokenSource::new();
        let tok = cts.token();
        let q1: SseChatChunk = reader2
            .next_event_with_token_async(&tok)
            .await
            .unwrap()
            .unwrap()
            .deserialize_json()
            .unwrap();
        let q2: SseChatChunk = reader2
            .next_event_with_token_async(&tok)
            .await
            .unwrap()
            .unwrap()
            .deserialize_json()
            .unwrap();

        cts.cancel_after_ms(30);
        let t0 = dotrs_pal::now_micros();
        let cancel_res = reader2.next_event_with_token_async(&tok).await;
        let elapsed_ms = (dotrs_pal::now_micros() - t0) / 1_000;
        drop(reader2);
        let idle_after_cancel = client.idle_connection_count();
        srv.await;

        check(
            ev1.event_type() == "token"
                && c1_json.get("seq").and_then(|v| v.as_u64()) == Some(1)
                && c1
                    == SseChatChunk {
                        seq: 1,
                        text: String::from("hello"),
                    }
                && c2
                    == SseChatChunk {
                        seq: 2,
                        text: String::from("日本語"),
                    }
                && ev3.event_type() == "done"
                && ev3.last_event_id() == Some("3")
                && c3
                    == SseChatChunk {
                        seq: 3,
                        text: String::from("bye"),
                    }
                && eof_ev.is_none()
                && idle_after_stream == 1
                && q1.seq == 10
                && q2.seq == 11
                && cancel_res
                    .err()
                    .is_some_and(|e| e.kind() == IoErrorKind::OperationCanceled)
                && elapsed_ms < 1_000
                && idle_after_cancel == 0,
            "System::Net::ServerSentEvents::SseReader (HTTP chunked 逐次JSON受信・複数同梱キュー排出・30msキャンセル中断)",
        );
    });
}

pub fn run() {
    test_parser_byte_by_byte_and_sync_reader();
    test_oom_limits();
    test_http_streaming_and_cancellation();
}
