use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::time::Duration;
use dotrs_async::CancellationTokenSource;
use dotrs_core::System::Console;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, Cursor, IoErrorKind, Read, Write};
use dotrs_net::System::Net::Http::{
    BodyFraming, Http1Options, HttpClient, HttpContent, HttpError, HttpHeaders, HttpMethod,
    HttpRequestMessage, HttpResponseHead, HttpStatusCode, StreamContent, read_request_head,
    read_response_head, write_response_head,
};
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

async fn read_raw_http_request_async(
    stream: &mut impl AsyncRead,
    buf: &mut Vec<u8>,
) -> Option<String> {
    let mut temp = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read_async(&mut temp).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&temp[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    buf.drain(..head_end);
    Some(head)
}

fn read_exact_body_from_buf(stream: &mut impl Read, buf: &mut Vec<u8>, len: usize) -> Vec<u8> {
    let mut body = Vec::with_capacity(len);
    let take = buf.len().min(len);
    if take > 0 {
        body.extend_from_slice(&buf[..take]);
        buf.drain(..take);
    }
    let mut tmp = [0u8; 1024];
    while body.len() < len {
        let rem = len - body.len();
        let to_read = rem.min(tmp.len());
        let Ok(n) = stream.read(&mut tmp[..to_read]) else {
            break;
        };
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body
}

fn read_chunked_request_body_sync(stream: &mut impl Read, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        let crlf = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => return None,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        };
        let line = core::str::from_utf8(&buf[..crlf]).ok()?.trim();
        let size = usize::from_str_radix(line, 16).ok()?;
        buf.drain(..crlf + 2);
        if size == 0 {
            while buf.len() < 2 {
                let n = stream.read(&mut tmp).ok()?;
                if n == 0 {
                    return None;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            buf.drain(..2);
            return Some(out);
        }
        while buf.len() < size + 2 {
            let n = stream.read(&mut tmp).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&buf[..size]);
        buf.drain(..size + 2);
    }
}

pub fn run() {
    // 1. 256 KiB Chunked / Content-Length ストリーミング読取・プール自動返却・途中 drop 破棄・204 即時返却
    const STREAM_LEN: usize = 256 * 1024;
    let mut expected_bytes = Vec::with_capacity(STREAM_LEN);
    for i in 0..STREAM_LEN {
        expected_bytes.push(((i.wrapping_mul(31).wrapping_add(7)) & 0xFF) as u8);
    }
    let srv_payload = Arc::new(expected_bytes.clone());

    let stream_listener = TcpListener::bind("127.0.0.1:0").expect("stream_listener bind 失敗");
    let stream_addr = stream_listener.local_addr().expect("stream_addr 取得失敗");
    let srv_payload_bg = Arc::clone(&srv_payload);

    let stream_srv = dotrs_pal::spawn_thread(move || {
        let opts = Http1Options::new();
        let (mut tcp, _) = stream_listener.accept().unwrap();
        let mut buf = Vec::new();
        loop {
            let Ok(head) = read_request_head(&mut tcp, &mut buf, &opts) else {
                break;
            };
            match head.raw_target.as_str() {
                "/stream/chunked" => {
                    let mut resp_head = HttpResponseHead::new(HttpStatusCode::OK);
                    resp_head.framing = BodyFraming::Chunked;
                    let _ = resp_head
                        .headers
                        .set("Content-Type", "application/octet-stream");
                    if write_response_head(&mut tcp, &resp_head).is_err() {
                        break;
                    }
                    let mut offset = 0usize;
                    let mut first = true;
                    while offset < srv_payload_bg.len() {
                        let end = (offset + 8192).min(srv_payload_bg.len());
                        let part = &srv_payload_bg[offset..end];
                        let hdr = if first {
                            first = false;
                            format!("{:X};ext=1\r\n", part.len())
                        } else {
                            format!("{:X}\r\n", part.len())
                        };
                        if tcp.write_all(hdr.as_bytes()).is_err()
                            || tcp.write_all(part).is_err()
                            || tcp.write_all(b"\r\n").is_err()
                        {
                            break;
                        }
                        offset = end;
                    }
                    let _ = tcp.write_all(b"0\r\nX-Stream-Trailer: done\r\n\r\n");
                    let _ = tcp.flush();
                }
                "/stream/fixed" => {
                    let mut resp_head = HttpResponseHead::new(HttpStatusCode::OK);
                    resp_head.framing = BodyFraming::ContentLength(srv_payload_bg.len() as u64);
                    let _ = resp_head
                        .headers
                        .set("Content-Type", "application/octet-stream");
                    if write_response_head(&mut tcp, &resp_head).is_err()
                        || tcp.write_all(&srv_payload_bg).is_err()
                    {
                        break;
                    }
                    let _ = tcp.flush();
                }
                "/stream/empty204" => {
                    let resp_head = HttpResponseHead::new(HttpStatusCode::NO_CONTENT);
                    if write_response_head(&mut tcp, &resp_head).is_err() {
                        break;
                    }
                    let _ = tcp.flush();
                }
                "/stream/abort" => {
                    let mut resp_head = HttpResponseHead::new(HttpStatusCode::OK);
                    resp_head.framing = BodyFraming::ContentLength(srv_payload_bg.len() as u64);
                    if write_response_head(&mut tcp, &resp_head).is_err() {
                        break;
                    }
                    let _ = tcp.write_all(&srv_payload_bg[..16 * 1024]);
                    let _ = tcp.flush();
                    dotrs_pal::sleep_ms(30);
                    let _ = tcp.write_all(&srv_payload_bg[16 * 1024..]);
                    let _ = tcp.flush();
                    break;
                }
                _ => break,
            }
        }
    })
    .unwrap();

    let stream_base = format!("http://127.0.0.1:{}", stream_addr.port());
    let stream_client = HttpClient::builder()
        .base_address(&stream_base)
        .unwrap()
        .build();

    let mut chunked_stream = stream_client
        .send_streaming(
            stream_client
                .new_request(HttpMethod::Get, "/stream/chunked")
                .unwrap(),
        )
        .unwrap();
    let mut got_chunked = Vec::new();
    let mut read_buf = [0u8; 4096];
    loop {
        let n = chunked_stream.read(&mut read_buf).unwrap();
        if n == 0 {
            break;
        }
        got_chunked.extend_from_slice(&read_buf[..n]);
    }
    let idle_after_chunked = stream_client.idle_connection_count();
    drop(chunked_stream);

    let (got_fixed, idle_after_fixed) = dotrs_async::block_on(async {
        let mut fixed_stream = stream_client
            .send_streaming_async(
                stream_client
                    .new_request(HttpMethod::Get, "/stream/fixed")
                    .unwrap(),
            )
            .await
            .unwrap();
        let mut out = Vec::new();
        loop {
            let n = fixed_stream.read_async(&mut read_buf).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&read_buf[..n]);
        }
        let idle = stream_client.idle_connection_count();
        (out, idle)
    });

    let empty_stream = stream_client.get_stream("/stream/empty204").unwrap();
    let idle_after_empty = stream_client.idle_connection_count();
    drop(empty_stream);

    let mut abort_stream = stream_client.get_stream("/stream/abort").unwrap();
    let mut part_buf = [0u8; 4096];
    let n1 = abort_stream.read(&mut part_buf).unwrap();
    let n2 = abort_stream.read(&mut part_buf).unwrap();
    drop(abort_stream);
    let idle_after_abort_drop = stream_client.idle_connection_count();
    let _ = stream_srv.join();

    let bad_te_cl_rejected = {
        let raw =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n";
        let mut cur = Cursor::new(raw.as_slice());
        let mut rbuf = Vec::new();
        matches!(
            read_response_head(&mut cur, &mut rbuf, HttpMethod::Get, &Http1Options::new()),
            Err(HttpError::InvalidProtocol(_))
        )
    };

    check(
        got_chunked == expected_bytes
            && idle_after_chunked == 1
            && got_fixed == expected_bytes
            && idle_after_fixed == 1
            && idle_after_empty == 1
            && n1 > 0
            && n2 > 0
            && idle_after_abort_drop == 0
            && bad_te_cl_rejected,
        "System::Net::Http::HttpResponseStream (256KiB Chunked/固定長・自動返却・途中drop破棄・204返却)",
    );

    // 2. StreamContent (from_reader / from_sized_reader / 不一致拒否 / from_factory 307再送 / 302クリア)
    let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_srv = dotrs_pal::spawn_thread(move || {
        let opts = Http1Options::new();
        // /up-chunked, /up-sized, /r307-start, /r307-final, /r307-once, /r302-start, /r302-landed
        for _ in 0..7 {
            let Ok((mut tcp, _)) = up_listener.accept() else {
                break;
            };
            let mut buf = Vec::new();
            let Ok(head) = read_request_head(&mut tcp, &mut buf, &opts) else {
                continue;
            };
            match head.raw_target.as_str() {
                "/up-chunked" if head.framing == BodyFraming::Chunked => {
                    if let Some(body) = read_chunked_request_body_sync(&mut tcp, &mut buf) {
                        let msg = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        let _ = tcp.write_all(msg.as_bytes());
                        let _ = tcp.write_all(&body);
                    }
                }
                "/up-sized" => {
                    if let BodyFraming::ContentLength(len) = head.framing {
                        let body = read_exact_body_from_buf(&mut tcp, &mut buf, len as usize);
                        let msg = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        let _ = tcp.write_all(msg.as_bytes());
                        let _ = tcp.write_all(&body);
                    }
                }
                "/r307-start" | "/r307-once" => {
                    if let BodyFraming::ContentLength(len) = head.framing {
                        let _ = read_exact_body_from_buf(&mut tcp, &mut buf, len as usize);
                    } else if head.framing == BodyFraming::Chunked {
                        let _ = read_chunked_request_body_sync(&mut tcp, &mut buf);
                    }
                    let _ = tcp.write_all(
                        b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /r307-final\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    );
                }
                "/r307-final" if head.method == HttpMethod::Post => {
                    if let BodyFraming::ContentLength(len) = head.framing {
                        let body = read_exact_body_from_buf(&mut tcp, &mut buf, len as usize);
                        let msg = format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        let _ = tcp.write_all(msg.as_bytes());
                        let _ = tcp.write_all(&body);
                    }
                }
                "/r302-start" => {
                    let _ = read_chunked_request_body_sync(&mut tcp, &mut buf);
                    let _ = tcp.write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: /r302-landed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    );
                }
                "/r302-landed" if head.method == HttpMethod::Get && head.framing == BodyFraming::Empty => {
                    let _ = tcp.write_all(
                        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 6\r\n\r\nget_ok",
                    );
                }
                _ => {}
            }
            let _ = tcp.flush();
        }
    })
    .unwrap();

    let up_client = HttpClient::builder()
        .base_address(&format!("http://127.0.0.1:{}", up_addr.port()))
        .unwrap()
        .build();

    let chunked_data = b"stream-chunked-hello-\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E".to_vec();
    let req_chunked = up_client
        .new_request(HttpMethod::Post, "/up-chunked")
        .unwrap()
        .with_stream_content(
            StreamContent::from_reader(Cursor::new(chunked_data.clone()))
                .with_content_type("application/octet-stream")
                .unwrap(),
        );
    let res_chunked = up_client.send(req_chunked).unwrap();

    let sized_data = b"stream-sized-payload-0123456789".to_vec();
    let req_sized = up_client
        .new_request(HttpMethod::Post, "/up-sized")
        .unwrap()
        .with_stream_content(StreamContent::from_sized_reader(
            Cursor::new(sized_data.clone()),
            sized_data.len() as u64,
        ));
    let res_sized = up_client.send(req_sized).unwrap();

    let factory_req = up_client
        .new_request(HttpMethod::Post, "/r307-start")
        .unwrap()
        .with_stream_content(StreamContent::from_factory(
            || Ok(Box::new(Cursor::new(b"replayable-307-body".to_vec()))),
            Some(19),
        ));
    let res_307 = up_client.send(factory_req).unwrap();

    let once_307_req = up_client
        .new_request(HttpMethod::Post, "/r307-once")
        .unwrap()
        .with_stream_content(StreamContent::from_reader(Cursor::new(
            b"once-only".to_vec(),
        )));
    let res_once_307 = up_client.send(once_307_req);

    let r302_req = up_client
        .new_request(HttpMethod::Post, "/r302-start")
        .unwrap()
        .with_stream_content(StreamContent::from_reader(Cursor::new(
            b"drop-on-302".to_vec(),
        )));
    let res_302 = up_client.send(r302_req).unwrap();

    let mismatch_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mismatch_addr = mismatch_listener.local_addr().unwrap();
    let mismatch_srv = dotrs_pal::spawn_thread(move || {
        for _ in 0..2 {
            if let Ok((mut tcp, _)) = mismatch_listener.accept() {
                let mut tmp = [0u8; 256];
                let _ = tcp.read(&mut tmp);
            }
        }
    })
    .unwrap();
    let mismatch_url = format!("http://127.0.0.1:{}/mismatch", mismatch_addr.port());
    let short_err = up_client
        .send(
            HttpRequestMessage::post(&mismatch_url, HttpContent::empty())
                .unwrap()
                .with_stream_content(StreamContent::from_sized_reader(
                    Cursor::new(b"short".to_vec()),
                    10,
                )),
        )
        .is_err();
    let over_err = up_client
        .send(
            HttpRequestMessage::post(&mismatch_url, HttpContent::empty())
                .unwrap()
                .with_stream_content(StreamContent::from_sized_reader(
                    Cursor::new(b"too_long_payload".to_vec()),
                    4,
                )),
        )
        .is_err();
    let _ = mismatch_srv.join();
    let _ = up_srv.join();

    check(
        res_chunked.bytes() == chunked_data.as_slice()
            && res_sized.bytes() == sized_data.as_slice()
            && res_307.status_code() == HttpStatusCode::OK
            && res_307.text().unwrap() == "replayable-307-body"
            && matches!(res_once_307, Err(HttpError::InvalidProtocol(_)))
            && res_302.text().unwrap() == "get_ok"
            && short_err
            && over_err
            && up_client.idle_connection_count() == 0,
        "System::Net::Http::StreamContent (chunked/固定長/サイズ不一致遮断/307再送/302クリア)",
    );

    // 3. 認証ヘルパー (Basic / Bearer / Proxy-Basic) ＆ HttpContent::parse_form_urlencoded
    let auth_req = HttpRequestMessage::get("http://example.com/")
        .unwrap()
        .with_basic_auth("user", "p@ss")
        .unwrap();
    let basic_val = auth_req.headers().get("Authorization").map(String::from);
    let bearer_req = HttpRequestMessage::get("http://example.com/")
        .unwrap()
        .with_bearer_auth("tok")
        .unwrap();
    let bearer_val = bearer_req.headers().get("Authorization").map(String::from);
    let mut proxy_hdr = HttpHeaders::new();
    proxy_hdr.set_proxy_basic_auth("puser", "ppw").unwrap();
    let bad_basic_colon = HttpRequestMessage::get("http://example.com/")
        .unwrap()
        .with_basic_auth("bad:user", "pw")
        .is_err();
    let bad_basic_crlf = HttpRequestMessage::get("http://example.com/")
        .unwrap()
        .with_basic_auth("user\r\n", "pw")
        .is_err();
    let bad_bearer_crlf = HttpRequestMessage::get("http://example.com/")
        .unwrap()
        .with_bearer_auth("tok\r\n")
        .is_err();
    let form_content =
        HttpContent::bytes(b"msg=hello+world%21&lang=%E6%97%A5%E6%9C%AC%E8%AA%9E".to_vec());
    let parsed_form = form_content.parse_form_urlencoded().unwrap();

    check(
        basic_val.as_deref() == Some("Basic dXNlcjpwQHNz")
            && bearer_val.as_deref() == Some("Bearer tok")
            && proxy_hdr.get("Proxy-Authorization") == Some("Basic cHVzZXI6cHB3")
            && bad_basic_colon
            && bad_basic_crlf
            && bad_bearer_crlf
            && parsed_form.get("msg") == Some("hello world!")
            && parsed_form.get("lang") == Some("日本語"),
        "System::Net::Http (with_basic_auth / with_bearer_auth / parse_form_urlencoded)",
    );

    // 4. 30ms CancellationToken 中断検証（無応答サーバー ＆ ヘッダ後ボディ遅延サーバー）
    dotrs_async::block_on(async {
        let stall_listener = TcpListener::bind_async("127.0.0.1:0").await.unwrap();
        let stall_addr = stall_listener.local_addr().unwrap();
        let stall_srv = dotrs_async::Task::run(move || {
            dotrs_async::block_on(async move {
                let (mut tcp1, _) = stall_listener.accept_async().await.unwrap();
                let mut b1 = Vec::new();
                let _ = read_raw_http_request_async(&mut tcp1, &mut b1).await;
                let _ = tcp1.read_async(&mut [0u8; 1]).await;

                let (mut tcp2, _) = stall_listener.accept_async().await.unwrap();
                let mut b2 = Vec::new();
                let _ = read_raw_http_request_async(&mut tcp2, &mut b2).await;
                let _ = tcp2
                    .write_all_async(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
                    )
                    .await;
                let _ = tcp2.flush_async().await;
                let _ = tcp2.read_async(&mut [0u8; 1]).await;
            });
        });

        let cancel_client = HttpClient::builder()
            .timeout(Duration::from_secs(5))
            .build();
        let stall_url = format!("http://127.0.0.1:{}/stall", stall_addr.port());

        let cts1 = CancellationTokenSource::new();
        let tok1 = cts1.token();
        cts1.cancel_after_ms(30);
        let t1 = dotrs_pal::now_micros();
        let stall_res = cancel_client
            .get_string_with_token_async(&stall_url, &tok1)
            .await;
        let elapsed1_ms = (dotrs_pal::now_micros() - t1) / 1_000;

        let body_delay_url = format!("http://127.0.0.1:{}/body-delay", stall_addr.port());
        let mut resp_stream = cancel_client
            .get_stream_async(&body_delay_url)
            .await
            .unwrap();
        let mut head_chunk = [0u8; 16];
        let cts2 = CancellationTokenSource::new();
        let tok2 = cts2.token();
        let first_n = resp_stream
            .read_with_token_async(&mut head_chunk, &tok2)
            .await
            .unwrap();
        cts2.cancel_after_ms(30);
        let t2 = dotrs_pal::now_micros();
        let cancel_read_res = resp_stream
            .read_with_token_async(&mut head_chunk, &tok2)
            .await;
        let elapsed2_ms = (dotrs_pal::now_micros() - t2) / 1_000;
        drop(resp_stream);
        let idle_after_cancel = cancel_client.idle_connection_count();
        stall_srv.await;

        check(
            stall_res.as_ref().err().is_some_and(HttpError::is_canceled)
                && elapsed1_ms < 1_000
                && &head_chunk[..first_n] == b"hello"
                && cancel_read_res
                    .as_ref()
                    .err()
                    .is_some_and(|e| e.kind() == IoErrorKind::OperationCanceled)
                && elapsed2_ms < 1_000
                && idle_after_cancel == 0,
            "System::Net::Http (30ms CancellationToken 中断: 無応答/ボディ遅延ストリーム)",
        );
    });
}
