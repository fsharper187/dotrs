use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use dotrs_core::System::Console;
use dotrs_core::System::IO::{AsyncRead, Cursor, IoError, IoErrorKind, IoResult, Read, Write};
use dotrs_net::System::Net::Http::{
    BodyFraming, ContentDecoder, Http1Options, HttpClient, HttpError, HttpMethod, HttpResponseHead,
    HttpStatusCode, MultipartFormDataContent, StreamContent, read_request_head,
    write_response_head,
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

struct RleDecoder;

impl RleDecoder {
    fn new() -> Self {
        Self
    }
}

impl ContentDecoder for RleDecoder {
    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, eof: bool) -> IoResult<usize> {
        let mut idx = 0usize;
        while idx + 1 < input.len() {
            let count = input[idx];
            let val = input[idx + 1];
            for _ in 0..count {
                output.push(val);
            }
            idx += 2;
        }
        if eof && idx < input.len() {
            return Err(IoError::new(
                IoErrorKind::UnexpectedEof,
                "RLE ストリームの末尾が 2 バイト組になっていません",
            ));
        }
        Ok(idx)
    }
}

struct XorDecoder {
    key: u8,
}

impl ContentDecoder for XorDecoder {
    fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, _eof: bool) -> IoResult<usize> {
        for &b in input {
            output.push(b ^ self.key);
        }
        Ok(input.len())
    }
}

fn rle_encode(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < src.len() {
        let byte = src[i];
        let mut count = 1u8;
        while i + (count as usize) < src.len() && src[i + (count as usize)] == byte && count < 255 {
            count += 1;
        }
        out.push(count);
        out.push(byte);
        i += count as usize;
    }
    out
}

fn xor_encode(src: &[u8], key: u8) -> Vec<u8> {
    src.iter().map(|&b| b ^ key).collect()
}

fn read_exact_body_sync(stream: &mut impl Read, buf: &mut Vec<u8>, len: usize) -> Vec<u8> {
    let mut body = Vec::with_capacity(len);
    let take = buf.len().min(len);
    if take > 0 {
        body.extend_from_slice(&buf[..take]);
        buf.drain(..take);
    }
    let mut tmp = [0u8; 2048];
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

fn read_chunked_body_sync(stream: &mut impl Read, buf: &mut Vec<u8>) -> Option<Vec<u8>> {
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

fn build_large_text() -> String {
    let mut text = String::new();
    for i in 0..240 {
        text.push_str(&format!(
            "行{:03}: AAAAAAAA-dotrs-圧縮展開検証テスト-日本語UTF8文字列!\n",
            i
        ));
    }
    text
}

pub fn run() {
    // 1. デコーダ登録バリデーション（トークン文字・identity 拒否）
    let bad_empty =
        HttpClient::builder().register_content_decoder("", || Ok(Box::new(RleDecoder::new())));
    let bad_space =
        HttpClient::builder().register_content_decoder("x rle", || Ok(Box::new(RleDecoder::new())));
    let bad_comma = HttpClient::builder()
        .register_content_decoder("gzip,br", || Ok(Box::new(RleDecoder::new())));
    let bad_crlf = HttpClient::builder()
        .register_content_decoder("gzip\r\n", || Ok(Box::new(RleDecoder::new())));
    let bad_identity = HttpClient::builder()
        .register_content_decoder("identity", || Ok(Box::new(RleDecoder::new())));
    let bad_identity_upper = HttpClient::builder()
        .register_content_decoder("IDENTITY", || Ok(Box::new(RleDecoder::new())));

    check(
        matches!(bad_empty, Err(HttpError::InvalidHeader(_)))
            && matches!(bad_space, Err(HttpError::InvalidHeader(_)))
            && matches!(bad_comma, Err(HttpError::InvalidHeader(_)))
            && matches!(bad_crlf, Err(HttpError::InvalidHeader(_)))
            && matches!(bad_identity, Err(HttpError::InvalidHeader(_)))
            && matches!(bad_identity_upper, Err(HttpError::InvalidHeader(_))),
        "System::Net::Http::ContentDecoder (登録名トークン検証・identity 上書き拒否)",
    );

    // 2. Accept-Encoding 自動付与・x-rle 一括展開・奇数チャンク境界ストリーミング展開・多段逆順展開
    let original_text = build_large_text();
    let original_bytes = original_text.as_bytes().to_vec();
    let rle_payload = Arc::new(rle_encode(&original_bytes));
    let multi_payload = Arc::new(xor_encode(&rle_payload, 0x5A));
    assert!(original_bytes.len() > 8192);

    let rle_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rle_addr = rle_listener.local_addr().unwrap();
    let rle_payload_bg = Arc::clone(&rle_payload);
    let multi_payload_bg = Arc::clone(&multi_payload);

    let rle_srv = dotrs_pal::spawn_thread(move || {
        let opts = Http1Options::new();
        // 接続 1: /ae-range, /ae-explicit, /rle/full, /rle/chunked-odd, /rle/multi, /rle/unknown (Keep-Alive)
        // 接続 2: /rle/truncated (途中で切れる不正 RLE)
        for conn_idx in 0..2 {
            let Ok((mut tcp, _)) = rle_listener.accept() else {
                break;
            };
            let mut buf = Vec::new();
            loop {
                let Ok(head) = read_request_head(&mut tcp, &mut buf, &opts) else {
                    break;
                };
                let ae = head.headers.get("Accept-Encoding").unwrap_or("");
                match head.raw_target.as_str() {
                    "/ae-range" => {
                        let has_range = head.headers.contains("Range");
                        let body = if has_range && ae.is_empty() {
                            b"range-ok".as_slice()
                        } else {
                            b"range-bad".as_slice()
                        };
                        let mut resp = HttpResponseHead::new(HttpStatusCode::OK);
                        resp.framing = BodyFraming::ContentLength(body.len() as u64);
                        let _ = write_response_head(&mut tcp, &resp);
                        let _ = tcp.write_all(body);
                    }
                    "/ae-explicit" => {
                        let body = if ae == "custom-enc" {
                            b"explicit-ok".as_slice()
                        } else {
                            b"explicit-bad".as_slice()
                        };
                        let mut resp = HttpResponseHead::new(HttpStatusCode::OK);
                        resp.framing = BodyFraming::ContentLength(body.len() as u64);
                        let _ = write_response_head(&mut tcp, &resp);
                        let _ = tcp.write_all(body);
                    }
                    "/rle/full" => {
                        if ae != "x-rle, x-xor" {
                            let mut resp = HttpResponseHead::new(HttpStatusCode::BAD_REQUEST);
                            resp.framing = BodyFraming::Empty;
                            let _ = write_response_head(&mut tcp, &resp);
                            break;
                        }
                        let mut resp = HttpResponseHead::new(HttpStatusCode::OK);
                        resp.framing = BodyFraming::ContentLength(rle_payload_bg.len() as u64);
                        let _ = resp
                            .headers
                            .set("Content-Type", "text/plain; charset=utf-8");
                        let _ = resp.headers.set("Content-Encoding", "x-rle");
                        if write_response_head(&mut tcp, &resp).is_err()
                            || tcp.write_all(&rle_payload_bg).is_err()
                        {
                            break;
                        }
                    }
                    "/rle/chunked-odd" => {
                        let mut resp = HttpResponseHead::new(HttpStatusCode::OK);
                        resp.framing = BodyFraming::Chunked;
                        let _ = resp.headers.set("Content-Encoding", "x-rle");
                        if write_response_head(&mut tcp, &resp).is_err() {
                            break;
                        }
                        // 1, 3, 5, 7 バイトの奇数チャンクに分割して 2 バイト組の境界跨ぎを誘発する
                        let odd_sizes = [1usize, 3, 5, 7, 1, 3, 5];
                        let mut pos = 0usize;
                        let mut step = 0usize;
                        while pos < rle_payload_bg.len() {
                            let sz =
                                odd_sizes[step % odd_sizes.len()].min(rle_payload_bg.len() - pos);
                            let chunk_hdr = format!("{:X}\r\n", sz);
                            let part = &rle_payload_bg[pos..pos + sz];
                            if tcp.write_all(chunk_hdr.as_bytes()).is_err()
                                || tcp.write_all(part).is_err()
                                || tcp.write_all(b"\r\n").is_err()
                            {
                                break;
                            }
                            let _ = tcp.flush();
                            pos += sz;
                            step += 1;
                        }
                        let _ = tcp.write_all(b"0\r\n\r\n");
                    }
                    "/rle/multi" => {
                        let mut resp = HttpResponseHead::new(HttpStatusCode::OK);
                        resp.framing = BodyFraming::ContentLength(multi_payload_bg.len() as u64);
                        let _ = resp
                            .headers
                            .set("Content-Encoding", "identity, x-rle, x-xor");
                        let _ = write_response_head(&mut tcp, &resp);
                        let _ = tcp.write_all(&multi_payload_bg);
                    }
                    "/rle/unknown" => {
                        let raw = b"raw-unregistered-bytes";
                        let mut resp = HttpResponseHead::new(HttpStatusCode::OK);
                        resp.framing = BodyFraming::ContentLength(raw.len() as u64);
                        let _ = resp.headers.set("Content-Encoding", "x-unknown");
                        let _ = write_response_head(&mut tcp, &resp);
                        let _ = tcp.write_all(raw);
                    }
                    "/rle/truncated" => {
                        let bad = [3u8, b'A', 5u8];
                        let mut resp = HttpResponseHead::new(HttpStatusCode::OK);
                        resp.framing = BodyFraming::ContentLength(bad.len() as u64);
                        resp.keep_alive = false;
                        let _ = resp.headers.set("Content-Encoding", "x-rle");
                        let _ = write_response_head(&mut tcp, &resp);
                        let _ = tcp.write_all(&bad);
                        let _ = tcp.flush();
                        break;
                    }
                    _ => break,
                }
                let _ = tcp.flush();
                if conn_idx == 1 {
                    break;
                }
            }
        }
    })
    .unwrap();

    let rle_base = format!("http://127.0.0.1:{}", rle_addr.port());
    let rle_client = HttpClient::builder()
        .base_address(&rle_base)
        .unwrap()
        .register_content_decoder("X-RLE", || Ok(Box::new(RleDecoder::new())))
        .unwrap()
        .register_content_decoder("x-xor", || Ok(Box::new(XorDecoder { key: 0x5A })))
        .unwrap()
        .build();

    let range_req = rle_client
        .new_request(HttpMethod::Get, "/ae-range")
        .unwrap()
        .with_header("Range", "bytes=0-15")
        .unwrap();
    let range_res = rle_client.send(range_req).unwrap();

    let explicit_req = rle_client
        .new_request(HttpMethod::Get, "/ae-explicit")
        .unwrap()
        .with_header("Accept-Encoding", "custom-enc")
        .unwrap();
    let explicit_res = rle_client.send(explicit_req).unwrap();

    let full_res = rle_client.get("/rle/full").unwrap();
    let full_ce_removed = !full_res.headers().contains("Content-Encoding");
    let full_cl_removed = !full_res.headers().contains("Content-Length");
    let full_text_ok = full_res.text().unwrap() == original_text;

    let (stream_bytes, stream_ce_removed, stream_cl_removed, idle_after_stream) =
        dotrs_async::block_on(async {
            let mut stream = rle_client
                .get_stream_async("/rle/chunked-odd")
                .await
                .unwrap();
            let ce_removed = !stream.headers().contains("Content-Encoding");
            let cl_removed = !stream.headers().contains("Content-Length");
            let mut out = Vec::new();
            let mut buf = [0u8; 777];
            loop {
                let n = stream.read_async(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            let idle = rle_client.idle_connection_count();
            drop(stream);
            (out, ce_removed, cl_removed, idle)
        });

    let multi_res = rle_client.get_string("/rle/multi").unwrap();
    let unknown_res = rle_client.get("/rle/unknown").unwrap();
    rle_client.clear_idle_connections();
    let truncated_res = rle_client.get("/rle/truncated");
    let _ = rle_srv.join();

    check(
        range_res.text().unwrap() == "range-ok"
            && explicit_res.text().unwrap() == "explicit-ok"
            && full_ce_removed
            && full_cl_removed
            && full_text_ok
            && stream_ce_removed
            && stream_cl_removed
            && stream_bytes == original_bytes
            && idle_after_stream == 1
            && multi_res == original_text
            && unknown_res.bytes() == b"raw-unregistered-bytes"
            && unknown_res.headers().get("Content-Encoding") == Some("x-unknown")
            && matches!(truncated_res, Err(HttpError::Io(ref e)) if e.kind() == IoErrorKind::UnexpectedEof),
        "System::Net::Http::ContentDecoder (Accept-Encoding制御・8KiB超一括/奇数境界ストリーミング・多段展開・未登録保持)",
    );

    // 3. Decompression Bomb 遮断（一括 BodyTooLarge ＆ ストリーミング InvalidData）と auto_decompress(false)
    let mut bomb_compressed = Vec::with_capacity(64);
    for _ in 0..32 {
        bomb_compressed.push(128u8);
        bomb_compressed.push(b'Z');
    }
    let bomb_bg = Arc::new(bomb_compressed.clone());

    let bomb_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bomb_addr = bomb_listener.local_addr().unwrap();
    let bomb_srv = dotrs_pal::spawn_thread(move || {
        let opts = Http1Options::new();
        for idx in 0..3 {
            let Ok((mut tcp, _)) = bomb_listener.accept() else {
                break;
            };
            let mut buf = Vec::new();
            let Ok(head) = read_request_head(&mut tcp, &mut buf, &opts) else {
                continue;
            };
            let ae_absent = !head.headers.contains("Accept-Encoding");
            let mut resp = HttpResponseHead::new(HttpStatusCode::OK);
            resp.framing = BodyFraming::ContentLength(bomb_bg.len() as u64);
            let _ = resp.headers.set("Content-Encoding", "x-rle");
            if idx == 2 && !ae_absent {
                resp.status_code = HttpStatusCode::BAD_REQUEST;
            }
            let _ = write_response_head(&mut tcp, &resp);
            let _ = tcp.write_all(&bomb_bg);
            let _ = tcp.flush();
        }
    })
    .unwrap();

    let bomb_url = format!("http://127.0.0.1:{}/bomb", bomb_addr.port());
    let limited_client = HttpClient::builder()
        .http1_options(Http1Options::new().with_max_body_bytes(512))
        .register_content_decoder("x-rle", || Ok(Box::new(RleDecoder::new())))
        .unwrap()
        .build();

    let full_bomb_res = limited_client.get(&bomb_url);
    let stream_bomb_res = dotrs_async::block_on(async {
        let mut s = limited_client.get_stream_async(&bomb_url).await.unwrap();
        let mut buf = [0u8; 256];
        s.read_async(&mut buf).await
    });
    let idle_after_bomb = limited_client.idle_connection_count();

    let no_decomp_client = HttpClient::builder()
        .register_content_decoder("x-rle", || Ok(Box::new(RleDecoder::new())))
        .unwrap()
        .auto_decompress(false)
        .build();
    let raw_res = no_decomp_client.get(&bomb_url).unwrap();
    let _ = bomb_srv.join();

    check(
        matches!(full_bomb_res, Err(HttpError::BodyTooLarge))
            && matches!(stream_bomb_res, Err(ref e) if e.kind() == IoErrorKind::InvalidData)
            && idle_after_bomb == 0
            && raw_res.status_code() == HttpStatusCode::OK
            && raw_res.headers().get("Content-Encoding") == Some("x-rle")
            && raw_res.headers().content_length().ok().flatten() == Some(64)
            && raw_res.bytes() == bomb_compressed.as_slice(),
        "System::Net::Http::ContentDecoder (展開爆弾 64B->4KiB 遮断・auto_decompress(false) 生バイト保持)",
    );

    // 4. MultipartFormDataContent（インジェクション拒否・日本語・エスケープ・固定長/chunked ストリーム連結）
    let mut empty_mp = MultipartFormDataContent::with_boundary("fixed-boundary-123").unwrap();
    empty_mp.add_text("field", "hello").unwrap();
    let mem_content = empty_mp.to_http_content().unwrap();
    let mem_ok = mem_content.content_type()
        == Some("multipart/form-data; boundary=fixed-boundary-123")
        && mem_content.as_str().unwrap().contains("name=\"field\"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n--fixed-boundary-123--\r\n");

    let mut inj_mp = MultipartFormDataContent::with_boundary("b1").unwrap();
    let bad_b_empty = MultipartFormDataContent::with_boundary("").is_err();
    let bad_b_len = MultipartFormDataContent::with_boundary(&"a".repeat(71)).is_err();
    let bad_b_crlf = MultipartFormDataContent::with_boundary("abc\r\ndef").is_err();
    let bad_b_quote = MultipartFormDataContent::with_boundary("abc\"def").is_err();
    let bad_b_semi = MultipartFormDataContent::with_boundary("abc;def").is_err();
    let bad_b_space = MultipartFormDataContent::with_boundary("abc ").is_err();
    let bad_name_crlf = inj_mp.add_text("bad\r\nname", "v").is_err();
    let bad_fname_crlf = inj_mp
        .add_bytes("f", Some("evil\r\n.txt"), None, b"1".to_vec())
        .is_err();
    let bad_ct_nul = inj_mp
        .add_bytes("f", None, Some("text/plain\0"), b"1".to_vec())
        .is_err();

    let mut sized_mp = MultipartFormDataContent::create().unwrap();
    let sized_boundary = String::from(sized_mp.boundary());
    let stream_part_bytes = b"stream-part-binary-\x01\x02\x03-data".to_vec();
    sized_mp
        .add_text("title", "こんにちは世界")
        .unwrap()
        .add_bytes(
            "bin",
            Some("a\"b\\c.bin"),
            Some("application/x-bin"),
            vec![0x00, 0xFF, 0x10, 0x20],
        )
        .unwrap()
        .add_stream(
            "upload",
            Some("chunk.dat"),
            Some("application/octet-stream"),
            StreamContent::from_sized_reader(
                Cursor::new(stream_part_bytes.clone()),
                stream_part_bytes.len() as u64,
            ),
        )
        .unwrap();

    let stream_to_mem_rejected = matches!(
        sized_mp.to_http_content(),
        Err(HttpError::Io(ref e)) if e.kind() == IoErrorKind::InvalidInput
    );

    let mut expected_sized_body = Vec::new();
    expected_sized_body.extend_from_slice(
        format!(
            "--{}\r\nContent-Disposition: form-data; name=\"title\"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
            sized_boundary, "こんにちは世界"
        )
        .as_bytes(),
    );
    expected_sized_body.extend_from_slice(
        format!(
            "--{}\r\nContent-Disposition: form-data; name=\"bin\"; filename=\"a\\\"b\\\\c.bin\"\r\nContent-Type: application/x-bin\r\n\r\n",
            sized_boundary
        )
        .as_bytes(),
    );
    expected_sized_body.extend_from_slice(&[0x00, 0xFF, 0x10, 0x20]);
    expected_sized_body.extend_from_slice(b"\r\n");
    expected_sized_body.extend_from_slice(
        format!(
            "--{}\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"chunk.dat\"\r\nContent-Type: application/octet-stream\r\n\r\n",
            sized_boundary
        )
        .as_bytes(),
    );
    expected_sized_body.extend_from_slice(&stream_part_bytes);
    expected_sized_body.extend_from_slice(format!("\r\n--{}--\r\n", sized_boundary).as_bytes());
    let expected_sized_ct = format!("multipart/form-data; boundary={}", sized_boundary);

    let mut chunked_mp = MultipartFormDataContent::with_boundary("chunk-mp-01").unwrap();
    chunked_mp
        .add_text("mode", "chunked")
        .unwrap()
        .add_stream(
            "stream",
            None,
            Some("text/plain"),
            StreamContent::from_reader(Cursor::new(b"unknown-len-stream".to_vec())),
        )
        .unwrap();
    let expected_chunked_body = concat!(
        "--chunk-mp-01\r\nContent-Disposition: form-data; name=\"mode\"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nchunked\r\n",
        "--chunk-mp-01\r\nContent-Disposition: form-data; name=\"stream\"\r\nContent-Type: text/plain\r\n\r\nunknown-len-stream\r\n",
        "--chunk-mp-01--\r\n"
    )
    .as_bytes()
    .to_vec();

    let mp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mp_addr = mp_listener.local_addr().unwrap();
    let exp_sized_ct_bg = expected_sized_ct.clone();
    let exp_sized_body_bg = expected_sized_body.clone();
    let exp_chunked_body_bg = expected_chunked_body.clone();

    let mp_srv = dotrs_pal::spawn_thread(move || {
        let opts = Http1Options::new();
        let (mut tcp, _) = mp_listener.accept().unwrap();
        let mut buf = Vec::new();
        for _ in 0..2 {
            let Ok(head) = read_request_head(&mut tcp, &mut buf, &opts) else {
                break;
            };
            let ct = head.headers.content_type().unwrap_or("");
            match head.raw_target.as_str() {
                "/mp-sized" => {
                    let ok = if let BodyFraming::ContentLength(len) = head.framing {
                        let body = read_exact_body_sync(&mut tcp, &mut buf, len as usize);
                        ct == exp_sized_ct_bg
                            && len as usize == exp_sized_body_bg.len()
                            && body == exp_sized_body_bg
                    } else {
                        false
                    };
                    let msg = if ok {
                        b"sized-ok".as_slice()
                    } else {
                        b"sized-bad".as_slice()
                    };
                    let mut resp = HttpResponseHead::new(HttpStatusCode::OK);
                    resp.framing = BodyFraming::ContentLength(msg.len() as u64);
                    let _ = write_response_head(&mut tcp, &resp);
                    let _ = tcp.write_all(msg);
                }
                "/mp-chunked" => {
                    let ok = if head.framing == BodyFraming::Chunked {
                        read_chunked_body_sync(&mut tcp, &mut buf)
                            .is_some_and(|b| b == exp_chunked_body_bg)
                            && ct == "multipart/form-data; boundary=chunk-mp-01"
                    } else {
                        false
                    };
                    let msg = if ok {
                        b"chunked-ok".as_slice()
                    } else {
                        b"chunked-bad".as_slice()
                    };
                    let mut resp = HttpResponseHead::new(HttpStatusCode::OK);
                    resp.framing = BodyFraming::ContentLength(msg.len() as u64);
                    let _ = write_response_head(&mut tcp, &resp);
                    let _ = tcp.write_all(msg);
                }
                _ => break,
            }
            let _ = tcp.flush();
        }
    })
    .unwrap();

    let mp_client = HttpClient::builder()
        .base_address(&format!("http://127.0.0.1:{}", mp_addr.port()))
        .unwrap()
        .build();
    let req_sized = mp_client
        .new_request(HttpMethod::Post, "/mp-sized")
        .unwrap()
        .with_multipart(sized_mp)
        .unwrap();
    let res_sized = mp_client.send(req_sized).unwrap();

    let req_chunked = mp_client
        .new_request(HttpMethod::Post, "/mp-chunked")
        .unwrap()
        .with_multipart(chunked_mp)
        .unwrap();
    let res_chunked = mp_client.send(req_chunked).unwrap();
    let _ = mp_srv.join();

    check(
        mem_ok
            && bad_b_empty
            && bad_b_len
            && bad_b_crlf
            && bad_b_quote
            && bad_b_semi
            && bad_b_space
            && bad_name_crlf
            && bad_fname_crlf
            && bad_ct_nul
            && stream_to_mem_rejected
            && res_sized.text().unwrap() == "sized-ok"
            && res_chunked.text().unwrap() == "chunked-ok",
        "System::Net::Http::MultipartFormDataContent (日本語・\"/\\エスケープ・固定長/chunked連結・インジェクション拒否)",
    );
}
