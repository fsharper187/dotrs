use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use dotrs_async::block_on;
use dotrs_core::System::Collections::Dictionary;
use dotrs_core::System::IO::{Cursor, Read, Seek, Write};
use dotrs_core::System::Text::Json::{
    JsonErrorKind, JsonOptions, JsonSerializer, JsonValue, JsonValueKind, impl_json_struct, json,
};
use dotrs_core::System::{Console, Guid, UtcDateTime};
use dotrs_net::System::Net::Http::{HttpClient, HttpStatusCode};
use dotrs_net::System::Net::Security::{TlsServerConfig, TlsStream};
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
struct CreateOrderRequest {
    customer_id: Guid,
    item_name: String,
    quantity: u32,
    coupon_code: Option<String>,
}

impl_json_struct!(CreateOrderRequest {
    customer_id => "customerId": Guid,
    item_name => "itemName": String,
    quantity: u32,
    coupon_code => "couponCode": Option<String>,
});

#[derive(Clone, Debug, PartialEq, Eq)]
struct OrderResponse {
    order_id: u64,
    accepted_at: UtcDateTime,
    total_yen: u64,
    applied_coupon: Option<String>,
}

impl_json_struct!(OrderResponse {
    order_id => "orderId": u64,
    accepted_at => "acceptedAt": UtcDateTime,
    total_yen => "totalYen": u64,
    applied_coupon => "appliedCoupon": Option<String>,
});

fn read_mock_http_request<R: Read>(stream: &mut R, buf: &mut Vec<u8>) -> Option<(String, Vec<u8>)> {
    let mut temp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut temp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&temp[..n]);
    };

    let head = String::from_utf8(buf[..header_end].to_vec()).ok()?;
    buf.drain(..header_end);

    let mut content_len = 0usize;
    for line in head.split("\r\n").skip(1) {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("Content-Length")
        {
            content_len = val.trim().parse::<usize>().unwrap_or(0);
        }
    }

    let mut body = Vec::with_capacity(content_len);
    let take = buf.len().min(content_len);
    if take > 0 {
        body.extend_from_slice(&buf[..take]);
        buf.drain(..take);
    }
    while body.len() < content_len {
        let rem = (content_len - body.len()).min(temp.len());
        let n = stream.read(&mut temp[..rem]).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&temp[..n]);
    }

    Some((head, body))
}

fn write_mock_json_response<W: Write>(
    stream: &mut W,
    status_line: &str,
    json_body: &str,
    keep_alive: bool,
) {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let wire = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n{json_body}",
        json_body.len()
    );
    let _ = stream.write_all(wire.as_bytes());
    let _ = stream.flush();
}

pub fn run() {
    // 1. RFC 8259 構文解析・エスケープ・UTF-16 サロゲートペア・64bit 整数境界の検証
    let raw_json = r#"{
        "title": "行1\n行2\t\"引用\"\\スラッシュ\/",
        "jp": "\u65E5\u672C\u8A9E",
        "rocket": "\uD83D\uDE80",
        "minI64": -9223372036854775808,
        "maxU64": 18446744073709551615,
        "ratio": 2.5e-2,
        "flags": [true, false, null]
    }"#;

    let parsed = JsonValue::parse(raw_json).expect("有効な JSON の解析に失敗しました");
    check(
        parsed.kind() == JsonValueKind::Object
            && parsed["title"].as_str() == Some("行1\n行2\t\"引用\"\\スラッシュ/")
            && parsed["jp"].as_str() == Some("日本語")
            && parsed["rocket"].as_str() == Some("🚀")
            && parsed["minI64"].as_i64() == Some(i64::MIN)
            && parsed["maxU64"].as_u64() == Some(u64::MAX)
            && parsed["ratio"].as_f64() == Some(0.025)
            && parsed["flags"][0].as_bool() == Some(true)
            && parsed["flags"][2].is_null()
            && parsed["nonExistent"]["deep"][99].is_null(),
        "System::Text::Json::JsonValue (RFC 8259 解析・サロゲートペア・64bit整数)",
    );

    // 2. 不正 JSON の厳格な拒否・ネスト上限・JSONC オプション（コメント・末尾カンマ）検証
    let bad_surrogate = JsonValue::parse(r#"{"bad": "\uD83D\u0041"}"#).unwrap_err();
    let bad_ctrl = JsonValue::parse("{\"bad\": \"raw\nnewline\"}").unwrap_err();
    let bad_leading_zero = JsonValue::parse(r#"{"n": 01}"#).unwrap_err();
    let bad_trailing_comma = JsonValue::parse(r#"[1, 2,]"#).unwrap_err();
    let bad_nan = JsonSerializer::serialize(&f64::NAN).unwrap_err();

    let mut deep_json = String::new();
    for _ in 0..70 {
        deep_json.push('[');
    }
    for _ in 0..70 {
        deep_json.push(']');
    }
    let bad_depth = JsonValue::parse(&deep_json).unwrap_err();

    let jsonc_text = r#"{
        // 単一行コメント
        "port": 8080, /* ブロックコメント */
        "features": ["tls", "json",],
    }"#;
    let jsonc_opts = JsonOptions::new()
        .with_allow_comments(true)
        .with_allow_trailing_commas(true);
    let jsonc_val = JsonValue::parse_with_options(jsonc_text, &jsonc_opts)
        .expect("JSONC オプション付き解析に失敗しました");

    check(
        *bad_surrogate.kind() == JsonErrorKind::InvalidUnicodeEscape
            && *bad_ctrl.kind() == JsonErrorKind::UnexpectedControlChar
            && bad_ctrl.line() == 1
            && *bad_leading_zero.kind() == JsonErrorKind::InvalidNumber
            && *bad_trailing_comma.kind() == JsonErrorKind::TrailingComma
            && *bad_nan.kind() == JsonErrorKind::NonFiniteNumber
            && *bad_depth.kind() == JsonErrorKind::MaxDepthExceeded
            && jsonc_val["port"].as_u64() == Some(8080)
            && jsonc_val["features"][1].as_str() == Some("json"),
        "System::Text::Json エラー検証 (不正サロゲート・NaN・深さ制限) と JSONC 対応",
    );

    // 3. json! マクロ・整形出力・Dictionary / Guid / UtcDateTime / IO ストリーム往復検証
    let fixed_guid = Guid::try_parse("550e8400-e29b-41d4-a716-446655440000").unwrap();
    let fixed_time = UtcDateTime::from_ymd_hms_nano(2026, 12, 2, 6, 30, 0, 123_000_000).unwrap();

    let built = json!({
        "service": "dotrs",
        "version": 1,
        "guid": fixed_guid,
        "timestamp": fixed_time,
        "items": [10, -20, 3.0],
        "emptyArr": [],
        "meta": {
            "enabled": true,
            "remark": null,
        },
    });
    let pretty = built.to_string_pretty();
    let reparsed = JsonValue::parse(&pretty).expect("整形済み JSON の再解析に失敗しました");

    let mut dict: Dictionary<String, Vec<i32>> = Dictionary::new();
    dict.insert(String::from("odds"), vec![1, 3, 5]);
    dict.insert(String::from("evens"), vec![2, 4]);

    let mut mem_stream = Cursor::new(Vec::new());
    JsonSerializer::serialize_to_writer(&mut mem_stream, &dict).unwrap();
    mem_stream.rewind().unwrap();
    let restored_dict: Dictionary<String, Vec<i32>> =
        JsonSerializer::deserialize_from_reader(&mut mem_stream).unwrap();

    check(
        pretty.contains("\n  \"service\": \"dotrs\"") && reparsed == built && restored_dict == dict,
        "System::Text::Json::json! / 整形出力 / Dictionary・Guid・UtcDateTime 往復",
    );

    // 4. impl_json_struct! マクロによる構造体シリアライズ・Option フィールド省略の検証
    let req_model = CreateOrderRequest {
        customer_id: fixed_guid,
        item_name: String::from("Rust 標準ライブラリ実践"),
        quantity: 2,
        coupon_code: None,
    };
    let encoded_req = JsonSerializer::serialize(&req_model).unwrap();
    let decoded_req: CreateOrderRequest = JsonSerializer::deserialize(&encoded_req).unwrap();

    // JSON 側で Optional フィールド ("couponCode") 自体が省略されているケース
    let omitted_json =
        r#"{"customerId":"550e8400-e29b-41d4-a716-446655440000","itemName":"Book","quantity":1}"#;
    let omitted_decoded: CreateOrderRequest = JsonSerializer::deserialize(omitted_json).unwrap();
    let missing_required =
        JsonSerializer::deserialize::<CreateOrderRequest>(r#"{"quantity":1}"#).unwrap_err();

    check(
        encoded_req.contains("\"customerId\":")
            && decoded_req == req_model
            && omitted_decoded.coupon_code.is_none()
            && omitted_decoded.item_name == "Book"
            && *missing_required.kind() == JsonErrorKind::MissingField("customerId"),
        "System::Text::Json::impl_json_struct! (構造体変換・Option省略・必須検証)",
    );

    // 5. HttpClient 同期 JSON 送受信（POST / GET / エラーハンドリング / Keep-Alive 再利用）
    let listener = TcpListener::bind("127.0.0.1:0").expect("HTTP JSON テスト待受に失敗しました");
    let addr = listener.local_addr().unwrap();
    let accepted_http = Arc::new(AtomicUsize::new(0));
    let accepted_http_srv = Arc::clone(&accepted_http);

    let server_handle = dotrs_pal::spawn_thread(move || {
        let (mut stream, _) = listener.accept().unwrap();
        accepted_http_srv.fetch_add(1, Ordering::SeqCst);
        let mut read_buf = Vec::new();

        // 1リクエスト目: POST /api/orders
        let (head1, body1) = read_mock_http_request(&mut stream, &mut read_buf).unwrap();
        let has_json_ct = head1
            .lines()
            .any(|l| l.eq_ignore_ascii_case("Content-Type: application/json; charset=utf-8"));
        let incoming: CreateOrderRequest = JsonSerializer::deserialize_bytes(&body1).unwrap();
        let resp1 = OrderResponse {
            order_id: 101,
            accepted_at: UtcDateTime::from_ymd_hms(2026, 12, 2, 7, 0, 0).unwrap(),
            total_yen: if has_json_ct {
                (incoming.quantity as u64) * 1_500
            } else {
                0
            },
            applied_coupon: incoming.coupon_code,
        };
        write_mock_json_response(
            &mut stream,
            "201 Created",
            &JsonSerializer::serialize(&resp1).unwrap(),
            true,
        );

        // 2リクエスト目 (同一 Keep-Alive 接続): GET /api/orders/101
        let (head2, _) = read_mock_http_request(&mut stream, &mut read_buf).unwrap();
        if head2.starts_with("GET /api/orders/101 ") {
            write_mock_json_response(
                &mut stream,
                "200 OK",
                &JsonSerializer::serialize(&resp1).unwrap(),
                true,
            );
        }

        // 3リクエスト目 (同一 Keep-Alive 接続): GET /api/broken -> 壊れた JSON を返す
        let _ = read_mock_http_request(&mut stream, &mut read_buf).unwrap();
        write_mock_json_response(&mut stream, "200 OK", "{broken_json", false);
    })
    .unwrap();

    let client = HttpClient::builder()
        .base_address(&format!("http://127.0.0.1:{}", addr.port()))
        .unwrap()
        .build();

    let order_req = CreateOrderRequest {
        customer_id: fixed_guid,
        item_name: String::from("USB-C Cable"),
        quantity: 3,
        coupon_code: Some(String::from("WINTER10")),
    };
    let created: OrderResponse = client.post_json("/api/orders", &order_req).unwrap();
    let fetched: OrderResponse = client.get_json("/api/orders/101").unwrap();
    let broken_err = client.get_json::<OrderResponse>("/api/broken").unwrap_err();
    server_handle.join();

    check(
        created.order_id == 101
            && created.total_yen == 4_500
            && created.applied_coupon.as_deref() == Some("WINTER10")
            && fetched == created
            && broken_err.json_error().is_some()
            && accepted_http.load(Ordering::SeqCst) == 1,
        "System::Net::Http::HttpClient 同期 JSON 送受信 (post_json / get_json / Keep-Alive)",
    );

    // 6. HttpClient 非同期 HTTPS JSON 送受信（TLS 暗号化 + post_json_async / get_json_async）
    let tls_cfg = TlsServerConfig::self_signed("CN=localhost").unwrap();
    let tls_listener =
        TcpListener::bind("127.0.0.1:0").expect("HTTPS JSON テスト待受に失敗しました");
    let tls_port = tls_listener.local_addr().unwrap().port();

    let tls_server = dotrs_pal::spawn_thread(move || {
        let (tcp, _) = tls_listener.accept().unwrap();
        let mut tls = TlsStream::accept(tcp, &tls_cfg).unwrap();
        let mut read_buf = Vec::new();

        // 1リクエスト目: PUT /v1/config
        let (_, body1) = read_mock_http_request(&mut tls, &mut read_buf).unwrap();
        let mut doc = JsonValue::parse_bytes(&body1).unwrap();
        if let Some(obj) = doc.as_object_mut() {
            obj.insert("saved", true);
        }
        write_mock_json_response(&mut tls, "200 OK", &doc.to_json_string(), true);

        // 2リクエスト目: GET /v1/missing -> 404 Not Found
        let _ = read_mock_http_request(&mut tls, &mut read_buf).unwrap();
        write_mock_json_response(&mut tls, "404 Not Found", r#"{"error":"not_found"}"#, false);
        let _ = tls.shutdown_tls();
    })
    .unwrap();

    let https_client = HttpClient::builder()
        .base_address(&format!("https://localhost:{tls_port}"))
        .unwrap()
        .danger_accept_invalid_certs(true)
        .build();

    let (put_res, status_404) = block_on(async {
        let payload = json!({ "mode": "production", "workers": 4 });
        let updated: JsonValue = https_client
            .put_json_async("/v1/config", &payload)
            .await
            .unwrap();
        let err = https_client
            .get_json_async::<JsonValue>("/v1/missing")
            .await
            .unwrap_err();
        (updated, err.status_code())
    });
    tls_server.join();

    check(
        put_res["mode"].as_str() == Some("production")
            && put_res["workers"].as_u64() == Some(4)
            && put_res["saved"].as_bool() == Some(true)
            && status_404 == Some(HttpStatusCode::NOT_FOUND),
        "System::Net::Http::HttpClient 非同期 HTTPS JSON 送受信 (put_json_async / 404検出)",
    );
}
