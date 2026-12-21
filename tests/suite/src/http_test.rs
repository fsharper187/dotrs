use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use dotrs_core::System::Console;
use dotrs_core::System::IO::{
    AsyncRead, AsyncWrite, Directory, File, MAIN_SEPARATOR, PathBuf, Read, TempDirectory, Write,
};
use dotrs_net::System::Net::Http::{
    Http1Options, HttpContent, HttpHeaders, HttpMethod, HttpRequestMessage, HttpStatusCode,
    HttpVersion, read_response, read_response_async, write_request, write_request_async,
};
use dotrs_net::System::Net::Security::{TlsClientConfig, TlsServerConfig, TlsStream};
use dotrs_net::System::Net::Sockets::{TcpListener, TcpStream};
use dotrs_net::System::{QueryParams, Uri, UriBuilder, UriError};

fn check(condition: bool, name: &str) {
    if !condition {
        Console::write("FAIL: ");
        Console::write_line(name);
        dotrs_pal::exit_process(1);
    }
    Console::write("PASS: ");
    Console::write_line(name);
}

fn read_until_double_crlf(stream: &mut impl Read, buf: &mut Vec<u8>) -> usize {
    let mut temp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return pos + 4;
        }
        let n = stream.read(&mut temp).expect("サーバー側 read 失敗");
        if n == 0 {
            return buf.len();
        }
        buf.extend_from_slice(&temp[..n]);
    }
}

pub fn run() {
    // 1. System::Uri の解析・正規化・IPv6・相対 URI 解決・パーセントエンコード検証
    let uri = Uri::parse("HTTPS://Example.COM:8443/api/v1/items?page=2&lang=ja#top")
        .expect("Uri::parse 失敗");
    let default_https = Uri::parse("https://example.com:443").expect("default_https 失敗");
    let ipv6_uri = Uri::parse("http://[::1]:8080/health").expect("ipv6_uri 失敗");

    let resolved_rel = uri
        .resolve("../users?active=true")
        .expect("相対 URI 解決失敗");
    let resolved_query_url = uri
        .resolve("/login?redirect=https://other.example/home")
        .expect("クエリ内 URL を含む相対解決失敗");

    let raw_param = "日本語 & Rust=100%";
    let encoded_param = Uri::encode_component(raw_param);
    let decoded_param = Uri::decode_component(&encoded_param).expect("decode_component 失敗");
    let crlf_uri_rejected = Uri::parse("http://example.com/test\r\nEvil: 1").is_err();
    let empty_port_slash = Uri::parse("http://example.com:/").expect("空ポート / 失敗");
    let empty_port_no_slash = Uri::parse("http://example.com:").expect("空ポート失敗");
    let empty_port_ipv6 = Uri::parse("http://[::1]:/").expect("空ポート IPv6 失敗");
    let invalid_port_alpha =
        Uri::parse("http://example.com:abc/").err() == Some(UriError::InvalidPort);
    let invalid_port_range =
        Uri::parse("http://example.com:65536/").err() == Some(UriError::InvalidPort);
    let empty_host_colon = Uri::parse("http://:/").err() == Some(UriError::EmptyHost);

    check(
        uri.scheme() == "https"
            && uri.is_https()
            && uri.host() == "example.com"
            && uri.port() == Some(8443)
            && uri.host_header() == "example.com:8443"
            && uri.path() == "/api/v1/items"
            && uri.query() == Some("page=2&lang=ja")
            && uri.path_and_query() == "/api/v1/items?page=2&lang=ja"
            && uri.fragment() == Some("top")
            && default_https.path() == "/"
            && default_https.host_header() == "example.com"
            && default_https.port_or_default() == Some(443)
            && ipv6_uri.host() == "::1"
            && ipv6_uri.host_header() == "[::1]:8080"
            && resolved_rel.as_str() == "https://example.com:8443/api/users?active=true"
            && resolved_query_url.as_str()
                == "https://example.com:8443/login?redirect=https://other.example/home"
            && decoded_param == raw_param
            && crlf_uri_rejected
            && empty_port_slash.as_str() == "http://example.com/"
            && empty_port_slash.port().is_none()
            && empty_port_slash.port_or_default() == Some(80)
            && empty_port_no_slash.as_str() == "http://example.com/"
            && empty_port_no_slash.port().is_none()
            && empty_port_no_slash.port_or_default() == Some(80)
            && empty_port_ipv6.as_str() == "http://[::1]/"
            && empty_port_ipv6.host() == "::1"
            && empty_port_ipv6.port().is_none()
            && empty_port_ipv6.port_or_default() == Some(80)
            && invalid_port_alpha
            && invalid_port_range
            && empty_host_colon,
        "System::Uri (正規化・空ポートRFC3986・IPv6・相対解決・パーセント変換・CRLF遮断)",
    );

    // 1-2. UriBuilder / QueryParams / ws://・wss:// / file:// パス相互変換検証
    let mut builder = UriBuilder::new();
    builder
        .scheme("HTTPS")
        .host("2001:db8::1")
        .port(Some(8443))
        .clear_path_segments()
        .append_path_segment("api")
        .append_path_segment("a/b")
        .append_path_segment("日本語 パス")
        .add_query_param("q", "Rust 標準 & a=b")
        .add_query_param("tag", "old")
        .add_query_param("tag", "dup")
        .set_query_param("tag", "new+v1")
        .fragment(Some("sec-1"));
    let built_uri = builder.build().expect("UriBuilder::build 失敗");
    let parsed_qp = built_uri.query_params().expect("query_params 失敗");

    let form_qp = QueryParams::parse_form_urlencoded(
        "msg=hello+world%21&k=%E6%97%A5%E6%9C%AC%E8%AA%9E&plus=1%2B1",
    )
    .expect("parse_form_urlencoded 失敗");
    let url_qp = QueryParams::parse("?msg=hello+world%21&flag").expect("QueryParams::parse 失敗");
    let ws_uri = Uri::parse("ws://localhost/stream").expect("ws_uri 失敗");
    let wss_uri = Uri::parse("wss://localhost/stream").expect("wss_uri 失敗");
    let crlf_builder_rejected = UriBuilder::new().host("example.com\r\n").build().is_err();

    check(
        built_uri.scheme() == "https"
            && built_uri.host() == "2001:db8::1"
            && built_uri.port() == Some(8443)
            && built_uri.host_header() == "[2001:db8::1]:8443"
            && built_uri.path() == "/api/a%2Fb/%E6%97%A5%E6%9C%AC%E8%AA%9E%20%E3%83%91%E3%82%B9"
            && built_uri.fragment() == Some("sec-1")
            && parsed_qp.get("q") == Some("Rust 標準 & a=b")
            && parsed_qp.get_all("tag") == ["new+v1"]
            && form_qp.get("msg") == Some("hello world!")
            && form_qp.get("k") == Some("日本語")
            && form_qp.get("plus") == Some("1+1")
            && url_qp.get("msg") == Some("hello+world!")
            && url_qp.get("flag") == Some("")
            && ws_uri.is_ws()
            && !ws_uri.is_wss()
            && ws_uri.port_or_default() == Some(80)
            && wss_uri.is_wss()
            && wss_uri.port_or_default() == Some(443)
            && crlf_builder_rejected,
        "System::UriBuilder / QueryParams / ws://・wss:// (組み立て・フォームデコード・IPv6)",
    );

    let temp_dir = TempDirectory::create().expect("TempDirectory::create 失敗");
    let sub_dir = temp_dir.path().join("日本語 フォルダ");
    Directory::create_all(&sub_dir).expect("日本語サブディレクトリ作成失敗");
    let target_file = sub_dir.join("サンプル 100% ファイル.txt");
    File::write_all_text(&target_file, "file URI 往復テストOK").expect("テストファイル書込失敗");

    let file_uri = Uri::from_file_path(&target_file).expect("from_file_path 失敗");
    let restored_path = file_uri.to_file_path().expect("to_file_path 失敗");
    let restored_text = File::read_all_text(&restored_path).expect("復元パスからの読込失敗");

    let mut file_builder = UriBuilder::from_uri(&file_uri);
    file_builder.fragment(Some("line10"));
    let rebuilt_file_uri = file_builder
        .build()
        .expect("file:// UriBuilder::build 失敗");
    let rebuilt_path = rebuilt_file_uri
        .to_file_path()
        .expect("rebuilt to_file_path 失敗");

    let platform_file_ok = if MAIN_SEPARATOR == '\\' {
        let slash_drive = PathBuf::from("C:/dir/日本語 100%.txt");
        let slash_uri = Uri::from_file_path(&slash_drive).expect("C:/ from_file_path 失敗");
        let slash_back = slash_uri.to_file_path().expect("C:/ to_file_path 失敗");
        let unc_path = PathBuf::from(r"\\fileserver\share\日本語 100%.txt");
        let unc_uri = Uri::from_file_path(&unc_path).expect("UNC from_file_path 失敗");
        let unc_back = unc_uri.to_file_path().expect("UNC to_file_path 失敗");
        let unc_no_share_err = Uri::from_file_path(r"\\fileserver\").err()
            == Some(UriError::InvalidFilePath)
            && Uri::from_file_path(r"\\fileserver").err() == Some(UriError::InvalidFilePath);
        slash_back.as_str() == r"C:\dir\日本語 100%.txt"
            && unc_uri.host() == "fileserver"
            && unc_back == unc_path
            && unc_no_share_err
    } else {
        let remote_file_uri =
            Uri::parse("file://fileserver/share/a.txt").expect("remote file URI 解析失敗");
        remote_file_uri.to_file_path().err() == Some(UriError::InvalidFilePath)
    };

    let file_err_ok = Uri::from_file_path("relative/sample.txt").err()
        == Some(UriError::InvalidFilePath)
        && Uri::from_file_path("").err() == Some(UriError::InvalidFilePath)
        && Uri::from_file_path("/tmp/bad\0name").err() == Some(UriError::InvalidFilePath)
        && Uri::parse("file:///tmp/bad%00name")
            .and_then(|u| u.to_file_path())
            .err()
            == Some(UriError::InvalidFilePath)
        && uri.to_file_path().err() == Some(UriError::InvalidFilePath)
        && Uri::parse("http:///tmp/a.txt").err() == Some(UriError::EmptyHost);

    check(
        file_uri.is_file()
            && restored_path == target_file
            && rebuilt_path == target_file
            && restored_text == "file URI 往復テストOK"
            && platform_file_ok
            && file_err_ok,
        "System::Uri::from_file_path / to_file_path (空白・日本語・%往復・異常系拒否)",
    );

    // 2. HttpHeaders・HttpContent・CRLF ヘッダーインジェクション遮断の検証
    let mut headers = HttpHeaders::new();
    headers.try_add("Set-Cookie", "sid=abc").unwrap();
    headers.try_add("set-cookie", "theme=dark").unwrap();
    headers.set("X-Api-Key", "old").unwrap();
    headers.set("x-api-key", "new-secret").unwrap();

    let crlf_header_rejected = headers.try_add("X-Inject", "ok\r\nInjected: yes").is_err();
    let cookies: Vec<&str> = headers.get_all("SET-COOKIE").collect();
    let form = HttpContent::form_url_encoded(&[("q", "Rust 標準"), ("page", "1")]);

    check(
        cookies == ["sid=abc", "theme=dark"]
            && headers.get("X-API-KEY") == Some("new-secret")
            && crlf_header_rejected
            && form.content_type() == Some("application/x-www-form-urlencoded")
            && form.as_str().unwrap() == "q=Rust%20%E6%A8%99%E6%BA%96&page=1",
        "System::Net::Http::HttpHeaders / HttpContent (複数値・大文字小文字非区別・CRLF遮断)",
    );

    // 3. 同期 HTTP/1.1 通信 (同一 TCP 接続上での POST + HEAD Keep-Alive 連続送受信)
    let sync_listener = TcpListener::bind("127.0.0.1:0").expect("sync_listener bind 失敗");
    let sync_addr = sync_listener.local_addr().expect("local_addr 取得失敗");

    let sync_srv = dotrs_pal::spawn_thread(move || {
        let (mut srv_stream, _) = sync_listener.accept().expect("accept 失敗");
        let mut srv_buf = Vec::new();

        // 1回目: POST リクエストを受信し Keep-Alive 応答を返す
        let head_end_1 = read_until_double_crlf(&mut srv_stream, &mut srv_buf);
        let body_len = 15usize; // `{"ping":"dotrs"}` -> 16 bytes? 正確に残りを受信
        while srv_buf.len() < head_end_1 + 16 {
            let mut tmp = [0u8; 256];
            let n = srv_stream.read(&mut tmp).unwrap();
            if n == 0 {
                break;
            }
            srv_buf.extend_from_slice(&tmp[..n]);
        }
        let _ = body_len;
        let req1_body = String::from_utf8_lossy(&srv_buf[head_end_1..head_end_1 + 16]).into_owned();
        srv_buf.drain(..head_end_1 + 16);

        let reply_body = format!("{{\"echo\":{}}}", req1_body);
        let reply_1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
            reply_body.len(),
            reply_body
        );
        srv_stream.write_all(reply_1.as_bytes()).unwrap();
        srv_stream.flush().unwrap();

        // 2回目 (同一 TCP ソケット再利用): HEAD リクエストを受信しボディなし + Connection: close で返す
        let _head_end_2 = read_until_double_crlf(&mut srv_stream, &mut srv_buf);
        let reply_2 = b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\nConnection: close\r\n\r\n";
        srv_stream.write_all(reply_2).unwrap();
        srv_stream.flush().unwrap();
    })
    .expect("スレッド起動失敗");

    let mut client_tcp = TcpStream::connect(sync_addr).expect("TCP 接続失敗");
    let mut read_buf = Vec::new();
    let opts = Http1Options::new();

    let post_url = format!("http://127.0.0.1:{}/api/echo", sync_addr.port());
    let req1 = HttpRequestMessage::post(&post_url, HttpContent::json("{\"ping\":\"dotrs\"}"))
        .unwrap()
        .with_header("X-Client", "dotrs-step4c")
        .unwrap();
    write_request(&mut client_tcp, &req1, true).expect("write_request 1 失敗");
    let (res1, keep_alive_1) = read_response(&mut client_tcp, &mut read_buf, req1.method(), &opts)
        .expect("read_response 1 失敗");

    let head_uri = Uri::parse(&post_url).unwrap();
    let req2 = HttpRequestMessage::new(HttpMethod::Head, head_uri);
    write_request(&mut client_tcp, &req2, false).expect("write_request 2 失敗");
    let (res2, keep_alive_2) = read_response(&mut client_tcp, &mut read_buf, req2.method(), &opts)
        .expect("read_response 2 (HEAD) 失敗");

    let _ = sync_srv.join();
    check(
        res1.version() == HttpVersion::HTTP_11
            && res1.status_code() == HttpStatusCode::OK
            && res1.ensure_success_status_code().is_ok()
            && res1.text().unwrap() == "{\"echo\":{\"ping\":\"dotrs\"}}"
            && keep_alive_1
            && res2.status_code() == HttpStatusCode::OK
            && res2.bytes().is_empty()
            && !keep_alive_2,
        "System::Net::Http::http1 (同期 HTTP/1.1 送受信・Keep-Alive 再利用・HEAD ボディなし応答)",
    );

    // 4. 非同期 HTTPS (TlsStream) 上での 100 Continue スキップ ＆ Transfer-Encoding: chunked 受信検証
    let server_tls_cfg =
        Arc::new(TlsServerConfig::self_signed("CN=localhost").expect("自己署名証明書生成失敗"));

    dotrs_async::block_on(async {
        let async_listener = TcpListener::bind_async("127.0.0.1:0")
            .await
            .expect("bind_async 失敗");
        let async_addr = async_listener.local_addr().expect("local_addr 取得失敗");

        let srv_cfg = Arc::clone(&server_tls_cfg);
        let srv_task = dotrs_async::Task::run(move || {
            dotrs_async::block_on(async move {
                let (tcp, _) = async_listener.accept_async().await.unwrap();
                let mut tls = TlsStream::accept_async(tcp, &srv_cfg).await.unwrap();

                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 1024];
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = tls.read_async(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                }

                // 100 Continue に続けて chunked レスポンス（拡張属性＋トレーラー付き）を送信
                let chunk1 = "チャンク1_HTTPS_".as_bytes();
                let chunk2 = "チャンク2_完了!".as_bytes();
                let wire_head = format!(
                    "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{:X};ext=ok\r\n",
                    chunk1.len()
                );
                tls.write_all_async(wire_head.as_bytes()).await.unwrap();
                tls.write_all_async(chunk1).await.unwrap();
                let wire_mid = format!("\r\n{:x}\r\n", chunk2.len());
                tls.write_all_async(wire_mid.as_bytes()).await.unwrap();
                tls.write_all_async(chunk2).await.unwrap();
                tls.write_all_async(b"\r\n0\r\nX-Trailer: verified\r\n\r\n")
                    .await
                    .unwrap();
                tls.flush_async().await.unwrap();
                let _ = tls.shutdown_tls_async().await;
            })
        });

        let raw_tcp = TcpStream::connect_async(async_addr).await.unwrap();
        let tls_cfg = TlsClientConfig::new().danger_accept_invalid_certs(true);
        let mut tls_client = TlsStream::connect_with_config_async(raw_tcp, "localhost", &tls_cfg)
            .await
            .unwrap();

        let https_url = format!("https://localhost:{}/chunks", async_addr.port());
        let req = HttpRequestMessage::get(&https_url).unwrap();
        write_request_async(&mut tls_client, &req, true)
            .await
            .expect("write_request_async 失敗");

        let mut async_buf = Vec::new();
        let (res, can_reuse) =
            read_response_async(&mut tls_client, &mut async_buf, req.method(), &opts)
                .await
                .expect("read_response_async 失敗");

        let _ = tls_client.shutdown_tls_async().await;
        srv_task.await;

        let not_found_res = read_response_check_status_error();

        check(
            res.status_code() == HttpStatusCode::OK
                && can_reuse
                && res.text().unwrap() == "チャンク1_HTTPS_チャンク2_完了!"
                && not_found_res,
            "System::Net::Http::http1 (非同期 HTTPS / 100 Continue / chunked 転送デコード)",
        );
    });
}

fn read_response_check_status_error() -> bool {
    let mut cursor: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found";
    struct SliceReader<'a>(&'a [u8]);
    impl Read for SliceReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> dotrs_core::System::IO::IoResult<usize> {
            let amt = buf.len().min(self.0.len());
            buf[..amt].copy_from_slice(&self.0[..amt]);
            self.0 = &self.0[amt..];
            Ok(amt)
        }
    }
    let mut reader = SliceReader(&mut cursor);
    let mut buf = Vec::new();
    let (res, _) = read_response(&mut reader, &mut buf, HttpMethod::Get, &Http1Options::new())
        .expect("404 応答の解析失敗");
    res.status_code() == HttpStatusCode::NOT_FOUND
        && !res.is_success_status_code()
        && res
            .ensure_success_status_code()
            .err()
            .is_some_and(|e| e.status_code() == Some(HttpStatusCode::NOT_FOUND))
}
