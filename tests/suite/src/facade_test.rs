fn check(condition: bool, name: &str) {
    if !condition {
        dotrs::System::Console::write("FAIL: ");
        dotrs::System::Console::write_line(name);
        dotrs::runtime::exit_process(1);
    }
    dotrs::System::Console::write("PASS: ");
    dotrs::System::Console::write_line(name);
}

mod unified_scope {
    use alloc::format;
    use alloc::string::String;
    use alloc::sync::Arc;
    use dotrs::System::*;

    pub fn run() {
        let mut dict: Collections::Dictionary<String, i32> = Collections::Dictionary::new();
        dict.insert(String::from("core"), 1);
        dict.insert(String::from("net"), 2);

        let shared = Arc::new(Threading::Mutex::new(0i32));
        let shared_worker = Arc::clone(&shared);
        let handle = Threading::spawn_thread(move || {
            let mut guard = shared_worker.lock();
            *guard = 40;
        });
        let joined = match handle {
            Some(h) => h.join(),
            None => false,
        };

        let mut headers = Net::Http::HttpHeaders::new();
        headers.try_add("X-Dotrs-Facade", "ok").unwrap();
        let form =
            Net::Http::HttpContent::form_url_encoded(&[("lang", "rust"), ("mode", "no_std")]);
        let tls_cfg = Net::Security::TlsClientConfig::new().danger_accept_invalid_certs(true);
        let client = Net::Http::HttpClient::builder().keep_alive(false).build();
        client.clear_idle_connections();

        let _tls_debug = format!("{:?}", tls_cfg);
        let base_ref: Option<&Uri> = client.base_address();

        let v_root = dotrs::json!({
            "crate": "dotrs",
            "items": [1, 2, 3],
            "active": true
        });
        let v_ns = Text::Json::json!({
            "crate": "dotrs",
            "items": [1, 2, 3],
            "active": true
        });

        super::check(
            joined
                && *shared.lock() + *dict.try_get("core").unwrap() + *dict.get_or("net", &0) == 43
                && headers.get("x-dotrs-facade") == Some("ok")
                && form.as_str().unwrap() == "lang=rust&mode=no_std"
                && base_ref.is_none()
                && v_root == v_ns,
            "dotrs::System 統合名前空間 (core / net / Threading / Json マクロ横断)",
        );
    }
}

mod prelude_scope {
    use dotrs::prelude::*;

    pub fn run() {
        let result = block_on(async {
            let mut cursor = Cursor::new(Vec::new());
            cursor.write_all_async(b"hello-prelude").await?;
            cursor.rewind()?;
            let mut mem_text = String::new();
            cursor.read_to_string_async(&mut mem_text).await?;

            let dir =
                Path::temp_dir()?.join(format!("dotrs_facade_{}", dotrs::runtime::now_micros()));
            Directory::create_all(&dir)?;
            let file_path = dir.join("check.txt");

            let payload = format!("{mem_text}:{}", vec![10, 20, 30].len());
            File::write_all_text_async(&file_path, &payload).await?;

            let (loaded, computed) =
                Task::when_all(File::read_all_text_async(&file_path), Task::run(|| 21 * 2)).await;
            let loaded = loaded?;

            let _ = File::delete(&file_path);
            let _ = Directory::delete(&dir);

            Ok::<_, IoError>((loaded == "hello-prelude:3") && (computed == 42))
        });

        let payload_json: JsonValue = json!({ "prelude": true, "code": 200 });
        let exit_unit = dotrs::runtime::IntoExitCode::into_exit_code(());
        let exit_u32 = dotrs::runtime::IntoExitCode::into_exit_code(7u32);
        let exit_ok = dotrs::runtime::IntoExitCode::into_exit_code(Ok::<(), IoError>(()));

        super::check(
            result == Ok(true)
                && payload_json == json!({ "prelude": true, "code": 200 })
                && exit_unit == 0
                && exit_u32 == 7
                && exit_ok == 0,
            "dotrs::prelude / runtime (単一インポートでの非同期IO・Task・Json完結)",
        );
    }
}

pub fn run() {
    unified_scope::run();
    prelude_scope::run();
}
