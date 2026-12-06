mod builder;
mod pool;

pub use builder::HttpClientBuilder;

#[cfg(feature = "tls")]
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::net::SocketAddr;
use core::time::Duration;
use dotrs_core::System::IO::{IoError, IoErrorKind};
#[cfg(feature = "json")]
use dotrs_core::System::Text::Json::{JsonDeserialize, JsonSerialize};

use builder::ClientInner;
use pool::{
    ActiveConnection, HttpStream, PoolKey, compute_connect_timeout, duration_to_micros,
    is_timeout_error, remaining_timeout, should_retry_after_read_error,
};

use super::http1::{read_response, read_response_async, write_request, write_request_async};
use super::{
    HttpContent, HttpError, HttpHeaders, HttpMethod, HttpRequestMessage, HttpResponseMessage,
    HttpResult, HttpStatusCode,
};
use crate::dns::Dns;
use crate::tcp::TcpStream;
#[cfg(feature = "tls")]
use crate::tls::TlsStream;
use crate::uri::Uri;

enum RedirectAction {
    Return,
    Follow,
}

/// Keep-Alive 接続プールを備えた同期・非同期両対応の HTTP クライアント（.NET の `System.Net.Http.HttpClient` に相当）
///
/// * `HttpClient::new()` / `builder().build()` ごとに独立した接続プールを 1 つ保持します。
/// * `.clone()` は同一インスタンス（同一接続プール・設定）への参照を軽量に共有します。
/// * クローンを含むすべてのハンドルがスコープを抜けた時点で、そのインスタンスのプール内ソケットが自動解放されます。
#[derive(Clone)]
pub struct HttpClient {
    inner: Arc<ClientInner>,
}

impl Default for HttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClient")
            .field("base_address", &self.inner.base_address)
            .field("timeout", &self.inner.timeout)
            .field("keep_alive", &self.inner.keep_alive)
            .field("idle_connections", &self.idle_connection_count())
            .finish()
    }
}

impl HttpClient {
    /// 標準の安全な設定と独立した接続プールを持つ `HttpClient` を生成します。
    pub fn new() -> Self {
        HttpClientBuilder::new().build()
    }

    /// 詳細設定を行うための `HttpClientBuilder` を返します。
    pub const fn builder() -> HttpClientBuilder {
        HttpClientBuilder::new()
    }

    pub fn base_address(&self) -> Option<&Uri> {
        self.inner.base_address.as_ref()
    }

    pub fn default_request_headers(&self) -> &HttpHeaders {
        &self.inner.default_headers
    }

    pub fn timeout(&self) -> Option<Duration> {
        self.inner.timeout
    }

    /// 現在このインスタンスのプール内に保持されている有効なアイドル接続数を返します。
    pub fn idle_connection_count(&self) -> usize {
        let now = dotrs_pal::now_micros();
        self.inner.pool.lock().idle_count(
            now,
            self.inner.pooled_connection_lifetime,
            self.inner.pooled_connection_idle_timeout,
        )
    }

    /// `HttpClient` 自体は生かしたまま、プール内で待機中のアイドル接続をすべて即座にクローズします。
    pub fn clear_idle_connections(&self) {
        self.inner.pool.lock().clear();
    }

    /// `base_address` を考慮して URI 文字列を絶対 `Uri` に解決します。
    pub fn resolve_uri(&self, uri: &str) -> HttpResult<Uri> {
        let resolved = match &self.inner.base_address {
            Some(base) => base.resolve(uri)?,
            None => Uri::parse(uri)?,
        };
        if !resolved.is_http() && !resolved.is_https() {
            return Err(HttpError::UnsupportedScheme);
        }
        Ok(resolved)
    }

    /// `base_address` 解決済みの `HttpRequestMessage` を生成します。
    pub fn new_request(&self, method: HttpMethod, uri: &str) -> HttpResult<HttpRequestMessage> {
        Ok(HttpRequestMessage::new(method, self.resolve_uri(uri)?))
    }

    // ========================================================================
    // 同期 API
    // ========================================================================

    /// `HttpRequestMessage` を同期送信し、レスポンスを返します。
    pub fn send(&self, mut request: HttpRequestMessage) -> HttpResult<HttpResponseMessage> {
        self.apply_default_headers(&mut request);
        let deadline = self.compute_deadline();
        let mut redirects = 0usize;

        loop {
            let response = self.send_hop_sync(&request, deadline)?;
            match self.prepare_redirect(&mut request, &response, &mut redirects)? {
                RedirectAction::Follow => continue,
                RedirectAction::Return => return Ok(response),
            }
        }
    }

    pub fn get(&self, uri: &str) -> HttpResult<HttpResponseMessage> {
        let req = self.new_request(HttpMethod::Get, uri)?;
        self.send(req)
    }

    /// GET を同期実行し、成功ステータス（200-299）を確認したうえでボディのバイト列を返します。
    pub fn get_bytes(&self, uri: &str) -> HttpResult<Vec<u8>> {
        let res = self.get(uri)?;
        res.ensure_success_status_code()?;
        Ok(res.into_content().into_bytes())
    }

    /// GET を同期実行し、成功ステータス（200-299）を確認したうえで UTF-8 文字列を返します。
    pub fn get_string(&self, uri: &str) -> HttpResult<String> {
        let res = self.get(uri)?;
        res.ensure_success_status_code()?;
        res.into_content().into_string()
    }

    pub fn post(&self, uri: &str, content: HttpContent) -> HttpResult<HttpResponseMessage> {
        let req = self
            .new_request(HttpMethod::Post, uri)?
            .with_content(content);
        self.send(req)
    }

    pub fn put(&self, uri: &str, content: HttpContent) -> HttpResult<HttpResponseMessage> {
        let req = self
            .new_request(HttpMethod::Put, uri)?
            .with_content(content);
        self.send(req)
    }

    pub fn patch(&self, uri: &str, content: HttpContent) -> HttpResult<HttpResponseMessage> {
        let req = self
            .new_request(HttpMethod::Patch, uri)?
            .with_content(content);
        self.send(req)
    }

    pub fn delete(&self, uri: &str) -> HttpResult<HttpResponseMessage> {
        let req = self.new_request(HttpMethod::Delete, uri)?;
        self.send(req)
    }

    pub fn head(&self, uri: &str) -> HttpResult<HttpResponseMessage> {
        let req = self.new_request(HttpMethod::Head, uri)?;
        self.send(req)
    }

    /// GET を同期実行し、成功ステータスを確認したうえで JSON レスポンスを型 `T` へ変換します（.NET の `GetFromJson` 相当）。
    #[cfg(feature = "json")]
    pub fn get_json<T: JsonDeserialize>(&self, uri: &str) -> HttpResult<T> {
        let res = self.get(uri)?;
        res.ensure_success_status_code()?;
        res.json()
    }

    /// 値を JSON として同期 POST 送信し、`HttpResponseMessage` を返します（.NET の `PostAsJson` 相当）。
    #[cfg(feature = "json")]
    pub fn post_as_json<T: JsonSerialize + ?Sized>(
        &self,
        uri: &str,
        value: &T,
    ) -> HttpResult<HttpResponseMessage> {
        self.post(uri, HttpContent::from_json(value)?)
    }

    /// 値を JSON として同期 POST 送信し、成功確認後にレスポンス JSON を型 `Res` へ変換して返します。
    #[cfg(feature = "json")]
    pub fn post_json<Req: JsonSerialize + ?Sized, Res: JsonDeserialize>(
        &self,
        uri: &str,
        value: &Req,
    ) -> HttpResult<Res> {
        let res = self.post_as_json(uri, value)?;
        res.ensure_success_status_code()?;
        res.json()
    }

    #[cfg(feature = "json")]
    pub fn put_as_json<T: JsonSerialize + ?Sized>(
        &self,
        uri: &str,
        value: &T,
    ) -> HttpResult<HttpResponseMessage> {
        self.put(uri, HttpContent::from_json(value)?)
    }

    #[cfg(feature = "json")]
    pub fn put_json<Req: JsonSerialize + ?Sized, Res: JsonDeserialize>(
        &self,
        uri: &str,
        value: &Req,
    ) -> HttpResult<Res> {
        let res = self.put_as_json(uri, value)?;
        res.ensure_success_status_code()?;
        res.json()
    }

    #[cfg(feature = "json")]
    pub fn patch_as_json<T: JsonSerialize + ?Sized>(
        &self,
        uri: &str,
        value: &T,
    ) -> HttpResult<HttpResponseMessage> {
        self.patch(uri, HttpContent::from_json(value)?)
    }

    #[cfg(feature = "json")]
    pub fn patch_json<Req: JsonSerialize + ?Sized, Res: JsonDeserialize>(
        &self,
        uri: &str,
        value: &Req,
    ) -> HttpResult<Res> {
        let res = self.patch_as_json(uri, value)?;
        res.ensure_success_status_code()?;
        res.json()
    }

    // ========================================================================
    // 非同期 API
    // ========================================================================

    /// `HttpRequestMessage` を非同期送信し、レスポンスを返します。
    pub async fn send_async(
        &self,
        mut request: HttpRequestMessage,
    ) -> HttpResult<HttpResponseMessage> {
        self.apply_default_headers(&mut request);
        let deadline = self.compute_deadline();
        let mut redirects = 0usize;

        loop {
            let response = self.send_hop_async(&request, deadline).await?;
            match self.prepare_redirect(&mut request, &response, &mut redirects)? {
                RedirectAction::Follow => continue,
                RedirectAction::Return => return Ok(response),
            }
        }
    }

    pub async fn get_async(&self, uri: &str) -> HttpResult<HttpResponseMessage> {
        let req = self.new_request(HttpMethod::Get, uri)?;
        self.send_async(req).await
    }

    /// GET を非同期実行し、成功ステータス（200-299）を確認したうえでボディのバイト列を返します。
    pub async fn get_bytes_async(&self, uri: &str) -> HttpResult<Vec<u8>> {
        let res = self.get_async(uri).await?;
        res.ensure_success_status_code()?;
        Ok(res.into_content().into_bytes())
    }

    /// GET を非同期実行し、成功ステータス（200-299）を確認したうえで UTF-8 文字列を返します。
    pub async fn get_string_async(&self, uri: &str) -> HttpResult<String> {
        let res = self.get_async(uri).await?;
        res.ensure_success_status_code()?;
        res.into_content().into_string()
    }

    pub async fn post_async(
        &self,
        uri: &str,
        content: HttpContent,
    ) -> HttpResult<HttpResponseMessage> {
        let req = self
            .new_request(HttpMethod::Post, uri)?
            .with_content(content);
        self.send_async(req).await
    }

    pub async fn put_async(
        &self,
        uri: &str,
        content: HttpContent,
    ) -> HttpResult<HttpResponseMessage> {
        let req = self
            .new_request(HttpMethod::Put, uri)?
            .with_content(content);
        self.send_async(req).await
    }

    pub async fn patch_async(
        &self,
        uri: &str,
        content: HttpContent,
    ) -> HttpResult<HttpResponseMessage> {
        let req = self
            .new_request(HttpMethod::Patch, uri)?
            .with_content(content);
        self.send_async(req).await
    }

    pub async fn delete_async(&self, uri: &str) -> HttpResult<HttpResponseMessage> {
        let req = self.new_request(HttpMethod::Delete, uri)?;
        self.send_async(req).await
    }

    pub async fn head_async(&self, uri: &str) -> HttpResult<HttpResponseMessage> {
        let req = self.new_request(HttpMethod::Head, uri)?;
        self.send_async(req).await
    }

    /// GET を非同期実行し、成功ステータスを確認したうえで JSON レスポンスを型 `T` へ変換します（.NET の `GetFromJsonAsync` 相当）。
    #[cfg(feature = "json")]
    pub async fn get_json_async<T: JsonDeserialize>(&self, uri: &str) -> HttpResult<T> {
        let res = self.get_async(uri).await?;
        res.ensure_success_status_code()?;
        res.json()
    }

    /// 値を JSON として非同期 POST 送信し、`HttpResponseMessage` を返します（.NET の `PostAsJsonAsync` 相当）。
    #[cfg(feature = "json")]
    pub async fn post_as_json_async<T: JsonSerialize + ?Sized>(
        &self,
        uri: &str,
        value: &T,
    ) -> HttpResult<HttpResponseMessage> {
        self.post_async(uri, HttpContent::from_json(value)?).await
    }

    /// 値を JSON として非同期 POST 送信し、成功確認後にレスポンス JSON を型 `Res` へ変換して返します。
    #[cfg(feature = "json")]
    pub async fn post_json_async<Req: JsonSerialize + ?Sized, Res: JsonDeserialize>(
        &self,
        uri: &str,
        value: &Req,
    ) -> HttpResult<Res> {
        let res = self.post_as_json_async(uri, value).await?;
        res.ensure_success_status_code()?;
        res.json()
    }

    #[cfg(feature = "json")]
    pub async fn put_as_json_async<T: JsonSerialize + ?Sized>(
        &self,
        uri: &str,
        value: &T,
    ) -> HttpResult<HttpResponseMessage> {
        self.put_async(uri, HttpContent::from_json(value)?).await
    }

    #[cfg(feature = "json")]
    pub async fn put_json_async<Req: JsonSerialize + ?Sized, Res: JsonDeserialize>(
        &self,
        uri: &str,
        value: &Req,
    ) -> HttpResult<Res> {
        let res = self.put_as_json_async(uri, value).await?;
        res.ensure_success_status_code()?;
        res.json()
    }

    #[cfg(feature = "json")]
    pub async fn patch_as_json_async<T: JsonSerialize + ?Sized>(
        &self,
        uri: &str,
        value: &T,
    ) -> HttpResult<HttpResponseMessage> {
        self.patch_async(uri, HttpContent::from_json(value)?).await
    }

    #[cfg(feature = "json")]
    pub async fn patch_json_async<Req: JsonSerialize + ?Sized, Res: JsonDeserialize>(
        &self,
        uri: &str,
        value: &Req,
    ) -> HttpResult<Res> {
        let res = self.patch_as_json_async(uri, value).await?;
        res.ensure_success_status_code()?;
        res.json()
    }

    // ========================================================================
    // 内部実装（プール管理・再接続・リダイレクト）
    // ========================================================================

    fn compute_deadline(&self) -> Option<u64> {
        self.inner
            .timeout
            .map(|d| dotrs_pal::now_micros().saturating_add(duration_to_micros(d)))
    }

    fn apply_default_headers(&self, request: &mut HttpRequestMessage) {
        if self.inner.default_headers.is_empty() {
            return;
        }
        let mut merged =
            HttpHeaders::with_capacity(self.inner.default_headers.len() + request.headers().len());
        for (k, v) in self.inner.default_headers.iter() {
            if !request.headers().contains(k) {
                let _ = merged.try_add(k, v);
            }
        }
        for (k, v) in request.headers().iter() {
            let _ = merged.try_add(k, v);
        }
        *request.headers_mut() = merged;
    }

    fn checkout_connection(&self, key: &PoolKey) -> Option<ActiveConnection> {
        if self.inner.max_connections_per_server == 0 {
            return None;
        }
        let now = dotrs_pal::now_micros();
        self.inner.pool.lock().take(
            key,
            now,
            self.inner.pooled_connection_lifetime,
            self.inner.pooled_connection_idle_timeout,
        )
    }

    fn checkin_connection(&self, key: PoolKey, conn: ActiveConnection) {
        let now = dotrs_pal::now_micros();
        self.inner.pool.lock().put(
            key,
            conn,
            now,
            self.inner.max_connections_per_server,
            self.inner.pooled_connection_lifetime,
            self.inner.pooled_connection_idle_timeout,
        );
    }

    fn open_connection_sync(
        &self,
        key: &PoolKey,
        deadline_micros: Option<u64>,
    ) -> HttpResult<ActiveConnection> {
        #[cfg(not(feature = "tls"))]
        if key.is_https {
            return Err(HttpError::UnsupportedScheme);
        }

        let _ = remaining_timeout(deadline_micros)?;
        let addrs = Dns::lookup_host(&key.host, key.port)?;
        let tcp = connect_tcp_sync(&addrs, self.inner.connect_timeout, deadline_micros)?;
        let _ = tcp.set_nodelay(true);

        let rw_timeout = remaining_timeout(deadline_micros)?;
        tcp.set_read_timeout(rw_timeout)?;
        tcp.set_write_timeout(rw_timeout)?;

        #[cfg(feature = "tls")]
        let stream = if key.is_https {
            let tls = TlsStream::connect_with_config(tcp, &key.host, &self.inner.tls_config)?;
            HttpStream::Tls(Box::new(tls))
        } else {
            HttpStream::Plain(tcp)
        };
        #[cfg(not(feature = "tls"))]
        let stream = HttpStream::Plain(tcp);

        Ok(ActiveConnection {
            stream,
            read_buf: Vec::new(),
            created_at_micros: dotrs_pal::now_micros(),
        })
    }

    async fn open_connection_async(
        &self,
        key: &PoolKey,
        deadline_micros: Option<u64>,
    ) -> HttpResult<ActiveConnection> {
        #[cfg(not(feature = "tls"))]
        if key.is_https {
            return Err(HttpError::UnsupportedScheme);
        }

        let _ = remaining_timeout(deadline_micros)?;
        let addrs = Dns::lookup_host_async(&key.host, key.port).await?;
        let tcp = connect_tcp_async(&addrs, self.inner.connect_timeout, deadline_micros).await?;
        let _ = tcp.set_nodelay(true);

        let rw_timeout = remaining_timeout(deadline_micros)?;
        tcp.set_read_timeout(rw_timeout)?;
        tcp.set_write_timeout(rw_timeout)?;

        #[cfg(feature = "tls")]
        let stream = if key.is_https {
            let tls = TlsStream::connect_with_config_async(tcp, &key.host, &self.inner.tls_config)
                .await?;
            HttpStream::Tls(Box::new(tls))
        } else {
            HttpStream::Plain(tcp)
        };
        #[cfg(not(feature = "tls"))]
        let stream = HttpStream::Plain(tcp);

        Ok(ActiveConnection {
            stream,
            read_buf: Vec::new(),
            created_at_micros: dotrs_pal::now_micros(),
        })
    }

    fn send_hop_sync(
        &self,
        request: &HttpRequestMessage,
        deadline_micros: Option<u64>,
    ) -> HttpResult<HttpResponseMessage> {
        let key = PoolKey::from_uri(request.uri())?;
        let want_keep_alive =
            self.inner.keep_alive && request.headers().keep_alive(request.version());

        if let Some(mut pooled) = self.checkout_connection(&key) {
            let rw_timeout = remaining_timeout(deadline_micros)?;
            if pooled.stream.apply_rw_timeout(rw_timeout).is_ok() {
                match write_request(&mut pooled.stream, request, want_keep_alive) {
                    Ok(()) => {
                        match read_response(
                            &mut pooled.stream,
                            &mut pooled.read_buf,
                            request.method(),
                            &self.inner.http1_options,
                        ) {
                            Ok((response, server_keep_alive)) => {
                                if want_keep_alive && server_keep_alive {
                                    self.checkin_connection(key, pooled);
                                }
                                return Ok(response);
                            }
                            Err(err)
                                if pooled.read_buf.is_empty()
                                    && should_retry_after_read_error(&err) => {}
                            Err(err) => return Err(err),
                        }
                    }
                    Err(err) if !is_timeout_error(&err) => {}
                    Err(err) => return Err(err),
                }
            }
        }

        let mut fresh = self.open_connection_sync(&key, deadline_micros)?;
        write_request(&mut fresh.stream, request, want_keep_alive)?;
        let (response, server_keep_alive) = read_response(
            &mut fresh.stream,
            &mut fresh.read_buf,
            request.method(),
            &self.inner.http1_options,
        )?;
        if want_keep_alive && server_keep_alive {
            self.checkin_connection(key, fresh);
        }
        Ok(response)
    }

    async fn send_hop_async(
        &self,
        request: &HttpRequestMessage,
        deadline_micros: Option<u64>,
    ) -> HttpResult<HttpResponseMessage> {
        let key = PoolKey::from_uri(request.uri())?;
        let want_keep_alive =
            self.inner.keep_alive && request.headers().keep_alive(request.version());

        if let Some(mut pooled) = self.checkout_connection(&key) {
            let rw_timeout = remaining_timeout(deadline_micros)?;
            if pooled.stream.apply_rw_timeout(rw_timeout).is_ok() {
                match write_request_async(&mut pooled.stream, request, want_keep_alive).await {
                    Ok(()) => {
                        match read_response_async(
                            &mut pooled.stream,
                            &mut pooled.read_buf,
                            request.method(),
                            &self.inner.http1_options,
                        )
                        .await
                        {
                            Ok((response, server_keep_alive)) => {
                                if want_keep_alive && server_keep_alive {
                                    self.checkin_connection(key, pooled);
                                }
                                return Ok(response);
                            }
                            Err(err)
                                if pooled.read_buf.is_empty()
                                    && should_retry_after_read_error(&err) => {}
                            Err(err) => return Err(err),
                        }
                    }
                    Err(err) if !is_timeout_error(&err) => {}
                    Err(err) => return Err(err),
                }
            }
        }

        let mut fresh = self.open_connection_async(&key, deadline_micros).await?;
        write_request_async(&mut fresh.stream, request, want_keep_alive).await?;
        let (response, server_keep_alive) = read_response_async(
            &mut fresh.stream,
            &mut fresh.read_buf,
            request.method(),
            &self.inner.http1_options,
        )
        .await?;
        if want_keep_alive && server_keep_alive {
            self.checkin_connection(key, fresh);
        }
        Ok(response)
    }

    fn prepare_redirect(
        &self,
        request: &mut HttpRequestMessage,
        response: &HttpResponseMessage,
        redirects_followed: &mut usize,
    ) -> HttpResult<RedirectAction> {
        if !self.inner.allow_auto_redirect {
            return Ok(RedirectAction::Return);
        }

        let status = response.status_code();
        let is_redirect_status = matches!(
            status,
            HttpStatusCode::MOVED_PERMANENTLY
                | HttpStatusCode::FOUND
                | HttpStatusCode::SEE_OTHER
                | HttpStatusCode::TEMPORARY_REDIRECT
                | HttpStatusCode::PERMANENT_REDIRECT
        );
        if !is_redirect_status {
            return Ok(RedirectAction::Return);
        }

        let Some(location) = response.headers().get("Location") else {
            return Ok(RedirectAction::Return);
        };

        if *redirects_followed >= self.inner.max_automatic_redirections {
            return Err(HttpError::TooManyRedirects);
        }
        *redirects_followed += 1;

        let prev_uri = request.uri().clone();
        let next_uri = prev_uri.resolve(location)?;
        if !next_uri.is_http() && !next_uri.is_https() {
            return Err(HttpError::UnsupportedScheme);
        }

        let same_origin = prev_uri.scheme() == next_uri.scheme()
            && prev_uri.host() == next_uri.host()
            && prev_uri.port_or_default() == next_uri.port_or_default();

        request.headers_mut().remove("Host");
        if !same_origin {
            request.headers_mut().remove("Authorization");
            request.headers_mut().remove("Cookie");
            request.headers_mut().remove("Proxy-Authorization");
        }

        let convert_to_get = match status {
            HttpStatusCode::SEE_OTHER => {
                !matches!(request.method(), HttpMethod::Get | HttpMethod::Head)
            }
            HttpStatusCode::MOVED_PERMANENTLY | HttpStatusCode::FOUND => {
                request.method() == HttpMethod::Post
            }
            _ => false,
        };

        if convert_to_get {
            request.set_method(HttpMethod::Get);
            *request.content_mut() = None;
            request.headers_mut().remove("Content-Length");
            request.headers_mut().remove("Content-Type");
            request.headers_mut().remove("Transfer-Encoding");
        }

        request.set_uri(next_uri);
        Ok(RedirectAction::Follow)
    }
}

fn connect_tcp_sync(
    addrs: &[SocketAddr],
    connect_timeout: Option<Duration>,
    deadline_micros: Option<u64>,
) -> HttpResult<TcpStream> {
    if addrs.is_empty() {
        return Err(HttpError::Io(IoError::new(
            IoErrorKind::InvalidInput,
            "接続先アドレスが見つかりません",
        )));
    }
    let mut last_err = None;
    for addr in addrs {
        let rem = remaining_timeout(deadline_micros)?;
        let step_timeout = compute_connect_timeout(connect_timeout, rem);
        let res = match step_timeout {
            Some(dur) => TcpStream::connect_timeout(addr, dur.max(Duration::from_micros(1))),
            None => TcpStream::connect(*addr),
        };
        match res {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(HttpError::Io(last_err.unwrap_or_else(|| {
        IoError::new(IoErrorKind::InvalidInput, "接続先アドレスが見つかりません")
    })))
}

async fn connect_tcp_async(
    addrs: &[SocketAddr],
    connect_timeout: Option<Duration>,
    deadline_micros: Option<u64>,
) -> HttpResult<TcpStream> {
    if addrs.is_empty() {
        return Err(HttpError::Io(IoError::new(
            IoErrorKind::InvalidInput,
            "接続先アドレスが見つかりません",
        )));
    }
    let mut last_err = None;
    for &addr in addrs {
        let rem = remaining_timeout(deadline_micros)?;
        let step_timeout = compute_connect_timeout(connect_timeout, rem);
        let res = match step_timeout {
            Some(dur) => {
                TcpStream::connect_timeout_async(addr, dur.max(Duration::from_micros(1))).await
            }
            None => TcpStream::connect_async(addr).await,
        };
        match res {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(HttpError::Io(last_err.unwrap_or_else(|| {
        IoError::new(IoErrorKind::InvalidInput, "接続先アドレスが見つかりません")
    })))
}
