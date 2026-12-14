use alloc::boxed::Box;
use alloc::sync::Arc;
use core::time::Duration;
use dotrs_core::System::IO::IoResult;
use dotrs_pal::Mutex;

use super::HttpClient;
use super::pool::ConnectionPool;
use super::proxy::{HttpProxy, ProxyMode, ProxySelection};
use super::retry::HttpRetryPolicy;
use crate::http::decoder::{ContentDecoder, DecoderRegistry};
use crate::http::http1::Http1Options;
use crate::http::{HttpError, HttpHeaders, HttpResult};
#[cfg(feature = "tls")]
use crate::tls::TlsClientConfig;
use crate::uri::Uri;

const DEFAULT_TIMEOUT_SECS: u64 = 100;
const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 30;
const DEFAULT_POOLED_LIFETIME_SECS: u64 = 120;
const DEFAULT_POOLED_IDLE_TIMEOUT_SECS: u64 = 90;
const DEFAULT_MAX_CONNECTIONS_PER_SERVER: usize = 8;
const DEFAULT_MAX_REDIRECTS: usize = 10;

pub(super) struct ClientInner {
    pub(super) base_address: Option<Uri>,
    pub(super) default_headers: HttpHeaders,
    pub(super) timeout: Option<Duration>,
    pub(super) connect_timeout: Option<Duration>,
    pub(super) keep_alive: bool,
    pub(super) max_connections_per_server: usize,
    pub(super) pooled_connection_lifetime: Option<Duration>,
    pub(super) pooled_connection_idle_timeout: Option<Duration>,
    pub(super) allow_auto_redirect: bool,
    pub(super) max_automatic_redirections: usize,
    #[cfg(feature = "tls")]
    pub(super) tls_config: TlsClientConfig,
    pub(super) http1_options: Http1Options,
    pub(super) decoders: DecoderRegistry,
    pub(super) auto_decompress: bool,
    pub(super) proxy_mode: ProxyMode,
    pub(super) retry_policy: HttpRetryPolicy,
    pub(super) pool: Mutex<ConnectionPool>,
}

/// `HttpClient` の不変設定を構築するビルダー（.NET の `SocketsHttpHandler` 設定に相当）
#[derive(Clone, Debug)]
pub struct HttpClientBuilder {
    base_address: Option<Uri>,
    default_headers: HttpHeaders,
    timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    keep_alive: bool,
    max_connections_per_server: usize,
    pooled_connection_lifetime: Option<Duration>,
    pooled_connection_idle_timeout: Option<Duration>,
    allow_auto_redirect: bool,
    max_automatic_redirections: usize,
    #[cfg(feature = "tls")]
    tls_config: TlsClientConfig,
    http1_options: Http1Options,
    decoders: DecoderRegistry,
    auto_decompress: bool,
    proxy: Option<HttpProxy>,
    proxy_selection: ProxySelection,
    retry_policy: HttpRetryPolicy,
}

impl Default for HttpClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpClientBuilder {
    pub const fn new() -> Self {
        Self {
            base_address: None,
            default_headers: HttpHeaders::new(),
            timeout: Some(Duration::from_secs(DEFAULT_TIMEOUT_SECS)),
            connect_timeout: Some(Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS)),
            keep_alive: true,
            max_connections_per_server: DEFAULT_MAX_CONNECTIONS_PER_SERVER,
            pooled_connection_lifetime: Some(Duration::from_secs(DEFAULT_POOLED_LIFETIME_SECS)),
            pooled_connection_idle_timeout: Some(Duration::from_secs(
                DEFAULT_POOLED_IDLE_TIMEOUT_SECS,
            )),
            allow_auto_redirect: true,
            max_automatic_redirections: DEFAULT_MAX_REDIRECTS,
            #[cfg(feature = "tls")]
            tls_config: TlsClientConfig::new(),
            http1_options: Http1Options::new(),
            decoders: DecoderRegistry::new(),
            auto_decompress: true,
            proxy: None,
            proxy_selection: ProxySelection::Disabled,
            retry_policy: HttpRetryPolicy::none(),
        }
    }

    /// 相対 URI 解決の基準となるベースアドレスを設定します。
    pub fn base_address(mut self, uri: &str) -> HttpResult<Self> {
        let parsed = Uri::parse(uri)?;
        if !parsed.is_http() && !parsed.is_https() {
            return Err(HttpError::UnsupportedScheme);
        }
        self.base_address = Some(parsed);
        Ok(self)
    }

    /// 解析済みの `Uri` をベースアドレスとして設定します。
    pub fn base_uri(mut self, uri: Uri) -> HttpResult<Self> {
        if !uri.is_http() && !uri.is_https() {
            return Err(HttpError::UnsupportedScheme);
        }
        self.base_address = Some(uri);
        Ok(self)
    }

    /// 全リクエストに既定で付与するヘッダーを設定（同名があれば上書き）します。
    pub fn default_header(mut self, name: &str, value: &str) -> HttpResult<Self> {
        self.default_headers.set(name, value)?;
        Ok(self)
    }

    /// 全リクエストに既定で付与する複数値ヘッダーを追加します。
    pub fn try_add_default_header(mut self, name: &str, value: &str) -> HttpResult<Self> {
        self.default_headers.try_add(name, value)?;
        Ok(self)
    }

    /// 既定の `User-Agent` ヘッダーを設定します。
    pub fn user_agent(self, value: &str) -> HttpResult<Self> {
        self.default_header("User-Agent", value)
    }

    /// リクエスト全体のタイムアウト時間（既定: 100 秒）を設定します。
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// リクエスト全体のタイムアウトを無制限にします。
    pub const fn no_timeout(mut self) -> Self {
        self.timeout = None;
        self
    }

    /// TCP 接続確立のタイムアウト時間（既定: 30 秒）を設定します。
    pub const fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// TCP 接続確立の個別タイムアウトを解除します。
    pub const fn no_connect_timeout(mut self) -> Self {
        self.connect_timeout = None;
        self
    }

    /// HTTP Keep-Alive 接続再利用の有効・無効を設定します（既定: `true`）。
    pub const fn keep_alive(mut self, enabled: bool) -> Self {
        self.keep_alive = enabled;
        self
    }

    /// 接続先ごとの最大アイドル保持接続数を設定します（既定: 8）。
    pub const fn max_connections_per_server(mut self, max: usize) -> Self {
        self.max_connections_per_server = max;
        self
    }

    /// DNS 更新追従のためのプール内接続の最大寿命を設定します（既定: 120 秒）。
    pub const fn pooled_connection_lifetime(mut self, lifetime: Option<Duration>) -> Self {
        self.pooled_connection_lifetime = lifetime;
        self
    }

    /// プール内アイドル接続の最大待機時間を設定します（既定: 90 秒）。
    pub const fn pooled_connection_idle_timeout(mut self, idle_timeout: Option<Duration>) -> Self {
        self.pooled_connection_idle_timeout = idle_timeout;
        self
    }

    /// 3xx 応答時の自動リダイレクト追跡の有効・無効を設定します（既定: `true`）。
    pub const fn allow_auto_redirect(mut self, allow: bool) -> Self {
        self.allow_auto_redirect = allow;
        self
    }

    /// 自動リダイレクトの最大追跡回数を設定します（既定: 10 回）。
    pub const fn max_automatic_redirections(mut self, max: usize) -> Self {
        self.max_automatic_redirections = max;
        self
    }

    /// HTTPS 通信で使用する TLS クライアント設定を指定します。
    #[cfg(feature = "tls")]
    pub fn tls_config(mut self, config: TlsClientConfig) -> Self {
        self.tls_config = config;
        self
    }

    /// 自己署名証明書などの未信頼サーバー証明書を許可するかどうかを設定します（テスト・開発用）。
    #[cfg(feature = "tls")]
    pub const fn danger_accept_invalid_certs(mut self, accept: bool) -> Self {
        self.tls_config.set_verify_certificates(!accept);
        self
    }

    /// HTTP/1.1 の最大ヘッダー長・最大ボディ長オプションを設定します。
    pub const fn http1_options(mut self, options: Http1Options) -> Self {
        self.http1_options = options;
        self
    }

    /// 指定した `Content-Encoding` 名（例: `"gzip"`, `"zstd"`）用の展開デコーダファクトリを登録します。
    pub fn register_content_decoder<F>(
        mut self,
        encoding: &str,
        factory: F,
    ) -> HttpResult<Self>
    where
        F: Fn() -> IoResult<Box<dyn ContentDecoder>> + Send + Sync + 'static,
    {
        self.decoders.register(encoding, factory)?;
        Ok(self)
    }

    /// レスポンス `Content-Encoding` の自動展開および `Accept-Encoding` 自動付与を制御します（既定: `true`）。
    pub const fn auto_decompress(mut self, enabled: bool) -> Self {
        self.auto_decompress = enabled;
        self
    }

    /// 明示的なプロキシ設定を適用します（環境変数解決は無効化）。
    pub fn proxy(mut self, proxy: HttpProxy) -> Self {
        self.proxy = Some(proxy);
        self.proxy_selection = ProxySelection::Explicit;
        self
    }

    /// 明示的にプロキシを使用しない設定にします。
    pub const fn no_proxy(mut self) -> Self {
        self.proxy_selection = ProxySelection::Disabled;
        self
    }

    /// 環境変数 (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY` および小文字版) からの自動解決を有効化します（既定: `false`）。
    pub const fn proxy_from_env(mut self, enabled: bool) -> Self {
        self.proxy_selection = if enabled {
            ProxySelection::FromEnv
        } else {
            ProxySelection::Disabled
        };
        self
    }

    /// 一時的ネットワーク障害や 429 / 503 応答時の最小リトライポリシーを設定します（既定: `HttpRetryPolicy::none()`）。
    pub const fn retry_policy(mut self, policy: HttpRetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }

    /// 設定を確定して `HttpClient` インスタンスを生成します。
    pub fn build(self) -> HttpClient {
        let proxy_mode = match (self.proxy_selection, self.proxy) {
            (ProxySelection::Explicit, Some(p)) => ProxyMode::Explicit(p),
            (ProxySelection::FromEnv, _) => ProxyMode::FromEnv,
            _ => ProxyMode::Disabled,
        };
        HttpClient {
            inner: Arc::new(ClientInner {
                base_address: self.base_address,
                default_headers: self.default_headers,
                timeout: self.timeout,
                connect_timeout: self.connect_timeout,
                keep_alive: self.keep_alive,
                max_connections_per_server: self.max_connections_per_server,
                pooled_connection_lifetime: self.pooled_connection_lifetime,
                pooled_connection_idle_timeout: self.pooled_connection_idle_timeout,
                allow_auto_redirect: self.allow_auto_redirect,
                max_automatic_redirections: self.max_automatic_redirections,
                #[cfg(feature = "tls")]
                tls_config: self.tls_config,
                http1_options: self.http1_options,
                decoders: self.decoders,
                auto_decompress: self.auto_decompress,
                proxy_mode,
                retry_policy: self.retry_policy,
                pool: Mutex::new(ConnectionPool::new()),
            }),
        }
    }
}
