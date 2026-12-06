pub mod client;
pub mod http1;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use dotrs_core::System::IO::IoError;
#[cfg(feature = "json")]
use dotrs_core::System::Text::Json::{
    JsonDeserialize, JsonError, JsonSerialize, JsonSerializer, JsonValue,
};

use crate::uri::{Uri, UriError};

/// HTTP 通信・解析に関する結果型
pub type HttpResult<T> = Result<T, HttpError>;

/// HTTP 処理で発生するエラー（.NET の HttpRequestException 等に相当）
#[derive(Debug)]
pub enum HttpError {
    /// URI の形式不正
    InvalidUri(UriError),
    /// 未対応の URI スキーム（http / https 以外）
    UnsupportedScheme,
    /// ヘッダー名・ヘッダー値の不正（CRLF インジェクション防止含む）
    InvalidHeader(&'static str),
    /// HTTP ステータス行・チャンク形式などのプロトコル違反
    InvalidProtocol(&'static str),
    /// レスポンスヘッダーが許容上限を超過
    HeadersTooLarge,
    /// レスポンスボディが許容上限を超過
    BodyTooLarge,
    /// 自動リダイレクト回数が上限を超過
    TooManyRedirects,
    /// ボディ本文が有効な UTF-8 文字列ではない
    InvalidUtf8,
    /// レスポンス先頭でサーバー側により接続が閉じられた（Keep-Alive 再接続判定用）
    ConnectionClosed,
    /// 非成功ステータスコード（`ensure_success_status_code` 用）
    StatusCode {
        status: HttpStatusCode,
        reason: String,
    },
    /// 下位の TCP / TLS 入出力エラー
    Io(IoError),
    /// JSON のシリアライズまたはデシリアライズ失敗
    #[cfg(feature = "json")]
    Json(JsonError),
}

impl HttpError {
    pub const fn is_connection_closed(&self) -> bool {
        matches!(self, Self::ConnectionClosed)
    }

    pub const fn status_code(&self) -> Option<HttpStatusCode> {
        match self {
            Self::StatusCode { status, .. } => Some(*status),
            _ => None,
        }
    }

    #[cfg(feature = "json")]
    pub const fn json_error(&self) -> Option<&JsonError> {
        match self {
            Self::Json(err) => Some(err),
            _ => None,
        }
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUri(e) => write!(f, "URI エラー: {}", e),
            Self::UnsupportedScheme => {
                f.write_str("未対応の URI スキームです (http / https のみ対応)")
            }
            Self::InvalidHeader(msg) => write!(f, "HTTP ヘッダーエラー: {}", msg),
            Self::InvalidProtocol(msg) => write!(f, "HTTP プロトコルエラー: {}", msg),
            Self::HeadersTooLarge => f.write_str("HTTP レスポンスヘッダーが上限サイズを超えました"),
            Self::BodyTooLarge => f.write_str("HTTP レスポンスボディが上限サイズを超えました"),
            Self::TooManyRedirects => f.write_str("HTTP リダイレクト回数が上限を超えました"),
            Self::InvalidUtf8 => f.write_str("HTTP ボディが有効な UTF-8 ではありません"),
            Self::ConnectionClosed => f.write_str("HTTP レスポンス受信前に接続が閉じられました"),
            Self::StatusCode { status, reason } => {
                write!(f, "HTTP ステータスエラー: {} {}", status.as_u16(), reason)
            }
            Self::Io(e) => write!(f, "HTTP I/O エラー: {:?}", e.kind()),
            #[cfg(feature = "json")]
            Self::Json(e) => write!(f, "HTTP JSON エラー: {}", e),
        }
    }
}

impl From<UriError> for HttpError {
    fn from(err: UriError) -> Self {
        Self::InvalidUri(err)
    }
}

impl From<IoError> for HttpError {
    fn from(err: IoError) -> Self {
        Self::Io(err)
    }
}

#[cfg(feature = "json")]
impl From<JsonError> for HttpError {
    fn from(err: JsonError) -> Self {
        Self::Json(err)
    }
}

/// HTTP プロトコルバージョン（.NET の System.Net.HttpVersion に相当）
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpVersion {
    pub major: u8,
    pub minor: u8,
}

impl HttpVersion {
    pub const HTTP_10: Self = Self { major: 1, minor: 0 };
    pub const HTTP_11: Self = Self { major: 1, minor: 1 };

    pub const fn new(major: u8, minor: u8) -> Self {
        Self { major, minor }
    }
}

impl Default for HttpVersion {
    fn default() -> Self {
        Self::HTTP_11
    }
}

impl fmt::Display for HttpVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HTTP/{}.{}", self.major, self.minor)
    }
}

/// HTTP リクエストメソッド（.NET の System.Net.Http.HttpMethod に相当）
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Head,
    Options,
    Patch,
    Trace,
    Connect,
}

impl HttpMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Patch => "PATCH",
            Self::Trace => "TRACE",
            Self::Connect => "CONNECT",
        }
    }

    pub fn parse(method: &str) -> HttpResult<Self> {
        if method.eq_ignore_ascii_case("GET") {
            Ok(Self::Get)
        } else if method.eq_ignore_ascii_case("POST") {
            Ok(Self::Post)
        } else if method.eq_ignore_ascii_case("PUT") {
            Ok(Self::Put)
        } else if method.eq_ignore_ascii_case("DELETE") {
            Ok(Self::Delete)
        } else if method.eq_ignore_ascii_case("HEAD") {
            Ok(Self::Head)
        } else if method.eq_ignore_ascii_case("OPTIONS") {
            Ok(Self::Options)
        } else if method.eq_ignore_ascii_case("PATCH") {
            Ok(Self::Patch)
        } else if method.eq_ignore_ascii_case("TRACE") {
            Ok(Self::Trace)
        } else if method.eq_ignore_ascii_case("CONNECT") {
            Ok(Self::Connect)
        } else {
            Err(HttpError::InvalidProtocol("未対応の HTTP メソッドです"))
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// HTTP ステータスコード（.NET の System.Net.HttpStatusCode に相当）
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HttpStatusCode(u16);

impl HttpStatusCode {
    pub const CONTINUE: Self = Self(100);
    pub const SWITCHING_PROTOCOLS: Self = Self(101);

    pub const OK: Self = Self(200);
    pub const CREATED: Self = Self(201);
    pub const ACCEPTED: Self = Self(202);
    pub const NO_CONTENT: Self = Self(204);
    pub const PARTIAL_CONTENT: Self = Self(206);

    pub const MOVED_PERMANENTLY: Self = Self(301);
    pub const FOUND: Self = Self(302);
    pub const SEE_OTHER: Self = Self(303);
    pub const NOT_MODIFIED: Self = Self(304);
    pub const TEMPORARY_REDIRECT: Self = Self(307);
    pub const PERMANENT_REDIRECT: Self = Self(308);

    pub const BAD_REQUEST: Self = Self(400);
    pub const UNAUTHORIZED: Self = Self(401);
    pub const FORBIDDEN: Self = Self(403);
    pub const NOT_FOUND: Self = Self(404);
    pub const METHOD_NOT_ALLOWED: Self = Self(405);
    pub const REQUEST_TIMEOUT: Self = Self(408);
    pub const CONFLICT: Self = Self(409);
    pub const GONE: Self = Self(410);
    pub const LENGTH_REQUIRED: Self = Self(411);
    pub const PAYLOAD_TOO_LARGE: Self = Self(413);
    pub const UNSUPPORTED_MEDIA_TYPE: Self = Self(415);
    pub const UNPROCESSABLE_CONTENT: Self = Self(422);
    pub const TOO_MANY_REQUESTS: Self = Self(429);

    pub const INTERNAL_SERVER_ERROR: Self = Self(500);
    pub const NOT_IMPLEMENTED: Self = Self(501);
    pub const BAD_GATEWAY: Self = Self(502);
    pub const SERVICE_UNAVAILABLE: Self = Self(503);
    pub const GATEWAY_TIMEOUT: Self = Self(504);

    pub fn from_u16(code: u16) -> HttpResult<Self> {
        if (100..=999).contains(&code) {
            Ok(Self(code))
        } else {
            Err(HttpError::InvalidProtocol(
                "HTTP ステータスコードが範囲外 (100-999) です",
            ))
        }
    }

    pub const fn as_u16(self) -> u16 {
        self.0
    }

    pub const fn is_informational(self) -> bool {
        self.0 >= 100 && self.0 <= 199
    }

    pub const fn is_success(self) -> bool {
        self.0 >= 200 && self.0 <= 299
    }

    pub const fn is_redirection(self) -> bool {
        self.0 >= 300 && self.0 <= 399
    }

    pub const fn is_client_error(self) -> bool {
        self.0 >= 400 && self.0 <= 499
    }

    pub const fn is_server_error(self) -> bool {
        self.0 >= 500 && self.0 <= 599
    }

    pub const fn reason_phrase(self) -> &'static str {
        match self.0 {
            100 => "Continue",
            101 => "Switching Protocols",
            200 => "OK",
            201 => "Created",
            202 => "Accepted",
            204 => "No Content",
            206 => "Partial Content",
            301 => "Moved Permanently",
            302 => "Found",
            303 => "See Other",
            304 => "Not Modified",
            307 => "Temporary Redirect",
            308 => "Permanent Redirect",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            409 => "Conflict",
            410 => "Gone",
            411 => "Length Required",
            413 => "Payload Too Large",
            415 => "Unsupported Media Type",
            422 => "Unprocessable Content",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            501 => "Not Implemented",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            _ => "",
        }
    }
}

impl fmt::Display for HttpStatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = self.reason_phrase();
        if reason.is_empty() {
            write!(f, "{}", self.0)
        } else {
            write!(f, "{} {}", self.0, reason)
        }
    }
}

/// 特定のヘッダー名に一致する全ヘッダー値のイテレータ
#[derive(Clone, Debug)]
pub struct HeaderValues<'a> {
    iter: core::slice::Iter<'a, (String, String)>,
    name: &'a str,
}

impl<'a> Iterator for HeaderValues<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        for (k, v) in self.iter.by_ref() {
            if k.eq_ignore_ascii_case(self.name) {
                return Some(v.as_str());
            }
        }
        None
    }
}

/// 大文字小文字を区別せず順序と複数値を保持する HTTP ヘッダーコレクション
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpHeaders {
    entries: Vec<(String, String)>,
}

impl HttpHeaders {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// 同名ヘッダーを残したまま末尾へ追加します（`Set-Cookie` や `Accept` など複数値に対応）。
    pub fn try_add(&mut self, name: &str, value: &str) -> HttpResult<()> {
        validate_header_name(name)?;
        validate_header_value(value)?;
        self.entries.push((String::from(name), String::from(value)));
        Ok(())
    }

    /// 同名ヘッダーが既に存在する場合は上書きし、存在しない場合は新規追加します。
    pub fn set(&mut self, name: &str, value: &str) -> HttpResult<()> {
        validate_header_name(name)?;
        validate_header_value(value)?;

        let mut replaced = false;
        self.entries.retain_mut(|(k, v)| {
            if k.eq_ignore_ascii_case(name) {
                if !replaced {
                    v.clear();
                    v.push_str(value);
                    replaced = true;
                    true
                } else {
                    false
                }
            } else {
                true
            }
        });

        if !replaced {
            self.entries.push((String::from(name), String::from(value)));
        }
        Ok(())
    }

    /// ヘッダー名（ASCII 大文字小文字非区別）に一致する最初の値を返します。
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// ヘッダー名（ASCII 大文字小文字非区別）に一致するすべての値を返します。
    pub fn get_all<'a>(&'a self, name: &'a str) -> HeaderValues<'a> {
        HeaderValues {
            iter: self.entries.iter(),
            name,
        }
    }

    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        self.entries.len() < before
    }

    pub fn iter(&self) -> core::slice::Iter<'_, (String, String)> {
        self.entries.iter()
    }

    pub fn content_type(&self) -> Option<&str> {
        self.get("Content-Type")
    }

    /// `Content-Length` を検証付きで解析します（矛盾する複数値がある場合はエラーを返します）。
    pub fn content_length(&self) -> HttpResult<Option<u64>> {
        let mut resolved: Option<u64> = None;
        for raw in self.get_all("Content-Length") {
            for part in raw.split(',') {
                let trimmed = part.trim_matches(|c| c == ' ' || c == '\t');
                if trimmed.is_empty() {
                    return Err(HttpError::InvalidHeader("Content-Length の値が空です"));
                }
                let val = trimmed
                    .parse::<u64>()
                    .map_err(|_| HttpError::InvalidHeader("Content-Length の数値が不正です"))?;
                match resolved {
                    None => resolved = Some(val),
                    Some(prev) if prev == val => {}
                    Some(_) => {
                        return Err(HttpError::InvalidHeader(
                            "矛盾する複数の Content-Length ヘッダーが含まれています",
                        ));
                    }
                }
            }
        }
        Ok(resolved)
    }

    /// `Transfer-Encoding` に `chunked` が含まれているかを判定します。
    pub fn is_chunked(&self) -> bool {
        for raw in self.get_all("Transfer-Encoding") {
            for token in raw.split(',') {
                let trimmed = token.trim_matches(|c| c == ' ' || c == '\t');
                if trimmed.eq_ignore_ascii_case("chunked") {
                    return true;
                }
            }
        }
        false
    }

    /// RFC 9112 に従い、このメッセージ完了後に接続を再利用（Keep-Alive）可能かを判定します。
    pub fn keep_alive(&self, version: HttpVersion) -> bool {
        let mut has_keep_alive = false;
        for raw in self.get_all("Connection") {
            for token in raw.split(',') {
                let trimmed = token.trim_matches(|c| c == ' ' || c == '\t');
                if trimmed.eq_ignore_ascii_case("close") {
                    return false;
                }
                if trimmed.eq_ignore_ascii_case("keep-alive") {
                    has_keep_alive = true;
                }
            }
        }
        if version >= HttpVersion::HTTP_11 {
            true
        } else {
            has_keep_alive
        }
    }
}

fn validate_header_name(name: &str) -> HttpResult<()> {
    if name.is_empty() {
        return Err(HttpError::InvalidHeader("ヘッダー名が空です"));
    }
    let ok = name.as_bytes().iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    });
    if ok {
        Ok(())
    } else {
        Err(HttpError::InvalidHeader(
            "ヘッダー名に使用できない文字が含まれています",
        ))
    }
}

fn validate_header_value(value: &str) -> HttpResult<()> {
    let ok = value
        .as_bytes()
        .iter()
        .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7F));
    if ok {
        Ok(())
    } else {
        Err(HttpError::InvalidHeader(
            "ヘッダー値に改行または制御文字が含まれています",
        ))
    }
}

/// HTTP リクエストまたはレスポンスのボディ本体（.NET の HttpContent 系クラス群を値型へ統合）
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpContent {
    body: Vec<u8>,
    content_type: Option<String>,
}

impl HttpContent {
    pub const fn empty() -> Self {
        Self {
            body: Vec::new(),
            content_type: None,
        }
    }

    pub fn bytes(data: impl Into<Vec<u8>>) -> Self {
        Self {
            body: data.into(),
            content_type: Some(String::from("application/octet-stream")),
        }
    }

    pub fn text(text: impl Into<String>) -> Self {
        Self {
            body: text.into().into_bytes(),
            content_type: Some(String::from("text/plain; charset=utf-8")),
        }
    }

    pub fn json(json_text: impl Into<String>) -> Self {
        Self {
            body: json_text.into().into_bytes(),
            content_type: Some(String::from("application/json; charset=utf-8")),
        }
    }

    pub fn form_url_encoded(pairs: &[(&str, &str)]) -> Self {
        let mut encoded = String::new();
        for (i, &(k, v)) in pairs.iter().enumerate() {
            if i > 0 {
                encoded.push('&');
            }
            encoded.push_str(&Uri::encode_component(k));
            encoded.push('=');
            encoded.push_str(&Uri::encode_component(v));
        }
        Self {
            body: encoded.into_bytes(),
            content_type: Some(String::from("application/x-www-form-urlencoded")),
        }
    }

    pub fn with_content_type(mut self, content_type: &str) -> HttpResult<Self> {
        validate_header_value(content_type)?;
        self.content_type = Some(String::from(content_type));
        Ok(self)
    }

    pub(crate) fn from_raw_parts(body: Vec<u8>, content_type: Option<String>) -> Self {
        Self { body, content_type }
    }

    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    pub fn content_length(&self) -> usize {
        self.body.len()
    }

    pub fn is_empty(&self) -> bool {
        self.body.is_empty()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.body
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.body
    }

    pub fn as_str(&self) -> HttpResult<&str> {
        core::str::from_utf8(&self.body).map_err(|_| HttpError::InvalidUtf8)
    }

    pub fn into_string(self) -> HttpResult<String> {
        String::from_utf8(self.body).map_err(|_| HttpError::InvalidUtf8)
    }

    /// `JsonValue` から `application/json; charset=utf-8` のボディを生成します。
    #[cfg(feature = "json")]
    pub fn json_value(value: &JsonValue) -> Self {
        Self::json(value.to_json_string())
    }

    /// 任意の型を JSON シリアライズして `HttpContent` を生成します（.NET の `JsonContent.Create` に相当）。
    #[cfg(feature = "json")]
    pub fn from_json<T: JsonSerialize + ?Sized>(value: &T) -> HttpResult<Self> {
        let serialized = JsonSerializer::serialize(value)?;
        Ok(Self::json(serialized))
    }

    /// ボディを `JsonValue` として解析します。
    #[cfg(feature = "json")]
    pub fn parse_json(&self) -> HttpResult<JsonValue> {
        Ok(JsonValue::parse(self.as_str()?)?)
    }

    /// ボディを JSON として指定した型 `T` へデシリアライズします。
    #[cfg(feature = "json")]
    pub fn deserialize_json<T: JsonDeserialize>(&self) -> HttpResult<T> {
        Ok(JsonSerializer::deserialize(self.as_str()?)?)
    }
}

/// HTTP リクエストメッセージ（.NET の System.Net.Http.HttpRequestMessage に相当）
#[derive(Clone, Debug)]
pub struct HttpRequestMessage {
    method: HttpMethod,
    uri: Uri,
    version: HttpVersion,
    headers: HttpHeaders,
    content: Option<HttpContent>,
}

impl HttpRequestMessage {
    pub const fn new(method: HttpMethod, uri: Uri) -> Self {
        Self {
            method,
            uri,
            version: HttpVersion::HTTP_11,
            headers: HttpHeaders::new(),
            content: None,
        }
    }

    pub fn get(uri: &str) -> HttpResult<Self> {
        Ok(Self::new(HttpMethod::Get, Uri::parse(uri)?))
    }

    pub fn post(uri: &str, content: HttpContent) -> HttpResult<Self> {
        Ok(Self::new(HttpMethod::Post, Uri::parse(uri)?).with_content(content))
    }

    pub fn put(uri: &str, content: HttpContent) -> HttpResult<Self> {
        Ok(Self::new(HttpMethod::Put, Uri::parse(uri)?).with_content(content))
    }

    pub fn delete(uri: &str) -> HttpResult<Self> {
        Ok(Self::new(HttpMethod::Delete, Uri::parse(uri)?))
    }

    pub fn with_version(mut self, version: HttpVersion) -> Self {
        self.version = version;
        self
    }

    pub fn with_header(mut self, name: &str, value: &str) -> HttpResult<Self> {
        self.headers.set(name, value)?;
        Ok(self)
    }

    pub fn with_content(mut self, content: HttpContent) -> Self {
        self.content = Some(content);
        self
    }

    #[cfg(feature = "json")]
    pub fn with_json<T: JsonSerialize + ?Sized>(self, value: &T) -> HttpResult<Self> {
        Ok(self.with_content(HttpContent::from_json(value)?))
    }

    #[cfg(feature = "json")]
    pub fn post_json<T: JsonSerialize + ?Sized>(uri: &str, value: &T) -> HttpResult<Self> {
        Ok(Self::post(uri, HttpContent::from_json(value)?)?)
    }

    #[cfg(feature = "json")]
    pub fn put_json<T: JsonSerialize + ?Sized>(uri: &str, value: &T) -> HttpResult<Self> {
        Ok(Self::put(uri, HttpContent::from_json(value)?)?)
    }

    pub const fn method(&self) -> HttpMethod {
        self.method
    }

    pub fn set_method(&mut self, method: HttpMethod) {
        self.method = method;
    }

    pub const fn uri(&self) -> &Uri {
        &self.uri
    }

    pub fn set_uri(&mut self, uri: Uri) {
        self.uri = uri;
    }

    pub const fn version(&self) -> HttpVersion {
        self.version
    }

    pub const fn headers(&self) -> &HttpHeaders {
        &self.headers
    }

    pub fn headers_mut(&mut self) -> &mut HttpHeaders {
        &mut self.headers
    }

    pub const fn content(&self) -> Option<&HttpContent> {
        self.content.as_ref()
    }

    pub fn content_mut(&mut self) -> &mut Option<HttpContent> {
        &mut self.content
    }
}

/// HTTP レスポンスメッセージ（.NET の System.Net.Http.HttpResponseMessage に相当）
#[derive(Clone, Debug)]
pub struct HttpResponseMessage {
    version: HttpVersion,
    status_code: HttpStatusCode,
    reason_phrase: String,
    headers: HttpHeaders,
    content: HttpContent,
}

impl HttpResponseMessage {
    pub fn new(status_code: HttpStatusCode) -> Self {
        Self {
            version: HttpVersion::HTTP_11,
            status_code,
            reason_phrase: String::from(status_code.reason_phrase()),
            headers: HttpHeaders::new(),
            content: HttpContent::empty(),
        }
    }

    pub(crate) fn from_parts(
        version: HttpVersion,
        status_code: HttpStatusCode,
        reason_phrase: String,
        headers: HttpHeaders,
        content: HttpContent,
    ) -> Self {
        Self {
            version,
            status_code,
            reason_phrase,
            headers,
            content,
        }
    }

    pub const fn version(&self) -> HttpVersion {
        self.version
    }

    pub const fn status_code(&self) -> HttpStatusCode {
        self.status_code
    }

    pub fn reason_phrase(&self) -> &str {
        &self.reason_phrase
    }

    pub const fn headers(&self) -> &HttpHeaders {
        &self.headers
    }

    pub fn headers_mut(&mut self) -> &mut HttpHeaders {
        &mut self.headers
    }

    pub const fn content(&self) -> &HttpContent {
        &self.content
    }

    pub fn into_content(self) -> HttpContent {
        self.content
    }

    pub const fn is_success_status_code(&self) -> bool {
        self.status_code.is_success()
    }

    /// ステータスコードが 200-299 以外の場合に `HttpError::StatusCode` を返します（.NET の `EnsureSuccessStatusCode` に相当）。
    pub fn ensure_success_status_code(&self) -> HttpResult<&Self> {
        if self.is_success_status_code() {
            Ok(self)
        } else {
            Err(HttpError::StatusCode {
                status: self.status_code,
                reason: self.reason_phrase.clone(),
            })
        }
    }

    pub fn bytes(&self) -> &[u8] {
        self.content.as_bytes()
    }

    pub fn text(&self) -> HttpResult<&str> {
        self.content.as_str()
    }

    /// レスポンスボディを `JsonValue` として解析します。
    #[cfg(feature = "json")]
    pub fn json_value(&self) -> HttpResult<JsonValue> {
        self.content.parse_json()
    }

    /// レスポンスボディを JSON として型 `T` へデシリアライズします。
    #[cfg(feature = "json")]
    pub fn json<T: JsonDeserialize>(&self) -> HttpResult<T> {
        self.content.deserialize_json()
    }
}
