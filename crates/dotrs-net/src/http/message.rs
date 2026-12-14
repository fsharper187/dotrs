use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use dotrs_core::System::IO::{IoError, IoErrorKind, IoResult, Read};
#[cfg(feature = "json")]
use dotrs_core::System::Text::Json::{JsonDeserialize, JsonSerialize, JsonSerializer, JsonValue};
use dotrs_pal::Mutex;

use super::headers::validate_header_value;
use super::{
    HttpError, HttpHeaders, HttpMethod, HttpResponseHead, HttpResult, HttpStatusCode, HttpVersion,
};
use crate::uri::{QueryParams, Uri};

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

    pub(super) fn from_raw_parts(body: Vec<u8>, content_type: Option<String>) -> Self {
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

    /// `application/x-www-form-urlencoded` 形式のボディを解析します。
    pub fn parse_form_urlencoded(&self) -> HttpResult<QueryParams> {
        Ok(QueryParams::parse_form_urlencoded(self.as_str()?)?)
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

type BoxedReader = Box<dyn Read + Send>;
type StreamFactory = dyn Fn() -> IoResult<BoxedReader> + Send + Sync;

#[derive(Clone)]
enum StreamSource {
    Single(Arc<Mutex<Option<BoxedReader>>>),
    Factory(Arc<StreamFactory>),
}

/// 大容量ボディをインメモリ展開せず逐次送信するためのストリーミングコンテンツ
#[derive(Clone)]
pub struct StreamContent {
    source: StreamSource,
    content_type: Option<String>,
    content_length: Option<u64>,
}

impl fmt::Debug for StreamContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamContent")
            .field("replayable", &self.is_replayable())
            .field("content_type", &self.content_type)
            .field("content_length", &self.content_length)
            .finish()
    }
}

impl StreamContent {
    /// 長さ不明のリーダーからチャンク転送 (`Transfer-Encoding: chunked`) 用 `StreamContent` を生成します。
    pub fn from_reader<R: Read + Send + 'static>(reader: R) -> Self {
        Self {
            source: StreamSource::Single(Arc::new(Mutex::new(Some(Box::new(reader))))),
            content_type: None,
            content_length: None,
        }
    }

    /// 固定長 (`Content-Length`) リーダーから `StreamContent` を生成します。
    pub fn from_sized_reader<R: Read + Send + 'static>(reader: R, content_length: u64) -> Self {
        Self {
            source: StreamSource::Single(Arc::new(Mutex::new(Some(Box::new(reader))))),
            content_type: None,
            content_length: Some(content_length),
        }
    }

    /// リダイレクトやリトライ時にも再送可能なファクトリ関数から `StreamContent` を生成します。
    pub fn from_factory<F>(factory: F, content_length: Option<u64>) -> Self
    where
        F: Fn() -> IoResult<Box<dyn Read + Send>> + Send + Sync + 'static,
    {
        Self {
            source: StreamSource::Factory(Arc::new(factory)),
            content_type: None,
            content_length,
        }
    }

    /// `Content-Type` ヘッダー値を設定します。
    pub fn with_content_type(mut self, content_type: &str) -> HttpResult<Self> {
        validate_header_value(content_type)?;
        self.content_type = Some(String::from(content_type));
        Ok(self)
    }

    pub(super) fn with_validated_content_type(mut self, content_type: String) -> Self {
        self.content_type = Some(content_type);
        self
    }

    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    pub const fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    pub const fn is_replayable(&self) -> bool {
        matches!(self.source, StreamSource::Factory(_))
    }

    pub(crate) fn can_open(&self) -> bool {
        match &self.source {
            StreamSource::Single(slot) => slot.lock().is_some(),
            StreamSource::Factory(_) => true,
        }
    }

    pub(crate) fn open_reader(&self) -> HttpResult<Box<dyn Read + Send>> {
        match &self.source {
            StreamSource::Single(slot) => slot.lock().take().ok_or_else(|| {
                HttpError::Io(IoError::new(
                    IoErrorKind::InvalidInput,
                    "1 回限りの StreamContent は既に消費されているため再送できません",
                ))
            }),
            StreamSource::Factory(factory) => Ok(factory()?),
        }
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
    stream_content: Option<StreamContent>,
}

impl HttpRequestMessage {
    pub const fn new(method: HttpMethod, uri: Uri) -> Self {
        Self {
            method,
            uri,
            version: HttpVersion::HTTP_11,
            headers: HttpHeaders::new(),
            content: None,
            stream_content: None,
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

    /// `Authorization: Basic ...` ヘッダーを設定します。
    pub fn with_basic_auth(mut self, username: &str, password: &str) -> HttpResult<Self> {
        self.headers.set_basic_auth(username, password)?;
        Ok(self)
    }

    /// `Authorization: Bearer ...` ヘッダーを設定します。
    pub fn with_bearer_auth(mut self, token: &str) -> HttpResult<Self> {
        self.headers.set_bearer_auth(token)?;
        Ok(self)
    }

    pub fn with_content(mut self, content: HttpContent) -> Self {
        self.stream_content = None;
        self.content = Some(content);
        self
    }

    /// ストリーミング送信用ボディ (`StreamContent`) を設定します。
    pub fn with_stream_content(mut self, stream: StreamContent) -> Self {
        self.content = None;
        self.stream_content = Some(stream);
        self
    }

    /// `multipart/form-data` ボディを設定します（ストリームパートを含む場合は `StreamContent`、含まない場合は `HttpContent` として設定）。
    pub fn with_multipart(self, multipart: super::MultipartFormDataContent) -> HttpResult<Self> {
        if multipart.has_stream_parts() {
            Ok(self.with_stream_content(multipart.into_stream_content()))
        } else {
            Ok(self.with_content(multipart.into_http_content()?))
        }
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

    pub const fn stream_content(&self) -> Option<&StreamContent> {
        self.stream_content.as_ref()
    }

    pub fn stream_content_mut(&mut self) -> &mut Option<StreamContent> {
        &mut self.stream_content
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

    pub(super) fn from_head_and_body(head: HttpResponseHead, body: Vec<u8>) -> Self {
        let content_type = head.headers.content_type().map(String::from);
        let content = HttpContent::from_raw_parts(body, content_type);
        Self {
            version: head.version,
            status_code: head.status_code,
            reason_phrase: head.reason_phrase,
            headers: head.headers,
            content,
        }
    }

    pub(crate) fn replace_body(&mut self, body: Vec<u8>) {
        let content_type = self.headers.content_type().map(String::from);
        self.content = HttpContent::from_raw_parts(body, content_type);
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
