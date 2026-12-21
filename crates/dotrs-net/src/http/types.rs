use alloc::string::String;
use core::fmt;
use dotrs_core::System::IO::{IoError, IoErrorKind};
#[cfg(feature = "json")]
use dotrs_core::System::Text::Json::JsonError;

use super::HttpHeaders;
use crate::uri::UriError;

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
    pub const fn canceled() -> Self {
        Self::Io(IoError::new(
            IoErrorKind::OperationCanceled,
            "HTTP 操作はキャンセルされました",
        ))
    }

    pub const fn is_canceled(&self) -> bool {
        matches!(self, Self::Io(err) if matches!(err.kind(), IoErrorKind::OperationCanceled))
    }

    pub const fn is_timeout(&self) -> bool {
        matches!(self, Self::Io(err) if matches!(err.kind(), IoErrorKind::TimedOut))
    }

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

impl From<dotrs_async::OperationCanceledError> for HttpError {
    fn from(_: dotrs_async::OperationCanceledError) -> Self {
        Self::canceled()
    }
}

impl From<dotrs_async::TimeoutError> for HttpError {
    fn from(err: dotrs_async::TimeoutError) -> Self {
        Self::Io(IoError::from(err))
    }
}

impl From<HttpError> for IoError {
    fn from(err: HttpError) -> Self {
        match err {
            HttpError::Io(io_err) => io_err,
            HttpError::ConnectionClosed => Self::new(
                IoErrorKind::UnexpectedEof,
                "HTTP レスポンス受信前に接続が閉じられました",
            ),
            HttpError::HeadersTooLarge => Self::new(
                IoErrorKind::InvalidData,
                "HTTP レスポンスヘッダーが上限サイズを超えました",
            ),
            HttpError::BodyTooLarge => Self::new(
                IoErrorKind::InvalidData,
                "HTTP レスポンスボディが上限サイズを超えました",
            ),
            HttpError::InvalidHeader(msg) => Self::new(IoErrorKind::InvalidData, msg),
            HttpError::InvalidProtocol(msg) => Self::new(IoErrorKind::InvalidData, msg),
            HttpError::TooManyRedirects => Self::new(
                IoErrorKind::InvalidData,
                "HTTP リダイレクト回数が上限を超えました",
            ),
            HttpError::InvalidUtf8 => Self::new(
                IoErrorKind::InvalidUtf8,
                "HTTP ボディが有効な UTF-8 ではありません",
            ),
            HttpError::InvalidUri(_) => {
                Self::new(IoErrorKind::InvalidInput, "URI の形式が不正です")
            }
            HttpError::UnsupportedScheme => Self::new(
                IoErrorKind::InvalidInput,
                "未対応の URI スキームです (http / https のみ対応)",
            ),
            HttpError::StatusCode { .. } => {
                Self::new(IoErrorKind::Other, "HTTP エラーステータスを受信しました")
            }
            #[cfg(feature = "json")]
            HttpError::Json(_) => Self::new(
                IoErrorKind::InvalidData,
                "HTTP JSON の解析または変換に失敗しました",
            ),
        }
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

/// HTTP/1.x メッセージボディのフレーミング種別（クライアント・サーバー共用）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFraming {
    Empty,
    ContentLength(u64),
    Chunked,
    UntilEof,
}

/// 解析済み HTTP/1.x リクエストヘッダ（将来の HTTP サーバー・WS テストサーバー共用）
#[derive(Clone, Debug)]
pub struct HttpRequestHead {
    pub method: HttpMethod,
    pub raw_target: String,
    pub version: HttpVersion,
    pub headers: HttpHeaders,
    pub framing: BodyFraming,
    pub keep_alive: bool,
}

/// 解析済み HTTP/1.x レスポンスヘッダ
#[derive(Clone, Debug)]
pub struct HttpResponseHead {
    pub version: HttpVersion,
    pub status_code: HttpStatusCode,
    pub reason_phrase: String,
    pub headers: HttpHeaders,
    pub framing: BodyFraming,
    pub keep_alive: bool,
}

impl HttpResponseHead {
    /// 指定ステータスコードに対する既定の HTTP/1.1 レスポンスヘッダを生成します。
    pub fn new(status_code: HttpStatusCode) -> Self {
        Self {
            version: HttpVersion::HTTP_11,
            status_code,
            reason_phrase: String::from(status_code.reason_phrase()),
            headers: HttpHeaders::new(),
            framing: BodyFraming::Empty,
            keep_alive: true,
        }
    }
}
