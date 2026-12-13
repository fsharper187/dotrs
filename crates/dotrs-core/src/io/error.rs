use core::fmt;

use dotrs_pal::PalErrorKind;

/// 入出力エラーの分類
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoErrorKind {
    NotFound,
    PermissionDenied,
    AlreadyExists,
    DirectoryNotEmpty,
    BrokenPipe,
    ConnectionRefused,
    ConnectionReset,
    ConnectionAborted,
    NotConnected,
    AddrInUse,
    AddrNotAvailable,
    HostNotFound,
    TimedOut,
    OperationCanceled,
    WouldBlock,
    Interrupted,
    AuthenticationFailed,
    InvalidData,
    InvalidInput,
    InvalidUtf8,
    UnexpectedEof,
    WriteZero,
    Other,
}

/// System::IO 共通の入出力エラー型
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoError {
    kind: IoErrorKind,
    os_code: Option<u32>,
    message: Option<&'static str>,
}

pub type IoResult<T> = Result<T, IoError>;

impl IoError {
    pub const fn new(kind: IoErrorKind, message: &'static str) -> Self {
        Self {
            kind,
            os_code: None,
            message: Some(message),
        }
    }

    pub const fn from_os_error(code: u32) -> Self {
        let kind = match dotrs_pal::classify_os_error(code) {
            PalErrorKind::NotFound => IoErrorKind::NotFound,
            PalErrorKind::PermissionDenied => IoErrorKind::PermissionDenied,
            PalErrorKind::AlreadyExists => IoErrorKind::AlreadyExists,
            PalErrorKind::DirectoryNotEmpty => IoErrorKind::DirectoryNotEmpty,
            PalErrorKind::BrokenPipe => IoErrorKind::BrokenPipe,
            PalErrorKind::ConnectionRefused => IoErrorKind::ConnectionRefused,
            PalErrorKind::ConnectionReset => IoErrorKind::ConnectionReset,
            PalErrorKind::ConnectionAborted => IoErrorKind::ConnectionAborted,
            PalErrorKind::NotConnected => IoErrorKind::NotConnected,
            PalErrorKind::AddrInUse => IoErrorKind::AddrInUse,
            PalErrorKind::AddrNotAvailable => IoErrorKind::AddrNotAvailable,
            PalErrorKind::HostNotFound => IoErrorKind::HostNotFound,
            PalErrorKind::TimedOut => IoErrorKind::TimedOut,
            PalErrorKind::OperationCanceled => IoErrorKind::OperationCanceled,
            PalErrorKind::WouldBlock => IoErrorKind::WouldBlock,
            PalErrorKind::Interrupted => IoErrorKind::Interrupted,
            PalErrorKind::InvalidData => IoErrorKind::InvalidData,
            PalErrorKind::InvalidInput => IoErrorKind::InvalidInput,
            PalErrorKind::Other => IoErrorKind::Other,
        };
        Self {
            kind,
            os_code: Some(code),
            message: None,
        }
    }

    pub const fn kind(&self) -> IoErrorKind {
        self.kind
    }

    pub const fn raw_os_error(&self) -> Option<u32> {
        self.os_code
    }

    pub const fn message(&self) -> Option<&'static str> {
        self.message
    }
}

impl fmt::Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(msg) = self.message {
            write!(f, "{:?}: {}", self.kind, msg)
        } else if let Some(code) = self.os_code {
            write!(f, "{:?} (OS error {})", self.kind, code)
        } else {
            write!(f, "{:?}", self.kind)
        }
    }
}

impl core::error::Error for IoError {}

impl From<dotrs_async::OperationCanceledError> for IoError {
    fn from(_: dotrs_async::OperationCanceledError) -> Self {
        Self::new(IoErrorKind::OperationCanceled, "操作はキャンセルされました")
    }
}

impl From<dotrs_async::TimeoutError> for IoError {
    fn from(_: dotrs_async::TimeoutError) -> Self {
        Self::new(IoErrorKind::TimedOut, "操作がタイムアウトしました")
    }
}
