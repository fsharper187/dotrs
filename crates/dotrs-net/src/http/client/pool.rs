#[cfg(feature = "tls")]
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoError, IoErrorKind, IoResult, Read, Write};

use crate::http::{HttpError, HttpResult};
use crate::tcp::TcpStream;
#[cfg(feature = "tls")]
use crate::tls::TlsStream;
use crate::uri::Uri;

const MAX_POOLED_BUF_CAPACITY: usize = 16 * 1024;

pub(super) enum HttpStream {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<TlsStream<TcpStream>>),
}

impl HttpStream {
    fn tcp_ref(&self) -> &TcpStream {
        match self {
            Self::Plain(tcp) => tcp,
            #[cfg(feature = "tls")]
            Self::Tls(tls) => tls.get_ref(),
        }
    }

    pub(super) fn apply_rw_timeout(&self, timeout: Option<Duration>) -> HttpResult<()> {
        let tcp = self.tcp_ref();
        tcp.set_read_timeout(timeout)?;
        tcp.set_write_timeout(timeout)?;
        Ok(())
    }
}

impl Read for HttpStream {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for HttpStream {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> IoResult<()> {
        match self {
            Self::Plain(s) => s.flush(),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.flush(),
        }
    }
}

impl AsyncRead for HttpStream {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        match self {
            Self::Plain(s) => s.read_async(buf).await,
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.read_async(buf).await,
        }
    }
}

impl AsyncWrite for HttpStream {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        match self {
            Self::Plain(s) => s.write_async(buf).await,
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.write_async(buf).await,
        }
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        match self {
            Self::Plain(s) => s.flush_async().await,
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.flush_async().await,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct PoolKey {
    pub(super) is_https: bool,
    pub(super) host: String,
    pub(super) port: u16,
}

impl PoolKey {
    pub(super) fn from_uri(uri: &Uri) -> HttpResult<Self> {
        let is_https = if uri.is_http() {
            false
        } else if uri.is_https() {
            true
        } else {
            return Err(HttpError::UnsupportedScheme);
        };
        let port = uri
            .port_or_default()
            .unwrap_or(if is_https { 443 } else { 80 });
        Ok(Self {
            is_https,
            host: String::from(uri.host()),
            port,
        })
    }
}

pub(super) struct ActiveConnection {
    pub(super) stream: HttpStream,
    pub(super) read_buf: Vec<u8>,
    pub(super) created_at_micros: u64,
}

pub(super) struct IdleConnection {
    stream: HttpStream,
    read_buf: Vec<u8>,
    created_at_micros: u64,
    idle_since_micros: u64,
}

pub(super) struct ConnectionPool {
    buckets: BTreeMap<PoolKey, Vec<IdleConnection>>,
}

impl ConnectionPool {
    pub(super) const fn new() -> Self {
        Self {
            buckets: BTreeMap::new(),
        }
    }

    pub(super) fn take(
        &mut self,
        key: &PoolKey,
        now_micros: u64,
        lifetime: Option<Duration>,
        idle_timeout: Option<Duration>,
    ) -> Option<ActiveConnection> {
        let bucket = self.buckets.get_mut(key)?;
        bucket.retain(|c| !is_expired(c, now_micros, lifetime, idle_timeout));
        let picked = bucket.pop();
        if bucket.is_empty() {
            self.buckets.remove(key);
        }
        picked.map(|idle| ActiveConnection {
            stream: idle.stream,
            read_buf: idle.read_buf,
            created_at_micros: idle.created_at_micros,
        })
    }

    pub(super) fn put(
        &mut self,
        key: PoolKey,
        mut conn: ActiveConnection,
        now_micros: u64,
        max_per_server: usize,
        lifetime: Option<Duration>,
        idle_timeout: Option<Duration>,
    ) {
        if max_per_server == 0
            || !conn.read_buf.is_empty()
            || is_lifetime_expired(conn.created_at_micros, now_micros, lifetime)
        {
            return;
        }

        if conn.read_buf.capacity() > MAX_POOLED_BUF_CAPACITY {
            conn.read_buf = Vec::new();
        }

        let bucket = self.buckets.entry(key).or_default();
        bucket.retain(|c| !is_expired(c, now_micros, lifetime, idle_timeout));
        while bucket.len() >= max_per_server {
            bucket.remove(0);
        }
        bucket.push(IdleConnection {
            stream: conn.stream,
            read_buf: conn.read_buf,
            created_at_micros: conn.created_at_micros,
            idle_since_micros: now_micros,
        });
    }

    pub(super) fn clear(&mut self) {
        self.buckets.clear();
    }

    pub(super) fn idle_count(
        &mut self,
        now_micros: u64,
        lifetime: Option<Duration>,
        idle_timeout: Option<Duration>,
    ) -> usize {
        let mut total = 0usize;
        self.buckets.retain(|_, bucket| {
            bucket.retain(|c| !is_expired(c, now_micros, lifetime, idle_timeout));
            total += bucket.len();
            !bucket.is_empty()
        });
        total
    }
}

pub(super) fn duration_to_micros(dur: Duration) -> u64 {
    dur.as_micros().min(u64::MAX as u128) as u64
}

fn is_lifetime_expired(
    created_at_micros: u64,
    now_micros: u64,
    lifetime: Option<Duration>,
) -> bool {
    match lifetime {
        Some(d) => now_micros.saturating_sub(created_at_micros) >= duration_to_micros(d),
        None => false,
    }
}

fn is_expired(
    conn: &IdleConnection,
    now_micros: u64,
    lifetime: Option<Duration>,
    idle_timeout: Option<Duration>,
) -> bool {
    if is_lifetime_expired(conn.created_at_micros, now_micros, lifetime) {
        return true;
    }
    if let Some(idle_dur) = idle_timeout
        && now_micros.saturating_sub(conn.idle_since_micros) >= duration_to_micros(idle_dur)
    {
        return true;
    }
    false
}

pub(super) fn remaining_timeout(deadline_micros: Option<u64>) -> HttpResult<Option<Duration>> {
    let Some(deadline) = deadline_micros else {
        return Ok(None);
    };
    let now = dotrs_pal::now_micros();
    if now >= deadline {
        return Err(HttpError::Io(IoError::new(
            IoErrorKind::TimedOut,
            "HTTP リクエストがタイムアウトしました",
        )));
    }
    Ok(Some(Duration::from_micros(deadline - now)))
}

pub(super) fn compute_connect_timeout(
    connect_timeout: Option<Duration>,
    remaining_req_timeout: Option<Duration>,
) -> Option<Duration> {
    match (connect_timeout, remaining_req_timeout) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

pub(super) fn is_timeout_error(err: &HttpError) -> bool {
    matches!(err, HttpError::Io(io_err) if io_err.kind() == IoErrorKind::TimedOut)
}

pub(super) fn should_retry_after_read_error(err: &HttpError) -> bool {
    match err {
        HttpError::ConnectionClosed => true,
        HttpError::Io(io_err) => matches!(
            io_err.kind(),
            IoErrorKind::ConnectionReset
                | IoErrorKind::ConnectionAborted
                | IoErrorKind::NotConnected
                | IoErrorKind::UnexpectedEof
        ),
        _ => false,
    }
}
