#[cfg(feature = "tls")]
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::SocketAddr;
use core::time::Duration;
use dotrs_async::{CancellationToken, Either2, Task};
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoError, IoErrorKind, IoResult, Read, Write};

use super::builder::ClientInner;
use crate::dns::Dns;
use crate::http::{BodyFraming, HttpError, HttpResponseHead, HttpResult};
#[cfg(feature = "tls")]
use crate::tcp::Shutdown;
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

    pub(super) async fn read_with_token_async(
        &mut self,
        buf: &mut [u8],
        token: &CancellationToken,
    ) -> IoResult<usize> {
        if token.is_cancellation_requested() {
            return Err(canceled_io_error());
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if !token.can_be_canceled() {
            return self.read_async(buf).await;
        }
        match self {
            Self::Plain(tcp) => tcp.read_with_token_async(buf, token).await,
            #[cfg(feature = "tls")]
            Self::Tls(tls) => {
                let tcp_abort = tls.get_ref().try_clone().ok();
                run_tls_cancellable(tcp_abort, tls.read_async(buf), token).await
            }
        }
    }

    pub(super) async fn write_with_token_async(
        &mut self,
        buf: &[u8],
        token: &CancellationToken,
    ) -> IoResult<usize> {
        if token.is_cancellation_requested() {
            return Err(canceled_io_error());
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if !token.can_be_canceled() {
            return self.write_async(buf).await;
        }
        match self {
            Self::Plain(tcp) => tcp.write_with_token_async(buf, token).await,
            #[cfg(feature = "tls")]
            Self::Tls(tls) => {
                let tcp_abort = tls.get_ref().try_clone().ok();
                run_tls_cancellable(tcp_abort, tls.write_async(buf), token).await
            }
        }
    }

    pub(super) async fn flush_with_token_async(
        &mut self,
        token: &CancellationToken,
    ) -> IoResult<()> {
        if token.is_cancellation_requested() {
            return Err(canceled_io_error());
        }
        if !token.can_be_canceled() {
            return self.flush_async().await;
        }
        match self {
            Self::Plain(tcp) => tcp.flush_async().await,
            #[cfg(feature = "tls")]
            Self::Tls(tls) => {
                let tcp_abort = tls.get_ref().try_clone().ok();
                run_tls_cancellable(tcp_abort, tls.flush_async(), token).await
            }
        }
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

pub(super) struct CancellableHttpStream<'a, 'b> {
    pub(super) stream: &'a mut HttpStream,
    pub(super) token: &'b CancellationToken,
}

impl AsyncRead for CancellableHttpStream<'_, '_> {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.stream.read_with_token_async(buf, self.token).await
    }
}

impl AsyncWrite for CancellableHttpStream<'_, '_> {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.stream.write_with_token_async(buf, self.token).await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        self.stream.flush_with_token_async(self.token).await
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

impl ClientInner {
    pub(super) fn checkout_connection(&self, key: &PoolKey) -> Option<ActiveConnection> {
        if self.max_connections_per_server == 0 {
            return None;
        }
        let now = dotrs_pal::now_micros();
        self.pool.lock().take(
            key,
            now,
            self.pooled_connection_lifetime,
            self.pooled_connection_idle_timeout,
        )
    }

    pub(super) fn checkin_connection(&self, key: PoolKey, conn: ActiveConnection) {
        let now = dotrs_pal::now_micros();
        self.pool.lock().put(
            key,
            conn,
            now,
            self.max_connections_per_server,
            self.pooled_connection_lifetime,
            self.pooled_connection_idle_timeout,
        );
    }

    pub(super) fn open_connection_sync(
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
        let tcp = connect_tcp_sync(&addrs, self.connect_timeout, deadline_micros)?;
        let _ = tcp.set_nodelay(true);

        let rw_timeout = remaining_timeout(deadline_micros)?;
        tcp.set_read_timeout(rw_timeout)?;
        tcp.set_write_timeout(rw_timeout)?;

        #[cfg(feature = "tls")]
        let stream = if key.is_https {
            let tls = TlsStream::connect_with_config(tcp, &key.host, &self.tls_config)?;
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

    pub(super) async fn open_connection_with_token_async(
        &self,
        key: &PoolKey,
        deadline_micros: Option<u64>,
        token: &CancellationToken,
    ) -> HttpResult<ActiveConnection> {
        if token.is_cancellation_requested() {
            return Err(HttpError::canceled());
        }
        #[cfg(not(feature = "tls"))]
        if key.is_https {
            return Err(HttpError::UnsupportedScheme);
        }

        let _ = remaining_timeout(deadline_micros)?;
        let addrs = lookup_host_with_token_async(&key.host, key.port, token).await?;
        let tcp =
            connect_tcp_with_token_async(&addrs, self.connect_timeout, deadline_micros, token)
                .await?;
        let _ = tcp.set_nodelay(true);

        let rw_timeout = remaining_timeout(deadline_micros)?;
        tcp.set_read_timeout(rw_timeout)?;
        tcp.set_write_timeout(rw_timeout)?;

        #[cfg(feature = "tls")]
        let stream = if key.is_https {
            let tcp_abort = if token.can_be_canceled() {
                tcp.try_clone().ok()
            } else {
                None
            };
            let hs_fut = TlsStream::connect_with_config_async(tcp, &key.host, &self.tls_config);
            let tls = if token.can_be_canceled() {
                run_tls_cancellable(tcp_abort, hs_fut, token).await?
            } else {
                hs_fut.await?
            };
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
}

fn canceled_io_error() -> IoError {
    IoError::new(IoErrorKind::OperationCanceled, "HTTP 操作はキャンセルされました")
}

#[cfg(feature = "tls")]
async fn run_tls_cancellable<T, F>(
    tcp_abort: Option<TcpStream>,
    fut: F,
    token: &CancellationToken,
) -> IoResult<T>
where
    F: core::future::Future<Output = IoResult<T>>,
{
    match Task::when_any(fut, token.cancelled()).await {
        Either2::First(res) => res,
        Either2::Second(()) => {
            if let Some(sock) = tcp_abort {
                let _ = sock.shutdown(Shutdown::Both);
            }
            Err(canceled_io_error())
        }
    }
}

async fn lookup_host_with_token_async(
    host: &str,
    port: u16,
    token: &CancellationToken,
) -> HttpResult<Vec<SocketAddr>> {
    if token.is_cancellation_requested() {
        return Err(HttpError::canceled());
    }
    let owned_host = String::from(host);
    let mut worker = Task::run(move || Dns::lookup_host(&owned_host, port));
    if token.can_be_canceled() {
        match Task::when_any(&mut worker, token.cancelled()).await {
            Either2::First(res) => Ok(res?),
            Either2::Second(()) => Err(HttpError::canceled()),
        }
    } else {
        Ok(worker.await?)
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

async fn connect_tcp_with_token_async(
    addrs: &[SocketAddr],
    connect_timeout: Option<Duration>,
    deadline_micros: Option<u64>,
    token: &CancellationToken,
) -> HttpResult<TcpStream> {
    if token.is_cancellation_requested() {
        return Err(HttpError::canceled());
    }
    if addrs.is_empty() {
        return Err(HttpError::Io(IoError::new(
            IoErrorKind::InvalidInput,
            "接続先アドレスが見つかりません",
        )));
    }
    let mut last_err = None;
    for &addr in addrs {
        if token.is_cancellation_requested() {
            return Err(HttpError::canceled());
        }
        let rem = remaining_timeout(deadline_micros)?;
        let step_timeout = compute_connect_timeout(connect_timeout, rem);
        let res = match step_timeout {
            Some(dur) => {
                let dur = dur.max(Duration::from_micros(1));
                match Task::with_timeout(dur, TcpStream::connect_with_token_async(addr, token))
                    .await
                {
                    Ok(inner) => inner,
                    Err(_) => Err(IoError::new(
                        IoErrorKind::TimedOut,
                        "TCP 接続がタイムアウトしました",
                    )),
                }
            }
            None => TcpStream::connect_with_token_async(addr, token).await,
        };
        match res {
            Ok(stream) => return Ok(stream),
            Err(e) => {
                if e.kind() == IoErrorKind::OperationCanceled || token.is_cancellation_requested() {
                    return Err(HttpError::canceled());
                }
                last_err = Some(e);
            }
        }
    }
    Err(HttpError::Io(last_err.unwrap_or_else(|| {
        IoError::new(IoErrorKind::InvalidInput, "接続先アドレスが見つかりません")
    })))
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

const MAX_REDIRECT_DRAIN_BYTES: u64 = 16 * 1024;

fn prepare_redirect_drain(
    head: &HttpResponseHead,
    conn: &mut ActiveConnection,
    want_keep_alive: bool,
) -> Option<u64> {
    if !want_keep_alive || !head.keep_alive {
        return None;
    }
    let len = match head.framing {
        BodyFraming::Empty | BodyFraming::ContentLength(0) => 0u64,
        BodyFraming::ContentLength(n) if n <= MAX_REDIRECT_DRAIN_BYTES => n,
        _ => return None,
    };
    let from_buf = (conn.read_buf.len() as u64).min(len);
    if from_buf > 0 {
        let take = usize::try_from(from_buf).unwrap_or(conn.read_buf.len());
        conn.read_buf.drain(..take);
    }
    Some(len.saturating_sub(from_buf))
}

pub(super) fn drain_redirect_conn_sync(
    inner: &ClientInner,
    head: &HttpResponseHead,
    mut conn: ActiveConnection,
    key: PoolKey,
    want_keep_alive: bool,
) {
    let Some(mut rem) = prepare_redirect_drain(head, &mut conn, want_keep_alive) else {
        return;
    };
    let mut trash = [0u8; 2048];
    while rem > 0 {
        let to_read = usize::try_from(rem).unwrap_or(trash.len()).min(trash.len());
        let Some(slice) = trash.get_mut(..to_read) else {
            return;
        };
        let Ok(n) = conn.stream.read(slice) else {
            return;
        };
        if n == 0 {
            return;
        }
        rem = rem.saturating_sub(n as u64);
    }
    if conn.read_buf.is_empty() {
        inner.checkin_connection(key, conn);
    }
}

pub(super) async fn drain_redirect_conn_with_token_async(
    inner: &ClientInner,
    head: &HttpResponseHead,
    mut conn: ActiveConnection,
    key: PoolKey,
    want_keep_alive: bool,
    token: &CancellationToken,
) -> HttpResult<()> {
    if token.is_cancellation_requested() {
        return Err(HttpError::canceled());
    }
    let Some(mut rem) = prepare_redirect_drain(head, &mut conn, want_keep_alive) else {
        return Ok(());
    };
    let mut trash = [0u8; 2048];
    while rem > 0 {
        let to_read = usize::try_from(rem).unwrap_or(trash.len()).min(trash.len());
        let Some(slice) = trash.get_mut(..to_read) else {
            return Ok(());
        };
        match conn.stream.read_with_token_async(slice, token).await {
            Ok(0) | Err(_) if token.is_cancellation_requested() => {
                return Err(HttpError::canceled());
            }
            Ok(0) | Err(_) => return Ok(()),
            Ok(n) => {
                rem = rem.saturating_sub(n as u64);
            }
        }
    }
    if conn.read_buf.is_empty() {
        inner.checkin_connection(key, conn);
    }
    Ok(())
}
