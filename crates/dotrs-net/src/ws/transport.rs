#[cfg(feature = "tls")]
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
#[cfg(feature = "tls")]
use core::future::Future;
use core::net::SocketAddr;
use core::time::Duration;

use dotrs_async::{CancellationToken, Either2, Task};
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoError, IoErrorKind, IoResult, Read, Write};

use crate::dns::Dns;
use crate::http::{HttpError, HttpResult};
#[cfg(feature = "tls")]
use crate::tcp::Shutdown;
use crate::tcp::TcpStream;
#[cfg(feature = "tls")]
use crate::tls::{TlsClientConfig, TlsStream};

pub(super) enum WsTransport {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<TlsStream<TcpStream>>),
}

impl WsTransport {
    fn tcp_ref(&self) -> &TcpStream {
        match self {
            Self::Plain(tcp) => tcp,
            #[cfg(feature = "tls")]
            Self::Tls(tls) => tls.get_ref(),
        }
    }

    pub(super) fn set_rw_timeout(&self, timeout: Option<Duration>) -> IoResult<()> {
        let tcp = self.tcp_ref();
        tcp.set_read_timeout(timeout)?;
        tcp.set_write_timeout(timeout)?;
        Ok(())
    }

    pub(super) fn shutdown_tls_best_effort(&mut self) {
        #[cfg(feature = "tls")]
        if let Self::Tls(tls) = self {
            let _ = tls.shutdown_tls();
        }
    }

    pub(super) async fn shutdown_tls_best_effort_async(&mut self) {
        #[cfg(feature = "tls")]
        if let Self::Tls(tls) = self {
            let _ = tls.shutdown_tls_async().await;
        }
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

    pub(super) async fn write_all_with_token_async(
        &mut self,
        mut buf: &[u8],
        token: &CancellationToken,
    ) -> IoResult<()> {
        while !buf.is_empty() {
            let n = self.write_with_token_async(buf, token).await?;
            if n == 0 {
                return Err(IoError::new(
                    IoErrorKind::WriteZero,
                    "WebSocket フレームの書き込みが 0 バイトで停止しました",
                ));
            }
            let Some(rest) = buf.get(n..) else {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "WebSocket フレームの書き込みサイズがバッファ長を超えました",
                ));
            };
            buf = rest;
        }
        self.flush_with_token_async(token).await
    }
}

impl Read for WsTransport {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        match self {
            Self::Plain(tcp) => tcp.read(buf),
            #[cfg(feature = "tls")]
            Self::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for WsTransport {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        match self {
            Self::Plain(tcp) => tcp.write(buf),
            #[cfg(feature = "tls")]
            Self::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> IoResult<()> {
        match self {
            Self::Plain(tcp) => tcp.flush(),
            #[cfg(feature = "tls")]
            Self::Tls(tls) => tls.flush(),
        }
    }
}

impl AsyncRead for WsTransport {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        match self {
            Self::Plain(tcp) => tcp.read_async(buf).await,
            #[cfg(feature = "tls")]
            Self::Tls(tls) => tls.read_async(buf).await,
        }
    }
}

impl AsyncWrite for WsTransport {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        match self {
            Self::Plain(tcp) => tcp.write_async(buf).await,
            #[cfg(feature = "tls")]
            Self::Tls(tls) => tls.write_async(buf).await,
        }
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        match self {
            Self::Plain(tcp) => tcp.flush_async().await,
            #[cfg(feature = "tls")]
            Self::Tls(tls) => tls.flush_async().await,
        }
    }
}

pub(super) struct CancellableWsTransport<'a, 'b> {
    pub(super) transport: &'a mut WsTransport,
    pub(super) token: &'b CancellationToken,
}

impl AsyncRead for CancellableWsTransport<'_, '_> {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.transport.read_with_token_async(buf, self.token).await
    }
}

impl AsyncWrite for CancellableWsTransport<'_, '_> {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.transport.write_with_token_async(buf, self.token).await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        self.transport.flush_with_token_async(self.token).await
    }
}

pub(super) fn compute_deadline_micros(timeout: Option<Duration>) -> HttpResult<Option<u64>> {
    let Some(dur) = timeout else {
        return Ok(None);
    };
    if dur.is_zero() {
        return Err(HttpError::Io(IoError::new(
            IoErrorKind::TimedOut,
            "WebSocket 接続がタイムアウトしました",
        )));
    }
    let us = dur.as_micros().min(u64::MAX as u128) as u64;
    Ok(Some(dotrs_pal::now_micros().saturating_add(us)))
}

pub(super) fn remaining_timeout(deadline_micros: Option<u64>) -> HttpResult<Option<Duration>> {
    let Some(deadline) = deadline_micros else {
        return Ok(None);
    };
    let now = dotrs_pal::now_micros();
    if now >= deadline {
        return Err(HttpError::Io(IoError::new(
            IoErrorKind::TimedOut,
            "WebSocket 接続がタイムアウトしました",
        )));
    }
    Ok(Some(Duration::from_micros(deadline - now)))
}

fn compute_step_timeout(
    connect_timeout: Option<Duration>,
    rem: Option<Duration>,
) -> Option<Duration> {
    match (connect_timeout, rem) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

pub(super) fn connect_tcp_sync(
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
        let step_timeout = compute_step_timeout(connect_timeout, rem);
        let res = match step_timeout {
            Some(dur) => TcpStream::connect_timeout(addr, dur.max(Duration::from_micros(1))),
            None => TcpStream::connect(*addr),
        };
        match res {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(HttpError::Io(match last_err {
        Some(e) => e,
        None => IoError::new(IoErrorKind::InvalidInput, "接続先アドレスが見つかりません"),
    }))
}

pub(super) async fn lookup_host_with_token_async(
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

pub(super) async fn connect_tcp_with_token_async(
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
        let step_timeout = compute_step_timeout(connect_timeout, rem);
        let res = match step_timeout {
            Some(dur) => {
                let dur = dur.max(Duration::from_micros(1));
                match Task::with_timeout(dur, TcpStream::connect_with_token_async(addr, token))
                    .await
                {
                    Ok(inner) => inner,
                    Err(_) => Err(IoError::new(
                        IoErrorKind::TimedOut,
                        "WebSocket TCP 接続がタイムアウトしました",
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
    Err(HttpError::Io(match last_err {
        Some(e) => e,
        None => IoError::new(IoErrorKind::InvalidInput, "接続先アドレスが見つかりません"),
    }))
}

#[cfg(feature = "tls")]
pub(super) fn upgrade_to_tls_sync(
    transport: WsTransport,
    server_name: &str,
    deadline_micros: Option<u64>,
    tls_config: &TlsClientConfig,
) -> HttpResult<WsTransport> {
    let WsTransport::Plain(tcp) = transport else {
        return Err(HttpError::InvalidProtocol(
            "TLS トランスポート状態が不正です",
        ));
    };
    let rem = remaining_timeout(deadline_micros)?;
    tcp.set_read_timeout(rem)?;
    tcp.set_write_timeout(rem)?;
    let tls = TlsStream::connect_with_config(tcp, server_name, tls_config)?;
    validate_negotiated_alpn(&tls)?;
    Ok(WsTransport::Tls(Box::new(tls)))
}

#[cfg(feature = "tls")]
pub(super) async fn upgrade_to_tls_async(
    transport: WsTransport,
    server_name: &str,
    deadline_micros: Option<u64>,
    tls_config: &TlsClientConfig,
    token: &CancellationToken,
) -> HttpResult<WsTransport> {
    let WsTransport::Plain(tcp) = transport else {
        return Err(HttpError::InvalidProtocol(
            "TLS トランスポート状態が不正です",
        ));
    };
    let rem = remaining_timeout(deadline_micros)?;
    tcp.set_read_timeout(rem)?;
    tcp.set_write_timeout(rem)?;
    let tcp_abort = if token.can_be_canceled() {
        tcp.try_clone().ok()
    } else {
        None
    };
    let hs_fut = TlsStream::connect_with_config_async(tcp, server_name, tls_config);
    let tls = if token.can_be_canceled() {
        run_tls_cancellable(tcp_abort, hs_fut, token)
            .await
            .map_err(|e| map_connect_io_err(e, token))?
    } else {
        hs_fut.await.map_err(|e| map_connect_io_err(e, token))?
    };
    validate_negotiated_alpn(&tls)?;
    Ok(WsTransport::Tls(Box::new(tls)))
}

#[cfg(feature = "tls")]
fn validate_negotiated_alpn(tls: &TlsStream<TcpStream>) -> HttpResult<()> {
    if let Some(alpn) = tls.negotiated_alpn()
        && !alpn.eq_ignore_ascii_case(b"http/1.1")
    {
        return Err(HttpError::InvalidProtocol(
            "WebSocket Upgrade には HTTP/1.1 ALPN が必要です",
        ));
    }
    Ok(())
}

#[cfg(feature = "tls")]
async fn run_tls_cancellable<T, F>(
    tcp_abort: Option<TcpStream>,
    fut: F,
    token: &CancellationToken,
) -> IoResult<T>
where
    F: Future<Output = IoResult<T>>,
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

pub(super) fn map_io_cancel(err: IoError, token: &CancellationToken) -> IoError {
    if err.kind() == IoErrorKind::OperationCanceled || token.is_cancellation_requested() {
        canceled_io_error()
    } else {
        err
    }
}

pub(super) fn map_connect_io_err(err: IoError, token: &CancellationToken) -> HttpError {
    HttpError::Io(map_io_cancel(err, token))
}

pub(super) const fn canceled_io_error() -> IoError {
    IoError::new(
        IoErrorKind::OperationCanceled,
        "WebSocket 操作はキャンセルされました",
    )
}
