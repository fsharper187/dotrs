use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use core::time::Duration;
use dotrs_async::{CancellationToken, Either2, Task};
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoError, IoErrorKind, IoResult, Read, Write};
use dotrs_pal::net::{RawSocket, ShutdownMode, SocketCancel};

use crate::addr::{AddrTarget, ToSocketAddrs};
use crate::dns::Dns;

const DEFAULT_BACKLOG: i32 = 128;

/// 指定されたリモートエンドポイントへの通信時に OS が選択するローカル IP アドレスを取得します。
pub fn local_ip_for(remote: &SocketAddr) -> IoResult<IpAddr> {
    dotrs_pal::net::local_ip_for(remote).map_err(IoError::from_os_error)
}

/// 既定の外部経路で使われるプライマリローカル IP アドレス（IPv4 優先）を取得します。
pub fn primary_local_ip() -> IoResult<IpAddr> {
    dotrs_pal::net::primary_local_ip().map_err(IoError::from_os_error)
}

/// 既定の外部経路で使われるプライマリ IPv4 ローカルアドレスを取得します。
pub fn primary_local_ipv4() -> IoResult<Ipv4Addr> {
    dotrs_pal::net::primary_local_ipv4().map_err(IoError::from_os_error)
}

/// 既定の外部経路で使われるプライマリ IPv6 ローカルアドレスを取得します。
pub fn primary_local_ipv6() -> IoResult<Ipv6Addr> {
    dotrs_pal::net::primary_local_ipv6().map_err(IoError::from_os_error)
}

/// TCP ソケットのシャットダウン方向（.NET の SocketShutdown に相当）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shutdown {
    Read,
    Write,
    Both,
}

fn resolve_target(target: AddrTarget) -> IoResult<Vec<SocketAddr>> {
    match target {
        AddrTarget::Ready(addrs) => Ok(addrs),
        AddrTarget::Lookup { host, port } => Dns::lookup_host(&host, port),
    }
}

fn duration_to_timeout_ms(dur: Option<Duration>) -> IoResult<Option<u32>> {
    match dur {
        None => Ok(None),
        Some(d) if d.is_zero() => Err(IoError::new(
            IoErrorKind::InvalidInput,
            "タイムアウトに 0 は指定できません",
        )),
        Some(d) => {
            let ms = d.as_millis().max(1).min(u32::MAX as u128) as u32;
            Ok(Some(ms))
        }
    }
}

struct CancelOnDropGuard {
    cancel: Arc<SocketCancel>,
    armed: bool,
}

impl CancelOnDropGuard {
    fn new(cancel: Arc<SocketCancel>) -> Self {
        Self {
            cancel,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancelOnDropGuard {
    fn drop(&mut self) {
        if self.armed {
            self.cancel.cancel();
        }
    }
}

fn canceled_io_error() -> IoError {
    IoError::new(IoErrorKind::OperationCanceled, "操作はキャンセルされました")
}

fn map_cancellable_os_error(
    code: u32,
    cancel: &SocketCancel,
    token: &CancellationToken,
) -> IoError {
    let err = IoError::from_os_error(code);
    if err.kind() == IoErrorKind::OperationCanceled
        || cancel.is_cancelled()
        || token.is_cancellation_requested()
    {
        canceled_io_error()
    } else {
        err
    }
}

async fn run_cancellable<T, F>(token: &CancellationToken, op: F) -> IoResult<T>
where
    T: Send + 'static,
    F: FnOnce(&SocketCancel) -> Result<T, u32> + Send + 'static,
{
    if token.is_cancellation_requested() {
        return Err(canceled_io_error());
    }

    let cancel = Arc::new(SocketCancel::new().map_err(IoError::from_os_error)?);
    let mut guard = CancelOnDropGuard::new(Arc::clone(&cancel));
    let worker_cancel = Arc::clone(&cancel);
    let mut worker = Task::run(move || op(&worker_cancel));

    if token.can_be_canceled() {
        match Task::when_any(&mut worker, token.cancelled()).await {
            Either2::First(res) => {
                guard.disarm();
                res.map_err(|code| map_cancellable_os_error(code, &cancel, token))
            }
            Either2::Second(()) => {
                cancel.cancel();
                let _ = worker.await;
                guard.disarm();
                Err(canceled_io_error())
            }
        }
    } else {
        let res = worker.await;
        guard.disarm();
        res.map_err(|code| map_cancellable_os_error(code, &cancel, token))
    }
}

/// 同期・非同期の両方に対応した TCP ストリーム（.NET の TcpClient + NetworkStream に相当）
pub struct TcpStream {
    inner: Arc<RawSocket>,
}

impl fmt::Debug for TcpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpStream")
            .field("local_addr", &self.local_addr().ok())
            .field("peer_addr", &self.peer_addr().ok())
            .finish()
    }
}

impl TcpStream {
    fn connect_addrs(addrs: &[SocketAddr]) -> IoResult<Self> {
        let mut last_err = None;
        for addr in addrs {
            match RawSocket::connect(addr) {
                Ok(raw) => {
                    return Ok(Self {
                        inner: Arc::new(raw),
                    });
                }
                Err(code) => last_err = Some(IoError::from_os_error(code)),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            IoError::new(IoErrorKind::InvalidInput, "接続先アドレスが見つかりません")
        }))
    }

    /// 指定したアドレス（複数候補がある場合は順番に試行）へ同期接続します。
    pub fn connect(addrs: impl ToSocketAddrs) -> IoResult<Self> {
        let list = addrs.to_socket_addrs()?;
        Self::connect_addrs(&list)
    }

    /// タイムアウト付きで単一の SocketAddr へ同期接続します。
    pub fn connect_timeout(addr: &SocketAddr, timeout: Duration) -> IoResult<Self> {
        if timeout.is_zero() {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "タイムアウトに 0 は指定できません",
            ));
        }
        let ms = timeout.as_millis().max(1).min(u64::MAX as u128) as u64;
        let raw = RawSocket::connect_timeout(addr, ms).map_err(IoError::from_os_error)?;
        Ok(Self {
            inner: Arc::new(raw),
        })
    }

    /// DNS 名前解決も含めて非同期で TCP 接続を確立します。
    pub async fn connect_async(addrs: impl ToSocketAddrs) -> IoResult<Self> {
        let target = addrs.to_addr_target()?;
        Task::run(move || {
            let list = resolve_target(target)?;
            Self::connect_addrs(&list)
        })
        .await
    }

    /// キャンセルトークン監視付きで非同期 TCP 接続を確立します。
    pub async fn connect_with_token_async(
        addrs: impl ToSocketAddrs,
        token: &CancellationToken,
    ) -> IoResult<Self> {
        let target = addrs.to_addr_target()?;
        Self::connect_target_with_token_async(target, token).await
    }

    async fn connect_target_with_token_async(
        target: AddrTarget,
        token: &CancellationToken,
    ) -> IoResult<Self> {
        if token.is_cancellation_requested() {
            return Err(canceled_io_error());
        }

        let list = match target {
            AddrTarget::Ready(addrs) => addrs,
            AddrTarget::Lookup { host, port } => {
                let mut resolve_worker = Task::run(move || Dns::lookup_host(&host, port));
                if token.can_be_canceled() {
                    match Task::when_any(&mut resolve_worker, token.cancelled()).await {
                        Either2::First(res) => res?,
                        Either2::Second(()) => return Err(canceled_io_error()),
                    }
                } else {
                    resolve_worker.await?
                }
            }
        };

        if list.is_empty() {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "接続先アドレスが見つかりません",
            ));
        }

        let raw = run_cancellable(token, move |cancel| {
            let mut last_code = None;
            for addr in &list {
                match RawSocket::connect_cancellable(addr, None, cancel) {
                    Ok(raw) => return Ok(raw),
                    Err(code) => {
                        if cancel.is_cancelled() {
                            return Err(code);
                        }
                        last_code = Some(code);
                    }
                }
            }
            Err(last_code.unwrap_or(0))
        })
        .await?;

        Ok(Self {
            inner: Arc::new(raw),
        })
    }

    /// タイムアウト付きで非同期 TCP 接続を確立します。
    pub async fn connect_timeout_async(addr: SocketAddr, timeout: Duration) -> IoResult<Self> {
        Task::run(move || Self::connect_timeout(&addr, timeout)).await
    }

    /// 同一ソケットを指すハンドルを複製します（読み取りタスクと書き込みタスクの全二重分離に使用）。
    pub fn try_clone(&self) -> IoResult<Self> {
        Ok(Self {
            inner: Arc::clone(&self.inner),
        })
    }

    pub fn local_addr(&self) -> IoResult<SocketAddr> {
        self.inner.local_addr().map_err(IoError::from_os_error)
    }

    pub fn peer_addr(&self) -> IoResult<SocketAddr> {
        self.inner.peer_addr().map_err(IoError::from_os_error)
    }

    pub fn shutdown(&self, how: Shutdown) -> IoResult<()> {
        let mode = match how {
            Shutdown::Read => ShutdownMode::Read,
            Shutdown::Write => ShutdownMode::Write,
            Shutdown::Both => ShutdownMode::Both,
        };
        self.inner.shutdown(mode).map_err(IoError::from_os_error)
    }

    /// 受信バッファからデータを消費せずに先頭を覗き見ます。
    pub fn peek(&self, buf: &mut [u8]) -> IoResult<usize> {
        self.inner.peek(buf).map_err(IoError::from_os_error)
    }

    pub async fn peek_async(&self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = Arc::clone(&self.inner);
        let max_len = buf.len();
        let chunk = Task::run(move || -> IoResult<Vec<u8>> {
            let mut temp = vec![0u8; max_len];
            let n = inner.peek(&mut temp).map_err(IoError::from_os_error)?;
            temp.truncate(n);
            Ok(temp)
        })
        .await?;
        let Some(dst) = buf.get_mut(..chunk.len()) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "TCP peek サイズがバッファ長を超えました",
            ));
        };
        dst.copy_from_slice(&chunk);
        Ok(chunk.len())
    }

    /// キャンセルトークン監視付きでデータを非同期受信します。
    pub async fn read_with_token_async(
        &self,
        buf: &mut [u8],
        token: &CancellationToken,
    ) -> IoResult<usize> {
        if token.is_cancellation_requested() {
            return Err(canceled_io_error());
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = Arc::clone(&self.inner);
        let max_len = buf.len();
        let chunk = run_cancellable(token, move |cancel| {
            let mut temp = vec![0u8; max_len];
            let n = inner.read_cancellable(&mut temp, None, cancel)?;
            temp.truncate(n);
            Ok(temp)
        })
        .await?;
        let Some(dst) = buf.get_mut(..chunk.len()) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "TCP 受信サイズがバッファ長を超えました",
            ));
        };
        dst.copy_from_slice(&chunk);
        Ok(chunk.len())
    }

    /// キャンセルトークン監視付きでデータを非同期送信します。
    pub async fn write_with_token_async(
        &self,
        buf: &[u8],
        token: &CancellationToken,
    ) -> IoResult<usize> {
        if token.is_cancellation_requested() {
            return Err(canceled_io_error());
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = Arc::clone(&self.inner);
        let owned = buf.to_vec();
        run_cancellable(token, move |cancel| {
            inner.write_cancellable(&owned, None, cancel)
        })
        .await
    }

    /// Nagle アルゴリズムの無効化（低遅延送信）を設定します。
    pub fn set_nodelay(&self, nodelay: bool) -> IoResult<()> {
        self.inner
            .set_nodelay(nodelay)
            .map_err(IoError::from_os_error)
    }

    pub fn nodelay(&self) -> IoResult<bool> {
        self.inner.nodelay().map_err(IoError::from_os_error)
    }

    /// IP パケットの TTL（IPv6 の場合はホップリミット）を設定します。
    pub fn set_ttl(&self, ttl: u32) -> IoResult<()> {
        self.inner.set_ttl(ttl).map_err(IoError::from_os_error)
    }

    /// 現在の TTL（IPv6 の場合はホップリミット）を取得します。
    pub fn ttl(&self) -> IoResult<u32> {
        self.inner.ttl().map_err(IoError::from_os_error)
    }

    /// TCP Keep-Alive の有効／無効を設定します。
    pub fn set_keepalive(&self, keepalive: bool) -> IoResult<()> {
        self.inner
            .set_keepalive(keepalive)
            .map_err(IoError::from_os_error)
    }

    /// TCP Keep-Alive の現在設定を取得します。
    pub fn keepalive(&self) -> IoResult<bool> {
        self.inner.keepalive().map_err(IoError::from_os_error)
    }

    /// TCP Keep-Alive を有効化し、初回送信までのアイドル時間を設定します。
    pub fn set_keepalive_time(&self, idle: Duration) -> IoResult<()> {
        if idle.is_zero() {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "Keep-Alive 待機時間に 0 は指定できません",
            ));
        }
        let idle_ms = idle.as_millis().max(1).min(u32::MAX as u128) as u32;
        let interval_ms = idle_ms.min(1_000).max(1);
        self.inner
            .set_keepalive_time(idle_ms, interval_ms)
            .map_err(IoError::from_os_error)
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> IoResult<()> {
        self.inner
            .set_nonblocking(nonblocking)
            .map_err(IoError::from_os_error)
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> IoResult<()> {
        let ms = duration_to_timeout_ms(dur)?;
        self.inner
            .set_read_timeout(ms)
            .map_err(IoError::from_os_error)
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> IoResult<()> {
        let ms = duration_to_timeout_ms(dur)?;
        self.inner
            .set_write_timeout(ms)
            .map_err(IoError::from_os_error)
    }

    pub fn take_error(&self) -> IoResult<Option<IoError>> {
        let raw_err = self.inner.take_error().map_err(IoError::from_os_error)?;
        Ok(raw_err.map(IoError::from_os_error))
    }
}

impl Read for TcpStream {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.inner.read(buf).map_err(IoError::from_os_error)
    }
}

impl Write for TcpStream {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.inner.write(buf).map_err(IoError::from_os_error)
    }

    fn flush(&mut self) -> IoResult<()> {
        Ok(())
    }
}

impl AsyncRead for TcpStream {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = Arc::clone(&self.inner);
        let max_len = buf.len();
        let chunk = Task::run(move || -> IoResult<Vec<u8>> {
            let mut temp = vec![0u8; max_len];
            let n = inner.read(&mut temp).map_err(IoError::from_os_error)?;
            temp.truncate(n);
            Ok(temp)
        })
        .await?;
        let Some(dst) = buf.get_mut(..chunk.len()) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "TCP 受信サイズがバッファ長を超えました",
            ));
        };
        dst.copy_from_slice(&chunk);
        Ok(chunk.len())
    }
}

impl AsyncWrite for TcpStream {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = Arc::clone(&self.inner);
        let owned = buf.to_vec();
        Task::run(move || inner.write(&owned).map_err(IoError::from_os_error)).await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        Ok(())
    }
}

/// TCP サーバー待受リスナー（.NET の System.Net.Sockets.TcpListener に相当）
pub struct TcpListener {
    inner: Arc<RawSocket>,
}

impl fmt::Debug for TcpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpListener")
            .field("local_addr", &self.local_addr().ok())
            .finish()
    }
}

impl TcpListener {
    fn bind_addrs_internal(addrs: &[SocketAddr], reuse_addr: Option<bool>) -> IoResult<Self> {
        let mut last_err = None;
        for addr in addrs {
            let res = match reuse_addr {
                None => RawSocket::bind_listener(addr, DEFAULT_BACKLOG),
                Some(reuse) => RawSocket::bind_listener_with_options(addr, DEFAULT_BACKLOG, reuse),
            };
            match res {
                Ok(raw) => {
                    return Ok(Self {
                        inner: Arc::new(raw),
                    });
                }
                Err(code) => last_err = Some(IoError::from_os_error(code)),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            IoError::new(
                IoErrorKind::InvalidInput,
                "バインド先アドレスが見つかりません",
            )
        }))
    }

    /// 指定アドレスで待受を開始します（ポート 0 を指定すると空きポートが自動割当されます）。
    pub fn bind(addrs: impl ToSocketAddrs) -> IoResult<Self> {
        let list = addrs.to_socket_addrs()?;
        Self::bind_addrs_internal(&list, None)
    }

    /// `SO_REUSEADDR` オプションを明示指定して待受を開始します。
    pub fn bind_with_reuse_addr(addrs: impl ToSocketAddrs, reuse_addr: bool) -> IoResult<Self> {
        let list = addrs.to_socket_addrs()?;
        Self::bind_addrs_internal(&list, Some(reuse_addr))
    }

    /// 非同期で待受ソケットを作成・バインドします。
    pub async fn bind_async(addrs: impl ToSocketAddrs) -> IoResult<Self> {
        let target = addrs.to_addr_target()?;
        Task::run(move || {
            let list = resolve_target(target)?;
            Self::bind_addrs_internal(&list, None)
        })
        .await
    }

    /// クライアントからの接続を 1 件受け入れます（同期）。
    pub fn accept(&self) -> IoResult<(TcpStream, SocketAddr)> {
        let (raw, peer) = self.inner.accept().map_err(IoError::from_os_error)?;
        Ok((
            TcpStream {
                inner: Arc::new(raw),
            },
            peer,
        ))
    }

    /// クライアントからの接続を 1 件非同期で受け入れます。
    pub async fn accept_async(&self) -> IoResult<(TcpStream, SocketAddr)> {
        let inner = Arc::clone(&self.inner);
        let (raw, peer) = Task::run(move || inner.accept().map_err(IoError::from_os_error)).await?;
        Ok((
            TcpStream {
                inner: Arc::new(raw),
            },
            peer,
        ))
    }

    /// キャンセルトークン監視付きでクライアントからの接続を 1 件非同期で受け入れます。
    pub async fn accept_with_token_async(
        &self,
        token: &CancellationToken,
    ) -> IoResult<(TcpStream, SocketAddr)> {
        let inner = Arc::clone(&self.inner);
        let (raw, peer) =
            run_cancellable(token, move |cancel| inner.accept_cancellable(None, cancel)).await?;
        Ok((
            TcpStream {
                inner: Arc::new(raw),
            },
            peer,
        ))
    }

    pub fn local_addr(&self) -> IoResult<SocketAddr> {
        self.inner.local_addr().map_err(IoError::from_os_error)
    }

    /// リスナーソケットの TTL（IPv6 の場合はホップリミット）を設定します。
    pub fn set_ttl(&self, ttl: u32) -> IoResult<()> {
        self.inner.set_ttl(ttl).map_err(IoError::from_os_error)
    }

    /// リスナーソケットの TTL（IPv6 の場合はホップリミット）を取得します。
    pub fn ttl(&self) -> IoResult<u32> {
        self.inner.ttl().map_err(IoError::from_os_error)
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> IoResult<()> {
        self.inner
            .set_nonblocking(nonblocking)
            .map_err(IoError::from_os_error)
    }

    pub fn try_clone(&self) -> IoResult<Self> {
        Ok(Self {
            inner: Arc::clone(&self.inner),
        })
    }

    pub fn incoming(&self) -> Incoming<'_> {
        Incoming { listener: self }
    }
}

/// TcpListener からの着信ストリームを順次取り出すイテレータ
pub struct Incoming<'a> {
    listener: &'a TcpListener,
}

impl Iterator for Incoming<'_> {
    type Item = IoResult<TcpStream>;

    fn next(&mut self) -> Option<Self::Item> {
        Some(self.listener.accept().map(|(stream, _)| stream))
    }
}
