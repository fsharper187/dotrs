use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use core::time::Duration;
use dotrs_async::{CancellationToken, Either2, Task};
use dotrs_core::System::IO::{IoError, IoErrorKind, IoResult};
use dotrs_pal::net::{RawUdpSocket, SocketCancel};

use crate::addr::{AddrTarget, ToSocketAddrs};
use crate::dns::Dns;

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

async fn resolve_target_with_token_async(
    target: AddrTarget,
    token: &CancellationToken,
) -> IoResult<Vec<SocketAddr>> {
    match target {
        AddrTarget::Ready(addrs) => Ok(addrs),
        AddrTarget::Lookup { host, port } => {
            let mut resolve_worker = Task::run(move || Dns::lookup_host(&host, port));
            if token.can_be_canceled() {
                match Task::when_any(&mut resolve_worker, token.cancelled()).await {
                    Either2::First(res) => res,
                    Either2::Second(()) => Err(canceled_io_error()),
                }
            } else {
                resolve_worker.await
            }
        }
    }
}

fn copy_chunk_to_buf(buf: &mut [u8], chunk: &[u8]) -> IoResult<usize> {
    let Some(dst) = buf.get_mut(..chunk.len()) else {
        return Err(IoError::new(
            IoErrorKind::InvalidData,
            "UDP 受信サイズがバッファ長を超えました",
        ));
    };
    dst.copy_from_slice(chunk);
    Ok(chunk.len())
}

/// 同期・非同期（キャンセルトークン・マルチキャスト対応）の UDP ソケット（.NET の `System.Net.Sockets.UdpClient` に相当）
pub struct UdpSocket {
    inner: Arc<RawUdpSocket>,
}

impl fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpSocket")
            .field("local_addr", &self.local_addr().ok())
            .field("peer_addr", &self.peer_addr().ok())
            .finish()
    }
}

impl UdpSocket {
    fn bind_addrs_internal(addrs: &[SocketAddr], reuse_addr: bool) -> IoResult<Self> {
        let mut last_err = None;
        for addr in addrs {
            match RawUdpSocket::bind(addr, reuse_addr) {
                Ok(raw) => {
                    return Ok(Self {
                        inner: Arc::new(raw),
                    });
                }
                Err(code) => last_err = Some(IoError::from_os_error(code)),
            }
        }
        match last_err {
            Some(err) => Err(err),
            None => Err(IoError::new(
                IoErrorKind::InvalidInput,
                "バインド先アドレスが見つかりません",
            )),
        }
    }

    fn bind_target(target: AddrTarget, reuse_addr: bool) -> IoResult<Self> {
        let list = resolve_target(target)?;
        Self::bind_addrs_internal(&list, reuse_addr)
    }

    async fn bind_target_async(target: AddrTarget) -> IoResult<Self> {
        Task::run(move || Self::bind_target(target, false)).await
    }

    /// 指定アドレスへバインドした UDP ソケットを作成します（ポート 0 指定で自動割当）。
    pub fn bind(addrs: impl ToSocketAddrs) -> IoResult<Self> {
        let target = addrs.to_addr_target()?;
        Self::bind_target(target, false)
    }

    /// `SO_REUSEADDR` オプションを明示指定して UDP ソケットをバインドします。
    pub fn bind_with_reuse_addr(addrs: impl ToSocketAddrs, reuse_addr: bool) -> IoResult<Self> {
        let target = addrs.to_addr_target()?;
        Self::bind_target(target, reuse_addr)
    }

    /// 非同期で UDP ソケットを作成・バインドします。
    pub async fn bind_async(addrs: impl ToSocketAddrs) -> IoResult<Self> {
        let target = addrs.to_addr_target()?;
        Self::bind_target_async(target).await
    }

    /// 同一ソケットを指すハンドルを複製します。
    pub fn try_clone(&self) -> IoResult<Self> {
        Ok(Self {
            inner: Arc::clone(&self.inner),
        })
    }

    fn connect_addrs(&self, addrs: &[SocketAddr]) -> IoResult<()> {
        let mut last_err = None;
        for addr in addrs {
            match self.inner.connect(addr) {
                Ok(()) => return Ok(()),
                Err(code) => last_err = Some(IoError::from_os_error(code)),
            }
        }
        match last_err {
            Some(err) => Err(err),
            None => Err(IoError::new(
                IoErrorKind::InvalidInput,
                "接続先アドレスが見つかりません",
            )),
        }
    }

    fn connect_target(&self, target: AddrTarget) -> IoResult<()> {
        let list = resolve_target(target)?;
        self.connect_addrs(&list)
    }

    async fn connect_target_async(&self, target: AddrTarget) -> IoResult<()> {
        let inner = Arc::clone(&self.inner);
        Task::run(move || {
            let list = resolve_target(target)?;
            let sock = UdpSocket { inner };
            sock.connect_addrs(&list)
        })
        .await
    }

    /// UDP ソケットの既定リモートアドレスを設定します。
    pub fn connect(&self, addrs: impl ToSocketAddrs) -> IoResult<()> {
        let target = addrs.to_addr_target()?;
        self.connect_target(target)
    }

    /// DNS 名前解決も含めて非同期で既定リモートアドレスを設定します。
    pub async fn connect_async(&self, addrs: impl ToSocketAddrs) -> IoResult<()> {
        let target = addrs.to_addr_target()?;
        self.connect_target_async(target).await
    }

    /// バインドされているローカルアドレスを取得します。
    pub fn local_addr(&self) -> IoResult<SocketAddr> {
        self.inner.local_addr().map_err(IoError::from_os_error)
    }

    /// `connect` で設定されたリモートアドレスを取得します。
    pub fn peer_addr(&self) -> IoResult<SocketAddr> {
        self.inner.peer_addr().map_err(IoError::from_os_error)
    }

    fn send_to_addrs(&self, buf: &[u8], addrs: &[SocketAddr]) -> IoResult<usize> {
        let mut last_err = None;
        for addr in addrs {
            match self.inner.send_to(buf, addr) {
                Ok(n) => return Ok(n),
                Err(code) => last_err = Some(IoError::from_os_error(code)),
            }
        }
        match last_err {
            Some(err) => Err(err),
            None => Err(IoError::new(
                IoErrorKind::InvalidInput,
                "送信先アドレスが見つかりません",
            )),
        }
    }

    fn send_to_target(&self, buf: &[u8], target: AddrTarget) -> IoResult<usize> {
        let list = resolve_target(target)?;
        self.send_to_addrs(buf, &list)
    }

    async fn send_to_target_async(&self, buf: &[u8], target: AddrTarget) -> IoResult<usize> {
        let inner = Arc::clone(&self.inner);
        let owned = buf.to_vec();
        Task::run(move || {
            let list = resolve_target(target)?;
            let sock = UdpSocket { inner };
            sock.send_to_addrs(&owned, &list)
        })
        .await
    }

    async fn send_to_target_with_token_async(
        &self,
        buf: &[u8],
        target: AddrTarget,
        token: &CancellationToken,
    ) -> IoResult<usize> {
        if token.is_cancellation_requested() {
            return Err(canceled_io_error());
        }
        let addrs = resolve_target_with_token_async(target, token).await?;
        if addrs.is_empty() {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "送信先アドレスが見つかりません",
            ));
        }

        let inner = Arc::clone(&self.inner);
        let owned = buf.to_vec();
        run_cancellable(token, move |cancel| {
            let mut last_code = None;
            for addr in &addrs {
                match inner.send_to_cancellable(&owned, addr, None, cancel) {
                    Ok(n) => return Ok(n),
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
        .await
    }

    /// 指定した宛先へデータグラムを同期送信します。
    pub fn send_to(&self, buf: &[u8], target: impl ToSocketAddrs) -> IoResult<usize> {
        let addr_target = target.to_addr_target()?;
        self.send_to_target(buf, addr_target)
    }

    /// データグラムと送信元アドレスを同期受信します。
    pub fn recv_from(&self, buf: &mut [u8]) -> IoResult<(usize, SocketAddr)> {
        self.inner.recv_from(buf).map_err(IoError::from_os_error)
    }

    /// 受信キューから消費せずにデータグラムと送信元アドレスを覗き見ます。
    pub fn peek_from(&self, buf: &mut [u8]) -> IoResult<(usize, SocketAddr)> {
        self.inner.peek_from(buf).map_err(IoError::from_os_error)
    }

    /// `connect` 済みリモートアドレスへデータグラムを同期送信します。
    pub fn send(&self, buf: &[u8]) -> IoResult<usize> {
        self.inner.send(buf).map_err(IoError::from_os_error)
    }

    /// `connect` 済みリモートアドレスからデータグラムを同期受信します。
    pub fn recv(&self, buf: &mut [u8]) -> IoResult<usize> {
        self.inner.recv(buf).map_err(IoError::from_os_error)
    }

    /// `connect` 済みリモートアドレスからのデータグラムを消費せずに覗き見ます。
    pub fn peek(&self, buf: &mut [u8]) -> IoResult<usize> {
        self.inner.peek(buf).map_err(IoError::from_os_error)
    }

    /// 指定した宛先へデータグラムを非同期送信します。
    pub async fn send_to_async(&self, buf: &[u8], target: impl ToSocketAddrs) -> IoResult<usize> {
        let addr_target = target.to_addr_target()?;
        self.send_to_target_async(buf, addr_target).await
    }

    /// キャンセルトークン監視付きで指定した宛先へデータグラムを非同期送信します。
    pub async fn send_to_with_token_async(
        &self,
        buf: &[u8],
        target: impl ToSocketAddrs,
        token: &CancellationToken,
    ) -> IoResult<usize> {
        let addr_target = target.to_addr_target()?;
        self.send_to_target_with_token_async(buf, addr_target, token)
            .await
    }

    /// データグラムと送信元アドレスを非同期受信します。
    pub async fn recv_from_async(&self, buf: &mut [u8]) -> IoResult<(usize, SocketAddr)> {
        let inner = Arc::clone(&self.inner);
        let max_len = buf.len();
        let (chunk, peer) = Task::run(move || -> IoResult<(Vec<u8>, SocketAddr)> {
            let mut temp = vec![0u8; max_len];
            let (n, peer) = inner.recv_from(&mut temp).map_err(IoError::from_os_error)?;
            temp.truncate(n);
            Ok((temp, peer))
        })
        .await?;
        let n = copy_chunk_to_buf(buf, &chunk)?;
        Ok((n, peer))
    }

    /// キャンセルトークン監視付きでデータグラムと送信元アドレスを非同期受信します。
    pub async fn recv_from_with_token_async(
        &self,
        buf: &mut [u8],
        token: &CancellationToken,
    ) -> IoResult<(usize, SocketAddr)> {
        if token.is_cancellation_requested() {
            return Err(canceled_io_error());
        }
        let inner = Arc::clone(&self.inner);
        let max_len = buf.len();
        let (chunk, peer) = run_cancellable(token, move |cancel| {
            let mut temp = vec![0u8; max_len];
            let (n, peer) = inner.recv_from_cancellable(&mut temp, None, cancel)?;
            temp.truncate(n);
            Ok((temp, peer))
        })
        .await?;
        let n = copy_chunk_to_buf(buf, &chunk)?;
        Ok((n, peer))
    }

    /// 受信キューから消費せずにデータグラムと送信元アドレスを非同期で覗き見ます。
    pub async fn peek_from_async(&self, buf: &mut [u8]) -> IoResult<(usize, SocketAddr)> {
        let inner = Arc::clone(&self.inner);
        let max_len = buf.len();
        let (chunk, peer) = Task::run(move || -> IoResult<(Vec<u8>, SocketAddr)> {
            let mut temp = vec![0u8; max_len];
            let (n, peer) = inner.peek_from(&mut temp).map_err(IoError::from_os_error)?;
            temp.truncate(n);
            Ok((temp, peer))
        })
        .await?;
        let n = copy_chunk_to_buf(buf, &chunk)?;
        Ok((n, peer))
    }

    /// `connect` 済みリモートアドレスへデータグラムを非同期送信します。
    pub async fn send_async(&self, buf: &[u8]) -> IoResult<usize> {
        let inner = Arc::clone(&self.inner);
        let owned = buf.to_vec();
        Task::run(move || inner.send(&owned).map_err(IoError::from_os_error)).await
    }

    /// キャンセルトークン監視付きで `connect` 済みリモートアドレスへデータグラムを非同期送信します。
    pub async fn send_with_token_async(
        &self,
        buf: &[u8],
        token: &CancellationToken,
    ) -> IoResult<usize> {
        if token.is_cancellation_requested() {
            return Err(canceled_io_error());
        }
        let inner = Arc::clone(&self.inner);
        let owned = buf.to_vec();
        run_cancellable(token, move |cancel| {
            inner.send_cancellable(&owned, None, cancel)
        })
        .await
    }

    /// `connect` 済みリモートアドレスからデータグラムを非同期受信します。
    pub async fn recv_async(&self, buf: &mut [u8]) -> IoResult<usize> {
        let inner = Arc::clone(&self.inner);
        let max_len = buf.len();
        let chunk = Task::run(move || -> IoResult<Vec<u8>> {
            let mut temp = vec![0u8; max_len];
            let n = inner.recv(&mut temp).map_err(IoError::from_os_error)?;
            temp.truncate(n);
            Ok(temp)
        })
        .await?;
        copy_chunk_to_buf(buf, &chunk)
    }

    /// キャンセルトークン監視付きで `connect` 済みリモートアドレスからデータグラムを非同期受信します。
    pub async fn recv_with_token_async(
        &self,
        buf: &mut [u8],
        token: &CancellationToken,
    ) -> IoResult<usize> {
        if token.is_cancellation_requested() {
            return Err(canceled_io_error());
        }
        let inner = Arc::clone(&self.inner);
        let max_len = buf.len();
        let chunk = run_cancellable(token, move |cancel| {
            let mut temp = vec![0u8; max_len];
            let n = inner.recv_cancellable(&mut temp, None, cancel)?;
            temp.truncate(n);
            Ok(temp)
        })
        .await?;
        copy_chunk_to_buf(buf, &chunk)
    }

    /// `connect` 済みリモートアドレスからのデータグラムを消費せずに非同期で覗き見ます。
    pub async fn peek_async(&self, buf: &mut [u8]) -> IoResult<usize> {
        let inner = Arc::clone(&self.inner);
        let max_len = buf.len();
        let chunk = Task::run(move || -> IoResult<Vec<u8>> {
            let mut temp = vec![0u8; max_len];
            let n = inner.peek(&mut temp).map_err(IoError::from_os_error)?;
            temp.truncate(n);
            Ok(temp)
        })
        .await?;
        copy_chunk_to_buf(buf, &chunk)
    }

    /// 受信タイムアウトを設定します（`None` で無期限、`Duration::ZERO` はエラー）。
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> IoResult<()> {
        let ms = duration_to_timeout_ms(dur)?;
        self.inner
            .set_read_timeout(ms)
            .map_err(IoError::from_os_error)
    }

    /// 送信タイムアウトを設定します（`None` で無期限、`Duration::ZERO` はエラー）。
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> IoResult<()> {
        let ms = duration_to_timeout_ms(dur)?;
        self.inner
            .set_write_timeout(ms)
            .map_err(IoError::from_os_error)
    }

    /// ソケットの非ブロッキングモードを切り替えます。
    pub fn set_nonblocking(&self, nonblocking: bool) -> IoResult<()> {
        self.inner
            .set_nonblocking(nonblocking)
            .map_err(IoError::from_os_error)
    }

    /// ソケットに保留されている OS エラーを取得・クリアします。
    pub fn take_error(&self) -> IoResult<Option<IoError>> {
        let raw_err = self.inner.take_error().map_err(IoError::from_os_error)?;
        Ok(raw_err.map(IoError::from_os_error))
    }

    /// ブロードキャスト送信の許可／禁止を設定します（`SO_BROADCAST`）。
    pub fn set_broadcast(&self, broadcast: bool) -> IoResult<()> {
        self.inner
            .set_broadcast(broadcast)
            .map_err(IoError::from_os_error)
    }

    /// ブロードキャスト送信の許可状態を取得します。
    pub fn broadcast(&self) -> IoResult<bool> {
        self.inner.broadcast().map_err(IoError::from_os_error)
    }

    /// IP パケットの TTL（IPv6 の場合はユニキャストホップ数）を設定します。
    pub fn set_ttl(&self, ttl: u32) -> IoResult<()> {
        self.inner.set_ttl(ttl).map_err(IoError::from_os_error)
    }

    /// 現在の TTL（IPv6 の場合はユニキャストホップ数）を取得します。
    pub fn ttl(&self) -> IoResult<u32> {
        self.inner.ttl().map_err(IoError::from_os_error)
    }

    /// IPv4 マルチキャストのローカルループバック有効／無効を設定します。
    pub fn set_multicast_loop_v4(&self, on: bool) -> IoResult<()> {
        self.inner
            .set_multicast_loop_v4(on)
            .map_err(IoError::from_os_error)
    }

    /// IPv4 マルチキャストのローカルループバック設定を取得します。
    pub fn multicast_loop_v4(&self) -> IoResult<bool> {
        self.inner
            .multicast_loop_v4()
            .map_err(IoError::from_os_error)
    }

    /// IPv4 マルチキャスト送信時の TTL を設定します。
    pub fn set_multicast_ttl_v4(&self, ttl: u32) -> IoResult<()> {
        self.inner
            .set_multicast_ttl_v4(ttl)
            .map_err(IoError::from_os_error)
    }

    /// IPv4 マルチキャスト送信時の TTL を取得します。
    pub fn multicast_ttl_v4(&self) -> IoResult<u32> {
        self.inner
            .multicast_ttl_v4()
            .map_err(IoError::from_os_error)
    }

    /// IPv4 マルチキャスト送信に使用する送信元インターフェースを指定します。
    pub fn set_multicast_if_v4(&self, interface: Ipv4Addr) -> IoResult<()> {
        self.inner
            .set_multicast_if_v4(interface)
            .map_err(IoError::from_os_error)
    }

    /// 指定インターフェースで IPv4 マルチキャストグループへ参加します。
    pub fn join_multicast_v4(&self, multiaddr: Ipv4Addr, interface: Ipv4Addr) -> IoResult<()> {
        self.inner
            .join_multicast_v4(&multiaddr, &interface)
            .map_err(IoError::from_os_error)
    }

    /// 指定インターフェースから IPv4 マルチキャストグループを離脱します。
    pub fn leave_multicast_v4(&self, multiaddr: Ipv4Addr, interface: Ipv4Addr) -> IoResult<()> {
        self.inner
            .leave_multicast_v4(&multiaddr, &interface)
            .map_err(IoError::from_os_error)
    }

    /// IPv6 マルチキャストのローカルループバック有効／無効を設定します。
    pub fn set_multicast_loop_v6(&self, on: bool) -> IoResult<()> {
        self.inner
            .set_multicast_loop_v6(on)
            .map_err(IoError::from_os_error)
    }

    /// IPv6 マルチキャストのローカルループバック設定を取得します。
    pub fn multicast_loop_v6(&self) -> IoResult<bool> {
        self.inner
            .multicast_loop_v6()
            .map_err(IoError::from_os_error)
    }

    /// IPv6 マルチキャスト送信時のホップリミットを設定します。
    pub fn set_multicast_hops_v6(&self, hops: u32) -> IoResult<()> {
        self.inner
            .set_multicast_hops_v6(hops)
            .map_err(IoError::from_os_error)
    }

    /// IPv6 マルチキャスト送信時のホップリミットを取得します。
    pub fn multicast_hops_v6(&self) -> IoResult<u32> {
        self.inner
            .multicast_hops_v6()
            .map_err(IoError::from_os_error)
    }

    /// IPv6 マルチキャスト送信に使用するインターフェースインデックスを指定します。
    pub fn set_multicast_if_v6(&self, interface: u32) -> IoResult<()> {
        self.inner
            .set_multicast_if_v6(interface)
            .map_err(IoError::from_os_error)
    }

    /// 指定インターフェースインデックスで IPv6 マルチキャストグループへ参加します。
    pub fn join_multicast_v6(&self, multiaddr: Ipv6Addr, interface: u32) -> IoResult<()> {
        self.inner
            .join_multicast_v6(&multiaddr, interface)
            .map_err(IoError::from_os_error)
    }

    /// 指定インターフェースインデックスから IPv6 マルチキャストグループを離脱します。
    pub fn leave_multicast_v6(&self, multiaddr: Ipv6Addr, interface: u32) -> IoResult<()> {
        self.inner
            .leave_multicast_v6(&multiaddr, interface)
            .map_err(IoError::from_os_error)
    }
}
