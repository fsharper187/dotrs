use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::net::SocketAddr;
use core::time::Duration;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoError, IoErrorKind, IoResult, Read, Write};
use dotrs_pal::net::{RawSocket, ShutdownMode};

use crate::addr::{AddrTarget, ToSocketAddrs};
use crate::dns::Dns;

const DEFAULT_BACKLOG: i32 = 128;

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
        dotrs_async::Task::run(move || {
            let list = resolve_target(target)?;
            Self::connect_addrs(&list)
        })
        .await
    }

    /// タイムアウト付きで非同期 TCP 接続を確立します。
    pub async fn connect_timeout_async(addr: SocketAddr, timeout: Duration) -> IoResult<Self> {
        dotrs_async::Task::run(move || Self::connect_timeout(&addr, timeout)).await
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
        let chunk = dotrs_async::Task::run(move || -> IoResult<Vec<u8>> {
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

    /// Nagle アルゴリズムの無効化（低遅延送信）を設定します。
    pub fn set_nodelay(&self, nodelay: bool) -> IoResult<()> {
        self.inner
            .set_nodelay(nodelay)
            .map_err(IoError::from_os_error)
    }

    pub fn nodelay(&self) -> IoResult<bool> {
        self.inner.nodelay().map_err(IoError::from_os_error)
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
        let chunk = dotrs_async::Task::run(move || -> IoResult<Vec<u8>> {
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
        dotrs_async::Task::run(move || inner.write(&owned).map_err(IoError::from_os_error)).await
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
    fn bind_addrs(addrs: &[SocketAddr]) -> IoResult<Self> {
        let mut last_err = None;
        for addr in addrs {
            match RawSocket::bind_listener(addr, DEFAULT_BACKLOG) {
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
        Self::bind_addrs(&list)
    }

    /// 非同期で待受ソケットを作成・バインドします。
    pub async fn bind_async(addrs: impl ToSocketAddrs) -> IoResult<Self> {
        let target = addrs.to_addr_target()?;
        dotrs_async::Task::run(move || {
            let list = resolve_target(target)?;
            Self::bind_addrs(&list)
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
        let (raw, peer) =
            dotrs_async::Task::run(move || inner.accept().map_err(IoError::from_os_error)).await?;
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
