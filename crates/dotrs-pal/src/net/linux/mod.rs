use super::{
    ShutdownMode, SockAddrStorage, addr_family as net_addr_family, deadline_from_ms,
    effective_timeout_ms, push_unique_addr, remaining_micros, run_once_init,
    sockaddr_to_socket_addr, socket_addr_to_storage, validate_host,
};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt;
use core::mem::size_of;
use core::net::SocketAddr;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

const AF_UNSPEC: i32 = 0;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const SOCK_STREAM: i32 = 1;
pub(super) const SOCK_DGRAM: i32 = 2;
const SOCK_CLOEXEC: i32 = 0o2000000;
const IPPROTO_IP: i32 = 0;
const IPPROTO_TCP: i32 = 6;
pub(super) const IPPROTO_UDP: i32 = 17;
const IPPROTO_IPV6: i32 = 41;

const SOL_SOCKET: i32 = 1;
const SO_REUSEADDR: i32 = 2;
const SO_ERROR: i32 = 4;
const SO_KEEPALIVE: i32 = 9;
const SO_RCVTIMEO: i32 = 20;
const SO_SNDTIMEO: i32 = 21;
const IP_TTL: i32 = 2;
const IPV6_UNICAST_HOPS: i32 = 16;
const TCP_NODELAY: i32 = 1;
const TCP_KEEPIDLE: i32 = 4;
const TCP_KEEPINTVL: i32 = 5;

const MSG_PEEK: i32 = 0x02;
const MSG_DONTWAIT: i32 = 0x40;
const MSG_NOSIGNAL: i32 = 0x4000;

const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const O_NONBLOCK: i32 = 0o4000;
const EFD_NONBLOCK: i32 = 0o4000;
const EFD_CLOEXEC: i32 = 0o2000000;

const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;

const SIGPIPE: i32 = 13;
const SIG_IGN: usize = 1;
const SIG_ERR: usize = !0usize;

const EINTR: i32 = 4;
const EIO: u32 = 5;
const EAGAIN: i32 = 11;
const EINVAL: u32 = 22;
pub(super) const EADDRNOTAVAIL: u32 = 99;
const ETIMEDOUT: u32 = 110;
const ECONNREFUSED: u32 = 111;
const EINPROGRESS: i32 = 115;
const ECANCELED: u32 = 125;

const EAI_SYSTEM: i32 = -11;
const EAI_ERROR_BASE: u32 = 0x4000_0000;
const EAI_NONAME_CODE: u32 = EAI_ERROR_BASE | 2;
const MAX_IO_CHUNK: usize = 0x7FFF_F000;

#[repr(C)]
#[allow(dead_code)]
struct AddrInfo {
    ai_flags: i32,
    ai_family: i32,
    ai_socktype: i32,
    ai_protocol: i32,
    ai_addrlen: u32,
    ai_addr: *mut c_void,
    ai_canonname: *mut u8,
    ai_next: *mut AddrInfo,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct TimeVal {
    tv_sec: i64,
    tv_usec: i64,
}

type Ptr = *mut c_void;
type CPtr = *const c_void;

pub(super) mod ffi {
    use super::{AddrInfo, CPtr, PollFd, Ptr};

    #[link(name = "c")]
    unsafe extern "C" {
        pub fn __errno_location() -> *mut i32;
        pub fn signal(sig: i32, handler: usize) -> usize;
        pub(super) fn getaddrinfo(
            n: *const u8,
            s: *const u8,
            h: *const AddrInfo,
            r: *mut *mut AddrInfo,
        ) -> i32;
        pub(super) fn freeaddrinfo(res: *mut AddrInfo);
        pub fn socket(domain: i32, kind: i32, proto: i32) -> i32;
        pub fn bind(fd: i32, addr: CPtr, len: u32) -> i32;
        pub fn listen(fd: i32, backlog: i32) -> i32;
        pub fn accept4(fd: i32, addr: Ptr, len: *mut u32, flags: i32) -> i32;
        pub fn connect(fd: i32, addr: CPtr, len: u32) -> i32;
        pub fn recv(fd: i32, buf: Ptr, len: usize, flags: i32) -> isize;
        pub fn send(fd: i32, buf: CPtr, len: usize, flags: i32) -> isize;
        pub fn write(fd: i32, buf: CPtr, count: usize) -> isize;
        pub fn shutdown(fd: i32, how: i32) -> i32;
        pub fn setsockopt(fd: i32, lvl: i32, opt: i32, val: *const u8, len: u32) -> i32;
        pub fn getsockopt(fd: i32, lvl: i32, opt: i32, val: *mut u8, len: *mut u32) -> i32;
        pub fn getsockname(fd: i32, addr: Ptr, len: *mut u32) -> i32;
        pub fn getpeername(fd: i32, addr: Ptr, len: *mut u32) -> i32;
        pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        pub fn eventfd(initval: u32, flags: i32) -> i32;
        pub(super) fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
        pub fn close(fd: i32) -> i32;
    }
}

static INIT_STATE: AtomicU8 = AtomicU8::new(0);

fn last_errno() -> i32 {
    let ptr = unsafe { ffi::__errno_location() };
    if ptr.is_null() { 0 } else { unsafe { *ptr } }
}

pub(super) fn last_error() -> u32 {
    let err = last_errno();
    if err > 0 { err as u32 } else { EIO }
}

fn check_rc(rc: i32) -> Result<(), u32> {
    if rc < 0 { Err(last_error()) } else { Ok(()) }
}

/// プロセス内で一度だけ `SIGPIPE` を無視設定し、切断済みソケットへの送信による強制終了を防ぎます。
pub fn ensure_initialized() -> Result<(), u32> {
    run_once_init(&INIT_STATE, || {
        let prev = unsafe { ffi::signal(SIGPIPE, SIG_IGN) };
        if prev == SIG_ERR {
            Err(last_error())
        } else {
            Ok(())
        }
    })
}

pub(super) fn addr_family(addr: &SocketAddr) -> i32 {
    net_addr_family(addr, AF_INET, AF_INET6)
}

pub(super) fn socket_addr_to_raw(addr: &SocketAddr) -> (SockAddrStorage, u32) {
    let (storage, len) = socket_addr_to_storage(addr, AF_INET as u16, AF_INET6 as u16);
    (storage, len as u32)
}

unsafe fn sockaddr_ptr_to_socket_addr(ptr: *const u8, len: usize) -> Result<SocketAddr, u32> {
    unsafe { sockaddr_to_socket_addr(ptr, len, AF_INET, AF_INET6, EINVAL) }
}

pub(super) struct OwnedSocketFd(pub(super) i32);

impl Drop for OwnedSocketFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                ffi::close(self.0);
            }
            self.0 = -1;
        }
    }
}

pub(super) fn open_socket(family: i32, kind: i32, proto: i32) -> Result<OwnedSocketFd, u32> {
    ensure_initialized()?;
    let fd = unsafe { ffi::socket(family, kind | SOCK_CLOEXEC, proto) };
    if fd < 0 {
        Err(last_error())
    } else {
        Ok(OwnedSocketFd(fd))
    }
}

fn open_tcp(addr: &SocketAddr) -> Result<(OwnedSocketFd, i32), u32> {
    let family = addr_family(addr);
    Ok((open_socket(family, SOCK_STREAM, IPPROTO_TCP)?, family))
}

pub(super) fn query_socket_addr(
    fd: i32,
    query: unsafe extern "C" fn(i32, Ptr, *mut u32) -> i32,
) -> Result<SocketAddr, u32> {
    let mut storage = SockAddrStorage { bytes: [0u8; 128] };
    let mut len = size_of::<SockAddrStorage>() as u32;
    check_rc(unsafe { query(fd, storage.bytes.as_mut_ptr().cast(), &mut len) })?;
    unsafe { sockaddr_ptr_to_socket_addr(storage.bytes.as_ptr(), len as usize) }
}

struct AddrInfoGuard(*mut AddrInfo);

impl Drop for AddrInfoGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                ffi::freeaddrinfo(self.0);
            }
            self.0 = core::ptr::null_mut();
        }
    }
}

/// ホスト名を OS の DNS リゾルバ (`getaddrinfo`) で解決し、指定ポート付きの `SocketAddr` 一覧を返します。
pub fn resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, u32> {
    ensure_initialized()?;
    validate_host(host, EINVAL)?;

    let mut c_host = Vec::with_capacity(host.len().saturating_add(1));
    c_host.extend_from_slice(host.as_bytes());
    c_host.push(0);
    let mut hints: AddrInfo = unsafe { core::mem::zeroed() };
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    let mut result: *mut AddrInfo = core::ptr::null_mut();
    let rc = unsafe { ffi::getaddrinfo(c_host.as_ptr(), core::ptr::null(), &hints, &mut result) };
    if rc != 0 {
        if rc == EAI_SYSTEM {
            let err = last_errno();
            return Err(if err > 0 {
                err as u32
            } else {
                EAI_ERROR_BASE | 11
            });
        }
        return Err(EAI_ERROR_BASE | rc.unsigned_abs().min(0xFFFF));
    }

    let _guard = AddrInfoGuard(result);
    let mut addrs = Vec::new();
    let mut current = result;
    while !current.is_null() {
        let info = unsafe { &*current };
        if !info.ai_addr.is_null()
            && let Ok(addr) = unsafe {
                sockaddr_ptr_to_socket_addr(info.ai_addr as *const u8, info.ai_addrlen as usize)
            }
        {
            push_unique_addr(&mut addrs, addr, port);
        }
        current = info.ai_next;
    }
    if addrs.is_empty() {
        Err(EAI_NONAME_CODE)
    } else {
        Ok(addrs)
    }
}

/// `poll` 待機中のソケット操作を 0ms で起床・中断させるための `eventfd` 通知機構
pub struct SocketCancel {
    efd: OwnedSocketFd,
    cancelled: AtomicBool,
}

// 独立した eventfd への単調な 8 バイト書き込み通知と AtomicBool のみを行うためスレッド間で共有可能。
unsafe impl Send for SocketCancel {}
unsafe impl Sync for SocketCancel {}

impl SocketCancel {
    /// キャンセラブル待機用の起床機構を作成します。
    pub fn new() -> Result<Self, u32> {
        ensure_initialized()?;
        let fd = unsafe { ffi::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
        if fd < 0 {
            return Err(last_error());
        }
        Ok(Self {
            efd: OwnedSocketFd(fd),
            cancelled: AtomicBool::new(false),
        })
    }

    /// 待機中のソケット操作をキャンセルし、`eventfd` へ 8 バイトの起床値を書き込みます。
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let val = 1u64.to_ne_bytes();
        let _ = unsafe { ffi::write(self.efd.0, val.as_ptr().cast(), val.len()) };
    }

    /// 既にキャンセルが要求されているかを返します。
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

fn wait_poll_or_cancel(
    fd: i32,
    events: i16,
    deadline_ns: Option<u64>,
    cancel: Option<&SocketCancel>,
) -> Result<i16, u32> {
    let nfds = if cancel.is_some() { 2 } else { 1 };
    loop {
        if cancel.is_some_and(SocketCancel::is_cancelled) {
            return Err(ECANCELED);
        }
        let poll_timeout = remaining_micros(deadline_ns)
            .map_or(-1, |us| us.div_ceil(1_000).min(i32::MAX as u64) as i32);
        let cfd = cancel.map_or(-1, |c| c.efd.0);
        let mut pfds = [
            PollFd {
                fd,
                events,
                revents: 0,
            },
            PollFd {
                fd: cfd,
                events: POLLIN,
                revents: 0,
            },
        ];

        let rc = unsafe { ffi::poll(pfds.as_mut_ptr(), nfds, poll_timeout) };
        if rc < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(if err > 0 { err as u32 } else { EIO });
        }

        let [target_pfd, cancel_pfd] = pfds;
        if let Some(c) = cancel
            && (c.is_cancelled() || (cancel_pfd.revents & (POLLIN | POLLERR | POLLHUP)) != 0)
        {
            return Err(ECANCELED);
        }
        if rc == 0 {
            if let Some(dl) = deadline_ns
                && crate::now_nanos() < dl
            {
                continue;
            }
            return Err(ETIMEDOUT);
        }
        if (target_pfd.revents & POLLNVAL) != 0 {
            return Err(EINVAL);
        }
        return Ok(target_pfd.revents);
    }
}

struct NonBlockingFdGuard {
    fd: i32,
    restore_flags: Option<i32>,
}

impl NonBlockingFdGuard {
    fn enter(fd: i32) -> Result<Self, u32> {
        let flags = unsafe { ffi::fcntl(fd, F_GETFL, 0i32) };
        if flags < 0 {
            return Err(last_error());
        }
        let restore = (flags & O_NONBLOCK) == 0;
        if restore {
            check_rc(unsafe { ffi::fcntl(fd, F_SETFL, flags | O_NONBLOCK) })?;
        }
        Ok(Self {
            fd,
            restore_flags: restore.then_some(flags),
        })
    }
}

impl Drop for NonBlockingFdGuard {
    fn drop(&mut self) {
        if let Some(orig) = self.restore_flags {
            unsafe {
                ffi::fcntl(self.fd, F_SETFL, orig);
            }
        }
    }
}

/// OS ソケットファイルディスクリプタの RAII ラッパー（Drop 時に自動で close されます）
pub struct RawSocket {
    sock: OwnedSocketFd,
    family: i32,
    read_timeout_ms: AtomicU32,
    write_timeout_ms: AtomicU32,
}

// Linux のソケットファイルディスクリプタはスレッド間で共有可能であり、
// 送受信およびソケットオプション操作はカーネル内部で同期されるため Send + Sync を実装する。
unsafe impl Send for RawSocket {}
unsafe impl Sync for RawSocket {}

impl fmt::Debug for RawSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawSocket")
            .field("fd", &self.sock.0)
            .finish()
    }
}

impl RawSocket {
    fn from_owned(sock: OwnedSocketFd, family: i32) -> Self {
        Self {
            sock,
            family,
            read_timeout_ms: AtomicU32::new(0),
            write_timeout_ms: AtomicU32::new(0),
        }
    }

    const fn ttl_opt(&self) -> (i32, i32) {
        if self.family == AF_INET6 {
            (IPPROTO_IPV6, IPV6_UNICAST_HOPS)
        } else {
            (IPPROTO_IP, IP_TTL)
        }
    }

    fn map_io_error(&self, err: i32) -> u32 {
        // ブロッキングソケットで SO_RCVTIMEO / SO_SNDTIMEO によりタイムアウトした場合、
        // Linux では EAGAIN が返ることがあるため、O_NONBLOCK の有無を確認して ETIMEDOUT へ揃える。
        if err == EAGAIN {
            let flags = unsafe { ffi::fcntl(self.sock.0, F_GETFL, 0i32) };
            if flags >= 0 && (flags & O_NONBLOCK) == 0 {
                return ETIMEDOUT;
            }
            return EAGAIN as u32;
        }
        if err > 0 { err as u32 } else { EIO }
    }

    fn set_sockopt_i32(&self, level: i32, opt: i32, val: i32) -> Result<(), u32> {
        let ptr = (&val as *const i32).cast();
        check_rc(unsafe { ffi::setsockopt(self.sock.0, level, opt, ptr, size_of::<i32>() as u32) })
    }

    fn get_sockopt_i32(&self, level: i32, opt: i32) -> Result<i32, u32> {
        let mut val: i32 = 0;
        let mut len = size_of::<i32>() as u32;
        let ptr = (&mut val as *mut i32).cast();
        check_rc(unsafe { ffi::getsockopt(self.sock.0, level, opt, ptr, &mut len) })?;
        Ok(val)
    }

    pub fn bind_listener(addr: &SocketAddr, backlog: i32) -> Result<Self, u32> {
        Self::bind_listener_with_options(addr, backlog, true)
    }

    pub fn bind_listener_with_options(
        addr: &SocketAddr,
        backlog: i32,
        reuse_addr: bool,
    ) -> Result<Self, u32> {
        let (raw_sock, family) = open_tcp(addr)?;
        let sock = Self::from_owned(raw_sock, family);
        if reuse_addr {
            sock.set_sockopt_i32(SOL_SOCKET, SO_REUSEADDR, 1)?;
        }
        let (raw, raw_len) = socket_addr_to_raw(addr);
        check_rc(unsafe { ffi::bind(sock.sock.0, raw.bytes.as_ptr().cast(), raw_len) })?;
        check_rc(unsafe { ffi::listen(sock.sock.0, backlog) })?;
        Ok(sock)
    }

    fn try_accept_once(
        &self,
        retry_again: bool,
    ) -> Result<Option<(OwnedSocketFd, SocketAddr)>, u32> {
        let mut storage = SockAddrStorage { bytes: [0u8; 128] };
        let mut addr_len = size_of::<SockAddrStorage>() as u32;
        let ptr = storage.bytes.as_mut_ptr().cast();
        let fd = unsafe { ffi::accept4(self.sock.0, ptr, &mut addr_len, SOCK_CLOEXEC) };
        if fd >= 0 {
            let owned = OwnedSocketFd(fd);
            let p = storage.bytes.as_ptr();
            let peer = unsafe { sockaddr_ptr_to_socket_addr(p, addr_len as usize) }?;
            return Ok(Some((owned, peer)));
        }
        let err = last_errno();
        if err == EINTR || (retry_again && err == EAGAIN) {
            return Ok(None);
        }
        Err(self.map_io_error(err))
    }

    pub fn accept(&self) -> Result<(Self, SocketAddr), u32> {
        loop {
            if let Some((owned, peer)) = self.try_accept_once(false)? {
                return Ok((Self::from_owned(owned, self.family), peer));
            }
        }
    }

    pub fn accept_cancellable(
        &self,
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<(Self, SocketAddr), u32> {
        let deadline_ns = deadline_from_ms(timeout_ms);
        loop {
            wait_poll_or_cancel(self.sock.0, POLLIN, deadline_ns, Some(cancel))?;
            let res = {
                let _nb = NonBlockingFdGuard::enter(self.sock.0)?;
                self.try_accept_once(true)?
            };
            if let Some((owned, peer)) = res {
                return Ok((Self::from_owned(owned, self.family), peer));
            }
        }
    }

    fn finish_connect_poll(
        &self,
        deadline_ns: Option<u64>,
        cancel: Option<&SocketCancel>,
    ) -> Result<(), u32> {
        let revents = wait_poll_or_cancel(self.sock.0, POLLOUT, deadline_ns, cancel)?;
        if let Some(so_err) = self.take_error()? {
            return Err(so_err);
        }
        if (revents & (POLLERR | POLLHUP)) != 0 && self.peer_addr().is_err() {
            return Err(ECONNREFUSED);
        }
        Ok(())
    }

    fn connect_with_deadline(
        addr: &SocketAddr,
        timeout_ms: Option<u64>,
        cancel: Option<&SocketCancel>,
    ) -> Result<Self, u32> {
        if cancel.is_some_and(SocketCancel::is_cancelled) {
            return Err(ECANCELED);
        }
        let (raw_sock, family) = open_tcp(addr)?;
        let sock = Self::from_owned(raw_sock, family);
        sock.set_nonblocking(true)?;

        let (raw, raw_len) = socket_addr_to_raw(addr);
        let rc = unsafe { ffi::connect(sock.sock.0, raw.bytes.as_ptr().cast(), raw_len) };
        if rc == 0 {
            sock.set_nonblocking(false)?;
            return Ok(sock);
        }

        let err = last_errno();
        if err != EINPROGRESS && err != EINTR {
            return Err(if err > 0 { err as u32 } else { EIO });
        }
        sock.finish_connect_poll(deadline_from_ms(timeout_ms), cancel)?;
        sock.set_nonblocking(false)?;
        Ok(sock)
    }

    pub fn connect(addr: &SocketAddr) -> Result<Self, u32> {
        let (raw_sock, family) = open_tcp(addr)?;
        let sock = Self::from_owned(raw_sock, family);
        let (raw, raw_len) = socket_addr_to_raw(addr);
        let rc = unsafe { ffi::connect(sock.sock.0, raw.bytes.as_ptr().cast(), raw_len) };
        if rc == 0 {
            return Ok(sock);
        }
        let err = last_errno();
        if err == EINTR {
            sock.finish_connect_poll(None, None)?;
            return Ok(sock);
        }
        Err(if err > 0 { err as u32 } else { EIO })
    }

    pub fn connect_timeout(addr: &SocketAddr, timeout_ms: u64) -> Result<Self, u32> {
        Self::connect_with_deadline(addr, Some(timeout_ms), None)
    }

    pub fn connect_cancellable(
        addr: &SocketAddr,
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<Self, u32> {
        Self::connect_with_deadline(addr, timeout_ms, Some(cancel))
    }

    fn io_retry(&self, buf_len: usize, mut op: impl FnMut(usize) -> isize) -> Result<usize, u32> {
        if buf_len == 0 {
            return Ok(0);
        }
        let len = buf_len.min(MAX_IO_CHUNK);
        loop {
            let n = op(len);
            if n < 0 {
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                return Err(self.map_io_error(err));
            }
            return usize::try_from(n).map_err(|_| EIO);
        }
    }

    fn poll_io(
        &self,
        events: i16,
        buf_len: usize,
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
        mut op: impl FnMut(usize) -> isize,
    ) -> Result<usize, u32> {
        if cancel.is_cancelled() {
            return Err(ECANCELED);
        }
        if buf_len == 0 {
            return Ok(0);
        }
        let slot = if events == POLLIN {
            &self.read_timeout_ms
        } else {
            &self.write_timeout_ms
        };
        let deadline_ns = deadline_from_ms(effective_timeout_ms(timeout_ms, slot));
        let len = buf_len.min(MAX_IO_CHUNK);
        loop {
            wait_poll_or_cancel(self.sock.0, events, deadline_ns, Some(cancel))?;
            let n = op(len);
            if n < 0 {
                let err = last_errno();
                if err == EINTR || err == EAGAIN {
                    continue;
                }
                return Err(if err > 0 { err as u32 } else { EIO });
            }
            return usize::try_from(n).map_err(|_| EIO);
        }
    }

    pub fn read(&self, buf: &mut [u8]) -> Result<usize, u32> {
        self.io_retry(buf.len(), |len| unsafe {
            ffi::recv(self.sock.0, buf.as_mut_ptr().cast(), len, 0)
        })
    }

    pub fn peek(&self, buf: &mut [u8]) -> Result<usize, u32> {
        self.io_retry(buf.len(), |len| unsafe {
            ffi::recv(self.sock.0, buf.as_mut_ptr().cast(), len, MSG_PEEK)
        })
    }

    pub fn read_cancellable(
        &self,
        buf: &mut [u8],
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        self.poll_io(POLLIN, buf.len(), timeout_ms, cancel, |len| unsafe {
            ffi::recv(self.sock.0, buf.as_mut_ptr().cast(), len, MSG_DONTWAIT)
        })
    }

    pub fn write(&self, buf: &[u8]) -> Result<usize, u32> {
        self.io_retry(buf.len(), |len| unsafe {
            ffi::send(self.sock.0, buf.as_ptr().cast(), len, MSG_NOSIGNAL)
        })
    }

    pub fn write_cancellable(
        &self,
        buf: &[u8],
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        let ptr = buf.as_ptr().cast();
        let flags = MSG_NOSIGNAL | MSG_DONTWAIT;
        self.poll_io(POLLOUT, buf.len(), timeout_ms, cancel, |len| unsafe {
            ffi::send(self.sock.0, ptr, len, flags)
        })
    }

    pub fn shutdown(&self, mode: ShutdownMode) -> Result<(), u32> {
        check_rc(unsafe { ffi::shutdown(self.sock.0, mode.to_os_how()) })
    }

    pub fn set_nodelay(&self, nodelay: bool) -> Result<(), u32> {
        self.set_sockopt_i32(IPPROTO_TCP, TCP_NODELAY, i32::from(nodelay))
    }

    pub fn nodelay(&self) -> Result<bool, u32> {
        self.get_sockopt_i32(IPPROTO_TCP, TCP_NODELAY)
            .map(|v| v != 0)
    }

    pub fn set_ttl(&self, ttl: u32) -> Result<(), u32> {
        let val = i32::try_from(ttl).map_err(|_| EINVAL)?;
        let (lvl, opt) = self.ttl_opt();
        self.set_sockopt_i32(lvl, opt, val)
    }

    pub fn ttl(&self) -> Result<u32, u32> {
        let (lvl, opt) = self.ttl_opt();
        let val = self.get_sockopt_i32(lvl, opt)?;
        u32::try_from(val).map_err(|_| EINVAL)
    }

    pub fn set_keepalive(&self, enabled: bool) -> Result<(), u32> {
        self.set_sockopt_i32(SOL_SOCKET, SO_KEEPALIVE, i32::from(enabled))
    }

    pub fn keepalive(&self) -> Result<bool, u32> {
        self.get_sockopt_i32(SOL_SOCKET, SO_KEEPALIVE)
            .map(|v| v != 0)
    }

    pub fn set_keepalive_time(&self, idle_ms: u32, interval_ms: u32) -> Result<(), u32> {
        self.set_keepalive(true)?;
        let idle_secs = idle_ms.div_ceil(1_000).clamp(1, 32_767) as i32;
        let interval_secs = interval_ms.div_ceil(1_000).clamp(1, 32_767) as i32;
        self.set_sockopt_i32(IPPROTO_TCP, TCP_KEEPIDLE, idle_secs)?;
        self.set_sockopt_i32(IPPROTO_TCP, TCP_KEEPINTVL, interval_secs)
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), u32> {
        let flags = unsafe { ffi::fcntl(self.sock.0, F_GETFL, 0i32) };
        if flags < 0 {
            return Err(last_error());
        }
        let new_flags = if nonblocking {
            flags | O_NONBLOCK
        } else {
            flags & !O_NONBLOCK
        };
        check_rc(unsafe { ffi::fcntl(self.sock.0, F_SETFL, new_flags) })
    }

    fn set_timeout_opt(
        &self,
        opt: i32,
        slot: &AtomicU32,
        timeout_ms: Option<u32>,
    ) -> Result<(), u32> {
        let (tv_sec, tv_usec) = timeout_ms.map_or((0, 0), |ms| {
            ((ms / 1_000) as i64, ((ms % 1_000) * 1_000) as i64)
        });
        let tv = TimeVal { tv_sec, tv_usec };
        let ptr = (&tv as *const TimeVal).cast();
        let l = size_of::<TimeVal>() as u32;
        check_rc(unsafe { ffi::setsockopt(self.sock.0, SOL_SOCKET, opt, ptr, l) })?;
        slot.store(timeout_ms.unwrap_or(0), Ordering::Release);
        Ok(())
    }

    pub fn set_read_timeout(&self, timeout_ms: Option<u32>) -> Result<(), u32> {
        self.set_timeout_opt(SO_RCVTIMEO, &self.read_timeout_ms, timeout_ms)
    }

    pub fn set_write_timeout(&self, timeout_ms: Option<u32>) -> Result<(), u32> {
        self.set_timeout_opt(SO_SNDTIMEO, &self.write_timeout_ms, timeout_ms)
    }

    pub fn local_addr(&self) -> Result<SocketAddr, u32> {
        query_socket_addr(self.sock.0, ffi::getsockname)
    }

    pub fn peer_addr(&self) -> Result<SocketAddr, u32> {
        query_socket_addr(self.sock.0, ffi::getpeername)
    }

    pub fn take_error(&self) -> Result<Option<u32>, u32> {
        let err = self.get_sockopt_i32(SOL_SOCKET, SO_ERROR)?;
        Ok((err != 0).then_some(err as u32))
    }

    pub fn raw_handle(&self) -> usize {
        self.sock.0 as usize
    }
}

mod udp;
pub use udp::{local_ip_for, primary_local_ip, primary_local_ipv4, primary_local_ipv6};
