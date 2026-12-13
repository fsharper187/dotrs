use super::{
    ShutdownMode, SockAddrIn, SockAddrStorage, addr_family as net_addr_family, deadline_from_ms,
    effective_timeout_ms, push_unique_addr, remaining_micros, run_once_init,
    sockaddr_to_socket_addr, socket_addr_to_storage, validate_host,
};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt;
use core::mem::{MaybeUninit, size_of};
use core::net::SocketAddr;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

pub(super) type RawSocketHandle = usize;
pub(super) const INVALID_SOCKET: RawSocketHandle = !0usize;
pub(super) const SOCKET_ERROR: i32 = -1;

const AF_UNSPEC: i32 = 0;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 23;
const SOCK_STREAM: i32 = 1;
pub(super) const SOCK_DGRAM: i32 = 2;
const IPPROTO_IP: i32 = 0;
const IPPROTO_TCP: i32 = 6;
pub(super) const IPPROTO_UDP: i32 = 17;
const IPPROTO_IPV6: i32 = 41;

const WSA_FLAG_OVERLAPPED: u32 = 0x01;
const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;
const FIONBIO: i32 = 0x8004_667Eu32 as i32;
const SOL_SOCKET: i32 = 0xFFFF;
const SO_REUSEADDR: i32 = 0x0004;
const SO_KEEPALIVE: i32 = 0x0008;
const SO_SNDTIMEO: i32 = 0x1005;
const SO_RCVTIMEO: i32 = 0x1006;
const SO_ERROR: i32 = 0x1007;
const IP_TTL: i32 = 4;
const IPV6_UNICAST_HOPS: i32 = 4;
const TCP_NODELAY: i32 = 0x0001;
const MSG_PEEK: i32 = 0x0002;
const SIO_KEEPALIVE_VALS: u32 = 0x9800_0004;

const WSAEINTR: u32 = 10004;
const WSAEINVAL: u32 = 10022;
const WSAEWOULDBLOCK: u32 = 10035;
const WSAEINPROGRESS: u32 = 10036;
pub(super) const WSAEADDRNOTAVAIL: u32 = 10049;
const WSAETIMEDOUT: u32 = 10060;
const WSAECONNREFUSED: u32 = 10061;
const WSAECANCELLED: u32 = 10103;
const WSANO_DATA: u32 = 11004;

#[repr(C, align(8))]
struct WSAData([u8; 416]);

#[repr(C)]
#[allow(dead_code)]
struct AddrInfoW {
    ai_flags: i32,
    ai_family: i32,
    ai_socktype: i32,
    ai_protocol: i32,
    ai_addrlen: usize,
    ai_canonname: *mut u16,
    ai_addr: *mut c_void,
    ai_next: *mut AddrInfoW,
}

#[repr(C)]
struct FdSet2 {
    fd_count: u32,
    fd_array: [RawSocketHandle; 2],
}

impl FdSet2 {
    fn new(s1: RawSocketHandle, s2: Option<RawSocketHandle>) -> Self {
        let (fd_count, second) = match s2 {
            Some(v) => (2, v),
            None => (1, INVALID_SOCKET),
        };
        Self {
            fd_count,
            fd_array: [s1, second],
        }
    }

    fn contains(&self, target: RawSocketHandle) -> bool {
        let count = (self.fd_count as usize).min(self.fd_array.len());
        self.fd_array
            .get(..count)
            .is_some_and(|s| s.contains(&target))
    }
}

fn opt_fdset_ptr(set: &mut Option<FdSet2>) -> *mut FdSet2 {
    set.as_mut()
        .map_or(core::ptr::null_mut(), |s| s as *mut FdSet2)
}

#[repr(C)]
struct TimeVal {
    tv_sec: i32,
    tv_usec: i32,
}

#[repr(C)]
struct TcpKeepAlive {
    onoff: u32,
    keepalivetime: u32,
    keepaliveinterval: u32,
}

type Sock = RawSocketHandle;
type Ptr = *mut c_void;
type CPtr = *const c_void;

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAStartup(ver: u16, data: *mut WSAData) -> i32;
    fn WSAGetLastError() -> i32;
    fn GetAddrInfoW(
        n: *const u16,
        s: *const u16,
        h: *const AddrInfoW,
        r: *mut *mut AddrInfoW,
    ) -> i32;
    fn FreeAddrInfoW(info: *mut AddrInfoW);
    fn WSASocketW(af: i32, ty: i32, pr: i32, i: Ptr, g: u32, fl: u32) -> Sock;
    fn closesocket(s: Sock) -> i32;
    fn ioctlsocket(s: Sock, cmd: i32, argp: *mut u32) -> i32;
    fn setsockopt(s: Sock, lvl: i32, opt: i32, val: *const u8, len: i32) -> i32;
    fn getsockopt(s: Sock, lvl: i32, opt: i32, val: *mut u8, len: *mut i32) -> i32;
    fn bind(s: Sock, name: CPtr, len: i32) -> i32;
    fn listen(s: Sock, backlog: i32) -> i32;
    fn accept(s: Sock, addr: Ptr, len: *mut i32) -> Sock;
    pub(super) fn connect(s: Sock, name: CPtr, len: i32) -> i32;
    fn recv(s: Sock, buf: *mut u8, len: i32, flags: i32) -> i32;
    fn send(s: Sock, buf: *const u8, len: i32, flags: i32) -> i32;
    fn sendto(s: Sock, buf: *const u8, len: i32, f: i32, to: CPtr, tol: i32) -> i32;
    fn shutdown(s: Sock, how: i32) -> i32;
    pub(super) fn getsockname(s: Sock, name: Ptr, len: *mut i32) -> i32;
    fn getpeername(s: Sock, name: Ptr, len: *mut i32) -> i32;
    fn select(nfds: i32, r: *mut FdSet2, w: *mut FdSet2, e: *mut FdSet2, tv: *const TimeVal)
    -> i32;
    fn WSAIoctl(
        s: Sock,
        c: u32,
        ib: CPtr,
        il: u32,
        ob: Ptr,
        ol: u32,
        r: *mut u32,
        ov: Ptr,
        cr: Ptr,
    ) -> i32;
}

static WSA_STATE: AtomicU8 = AtomicU8::new(0);

/// Winsock2 (2.2) をプロセス内で一度だけスレッド安全に初期化します。
pub fn ensure_initialized() -> Result<(), u32> {
    run_once_init(&WSA_STATE, || {
        let mut data = MaybeUninit::<WSAData>::zeroed();
        let code = unsafe { WSAStartup(0x0202, data.as_mut_ptr()) };
        if code != 0 { Err(code as u32) } else { Ok(()) }
    })
}

pub(super) fn last_wsa_error() -> u32 {
    let code = unsafe { WSAGetLastError() };
    if code <= 0 { 1 } else { code as u32 }
}

fn check_rc(rc: i32) -> Result<(), u32> {
    if rc == SOCKET_ERROR {
        Err(last_wsa_error())
    } else {
        Ok(())
    }
}

pub(super) fn addr_family(addr: &SocketAddr) -> i32 {
    net_addr_family(addr, AF_INET, AF_INET6)
}

pub(super) fn socket_addr_to_raw(addr: &SocketAddr) -> (SockAddrStorage, i32) {
    let (storage, len) = socket_addr_to_storage(addr, AF_INET as u16, AF_INET6 as u16);
    (storage, len as i32)
}

unsafe fn sockaddr_ptr_to_socket_addr(ptr: *const u8, len: usize) -> Result<SocketAddr, u32> {
    unsafe { sockaddr_to_socket_addr(ptr, len, AF_INET, AF_INET6, WSAEINVAL) }
}

pub(super) struct OwnedSocket(pub(super) RawSocketHandle);

impl Drop for OwnedSocket {
    fn drop(&mut self) {
        if self.0 != INVALID_SOCKET {
            unsafe {
                closesocket(self.0);
            }
            self.0 = INVALID_SOCKET;
        }
    }
}

pub(super) fn open_wsa_socket(family: i32, kind: i32, proto: i32) -> Result<OwnedSocket, u32> {
    ensure_initialized()?;
    let handle = unsafe {
        WSASocketW(
            family,
            kind,
            proto,
            core::ptr::null_mut(),
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if handle == INVALID_SOCKET {
        Err(last_wsa_error())
    } else {
        Ok(OwnedSocket(handle))
    }
}

fn open_tcp(addr: &SocketAddr) -> Result<(OwnedSocket, i32), u32> {
    let family = addr_family(addr);
    Ok((open_wsa_socket(family, SOCK_STREAM, IPPROTO_TCP)?, family))
}

fn set_fionbio_raw(handle: RawSocketHandle, nonblocking: bool) -> Result<(), u32> {
    let mut mode = u32::from(nonblocking);
    check_rc(unsafe { ioctlsocket(handle, FIONBIO, &mut mode) })
}

fn set_sockopt_raw(handle: RawSocketHandle, level: i32, opt: i32, val: i32) -> Result<(), u32> {
    let ptr = (&val as *const i32).cast();
    check_rc(unsafe { setsockopt(handle, level, opt, ptr, size_of::<i32>() as i32) })
}

fn get_sockopt_raw(handle: RawSocketHandle, level: i32, opt: i32) -> Result<i32, u32> {
    let mut val: i32 = 0;
    let mut len = size_of::<i32>() as i32;
    check_rc(unsafe { getsockopt(handle, level, opt, (&mut val as *mut i32).cast(), &mut len) })?;
    Ok(val)
}

fn get_socket_error_raw(handle: RawSocketHandle) -> Result<Option<u32>, u32> {
    let err = get_sockopt_raw(handle, SOL_SOCKET, SO_ERROR)?;
    Ok((err != 0).then_some(err as u32))
}

pub(super) fn query_socket_addr(
    handle: RawSocketHandle,
    query: unsafe extern "system" fn(RawSocketHandle, Ptr, *mut i32) -> i32,
) -> Result<SocketAddr, u32> {
    let mut storage = SockAddrStorage { bytes: [0u8; 128] };
    let mut len = size_of::<SockAddrStorage>() as i32;
    check_rc(unsafe { query(handle, storage.bytes.as_mut_ptr().cast(), &mut len) })?;
    unsafe { sockaddr_ptr_to_socket_addr(storage.bytes.as_ptr(), len.max(0) as usize) }
}

/// ホスト名を OS の DNS リゾルバ (GetAddrInfoW) で解決し、指定ポート付きの SocketAddr 一覧を返します。
pub fn resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, u32> {
    ensure_initialized()?;
    validate_host(host, WSAEINVAL)?;

    let mut wide: Vec<u16> = host.encode_utf16().collect();
    wide.push(0);
    let mut hints: AddrInfoW = unsafe { core::mem::zeroed() };
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    let mut result: *mut AddrInfoW = core::ptr::null_mut();
    let code = unsafe { GetAddrInfoW(wide.as_ptr(), core::ptr::null(), &hints, &mut result) };
    if code != 0 {
        return Err(code as u32);
    }

    let mut addrs = Vec::new();
    let mut current = result;
    while !current.is_null() {
        let info = unsafe { &*current };
        if !info.ai_addr.is_null()
            && let Ok(addr) =
                unsafe { sockaddr_ptr_to_socket_addr(info.ai_addr as *const u8, info.ai_addrlen) }
        {
            push_unique_addr(&mut addrs, addr, port);
        }
        current = info.ai_next;
    }
    unsafe {
        FreeAddrInfoW(result);
    }
    if addrs.is_empty() {
        Err(WSANO_DATA)
    } else {
        Ok(addrs)
    }
}

/// `select` 待機中のソケット操作を 0ms で起床・中断させるためのループバック UDP 起床機構
pub struct SocketCancel {
    wake_sock: OwnedSocket,
    self_addr: SockAddrIn,
    cancelled: AtomicBool,
}

// 独立した非継承 UDP 起床ソケットへの sendto 通知と AtomicBool のみを行うためスレッド間で共有可能。
unsafe impl Send for SocketCancel {}
unsafe impl Sync for SocketCancel {}

impl SocketCancel {
    /// キャンセラブル待機用の起床機構を作成します。
    pub fn new() -> Result<Self, u32> {
        let wake_sock = open_wsa_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)?;
        set_fionbio_raw(wake_sock.0, true)?;

        let loopback = SockAddrIn {
            sin_family: AF_INET as u16,
            sin_port: 0,
            sin_addr: [127, 0, 0, 1],
            sin_zero: [0u8; 8],
        };
        let sz = size_of::<SockAddrIn>() as i32;
        let lp = (&loopback as *const SockAddrIn).cast();
        check_rc(unsafe { bind(wake_sock.0, lp, sz) })?;

        let mut self_addr = loopback;
        let mut len = sz;
        let sp = (&mut self_addr as *mut SockAddrIn).cast();
        check_rc(unsafe { getsockname(wake_sock.0, sp, &mut len) })?;
        if self_addr.sin_addr == [0, 0, 0, 0] {
            self_addr.sin_addr = [127, 0, 0, 1];
        }
        Ok(Self {
            wake_sock,
            self_addr,
            cancelled: AtomicBool::new(false),
        })
    }

    /// 待機中のソケット操作をキャンセルし、ループバック起床パケットを送出します。
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let marker = [1u8];
        let _ = unsafe {
            sendto(
                self.wake_sock.0,
                marker.as_ptr(),
                1,
                0,
                (&self.self_addr as *const SockAddrIn).cast(),
                size_of::<SockAddrIn>() as i32,
            )
        };
    }

    /// 既にキャンセルが要求されているかを返します。
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

fn wait_io_or_cancel(
    handle: RawSocketHandle,
    watch_read: bool,
    watch_write: bool,
    watch_except: bool,
    deadline_ns: Option<u64>,
    cancel: Option<&SocketCancel>,
) -> Result<(bool, bool), u32> {
    loop {
        if cancel.is_some_and(SocketCancel::is_cancelled) {
            return Err(WSAECANCELLED);
        }

        let tv = remaining_micros(deadline_ns).map(|rem_us| TimeVal {
            tv_sec: (rem_us / 1_000_000).min(i32::MAX as u64) as i32,
            tv_usec: (rem_us % 1_000_000) as i32,
        });
        let mut read_set = if watch_read {
            Some(FdSet2::new(handle, cancel.map(|c| c.wake_sock.0)))
        } else {
            cancel.map(|c| FdSet2::new(c.wake_sock.0, None))
        };
        let mut write_set = watch_write.then(|| FdSet2::new(handle, None));
        let mut except_set = watch_except.then(|| FdSet2::new(handle, None));

        let r = opt_fdset_ptr(&mut read_set);
        let w = opt_fdset_ptr(&mut write_set);
        let e = opt_fdset_ptr(&mut except_set);
        let p = tv
            .as_ref()
            .map_or(core::ptr::null(), |t| t as *const TimeVal);
        let sel = unsafe { select(0, r, w, e, p) };
        if sel == SOCKET_ERROR {
            let err = last_wsa_error();
            if err == WSAEINTR {
                continue;
            }
            return Err(err);
        }
        if let Some(c) = cancel
            && (c.is_cancelled() || read_set.as_ref().is_some_and(|s| s.contains(c.wake_sock.0)))
        {
            return Err(WSAECANCELLED);
        }
        if sel == 0 {
            if let Some(dl) = deadline_ns
                && crate::now_nanos() < dl
            {
                continue;
            }
            return Err(WSAETIMEDOUT);
        }

        return Ok((
            write_set.as_ref().is_some_and(|s| s.contains(handle)),
            except_set.as_ref().is_some_and(|s| s.contains(handle)),
        ));
    }
}

struct NonBlockingGuard<'a> {
    sock: &'a RawSocket,
    restore_blocking: bool,
}

impl<'a> NonBlockingGuard<'a> {
    fn enter(sock: &'a RawSocket) -> Result<Self, u32> {
        let was_nb = sock.nonblocking.load(Ordering::Acquire);
        if !was_nb {
            set_fionbio_raw(sock.sock.0, true)?;
        }
        Ok(Self {
            sock,
            restore_blocking: !was_nb,
        })
    }
}

impl Drop for NonBlockingGuard<'_> {
    fn drop(&mut self) {
        if self.restore_blocking {
            let _ = set_fionbio_raw(self.sock.sock.0, false);
        }
    }
}

/// OS ソケットハンドルの RAII ラッパー（Drop 時に自動で closesocket されます）
pub struct RawSocket {
    sock: OwnedSocket,
    family: i32,
    nonblocking: AtomicBool,
    read_timeout_ms: AtomicU32,
    write_timeout_ms: AtomicU32,
}

unsafe impl Send for RawSocket {}
unsafe impl Sync for RawSocket {}

impl fmt::Debug for RawSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawSocket")
            .field("handle", &self.sock.0)
            .finish()
    }
}

impl RawSocket {
    fn from_owned(sock: OwnedSocket, family: i32) -> Self {
        Self {
            sock,
            family,
            nonblocking: AtomicBool::new(false),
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

    pub fn bind_listener(addr: &SocketAddr, backlog: i32) -> Result<Self, u32> {
        Self::bind_listener_with_options(addr, backlog, false)
    }

    pub fn bind_listener_with_options(
        addr: &SocketAddr,
        backlog: i32,
        reuse_addr: bool,
    ) -> Result<Self, u32> {
        let (raw_sock, family) = open_tcp(addr)?;
        let sock = Self::from_owned(raw_sock, family);
        if reuse_addr {
            set_sockopt_raw(sock.sock.0, SOL_SOCKET, SO_REUSEADDR, 1)?;
        }
        let (raw, raw_len) = socket_addr_to_raw(addr);
        check_rc(unsafe { bind(sock.sock.0, raw.bytes.as_ptr().cast(), raw_len) })?;
        check_rc(unsafe { listen(sock.sock.0, backlog) })?;
        Ok(sock)
    }

    fn try_accept_once(&self) -> Result<(OwnedSocket, SocketAddr), u32> {
        let mut storage = SockAddrStorage { bytes: [0u8; 128] };
        let mut addr_len = size_of::<SockAddrStorage>() as i32;
        let ptr = storage.bytes.as_mut_ptr().cast();
        let client_handle = unsafe { accept(self.sock.0, ptr, &mut addr_len) };
        if client_handle == INVALID_SOCKET {
            return Err(last_wsa_error());
        }
        let owned = OwnedSocket(client_handle);
        let peer = unsafe {
            sockaddr_ptr_to_socket_addr(storage.bytes.as_ptr(), addr_len.max(0) as usize)
        }?;
        Ok((owned, peer))
    }

    pub fn accept(&self) -> Result<(Self, SocketAddr), u32> {
        let (owned, peer) = self.try_accept_once()?;
        Ok((Self::from_owned(owned, self.family), peer))
    }

    pub fn accept_cancellable(
        &self,
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<(Self, SocketAddr), u32> {
        let deadline_ns = deadline_from_ms(timeout_ms);
        loop {
            wait_io_or_cancel(self.sock.0, true, false, false, deadline_ns, Some(cancel))?;
            let res = {
                let _nb = NonBlockingGuard::enter(self)?;
                self.try_accept_once()
            };
            match res {
                Ok((owned, peer)) => {
                    set_fionbio_raw(owned.0, false)?;
                    return Ok((Self::from_owned(owned, self.family), peer));
                }
                Err(err) if err == WSAEWOULDBLOCK || err == WSAEINTR => continue,
                Err(err) => return Err(err),
            }
        }
    }

    pub fn connect(addr: &SocketAddr) -> Result<Self, u32> {
        let (sock, family) = open_tcp(addr)?;
        let (raw, raw_len) = socket_addr_to_raw(addr);
        check_rc(unsafe { connect(sock.0, raw.bytes.as_ptr().cast(), raw_len) })?;
        Ok(Self::from_owned(sock, family))
    }

    fn connect_with_deadline(
        addr: &SocketAddr,
        timeout_ms: Option<u64>,
        cancel: Option<&SocketCancel>,
    ) -> Result<Self, u32> {
        if cancel.is_some_and(SocketCancel::is_cancelled) {
            return Err(WSAECANCELLED);
        }
        let (sock, family) = open_tcp(addr)?;
        set_fionbio_raw(sock.0, true)?;

        let (raw, raw_len) = socket_addr_to_raw(addr);
        let rc = unsafe { connect(sock.0, raw.bytes.as_ptr().cast(), raw_len) };
        if rc == 0 {
            set_fionbio_raw(sock.0, false)?;
            return Ok(Self::from_owned(sock, family));
        }

        let err = last_wsa_error();
        if err != WSAEWOULDBLOCK && err != WSAEINPROGRESS {
            return Err(err);
        }

        let dl = deadline_from_ms(timeout_ms);
        let (write_ready, except_ready) = wait_io_or_cancel(sock.0, false, true, true, dl, cancel)?;
        if let Some(so_err) = get_socket_error_raw(sock.0)? {
            return Err(so_err);
        }
        if except_ready && !write_ready {
            return Err(WSAECONNREFUSED);
        }
        set_fionbio_raw(sock.0, false)?;
        Ok(Self::from_owned(sock, family))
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

    fn recv_flags(&self, buf: &mut [u8], flags: i32) -> Result<usize, u32> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(i32::MAX as usize) as i32;
        let n = unsafe { recv(self.sock.0, buf.as_mut_ptr(), len, flags) };
        check_rc(n)?;
        Ok(n as usize)
    }

    fn poll_io(
        &self,
        watch_read: bool,
        buf_len: usize,
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
        mut op: impl FnMut(i32) -> i32,
    ) -> Result<usize, u32> {
        if cancel.is_cancelled() {
            return Err(WSAECANCELLED);
        }
        if buf_len == 0 {
            return Ok(0);
        }
        let slot = if watch_read {
            &self.read_timeout_ms
        } else {
            &self.write_timeout_ms
        };
        let deadline_ns = deadline_from_ms(effective_timeout_ms(timeout_ms, slot));
        let len = buf_len.min(i32::MAX as usize) as i32;
        loop {
            wait_io_or_cancel(
                self.sock.0,
                watch_read,
                !watch_read,
                false,
                deadline_ns,
                Some(cancel),
            )?;
            let n = {
                let _nb = NonBlockingGuard::enter(self)?;
                op(len)
            };
            if n == SOCKET_ERROR {
                let err = last_wsa_error();
                if err == WSAEINTR || err == WSAEWOULDBLOCK {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }

    pub fn read(&self, buf: &mut [u8]) -> Result<usize, u32> {
        self.recv_flags(buf, 0)
    }

    pub fn peek(&self, buf: &mut [u8]) -> Result<usize, u32> {
        self.recv_flags(buf, MSG_PEEK)
    }

    pub fn read_cancellable(
        &self,
        buf: &mut [u8],
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        self.poll_io(true, buf.len(), timeout_ms, cancel, |len| unsafe {
            recv(self.sock.0, buf.as_mut_ptr(), len, 0)
        })
    }

    pub fn write(&self, buf: &[u8]) -> Result<usize, u32> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(i32::MAX as usize) as i32;
        let n = unsafe { send(self.sock.0, buf.as_ptr(), len, 0) };
        check_rc(n)?;
        Ok(n as usize)
    }

    pub fn write_cancellable(
        &self,
        buf: &[u8],
        timeout_ms: Option<u64>,
        cancel: &SocketCancel,
    ) -> Result<usize, u32> {
        self.poll_io(false, buf.len(), timeout_ms, cancel, |len| unsafe {
            send(self.sock.0, buf.as_ptr(), len, 0)
        })
    }

    pub fn shutdown(&self, mode: ShutdownMode) -> Result<(), u32> {
        check_rc(unsafe { shutdown(self.sock.0, mode.to_os_how()) })
    }

    pub fn set_nodelay(&self, nodelay: bool) -> Result<(), u32> {
        set_sockopt_raw(self.sock.0, IPPROTO_TCP, TCP_NODELAY, i32::from(nodelay))
    }

    pub fn nodelay(&self) -> Result<bool, u32> {
        get_sockopt_raw(self.sock.0, IPPROTO_TCP, TCP_NODELAY).map(|v| v != 0)
    }

    pub fn set_ttl(&self, ttl: u32) -> Result<(), u32> {
        let val = i32::try_from(ttl).map_err(|_| WSAEINVAL)?;
        let (lvl, opt) = self.ttl_opt();
        set_sockopt_raw(self.sock.0, lvl, opt, val)
    }

    pub fn ttl(&self) -> Result<u32, u32> {
        let (lvl, opt) = self.ttl_opt();
        let val = get_sockopt_raw(self.sock.0, lvl, opt)?;
        u32::try_from(val).map_err(|_| WSAEINVAL)
    }

    pub fn set_keepalive(&self, enabled: bool) -> Result<(), u32> {
        set_sockopt_raw(self.sock.0, SOL_SOCKET, SO_KEEPALIVE, i32::from(enabled))
    }

    pub fn keepalive(&self) -> Result<bool, u32> {
        get_sockopt_raw(self.sock.0, SOL_SOCKET, SO_KEEPALIVE).map(|v| v != 0)
    }

    pub fn set_keepalive_time(&self, idle_ms: u32, interval_ms: u32) -> Result<(), u32> {
        self.set_keepalive(true)?;
        let mut ka = TcpKeepAlive {
            onoff: 1,
            keepalivetime: idle_ms.max(1),
            keepaliveinterval: interval_ms.max(1),
        };
        let mut ret: u32 = 0;
        let s = self.sock.0;
        let p = (&mut ka as *mut TcpKeepAlive).cast();
        let l = size_of::<TcpKeepAlive>() as u32;
        let z = core::ptr::null_mut();
        check_rc(unsafe { WSAIoctl(s, SIO_KEEPALIVE_VALS, p, l, z, 0, &mut ret, z, z) })
    }

    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), u32> {
        set_fionbio_raw(self.sock.0, nonblocking)?;
        self.nonblocking.store(nonblocking, Ordering::Release);
        Ok(())
    }

    fn set_timeout(&self, opt: i32, slot: &AtomicU32, timeout_ms: Option<u32>) -> Result<(), u32> {
        let val = timeout_ms.unwrap_or(0);
        set_sockopt_raw(self.sock.0, SOL_SOCKET, opt, val as i32)?;
        slot.store(val, Ordering::Release);
        Ok(())
    }

    pub fn set_read_timeout(&self, timeout_ms: Option<u32>) -> Result<(), u32> {
        self.set_timeout(SO_RCVTIMEO, &self.read_timeout_ms, timeout_ms)
    }

    pub fn set_write_timeout(&self, timeout_ms: Option<u32>) -> Result<(), u32> {
        self.set_timeout(SO_SNDTIMEO, &self.write_timeout_ms, timeout_ms)
    }

    pub fn local_addr(&self) -> Result<SocketAddr, u32> {
        query_socket_addr(self.sock.0, getsockname)
    }

    pub fn peer_addr(&self) -> Result<SocketAddr, u32> {
        query_socket_addr(self.sock.0, getpeername)
    }

    pub fn take_error(&self) -> Result<Option<u32>, u32> {
        get_socket_error_raw(self.sock.0)
    }

    pub fn raw_handle(&self) -> usize {
        self.sock.0
    }
}

mod udp;
pub use udp::{local_ip_for, primary_local_ip, primary_local_ipv4, primary_local_ipv6};
