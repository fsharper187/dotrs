#[cfg(target_os = "windows")]
mod windows {
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::fmt;
    use core::mem::{MaybeUninit, size_of};
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use core::sync::atomic::{AtomicU8, Ordering};

    type RawSocketHandle = usize;

    const INVALID_SOCKET: RawSocketHandle = !0usize;
    const SOCKET_ERROR: i32 = -1;

    const AF_UNSPEC: i32 = 0;
    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 23;
    const SOCK_STREAM: i32 = 1;
    const IPPROTO_TCP: i32 = 6;

    const WSA_FLAG_OVERLAPPED: u32 = 0x01;
    const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;

    const FIONBIO: i32 = 0x8004_667Eu32 as i32;
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_SNDTIMEO: i32 = 0x1005;
    const SO_RCVTIMEO: i32 = 0x1006;
    const SO_ERROR: i32 = 0x1007;
    const TCP_NODELAY: i32 = 0x0001;
    const MSG_PEEK: i32 = 0x0002;

    const WSAEINVAL: u32 = 10022;
    const WSAEWOULDBLOCK: u32 = 10035;
    const WSAEINPROGRESS: u32 = 10036;
    const WSAETIMEDOUT: u32 = 10060;
    const WSAECONNREFUSED: u32 = 10061;
    const WSANO_DATA: u32 = 11004;

    #[repr(C)]
    #[allow(dead_code)]
    struct WSAData {
        wVersion: u16,
        wHighVersion: u16,
        #[cfg(target_pointer_width = "64")]
        iMaxSockets: u16,
        #[cfg(target_pointer_width = "64")]
        iMaxUdpDg: u16,
        #[cfg(target_pointer_width = "64")]
        lpVendorInfo: *mut u8,
        szDescription: [u8; 257],
        szSystemStatus: [u8; 129],
        #[cfg(not(target_pointer_width = "64"))]
        iMaxSockets: u16,
        #[cfg(not(target_pointer_width = "64"))]
        iMaxUdpDg: u16,
        #[cfg(not(target_pointer_width = "64"))]
        lpVendorInfo: *mut u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(dead_code)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(dead_code)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[repr(C, align(8))]
    struct SockAddrStorage {
        bytes: [u8; 128],
    }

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
    #[allow(dead_code)]
    struct FdSet1 {
        fd_count: u32,
        fd_array: [RawSocketHandle; 1],
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct TimeVal {
        tv_sec: i32,
        tv_usec: i32,
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAStartup(wVersionRequested: u16, lpWSAData: *mut WSAData) -> i32;
        fn WSAGetLastError() -> i32;
        fn GetAddrInfoW(
            pNodeName: *const u16,
            pServiceName: *const u16,
            pHints: *const AddrInfoW,
            ppResult: *mut *mut AddrInfoW,
        ) -> i32;
        fn FreeAddrInfoW(pAddrInfo: *mut AddrInfoW);
        fn WSASocketW(
            af: i32,
            kind: i32,
            protocol: i32,
            lpProtocolInfo: *mut c_void,
            g: u32,
            dwFlags: u32,
        ) -> RawSocketHandle;
        fn closesocket(s: RawSocketHandle) -> i32;
        fn ioctlsocket(s: RawSocketHandle, cmd: i32, argp: *mut u32) -> i32;
        fn setsockopt(
            s: RawSocketHandle,
            level: i32,
            optname: i32,
            optval: *const u8,
            optlen: i32,
        ) -> i32;
        fn getsockopt(
            s: RawSocketHandle,
            level: i32,
            optname: i32,
            optval: *mut u8,
            optlen: *mut i32,
        ) -> i32;
        fn bind(s: RawSocketHandle, name: *const c_void, namelen: i32) -> i32;
        fn listen(s: RawSocketHandle, backlog: i32) -> i32;
        fn accept(s: RawSocketHandle, addr: *mut c_void, addrlen: *mut i32) -> RawSocketHandle;
        fn connect(s: RawSocketHandle, name: *const c_void, namelen: i32) -> i32;
        fn recv(s: RawSocketHandle, buf: *mut u8, len: i32, flags: i32) -> i32;
        fn send(s: RawSocketHandle, buf: *const u8, len: i32, flags: i32) -> i32;
        fn shutdown(s: RawSocketHandle, how: i32) -> i32;
        fn getsockname(s: RawSocketHandle, name: *mut c_void, namelen: *mut i32) -> i32;
        fn getpeername(s: RawSocketHandle, name: *mut c_void, namelen: *mut i32) -> i32;
        fn select(
            nfds: i32,
            readfds: *mut FdSet1,
            writefds: *mut FdSet1,
            exceptfds: *mut FdSet1,
            timeout: *const TimeVal,
        ) -> i32;
    }

    static WSA_STATE: AtomicU8 = AtomicU8::new(0);

    /// Winsock2 (2.2) をプロセス内で一度だけスレッド安全に初期化します。
    pub fn ensure_initialized() -> Result<(), u32> {
        if WSA_STATE.load(Ordering::Acquire) == 2 {
            return Ok(());
        }
        loop {
            match WSA_STATE.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    let mut data = MaybeUninit::<WSAData>::zeroed();
                    let code = unsafe { WSAStartup(0x0202, data.as_mut_ptr()) };
                    if code != 0 {
                        WSA_STATE.store(0, Ordering::Release);
                        return Err(code as u32);
                    }
                    WSA_STATE.store(2, Ordering::Release);
                    return Ok(());
                }
                Err(2) => return Ok(()),
                Err(_) => crate::sleep_ms(1),
            }
        }
    }

    fn last_wsa_error() -> u32 {
        let code = unsafe { WSAGetLastError() };
        if code <= 0 { 1 } else { code as u32 }
    }

    fn addr_family(addr: &SocketAddr) -> i32 {
        match addr {
            SocketAddr::V4(_) => AF_INET,
            SocketAddr::V6(_) => AF_INET6,
        }
    }

    fn socket_addr_to_raw(addr: &SocketAddr) -> (SockAddrStorage, i32) {
        let mut storage = SockAddrStorage { bytes: [0u8; 128] };
        match addr {
            SocketAddr::V4(v4) => {
                let raw = SockAddrIn {
                    sin_family: AF_INET as u16,
                    sin_port: v4.port().to_be(),
                    sin_addr: v4.ip().octets(),
                    sin_zero: [0u8; 8],
                };
                let len = size_of::<SockAddrIn>();
                unsafe {
                    core::ptr::write(storage.bytes.as_mut_ptr() as *mut SockAddrIn, raw);
                }
                (storage, len as i32)
            }
            SocketAddr::V6(v6) => {
                let raw = SockAddrIn6 {
                    sin6_family: AF_INET6 as u16,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo().to_be(),
                    sin6_addr: v6.ip().octets(),
                    sin6_scope_id: v6.scope_id(),
                };
                let len = size_of::<SockAddrIn6>();
                unsafe {
                    core::ptr::write(storage.bytes.as_mut_ptr() as *mut SockAddrIn6, raw);
                }
                (storage, len as i32)
            }
        }
    }

    unsafe fn sockaddr_ptr_to_socket_addr(ptr: *const u8, len: usize) -> Result<SocketAddr, u32> {
        if ptr.is_null() || len < size_of::<u16>() {
            return Err(WSAEINVAL);
        }
        let family = unsafe { core::ptr::read_unaligned(ptr as *const u16) } as i32;
        match family {
            AF_INET if len >= size_of::<SockAddrIn>() => {
                let sa = unsafe { core::ptr::read_unaligned(ptr as *const SockAddrIn) };
                let ip = Ipv4Addr::from(sa.sin_addr);
                let port = u16::from_be(sa.sin_port);
                Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            AF_INET6 if len >= size_of::<SockAddrIn6>() => {
                let sa = unsafe { core::ptr::read_unaligned(ptr as *const SockAddrIn6) };
                let ip = Ipv6Addr::from(sa.sin6_addr);
                let port = u16::from_be(sa.sin6_port);
                let flowinfo = u32::from_be(sa.sin6_flowinfo);
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    flowinfo,
                    sa.sin6_scope_id,
                )))
            }
            _ => Err(WSAEINVAL),
        }
    }

    /// ホスト名を OS の DNS リゾルバ (GetAddrInfoW) で解決し、指定ポート付きの SocketAddr 一覧を返します。
    pub fn resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, u32> {
        ensure_initialized()?;
        if host.is_empty() || host.contains('\0') {
            return Err(WSAEINVAL);
        }

        let mut wide: Vec<u16> = host.encode_utf16().collect();
        wide.push(0);

        let hints = AddrInfoW {
            ai_flags: 0,
            ai_family: AF_UNSPEC,
            ai_socktype: SOCK_STREAM,
            ai_protocol: IPPROTO_TCP,
            ai_addrlen: 0,
            ai_canonname: core::ptr::null_mut(),
            ai_addr: core::ptr::null_mut(),
            ai_next: core::ptr::null_mut(),
        };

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
                && let Ok(mut addr) = unsafe {
                    sockaddr_ptr_to_socket_addr(info.ai_addr as *const u8, info.ai_addrlen)
                }
            {
                addr.set_port(port);
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            }
            current = info.ai_next;
        }

        unsafe {
            FreeAddrInfoW(result);
        }

        if addrs.is_empty() {
            return Err(WSANO_DATA);
        }
        Ok(addrs)
    }

    /// ソケット送受信方向のシャットダウン指定
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ShutdownMode {
        Read,
        Write,
        Both,
    }

    /// OS ソケットハンドルの RAII ラッパー（Drop 時に自動で closesocket されます）
    pub struct RawSocket {
        handle: RawSocketHandle,
    }

    unsafe impl Send for RawSocket {}
    unsafe impl Sync for RawSocket {}

    impl fmt::Debug for RawSocket {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("RawSocket")
                .field("handle", &self.handle)
                .finish()
        }
    }

    impl RawSocket {
        fn new_socket(family: i32) -> Result<Self, u32> {
            ensure_initialized()?;
            let handle = unsafe {
                WSASocketW(
                    family,
                    SOCK_STREAM,
                    IPPROTO_TCP,
                    core::ptr::null_mut(),
                    0,
                    WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
                )
            };
            if handle == INVALID_SOCKET {
                Err(last_wsa_error())
            } else {
                Ok(Self { handle })
            }
        }

        pub fn bind_listener(addr: &SocketAddr, backlog: i32) -> Result<Self, u32> {
            let sock = Self::new_socket(addr_family(addr))?;
            let (raw, raw_len) = socket_addr_to_raw(addr);
            let bind_rc =
                unsafe { bind(sock.handle, raw.bytes.as_ptr() as *const c_void, raw_len) };
            if bind_rc == SOCKET_ERROR {
                return Err(last_wsa_error());
            }
            let listen_rc = unsafe { listen(sock.handle, backlog) };
            if listen_rc == SOCKET_ERROR {
                return Err(last_wsa_error());
            }
            Ok(sock)
        }

        pub fn accept(&self) -> Result<(Self, SocketAddr), u32> {
            let mut storage = SockAddrStorage { bytes: [0u8; 128] };
            let mut addr_len = size_of::<SockAddrStorage>() as i32;
            let client_handle = unsafe {
                accept(
                    self.handle,
                    storage.bytes.as_mut_ptr() as *mut c_void,
                    &mut addr_len,
                )
            };
            if client_handle == INVALID_SOCKET {
                return Err(last_wsa_error());
            }
            let client = Self {
                handle: client_handle,
            };
            let peer = unsafe {
                sockaddr_ptr_to_socket_addr(storage.bytes.as_ptr(), addr_len.max(0) as usize)
            }?;
            Ok((client, peer))
        }

        pub fn connect(addr: &SocketAddr) -> Result<Self, u32> {
            let sock = Self::new_socket(addr_family(addr))?;
            let (raw, raw_len) = socket_addr_to_raw(addr);
            let rc = unsafe { connect(sock.handle, raw.bytes.as_ptr() as *const c_void, raw_len) };
            if rc == SOCKET_ERROR {
                Err(last_wsa_error())
            } else {
                Ok(sock)
            }
        }

        pub fn connect_timeout(addr: &SocketAddr, timeout_ms: u64) -> Result<Self, u32> {
            let sock = Self::new_socket(addr_family(addr))?;
            sock.set_nonblocking(true)?;

            let (raw, raw_len) = socket_addr_to_raw(addr);
            let rc = unsafe { connect(sock.handle, raw.bytes.as_ptr() as *const c_void, raw_len) };
            if rc == 0 {
                sock.set_nonblocking(false)?;
                return Ok(sock);
            }

            let err = last_wsa_error();
            if err != WSAEWOULDBLOCK && err != WSAEINPROGRESS {
                return Err(err);
            }

            let mut write_set = FdSet1 {
                fd_count: 1,
                fd_array: [sock.handle],
            };
            let mut except_set = FdSet1 {
                fd_count: 1,
                fd_array: [sock.handle],
            };
            let tv = TimeVal {
                tv_sec: (timeout_ms / 1000).min(i32::MAX as u64) as i32,
                tv_usec: ((timeout_ms % 1000) * 1000) as i32,
            };

            let sel = unsafe {
                select(
                    0,
                    core::ptr::null_mut(),
                    &mut write_set,
                    &mut except_set,
                    &tv,
                )
            };
            if sel == 0 {
                return Err(WSAETIMEDOUT);
            }
            if sel == SOCKET_ERROR {
                return Err(last_wsa_error());
            }

            if let Some(so_err) = sock.take_error()? {
                return Err(so_err);
            }
            if except_set.fd_count > 0 && write_set.fd_count == 0 {
                return Err(WSAECONNREFUSED);
            }

            sock.set_nonblocking(false)?;
            Ok(sock)
        }

        pub fn read(&self, buf: &mut [u8]) -> Result<usize, u32> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = buf.len().min(i32::MAX as usize) as i32;
            let n = unsafe { recv(self.handle, buf.as_mut_ptr(), len, 0) };
            if n == SOCKET_ERROR {
                Err(last_wsa_error())
            } else {
                Ok(n as usize)
            }
        }

        pub fn peek(&self, buf: &mut [u8]) -> Result<usize, u32> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = buf.len().min(i32::MAX as usize) as i32;
            let n = unsafe { recv(self.handle, buf.as_mut_ptr(), len, MSG_PEEK) };
            if n == SOCKET_ERROR {
                Err(last_wsa_error())
            } else {
                Ok(n as usize)
            }
        }

        pub fn write(&self, buf: &[u8]) -> Result<usize, u32> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = buf.len().min(i32::MAX as usize) as i32;
            let n = unsafe { send(self.handle, buf.as_ptr(), len, 0) };
            if n == SOCKET_ERROR {
                Err(last_wsa_error())
            } else {
                Ok(n as usize)
            }
        }

        pub fn shutdown(&self, mode: ShutdownMode) -> Result<(), u32> {
            let how = match mode {
                ShutdownMode::Read => 0,
                ShutdownMode::Write => 1,
                ShutdownMode::Both => 2,
            };
            let rc = unsafe { shutdown(self.handle, how) };
            if rc == SOCKET_ERROR {
                Err(last_wsa_error())
            } else {
                Ok(())
            }
        }

        pub fn set_nodelay(&self, nodelay: bool) -> Result<(), u32> {
            let val: i32 = i32::from(nodelay);
            let rc = unsafe {
                setsockopt(
                    self.handle,
                    IPPROTO_TCP,
                    TCP_NODELAY,
                    &val as *const i32 as *const u8,
                    size_of::<i32>() as i32,
                )
            };
            if rc == SOCKET_ERROR {
                Err(last_wsa_error())
            } else {
                Ok(())
            }
        }

        pub fn nodelay(&self) -> Result<bool, u32> {
            let mut val: i32 = 0;
            let mut len = size_of::<i32>() as i32;
            let rc = unsafe {
                getsockopt(
                    self.handle,
                    IPPROTO_TCP,
                    TCP_NODELAY,
                    &mut val as *mut i32 as *mut u8,
                    &mut len,
                )
            };
            if rc == SOCKET_ERROR {
                Err(last_wsa_error())
            } else {
                Ok(val != 0)
            }
        }

        pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), u32> {
            let mut mode: u32 = u32::from(nonblocking);
            let rc = unsafe { ioctlsocket(self.handle, FIONBIO, &mut mode) };
            if rc == SOCKET_ERROR {
                Err(last_wsa_error())
            } else {
                Ok(())
            }
        }

        fn set_timeout_opt(&self, optname: i32, timeout_ms: Option<u32>) -> Result<(), u32> {
            let val: u32 = timeout_ms.unwrap_or(0);
            let rc = unsafe {
                setsockopt(
                    self.handle,
                    SOL_SOCKET,
                    optname,
                    &val as *const u32 as *const u8,
                    size_of::<u32>() as i32,
                )
            };
            if rc == SOCKET_ERROR {
                Err(last_wsa_error())
            } else {
                Ok(())
            }
        }

        pub fn set_read_timeout(&self, timeout_ms: Option<u32>) -> Result<(), u32> {
            self.set_timeout_opt(SO_RCVTIMEO, timeout_ms)
        }

        pub fn set_write_timeout(&self, timeout_ms: Option<u32>) -> Result<(), u32> {
            self.set_timeout_opt(SO_SNDTIMEO, timeout_ms)
        }

        pub fn local_addr(&self) -> Result<SocketAddr, u32> {
            let mut storage = SockAddrStorage { bytes: [0u8; 128] };
            let mut len = size_of::<SockAddrStorage>() as i32;
            let rc = unsafe {
                getsockname(
                    self.handle,
                    storage.bytes.as_mut_ptr() as *mut c_void,
                    &mut len,
                )
            };
            if rc == SOCKET_ERROR {
                return Err(last_wsa_error());
            }
            unsafe { sockaddr_ptr_to_socket_addr(storage.bytes.as_ptr(), len.max(0) as usize) }
        }

        pub fn peer_addr(&self) -> Result<SocketAddr, u32> {
            let mut storage = SockAddrStorage { bytes: [0u8; 128] };
            let mut len = size_of::<SockAddrStorage>() as i32;
            let rc = unsafe {
                getpeername(
                    self.handle,
                    storage.bytes.as_mut_ptr() as *mut c_void,
                    &mut len,
                )
            };
            if rc == SOCKET_ERROR {
                return Err(last_wsa_error());
            }
            unsafe { sockaddr_ptr_to_socket_addr(storage.bytes.as_ptr(), len.max(0) as usize) }
        }

        pub fn take_error(&self) -> Result<Option<u32>, u32> {
            let mut err: i32 = 0;
            let mut len = size_of::<i32>() as i32;
            let rc = unsafe {
                getsockopt(
                    self.handle,
                    SOL_SOCKET,
                    SO_ERROR,
                    &mut err as *mut i32 as *mut u8,
                    &mut len,
                )
            };
            if rc == SOCKET_ERROR {
                return Err(last_wsa_error());
            }
            if err == 0 {
                Ok(None)
            } else {
                Ok(Some(err as u32))
            }
        }

        pub fn raw_handle(&self) -> usize {
            self.handle
        }
    }

    impl Drop for RawSocket {
        fn drop(&mut self) {
            if self.handle != INVALID_SOCKET {
                unsafe {
                    closesocket(self.handle);
                }
                self.handle = INVALID_SOCKET;
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub use windows::{RawSocket, ShutdownMode, ensure_initialized, resolve_host};
