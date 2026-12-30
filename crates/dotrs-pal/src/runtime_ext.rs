use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt;
use core::net::{IpAddr, SocketAddr};

/// ベアメタル／UEFI ランタイム操作のエラー分類
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuntimeErrorKind {
    UnsupportedPlatform,
    AlreadyInitialized,
    NotInitialized,
    InvalidInput,
    NotFound,
    PermissionDenied,
    AlreadyExists,
    WouldBlock,
    TimedOut,
    ConnectionRefused,
    ConnectionReset,
    AddrInUse,
    IoError,
}

/// ベアメタル／UEFI ランタイム操作のエラー型
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeError {
    kind: RuntimeErrorKind,
}

impl RuntimeError {
    /// 指定されたエラー分類から `RuntimeError` を生成します。
    pub const fn new(kind: RuntimeErrorKind) -> Self {
        Self { kind }
    }

    /// エラー分類を取得します。
    pub const fn kind(&self) -> RuntimeErrorKind {
        self.kind
    }

    /// エラー分類に対応する固定メッセージを返します。
    pub const fn message(&self) -> &'static str {
        match self.kind {
            RuntimeErrorKind::UnsupportedPlatform => "operation is not supported on this platform",
            RuntimeErrorKind::AlreadyInitialized => {
                "bare-metal runtime resource is already initialized"
            }
            RuntimeErrorKind::NotInitialized => "bare-metal runtime heap is not initialized",
            RuntimeErrorKind::InvalidInput => "invalid runtime configuration or argument",
            RuntimeErrorKind::NotFound => "entity not found",
            RuntimeErrorKind::PermissionDenied => "permission denied",
            RuntimeErrorKind::AlreadyExists => "entity already exists",
            RuntimeErrorKind::WouldBlock => "operation would block",
            RuntimeErrorKind::TimedOut => "operation timed out",
            RuntimeErrorKind::ConnectionRefused => "connection refused",
            RuntimeErrorKind::ConnectionReset => "connection reset",
            RuntimeErrorKind::AddrInUse => "address already in use",
            RuntimeErrorKind::IoError => "input/output error",
        }
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

/// UEFI エントリ（`efi_main`）から渡された `ImageHandle` と `SystemTable` のアドレス保持構造体。
/// `usize` で保持するため Safe なまま `Copy + Send + Sync` を満たします。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UefiContext {
    image_handle: usize,
    system_table: usize,
}

impl UefiContext {
    /// 生アドレス値から `UefiContext` を生成します。
    pub const fn from_raw_addrs(image_handle: usize, system_table: usize) -> Self {
        Self {
            image_handle,
            system_table,
        }
    }

    /// `ImageHandle` のアドレス値を返します。
    pub const fn image_handle_addr(&self) -> usize {
        self.image_handle
    }

    /// `SystemTable` のアドレス値を返します。
    pub const fn system_table_addr(&self) -> usize {
        self.system_table
    }

    /// `ImageHandle` を生ポインタとして返します。
    pub fn image_handle_ptr(&self) -> *mut c_void {
        self.image_handle as *mut c_void
    }

    /// `SystemTable` を生ポインタとして返します。
    pub fn system_table_ptr(&self) -> *mut c_void {
        self.system_table as *mut c_void
    }
}

/// ベアメタル／独自 OS 向けランタイム構成（ヒープおよび低水準フック群）
pub struct BareMetalConfig {
    heap: Option<&'static mut [u8]>,
    console_write: Option<fn(&[u8]) -> Result<(), RuntimeError>>,
    console_error_write: Option<fn(&[u8]) -> Result<(), RuntimeError>>,
    console_read: Option<fn(&mut [u8]) -> Result<usize, RuntimeError>>,
    monotonic_micros: Option<fn() -> u64>,
    utc_unix_nanos: Option<fn() -> Option<i128>>,
    sleep_micros: Option<fn(u64)>,
    fill_random: Option<fn(&mut [u8]) -> Result<(), RuntimeError>>,
    exit_handler: Option<fn(i32) -> !>,
}

impl BareMetalConfig {
    /// すべての項目が未設定の空構成を生成します。
    pub const fn new() -> Self {
        Self {
            heap: None,
            console_write: None,
            console_error_write: None,
            console_read: None,
            monotonic_micros: None,
            utc_unix_nanos: None,
            sleep_micros: None,
            fill_random: None,
            exit_handler: None,
        }
    }

    /// ベアメタルモード用フリーリストアロケータの静的ヒープ領域を指定します。
    pub fn with_heap(mut self, region: &'static mut [u8]) -> Self {
        self.heap = Some(region);
        self
    }

    /// 標準出力書き込みフックを指定します。
    pub fn with_console_write(mut self, f: fn(&[u8]) -> Result<(), RuntimeError>) -> Self {
        self.console_write = Some(f);
        self
    }

    /// 標準エラー出力書き込みフックを指定します。
    pub fn with_console_error_write(mut self, f: fn(&[u8]) -> Result<(), RuntimeError>) -> Self {
        self.console_error_write = Some(f);
        self
    }

    /// 標準入力読み取りフックを指定します。
    pub fn with_console_read(mut self, f: fn(&mut [u8]) -> Result<usize, RuntimeError>) -> Self {
        self.console_read = Some(f);
        self
    }

    /// 単調増加クロック（マイクロ秒）取得フックを指定します。
    pub fn with_monotonic_micros(mut self, f: fn() -> u64) -> Self {
        self.monotonic_micros = Some(f);
        self
    }

    /// UTC Unix エポック経過ナノ秒取得フックを指定します。
    pub fn with_utc_unix_nanos(mut self, f: fn() -> Option<i128>) -> Self {
        self.utc_unix_nanos = Some(f);
        self
    }

    /// マイクロ秒スリープフックを指定します。
    pub fn with_sleep_micros(mut self, f: fn(u64)) -> Self {
        self.sleep_micros = Some(f);
        self
    }

    /// 暗号論的乱数バイト充填フックを指定します。
    pub fn with_fill_random(mut self, f: fn(&mut [u8]) -> Result<(), RuntimeError>) -> Self {
        self.fill_random = Some(f);
        self
    }

    /// プロセス／システム終了ハンドラフックを指定します。
    pub fn with_exit_handler(mut self, f: fn(i32) -> !) -> Self {
        self.exit_handler = Some(f);
        self
    }

    #[cfg(any(target_os = "uefi", target_os = "none"))]
    pub(crate) fn into_parts(self) -> BareMetalConfigParts {
        BareMetalConfigParts {
            heap: self.heap,
            console_write: self.console_write,
            console_error_write: self.console_error_write,
            console_read: self.console_read,
            monotonic_micros: self.monotonic_micros,
            utc_unix_nanos: self.utc_unix_nanos,
            sleep_micros: self.sleep_micros,
            fill_random: self.fill_random,
            exit_handler: self.exit_handler,
        }
    }
}

#[cfg(any(target_os = "uefi", target_os = "none"))]
pub(crate) struct BareMetalConfigParts {
    pub(crate) heap: Option<&'static mut [u8]>,
    pub(crate) console_write: Option<fn(&[u8]) -> Result<(), RuntimeError>>,
    pub(crate) console_error_write: Option<fn(&[u8]) -> Result<(), RuntimeError>>,
    pub(crate) console_read: Option<fn(&mut [u8]) -> Result<usize, RuntimeError>>,
    pub(crate) monotonic_micros: Option<fn() -> u64>,
    pub(crate) utc_unix_nanos: Option<fn() -> Option<i128>>,
    pub(crate) sleep_micros: Option<fn(u64)>,
    pub(crate) fill_random: Option<fn(&mut [u8]) -> Result<(), RuntimeError>>,
    pub(crate) exit_handler: Option<fn(i32) -> !>,
}

impl Default for BareMetalConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for BareMetalConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BareMetalConfig")
            .field("heap_len", &self.heap.as_deref().map(<[u8]>::len))
            .field("console_write", &self.console_write.is_some())
            .field("console_error_write", &self.console_error_write.is_some())
            .field("console_read", &self.console_read.is_some())
            .field("monotonic_micros", &self.monotonic_micros.is_some())
            .field("utc_unix_nanos", &self.utc_unix_nanos.is_some())
            .field("sleep_micros", &self.sleep_micros.is_some())
            .field("fill_random", &self.fill_random.is_some())
            .field("exit_handler", &self.exit_handler.is_some())
            .finish()
    }
}

/// ベアメタル／独自 OS 向けファイルシステムドライバのファイル属性情報
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BareMetalFileStat {
    len: u64,
    is_dir: bool,
    readonly: bool,
    modified_unix_nanos: Option<i128>,
}

impl BareMetalFileStat {
    pub const OPEN_READ: u32 = 0x01;
    pub const OPEN_WRITE: u32 = 0x02;
    pub const OPEN_CREATE: u32 = 0x04;
    pub const OPEN_CREATE_NEW: u32 = 0x08;
    pub const OPEN_TRUNCATE: u32 = 0x10;
    pub const OPEN_APPEND: u32 = 0x20;

    pub const SEEK_START: u8 = 0;
    pub const SEEK_CURRENT: u8 = 1;
    pub const SEEK_END: u8 = 2;

    /// 通常ファイルの属性情報を生成します。
    pub const fn file(len: u64) -> Self {
        Self {
            len,
            is_dir: false,
            readonly: false,
            modified_unix_nanos: None,
        }
    }

    /// ディレクトリの属性情報を生成します。
    pub const fn directory() -> Self {
        Self {
            len: 0,
            is_dir: true,
            readonly: false,
            modified_unix_nanos: None,
        }
    }

    /// 読み取り専用属性を設定します。
    pub const fn with_readonly(mut self, readonly: bool) -> Self {
        self.readonly = readonly;
        self
    }

    /// 最終更新日時（Unix エポックナノ秒）を設定します。
    pub const fn with_modified_unix_nanos(mut self, nanos: i128) -> Self {
        self.modified_unix_nanos = Some(nanos);
        self
    }

    /// ファイルサイズ（バイト）を返します。
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// サイズが 0 バイトであるかを返します。
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// 通常ファイルであるかを返します。
    pub const fn is_file(&self) -> bool {
        !self.is_dir
    }

    /// ディレクトリであるかを返します。
    pub const fn is_dir(&self) -> bool {
        self.is_dir
    }

    /// 読み取り専用であるかを返します。
    pub const fn is_readonly(&self) -> bool {
        self.readonly
    }

    /// 最終更新日時（Unix エポックナノ秒）を返します。
    pub const fn modified_unix_nanos(&self) -> Option<i128> {
        self.modified_unix_nanos
    }
}

/// ベアメタル／独自 OS 向けファイルシステムドライバ（オブジェクト安全）
pub trait BareMetalFsDriver: Send + Sync {
    fn open(&self, _path: &str, _flags: u32) -> Result<u64, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn read(&self, _handle: u64, _buf: &mut [u8]) -> Result<usize, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn write(&self, _handle: u64, _buf: &[u8]) -> Result<usize, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn seek(&self, _handle: u64, _offset: i64, _whence: u8) -> Result<u64, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn flush(&self, _handle: u64) -> Result<(), RuntimeError> {
        Ok(())
    }
    fn file_stat(&self, _handle: u64) -> Result<BareMetalFileStat, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn set_len(&self, _handle: u64, _size: u64) -> Result<(), RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn close(&self, _handle: u64) -> Result<(), RuntimeError> {
        Ok(())
    }
    fn stat(&self, _path: &str) -> Result<BareMetalFileStat, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn read_dir(&self, _path: &str) -> Result<Vec<(String, BareMetalFileStat)>, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn create_dir(&self, _path: &str) -> Result<(), RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn remove_file(&self, _path: &str) -> Result<(), RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn remove_dir(&self, _path: &str) -> Result<(), RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn rename(&self, _from: &str, _to: &str) -> Result<(), RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
}

/// ベアメタル／独自 OS 向け TCP・UDP・DNS ネットワークドライバ（オブジェクト安全）
pub trait BareMetalNetDriver: Send + Sync {
    // --- TCP Stream ---
    fn tcp_connect(
        &self,
        _addr: SocketAddr,
        _timeout_ms: Option<u64>,
    ) -> Result<u64, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn tcp_read(&self, _handle: u64, _buf: &mut [u8]) -> Result<usize, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn tcp_write(&self, _handle: u64, _buf: &[u8]) -> Result<usize, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn tcp_flush(&self, _handle: u64) -> Result<(), RuntimeError> {
        Ok(())
    }
    fn tcp_shutdown(&self, _handle: u64, _read: bool, _write: bool) -> Result<(), RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn tcp_set_nodelay(&self, _handle: u64, _nodelay: bool) -> Result<(), RuntimeError> {
        Ok(())
    }
    fn tcp_set_nonblocking(&self, _handle: u64, _nonblocking: bool) -> Result<(), RuntimeError> {
        Ok(())
    }
    fn tcp_set_timeouts(
        &self,
        _handle: u64,
        _read_ms: Option<u64>,
        _write_ms: Option<u64>,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }
    fn tcp_peer_addr(&self, _handle: u64) -> Result<SocketAddr, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn tcp_local_addr(&self, _handle: u64) -> Result<SocketAddr, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn tcp_close(&self, _handle: u64) -> Result<(), RuntimeError> {
        Ok(())
    }

    // --- TCP Listener ---
    fn tcp_bind(&self, _addr: SocketAddr) -> Result<u64, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn tcp_accept(&self, _listener: u64) -> Result<(u64, SocketAddr), RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn tcp_listener_set_nonblocking(
        &self,
        _listener: u64,
        _nonblocking: bool,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }
    fn tcp_listener_local_addr(&self, _listener: u64) -> Result<SocketAddr, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn tcp_listener_close(&self, _listener: u64) -> Result<(), RuntimeError> {
        Ok(())
    }

    // --- UDP Socket ---
    fn udp_bind(&self, _addr: SocketAddr) -> Result<u64, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn udp_send_to(
        &self,
        _handle: u64,
        _buf: &[u8],
        _target: SocketAddr,
    ) -> Result<usize, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn udp_recv_from(
        &self,
        _handle: u64,
        _buf: &mut [u8],
    ) -> Result<(usize, SocketAddr), RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn udp_connect(&self, _handle: u64, _addr: SocketAddr) -> Result<(), RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn udp_send(&self, _handle: u64, _buf: &[u8]) -> Result<usize, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn udp_recv(&self, _handle: u64, _buf: &mut [u8]) -> Result<usize, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn udp_set_broadcast(&self, _handle: u64, _on: bool) -> Result<(), RuntimeError> {
        Ok(())
    }
    fn udp_set_nonblocking(&self, _handle: u64, _nonblocking: bool) -> Result<(), RuntimeError> {
        Ok(())
    }
    fn udp_set_timeouts(
        &self,
        _handle: u64,
        _read_ms: Option<u64>,
        _write_ms: Option<u64>,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }
    fn udp_local_addr(&self, _handle: u64) -> Result<SocketAddr, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn udp_close(&self, _handle: u64) -> Result<(), RuntimeError> {
        Ok(())
    }

    // --- DNS & Local IP ---
    fn resolve_host(&self, _host: &str, _out: &mut [IpAddr]) -> Result<usize, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
    fn local_ip_for(&self, _remote: SocketAddr) -> Result<IpAddr, RuntimeError> {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
}

/// UEFI Boot Services 有効時のみ `Some(UefiContext)` を返します。
/// Windows / Linux / none、および `try_enter_bare_metal_mode()` 遷移後は `None` を返します。
pub fn uefi_context() -> Option<UefiContext> {
    #[cfg(target_os = "uefi")]
    {
        crate::sys::uefi::uefi_context()
    }
    #[cfg(not(target_os = "uefi"))]
    {
        None
    }
}

/// ベアメタル用ヒープおよび低水準 I/O・時刻・乱数・終了フックを登録します。
pub fn try_init_bare_metal(config: BareMetalConfig) -> Result<(), RuntimeError> {
    #[cfg(any(target_os = "uefi", target_os = "none"))]
    {
        crate::baremetal_common::vtable::try_init_bare_metal(config)
    }
    #[cfg(not(any(target_os = "uefi", target_os = "none")))]
    {
        let _ = config;
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
}

/// UEFI Boot Services モードからベアメタルモードへ一方向アトミック遷移させます。
pub fn try_enter_bare_metal_mode() -> Result<(), RuntimeError> {
    #[cfg(target_os = "uefi")]
    {
        crate::sys::uefi::try_enter_bare_metal_mode()
    }
    #[cfg(target_os = "none")]
    {
        crate::sys::none::try_enter_bare_metal_mode()
    }
    #[cfg(not(any(target_os = "uefi", target_os = "none")))]
    {
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
}

/// ベアメタルファイルシステムドライバをアトミック登録します。
pub fn try_register_fs_driver(driver: &'static dyn BareMetalFsDriver) -> Result<(), RuntimeError> {
    #[cfg(any(target_os = "uefi", target_os = "none"))]
    {
        crate::baremetal_common::vtable::try_register_fs_driver(driver)
    }
    #[cfg(not(any(target_os = "uefi", target_os = "none")))]
    {
        let _ = driver;
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
}

/// ベアメタルネットワークドライバをアトミック登録します。
pub fn try_register_net_driver(
    driver: &'static dyn BareMetalNetDriver,
) -> Result<(), RuntimeError> {
    #[cfg(any(target_os = "uefi", target_os = "none"))]
    {
        crate::baremetal_common::vtable::try_register_net_driver(driver)
    }
    #[cfg(not(any(target_os = "uefi", target_os = "none")))]
    {
        let _ = driver;
        Err(RuntimeError::new(RuntimeErrorKind::UnsupportedPlatform))
    }
}
