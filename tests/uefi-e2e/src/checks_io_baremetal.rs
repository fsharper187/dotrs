use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use dotrs::System::Collections::{Dictionary, List};
use dotrs::System::Console;
use dotrs::System::Diagnostics::{Process, ProcessStartInfo};
use dotrs::System::IO::{
    Cursor, Directory, File, FileSystemWatcher, FileSystemWatcherOptions, Read,
};
use dotrs::System::Net::Dns;
use dotrs::System::Net::Security::TlsStream;
use dotrs::System::Net::Sockets::{TcpStream, UdpSocket};
use dotrs::System::Threading;
use dotrs::runtime::{
    BareMetalConfig, BareMetalFileStat, BareMetalFsDriver, BareMetalNetDriver, RuntimeError,
    RuntimeErrorKind, try_enter_bare_metal_mode, try_init_bare_metal, try_register_fs_driver,
    try_register_net_driver, uefi_context,
};

use crate::Stats;

const UDP_HANDLE: u64 = 11;
const UDP_BUF_CAP: usize = 32;
const UDP_PEER_PORT: u16 = 9001;

static UDP_BOUND: AtomicBool = AtomicBool::new(false);
static UDP_CLOSED: AtomicBool = AtomicBool::new(false);
static UDP_SENT_LEN: AtomicUsize = AtomicUsize::new(0);
static UDP_SENT_DATA: [AtomicU8; UDP_BUF_CAP] = [const { AtomicU8::new(0) }; UDP_BUF_CAP];

struct MockLoopbackNet;

impl BareMetalNetDriver for MockLoopbackNet {
    fn tcp_connect(
        &self,
        _addr: SocketAddr,
        _timeout_ms: Option<u64>,
    ) -> Result<u64, RuntimeError> {
        Ok(7)
    }

    fn tcp_write(&self, handle: u64, buf: &[u8]) -> Result<usize, RuntimeError> {
        if handle == 7 {
            Ok(buf.len())
        } else {
            Err(RuntimeError::new(RuntimeErrorKind::InvalidInput))
        }
    }

    fn tcp_read(&self, handle: u64, buf: &mut [u8]) -> Result<usize, RuntimeError> {
        if handle != 7 {
            return Err(RuntimeError::new(RuntimeErrorKind::InvalidInput));
        }
        let reply = b"MOCK-TCP-OK";
        let n = buf.len().min(reply.len());
        for (dst, &src) in buf.iter_mut().zip(reply.iter()).take(n) {
            *dst = src;
        }
        Ok(n)
    }

    fn udp_bind(&self, _addr: SocketAddr) -> Result<u64, RuntimeError> {
        UDP_BOUND.store(true, Ordering::Release);
        UDP_CLOSED.store(false, Ordering::Release);
        UDP_SENT_LEN.store(0, Ordering::Release);
        Ok(UDP_HANDLE)
    }

    fn udp_send_to(
        &self,
        handle: u64,
        buf: &[u8],
        _target: SocketAddr,
    ) -> Result<usize, RuntimeError> {
        if handle != UDP_HANDLE || !UDP_BOUND.load(Ordering::Acquire) || buf.len() > UDP_BUF_CAP {
            return Err(RuntimeError::new(RuntimeErrorKind::InvalidInput));
        }
        for (dst, &src) in UDP_SENT_DATA.iter().zip(buf.iter()).take(buf.len()) {
            dst.store(src, Ordering::Release);
        }
        UDP_SENT_LEN.store(buf.len(), Ordering::Release);
        Ok(buf.len())
    }

    fn udp_recv_from(
        &self,
        handle: u64,
        buf: &mut [u8],
    ) -> Result<(usize, SocketAddr), RuntimeError> {
        if handle != UDP_HANDLE || !UDP_BOUND.load(Ordering::Acquire) {
            return Err(RuntimeError::new(RuntimeErrorKind::InvalidInput));
        }
        let saved_len = UDP_SENT_LEN.load(Ordering::Acquire).min(UDP_BUF_CAP);
        let n = saved_len.min(buf.len());
        for (dst, src) in buf.iter_mut().zip(UDP_SENT_DATA.iter()).take(n) {
            *dst = src.load(Ordering::Acquire);
        }
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42)), UDP_PEER_PORT);
        Ok((n, peer))
    }

    fn udp_close(&self, handle: u64) -> Result<(), RuntimeError> {
        if handle != UDP_HANDLE {
            return Err(RuntimeError::new(RuntimeErrorKind::InvalidInput));
        }
        UDP_BOUND.store(false, Ordering::Release);
        UDP_CLOSED.store(true, Ordering::Release);
        Ok(())
    }

    fn resolve_host(&self, host: &str, out: &mut [IpAddr]) -> Result<usize, RuntimeError> {
        if host == "uefi.local"
            && let Some(slot) = out.first_mut()
        {
            *slot = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42));
            return Ok(1);
        }
        Err(RuntimeError::new(RuntimeErrorKind::NotFound))
    }
}

struct MockBareMetalFs;

impl BareMetalFsDriver for MockBareMetalFs {
    fn stat(&self, path: &str) -> Result<BareMetalFileStat, RuntimeError> {
        if path == "/mock/hello.txt" {
            Ok(BareMetalFileStat::file(12).with_readonly(true))
        } else {
            Err(RuntimeError::new(RuntimeErrorKind::NotFound))
        }
    }
}

static MOCK_NET: MockLoopbackNet = MockLoopbackNet;
static MOCK_FS: MockBareMetalFs = MockBareMetalFs;
static CONSOLE_HOOK_BYTES: AtomicUsize = AtomicUsize::new(0);
static MONO_TICKS: AtomicU64 = AtomicU64::new(1_000_000);

fn bm_console_write(bytes: &[u8]) -> Result<(), RuntimeError> {
    CONSOLE_HOOK_BYTES.fetch_add(bytes.len(), Ordering::Relaxed);
    Ok(())
}

fn bm_monotonic_micros() -> u64 {
    MONO_TICKS.fetch_add(1_000, Ordering::Relaxed)
}

pub fn run_pre_bare_metal(stats: &mut Stats) {
    // 1. UEFI SimpleFileSystem 経由の FAT16 イメージ読込・存在確認・ディレクトリ列挙
    let exists_ok = File::exists("/DOTRS/HELLO.TXT") && !File::exists("/DOTRS/NO_SUCH.TXT");
    let text_ok =
        File::read_all_text("/DOTRS/HELLO.TXT").ok().as_deref() == Some("DOTRS-UEFI-FAT16-OK");
    let sub_ok = File::read_all_text("/DOTRS/SUB/DATA.TXT").ok().as_deref()
        == Some("SUBDIR-FILE-CONTENT-12345");
    let dir_ok = match Directory::read_dir("/DOTRS") {
        Ok(entries) => {
            entries
                .iter()
                .any(|e| e.file_name().eq_ignore_ascii_case("HELLO.TXT"))
                && entries
                    .iter()
                    .any(|e| e.file_name().eq_ignore_ascii_case("SUB"))
        }
        Err(_) => false,
    };
    stats.record(
        exists_ok && text_ok && sub_ok && dir_ok,
        "UEFI SimpleFileSystem (exists / read / read_dir)",
    );

    // 2. 未サポート操作の Panic-Free Err 縮退
    let write_err = File::write_all_text("/DOTRS/NEW.TXT", "x").is_err();
    let thread_none = Threading::spawn_thread(|| {}).is_none();
    stats.record(
        write_err && thread_none,
        "Unsupported ops (UEFI FS write Err / spawn_thread None)",
    );

    let watcher_err = FileSystemWatcher::create("/DOTRS", FileSystemWatcherOptions::new()).is_err();
    let process_err = Process::start(&ProcessStartInfo::new("noop")).is_err();
    let tls_err = TlsStream::connect(Cursor::new(Vec::<u8>::new()), "uefi.local").is_err();
    stats.record(
        watcher_err && process_err && tls_err,
        "Unsupported ops (FileSystemWatcher / Process / TlsStream Err)",
    );

    // 3. カスタム BareMetalNetDriver モック登録・TCP/UDP/DNS ディスパッチ
    let net_reg = try_register_net_driver(&MOCK_NET).is_ok();
    let dns_ok = match Dns::get_host_addresses("uefi.local") {
        Ok(ips) => ips.first() == Some(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42))),
        Err(_) => false,
    };
    let tcp_ok = match TcpStream::connect("10.0.0.42:8080") {
        Ok(mut stream) => {
            let mut buf = [0u8; 32];
            match stream.read(&mut buf) {
                Ok(n) => buf.get(..n) == Some(b"MOCK-TCP-OK".as_slice()),
                Err(_) => false,
            }
        }
        Err(_) => false,
    };
    stats.record(
        net_reg && dns_ok && tcp_ok,
        "BareMetalNetDriver mock (DNS / TcpStream dispatch)",
    );

    let udp_payload = b"MOCK-UDP-LOOPBACK";
    let udp_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42)), UDP_PEER_PORT);
    let udp_ok = match UdpSocket::bind("0.0.0.0:0") {
        Ok(sock) => {
            let bound = UDP_BOUND.load(Ordering::Acquire);
            let sent_ok = sock.send_to(udp_payload, udp_target).ok() == Some(udp_payload.len());
            let mut recv_buf = [0u8; UDP_BUF_CAP];
            let recv_ok = match sock.recv_from(&mut recv_buf) {
                Ok((n, peer)) => {
                    peer == udp_target && recv_buf.get(..n) == Some(udp_payload.as_slice())
                }
                Err(_) => false,
            };
            drop(sock);
            let closed = UDP_CLOSED.load(Ordering::Acquire) && !UDP_BOUND.load(Ordering::Acquire);
            bound && sent_ok && recv_ok && closed
        }
        Err(_) => false,
    };
    stats.record(
        udp_ok,
        "BareMetalNetDriver mock (UdpSocket bind / send_to / recv_from / close)",
    );
}

/// 最終段：`ExitBootServices` 離脱遷移シミュレーション（遷移後は ConOut 不可のため bool を返却）。
pub fn run_bare_metal_transition() -> bool {
    // 遷移前に Boot Services ヒープ上でオブジェクトを確保しておく
    let mut pre_dict: Dictionary<String, i32> = Dictionary::new();
    pre_dict.insert(String::from("before"), 99);
    let mut pre_list: List<i32> = List::new();
    pre_list.push(7);
    pre_list.push(14);

    // Boot Services ヒープから切り出した領域を &'static mut [u8] としてベアメタルヒープへ登録
    // （Safe Rust のみで静的寿命を確保。遷移後も物理メモリ上にそのまま有効）
    let bm_heap: &'static mut [u8] = Box::leak(vec![0u8; 256 * 1024].into_boxed_slice());

    let cfg = BareMetalConfig::new()
        .with_heap(bm_heap)
        .with_console_write(bm_console_write)
        .with_monotonic_micros(bm_monotonic_micros);

    if try_init_bare_metal(cfg).is_err() {
        return false;
    }
    if try_register_fs_driver(&MOCK_FS).is_err() {
        return false;
    }
    if try_enter_bare_metal_mode().is_err() {
        return false;
    }

    // 遷移後検証 1: uefi_context() が None、2 回目遷移が AlreadyInitialized
    if uefi_context().is_some() {
        return false;
    }
    if try_enter_bare_metal_mode().err().map(|e| e.kind())
        != Some(RuntimeErrorKind::AlreadyInitialized)
    {
        return false;
    }

    // 遷移後検証 2: 遷移前オブジェクトの参照と範囲外 dealloc 安全無視 drop
    if pre_dict.get("before") != Some(&99) || pre_list.get(1) != Some(&14) {
        return false;
    }
    drop(pre_dict);
    drop(pre_list);

    // 遷移後検証 3: 新規ヒープ確保・解放
    let mut after_vec: Vec<u64> = Vec::with_capacity(64);
    for i in 0u64..64 {
        after_vec.push(i.wrapping_mul(3));
    }
    if after_vec.get(10) != Some(&30) {
        return false;
    }
    drop(after_vec);

    // 遷移後検証 4: カスタムコンソール／時刻／FS フック動作
    CONSOLE_HOOK_BYTES.store(0, Ordering::Relaxed);
    Console::write_line("bm-hook-test");
    if CONSOLE_HOOK_BYTES.load(Ordering::Relaxed) == 0 {
        return false;
    }
    let t1 = dotrs::runtime::now_micros();
    let t2 = dotrs::runtime::now_micros();
    if t2 <= t1 {
        return false;
    }
    if !File::exists("/mock/hello.txt") || File::exists("/mock/missing.txt") {
        return false;
    }
    true
}
