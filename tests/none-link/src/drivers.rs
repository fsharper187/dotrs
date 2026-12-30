use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::sync::atomic::{AtomicU64, Ordering};

use dotrs::runtime::{
    BareMetalFileStat, BareMetalFsDriver, BareMetalNetDriver, RuntimeError, RuntimeErrorKind,
};

// #![forbid(unsafe_code)] を保ったまま静的ヒープ領域を提供するため、
// ここでは最小の固定長ヒープを Box なしで扱えない点を避け、
// リンク検証用に外部ブートローダ相当の関数シグネチャへ委譲せず
// Pure Safe Rust でコンパイルを通すダミー領域を用いる。
static MONO_COUNTER: AtomicU64 = AtomicU64::new(1);

struct NullFs;
struct NullNet;

impl BareMetalFsDriver for NullFs {
    fn stat(&self, path: &str) -> Result<BareMetalFileStat, RuntimeError> {
        if path == "/hello" {
            Ok(BareMetalFileStat::file(5))
        } else {
            Err(RuntimeError::new(RuntimeErrorKind::NotFound))
        }
    }
}

impl BareMetalNetDriver for NullNet {
    fn tcp_connect(
        &self,
        _addr: SocketAddr,
        _timeout_ms: Option<u64>,
    ) -> Result<u64, RuntimeError> {
        Ok(1)
    }

    fn resolve_host(&self, _host: &str, out: &mut [IpAddr]) -> Result<usize, RuntimeError> {
        if let Some(slot) = out.first_mut() {
            *slot = IpAddr::V4(Ipv4Addr::LOCALHOST);
            Ok(1)
        } else {
            Err(RuntimeError::new(RuntimeErrorKind::InvalidInput))
        }
    }
}

static NULL_FS: NullFs = NullFs;
static NULL_NET: NullNet = NullNet;

pub fn fs_driver() -> &'static dyn BareMetalFsDriver {
    &NULL_FS
}

pub fn net_driver() -> &'static dyn BareMetalNetDriver {
    &NULL_NET
}

pub fn console_write(_bytes: &[u8]) -> Result<(), RuntimeError> {
    Ok(())
}

pub fn monotonic_micros() -> u64 {
    MONO_COUNTER.fetch_add(1, Ordering::Relaxed)
}

pub fn static_heap() -> &'static mut [u8] {
    // リンク検証用バイナリのため、実際には実行せず Empty スライスを返す
    // （実行時に使うベアメタル OS 側はブート情報から &'static mut [u8] を渡す）
    &mut []
}
