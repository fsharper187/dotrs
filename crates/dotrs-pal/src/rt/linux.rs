use crate::PalErrorKind;
use alloc::boxed::Box;
use core::{
    alloc::{GlobalAlloc, Layout},
    cell::UnsafeCell,
    ffi::{c_int, c_long, c_void},
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicU32, Ordering},
};

type Pthread = usize;

const STDOUT_FILENO: i32 = 1;
const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const EINTR: i32 = 4;
const ETIMEDOUT: i32 = 110;
const MAX_WRITE_CHUNK: usize = 0x7FFF_F000;

const FUTEX_WAIT_PRIVATE: i32 = 128;
const FUTEX_WAKE_PRIVATE: i32 = 129;

#[cfg(target_arch = "x86_64")]
const SYS_FUTEX: c_long = 202;
#[cfg(target_arch = "aarch64")]
const SYS_FUTEX: c_long = 98;

#[cfg(target_arch = "x86_64")]
const SYS_GETTID: c_long = 186;
#[cfg(target_arch = "aarch64")]
const SYS_GETTID: c_long = 178;

const DEFAULT_THREAD_STACK_SIZE: usize = 2 * 1024 * 1024;

#[repr(C, align(16))]
struct PthreadAttr {
    _opaque: [u8; 128],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}
const ZERO_TS: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 0,
};

#[repr(C)]
struct Tm {
    _tm_sec: c_int,
    _tm_min: c_int,
    _tm_hour: c_int,
    _tm_mday: c_int,
    _tm_mon: c_int,
    _tm_year: c_int,
    _tm_wday: c_int,
    _tm_yday: c_int,
    _tm_isdst: c_int,
    tm_gmtoff: c_long,
    _tm_zone: *const u8,
    _pad: [usize; 2],
}

#[link(name = "c")]
#[link(name = "pthread")]
unsafe extern "C" {
    fn __errno_location() -> *mut i32;
    fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
    fn _exit(status: i32) -> !;
    fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
    fn localtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm;
    fn nanosleep(req: *const Timespec, rem: *mut Timespec) -> i32;
    fn getrandom(buf: *mut c_void, buflen: usize, flags: u32) -> isize;
    fn malloc(size: usize) -> *mut c_void;
    fn posix_memalign(memptr: *mut *mut c_void, alignment: usize, size: usize) -> i32;
    fn free(ptr: *mut c_void);
    fn pthread_attr_init(attr: *mut PthreadAttr) -> i32;
    fn pthread_attr_destroy(attr: *mut PthreadAttr) -> i32;
    fn pthread_attr_setstacksize(attr: *mut PthreadAttr, stacksize: usize) -> i32;
    fn pthread_create(
        thread: *mut Pthread,
        attr: *const PthreadAttr,
        start_routine: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> i32;
    fn pthread_join(thread: Pthread, retval: *mut *mut c_void) -> i32;
    fn pthread_detach(thread: Pthread) -> i32;
    fn syscall(num: c_long, ...) -> c_long;
}

fn last_errno() -> i32 {
    let ptr = unsafe { __errno_location() };
    if ptr.is_null() { 0 } else { unsafe { *ptr } }
}

/// Linux `errno` およびエンコード済み `getaddrinfo` エラーコードを `PalErrorKind` へ分類します。
pub const fn classify_os_error(code: u32) -> PalErrorKind {
    match code {
        1 | 13 => PalErrorKind::PermissionDenied,
        2 => PalErrorKind::NotFound,
        4 => PalErrorKind::Interrupted,
        11 => PalErrorKind::WouldBlock,
        17 => PalErrorKind::AlreadyExists,
        22 => PalErrorKind::InvalidInput,
        32 => PalErrorKind::BrokenPipe,
        39 => PalErrorKind::DirectoryNotEmpty,
        84 => PalErrorKind::InvalidData,
        98 => PalErrorKind::AddrInUse,
        99 => PalErrorKind::AddrNotAvailable,
        103 => PalErrorKind::ConnectionAborted,
        104 => PalErrorKind::ConnectionReset,
        107 => PalErrorKind::NotConnected,
        110 => PalErrorKind::TimedOut,
        111 => PalErrorKind::ConnectionRefused,
        125 => PalErrorKind::OperationCanceled,
        0x4000_0000..=0x4000_FFFF => PalErrorKind::HostNotFound,
        _ => PalErrorKind::Other,
    }
}

/// Rust の `alloc` クレートと Linux `libc` ヒープを接続するアロケータ
pub struct LinuxLibcAllocator;

unsafe impl GlobalAlloc for LinuxLibcAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let size = layout.size().max(1);
        let min_align = core::mem::size_of::<usize>();
        if layout.align() <= min_align {
            return unsafe { malloc(size) as *mut u8 };
        }
        let Some(align) = layout.align().max(min_align).checked_next_power_of_two() else {
            return core::ptr::null_mut();
        };
        let mut out: *mut c_void = core::ptr::null_mut();
        let rc = unsafe { posix_memalign(&mut out, align, size) };
        if rc == 0 {
            out as *mut u8
        } else {
            core::ptr::null_mut()
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        unsafe {
            if !ptr.is_null() {
                free(ptr as *mut c_void);
            }
        }
    }
}

#[cfg(feature = "standalone-runtime")]
#[global_allocator]
static GLOBAL_ALLOCATOR: LinuxLibcAllocator = LinuxLibcAllocator;

/// `panic = "abort"` 下でビルド済み `liballoc` が参照する DWARF EH パーソナリティ関数スタブ
#[cfg(feature = "standalone-runtime")]
#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

/// `panic = "abort"` 下でビルド済み `liballoc` の到達不能クリーンアップパッドが参照するアンワインド再開スタブ
#[cfg(feature = "standalone-runtime")]
#[unsafe(no_mangle)]
pub extern "C" fn _Unwind_Resume() -> ! {
    exit_process(101)
}

/// 標準出力へバイト列をすべて書き込みます。
pub fn write_stdout(bytes: &[u8]) -> bool {
    let mut remaining = bytes;
    while !remaining.is_empty() {
        let len = remaining.len().min(MAX_WRITE_CHUNK);
        let n = unsafe { write(STDOUT_FILENO, remaining.as_ptr() as *const c_void, len) };
        if n < 0 && last_errno() == EINTR {
            continue;
        }
        let Ok(n) = usize::try_from(n) else {
            return false;
        };
        let Some(rest) = remaining.get(n..) else {
            return false;
        };
        if n == 0 {
            return false;
        }
        remaining = rest;
    }
    true
}

/// 現在のプロセス全体を即座に終了します。
pub fn exit_process(code: u32) -> ! {
    unsafe { _exit(code as i32) }
}

fn read_clock_nanos(clk_id: i32) -> Option<i128> {
    let mut ts = ZERO_TS;
    if unsafe { clock_gettime(clk_id, &mut ts) } != 0 {
        return None;
    }
    Some(
        (ts.tv_sec as i128)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as i128),
    )
}

/// 単調増加クロックの経過時間（ナノ秒）を取得します。
pub fn now_nanos() -> u64 {
    read_clock_nanos(CLOCK_MONOTONIC)
        .and_then(|ns| u64::try_from(ns).ok())
        .unwrap_or(0)
}

/// 単調増加クロックの経過時間（マイクロ秒）を取得します。
pub fn now_micros() -> u64 {
    now_nanos() / 1_000
}

/// Unix エポック (1970-01-01T00:00:00Z) からの現在 UTC 経過ナノ秒を取得します。
pub fn utc_now_nanos() -> i128 {
    read_clock_nanos(CLOCK_REALTIME).unwrap_or(0)
}

/// OS から現在のローカルタイムゾーンの UTC オフセット（分）を取得します（`-840..=840`）。
pub fn local_utc_offset_minutes() -> i32 {
    let secs = utc_now_nanos()
        .div_euclid(1_000_000_000)
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    let mut tm = Tm {
        _tm_sec: 0,
        _tm_min: 0,
        _tm_hour: 0,
        _tm_mday: 0,
        _tm_mon: 0,
        _tm_year: 0,
        _tm_wday: 0,
        _tm_yday: 0,
        _tm_isdst: 0,
        tm_gmtoff: 0,
        _tm_zone: core::ptr::null(),
        _pad: [0; 2],
    };
    let ptr = crate::env::with_env_lock(|| unsafe { localtime_r(&secs, &mut tm) });
    if ptr.is_null() {
        return 0;
    }
    (tm.tm_gmtoff / 60).clamp(-840, 840) as i32
}

/// OS の暗号論的乱数生成器 (`getrandom`) でバイトスライスを埋めます。
pub fn fill_random_bytes(dest: &mut [u8]) -> bool {
    let mut remaining = dest;
    while !remaining.is_empty() {
        let n = unsafe { getrandom(remaining.as_mut_ptr() as *mut c_void, remaining.len(), 0) };
        if n < 0 && last_errno() == EINTR {
            continue;
        }
        let Ok(n) = usize::try_from(n) else {
            return false;
        };
        let Some(rest) = remaining.get_mut(n..) else {
            return false;
        };
        if n == 0 {
            return false;
        }
        remaining = rest;
    }
    true
}

/// 現在のスレッドを指定ミリ秒だけ休止します。
pub fn sleep_ms(millis: u32) {
    let mut req = Timespec {
        tv_sec: (millis / 1_000) as i64,
        tv_nsec: ((millis % 1_000) as i64) * 1_000_000,
    };
    let mut rem = ZERO_TS;
    loop {
        let rc = unsafe { nanosleep(&req, &mut rem) };
        if rc == 0 || last_errno() != EINTR {
            break;
        }
        req = rem;
    }
}

/// 現在の OS スレッドの識別子（TID）を取得します。
pub fn current_thread_id() -> u64 {
    let tid = unsafe { syscall(SYS_GETTID) };
    if tid > 0 { tid as u64 } else { 0 }
}

/// OS スレッドのハンドル（`join` されずに破棄された場合は自動的にデタッチされます）
pub struct ThreadHandle {
    thread: Pthread,
    joined: bool,
}

impl ThreadHandle {
    /// スレッドの完了を待機し、OS スレッド資源を回収します。
    pub fn join(mut self) -> bool {
        if self.joined {
            return false;
        }
        self.joined = true;
        unsafe { pthread_join(self.thread, core::ptr::null_mut()) == 0 }
    }
}

impl Drop for ThreadHandle {
    fn drop(&mut self) {
        if !self.joined {
            unsafe {
                pthread_detach(self.thread);
            }
            self.joined = true;
        }
    }
}

/// 新しい OS スレッドを起動してクロージャを実行します。
pub fn spawn_thread<F>(f: F) -> Option<ThreadHandle>
where
    F: FnOnce() + Send + 'static,
{
    unsafe extern "C" fn thread_entry<F: FnOnce() + Send + 'static>(
        param: *mut c_void,
    ) -> *mut c_void {
        let boxed = unsafe { Box::from_raw(param as *mut F) };
        boxed();
        core::ptr::null_mut()
    }

    let mut attr = PthreadAttr {
        _opaque: [0u8; 128],
    };
    if unsafe { pthread_attr_init(&mut attr) } != 0 {
        return None;
    }
    let _ = unsafe { pthread_attr_setstacksize(&mut attr, DEFAULT_THREAD_STACK_SIZE) };

    let raw = Box::into_raw(Box::new(f)) as *mut c_void;
    let mut thread: Pthread = 0;
    let rc = unsafe { pthread_create(&mut thread, &attr, thread_entry::<F>, raw) };
    unsafe {
        pthread_attr_destroy(&mut attr);
    }
    if rc != 0 {
        unsafe { drop(Box::from_raw(raw as *mut F)) };
        None
    } else {
        Some(ThreadHandle {
            thread,
            joined: false,
        })
    }
}

fn futex_wait(atom: &AtomicU32, expected: u32) {
    let null = core::ptr::null::<c_void>();
    unsafe {
        syscall(
            SYS_FUTEX,
            atom.as_ptr(),
            FUTEX_WAIT_PRIVATE,
            expected,
            null,
            null,
            0u32,
        )
    };
}

fn futex_wake(atom: &AtomicU32, count: i32) {
    unsafe {
        syscall(SYS_FUTEX, atom.as_ptr(), FUTEX_WAKE_PRIVATE, count);
    }
}

fn raw_lock(state: &AtomicU32) {
    for _ in 0..64 {
        if state.load(Ordering::Relaxed) == 0
            && state
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            return;
        }
        core::hint::spin_loop();
    }
    while state.swap(2, Ordering::Acquire) != 0 {
        futex_wait(state, 2);
    }
}

fn raw_unlock(state: &AtomicU32) {
    if state.swap(0, Ordering::Release) == 2 {
        futex_wake(state, 1);
    }
}

/// Linux `futex` を用いた排他ロック（0: 未取得, 1: 取得・待機なし, 2: 取得・待機あり）
pub struct Mutex<T> {
    state: AtomicU32,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Send for Mutex<T> {}
unsafe impl<T: Send> Sync for Mutex<T> {}

impl<T> Mutex<T> {
    pub const fn new(value: T) -> Self {
        Self {
            state: AtomicU32::new(0),
            data: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, T> {
        raw_lock(&self.state);
        MutexGuard { mutex: self }
    }

    /// ロックが現在取得可能な場合のみ即座に取得し、競合時は待機せず `None` を返します。
    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(MutexGuard { mutex: self })
        } else {
            None
        }
    }
}

pub struct MutexGuard<'a, T> {
    mutex: &'a Mutex<T>,
}

impl<T> Deref for MutexGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        unsafe { &*self.mutex.data.get() }
    }
}

impl<T> DerefMut for MutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<T> Drop for MutexGuard<'_, T> {
    fn drop(&mut self) {
        raw_unlock(&self.mutex.state);
    }
}

/// Linux `futex` シーケンス番号を用いたスレッド間待機・通知プリミティブ
pub struct Condvar {
    seq: AtomicU32,
}

unsafe impl Send for Condvar {}
unsafe impl Sync for Condvar {}

impl Default for Condvar {
    fn default() -> Self {
        Self::new()
    }
}

impl Condvar {
    pub const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
        }
    }

    pub fn wait<'a, T>(&self, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
        let seq = self.seq.load(Ordering::Acquire);
        raw_unlock(&guard.mutex.state);
        futex_wait(&self.seq, seq);
        raw_lock(&guard.mutex.state);
        guard
    }

    /// 指定した最大待機時間だけ条件変数の通知を待機します。
    pub fn wait_timeout<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        timeout: core::time::Duration,
    ) -> (MutexGuard<'a, T>, super::WaitTimeoutResult) {
        let seq = self.seq.load(Ordering::Acquire);
        let start_nanos = now_nanos();
        let total_nanos = timeout.as_nanos();

        raw_unlock(&guard.mutex.state);

        let mut first = true;
        let timed_out = loop {
            if self.seq.load(Ordering::Acquire) != seq {
                break false;
            }

            let elapsed = (now_nanos().saturating_sub(start_nanos)) as u128;
            if !first && elapsed >= total_nanos {
                break true;
            }
            first = false;

            let rem_nanos = total_nanos.saturating_sub(elapsed);
            let secs_u128 = rem_nanos / 1_000_000_000;
            let (tv_sec, tv_nsec) = if secs_u128 > (i64::MAX as u128) {
                (i64::MAX, 0)
            } else {
                (secs_u128 as i64, (rem_nanos % 1_000_000_000) as i64)
            };
            let ts = Timespec { tv_sec, tv_nsec };
            let null = core::ptr::null::<c_void>();
            let rc = unsafe {
                syscall(
                    SYS_FUTEX,
                    self.seq.as_ptr(),
                    FUTEX_WAIT_PRIVATE,
                    seq,
                    &ts as *const Timespec,
                    null,
                    0u32,
                )
            };

            if rc == 0 {
                break false;
            }
            let errno = last_errno();
            if rc == -(ETIMEDOUT as c_long) || errno == ETIMEDOUT {
                if secs_u128 > (i64::MAX as u128) {
                    continue;
                }
                break true;
            }
            if rc == -(EINTR as c_long) || errno == EINTR {
                continue;
            }
            break false;
        };

        raw_lock(&guard.mutex.state);
        (guard, super::WaitTimeoutResult(timed_out))
    }

    pub fn notify_one(&self) {
        self.seq.fetch_add(1, Ordering::Release);
        futex_wake(&self.seq, 1);
    }

    pub fn notify_all(&self) {
        self.seq.fetch_add(1, Ordering::Release);
        futex_wake(&self.seq, i32::MAX);
    }
}
