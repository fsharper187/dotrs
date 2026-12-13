use alloc::boxed::Box;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ops::{Deref, DerefMut};

type Handle = *mut c_void;
const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const INFINITE: u32 = 0xFFFF_FFFF;
const ERROR_TIMEOUT: u32 = 1460;
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

#[repr(C)]
struct FILETIME {
    dwLowDateTime: u32,
    dwHighDateTime: u32,
}

#[repr(C)]
struct SRWLOCK {
    ptr: *mut c_void,
}

#[repr(C)]
struct CONDITION_VARIABLE {
    ptr: *mut c_void,
}

#[repr(C)]
struct SYSTEMTIME {
    _wYear: u16,
    _wMonth: u16,
    _wDayOfWeek: u16,
    _wDay: u16,
    _wHour: u16,
    _wMinute: u16,
    _wSecond: u16,
    _wMilliseconds: u16,
}

#[repr(C)]
struct TIME_ZONE_INFORMATION {
    Bias: i32,
    _StandardName: [u16; 32],
    _StandardDate: SYSTEMTIME,
    StandardBias: i32,
    _DaylightName: [u16; 32],
    _DaylightDate: SYSTEMTIME,
    DaylightBias: i32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetStdHandle(nStdHandle: u32) -> Handle;
    fn WriteFile(
        hFile: Handle,
        lpBuffer: *const u8,
        nNumberOfBytesToWrite: u32,
        lpNumberOfBytesWritten: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> i32;
    fn ExitProcess(uExitCode: u32) -> !;

    // ヒープメモリ確保用 API
    fn GetProcessHeap() -> Handle;
    fn HeapAlloc(hHeap: Handle, dwFlags: u32, dwBytes: usize) -> *mut c_void;
    fn HeapFree(hHeap: Handle, dwFlags: u32, lpMem: *mut c_void) -> i32;

    // 高精度タイマー・UTC現在時刻・タイムゾーン用 API
    fn QueryPerformanceCounter(lpPerformanceCount: *mut i64) -> i32;
    fn QueryPerformanceFrequency(lpFrequency: *mut i64) -> i32;
    fn GetSystemTimePreciseAsFileTime(lpSystemTimeAsFileTime: *mut FILETIME);
    fn GetTimeZoneInformation(lpTimeZoneInformation: *mut TIME_ZONE_INFORMATION) -> u32;

    // スレッド管理用 API
    fn CreateThread(
        lpThreadAttributes: *mut c_void,
        dwStackSize: usize,
        lpStartAddress: unsafe extern "system" fn(*mut c_void) -> u32,
        lpParameter: *mut c_void,
        dwCreationFlags: u32,
        lpThreadId: *mut u32,
    ) -> Handle;
    fn WaitForSingleObject(hHandle: Handle, dwMilliseconds: u32) -> u32;
    fn CloseHandle(hObject: Handle) -> i32;
    fn Sleep(dwMilliseconds: u32);
    fn GetLastError() -> u32;
    fn GetCurrentThreadId() -> u32;

    // ロック・待機通知（条件変数）用 API
    fn AcquireSRWLockExclusive(SRWLock: *mut SRWLOCK);
    fn TryAcquireSRWLockExclusive(SRWLock: *mut SRWLOCK) -> u8;
    fn ReleaseSRWLockExclusive(SRWLock: *mut SRWLOCK);
    fn SleepConditionVariableSRW(
        ConditionVariable: *mut CONDITION_VARIABLE,
        SRWLock: *mut SRWLOCK,
        dwMilliseconds: u32,
        Flags: u32,
    ) -> i32;
    fn WakeConditionVariable(ConditionVariable: *mut CONDITION_VARIABLE);
    fn WakeAllConditionVariable(ConditionVariable: *mut CONDITION_VARIABLE);
}

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(
        hAlgorithm: *mut c_void,
        pbBuffer: *mut u8,
        cbBuffer: u32,
        dwFlags: u32,
    ) -> i32;
}

pub fn write_stdout(bytes: &[u8]) -> bool {
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle.is_null() || handle == (-1isize as Handle) {
            return false;
        }
        let mut written: u32 = 0;
        WriteFile(
            handle,
            bytes.as_ptr(),
            bytes.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        ) != 0
    }
}

pub fn exit_process(code: u32) -> ! {
    unsafe { ExitProcess(code) }
}

/// システム起動からの経過時間（ナノ秒）を取得します。
pub fn now_nanos() -> u64 {
    unsafe {
        let mut counter: i64 = 0;
        let mut freq: i64 = 0;
        if QueryPerformanceCounter(&mut counter) == 0
            || QueryPerformanceFrequency(&mut freq) == 0
            || freq <= 0
        {
            return 0;
        }
        ((counter as u128) * 1_000_000_000 / (freq as u128)) as u64
    }
}

/// システム起動からの経過時間（マイクロ秒）を取得します。
pub fn now_micros() -> u64 {
    now_nanos() / 1_000
}

/// Unix エポック (1970-01-01T00:00:00Z) からの現在 UTC 経過ナノ秒を取得します。
pub fn utc_now_nanos() -> i128 {
    // Windows FILETIME (1601-01-01 起点・100ns 単位) と Unix エポックの差
    const UNIX_EPOCH_TICKS_100NS: i128 = 116_444_736_000_000_000;
    let mut ft = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    unsafe {
        GetSystemTimePreciseAsFileTime(&mut ft);
    }
    let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    ((ticks as i128) - UNIX_EPOCH_TICKS_100NS) * 100
}

/// OS から現在のローカルタイムゾーンの UTC オフセット（分）を取得します（`-840..=840`）。
pub fn local_utc_offset_minutes() -> i32 {
    const TIME_ZONE_ID_STANDARD: u32 = 1;
    const TIME_ZONE_ID_DAYLIGHT: u32 = 2;
    const TIME_ZONE_ID_INVALID: u32 = 0xFFFF_FFFF;

    let mut tzi = TIME_ZONE_INFORMATION {
        Bias: 0,
        _StandardName: [0; 32],
        _StandardDate: SYSTEMTIME {
            _wYear: 0,
            _wMonth: 0,
            _wDayOfWeek: 0,
            _wDay: 0,
            _wHour: 0,
            _wMinute: 0,
            _wSecond: 0,
            _wMilliseconds: 0,
        },
        StandardBias: 0,
        _DaylightName: [0; 32],
        _DaylightDate: SYSTEMTIME {
            _wYear: 0,
            _wMonth: 0,
            _wDayOfWeek: 0,
            _wDay: 0,
            _wHour: 0,
            _wMinute: 0,
            _wSecond: 0,
            _wMilliseconds: 0,
        },
        DaylightBias: 0,
    };
    let rc = unsafe { GetTimeZoneInformation(&mut tzi) };
    if rc == TIME_ZONE_ID_INVALID {
        return 0;
    }
    let active_bias = match rc {
        TIME_ZONE_ID_STANDARD => tzi.StandardBias,
        TIME_ZONE_ID_DAYLIGHT => tzi.DaylightBias,
        _ => 0,
    };
    tzi.Bias
        .saturating_add(active_bias)
        .saturating_neg()
        .clamp(-840, 840)
}

/// OS の暗号論的乱数生成器 (BCryptGenRandom) でバイトスライスを埋めます。
pub fn fill_random_bytes(dest: &mut [u8]) -> bool {
    for chunk in dest.chunks_mut(u32::MAX as usize) {
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return false;
        }
    }
    true
}

/// 現在のスレッドを指定ミリ秒だけ休止します。
pub fn sleep_ms(millis: u32) {
    unsafe {
        Sleep(millis);
    }
}

/// 現在の OS スレッドの識別子（Thread ID）を取得します。
pub fn current_thread_id() -> u64 {
    unsafe { GetCurrentThreadId() as u64 }
}

/// OS スレッドのハンドル（スコープを抜けると自動的に CloseHandle されます）
pub struct ThreadHandle {
    handle: Handle,
}

unsafe impl Send for ThreadHandle {}

impl ThreadHandle {
    /// スレッドの完了を待機し、OS ハンドルを解放します。
    pub fn join(mut self) -> bool {
        if self.handle.is_null() {
            return false;
        }
        let ok = unsafe { WaitForSingleObject(self.handle, INFINITE) == 0 };
        unsafe {
            CloseHandle(self.handle);
        }
        self.handle = core::ptr::null_mut();
        ok
    }
}

impl Drop for ThreadHandle {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
            self.handle = core::ptr::null_mut();
        }
    }
}

/// 新しい OS スレッドを起動してクロージャを実行します。
pub fn spawn_thread<F>(f: F) -> Option<ThreadHandle>
where
    F: FnOnce() + Send + 'static,
{
    unsafe extern "system" fn thread_entry<F: FnOnce() + Send + 'static>(
        param: *mut c_void,
    ) -> u32 {
        let boxed = unsafe { Box::from_raw(param as *mut F) };
        boxed();
        0
    }

    let boxed = Box::new(f);
    let raw = Box::into_raw(boxed) as *mut c_void;
    let handle = unsafe {
        CreateThread(
            core::ptr::null_mut(),
            0,
            thread_entry::<F>,
            raw,
            0,
            core::ptr::null_mut(),
        )
    };

    if handle.is_null() {
        unsafe {
            drop(Box::from_raw(raw as *mut F));
        }
        None
    } else {
        Some(ThreadHandle { handle })
    }
}

/// Windows SRWLOCK を用いた排他ロック
pub struct Mutex<T> {
    lock: UnsafeCell<SRWLOCK>,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Send for Mutex<T> {}
unsafe impl<T: Send> Sync for Mutex<T> {}

impl<T> Mutex<T> {
    pub const fn new(value: T) -> Self {
        Self {
            lock: UnsafeCell::new(SRWLOCK {
                ptr: core::ptr::null_mut(),
            }),
            data: UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, T> {
        unsafe {
            AcquireSRWLockExclusive(self.lock.get());
        }
        MutexGuard { mutex: self }
    }

    /// ロックが現在取得可能な場合のみ即座に取得し、競合時は待機せず `None` を返します。
    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        let acquired = unsafe { TryAcquireSRWLockExclusive(self.lock.get()) };
        if acquired != 0 {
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
        unsafe {
            ReleaseSRWLockExclusive(self.mutex.lock.get());
        }
    }
}

/// Windows CONDITION_VARIABLE を用いたスレッド間待機・通知プリミティブ
pub struct Condvar {
    inner: UnsafeCell<CONDITION_VARIABLE>,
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
            inner: UnsafeCell::new(CONDITION_VARIABLE {
                ptr: core::ptr::null_mut(),
            }),
        }
    }

    pub fn wait<'a, T>(&self, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
        unsafe {
            SleepConditionVariableSRW(self.inner.get(), guard.mutex.lock.get(), INFINITE, 0);
        }
        guard
    }

    /// 指定した最大待機時間だけ条件変数の通知を待機します。
    pub fn wait_timeout<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        timeout: core::time::Duration,
    ) -> (MutexGuard<'a, T>, super::WaitTimeoutResult) {
        if timeout.is_zero() {
            let ok = unsafe {
                SleepConditionVariableSRW(self.inner.get(), guard.mutex.lock.get(), 0, 0)
            };
            if ok != 0 {
                return (guard, super::WaitTimeoutResult(false));
            }
            let timed_out = unsafe { GetLastError() } == ERROR_TIMEOUT;
            return (guard, super::WaitTimeoutResult(timed_out));
        }

        const MAX_WAIT_MS: u128 = 0xFFFF_FFFE;
        let start_nanos = now_nanos();
        let total_nanos = timeout.as_nanos();

        loop {
            let elapsed = (now_nanos().saturating_sub(start_nanos)) as u128;
            if elapsed >= total_nanos {
                return (guard, super::WaitTimeoutResult(true));
            }
            let rem_nanos = total_nanos - elapsed;
            let rem_ms = ((rem_nanos - 1) / 1_000_000) + 1;
            let step_ms = rem_ms.min(MAX_WAIT_MS) as u32;

            let ok = unsafe {
                SleepConditionVariableSRW(self.inner.get(), guard.mutex.lock.get(), step_ms, 0)
            };
            if ok != 0 {
                return (guard, super::WaitTimeoutResult(false));
            }
            if unsafe { GetLastError() } != ERROR_TIMEOUT {
                return (guard, super::WaitTimeoutResult(false));
            }
            if start_nanos == 0 {
                return (guard, super::WaitTimeoutResult(true));
            }
        }
    }

    pub fn notify_one(&self) {
        unsafe {
            WakeConditionVariable(self.inner.get());
        }
    }

    pub fn notify_all(&self) {
        unsafe {
            WakeAllConditionVariable(self.inner.get());
        }
    }
}

/// Rust の alloc クレート（Vec, String, Box）と Windows ヒープを繋ぐアロケータ
pub struct WindowsHeapAllocator;

unsafe impl GlobalAlloc for WindowsHeapAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe {
            let heap = GetProcessHeap();
            if heap.is_null() {
                return core::ptr::null_mut();
            }

            let header_size = core::mem::size_of::<usize>();
            let align = layout.align().max(header_size);
            let total_size = match layout.size().checked_add(align + header_size) {
                Some(size) => size,
                None => return core::ptr::null_mut(),
            };

            let raw_ptr = HeapAlloc(heap, 0, total_size);
            if raw_ptr.is_null() {
                return core::ptr::null_mut();
            }

            let raw_addr = raw_ptr as usize;
            let aligned_addr = (raw_addr + header_size + align - 1) & !(align - 1);
            *(aligned_addr as *mut usize).sub(1) = raw_addr;
            aligned_addr as *mut u8
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        unsafe {
            if ptr.is_null() {
                return;
            }
            let heap = GetProcessHeap();
            if heap.is_null() {
                return;
            }
            let raw_addr = *(ptr as *const usize).sub(1);
            HeapFree(heap, 0, raw_addr as *mut c_void);
        }
    }
}

#[cfg(feature = "standalone-runtime")]
#[global_allocator]
static GLOBAL_ALLOCATOR: WindowsHeapAllocator = WindowsHeapAllocator;

#[cfg(feature = "standalone-runtime")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    unsafe {
        let d = dest as *mut u8;
        let s = src as *const u8;
        let mut i = 0;
        while i < n {
            *d.add(i) = *s.add(i);
            i += 1;
        }
        dest
    }
}

#[cfg(feature = "standalone-runtime")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(s: *mut c_void, c: i32, n: usize) -> *mut c_void {
    unsafe {
        let p = s as *mut u8;
        let mut i = 0;
        while i < n {
            *p.add(i) = c as u8;
            i += 1;
        }
        s
    }
}

#[cfg(feature = "standalone-runtime")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcmp(s1: *const c_void, s2: *const c_void, n: usize) -> i32 {
    unsafe {
        let p1 = s1 as *const u8;
        let p2 = s2 as *const u8;
        let mut i = 0;
        while i < n {
            let a = *p1.add(i);
            let b = *p2.add(i);
            if a != b {
                return a as i32 - b as i32;
            }
            i += 1;
        }
        0
    }
}

#[cfg(feature = "standalone-runtime")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    unsafe {
        let d = dest as *mut u8;
        let s = src as *const u8;
        if (d as usize) < (s as usize) {
            let mut i = 0;
            while i < n {
                *d.add(i) = *s.add(i);
                i += 1;
            }
        } else if (d as usize) > (s as usize) {
            let mut i = n;
            while i > 0 {
                i -= 1;
                *d.add(i) = *s.add(i);
            }
        }
        dest
    }
}

#[cfg(feature = "standalone-runtime")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strlen(s: *const core::ffi::c_char) -> usize {
    unsafe {
        let mut len = 0;
        while *s.add(len) != 0 {
            len += 1;
        }
        len
    }
}

/// `opt-level = "z"` + LTO 下で LLVM が UTF-16 終端走査から生成する `wcslen` シンボル定義
#[cfg(feature = "standalone-runtime")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wcslen(s: *const u16) -> usize {
    let mut len = 0usize;
    while unsafe { core::ptr::read_volatile(s.add(len)) } != 0 {
        len = len.wrapping_add(1);
    }
    len
}

#[cfg(feature = "standalone-runtime")]
#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> i32 {
    0
}

#[cfg(feature = "standalone-runtime")]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

/// Win32 / WSA エラーコードを OS 非依存の `PalErrorKind` へ分類します。
pub const fn classify_os_error(code: u32) -> crate::PalErrorKind {
    use crate::PalErrorKind;
    match code {
        2 | 3 => PalErrorKind::NotFound,
        5 | 1314 | 10013 => PalErrorKind::PermissionDenied,
        33 | 10035 => PalErrorKind::WouldBlock,
        80 | 183 => PalErrorKind::AlreadyExists,
        87 | 4390 | 10022 => PalErrorKind::InvalidInput,
        109 | 232 => PalErrorKind::BrokenPipe,
        145 => PalErrorKind::DirectoryNotEmpty,
        258 | 10060 => PalErrorKind::TimedOut,
        995 | 10103 => PalErrorKind::OperationCanceled,
        1113 => PalErrorKind::InvalidData,
        10004 => PalErrorKind::Interrupted,
        10048 => PalErrorKind::AddrInUse,
        10049 => PalErrorKind::AddrNotAvailable,
        10053 => PalErrorKind::ConnectionAborted,
        10054 => PalErrorKind::ConnectionReset,
        10057 => PalErrorKind::NotConnected,
        10061 => PalErrorKind::ConnectionRefused,
        11001..=11004 => PalErrorKind::HostNotFound,
        _ => PalErrorKind::Other,
    }
}
