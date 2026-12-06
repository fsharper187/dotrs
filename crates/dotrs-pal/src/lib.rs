#![no_std]
#![allow(non_snake_case)]

extern crate alloc;

/// OS 非依存の入出力エラー分類
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PalErrorKind {
    NotFound,
    PermissionDenied,
    AlreadyExists,
    DirectoryNotEmpty,
    BrokenPipe,
    ConnectionRefused,
    ConnectionReset,
    ConnectionAborted,
    NotConnected,
    AddrInUse,
    AddrNotAvailable,
    HostNotFound,
    TimedOut,
    WouldBlock,
    Interrupted,
    InvalidData,
    InvalidInput,
    Other,
}

/// OS ごとのバイナリエントリポイントシンボルを生成するマクロ
#[cfg(target_os = "windows")]
#[macro_export]
macro_rules! pal_define_entry {
    ($body:expr) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn mainCRTStartup() -> ! {
            $crate::exit_process($body)
        }
    };
}

/// OS ごとのバイナリエントリポイントシンボルを生成するマクロ
#[cfg(target_os = "linux")]
#[macro_export]
macro_rules! pal_define_entry {
    ($body:expr) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn main(_argc: i32, _argv: *const *const u8) -> i32 {
            $crate::exit_process($body)
        }
    };
}

#[cfg(target_os = "windows")]
mod windows {
    use alloc::boxed::Box;
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::UnsafeCell;
    use core::ffi::c_void;
    use core::ops::{Deref, DerefMut};

    type Handle = *mut c_void;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const INFINITE: u32 = 0xFFFF_FFFF;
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

        // 高精度タイマー・UTC現在時刻用 API
        fn QueryPerformanceCounter(lpPerformanceCount: *mut i64) -> i32;
        fn QueryPerformanceFrequency(lpFrequency: *mut i64) -> i32;
        fn GetSystemTimePreciseAsFileTime(lpSystemTimeAsFileTime: *mut FILETIME);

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

        // ロック・待機通知（条件変数）用 API
        fn AcquireSRWLockExclusive(SRWLock: *mut SRWLOCK);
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

    struct MutexInner<T> {
        lock: UnsafeCell<SRWLOCK>,
        data: UnsafeCell<T>,
    }

    /// Windows SRWLOCK を用いた排他ロック
    pub struct Mutex<T> {
        inner: Box<MutexInner<T>>,
    }

    unsafe impl<T: Send> Send for Mutex<T> {}
    unsafe impl<T: Send> Sync for Mutex<T> {}

    impl<T> Mutex<T> {
        pub fn new(value: T) -> Self {
            Self {
                inner: Box::new(MutexInner {
                    lock: UnsafeCell::new(SRWLOCK {
                        ptr: core::ptr::null_mut(),
                    }),
                    data: UnsafeCell::new(value),
                }),
            }
        }

        pub fn lock(&self) -> MutexGuard<'_, T> {
            unsafe {
                AcquireSRWLockExclusive(self.inner.lock.get());
            }
            MutexGuard { mutex: self }
        }
    }

    pub struct MutexGuard<'a, T> {
        mutex: &'a Mutex<T>,
    }

    impl<T> Deref for MutexGuard<'_, T> {
        type Target = T;

        fn deref(&self) -> &Self::Target {
            unsafe { &*self.mutex.inner.data.get() }
        }
    }

    impl<T> DerefMut for MutexGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            unsafe { &mut *self.mutex.inner.data.get() }
        }
    }

    impl<T> Drop for MutexGuard<'_, T> {
        fn drop(&mut self) {
            unsafe {
                ReleaseSRWLockExclusive(self.mutex.inner.lock.get());
            }
        }
    }

    /// Windows CONDITION_VARIABLE を用いたスレッド間待機・通知プリミティブ
    pub struct Condvar {
        inner: Box<UnsafeCell<CONDITION_VARIABLE>>,
    }

    unsafe impl Send for Condvar {}
    unsafe impl Sync for Condvar {}

    impl Default for Condvar {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Condvar {
        pub fn new() -> Self {
            Self {
                inner: Box::new(UnsafeCell::new(CONDITION_VARIABLE {
                    ptr: core::ptr::null_mut(),
                })),
            }
        }

        pub fn wait<'a, T>(&self, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
            unsafe {
                SleepConditionVariableSRW(
                    self.inner.get(),
                    guard.mutex.inner.lock.get(),
                    INFINITE,
                    0,
                );
            }
            guard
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

    #[global_allocator]
    static GLOBAL_ALLOCATOR: WindowsHeapAllocator = WindowsHeapAllocator;

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memcpy(
        dest: *mut c_void,
        src: *const c_void,
        n: usize,
    ) -> *mut c_void {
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

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memmove(
        dest: *mut c_void,
        src: *const c_void,
        n: usize,
    ) -> *mut c_void {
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
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wcslen(s: *const u16) -> usize {
        let mut len = 0usize;
        while unsafe { core::ptr::read_volatile(s.add(len)) } != 0 {
            len = len.wrapping_add(1);
        }
        len
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn __CxxFrameHandler3() -> i32 {
        0
    }

    #[unsafe(no_mangle)]
    pub static _fltused: i32 = 0;

    /// Win32 / WSA エラーコードを OS 非依存の `PalErrorKind` へ分類します。
    pub const fn classify_os_error(code: u32) -> super::PalErrorKind {
        use super::PalErrorKind;
        match code {
            2 | 3 => PalErrorKind::NotFound,
            5 | 10013 => PalErrorKind::PermissionDenied,
            80 | 183 => PalErrorKind::AlreadyExists,
            87 | 10022 => PalErrorKind::InvalidInput,
            109 | 232 => PalErrorKind::BrokenPipe,
            145 => PalErrorKind::DirectoryNotEmpty,
            258 | 10060 => PalErrorKind::TimedOut,
            1113 => PalErrorKind::InvalidData,
            10004 => PalErrorKind::Interrupted,
            10035 => PalErrorKind::WouldBlock,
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
}

#[cfg(target_os = "linux")]
mod linux {
    use super::PalErrorKind;
    use alloc::boxed::Box;
    use core::{
        alloc::{GlobalAlloc, Layout},
        cell::UnsafeCell,
        ffi::{c_long, c_void},
        ops::{Deref, DerefMut},
        sync::atomic::{AtomicU32, Ordering},
    };

    type Pthread = usize;

    const STDOUT_FILENO: i32 = 1;
    const CLOCK_REALTIME: i32 = 0;
    const CLOCK_MONOTONIC: i32 = 1;
    const EINTR: i32 = 4;
    const MAX_WRITE_CHUNK: usize = 0x7FFF_F000;

    const FUTEX_WAIT_PRIVATE: i32 = 128;
    const FUTEX_WAKE_PRIVATE: i32 = 129;

    #[cfg(target_arch = "x86_64")]
    const SYS_FUTEX: c_long = 202;
    #[cfg(target_arch = "aarch64")]
    const SYS_FUTEX: c_long = 98;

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

    #[link(name = "c")]
    #[link(name = "pthread")]
    unsafe extern "C" {
        fn __errno_location() -> *mut i32;
        fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        fn _exit(status: i32) -> !;
        fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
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

    #[global_allocator]
    static GLOBAL_ALLOCATOR: LinuxLibcAllocator = LinuxLibcAllocator;

    /// `panic = "abort"` 下でビルド済み `liballoc` が参照する DWARF EH パーソナリティ関数スタブ
    #[unsafe(no_mangle)]
    pub extern "C" fn rust_eh_personality() {}

    /// `panic = "abort"` 下でビルド済み `liballoc` の到達不能クリーンアップパッドが参照するアンワインド再開スタブ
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
        pub fn new(value: T) -> Self {
            Self {
                state: AtomicU32::new(0),
                data: UnsafeCell::new(value),
            }
        }

        pub fn lock(&self) -> MutexGuard<'_, T> {
            raw_lock(&self.state);
            MutexGuard { mutex: self }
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
        pub fn new() -> Self {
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

        pub fn notify_one(&self) {
            self.seq.fetch_add(1, Ordering::Release);
            futex_wake(&self.seq, 1);
        }

        pub fn notify_all(&self) {
            self.seq.fetch_add(1, Ordering::Release);
            futex_wake(&self.seq, i32::MAX);
        }
    }
}

#[cfg(target_os = "windows")]
pub use windows::{
    Condvar, Mutex, MutexGuard, ThreadHandle, classify_os_error, exit_process, fill_random_bytes,
    now_micros, now_nanos, sleep_ms, spawn_thread, utc_now_nanos, write_stdout,
};

#[cfg(target_os = "linux")]
pub use linux::{
    Condvar, Mutex, MutexGuard, ThreadHandle, classify_os_error, exit_process, fill_random_bytes,
    now_micros, now_nanos, sleep_ms, spawn_thread, utc_now_nanos, write_stdout,
};

pub mod env;
pub mod fs;
pub mod net;
pub mod process;
pub mod tls;
