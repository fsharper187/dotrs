#![no_std]
#![allow(non_snake_case)]

extern crate alloc;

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

        // 高精度タイマー用 API
        fn QueryPerformanceCounter(lpPerformanceCount: *mut i64) -> i32;
        fn QueryPerformanceFrequency(lpFrequency: *mut i64) -> i32;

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

    /// システム起動からの経過時間（マイクロ秒）を取得します。
    pub fn now_micros() -> u64 {
        unsafe {
            let mut counter: i64 = 0;
            let mut freq: i64 = 0;
            if QueryPerformanceCounter(&mut counter) == 0
                || QueryPerformanceFrequency(&mut freq) == 0
                || freq <= 0
            {
                return 0;
            }
            ((counter as u128) * 1_000_000 / (freq as u128)) as u64
        }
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

    /// Windows SRWLOCK を用いた排他ロック（ロック取得中は自動的に保護され、解放漏れが起きません）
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

        /// ロックを一時解放して通知が来るまで待機し、起きたらロックを再取得して返します。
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

        /// 待機中のスレッドを 1 つ起こします。
        pub fn notify_one(&self) {
            unsafe {
                WakeConditionVariable(self.inner.get());
            }
        }

        /// 待機中のすべてのスレッドを起こします。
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

    #[unsafe(no_mangle)]
    pub extern "C" fn __CxxFrameHandler3() -> i32 {
        0
    }

    #[unsafe(no_mangle)]
    pub static _fltused: i32 = 0;
}

#[cfg(target_os = "windows")]
pub use windows::{
    Condvar, Mutex, MutexGuard, ThreadHandle, exit_process, now_micros, sleep_ms, spawn_thread,
    write_stdout,
};
