#![no_std]
#![allow(non_snake_case)]

#[cfg(target_os = "windows")]
mod windows {
    use core::alloc::{GlobalAlloc, Layout};
    use core::ffi::c_void;

    type Handle = *mut c_void;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;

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
pub use windows::{exit_process, now_micros, write_stdout};
