#![no_std]
#![allow(non_snake_case)]

#[cfg(target_os = "windows")]
mod windows {
    type Handle = *mut core::ffi::c_void;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(nStdHandle: u32) -> Handle;
        fn WriteFile(
            hFile: Handle,
            lpBuffer: *const u8,
            nNumberOfBytesToWrite: u32,
            lpNumberOfBytesWritten: *mut u32,
            lpOverlapped: *mut core::ffi::c_void,
        ) -> i32;
        fn ExitProcess(uExitCode: u32) -> !;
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

// no_std 環境でコンパイラが暗黙的に要求する基本メモリ操作関数
    #[no_mangle]
    pub unsafe extern "C" fn memcpy(
        dest: *mut core::ffi::c_void,
        src: *const core::ffi::c_void,
        n: usize,
    ) -> *mut core::ffi::c_void {
        let d = dest as *mut u8;
        let s = src as *const u8;
        let mut i = 0;
        while i < n {
            *d.add(i) = *s.add(i);
            i += 1;
        }
        dest
    }

    #[no_mangle]
    pub unsafe extern "C" fn memset(
        s: *mut core::ffi::c_void,
        c: i32,
        n: usize,
    ) -> *mut core::ffi::c_void {
        let p = s as *mut u8;
        let mut i = 0;
        while i < n {
            *p.add(i) = c as u8;
            i += 1;
        }
        s
    }

    #[no_mangle]
    pub unsafe extern "C" fn memcmp(
        s1: *const core::ffi::c_void,
        s2: *const core::ffi::c_void,
        n: usize,
    ) -> i32 {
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

    // Windows (MSVC) リンカがプリビルド済み core とリンクする際に要求するシンボル
    #[no_mangle]
    pub extern "C" fn __CxxFrameHandler3() -> i32 {
        0
    }

    // 将来 f32 / f64（浮動小数点）を使った際に同じ LNK2001 が起きるのを防ぐ定義
    #[no_mangle]
    pub static _fltused: i32 = 0;
}

#[cfg(target_os = "windows")]
pub use windows::{exit_process, write_stdout};
