use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;

pub(super) type Handle = *mut c_void;

pub(super) const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

pub(super) const STD_INPUT_HANDLE: u32 = -10i32 as u32;
pub(super) const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
pub(super) const STD_ERROR_HANDLE: u32 = -12i32 as u32;

pub(super) const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
pub(super) const DUPLICATE_SAME_ACCESS: u32 = 0x0000_0002;

pub(super) const GENERIC_READ: u32 = 0x8000_0000;
pub(super) const GENERIC_WRITE: u32 = 0x4000_0000;
pub(super) const FILE_SHARE_READ: u32 = 0x0000_0001;
pub(super) const FILE_SHARE_WRITE: u32 = 0x0000_0002;
pub(super) const OPEN_EXISTING: u32 = 3;
pub(super) const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

pub(super) const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
pub(super) const CREATE_SUSPENDED: u32 = 0x0000_0004;
pub(super) const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
pub(super) const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
pub(super) const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub(super) const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;

const WAIT_OBJECT_0: u32 = 0x0000_0000;
pub(super) const WAIT_TIMEOUT: u32 = 0x0000_0102;
const INFINITE: u32 = 0xFFFF_FFFF;

pub(super) const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_HANDLE_EOF: u32 = 38;
pub(super) const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_INVALID_FLAGS: u32 = 1004;
const ERROR_NO_UNICODE_TRANSLATION: u32 = 1113;

const CP_UTF8: u32 = 65001;
const MB_ERR_INVALID_CHARS: u32 = 0x0000_0008;
const MAX_IO_CHUNK: usize = 0x7FFF_FFFF;

pub(super) const JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS: i32 = 9;
pub(super) const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

#[repr(C)]
#[allow(dead_code)]
pub(super) struct SRWLOCK {
    pub(super) ptr: *mut c_void,
}

#[repr(C)]
pub(super) struct SECURITY_ATTRIBUTES {
    pub(super) nLength: u32,
    pub(super) lpSecurityDescriptor: *mut c_void,
    pub(super) bInheritHandle: i32,
}

#[repr(C)]
pub(super) struct STARTUPINFOW {
    pub(super) cb: u32,
    pub(super) lpReserved: *mut u16,
    pub(super) lpDesktop: *mut u16,
    pub(super) lpTitle: *mut u16,
    pub(super) dwX: u32,
    pub(super) dwY: u32,
    pub(super) dwXSize: u32,
    pub(super) dwYSize: u32,
    pub(super) dwXCountChars: u32,
    pub(super) dwYCountChars: u32,
    pub(super) dwFillAttribute: u32,
    pub(super) dwFlags: u32,
    pub(super) wShowWindow: u16,
    pub(super) cbReserved2: u16,
    pub(super) lpReserved2: *mut u8,
    pub(super) hStdInput: Handle,
    pub(super) hStdOutput: Handle,
    pub(super) hStdError: Handle,
}

#[repr(C)]
pub(super) struct STARTUPINFOEXW {
    pub(super) StartupInfo: STARTUPINFOW,
    pub(super) lpAttributeList: *mut c_void,
}

#[repr(C)]
pub(super) struct PROCESS_INFORMATION {
    pub(super) hProcess: Handle,
    pub(super) hThread: Handle,
    pub(super) dwProcessId: u32,
    pub(super) dwThreadId: u32,
}

#[repr(C)]
pub(super) struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    pub(super) PerProcessUserTimeLimit: i64,
    pub(super) PerJobUserTimeLimit: i64,
    pub(super) LimitFlags: u32,
    pub(super) MinimumWorkingSetSize: usize,
    pub(super) MaximumWorkingSetSize: usize,
    pub(super) ActiveProcessLimit: u32,
    pub(super) Affinity: usize,
    pub(super) PriorityClass: u32,
    pub(super) SchedulingClass: u32,
}

#[repr(C)]
pub(super) struct IO_COUNTERS {
    pub(super) ReadOperationCount: u64,
    pub(super) WriteOperationCount: u64,
    pub(super) OtherOperationCount: u64,
    pub(super) ReadTransferCount: u64,
    pub(super) WriteTransferCount: u64,
    pub(super) OtherTransferCount: u64,
}

#[repr(C)]
pub(super) struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    pub(super) BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION,
    pub(super) IoInfo: IO_COUNTERS,
    pub(super) ProcessMemoryLimit: usize,
    pub(super) JobMemoryLimit: usize,
    pub(super) PeakProcessMemoryUsed: usize,
    pub(super) PeakJobMemoryUsed: usize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    pub(super) fn GetLastError() -> u32;
    pub(super) fn CloseHandle(hObject: Handle) -> i32;
    pub(super) fn GetCurrentProcess() -> Handle;
    pub(super) fn GetStdHandle(nStdHandle: u32) -> Handle;
    pub(super) fn GetConsoleMode(hConsoleHandle: Handle, lpMode: *mut u32) -> i32;
    pub(super) fn DuplicateHandle(
        hSourceProcessHandle: Handle,
        hSourceHandle: Handle,
        hTargetProcessHandle: Handle,
        lpTargetHandle: *mut Handle,
        dwDesiredAccess: u32,
        bInheritHandle: i32,
        dwOptions: u32,
    ) -> i32;
    pub(super) fn CreatePipe(
        hReadPipe: *mut Handle,
        hWritePipe: *mut Handle,
        lpPipeAttributes: *const SECURITY_ATTRIBUTES,
        nSize: u32,
    ) -> i32;
    pub(super) fn SetHandleInformation(hObject: Handle, dwMask: u32, dwFlags: u32) -> i32;
    pub(super) fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *mut c_void,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: Handle,
    ) -> Handle;
    fn ReadFile(
        hFile: Handle,
        lpBuffer: *mut u8,
        nNumberOfBytesToRead: u32,
        lpNumberOfBytesRead: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> i32;
    fn WriteFile(
        hFile: Handle,
        lpBuffer: *const u8,
        nNumberOfBytesToWrite: u32,
        lpNumberOfBytesWritten: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> i32;

    pub(super) fn InitializeProcThreadAttributeList(
        lpAttributeList: *mut c_void,
        dwAttributeCount: u32,
        dwFlags: u32,
        lpSize: *mut usize,
    ) -> i32;
    pub(super) fn UpdateProcThreadAttribute(
        lpAttributeList: *mut c_void,
        dwFlags: u32,
        Attribute: usize,
        lpValue: *mut c_void,
        cbSize: usize,
        lpPreviousValue: *mut c_void,
        lpReturnSize: *mut usize,
    ) -> i32;
    pub(super) fn DeleteProcThreadAttributeList(lpAttributeList: *mut c_void);

    pub(super) fn CreateProcessW(
        lpApplicationName: *const u16,
        lpCommandLine: *mut u16,
        lpProcessAttributes: *const SECURITY_ATTRIBUTES,
        lpThreadAttributes: *const SECURITY_ATTRIBUTES,
        bInheritHandles: i32,
        dwCreationFlags: u32,
        lpEnvironment: *const c_void,
        lpCurrentDirectory: *const u16,
        lpStartupInfo: *const STARTUPINFOW,
        lpProcessInformation: *mut PROCESS_INFORMATION,
    ) -> i32;
    pub(super) fn ResumeThread(hThread: Handle) -> u32;
    pub(super) fn TerminateProcess(hProcess: Handle, uExitCode: u32) -> i32;
    pub(super) fn WaitForSingleObject(hHandle: Handle, dwMilliseconds: u32) -> u32;
    fn WaitForMultipleObjects(
        nCount: u32,
        lpHandles: *const Handle,
        bWaitAll: i32,
        dwMilliseconds: u32,
    ) -> u32;
    pub(super) fn GetExitCodeProcess(hProcess: Handle, lpExitCode: *mut u32) -> i32;

    fn CreateEventW(
        lpEventAttributes: *const SECURITY_ATTRIBUTES,
        bManualReset: i32,
        bInitialState: i32,
        lpName: *const u16,
    ) -> Handle;
    fn SetEvent(hEvent: Handle) -> i32;

    pub(super) fn CreateJobObjectW(
        lpJobAttributes: *const SECURITY_ATTRIBUTES,
        lpName: *const u16,
    ) -> Handle;
    pub(super) fn SetInformationJobObject(
        hJob: Handle,
        JobObjectInformationClass: i32,
        lpJobObjectInformation: *const c_void,
        cbJobObjectInformationLength: u32,
    ) -> i32;
    pub(super) fn AssignProcessToJobObject(hJob: Handle, hProcess: Handle) -> i32;

    pub(super) fn AcquireSRWLockExclusive(SRWLock: *mut SRWLOCK);
    pub(super) fn ReleaseSRWLockExclusive(SRWLock: *mut SRWLOCK);

    pub(super) fn CompareStringOrdinal(
        lpString1: *const u16,
        cchCount1: i32,
        lpString2: *const u16,
        cchCount2: i32,
        bIgnoreCase: i32,
    ) -> i32;
    fn GetConsoleOutputCP() -> u32;
    fn GetACP() -> u32;
    fn MultiByteToWideChar(
        CodePage: u32,
        dwFlags: u32,
        lpMultiByteStr: *const u8,
        cbMultiByte: i32,
        lpWideCharStr: *mut u16,
        cchWideChar: i32,
    ) -> i32;
}

pub(super) fn last_error() -> u32 {
    unsafe { GetLastError() }
}

pub(super) fn to_wide_null(s: &str) -> Result<Vec<u16>, u32> {
    if s.is_empty() || s.as_bytes().contains(&0) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

// ========================================================================
// RAII OS ハンドル補助
// ========================================================================

pub(super) struct OwnedHandle(pub(super) Handle);

impl OwnedHandle {
    fn is_valid(&self) -> bool {
        !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
    }

    pub(super) fn as_raw(&self) -> Handle {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.is_valid() {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = core::ptr::null_mut();
        }
    }
}

// ========================================================================
// 公開ラッパー型 (RawPipeReader / RawPipeWriter / WaitCancel / RawProcess)
// ========================================================================

pub struct RawPipeReader {
    pub(super) handle: OwnedHandle,
}

unsafe impl Send for RawPipeReader {}
unsafe impl Sync for RawPipeReader {}

impl RawPipeReader {
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, u32> {
        if buf.is_empty() {
            return Ok(0);
        }
        let to_read = buf.len().min(MAX_IO_CHUNK) as u32;
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            ReadFile(
                self.handle.as_raw(),
                buf.as_mut_ptr(),
                to_read,
                &mut read_bytes,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = last_error();
            if err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF {
                Ok(0)
            } else {
                Err(err)
            }
        } else {
            Ok(read_bytes as usize)
        }
    }
}

pub struct RawPipeWriter {
    pub(super) handle: OwnedHandle,
}

unsafe impl Send for RawPipeWriter {}
unsafe impl Sync for RawPipeWriter {}

impl RawPipeWriter {
    pub fn write(&self, buf: &[u8]) -> Result<usize, u32> {
        if buf.is_empty() {
            return Ok(0);
        }
        let to_write = buf.len().min(MAX_IO_CHUNK) as u32;
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                self.handle.as_raw(),
                buf.as_ptr(),
                to_write,
                &mut written,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            Err(last_error())
        } else {
            Ok(written as usize)
        }
    }

    pub fn flush(&self) -> Result<(), u32> {
        // 匿名パイプへの WriteFile は即座にカーネルバッファへ渡るため、
        // 読み取り完了待ちバリアとしてブロックする FlushFileBuffers は呼ばない。
        Ok(())
    }
}

/// `WaitForMultipleObjects` を即座に中断させるための手動リセットイベント
pub struct WaitCancel {
    event: OwnedHandle,
}

unsafe impl Send for WaitCancel {}
unsafe impl Sync for WaitCancel {}

impl WaitCancel {
    pub fn new() -> Result<Self, u32> {
        let h = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
        if h.is_null() {
            Err(last_error())
        } else {
            Ok(Self {
                event: OwnedHandle(h),
            })
        }
    }

    pub fn cancel(&self) {
        unsafe {
            SetEvent(self.event.as_raw());
        }
    }
}

pub struct RawProcess {
    pub(super) handle: OwnedHandle,
    pub(super) pid: u32,
}

unsafe impl Send for RawProcess {}
unsafe impl Sync for RawProcess {}

impl RawProcess {
    pub const fn id(&self) -> u32 {
        self.pid
    }

    fn read_exit_code(&self) -> Result<u32, u32> {
        let mut code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(self.handle.as_raw(), &mut code) };
        if ok == 0 { Err(last_error()) } else { Ok(code) }
    }

    pub fn wait_timeout_ms(&self, millis: u32) -> Result<Option<u32>, u32> {
        let status = unsafe { WaitForSingleObject(self.handle.as_raw(), millis) };
        match status {
            WAIT_OBJECT_0 => self.read_exit_code().map(Some),
            WAIT_TIMEOUT => Ok(None),
            _ => Err(last_error()),
        }
    }

    pub fn try_wait(&self) -> Result<Option<u32>, u32> {
        self.wait_timeout_ms(0)
    }

    pub fn wait_infinite(&self) -> Result<u32, u32> {
        let status = unsafe { WaitForSingleObject(self.handle.as_raw(), INFINITE) };
        if status == WAIT_OBJECT_0 {
            self.read_exit_code()
        } else {
            Err(last_error())
        }
    }

    pub fn wait_cancellable(&self, cancel: &WaitCancel) -> Result<Option<u32>, u32> {
        let handles = [self.handle.as_raw(), cancel.event.as_raw()];
        let status = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        if status == WAIT_OBJECT_0 {
            self.read_exit_code().map(Some)
        } else if status == WAIT_OBJECT_0 + 1 {
            Ok(None)
        } else {
            Err(last_error())
        }
    }

    pub fn kill(&self) -> Result<(), u32> {
        let ok = unsafe { TerminateProcess(self.handle.as_raw(), 1) };
        if ok != 0 {
            return Ok(());
        }
        let err = last_error();
        if err == ERROR_ACCESS_DENIED
            && unsafe { WaitForSingleObject(self.handle.as_raw(), 0) } == WAIT_OBJECT_0
        {
            Ok(())
        } else {
            Err(err)
        }
    }
}

// ========================================================================
// OS ネイティブ コードページ変換（外部テーブル不要・Shift-JIS 等対応）
// ========================================================================

pub fn console_code_page() -> u32 {
    let cp = unsafe { GetConsoleOutputCP() };
    if cp != 0 {
        cp
    } else {
        let acp = unsafe { GetACP() };
        if acp != 0 { acp } else { CP_UTF8 }
    }
}

pub fn decode_code_page(code_page: u32, bytes: &[u8], strict: bool) -> Result<String, u32> {
    if bytes.is_empty() {
        return Ok(String::new());
    }
    let Ok(cb_len) = i32::try_from(bytes.len()) else {
        return Err(ERROR_INVALID_PARAMETER);
    };

    let mut flags = if strict { MB_ERR_INVALID_CHARS } else { 0 };
    let mut wide_len = unsafe {
        MultiByteToWideChar(
            code_page,
            flags,
            bytes.as_ptr(),
            cb_len,
            core::ptr::null_mut(),
            0,
        )
    };
    if wide_len <= 0 && strict {
        let err = last_error();
        if err == ERROR_INVALID_FLAGS {
            flags = 0;
            wide_len = unsafe {
                MultiByteToWideChar(
                    code_page,
                    0,
                    bytes.as_ptr(),
                    cb_len,
                    core::ptr::null_mut(),
                    0,
                )
            };
        } else {
            return Err(err);
        }
    }
    if wide_len <= 0 {
        return Err(last_error());
    }

    let mut wide = vec![0u16; wide_len as usize];
    let written = unsafe {
        MultiByteToWideChar(
            code_page,
            flags,
            bytes.as_ptr(),
            cb_len,
            wide.as_mut_ptr(),
            wide_len,
        )
    };
    if written <= 0 {
        return Err(last_error());
    }
    wide.truncate(written as usize);
    if strict {
        String::from_utf16(&wide).map_err(|_| ERROR_NO_UNICODE_TRANSLATION)
    } else {
        Ok(String::from_utf16_lossy(&wide))
    }
}

mod diag;
mod spawn;
pub use diag::{current_resource_usage, is_running};
pub use spawn::spawn;
