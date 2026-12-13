use super::{FileOpenMode, PalFileKind};
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;

mod ext;
pub use ext::*;
#[cfg(feature = "fs-watch")]
mod watch;
#[cfg(feature = "fs-watch")]
pub use watch::{RawFsWatcher, WatchCancel};

pub(super) type Handle = *mut c_void;

pub(super) const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
pub(super) const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
pub(super) const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
pub(super) const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
pub(super) const FILE_ATTRIBUTE_DEVICE: u32 = 0x0000_0040;
pub(super) const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
pub(super) const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_APPEND_DATA: u32 = 0x0000_0004;

pub(super) const FILE_SHARE_READ: u32 = 0x0000_0001;
pub(super) const FILE_SHARE_WRITE: u32 = 0x0000_0002;
pub(super) const FILE_SHARE_DELETE: u32 = 0x0000_0004;

const CREATE_NEW: u32 = 1;
const CREATE_ALWAYS: u32 = 2;
pub(super) const OPEN_EXISTING: u32 = 3;
const OPEN_ALWAYS: u32 = 4;

const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
const MOVEFILE_COPY_ALLOWED: u32 = 0x0000_0002;

const FILE_END_OF_FILE_INFO_CLASS: i32 = 6;
pub(super) const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_LOCK_VIOLATION: u32 = 33;
pub(super) const ERROR_IO_PENDING: u32 = 997;
const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
const MAX_IO_CHUNK: usize = 0x7FFF_FFFF;

#[repr(C)]
struct FILE_END_OF_FILE_INFO {
    EndOfFile: i64,
}

#[repr(C)]
pub(super) struct OVERLAPPED {
    Internal: usize,
    InternalHigh: usize,
    Offset: u32,
    OffsetHigh: u32,
    pub(super) hEvent: Handle,
}

pub(super) const fn zero_overlapped() -> OVERLAPPED {
    OVERLAPPED {
        Internal: 0,
        InternalHigh: 0,
        Offset: 0,
        OffsetHigh: 0,
        hEvent: core::ptr::null_mut(),
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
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
    fn FlushFileBuffers(hFile: Handle) -> i32;
    fn SetFilePointerEx(
        hFile: Handle,
        liDistanceToMove: i64,
        lpNewFilePointer: *mut i64,
        dwMoveMethod: u32,
    ) -> i32;
    fn GetFileSizeEx(hFile: Handle, lpFileSize: *mut i64) -> i32;
    fn SetFileInformationByHandle(
        hFile: Handle,
        FileInformationClass: i32,
        lpFileInformation: *const c_void,
        dwBufferSize: u32,
    ) -> i32;
    fn LockFileEx(
        hFile: Handle,
        dwFlags: u32,
        dwReserved: u32,
        nNumberOfBytesToLockLow: u32,
        nNumberOfBytesToLockHigh: u32,
        lpOverlapped: *mut OVERLAPPED,
    ) -> i32;
    fn UnlockFileEx(
        hFile: Handle,
        dwReserved: u32,
        nNumberOfBytesToUnlockLow: u32,
        nNumberOfBytesToUnlockHigh: u32,
        lpOverlapped: *mut OVERLAPPED,
    ) -> i32;
    pub(super) fn CloseHandle(hObject: Handle) -> i32;
    pub(super) fn GetFileAttributesW(lpFileName: *const u16) -> u32;
    fn DeleteFileW(lpFileName: *const u16) -> i32;
    fn CreateDirectoryW(lpPathName: *const u16, lpSecurityAttributes: *mut c_void) -> i32;
    fn RemoveDirectoryW(lpPathName: *const u16) -> i32;
    fn MoveFileExW(lpExistingFileName: *const u16, lpNewFileName: *const u16, dwFlags: u32) -> i32;
    fn CopyFileW(
        lpExistingFileName: *const u16,
        lpNewFileName: *const u16,
        bFailIfExists: i32,
    ) -> i32;
    fn GetTempPathW(nBufferLength: u32, lpBuffer: *mut u16) -> u32;
    pub(super) fn GetLastError() -> u32;
}

pub(super) fn last_error() -> u32 {
    unsafe { GetLastError() }
}

pub(super) fn to_wide_null(path: &str) -> Result<Vec<u16>, u32> {
    if path.is_empty() || path.as_bytes().contains(&0) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut wide: Vec<u16> = path.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// OS ファイルハンドル（スコープを抜けると自動的に CloseHandle されます）
pub struct RawFile {
    handle: Handle,
}

unsafe impl Send for RawFile {}
unsafe impl Sync for RawFile {}

impl RawFile {
    pub fn open(path: &str, mode: FileOpenMode) -> Result<Self, u32> {
        let wide = to_wide_null(path)?;
        let (access, disposition) = match mode {
            FileOpenMode::Read => (GENERIC_READ, OPEN_EXISTING),
            FileOpenMode::Create => (GENERIC_WRITE, CREATE_ALWAYS),
            FileOpenMode::CreateNew => (GENERIC_WRITE, CREATE_NEW),
            FileOpenMode::CreateNewRw => (GENERIC_READ | GENERIC_WRITE, CREATE_NEW),
            FileOpenMode::OpenOrCreate => (GENERIC_READ | GENERIC_WRITE, OPEN_ALWAYS),
            FileOpenMode::Append => (FILE_APPEND_DATA, OPEN_ALWAYS),
        };
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                share,
                core::ptr::null_mut(),
                disposition,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            Err(last_error())
        } else {
            Ok(Self { handle })
        }
    }

    pub fn read(&self, buf: &mut [u8]) -> Result<usize, u32> {
        if buf.is_empty() {
            return Ok(0);
        }
        let to_read = buf.len().min(MAX_IO_CHUNK) as u32;
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            ReadFile(
                self.handle,
                buf.as_mut_ptr(),
                to_read,
                &mut read_bytes,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            Err(last_error())
        } else {
            Ok(read_bytes as usize)
        }
    }

    pub fn write(&self, buf: &[u8]) -> Result<usize, u32> {
        if buf.is_empty() {
            return Ok(0);
        }
        let to_write = buf.len().min(MAX_IO_CHUNK) as u32;
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                self.handle,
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
        let ok = unsafe { FlushFileBuffers(self.handle) };
        if ok == 0 { Err(last_error()) } else { Ok(()) }
    }

    pub fn seek(&self, offset: i64, method: u32) -> Result<u64, u32> {
        let mut new_pos: i64 = 0;
        let ok = unsafe { SetFilePointerEx(self.handle, offset, &mut new_pos, method) };
        if ok == 0 {
            Err(last_error())
        } else if new_pos < 0 {
            Err(ERROR_INVALID_PARAMETER)
        } else {
            Ok(new_pos as u64)
        }
    }

    pub fn len(&self) -> Result<u64, u32> {
        let mut size: i64 = 0;
        let ok = unsafe { GetFileSizeEx(self.handle, &mut size) };
        if ok == 0 {
            Err(last_error())
        } else if size < 0 {
            Err(ERROR_INVALID_PARAMETER)
        } else {
            Ok(size as u64)
        }
    }

    /// ファイルポインタ位置を移動せずにファイル長を指定サイズへトランケート／拡張します。
    pub fn set_len(&self, size: u64) -> Result<(), u32> {
        let eof = i64::try_from(size).map_err(|_| ERROR_INVALID_PARAMETER)?;
        let info = FILE_END_OF_FILE_INFO { EndOfFile: eof };
        let ok = unsafe {
            SetFileInformationByHandle(
                self.handle,
                FILE_END_OF_FILE_INFO_CLASS,
                &info as *const FILE_END_OF_FILE_INFO as *const c_void,
                core::mem::size_of::<FILE_END_OF_FILE_INFO>() as u32,
            )
        };
        if ok == 0 { Err(last_error()) } else { Ok(()) }
    }

    /// ブロッキングで排他ロックを取得します。
    pub fn lock_exclusive(&self) -> Result<(), u32> {
        let mut ov = zero_overlapped();
        let ok = unsafe {
            LockFileEx(
                self.handle,
                LOCKFILE_EXCLUSIVE_LOCK,
                0,
                u32::MAX,
                u32::MAX,
                &mut ov,
            )
        };
        if ok == 0 { Err(last_error()) } else { Ok(()) }
    }

    /// ノンブロッキングで排他ロックの取得を試みます（競合時は `Ok(false)`）。
    pub fn try_lock_exclusive(&self) -> Result<bool, u32> {
        let mut ov = zero_overlapped();
        let ok = unsafe {
            LockFileEx(
                self.handle,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                u32::MAX,
                u32::MAX,
                &mut ov,
            )
        };
        if ok != 0 {
            return Ok(true);
        }
        let err = last_error();
        if err == ERROR_LOCK_VIOLATION || err == ERROR_IO_PENDING {
            Ok(false)
        } else {
            Err(err)
        }
    }

    /// ブロッキングで共有ロックを取得します。
    pub fn lock_shared(&self) -> Result<(), u32> {
        let mut ov = zero_overlapped();
        let ok = unsafe { LockFileEx(self.handle, 0, 0, u32::MAX, u32::MAX, &mut ov) };
        if ok == 0 { Err(last_error()) } else { Ok(()) }
    }

    /// ノンブロッキングで共有ロックの取得を試みます（競合時は `Ok(false)`）。
    pub fn try_lock_shared(&self) -> Result<bool, u32> {
        let mut ov = zero_overlapped();
        let ok = unsafe {
            LockFileEx(
                self.handle,
                LOCKFILE_FAIL_IMMEDIATELY,
                0,
                u32::MAX,
                u32::MAX,
                &mut ov,
            )
        };
        if ok != 0 {
            return Ok(true);
        }
        let err = last_error();
        if err == ERROR_LOCK_VIOLATION || err == ERROR_IO_PENDING {
            Ok(false)
        } else {
            Err(err)
        }
    }

    /// 保持しているファイルロックを解放します。
    pub fn unlock(&self) -> Result<(), u32> {
        let mut ov = zero_overlapped();
        let ok = unsafe { UnlockFileEx(self.handle, 0, u32::MAX, u32::MAX, &mut ov) };
        if ok == 0 { Err(last_error()) } else { Ok(()) }
    }
}

impl Drop for RawFile {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.handle);
            }
            self.handle = core::ptr::null_mut();
        }
    }
}

pub(super) fn file_attributes(path: &str) -> Option<u32> {
    let wide = to_wide_null(path).ok()?;
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        None
    } else {
        Some(attrs)
    }
}

pub fn exists(path: &str) -> bool {
    match file_attributes(path) {
        Some(attrs) if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 => ext::metadata(path).is_ok(),
        Some(_) => true,
        None => false,
    }
}

pub fn is_file(path: &str) -> bool {
    match file_attributes(path) {
        Some(attrs) if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 => {
            matches!(ext::metadata(path), Ok(meta) if meta.kind == PalFileKind::File)
        }
        Some(attrs) => (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE)) == 0,
        None => false,
    }
}

pub fn is_dir(path: &str) -> bool {
    match file_attributes(path) {
        Some(attrs) if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 => {
            matches!(ext::metadata(path), Ok(meta) if meta.kind == PalFileKind::Directory)
        }
        Some(attrs) => (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0,
        None => false,
    }
}

pub fn delete_file(path: &str) -> Result<(), u32> {
    let wide = to_wide_null(path)?;
    let ok = unsafe { DeleteFileW(wide.as_ptr()) };
    if ok == 0 { Err(last_error()) } else { Ok(()) }
}

pub fn create_dir(path: &str) -> Result<(), u32> {
    let wide = to_wide_null(path)?;
    let ok = unsafe { CreateDirectoryW(wide.as_ptr(), core::ptr::null_mut()) };
    if ok == 0 { Err(last_error()) } else { Ok(()) }
}

pub fn remove_dir(path: &str) -> Result<(), u32> {
    let wide = to_wide_null(path)?;
    let ok = unsafe { RemoveDirectoryW(wide.as_ptr()) };
    if ok == 0 { Err(last_error()) } else { Ok(()) }
}

pub fn rename(from: &str, to: &str) -> Result<(), u32> {
    let wide_from = to_wide_null(from)?;
    let wide_to = to_wide_null(to)?;
    let ok = unsafe {
        MoveFileExW(
            wide_from.as_ptr(),
            wide_to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED,
        )
    };
    if ok == 0 { Err(last_error()) } else { Ok(()) }
}

pub fn copy_file(from: &str, to: &str, overwrite: bool) -> Result<(), u32> {
    let wide_from = to_wide_null(from)?;
    let wide_to = to_wide_null(to)?;
    let fail_if_exists = if overwrite { 0 } else { 1 };
    let ok = unsafe { CopyFileW(wide_from.as_ptr(), wide_to.as_ptr(), fail_if_exists) };
    if ok == 0 { Err(last_error()) } else { Ok(()) }
}

pub fn temp_dir() -> Result<String, u32> {
    let mut buf = [0u16; 261];
    let len = unsafe { GetTempPathW(buf.len() as u32, buf.as_mut_ptr()) };
    if len == 0 {
        return Err(last_error());
    }
    if (len as usize) < buf.len() {
        return buf
            .get(..len as usize)
            .map(String::from_utf16_lossy)
            .ok_or(ERROR_INVALID_PARAMETER);
    }
    let mut dynamic = alloc::vec![0u16; (len as usize) + 1];
    let len2 = unsafe { GetTempPathW(dynamic.len() as u32, dynamic.as_mut_ptr()) };
    if len2 == 0 || (len2 as usize) >= dynamic.len() {
        return Err(last_error());
    }
    dynamic
        .get(..len2 as usize)
        .map(String::from_utf16_lossy)
        .ok_or(ERROR_INVALID_PARAMETER)
}
