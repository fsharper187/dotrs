/// ファイルを開く際のモード指定
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileOpenMode {
    Read,
    Create,
    CreateNew,
    OpenOrCreate,
    Append,
}

#[cfg(target_os = "windows")]
mod windows {
    use super::FileOpenMode;
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::ffi::c_void;

    pub const MAIN_SEPARATOR: char = '\\';

    type Handle = *mut c_void;

    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_APPEND_DATA: u32 = 0x0000_0004;

    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;

    const CREATE_NEW: u32 = 1;
    const CREATE_ALWAYS: u32 = 2;
    const OPEN_EXISTING: u32 = 3;
    const OPEN_ALWAYS: u32 = 4;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_COPY_ALLOWED: u32 = 0x0000_0002;

    const ERROR_INVALID_PARAMETER: u32 = 87;
    const MAX_IO_CHUNK: usize = 0x7FFF_FFFF;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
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
        fn CloseHandle(hObject: Handle) -> i32;
        fn GetFileAttributesW(lpFileName: *const u16) -> u32;
        fn DeleteFileW(lpFileName: *const u16) -> i32;
        fn CreateDirectoryW(lpPathName: *const u16, lpSecurityAttributes: *mut c_void) -> i32;
        fn RemoveDirectoryW(lpPathName: *const u16) -> i32;
        fn MoveFileExW(
            lpExistingFileName: *const u16,
            lpNewFileName: *const u16,
            dwFlags: u32,
        ) -> i32;
        fn CopyFileW(
            lpExistingFileName: *const u16,
            lpNewFileName: *const u16,
            bFailIfExists: i32,
        ) -> i32;
        fn GetTempPathW(nBufferLength: u32, lpBuffer: *mut u16) -> u32;
        fn GetLastError() -> u32;
    }

    fn last_error() -> u32 {
        unsafe { GetLastError() }
    }

    fn to_wide_null(path: &str) -> Result<Vec<u16>, u32> {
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

    fn file_attributes(path: &str) -> Option<u32> {
        let wide = to_wide_null(path).ok()?;
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            None
        } else {
            Some(attrs)
        }
    }

    pub fn exists(path: &str) -> bool {
        file_attributes(path).is_some()
    }

    pub fn is_file(path: &str) -> bool {
        match file_attributes(path) {
            Some(attrs) => (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0,
            None => false,
        }
    }

    pub fn is_dir(path: &str) -> bool {
        match file_attributes(path) {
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
            return Ok(String::from_utf16_lossy(&buf[..len as usize]));
        }
        let mut dynamic = alloc::vec![0u16; (len as usize) + 1];
        let len2 = unsafe { GetTempPathW(dynamic.len() as u32, dynamic.as_mut_ptr()) };
        if len2 == 0 || (len2 as usize) >= dynamic.len() {
            return Err(last_error());
        }
        Ok(String::from_utf16_lossy(&dynamic[..len2 as usize]))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::FileOpenMode;
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::ffi::{c_long, c_void};

    pub const MAIN_SEPARATOR: char = '/';

    const AT_FDCWD: i32 = -100;
    const AT_STATX_SYNC_AS_STAT: i32 = 0x0000;
    const AT_EMPTY_PATH: i32 = 0x1000;
    const STATX_TYPE: u32 = 0x0000_0001;
    const STATX_INO: u32 = 0x0000_0100;
    const STATX_SIZE: u32 = 0x0000_0200;

    const S_IFMT: u16 = 0o170000;
    const S_IFREG: u16 = 0o100000;
    const S_IFDIR: u16 = 0o040000;

    const O_RDONLY: i32 = 0;
    const O_WRONLY: i32 = 1;
    const O_RDWR: i32 = 2;
    const O_CREAT: i32 = 0o100;
    const O_EXCL: i32 = 0o200;
    const O_TRUNC: i32 = 0o1000;
    const O_APPEND: i32 = 0o2000;
    const O_CLOEXEC: i32 = 0o2000000;

    const SEEK_SET: i32 = 0;
    const SEEK_CUR: i32 = 1;
    const SEEK_END: i32 = 2;

    const EINTR: i32 = 4;
    const EIO: u32 = 5;
    const EEXIST: u32 = 17;
    const EXDEV: u32 = 18;
    const EISDIR: u32 = 21;
    const EINVAL: u32 = 22;
    const EROFS: i32 = 30;
    const ENOTEMPTY: u32 = 39;

    const MAX_IO_CHUNK: usize = 0x7FFF_F000;
    const COPY_BUF_LEN: usize = 65_536;

    #[cfg(target_arch = "x86_64")]
    const SYS_STATX: c_long = 332;
    #[cfg(target_arch = "aarch64")]
    const SYS_STATX: c_long = 291;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct StatxTimestamp {
        _tv_sec: i64,
        _tv_nsec: u32,
        _reserved: i32,
    }

    #[repr(C)]
    struct Statx {
        _stx_mask: u32,
        _stx_blksize: u32,
        _stx_attributes: u64,
        _stx_nlink: u32,
        _stx_uid: u32,
        _stx_gid: u32,
        stx_mode: u16,
        _spare0: [u16; 1],
        stx_ino: u64,
        stx_size: u64,
        _stx_blocks: u64,
        _stx_attributes_mask: u64,
        _stx_atime: StatxTimestamp,
        _stx_btime: StatxTimestamp,
        _stx_ctime: StatxTimestamp,
        _stx_mtime: StatxTimestamp,
        _stx_rdev_major: u32,
        _stx_rdev_minor: u32,
        stx_dev_major: u32,
        stx_dev_minor: u32,
        _stx_mnt_id: u64,
        _stx_dio_mem_align: u32,
        _stx_dio_offset_align: u32,
        _spare3: [u64; 12],
    }

    const _: [(); 256] = [(); core::mem::size_of::<Statx>()];

    mod ffi {
        use core::ffi::{c_long, c_void};

        #[link(name = "c")]
        unsafe extern "C" {
            pub fn __errno_location() -> *mut i32;
            pub fn open(pathname: *const u8, flags: i32, ...) -> i32;
            pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
            pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
            pub fn fsync(fd: i32) -> i32;
            pub fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
            pub fn close(fd: i32) -> i32;
            pub fn unlink(pathname: *const u8) -> i32;
            pub fn mkdir(pathname: *const u8, mode: u32) -> i32;
            pub fn rmdir(pathname: *const u8) -> i32;
            pub fn rename(oldpath: *const u8, newpath: *const u8) -> i32;
            pub fn getenv(name: *const u8) -> *const u8;
            pub fn syscall(num: c_long, ...) -> c_long;
        }
    }

    fn last_errno() -> i32 {
        let ptr = unsafe { ffi::__errno_location() };
        if ptr.is_null() { 0 } else { unsafe { *ptr } }
    }

    fn last_error() -> u32 {
        let err = last_errno();
        if err > 0 { err as u32 } else { EIO }
    }

    fn to_c_path(path: &str) -> Result<Vec<u8>, u32> {
        if path.is_empty() || path.as_bytes().contains(&0) {
            return Err(EINVAL);
        }
        let mut buf = Vec::with_capacity(path.len().saturating_add(1));
        buf.extend_from_slice(path.as_bytes());
        buf.push(0);
        Ok(buf)
    }

    fn statx_raw(dirfd: i32, c_path: *const u8, flags: i32, mask: u32) -> Result<Statx, u32> {
        let mut stx = core::mem::MaybeUninit::<Statx>::zeroed();
        loop {
            let rc = unsafe {
                ffi::syscall(
                    SYS_STATX,
                    dirfd as c_long,
                    c_path,
                    flags as c_long,
                    mask as c_long,
                    stx.as_mut_ptr(),
                )
            };
            if rc == 0 {
                return Ok(unsafe { stx.assume_init() });
            }
            if last_errno() != EINTR {
                return Err(last_error());
            }
        }
    }

    fn statx_path(path: &str, mask: u32) -> Result<Statx, u32> {
        let c_path = to_c_path(path)?;
        statx_raw(AT_FDCWD, c_path.as_ptr(), AT_STATX_SYNC_AS_STAT, mask)
    }

    fn statx_fd(fd: i32, mask: u32) -> Result<Statx, u32> {
        statx_raw(fd, b"\0".as_ptr(), AT_EMPTY_PATH, mask)
    }

    fn open_fd(c_path: &[u8], flags: i32, mode: u32) -> Result<i32, u32> {
        loop {
            let fd = unsafe { ffi::open(c_path.as_ptr(), flags, mode) };
            if fd >= 0 {
                return Ok(fd);
            }
            if last_errno() != EINTR {
                return Err(last_error());
            }
        }
    }

    /// OS ファイルディスクリプタ（スコープを抜けると自動的に close されます）
    pub struct RawFile {
        fd: i32,
    }

    // fd は構築後から Drop まで不変であり、各操作の同期はカーネル側で行われる。
    unsafe impl Send for RawFile {}
    unsafe impl Sync for RawFile {}

    impl RawFile {
        pub fn open(path: &str, mode: FileOpenMode) -> Result<Self, u32> {
            let c_path = to_c_path(path)?;
            let flags = match mode {
                FileOpenMode::Read => O_RDONLY | O_CLOEXEC,
                FileOpenMode::Create => O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                FileOpenMode::CreateNew => O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                FileOpenMode::OpenOrCreate => O_RDWR | O_CREAT | O_CLOEXEC,
                FileOpenMode::Append => O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC,
            };
            let fd = open_fd(&c_path, flags, 0o666)?;
            Ok(Self { fd })
        }

        pub fn read(&self, buf: &mut [u8]) -> Result<usize, u32> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = buf.len().min(MAX_IO_CHUNK);
            loop {
                let n = unsafe { ffi::read(self.fd, buf.as_mut_ptr() as *mut c_void, len) };
                if n < 0 {
                    if last_errno() == EINTR {
                        continue;
                    }
                    return Err(last_error());
                }
                return usize::try_from(n).map_err(|_| EIO);
            }
        }

        pub fn write(&self, buf: &[u8]) -> Result<usize, u32> {
            if buf.is_empty() {
                return Ok(0);
            }
            let len = buf.len().min(MAX_IO_CHUNK);
            loop {
                let n = unsafe { ffi::write(self.fd, buf.as_ptr() as *const c_void, len) };
                if n < 0 {
                    if last_errno() == EINTR {
                        continue;
                    }
                    return Err(last_error());
                }
                return usize::try_from(n).map_err(|_| EIO);
            }
        }

        pub fn flush(&self) -> Result<(), u32> {
            loop {
                let rc = unsafe { ffi::fsync(self.fd) };
                if rc == 0 {
                    return Ok(());
                }
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                if err == (EINVAL as i32) || err == EROFS {
                    return Ok(());
                }
                return Err(if err > 0 { err as u32 } else { EIO });
            }
        }

        pub fn seek(&self, offset: i64, method: u32) -> Result<u64, u32> {
            let whence = match method {
                0 => SEEK_SET,
                1 => SEEK_CUR,
                2 => SEEK_END,
                _ => return Err(EINVAL),
            };
            let pos = unsafe { ffi::lseek(self.fd, offset, whence) };
            if pos < 0 {
                Err(last_error())
            } else {
                u64::try_from(pos).map_err(|_| EINVAL)
            }
        }

        pub fn len(&self) -> Result<u64, u32> {
            Ok(statx_fd(self.fd, STATX_SIZE)?.stx_size)
        }
    }

    impl Drop for RawFile {
        fn drop(&mut self) {
            if self.fd >= 0 {
                unsafe {
                    ffi::close(self.fd);
                }
                self.fd = -1;
            }
        }
    }

    pub fn exists(path: &str) -> bool {
        statx_path(path, STATX_TYPE).is_ok()
    }

    pub fn is_file(path: &str) -> bool {
        matches!(statx_path(path, STATX_TYPE), Ok(stx) if (stx.stx_mode & S_IFMT) == S_IFREG)
    }

    pub fn is_dir(path: &str) -> bool {
        matches!(statx_path(path, STATX_TYPE), Ok(stx) if (stx.stx_mode & S_IFMT) == S_IFDIR)
    }

    pub fn delete_file(path: &str) -> Result<(), u32> {
        let c_path = to_c_path(path)?;
        let rc = unsafe { ffi::unlink(c_path.as_ptr()) };
        if rc == 0 { Ok(()) } else { Err(last_error()) }
    }

    pub fn create_dir(path: &str) -> Result<(), u32> {
        let c_path = to_c_path(path)?;
        let rc = unsafe { ffi::mkdir(c_path.as_ptr(), 0o777) };
        if rc == 0 { Ok(()) } else { Err(last_error()) }
    }

    pub fn remove_dir(path: &str) -> Result<(), u32> {
        let c_path = to_c_path(path)?;
        let rc = unsafe { ffi::rmdir(c_path.as_ptr()) };
        if rc == 0 {
            Ok(())
        } else {
            let err = last_error();
            Err(if err == EEXIST { ENOTEMPTY } else { err })
        }
    }

    pub fn rename(from: &str, to: &str) -> Result<(), u32> {
        let c_from = to_c_path(from)?;
        let c_to = to_c_path(to)?;
        let rc = unsafe { ffi::rename(c_from.as_ptr(), c_to.as_ptr()) };
        if rc == 0 {
            return Ok(());
        }
        let err = last_error();
        if err == EXDEV {
            copy_file(from, to, true)?;
            delete_file(from)?;
            return Ok(());
        }
        Err(err)
    }

    pub fn copy_file(from: &str, to: &str, overwrite: bool) -> Result<(), u32> {
        let src = RawFile::open(from, FileOpenMode::Read)?;
        let src_stx = statx_fd(src.fd, STATX_TYPE | STATX_INO)?;
        if (src_stx.stx_mode & S_IFMT) == S_IFDIR {
            return Err(EISDIR);
        }
        if overwrite
            && let Ok(dst_stx) = statx_path(to, STATX_INO)
            && src_stx.stx_ino != 0
            && src_stx.stx_ino == dst_stx.stx_ino
            && src_stx.stx_dev_major == dst_stx.stx_dev_major
            && src_stx.stx_dev_minor == dst_stx.stx_dev_minor
        {
            return Err(EINVAL);
        }

        let dst_mode = if overwrite {
            FileOpenMode::Create
        } else {
            FileOpenMode::CreateNew
        };
        let dst = RawFile::open(to, dst_mode)?;

        let mut buf = alloc::vec![0u8; COPY_BUF_LEN];
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let Some(mut remaining) = buf.get(..n) else {
                return Err(EIO);
            };
            while !remaining.is_empty() {
                let written = dst.write(remaining)?;
                if written == 0 {
                    return Err(EIO);
                }
                let Some(rest) = remaining.get(written..) else {
                    return Err(EIO);
                };
                remaining = rest;
            }
        }
        Ok(())
    }

    pub fn temp_dir() -> Result<String, u32> {
        let ptr = unsafe { ffi::getenv(b"TMPDIR\0".as_ptr()) };
        if !ptr.is_null() {
            let mut len = 0usize;
            while unsafe { *ptr.add(len) } != 0 {
                len = len.saturating_add(1);
            }
            if len > 0 {
                let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
                return Ok(String::from_utf8_lossy(bytes).into_owned());
            }
        }
        Ok(String::from("/tmp/"))
    }
}

#[cfg(target_os = "windows")]
pub use windows::{
    MAIN_SEPARATOR, RawFile, copy_file, create_dir, delete_file, exists, is_dir, is_file,
    remove_dir, rename, temp_dir,
};

#[cfg(target_os = "linux")]
pub use linux::{
    MAIN_SEPARATOR, RawFile, copy_file, create_dir, delete_file, exists, is_dir, is_file,
    remove_dir, rename, temp_dir,
};
