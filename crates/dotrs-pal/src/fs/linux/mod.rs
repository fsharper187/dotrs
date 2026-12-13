use super::FileOpenMode;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::{c_long, c_void};

mod ext;
pub use ext::*;
#[cfg(feature = "fs-watch")]
mod watch;
#[cfg(feature = "fs-watch")]
pub use watch::{RawFsWatcher, WatchCancel};

pub(super) const AT_FDCWD: i32 = -100;
const AT_STATX_SYNC_AS_STAT: i32 = 0x0000;
const AT_EMPTY_PATH: i32 = 0x1000;
pub(super) const STATX_TYPE: u32 = 0x0000_0001;
pub(super) const STATX_INO: u32 = 0x0000_0100;
pub(super) const STATX_SIZE: u32 = 0x0000_0200;

pub(super) const S_IFMT: u16 = 0o170000;
pub(super) const S_IFREG: u16 = 0o100000;
pub(super) const S_IFDIR: u16 = 0o040000;

pub(super) const O_RDONLY: i32 = 0;
const O_WRONLY: i32 = 1;
const O_RDWR: i32 = 2;
const O_CREAT: i32 = 0o100;
const O_EXCL: i32 = 0o200;
const O_TRUNC: i32 = 0o1000;
const O_APPEND: i32 = 0o2000;
pub(super) const O_CLOEXEC: i32 = 0o2000000;

const SEEK_SET: i32 = 0;
const SEEK_CUR: i32 = 1;
const SEEK_END: i32 = 2;

pub(super) const EINTR: i32 = 4;
pub(super) const EIO: u32 = 5;
const EAGAIN: i32 = 11;
const EEXIST: u32 = 17;
const EXDEV: u32 = 18;
const EISDIR: u32 = 21;
pub(super) const EINVAL: u32 = 22;
const EROFS: i32 = 30;
const ENOTEMPTY: u32 = 39;

const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
const LOCK_UN: i32 = 8;

const MAX_IO_CHUNK: usize = 0x7FFF_F000;
const COPY_BUF_LEN: usize = 65_536;

#[cfg(target_arch = "x86_64")]
const SYS_STATX: c_long = 332;
#[cfg(target_arch = "aarch64")]
const SYS_STATX: c_long = 291;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct StatxTimestamp {
    pub(super) tv_sec: i64,
    pub(super) tv_nsec: u32,
    _reserved: i32,
}

#[repr(C)]
pub(super) struct Statx {
    pub(super) stx_mask: u32,
    _stx_blksize: u32,
    _stx_attributes: u64,
    _stx_nlink: u32,
    _stx_uid: u32,
    _stx_gid: u32,
    pub(super) stx_mode: u16,
    _spare0: [u16; 1],
    pub(super) stx_ino: u64,
    pub(super) stx_size: u64,
    _stx_blocks: u64,
    _stx_attributes_mask: u64,
    _stx_atime: StatxTimestamp,
    pub(super) stx_btime: StatxTimestamp,
    _stx_ctime: StatxTimestamp,
    pub(super) stx_mtime: StatxTimestamp,
    _stx_rdev_major: u32,
    _stx_rdev_minor: u32,
    pub(super) stx_dev_major: u32,
    pub(super) stx_dev_minor: u32,
    _stx_mnt_id: u64,
    _stx_dio_mem_align: u32,
    _stx_dio_offset_align: u32,
    _spare3: [u64; 12],
}

const _: [(); 256] = [(); core::mem::size_of::<Statx>()];

pub(super) mod ffi {
    use core::ffi::{c_long, c_void};

    #[link(name = "c")]
    unsafe extern "C" {
        pub fn __errno_location() -> *mut i32;
        pub fn open(pathname: *const u8, flags: i32, ...) -> i32;
        pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
        pub fn fsync(fd: i32) -> i32;
        pub fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
        pub fn ftruncate(fd: i32, length: i64) -> i32;
        pub fn flock(fd: i32, operation: i32) -> i32;
        pub fn close(fd: i32) -> i32;
        pub fn unlink(pathname: *const u8) -> i32;
        pub fn mkdir(pathname: *const u8, mode: u32) -> i32;
        pub fn rmdir(pathname: *const u8) -> i32;
        pub fn rename(oldpath: *const u8, newpath: *const u8) -> i32;
        pub fn getenv(name: *const u8) -> *const u8;
        pub fn syscall(num: c_long, ...) -> c_long;
    }
}

pub(super) fn last_errno() -> i32 {
    let ptr = unsafe { ffi::__errno_location() };
    if ptr.is_null() { 0 } else { unsafe { *ptr } }
}

pub(super) fn last_error() -> u32 {
    let err = last_errno();
    if err > 0 { err as u32 } else { EIO }
}

pub(super) fn to_c_path(path: &str) -> Result<Vec<u8>, u32> {
    if path.is_empty() || path.as_bytes().contains(&0) {
        return Err(EINVAL);
    }
    let mut buf = Vec::with_capacity(path.len().saturating_add(1));
    buf.extend_from_slice(path.as_bytes());
    buf.push(0);
    Ok(buf)
}

pub(super) fn statx_raw(
    dirfd: i32,
    c_path: *const u8,
    flags: i32,
    mask: u32,
) -> Result<Statx, u32> {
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

pub(super) fn open_fd(c_path: &[u8], flags: i32, mode: u32) -> Result<i32, u32> {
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
            FileOpenMode::CreateNewRw => O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC,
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

    /// ファイルポインタ位置を移動せずにファイル長を指定サイズへトランケート／拡張します。
    pub fn set_len(&self, size: u64) -> Result<(), u32> {
        let len = i64::try_from(size).map_err(|_| EINVAL)?;
        loop {
            let rc = unsafe { ffi::ftruncate(self.fd, len) };
            if rc == 0 {
                return Ok(());
            }
            if last_errno() != EINTR {
                return Err(last_error());
            }
        }
    }

    fn flock_op(&self, op: i32) -> Result<(), u32> {
        loop {
            let rc = unsafe { ffi::flock(self.fd, op) };
            if rc == 0 {
                return Ok(());
            }
            if last_errno() != EINTR {
                return Err(last_error());
            }
        }
    }

    fn try_flock_op(&self, op: i32) -> Result<bool, u32> {
        loop {
            let rc = unsafe { ffi::flock(self.fd, op | LOCK_NB) };
            if rc == 0 {
                return Ok(true);
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            if err == EAGAIN {
                return Ok(false);
            }
            return Err(if err > 0 { err as u32 } else { EIO });
        }
    }

    /// ブロッキングで排他ロックを取得します。
    pub fn lock_exclusive(&self) -> Result<(), u32> {
        self.flock_op(LOCK_EX)
    }

    /// ノンブロッキングで排他ロックの取得を試みます（競合時は `Ok(false)`）。
    pub fn try_lock_exclusive(&self) -> Result<bool, u32> {
        self.try_flock_op(LOCK_EX)
    }

    /// ブロッキングで共有ロックを取得します。
    pub fn lock_shared(&self) -> Result<(), u32> {
        self.flock_op(LOCK_SH)
    }

    /// ノンブロッキングで共有ロックの取得を試みます（競合時は `Ok(false)`）。
    pub fn try_lock_shared(&self) -> Result<bool, u32> {
        self.try_flock_op(LOCK_SH)
    }

    /// 保持しているファイルロックを解放します。
    pub fn unlock(&self) -> Result<(), u32> {
        self.flock_op(LOCK_UN)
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
