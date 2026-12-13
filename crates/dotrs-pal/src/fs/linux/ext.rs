use super::{
    AT_FDCWD, EINTR, EINVAL, EIO, O_CLOEXEC, O_RDONLY, S_IFDIR, S_IFMT, S_IFREG, STATX_INO,
    STATX_SIZE, STATX_TYPE, Statx, StatxTimestamp, delete_file, ffi as base_ffi, last_errno,
    last_error, open_fd, statx_raw, to_c_path,
};
use crate::fs::{PalDirEntry, PalFileKind, PalMetadata, PalSpaceInfo};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::{c_long, c_ulong, c_void};

const AT_STATX_SYNC_AS_STAT: i32 = 0x0000;
const AT_SYMLINK_NOFOLLOW: i32 = 0x0100;

const STATX_MODE: u32 = 0x0000_0002;
const STATX_MTIME: u32 = 0x0000_0040;
const STATX_BTIME: u32 = 0x0000_0800;

const S_IFLNK: u16 = 0o120000;

const DT_UNKNOWN: u8 = 0;
const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;

const UTIME_OMIT: i64 = (1 << 30) - 2;
const ENOENT: u32 = 2;
const GETDENTS_BUF_LEN: usize = 8192;
const MAX_READLINK_LEN: usize = 1024 * 1024;

#[cfg(target_arch = "x86_64")]
const O_DIRECTORY: i32 = 0o200000;
#[cfg(target_arch = "aarch64")]
const O_DIRECTORY: i32 = 0o40000;

#[cfg(target_arch = "x86_64")]
const SYS_GETDENTS64: c_long = 217;
#[cfg(target_arch = "aarch64")]
const SYS_GETDENTS64: c_long = 61;

#[repr(C)]
#[derive(Clone, Copy)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[repr(C)]
struct Statvfs {
    f_bsize: c_ulong,
    f_frsize: c_ulong,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_favail: u64,
    f_fsid: c_ulong,
    f_flag: c_ulong,
    f_namemax: c_ulong,
    _pad: [u64; 5],
}

const _: [(); 128] = [(); core::mem::size_of::<Statvfs>()];

mod ext_ffi {
    use super::{Statvfs, Timespec};
    use core::ffi::c_void;

    #[link(name = "c")]
    unsafe extern "C" {
        pub fn chmod(pathname: *const u8, mode: u32) -> i32;
        pub fn utimensat(
            dirfd: i32,
            pathname: *const u8,
            times: *const Timespec,
            flags: i32,
        ) -> i32;
        pub fn link(oldpath: *const u8, newpath: *const u8) -> i32;
        pub fn symlink(target: *const u8, linkpath: *const u8) -> i32;
        pub fn readlink(pathname: *const u8, buf: *mut u8, bufsiz: usize) -> isize;
        pub fn realpath(path: *const u8, resolved_path: *mut u8) -> *mut u8;
        pub fn statvfs(path: *const u8, buf: *mut Statvfs) -> i32;
        pub fn free(ptr: *mut c_void);
    }
}

struct DirFd(i32);

impl Drop for DirFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                base_ffi::close(self.0);
            }
            self.0 = -1;
        }
    }
}

struct CHeapPtr(*mut u8);

impl Drop for CHeapPtr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                ext_ffi::free(self.0 as *mut c_void);
            }
            self.0 = core::ptr::null_mut();
        }
    }
}

fn timestamp_to_nanos(ts: StatxTimestamp) -> Option<i128> {
    (ts.tv_sec as i128)
        .checked_mul(1_000_000_000)?
        .checked_add(ts.tv_nsec as i128)
}

fn kind_from_mode(mode: u16) -> PalFileKind {
    match mode & S_IFMT {
        S_IFREG => PalFileKind::File,
        S_IFDIR => PalFileKind::Directory,
        S_IFLNK => PalFileKind::Symlink,
        _ => PalFileKind::Other,
    }
}

fn stx_to_metadata(stx: &Statx) -> PalMetadata {
    let kind = kind_from_mode(stx.stx_mode);
    let is_symlink = kind == PalFileKind::Symlink;
    let modified_unix_nanos = if (stx.stx_mask & STATX_MTIME) != 0 {
        timestamp_to_nanos(stx.stx_mtime)
    } else {
        None
    };
    let created_unix_nanos = if (stx.stx_mask & STATX_BTIME) != 0 {
        timestamp_to_nanos(stx.stx_btime)
    } else {
        None
    };
    let size = if kind == PalFileKind::File {
        stx.stx_size
    } else {
        0
    };
    PalMetadata {
        kind,
        is_symlink,
        size,
        readonly: !is_symlink && (stx.stx_mode & 0o222) == 0,
        modified_unix_nanos,
        created_unix_nanos,
        dev: ((stx.stx_dev_major as u64) << 32) | (stx.stx_dev_minor as u64),
        ino: stx.stx_ino,
    }
}

fn statx_meta_with_flags(path: &str, flags: i32) -> Result<PalMetadata, u32> {
    let c_path = to_c_path(path)?;
    let mask = STATX_TYPE | STATX_MODE | STATX_SIZE | STATX_MTIME | STATX_BTIME | STATX_INO;
    let stx = statx_raw(AT_FDCWD, c_path.as_ptr(), flags, mask)?;
    Ok(stx_to_metadata(&stx))
}

/// シンボリックリンクを解決（追従）したメタデータを取得します。
pub fn metadata(path: &str) -> Result<PalMetadata, u32> {
    statx_meta_with_flags(path, AT_STATX_SYNC_AS_STAT)
}

/// シンボリックリンク自体を追従せずにメタデータを取得します。
pub fn symlink_metadata(path: &str) -> Result<PalMetadata, u32> {
    statx_meta_with_flags(path, AT_SYMLINK_NOFOLLOW)
}

/// ファイル／ディレクトリの最終更新日時を設定します。
pub fn set_modified(path: &str, unix_nanos: i128) -> Result<(), u32> {
    let c_path = to_c_path(path)?;
    let sec_i128 = unix_nanos.div_euclid(1_000_000_000);
    let nsec_i128 = unix_nanos.rem_euclid(1_000_000_000);
    let tv_sec = i64::try_from(sec_i128).map_err(|_| EINVAL)?;
    let tv_nsec = i64::try_from(nsec_i128).map_err(|_| EINVAL)?;
    let times = [
        Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_OMIT,
        },
        Timespec { tv_sec, tv_nsec },
    ];
    loop {
        let rc = unsafe { ext_ffi::utimensat(AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
        if rc == 0 {
            return Ok(());
        }
        if last_errno() != EINTR {
            return Err(last_error());
        }
    }
}

/// ファイル／ディレクトリの読み取り専用属性を設定・解除します。
pub fn set_readonly(path: &str, readonly: bool) -> Result<(), u32> {
    let c_path = to_c_path(path)?;
    let stx = statx_raw(AT_FDCWD, c_path.as_ptr(), AT_STATX_SYNC_AS_STAT, STATX_MODE)?;
    let perm = (stx.stx_mode & 0o7777) as u32;
    let next_perm = if readonly {
        perm & !0o222
    } else {
        perm | 0o200
    };
    loop {
        let rc = unsafe { ext_ffi::chmod(c_path.as_ptr(), next_perm) };
        if rc == 0 {
            return Ok(());
        }
        if last_errno() != EINTR {
            return Err(last_error());
        }
    }
}

fn kind_from_dt_or_statx(
    dir_fd: i32,
    d_type: u8,
    c_name_ptr: *const u8,
) -> Result<PalFileKind, u32> {
    match d_type {
        DT_REG => Ok(PalFileKind::File),
        DT_DIR => Ok(PalFileKind::Directory),
        DT_LNK => Ok(PalFileKind::Symlink),
        DT_UNKNOWN => {
            let stx = statx_raw(dir_fd, c_name_ptr, AT_SYMLINK_NOFOLLOW, STATX_TYPE)?;
            Ok(kind_from_mode(stx.stx_mode))
        }
        _ => Ok(PalFileKind::Other),
    }
}

/// 指定ディレクトリ直下のエントリ一覧（`.` / `..` 除外）を取得します。
pub fn read_dir(path: &str) -> Result<Vec<PalDirEntry>, u32> {
    let c_path = to_c_path(path)?;
    let fd = open_fd(&c_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0)?;
    let dir_fd = DirFd(fd);
    let mut buf = vec![0u8; GETDENTS_BUF_LEN];
    let mut entries = Vec::new();

    loop {
        let n = unsafe {
            base_ffi::syscall(
                SYS_GETDENTS64,
                dir_fd.0 as c_long,
                buf.as_mut_ptr(),
                buf.len() as c_long,
            )
        };
        if n < 0 {
            if last_errno() == EINTR {
                continue;
            }
            return Err(last_error());
        }
        if n == 0 {
            break;
        }
        let total = usize::try_from(n).map_err(|_| EIO)?;
        let Some(chunk) = buf.get(..total) else {
            return Err(EIO);
        };

        let mut pos = 0usize;
        while pos < chunk.len() {
            let reclen_bytes = chunk.get(pos + 16..pos + 18).ok_or(EIO)?;
            let reclen_arr: [u8; 2] = reclen_bytes.try_into().map_err(|_| EIO)?;
            let reclen = u16::from_le_bytes(reclen_arr) as usize;
            if reclen < 19 || pos.saturating_add(reclen) > chunk.len() {
                return Err(EIO);
            }
            let rec = chunk.get(pos..pos + reclen).ok_or(EIO)?;
            let d_type = *rec.get(18).ok_or(EIO)?;
            let name_area = rec.get(19..).ok_or(EIO)?;
            let nul_pos = name_area.iter().position(|&b| b == 0).ok_or(EIO)?;
            let name_bytes = name_area.get(..nul_pos).ok_or(EIO)?;

            if name_bytes != b"." && name_bytes != b".." {
                let kind = kind_from_dt_or_statx(dir_fd.0, d_type, name_area.as_ptr())?;
                let name = String::from_utf8_lossy(name_bytes).into_owned();
                entries.push(PalDirEntry {
                    name,
                    kind,
                    is_symlink: kind == PalFileKind::Symlink,
                });
            }
            pos = pos.saturating_add(reclen);
        }
    }

    Ok(entries)
}

/// ハードリンクを作成します。
pub fn create_hard_link(original: &str, link: &str) -> Result<(), u32> {
    let c_orig = to_c_path(original)?;
    let c_link = to_c_path(link)?;
    let rc = unsafe { ext_ffi::link(c_orig.as_ptr(), c_link.as_ptr()) };
    if rc == 0 { Ok(()) } else { Err(last_error()) }
}

/// シンボリックリンクを作成します。
pub fn create_symlink(target: &str, link: &str, _is_dir: bool) -> Result<(), u32> {
    let c_target = to_c_path(target)?;
    let c_link = to_c_path(link)?;
    let rc = unsafe { ext_ffi::symlink(c_target.as_ptr(), c_link.as_ptr()) };
    if rc == 0 { Ok(()) } else { Err(last_error()) }
}

/// シンボリックリンク自体を削除します（Linux ではディレクトリ宛ても `unlink`）。
pub fn remove_symlink(path: &str) -> Result<(), u32> {
    delete_file(path)
}

/// シンボリックリンクのリンク先パスを読み取ります。
pub fn read_link(path: &str) -> Result<String, u32> {
    let c_path = to_c_path(path)?;
    let mut buf = vec![0u8; 256];
    loop {
        let n = unsafe { ext_ffi::readlink(c_path.as_ptr(), buf.as_mut_ptr(), buf.len()) };
        if n < 0 {
            if last_errno() == EINTR {
                continue;
            }
            return Err(last_error());
        }
        let len = usize::try_from(n).map_err(|_| EIO)?;
        if len < buf.len() {
            let slice = buf.get(..len).ok_or(EIO)?;
            return Ok(String::from_utf8_lossy(slice).into_owned());
        }
        let next_cap = buf.len().checked_mul(2).ok_or(EINVAL)?;
        if next_cap > MAX_READLINK_LEN {
            return Err(EINVAL);
        }
        buf.resize(next_cap, 0);
    }
}

/// シンボリックリンクと `.` / `..` を解決した正規の絶対パスを返します。
pub fn canonicalize(path: &str) -> Result<String, u32> {
    let c_path = to_c_path(path)?;
    let ptr = unsafe { ext_ffi::realpath(c_path.as_ptr(), core::ptr::null_mut()) };
    if ptr.is_null() {
        return Err(last_error());
    }
    let guard = CHeapPtr(ptr);
    let mut len = 0usize;
    while unsafe { *guard.0.add(len) } != 0 {
        len = len.saturating_add(1);
    }
    let bytes = unsafe { core::slice::from_raw_parts(guard.0, len) };
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

fn statvfs_once(path: &str) -> Result<PalSpaceInfo, u32> {
    let c_path = to_c_path(path)?;
    let mut sv = core::mem::MaybeUninit::<Statvfs>::zeroed();
    loop {
        let rc = unsafe { ext_ffi::statvfs(c_path.as_ptr(), sv.as_mut_ptr()) };
        if rc == 0 {
            let sv = unsafe { sv.assume_init() };
            let unit = if sv.f_frsize > 0 {
                sv.f_frsize as u64
            } else {
                sv.f_bsize as u64
            };
            return Ok(PalSpaceInfo {
                total_bytes: sv.f_blocks.saturating_mul(unit),
                free_bytes: sv.f_bfree.saturating_mul(unit),
                available_bytes: sv.f_bavail.saturating_mul(unit),
            });
        }
        if last_errno() != EINTR {
            return Err(last_error());
        }
    }
}

/// 指定パスが属するファイルシステムの総容量・空き容量情報を取得します。
pub fn space_info(path: &str) -> Result<PalSpaceInfo, u32> {
    match statvfs_once(path) {
        Ok(info) => Ok(info),
        Err(ENOENT) if !path.ends_with('/') => {
            let parent = match path.rfind('/') {
                Some(0) => "/",
                Some(pos) => path.get(..pos).unwrap_or("."),
                None => ".",
            };
            if super::is_dir(parent) {
                statvfs_once(parent)
            } else {
                Err(ENOENT)
            }
        }
        Err(err) => Err(err),
    }
}
