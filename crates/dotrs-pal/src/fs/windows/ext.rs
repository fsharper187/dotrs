use super::{
    CloseHandle, CreateFileW, ERROR_INVALID_PARAMETER, FILE_ATTRIBUTE_DEVICE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    GetFileAttributesW, Handle, INVALID_FILE_ATTRIBUTES, INVALID_HANDLE_VALUE, OPEN_EXISTING,
    delete_file, last_error, remove_dir, to_wide_null,
};
use crate::fs::{PalDirEntry, PalFileKind, PalMetadata, PalSpaceInfo};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;

const UNIX_EPOCH_TICKS_100NS: i128 = 116_444_736_000_000_000;

const GET_FILE_EX_INFO_STANDARD: i32 = 0;
const FIND_EX_INFO_BASIC: i32 = 1;
const FIND_EX_SEARCH_NAME_MATCH: i32 = 0;
const FIND_FIRST_EX_LARGE_FETCH: u32 = 2;

const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
const VOLUME_NAME_DOS: u32 = 0x0;

const SYMBOLIC_LINK_FLAG_DIRECTORY: u32 = 0x1;
const SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE: u32 = 0x2;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_NO_MORE_FILES: u32 = 18;
const ERROR_SHARING_VIOLATION: u32 = 32;
const ERROR_NOT_A_REPARSE_POINT: u32 = 4390;

#[repr(C)]
#[derive(Clone, Copy)]
struct FILETIME {
    dwLowDateTime: u32,
    dwHighDateTime: u32,
}

#[repr(C)]
struct WIN32_FILE_ATTRIBUTE_DATA {
    dwFileAttributes: u32,
    ftCreationTime: FILETIME,
    ftLastAccessTime: FILETIME,
    ftLastWriteTime: FILETIME,
    nFileSizeHigh: u32,
    nFileSizeLow: u32,
}

#[repr(C)]
struct BY_HANDLE_FILE_INFORMATION {
    dwFileAttributes: u32,
    ftCreationTime: FILETIME,
    ftLastAccessTime: FILETIME,
    ftLastWriteTime: FILETIME,
    dwVolumeSerialNumber: u32,
    nFileSizeHigh: u32,
    nFileSizeLow: u32,
    nNumberOfLinks: u32,
    nFileIndexHigh: u32,
    nFileIndexLow: u32,
}

#[repr(C)]
struct WIN32_FIND_DATAW {
    dwFileAttributes: u32,
    ftCreationTime: FILETIME,
    ftLastAccessTime: FILETIME,
    ftLastWriteTime: FILETIME,
    nFileSizeHigh: u32,
    nFileSizeLow: u32,
    dwReserved0: u32,
    dwReserved1: u32,
    cFileName: [u16; 260],
    cAlternateFileName: [u16; 14],
}

const _: [(); 36] = [(); core::mem::size_of::<WIN32_FILE_ATTRIBUTE_DATA>()];
const _: [(); 52] = [(); core::mem::size_of::<BY_HANDLE_FILE_INFORMATION>()];
const _: [(); 592] = [(); core::mem::size_of::<WIN32_FIND_DATAW>()];

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFileAttributesExW(
        lpFileName: *const u16,
        fInfoLevelId: i32,
        lpFileInformation: *mut c_void,
    ) -> i32;
    fn GetFileInformationByHandle(
        hFile: Handle,
        lpFileInformation: *mut BY_HANDLE_FILE_INFORMATION,
    ) -> i32;
    fn SetFileAttributesW(lpFileName: *const u16, dwFileAttributes: u32) -> i32;
    fn SetFileTime(
        hFile: Handle,
        lpCreationTime: *const FILETIME,
        lpLastAccessTime: *const FILETIME,
        lpLastWriteTime: *const FILETIME,
    ) -> i32;
    fn FindFirstFileW(lpFileName: *const u16, lpFindFileData: *mut WIN32_FIND_DATAW) -> Handle;
    fn FindFirstFileExW(
        lpFileName: *const u16,
        fInfoLevelId: i32,
        lpFindFileData: *mut WIN32_FIND_DATAW,
        fSearchOp: i32,
        lpSearchFilter: *mut c_void,
        dwAdditionalFlags: u32,
    ) -> Handle;
    fn FindNextFileW(hFindFile: Handle, lpFindFileData: *mut WIN32_FIND_DATAW) -> i32;
    fn FindClose(hFindFile: Handle) -> i32;
    fn CreateHardLinkW(
        lpFileName: *const u16,
        lpExistingFileName: *const u16,
        lpSecurityAttributes: *mut c_void,
    ) -> i32;
    fn CreateSymbolicLinkW(
        lpSymlinkFileName: *const u16,
        lpTargetFileName: *const u16,
        dwFlags: u32,
    ) -> u8;
    fn DeviceIoControl(
        hDevice: Handle,
        dwIoControlCode: u32,
        lpInBuffer: *const c_void,
        nInBufferSize: u32,
        lpOutBuffer: *mut c_void,
        nOutBufferSize: u32,
        lpBytesReturned: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> i32;
    fn GetFinalPathNameByHandleW(
        hFile: Handle,
        lpszFilePath: *mut u16,
        cchFilePath: u32,
        dwFlags: u32,
    ) -> u32;
    fn GetDiskFreeSpaceExW(
        lpDirectoryName: *const u16,
        lpFreeBytesAvailableToCaller: *mut u64,
        lpTotalNumberOfBytes: *mut u64,
        lpTotalNumberOfFreeBytes: *mut u64,
    ) -> i32;
    fn GetFullPathNameW(
        lpFileName: *const u16,
        nBufferLength: u32,
        lpBuffer: *mut u16,
        lpFilePart: *mut *mut u16,
    ) -> u32;
}

struct FileHandle(Handle);

impl Drop for FileHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = core::ptr::null_mut();
        }
    }
}

struct FindHandle(Handle);

impl Drop for FindHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                FindClose(self.0);
            }
            self.0 = core::ptr::null_mut();
        }
    }
}

fn open_existing_handle(path: &str, access: u32, flags: u32) -> Result<FileHandle, u32> {
    let wide = to_wide_null(path)?;
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            share,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            flags,
            core::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        Err(last_error())
    } else {
        Ok(FileHandle(handle))
    }
}

fn filetime_to_unix_nanos(ft: FILETIME) -> Option<i128> {
    if ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0 {
        return None;
    }
    let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    (ticks as i128)
        .checked_sub(UNIX_EPOCH_TICKS_100NS)?
        .checked_mul(100)
}

fn unix_nanos_to_filetime(unix_nanos: i128) -> Result<FILETIME, u32> {
    let ticks_since_unix = unix_nanos.div_euclid(100);
    let ticks = ticks_since_unix
        .checked_add(UNIX_EPOCH_TICKS_100NS)
        .ok_or(ERROR_INVALID_PARAMETER)?;
    if !(1..=(i64::MAX as i128)).contains(&ticks) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let ticks_u64 = ticks as u64;
    Ok(FILETIME {
        dwLowDateTime: ticks_u64 as u32,
        dwHighDateTime: (ticks_u64 >> 32) as u32,
    })
}

fn kind_from_attrs(attrs: u32) -> PalFileKind {
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        PalFileKind::Directory
    } else if (attrs & FILE_ATTRIBUTE_DEVICE) != 0 {
        PalFileKind::Other
    } else {
        PalFileKind::File
    }
}

fn is_symlink_tag(tag: u32) -> bool {
    tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT
}

fn strip_trailing_seps_keep_root(path: &str) -> &str {
    let bytes = path.as_bytes();
    let min_len = match bytes {
        [drive, b':', sep, ..]
            if drive.is_ascii_alphabetic() && (*sep == b'\\' || *sep == b'/') =>
        {
            3
        }
        [drive, b':'] if drive.is_ascii_alphabetic() => 2,
        [first, ..] if *first == b'\\' || *first == b'/' => 1,
        _ => 0,
    };
    let mut end = bytes.len();
    while end > min_len
        && let Some(&b) = bytes.get(end - 1)
        && (b == b'\\' || b == b'/')
    {
        end -= 1;
    }
    path.get(..end).unwrap_or(path)
}

fn get_file_attributes_ex(path: &str) -> Result<WIN32_FILE_ATTRIBUTE_DATA, u32> {
    let wide = to_wide_null(path)?;
    let mut data = core::mem::MaybeUninit::<WIN32_FILE_ATTRIBUTE_DATA>::zeroed();
    let ok = unsafe {
        GetFileAttributesExW(
            wide.as_ptr(),
            GET_FILE_EX_INFO_STANDARD,
            data.as_mut_ptr() as *mut c_void,
        )
    };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(unsafe { data.assume_init() })
    }
}

fn is_symlink_reparse_point(path: &str) -> bool {
    let trimmed = strip_trailing_seps_keep_root(path);
    let Ok(wide) = to_wide_null(trimmed) else {
        return false;
    };
    let mut find_data = core::mem::MaybeUninit::<WIN32_FIND_DATAW>::zeroed();
    let h = unsafe { FindFirstFileW(wide.as_ptr(), find_data.as_mut_ptr()) };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return false;
    }
    let _guard = FindHandle(h);
    let data = unsafe { find_data.assume_init() };
    (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && is_symlink_tag(data.dwReserved0)
}

/// シンボリックリンクを解決（追従）したメタデータを取得します。
pub fn metadata(path: &str) -> Result<PalMetadata, u32> {
    match open_existing_handle(path, 0, FILE_FLAG_BACKUP_SEMANTICS) {
        Ok(handle) => {
            let mut info = core::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
            let ok = unsafe { GetFileInformationByHandle(handle.0, info.as_mut_ptr()) };
            if ok == 0 {
                return Err(last_error());
            }
            let info = unsafe { info.assume_init() };
            let kind = kind_from_attrs(info.dwFileAttributes);
            let size = if kind == PalFileKind::Directory {
                0
            } else {
                ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64)
            };
            Ok(PalMetadata {
                kind,
                is_symlink: false,
                size,
                readonly: (info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0,
                modified_unix_nanos: filetime_to_unix_nanos(info.ftLastWriteTime),
                created_unix_nanos: filetime_to_unix_nanos(info.ftCreationTime),
                dev: info.dwVolumeSerialNumber as u64,
                ino: ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64),
            })
        }
        Err(err) => {
            // リンク切れ等で失敗した場合はフォールバックせずそのままエラーを返す。
            if err != ERROR_ACCESS_DENIED && err != ERROR_SHARING_VIOLATION {
                return Err(err);
            }
            let attr = get_file_attributes_ex(path)?;
            if (attr.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(err);
            }
            let kind = kind_from_attrs(attr.dwFileAttributes);
            let size = if kind == PalFileKind::Directory {
                0
            } else {
                ((attr.nFileSizeHigh as u64) << 32) | (attr.nFileSizeLow as u64)
            };
            Ok(PalMetadata {
                kind,
                is_symlink: false,
                size,
                readonly: (attr.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0,
                modified_unix_nanos: filetime_to_unix_nanos(attr.ftLastWriteTime),
                created_unix_nanos: filetime_to_unix_nanos(attr.ftCreationTime),
                dev: 0,
                ino: 0,
            })
        }
    }
}

/// シンボリックリンク自体を追従せずにメタデータを取得します。
pub fn symlink_metadata(path: &str) -> Result<PalMetadata, u32> {
    let attr = get_file_attributes_ex(path)?;
    let is_reparse = (attr.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    let is_symlink = is_reparse && is_symlink_reparse_point(path);
    let kind = if is_symlink {
        PalFileKind::Symlink
    } else if is_reparse {
        PalFileKind::Other
    } else {
        kind_from_attrs(attr.dwFileAttributes)
    };
    let size = if kind == PalFileKind::File {
        ((attr.nFileSizeHigh as u64) << 32) | (attr.nFileSizeLow as u64)
    } else {
        0
    };
    Ok(PalMetadata {
        kind,
        is_symlink,
        size,
        readonly: (attr.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0,
        modified_unix_nanos: filetime_to_unix_nanos(attr.ftLastWriteTime),
        created_unix_nanos: filetime_to_unix_nanos(attr.ftCreationTime),
        dev: 0,
        ino: 0,
    })
}

/// ファイル／ディレクトリの最終更新日時を設定します。
pub fn set_modified(path: &str, unix_nanos: i128) -> Result<(), u32> {
    let ft = unix_nanos_to_filetime(unix_nanos)?;
    let handle = open_existing_handle(path, FILE_WRITE_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS)?;
    let ok = unsafe { SetFileTime(handle.0, core::ptr::null(), core::ptr::null(), &ft) };
    if ok == 0 { Err(last_error()) } else { Ok(()) }
}

/// ファイル／ディレクトリの読み取り専用属性を設定・解除します。
pub fn set_readonly(path: &str, readonly: bool) -> Result<(), u32> {
    let wide = to_wide_null(path)?;
    let current = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if current == INVALID_FILE_ATTRIBUTES {
        return Err(last_error());
    }
    let next = if readonly {
        current | FILE_ATTRIBUTE_READONLY
    } else {
        let cleared = current & !FILE_ATTRIBUTE_READONLY;
        if cleared == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            cleared
        }
    };
    let ok = unsafe { SetFileAttributesW(wide.as_ptr(), next) };
    if ok == 0 { Err(last_error()) } else { Ok(()) }
}

/// 指定ディレクトリ直下のエントリ一覧（`.` / `..` 除外）を取得します。
pub fn read_dir(path: &str) -> Result<Vec<PalDirEntry>, u32> {
    if path.is_empty() || path.as_bytes().contains(&0) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut pattern = String::with_capacity(path.len().saturating_add(2));
    pattern.push_str(path);
    if !pattern.ends_with('\\') && !pattern.ends_with('/') {
        pattern.push('\\');
    }
    pattern.push('*');
    let wide_pattern = to_wide_null(&pattern)?;

    let mut data = core::mem::MaybeUninit::<WIN32_FIND_DATAW>::zeroed();
    let handle = unsafe {
        FindFirstFileExW(
            wide_pattern.as_ptr(),
            FIND_EX_INFO_BASIC,
            data.as_mut_ptr(),
            FIND_EX_SEARCH_NAME_MATCH,
            core::ptr::null_mut(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        let err = last_error();
        if err == ERROR_FILE_NOT_FOUND && super::is_dir(path) {
            return Ok(Vec::new());
        }
        return Err(err);
    }
    let find_guard = FindHandle(handle);

    let mut entries = Vec::new();
    loop {
        let cur = unsafe { data.assume_init_read() };
        let name_len = cur
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(cur.cFileName.len());
        let Some(name_slice) = cur.cFileName.get(..name_len) else {
            return Err(ERROR_INVALID_PARAMETER);
        };
        let name = String::from_utf16_lossy(name_slice);
        if name != "." && name != ".." {
            let is_reparse = (cur.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            let is_symlink = is_reparse && is_symlink_tag(cur.dwReserved0);
            let kind = if is_symlink {
                PalFileKind::Symlink
            } else if is_reparse {
                PalFileKind::Other
            } else {
                kind_from_attrs(cur.dwFileAttributes)
            };
            entries.push(PalDirEntry {
                name,
                kind,
                is_symlink,
            });
        }

        let next_ok = unsafe { FindNextFileW(find_guard.0, data.as_mut_ptr()) };
        if next_ok == 0 {
            let err = last_error();
            if err == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(err);
        }
    }
    Ok(entries)
}

/// ハードリンクを作成します。
pub fn create_hard_link(original: &str, link: &str) -> Result<(), u32> {
    let wide_orig = to_wide_null(original)?;
    let wide_link = to_wide_null(link)?;
    let ok = unsafe {
        CreateHardLinkW(
            wide_link.as_ptr(),
            wide_orig.as_ptr(),
            core::ptr::null_mut(),
        )
    };
    if ok == 0 { Err(last_error()) } else { Ok(()) }
}

fn to_wide_null_slashes(path: &str) -> Result<Vec<u16>, u32> {
    if path.is_empty() || path.as_bytes().contains(&0) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut wide: Vec<u16> = path
        .encode_utf16()
        .map(|u| if u == b'/' as u16 { b'\\' as u16 } else { u })
        .collect();
    wide.push(0);
    Ok(wide)
}

/// シンボリックリンクを作成します（`CreateSymbolicLinkW` の 1 バイト `BOOLEAN` 戻り値に対応）。
pub fn create_symlink(target: &str, link: &str, is_dir: bool) -> Result<(), u32> {
    let wide_target = to_wide_null_slashes(target)?;
    let wide_link = to_wide_null(link)?;
    let base_flags = if is_dir {
        SYMBOLIC_LINK_FLAG_DIRECTORY
    } else {
        0
    };
    let ok = unsafe {
        CreateSymbolicLinkW(
            wide_link.as_ptr(),
            wide_target.as_ptr(),
            base_flags | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let err = last_error();
    if err != ERROR_INVALID_PARAMETER {
        return Err(err);
    }
    let retry_ok =
        unsafe { CreateSymbolicLinkW(wide_link.as_ptr(), wide_target.as_ptr(), base_flags) };
    if retry_ok != 0 {
        Ok(())
    } else {
        Err(last_error())
    }
}

/// シンボリックリンク（またはジャンクション）自体を削除します。
pub fn remove_symlink(path: &str) -> Result<(), u32> {
    let trimmed = strip_trailing_seps_keep_root(path);
    let wide = to_wide_null(trimmed)?;
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(last_error());
    }
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        remove_dir(trimmed)
    } else {
        delete_file(trimmed)
    }
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let pair = bytes.get(offset..offset.checked_add(2)?)?;
    let arr: [u8; 2] = pair.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let quad = bytes.get(offset..offset.checked_add(4)?)?;
    let arr: [u8; 4] = quad.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

/// シンボリックリンク（およびジャンクション）のリンク先パスを読み取ります。
pub fn read_link(path: &str) -> Result<String, u32> {
    let handle = open_existing_handle(
        path,
        0,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
    )?;
    let mut aligned_buf = vec![0u64; 2048];
    let byte_cap = aligned_buf
        .len()
        .saturating_mul(core::mem::size_of::<u64>());
    let mut returned: u32 = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            FSCTL_GET_REPARSE_POINT,
            core::ptr::null(),
            0,
            aligned_buf.as_mut_ptr() as *mut c_void,
            byte_cap as u32,
            &mut returned,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    let total = (returned as usize).min(byte_cap);
    let bytes = unsafe { core::slice::from_raw_parts(aligned_buf.as_ptr() as *const u8, total) };

    let tag = read_u32_le(bytes, 0).ok_or(ERROR_NOT_A_REPARSE_POINT)?;
    let path_buffer_base = match tag {
        IO_REPARSE_TAG_SYMLINK => 20usize,
        IO_REPARSE_TAG_MOUNT_POINT => 16usize,
        _ => return Err(ERROR_NOT_A_REPARSE_POINT),
    };
    let sub_off = read_u16_le(bytes, 8).ok_or(ERROR_NOT_A_REPARSE_POINT)? as usize;
    let sub_len = read_u16_le(bytes, 10).ok_or(ERROR_NOT_A_REPARSE_POINT)? as usize;
    let prt_off = read_u16_le(bytes, 12).ok_or(ERROR_NOT_A_REPARSE_POINT)? as usize;
    let prt_len = read_u16_le(bytes, 14).ok_or(ERROR_NOT_A_REPARSE_POINT)? as usize;

    let (off, len) = if sub_len > 0 {
        (sub_off, sub_len)
    } else {
        (prt_off, prt_len)
    };
    let start = path_buffer_base
        .checked_add(off)
        .ok_or(ERROR_INVALID_PARAMETER)?;
    let end = start.checked_add(len).ok_or(ERROR_INVALID_PARAMETER)?;
    let raw_slice = bytes.get(start..end).ok_or(ERROR_NOT_A_REPARSE_POINT)?;

    let mut utf16 = Vec::with_capacity(raw_slice.len() / 2);
    for pair in raw_slice.chunks_exact(2) {
        if let Ok(arr) = <[u8; 2]>::try_from(pair) {
            utf16.push(u16::from_le_bytes(arr));
        }
    }
    let decoded = String::from_utf16_lossy(&utf16);
    if let Some(prefix) = decoded.get(..8)
        && prefix.eq_ignore_ascii_case("\\??\\UNC\\")
    {
        let mut out = String::from("\\\\");
        out.push_str(decoded.get(8..).unwrap_or(""));
        return Ok(out);
    }
    if let Some(rest) = decoded.strip_prefix("\\??\\") {
        return Ok(String::from(rest));
    }
    Ok(decoded)
}

fn strip_dos_device_prefix(raw: String) -> String {
    if let Some(prefix) = raw.get(..8)
        && prefix.eq_ignore_ascii_case("\\\\?\\UNC\\")
    {
        let mut out = String::from("\\\\");
        out.push_str(raw.get(8..).unwrap_or(""));
        return out;
    }
    if let Some(rest) = raw.strip_prefix("\\\\?\\")
        && matches!(
            rest.as_bytes(),
            [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic()
        )
    {
        return String::from(rest);
    }
    raw
}

/// シンボリックリンクと `.` / `..` を解決した正規の絶対パスを返します。
pub fn canonicalize(path: &str) -> Result<String, u32> {
    let handle = open_existing_handle(path, 0, FILE_FLAG_BACKUP_SEMANTICS)?;
    let mut stack_buf = [0u16; 264];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            handle.0,
            stack_buf.as_mut_ptr(),
            stack_buf.len() as u32,
            VOLUME_NAME_DOS,
        )
    };
    if len == 0 {
        return Err(last_error());
    }
    if (len as usize) < stack_buf.len() {
        let slice = stack_buf
            .get(..len as usize)
            .ok_or(ERROR_INVALID_PARAMETER)?;
        return Ok(strip_dos_device_prefix(String::from_utf16_lossy(slice)));
    }
    let mut dynamic = vec![0u16; (len as usize).saturating_add(1)];
    let len2 = unsafe {
        GetFinalPathNameByHandleW(
            handle.0,
            dynamic.as_mut_ptr(),
            dynamic.len() as u32,
            VOLUME_NAME_DOS,
        )
    };
    if len2 == 0 || (len2 as usize) >= dynamic.len() {
        return Err(last_error());
    }
    let slice = dynamic
        .get(..len2 as usize)
        .ok_or(ERROR_INVALID_PARAMETER)?;
    Ok(strip_dos_device_prefix(String::from_utf16_lossy(slice)))
}

fn query_disk_space_dir(dir_path: &str) -> Result<PalSpaceInfo, u32> {
    let wide = to_wide_null(dir_path)?;
    let mut available_bytes: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut free_bytes: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut available_bytes,
            &mut total_bytes,
            &mut free_bytes,
        )
    };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(PalSpaceInfo {
            total_bytes,
            free_bytes,
            available_bytes,
        })
    }
}

fn full_path_string(path: &str) -> Result<String, u32> {
    let wide = to_wide_null(path)?;
    let mut stack_buf = [0u16; 264];
    let len = unsafe {
        GetFullPathNameW(
            wide.as_ptr(),
            stack_buf.len() as u32,
            stack_buf.as_mut_ptr(),
            core::ptr::null_mut(),
        )
    };
    if len == 0 {
        return Err(last_error());
    }
    if (len as usize) < stack_buf.len() {
        let slice = stack_buf
            .get(..len as usize)
            .ok_or(ERROR_INVALID_PARAMETER)?;
        return Ok(String::from_utf16_lossy(slice));
    }
    let mut dynamic = vec![0u16; (len as usize).saturating_add(1)];
    let len2 = unsafe {
        GetFullPathNameW(
            wide.as_ptr(),
            dynamic.len() as u32,
            dynamic.as_mut_ptr(),
            core::ptr::null_mut(),
        )
    };
    if len2 == 0 || (len2 as usize) >= dynamic.len() {
        return Err(last_error());
    }
    let slice = dynamic
        .get(..len2 as usize)
        .ok_or(ERROR_INVALID_PARAMETER)?;
    Ok(String::from_utf16_lossy(slice))
}

/// 指定パスが属するボリュームの総容量・空き容量情報を取得します。
pub fn space_info(path: &str) -> Result<PalSpaceInfo, u32> {
    if path.is_empty() || path.as_bytes().contains(&0) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    if super::is_dir(path) {
        return query_disk_space_dir(path);
    }
    if !path.ends_with('\\')
        && !path.ends_with('/')
        && let Ok(full) = full_path_string(path)
        && let Some(pos) = full.rfind(|c| c == '\\' || c == '/')
        && let Some(parent) = full.get(..=pos)
        && super::is_dir(parent)
    {
        return query_disk_space_dir(parent);
    }
    query_disk_space_dir(path)
}
