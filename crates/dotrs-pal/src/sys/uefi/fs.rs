use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;

use crate::baremetal_common::bm_fs_util::{
    open_mode_to_flags, seek_method_to_whence, stat_to_dir_entry, stat_to_metadata,
};
use crate::baremetal_common::sync_atomic::Mutex;
use crate::baremetal_common::vtable::{
    ERR_INVALID_INPUT, ERR_IO_ERROR, ERR_NOT_FOUND, ERR_PERMISSION_DENIED,
    ERR_UNSUPPORTED_PLATFORM, fs_driver, runtime_error_to_code,
};
use crate::fs::{FileOpenMode, PalDirEntry, PalFileKind, PalMetadata, PalSpaceInfo};
use crate::runtime_ext::BareMetalFsDriver;

use super::abi::{
    EFI_ACCESS_DENIED, EFI_BUFFER_TOO_SMALL, EFI_FILE_DIRECTORY, EFI_FILE_INFO_GUID,
    EFI_FILE_MODE_READ, EFI_FILE_READ_ONLY, EFI_LOADED_IMAGE_PROTOCOL_GUID, EFI_NOT_FOUND,
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID, EfiFileInfo, EfiFileProtocol, EfiLoadedImageProtocol,
    EfiSimpleFileSystemProtocol, EfiStatus, is_error,
};
use super::console_time::efi_time_to_unix_nanos;
use super::{boot_services, uefi_context};

const fn map_efi_status(status: EfiStatus) -> u32 {
    if status == EFI_NOT_FOUND {
        ERR_NOT_FOUND
    } else if status == EFI_ACCESS_DENIED {
        ERR_PERMISSION_DENIED
    } else {
        ERR_IO_ERROR
    }
}

fn path_to_uefi_ucs2(path: &str) -> Result<Vec<u16>, u32> {
    if path.as_bytes().contains(&0) {
        return Err(ERR_INVALID_INPUT);
    }
    let mut normalized = Vec::with_capacity(path.len().saturating_add(2));
    for ch in path.chars() {
        let mapped = if ch == '/' { '\\' } else { ch };
        let unit = if (mapped as u32) <= 0xFFFF {
            mapped as u16
        } else {
            return Err(ERR_INVALID_INPUT);
        };
        if mapped == '\\' && normalized.last() == Some(&(b'\\' as u16)) {
            continue;
        }
        normalized.push(unit);
    }

    // ルート以外の末尾バックスラッシュは UEFI FAT 互換性のため除去する
    while normalized.len() > 1 && normalized.last() == Some(&(b'\\' as u16)) {
        normalized.pop();
    }

    if normalized.is_empty()
        || (normalized.len() == 1 && normalized.first() == Some(&(b'.' as u16)))
    {
        normalized.clear();
        normalized.push(b'\\' as u16);
    }
    normalized.push(0);
    Ok(normalized)
}

fn decode_ucs2_nul(units: &[u16]) -> String {
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    let slice = units.get(..end).unwrap_or(&[]);
    String::from_utf16_lossy(slice)
}

fn open_root_volume() -> Result<*mut EfiFileProtocol, u32> {
    let ctx = uefi_context().ok_or(ERR_UNSUPPORTED_PLATFORM)?;
    let bs = boot_services().ok_or(ERR_UNSUPPORTED_PLATFORM)?;

    let mut loaded_ptr: *mut c_void = ptr::null_mut();
    let status = unsafe {
        ((*bs).handle_protocol)(
            ctx.image_handle_ptr(),
            &EFI_LOADED_IMAGE_PROTOCOL_GUID,
            &mut loaded_ptr,
        )
    };
    if is_error(status) || loaded_ptr.is_null() {
        return Err(map_efi_status(status));
    }
    let loaded = loaded_ptr as *mut EfiLoadedImageProtocol;
    let dev_handle = unsafe { (*loaded).device_handle };
    if dev_handle.is_null() {
        return Err(ERR_NOT_FOUND);
    }

    let mut fs_ptr: *mut c_void = ptr::null_mut();
    let status = unsafe {
        ((*bs).handle_protocol)(
            dev_handle,
            &EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID,
            &mut fs_ptr,
        )
    };
    if is_error(status) || fs_ptr.is_null() {
        return Err(map_efi_status(status));
    }

    let sfs = fs_ptr as *mut EfiSimpleFileSystemProtocol;
    let mut root: *mut EfiFileProtocol = ptr::null_mut();
    let status = unsafe { ((*sfs).open_volume)(sfs, &mut root) };
    if is_error(status) || root.is_null() {
        return Err(map_efi_status(status));
    }
    Ok(root)
}

fn open_efi_path(path: &str) -> Result<*mut EfiFileProtocol, u32> {
    let ucs2 = path_to_uefi_ucs2(path)?;
    let root = open_root_volume()?;
    if ucs2.len() == 2 && ucs2.first() == Some(&(b'\\' as u16)) {
        return Ok(root);
    }

    let mut file: *mut EfiFileProtocol = ptr::null_mut();
    let status = unsafe { ((*root).open)(root, &mut file, ucs2.as_ptr(), EFI_FILE_MODE_READ, 0) };
    let _ = unsafe { ((*root).close)(root) };
    if is_error(status) || file.is_null() {
        return Err(map_efi_status(status));
    }
    Ok(file)
}

fn query_file_info_bytes(file: *mut EfiFileProtocol) -> Result<Vec<u8>, u32> {
    let mut size: usize = 256;
    let mut buf = vec![0u8; size];
    loop {
        let status = unsafe {
            ((*file).get_info)(
                file,
                &EFI_FILE_INFO_GUID,
                &mut size,
                buf.as_mut_ptr() as *mut c_void,
            )
        };
        if status == EFI_BUFFER_TOO_SMALL {
            if size == 0 || size > 65_536 {
                return Err(ERR_IO_ERROR);
            }
            buf.resize(size, 0);
            continue;
        }
        if is_error(status) {
            return Err(map_efi_status(status));
        }
        buf.truncate(size);
        return Ok(buf);
    }
}

fn parse_file_info_header(bytes: &[u8]) -> Result<EfiFileInfo, u32> {
    if bytes.len() < size_of::<EfiFileInfo>() {
        return Err(ERR_IO_ERROR);
    }
    let info = unsafe { ptr::read_unaligned(bytes.as_ptr() as *const EfiFileInfo) };
    Ok(info)
}

fn parse_file_info_name(bytes: &[u8]) -> String {
    let name_offset = size_of::<EfiFileInfo>();
    let Some(tail) = bytes.get(name_offset..) else {
        return String::new();
    };
    let mut units = Vec::with_capacity(tail.len() / 2);
    for pair in tail.chunks_exact(2) {
        let (Some(&lo), Some(&hi)) = (pair.first(), pair.get(1)) else {
            break;
        };
        let unit = u16::from_le_bytes([lo, hi]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    decode_ucs2_nul(&units)
}

fn file_info_to_metadata(info: &EfiFileInfo) -> PalMetadata {
    let is_dir = (info.attribute & EFI_FILE_DIRECTORY) != 0;
    let kind = if is_dir {
        PalFileKind::Directory
    } else {
        PalFileKind::File
    };
    PalMetadata {
        kind,
        is_symlink: false,
        size: if is_dir { 0 } else { info.file_size },
        readonly: (info.attribute & EFI_FILE_READ_ONLY) != 0,
        modified_unix_nanos: efi_time_to_unix_nanos(&info.modification_time),
        created_unix_nanos: efi_time_to_unix_nanos(&info.create_time),
        dev: 0,
        ino: 0,
    }
}

enum RawFileInner {
    Driver {
        driver: &'static dyn BareMetalFsDriver,
        handle: u64,
    },
    Uefi(*mut EfiFileProtocol),
}

// `Mutex` により内部状態と UEFI プロトコル呼び出しが直列化される。
unsafe impl Send for RawFileInner {}

/// VTable ドライバまたは UEFI `SimpleFileSystem` 上の開いたファイルハンドル。
pub struct RawFile {
    inner: Mutex<RawFileInner>,
}

unsafe impl Send for RawFile {}
unsafe impl Sync for RawFile {}

impl Drop for RawFile {
    fn drop(&mut self) {
        let inner = self.inner.lock();
        match *inner {
            RawFileInner::Driver { driver, handle } => {
                let _ = driver.close(handle);
            }
            RawFileInner::Uefi(proto) => {
                if !proto.is_null() {
                    let _ = unsafe { ((*proto).close)(proto) };
                }
            }
        }
    }
}

impl RawFile {
    pub fn open(path: &str, mode: FileOpenMode) -> Result<Self, u32> {
        if let Some(driver) = fs_driver() {
            let flags = open_mode_to_flags(mode);
            let handle = driver.open(path, flags).map_err(runtime_error_to_code)?;
            return Ok(Self {
                inner: Mutex::new(RawFileInner::Driver { driver, handle }),
            });
        }
        if !matches!(mode, FileOpenMode::Read) {
            return Err(ERR_UNSUPPORTED_PLATFORM);
        }
        let file = open_efi_path(path)?;
        Ok(Self {
            inner: Mutex::new(RawFileInner::Uefi(file)),
        })
    }

    pub fn read(&self, buf: &mut [u8]) -> Result<usize, u32> {
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = self.inner.lock();
        match *inner {
            RawFileInner::Driver { driver, handle } => {
                driver.read(handle, buf).map_err(runtime_error_to_code)
            }
            RawFileInner::Uefi(proto) => {
                let mut size = buf.len();
                let status =
                    unsafe { ((*proto).read)(proto, &mut size, buf.as_mut_ptr() as *mut c_void) };
                if is_error(status) {
                    Err(map_efi_status(status))
                } else {
                    Ok(size)
                }
            }
        }
    }

    pub fn write(&self, buf: &[u8]) -> Result<usize, u32> {
        let inner = self.inner.lock();
        match *inner {
            RawFileInner::Driver { driver, handle } => {
                driver.write(handle, buf).map_err(runtime_error_to_code)
            }
            RawFileInner::Uefi(_) => Err(ERR_UNSUPPORTED_PLATFORM),
        }
    }

    pub fn flush(&self) -> Result<(), u32> {
        let inner = self.inner.lock();
        match *inner {
            RawFileInner::Driver { driver, handle } => {
                driver.flush(handle).map_err(runtime_error_to_code)
            }
            RawFileInner::Uefi(_) => Ok(()),
        }
    }

    pub fn seek(&self, offset: i64, method: u32) -> Result<u64, u32> {
        let inner = self.inner.lock();
        match *inner {
            RawFileInner::Driver { driver, handle } => {
                let whence = seek_method_to_whence(method)?;
                driver
                    .seek(handle, offset, whence)
                    .map_err(runtime_error_to_code)
            }
            RawFileInner::Uefi(proto) => {
                let target = match method {
                    0 => u64::try_from(offset).map_err(|_| ERR_INVALID_INPUT)?,
                    1 => {
                        let mut cur = 0u64;
                        let st = unsafe { ((*proto).get_position)(proto, &mut cur) };
                        if is_error(st) {
                            return Err(map_efi_status(st));
                        }
                        apply_signed_offset(cur, offset)?
                    }
                    2 => {
                        let info_bytes = query_file_info_bytes(proto)?;
                        let info = parse_file_info_header(&info_bytes)?;
                        apply_signed_offset(info.file_size, offset)?
                    }
                    _ => return Err(ERR_INVALID_INPUT),
                };
                let st = unsafe { ((*proto).set_position)(proto, target) };
                if is_error(st) {
                    return Err(map_efi_status(st));
                }
                Ok(target)
            }
        }
    }

    pub fn len(&self) -> Result<u64, u32> {
        let inner = self.inner.lock();
        match *inner {
            RawFileInner::Driver { driver, handle } => driver
                .file_stat(handle)
                .map(|s| s.len())
                .map_err(runtime_error_to_code),
            RawFileInner::Uefi(proto) => {
                let info_bytes = query_file_info_bytes(proto)?;
                let info = parse_file_info_header(&info_bytes)?;
                Ok(info.file_size)
            }
        }
    }

    pub fn set_len(&self, size: u64) -> Result<(), u32> {
        let inner = self.inner.lock();
        match *inner {
            RawFileInner::Driver { driver, handle } => {
                driver.set_len(handle, size).map_err(runtime_error_to_code)
            }
            RawFileInner::Uefi(_) => Err(ERR_UNSUPPORTED_PLATFORM),
        }
    }

    pub fn lock_exclusive(&self) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn try_lock_exclusive(&self) -> Result<bool, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn lock_shared(&self) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn try_lock_shared(&self) -> Result<bool, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn unlock(&self) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }
}

fn apply_signed_offset(base: u64, offset: i64) -> Result<u64, u32> {
    if offset >= 0 {
        base.checked_add(offset as u64).ok_or(ERR_INVALID_INPUT)
    } else {
        base.checked_sub(offset.unsigned_abs())
            .ok_or(ERR_INVALID_INPUT)
    }
}

pub fn metadata(path: &str) -> Result<PalMetadata, u32> {
    if let Some(driver) = fs_driver() {
        return driver
            .stat(path)
            .map(stat_to_metadata)
            .map_err(runtime_error_to_code);
    }
    let file = open_efi_path(path)?;
    let info_res = query_file_info_bytes(file);
    let _ = unsafe { ((*file).close)(file) };
    let info_bytes = info_res?;
    let info = parse_file_info_header(&info_bytes)?;
    Ok(file_info_to_metadata(&info))
}

pub fn symlink_metadata(path: &str) -> Result<PalMetadata, u32> {
    metadata(path)
}

pub fn exists(path: &str) -> bool {
    metadata(path).is_ok()
}

pub fn is_file(path: &str) -> bool {
    matches!(metadata(path), Ok(meta) if meta.kind == PalFileKind::File)
}

pub fn is_dir(path: &str) -> bool {
    matches!(metadata(path), Ok(meta) if meta.kind == PalFileKind::Directory)
}

pub fn read_dir(path: &str) -> Result<Vec<PalDirEntry>, u32> {
    if let Some(driver) = fs_driver() {
        let items = driver.read_dir(path).map_err(runtime_error_to_code)?;
        return Ok(items
            .into_iter()
            .map(|(name, stat)| stat_to_dir_entry(name, stat))
            .collect());
    }

    let dir = open_efi_path(path)?;
    let meta_res = query_file_info_bytes(dir);
    let meta_bytes = match meta_res {
        Ok(b) => b,
        Err(err) => {
            let _ = unsafe { ((*dir).close)(dir) };
            return Err(err);
        }
    };
    let meta = match parse_file_info_header(&meta_bytes) {
        Ok(m) => m,
        Err(err) => {
            let _ = unsafe { ((*dir).close)(dir) };
            return Err(err);
        }
    };
    if (meta.attribute & EFI_FILE_DIRECTORY) == 0 {
        let _ = unsafe { ((*dir).close)(dir) };
        return Err(ERR_INVALID_INPUT);
    }

    let _ = unsafe { ((*dir).set_position)(dir, 0) };
    let mut entries = Vec::new();
    let mut buf = vec![0u8; 512];

    loop {
        let mut size = buf.len();
        let status = unsafe { ((*dir).read)(dir, &mut size, buf.as_mut_ptr() as *mut c_void) };
        if status == EFI_BUFFER_TOO_SMALL {
            if size == 0 || size > 65_536 {
                let _ = unsafe { ((*dir).close)(dir) };
                return Err(ERR_IO_ERROR);
            }
            buf.resize(size, 0);
            continue;
        }
        if is_error(status) {
            let _ = unsafe { ((*dir).close)(dir) };
            return Err(map_efi_status(status));
        }
        if size == 0 {
            break;
        }
        let Some(slice) = buf.get(..size) else {
            break;
        };
        let info = match parse_file_info_header(slice) {
            Ok(i) => i,
            Err(err) => {
                let _ = unsafe { ((*dir).close)(dir) };
                return Err(err);
            }
        };
        let name = parse_file_info_name(slice);
        if !name.is_empty() && name != "." && name != ".." {
            let kind = if (info.attribute & EFI_FILE_DIRECTORY) != 0 {
                PalFileKind::Directory
            } else {
                PalFileKind::File
            };
            entries.push(PalDirEntry {
                name,
                kind,
                is_symlink: false,
            });
        }
    }

    let _ = unsafe { ((*dir).close)(dir) };
    Ok(entries)
}

pub fn create_dir(path: &str) -> Result<(), u32> {
    if let Some(driver) = fs_driver() {
        return driver.create_dir(path).map_err(runtime_error_to_code);
    }
    Err(ERR_UNSUPPORTED_PLATFORM)
}

pub fn delete_file(path: &str) -> Result<(), u32> {
    if let Some(driver) = fs_driver() {
        return driver.remove_file(path).map_err(runtime_error_to_code);
    }
    Err(ERR_UNSUPPORTED_PLATFORM)
}

pub fn remove_dir(path: &str) -> Result<(), u32> {
    if let Some(driver) = fs_driver() {
        return driver.remove_dir(path).map_err(runtime_error_to_code);
    }
    Err(ERR_UNSUPPORTED_PLATFORM)
}

pub fn rename(from: &str, to: &str) -> Result<(), u32> {
    if let Some(driver) = fs_driver() {
        return driver.rename(from, to).map_err(runtime_error_to_code);
    }
    Err(ERR_UNSUPPORTED_PLATFORM)
}

pub fn copy_file(_from: &str, _to: &str, _overwrite: bool) -> Result<(), u32> {
    Err(ERR_UNSUPPORTED_PLATFORM)
}

pub fn canonicalize(_path: &str) -> Result<String, u32> {
    Err(ERR_UNSUPPORTED_PLATFORM)
}

pub fn create_hard_link(_original: &str, _link: &str) -> Result<(), u32> {
    Err(ERR_UNSUPPORTED_PLATFORM)
}

pub fn create_symlink(_target: &str, _link: &str, _is_dir: bool) -> Result<(), u32> {
    Err(ERR_UNSUPPORTED_PLATFORM)
}

pub fn remove_symlink(_path: &str) -> Result<(), u32> {
    Err(ERR_UNSUPPORTED_PLATFORM)
}

pub fn read_link(_path: &str) -> Result<String, u32> {
    Err(ERR_UNSUPPORTED_PLATFORM)
}

pub fn set_modified(_path: &str, _unix_nanos: i128) -> Result<(), u32> {
    Err(ERR_UNSUPPORTED_PLATFORM)
}

pub fn set_readonly(_path: &str, _readonly: bool) -> Result<(), u32> {
    Err(ERR_UNSUPPORTED_PLATFORM)
}

pub fn space_info(_path: &str) -> Result<PalSpaceInfo, u32> {
    Err(ERR_UNSUPPORTED_PLATFORM)
}

pub fn temp_dir() -> Result<String, u32> {
    Err(ERR_UNSUPPORTED_PLATFORM)
}
