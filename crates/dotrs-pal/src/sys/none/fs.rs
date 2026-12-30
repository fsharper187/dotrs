use alloc::string::String;
use alloc::vec::Vec;

use crate::baremetal_common::bm_fs_util::{
    open_mode_to_flags, seek_method_to_whence, stat_to_dir_entry, stat_to_metadata,
};
use crate::baremetal_common::vtable::{ERR_UNSUPPORTED_PLATFORM, fs_driver, runtime_error_to_code};
use crate::fs::{FileOpenMode, PalDirEntry, PalFileKind, PalMetadata, PalSpaceInfo};
use crate::runtime_ext::BareMetalFsDriver;

/// VTable (`BareMetalFsDriver`) 経由のファイルハンドル。
pub struct RawFile {
    driver: &'static dyn BareMetalFsDriver,
    handle: u64,
}

unsafe impl Send for RawFile {}
unsafe impl Sync for RawFile {}

impl Drop for RawFile {
    fn drop(&mut self) {
        let _ = self.driver.close(self.handle);
    }
}

impl RawFile {
    pub fn open(path: &str, mode: FileOpenMode) -> Result<Self, u32> {
        let driver = fs_driver().ok_or(ERR_UNSUPPORTED_PLATFORM)?;
        let flags = open_mode_to_flags(mode);
        let handle = driver.open(path, flags).map_err(runtime_error_to_code)?;
        Ok(Self { driver, handle })
    }

    pub fn read(&self, buf: &mut [u8]) -> Result<usize, u32> {
        self.driver
            .read(self.handle, buf)
            .map_err(runtime_error_to_code)
    }

    pub fn write(&self, buf: &[u8]) -> Result<usize, u32> {
        self.driver
            .write(self.handle, buf)
            .map_err(runtime_error_to_code)
    }

    pub fn flush(&self) -> Result<(), u32> {
        self.driver
            .flush(self.handle)
            .map_err(runtime_error_to_code)
    }

    pub fn seek(&self, offset: i64, method: u32) -> Result<u64, u32> {
        let whence = seek_method_to_whence(method)?;
        self.driver
            .seek(self.handle, offset, whence)
            .map_err(runtime_error_to_code)
    }

    pub fn len(&self) -> Result<u64, u32> {
        self.driver
            .file_stat(self.handle)
            .map(|s| s.len())
            .map_err(runtime_error_to_code)
    }

    pub fn set_len(&self, size: u64) -> Result<(), u32> {
        self.driver
            .set_len(self.handle, size)
            .map_err(runtime_error_to_code)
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

pub fn metadata(path: &str) -> Result<PalMetadata, u32> {
    let driver = fs_driver().ok_or(ERR_UNSUPPORTED_PLATFORM)?;
    driver
        .stat(path)
        .map(stat_to_metadata)
        .map_err(runtime_error_to_code)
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
    let driver = fs_driver().ok_or(ERR_UNSUPPORTED_PLATFORM)?;
    let items = driver.read_dir(path).map_err(runtime_error_to_code)?;
    Ok(items
        .into_iter()
        .map(|(name, stat)| stat_to_dir_entry(name, stat))
        .collect())
}

pub fn create_dir(path: &str) -> Result<(), u32> {
    let driver = fs_driver().ok_or(ERR_UNSUPPORTED_PLATFORM)?;
    driver.create_dir(path).map_err(runtime_error_to_code)
}

pub fn delete_file(path: &str) -> Result<(), u32> {
    let driver = fs_driver().ok_or(ERR_UNSUPPORTED_PLATFORM)?;
    driver.remove_file(path).map_err(runtime_error_to_code)
}

pub fn remove_dir(path: &str) -> Result<(), u32> {
    let driver = fs_driver().ok_or(ERR_UNSUPPORTED_PLATFORM)?;
    driver.remove_dir(path).map_err(runtime_error_to_code)
}

pub fn rename(from: &str, to: &str) -> Result<(), u32> {
    let driver = fs_driver().ok_or(ERR_UNSUPPORTED_PLATFORM)?;
    driver.rename(from, to).map_err(runtime_error_to_code)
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
