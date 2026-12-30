use alloc::string::String;

use crate::fs::{FileOpenMode, PalDirEntry, PalFileKind, PalMetadata};
use crate::runtime_ext::BareMetalFileStat;

use super::vtable::ERR_INVALID_INPUT;

/// `FileOpenMode` を `BareMetalFsDriver::open` のビットフラグへ変換します。
pub const fn open_mode_to_flags(mode: FileOpenMode) -> u32 {
    match mode {
        FileOpenMode::Read => BareMetalFileStat::OPEN_READ,
        FileOpenMode::Create => {
            BareMetalFileStat::OPEN_WRITE
                | BareMetalFileStat::OPEN_CREATE
                | BareMetalFileStat::OPEN_TRUNCATE
        }
        FileOpenMode::CreateNew => {
            BareMetalFileStat::OPEN_WRITE | BareMetalFileStat::OPEN_CREATE_NEW
        }
        FileOpenMode::CreateNewRw => {
            BareMetalFileStat::OPEN_READ
                | BareMetalFileStat::OPEN_WRITE
                | BareMetalFileStat::OPEN_CREATE_NEW
        }
        FileOpenMode::OpenOrCreate => {
            BareMetalFileStat::OPEN_READ
                | BareMetalFileStat::OPEN_WRITE
                | BareMetalFileStat::OPEN_CREATE
        }
        FileOpenMode::Append => {
            BareMetalFileStat::OPEN_WRITE
                | BareMetalFileStat::OPEN_CREATE
                | BareMetalFileStat::OPEN_APPEND
        }
    }
}

/// シーク基準値（0=先頭, 1=現在位置, 2=末尾）を `BareMetalFileStat::SEEK_*` へ変換します。
pub const fn seek_method_to_whence(method: u32) -> Result<u8, u32> {
    match method {
        0 => Ok(BareMetalFileStat::SEEK_START),
        1 => Ok(BareMetalFileStat::SEEK_CURRENT),
        2 => Ok(BareMetalFileStat::SEEK_END),
        _ => Err(ERR_INVALID_INPUT),
    }
}

/// `BareMetalFileStat` を `PalMetadata` へ変換します。
pub const fn stat_to_metadata(stat: BareMetalFileStat) -> PalMetadata {
    let kind = if stat.is_dir() {
        PalFileKind::Directory
    } else {
        PalFileKind::File
    };
    PalMetadata {
        kind,
        is_symlink: false,
        size: stat.len(),
        readonly: stat.is_readonly(),
        modified_unix_nanos: stat.modified_unix_nanos(),
        created_unix_nanos: None,
        dev: 0,
        ino: 0,
    }
}

/// `BareMetalFsDriver::read_dir` 要素を `PalDirEntry` へ変換します。
pub fn stat_to_dir_entry(name: String, stat: BareMetalFileStat) -> PalDirEntry {
    let kind = if stat.is_dir() {
        PalFileKind::Directory
    } else {
        PalFileKind::File
    };
    PalDirEntry {
        name,
        kind,
        is_symlink: false,
    }
}
