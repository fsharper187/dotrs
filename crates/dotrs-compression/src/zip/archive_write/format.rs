use alloc::string::String;
use alloc::vec::Vec;

use dotrs_core::System::Environment;
use dotrs_core::System::IO::Hashing::Crc32;
use dotrs_core::System::IO::{Seek, SeekFrom, Write};
use dotrs_core::System::UtcDateTime;

use crate::archive_common::SafeRelativePath;
#[cfg(feature = "encoding")]
use crate::archive_common::encode_zip_cp932_bytes;
use crate::common::{CompressionError, CompressionErrorKind, CompressionResult, ZipTextEncoding};
use crate::zip::entry::ZipEntryOptions;
use crate::zip::headers::{
    CDH_SIGNATURE, EOCD_SIGNATURE, LFH_FIXED_LEN, LFH_SIGNATURE, ZIP64_EOCD_LOCATOR_SIGNATURE,
    ZIP64_EOCD_SIGNATURE, utc_to_msdos,
};

use super::CdEntryRawMeta;

pub(super) const ZIP64_THRESHOLD: u64 = 0xFFFF_FFFF;
const ZIP64_ENTRY_COUNT_THRESHOLD: usize = 0xFFFF;
const ZIP64_RESERVED_LEN: usize = 20;
const ZIP64_RESERVED_TAG: u16 = 0x5244;

/// 同期書き込みとシークの双方をサポートする内部トレイト（単相化抑止用）
pub(super) trait WriteSeek: Write + Seek {}
impl<T: Write + Seek> WriteSeek for T {}

#[inline]
pub(super) const fn invalid_param(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::InvalidParameter, msg)
}

#[inline]
pub(super) const fn corrupt_err(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::CorruptData, msg)
}

#[inline]
fn default_host_os() -> u8 {
    if Environment::is_windows() { 0 } else { 3 }
}

fn push_u16(out: &mut Vec<u8>, val: u16) {
    out.extend_from_slice(&val.to_le_bytes());
}
fn push_u32(out: &mut Vec<u8>, val: u32) {
    out.extend_from_slice(&val.to_le_bytes());
}
fn push_u64(out: &mut Vec<u8>, val: u64) {
    out.extend_from_slice(&val.to_le_bytes());
}

pub(super) fn put_u16_le(dst: &mut [u8], off: usize, val: u16) {
    if let Some(s) = dst.get_mut(off..off.saturating_add(2)) {
        s.copy_from_slice(&val.to_le_bytes());
    }
}

pub(super) fn put_u32_le(dst: &mut [u8], off: usize, val: u32) {
    if let Some(s) = dst.get_mut(off..off.saturating_add(4)) {
        s.copy_from_slice(&val.to_le_bytes());
    }
}

fn put_u64_le(dst: &mut [u8], off: usize, val: u64) {
    if let Some(s) = dst.get_mut(off..off.saturating_add(8)) {
        s.copy_from_slice(&val.to_le_bytes());
    }
}

fn build_7075_extra(name_crc: u32, utf8_bytes: &[u8]) -> Option<Vec<u8>> {
    let payload_len = 5usize.checked_add(utf8_bytes.len())?;
    let payload_u16 = u16::try_from(payload_len).ok()?;
    let mut extra = Vec::with_capacity(payload_len.saturating_add(4));
    push_u16(&mut extra, 0x7075);
    push_u16(&mut extra, payload_u16);
    extra.push(1);
    push_u32(&mut extra, name_crc);
    extra.extend_from_slice(utf8_bytes);
    Some(extra)
}

fn build_5455_extra(dt: UtcDateTime) -> Vec<u8> {
    let mut extra = Vec::new();
    if let Ok(sec_i32) = i32::try_from(dt.unix_secs()) {
        push_u16(&mut extra, 0x5455);
        push_u16(&mut extra, 5);
        extra.push(0x01);
        extra.extend_from_slice(&sec_i32.to_le_bytes());
    }
    extra
}

fn encode_entry_name(
    normalized_name: &str,
    text_encoding: ZipTextEncoding,
) -> (Vec<u8>, Option<Vec<u8>>, u16) {
    let utf8_bytes = normalized_name.as_bytes();
    if normalized_name.is_ascii() {
        return (utf8_bytes.to_vec(), None, 0);
    }
    if text_encoding == ZipTextEncoding::LegacyJapaneseDual {
        #[cfg(feature = "encoding")]
        if let Ok(cp932_bytes) = encode_zip_cp932_bytes(normalized_name) {
            let crc = Crc32::hash_to_u32(&cp932_bytes);
            return (cp932_bytes, build_7075_extra(crc, utf8_bytes), 0);
        }
    }
    let crc = Crc32::hash_to_u32(utf8_bytes);
    (
        utf8_bytes.to_vec(),
        build_7075_extra(crc, utf8_bytes),
        0x0800,
    )
}

fn serialize_cd_record(rec: &CdEntryRawMeta, out: &mut Vec<u8>) -> CompressionResult<bool> {
    let need_u64 = rec.uncompressed_size >= ZIP64_THRESHOLD || rec.force_zip64;
    let need_c64 = rec.compressed_size >= ZIP64_THRESHOLD || rec.force_zip64;
    let need_o64 = rec.local_header_offset >= ZIP64_THRESHOLD || rec.force_zip64;
    let entry_z64 = need_u64 || need_c64 || need_o64;

    let z64_len = (u16::from(need_u64) + u16::from(need_c64) + u16::from(need_o64)) * 8;
    let total_ex = rec.raw_cd_extra.len().saturating_add(if entry_z64 {
        4 + usize::from(z64_len)
    } else {
        0
    });
    let name_len = u16::try_from(rec.raw_name.len())
        .map_err(|_| invalid_param("ZIP エントリ名が 65535 バイト上限を超過しています"))?;
    let extra_len = u16::try_from(total_ex).map_err(|_| {
        invalid_param("ZIP Central Directory Extra Field が 65535 バイトを超過しています")
    })?;
    let comment_len = u16::try_from(rec.raw_comment.len())
        .map_err(|_| invalid_param("ZIP エントリコメントが 65535 バイトを超過しています"))?;

    let ver_needed = if entry_z64 && rec.version_needed < 45 {
        45
    } else {
        rec.version_needed
    };
    let comp32 = if need_c64 {
        0xFFFF_FFFF
    } else {
        rec.compressed_size as u32
    };
    let uncomp32 = if need_u64 {
        0xFFFF_FFFF
    } else {
        rec.uncompressed_size as u32
    };
    let off32 = if need_o64 {
        0xFFFF_FFFF
    } else {
        rec.local_header_offset as u32
    };

    push_u32(out, CDH_SIGNATURE);
    push_u16(out, rec.version_made_by);
    push_u16(out, ver_needed);
    push_u16(out, rec.gp_flag);
    push_u16(out, rec.compression_method);
    push_u16(out, rec.dos_time);
    push_u16(out, rec.dos_date);
    push_u32(out, rec.crc32);
    push_u32(out, comp32);
    push_u32(out, uncomp32);
    push_u16(out, name_len);
    push_u16(out, extra_len);
    push_u16(out, comment_len);
    push_u32(out, 0);
    push_u32(out, rec.external_attributes);
    push_u32(out, off32);
    out.extend_from_slice(&rec.raw_name);
    out.extend_from_slice(&rec.raw_cd_extra);
    if entry_z64 {
        push_u16(out, 0x0001);
        push_u16(out, z64_len);
        if need_u64 {
            push_u64(out, rec.uncompressed_size);
        }
        if need_c64 {
            push_u64(out, rec.compressed_size);
        }
        if need_o64 {
            push_u64(out, rec.local_header_offset);
        }
    }
    out.extend_from_slice(&rec.raw_comment);
    Ok(entry_z64)
}

fn write_zero_padding(stream: &mut dyn WriteSeek, mut count: u64) -> CompressionResult<()> {
    let zeros = [0u8; 4096];
    while count > 0 {
        let step = usize::try_from(count)
            .unwrap_or(zeros.len())
            .min(zeros.len());
        if let Some(slice) = zeros.get(..step) {
            stream.write_all(slice)?;
        }
        count = count.saturating_sub(step as u64);
    }
    Ok(())
}

pub(super) fn finalize_archive_dyn(
    stream: &mut dyn WriteSeek,
    records: &[CdEntryRawMeta],
    write_cursor: u64,
    initial_stream_len: u64,
    is_update: bool,
    comment_bytes: &[u8],
) -> CompressionResult<()> {
    let comment_len_u16 = u16::try_from(comment_bytes.len())
        .map_err(|_| invalid_param("ZIP アーカイブコメントが 65535 バイトを超過しています"))?;

    let mut cd_buf = Vec::with_capacity(records.len().saturating_mul(64).min(1024 * 1024));
    let mut any_entry_zip64 = false;
    for rec in records {
        if serialize_cd_record(rec, &mut cd_buf)? {
            any_entry_zip64 = true;
        }
    }

    let entry_count = records.len();
    let cd_size = cd_buf.len() as u64;
    let eocd_only_size = 22u64.saturating_add(u64::from(comment_len_u16));
    let mut need_z64 = entry_count >= ZIP64_ENTRY_COUNT_THRESHOLD
        || cd_size >= ZIP64_THRESHOLD
        || any_entry_zip64
        || write_cursor >= ZIP64_THRESHOLD;
    let mut tail_size = cd_size
        .saturating_add(if need_z64 { 76 } else { 0 })
        .saturating_add(eocd_only_size);
    let mut pad_before_cd =
        if is_update && write_cursor.saturating_add(tail_size) < initial_stream_len {
            initial_stream_len.saturating_sub(write_cursor.saturating_add(tail_size))
        } else {
            0
        };
    let mut cd_offset = write_cursor.saturating_add(pad_before_cd);

    if !need_z64 && cd_offset >= ZIP64_THRESHOLD {
        need_z64 = true;
        tail_size = tail_size.saturating_add(76);
        pad_before_cd = if is_update && write_cursor.saturating_add(tail_size) < initial_stream_len
        {
            initial_stream_len.saturating_sub(write_cursor.saturating_add(tail_size))
        } else {
            0
        };
        cd_offset = write_cursor.saturating_add(pad_before_cd);
    }

    stream.seek(SeekFrom::Start(write_cursor))?;
    if pad_before_cd > 0 {
        write_zero_padding(stream, pad_before_cd)?;
    }
    stream.write_all(&cd_buf)?;

    if need_z64 {
        let mut z64 = Vec::with_capacity(76);
        push_u32(&mut z64, ZIP64_EOCD_SIGNATURE);
        push_u64(&mut z64, 44);
        push_u16(&mut z64, (u16::from(default_host_os()) << 8) | 45);
        push_u16(&mut z64, 45);
        push_u32(&mut z64, 0);
        push_u32(&mut z64, 0);
        push_u64(&mut z64, entry_count as u64);
        push_u64(&mut z64, entry_count as u64);
        push_u64(&mut z64, cd_size);
        push_u64(&mut z64, cd_offset);
        push_u32(&mut z64, ZIP64_EOCD_LOCATOR_SIGNATURE);
        push_u32(&mut z64, 0);
        push_u64(&mut z64, cd_offset.saturating_add(cd_size));
        push_u32(&mut z64, 1);
        stream.write_all(&z64)?;
    }

    let cnt16 = if entry_count >= ZIP64_ENTRY_COUNT_THRESHOLD {
        0xFFFF
    } else {
        entry_count as u16
    };
    let cd_size32 = if cd_size >= ZIP64_THRESHOLD {
        0xFFFF_FFFF
    } else {
        cd_size as u32
    };
    let cd_offset32 = if cd_offset >= ZIP64_THRESHOLD {
        0xFFFF_FFFF
    } else {
        cd_offset as u32
    };
    let mut eocd = Vec::with_capacity(22usize.saturating_add(comment_bytes.len()));
    push_u32(&mut eocd, EOCD_SIGNATURE);
    push_u32(&mut eocd, 0);
    push_u16(&mut eocd, cnt16);
    push_u16(&mut eocd, cnt16);
    push_u32(&mut eocd, cd_size32);
    push_u32(&mut eocd, cd_offset32);
    push_u16(&mut eocd, comment_len_u16);
    eocd.extend_from_slice(comment_bytes);
    stream.write_all(&eocd)?;
    stream.flush()?;
    Ok(())
}

pub(super) struct PreparedEntryHeader {
    pub(super) lfh_offset: u64,
    pub(super) reserved_offset: u64,
    pub(super) data_start: u64,
    pub(super) normalized_name: String,
    pub(super) raw_name: Vec<u8>,
    pub(super) cd_extra_no_zip64: Vec<u8>,
    pub(super) gp_flag: u16,
    pub(super) dos_time: u16,
    pub(super) dos_date: u16,
    pub(super) modified_time: UtcDateTime,
    pub(super) host_os: u8,
    pub(super) is_dir: bool,
}

pub(super) fn write_lfh_for_create_dyn(
    stream: &mut dyn WriteSeek,
    write_cursor: u64,
    entry_name: &str,
    options: &ZipEntryOptions,
    text_encoding: ZipTextEncoding,
) -> CompressionResult<PreparedEntryHeader> {
    let is_dir = entry_name.ends_with('/') || entry_name.ends_with('\\');
    let safe = SafeRelativePath::parse(entry_name)?;
    let mut normalized_name = String::from(safe.as_str());
    if is_dir {
        normalized_name.push('/');
    }

    let (raw_name, extra_7075, gp_utf8_flag) = encode_entry_name(&normalized_name, text_encoding);
    let modified_time = options.modified_time.unwrap_or_else(UtcDateTime::now);
    let (dos_time, dos_date) = utc_to_msdos(modified_time);
    let extra_5455 = build_5455_extra(modified_time);

    let mut cd_extra_no_zip64 = Vec::with_capacity(
        extra_7075
            .as_ref()
            .map_or(0, Vec::len)
            .saturating_add(extra_5455.len()),
    );
    if let Some(ref e7075) = extra_7075 {
        cd_extra_no_zip64.extend_from_slice(e7075);
    }
    cd_extra_no_zip64.extend_from_slice(&extra_5455);

    let name_len_u16 = u16::try_from(raw_name.len())
        .map_err(|_| invalid_param("ZIP エントリ名が 65535 バイト上限を超過しています"))?;
    let lfh_extra_len = cd_extra_no_zip64.len().saturating_add(ZIP64_RESERVED_LEN);
    let lfh_extra_len_u16 = u16::try_from(lfh_extra_len).map_err(|_| {
        invalid_param("ZIP Local File Header Extra Field が 65535 バイトを超過しています")
    })?;
    let _ = u16::try_from(cd_extra_no_zip64.len().saturating_add(28)).map_err(|_| {
        invalid_param("ZIP Central Directory Extra Field が 65535 バイトを超過しています")
    })?;

    let mut hdr = Vec::with_capacity(LFH_FIXED_LEN + raw_name.len() + lfh_extra_len);
    push_u32(&mut hdr, LFH_SIGNATURE);
    push_u16(&mut hdr, 20);
    push_u16(&mut hdr, gp_utf8_flag);
    push_u16(&mut hdr, options.method.as_u16());
    push_u16(&mut hdr, dos_time);
    push_u16(&mut hdr, dos_date);
    push_u32(&mut hdr, 0);
    push_u32(&mut hdr, 0);
    push_u32(&mut hdr, 0);
    push_u16(&mut hdr, name_len_u16);
    push_u16(&mut hdr, lfh_extra_len_u16);
    hdr.extend_from_slice(&raw_name);
    hdr.extend_from_slice(&cd_extra_no_zip64);

    let reserved_offset = write_cursor
        .checked_add(LFH_FIXED_LEN as u64)
        .and_then(|v| v.checked_add(raw_name.len() as u64))
        .and_then(|v| v.checked_add(cd_extra_no_zip64.len() as u64))
        .ok_or_else(|| corrupt_err("Local File Header オフセットがオーバーフローしました"))?;
    let data_start = reserved_offset
        .checked_add(ZIP64_RESERVED_LEN as u64)
        .ok_or_else(|| corrupt_err("Local File Header データオフセットがオーバーフローしました"))?;

    push_u16(&mut hdr, ZIP64_RESERVED_TAG);
    push_u16(&mut hdr, 16);
    hdr.extend_from_slice(&[0u8; 16]);
    stream.seek(SeekFrom::Start(write_cursor))?;
    stream.write_all(&hdr)?;

    Ok(PreparedEntryHeader {
        lfh_offset: write_cursor,
        reserved_offset,
        data_start,
        normalized_name,
        raw_name,
        cd_extra_no_zip64,
        gp_flag: gp_utf8_flag,
        dos_time,
        dos_date,
        modified_time,
        host_os: default_host_os(),
        is_dir,
    })
}

pub(super) fn patch_lfh_final_dyn(
    stream: &mut dyn WriteSeek,
    lfh_offset: u64,
    reserved_offset: u64,
    data_end: u64,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    use_zip64_sizes: bool,
) -> CompressionResult<()> {
    if use_zip64_sizes {
        stream.seek(SeekFrom::Start(lfh_offset.saturating_add(4)))?;
        stream.write_all(&45u16.to_le_bytes())?;
    }
    let mut sizes_patch = [0u8; 12];
    put_u32_le(&mut sizes_patch, 0, crc32);
    put_u32_le(
        &mut sizes_patch,
        4,
        if use_zip64_sizes {
            0xFFFF_FFFF
        } else {
            compressed_size as u32
        },
    );
    put_u32_le(
        &mut sizes_patch,
        8,
        if use_zip64_sizes {
            0xFFFF_FFFF
        } else {
            uncompressed_size as u32
        },
    );
    stream.seek(SeekFrom::Start(lfh_offset.saturating_add(14)))?;
    stream.write_all(&sizes_patch)?;
    if use_zip64_sizes {
        let mut z64_patch = [0u8; 20];
        put_u16_le(&mut z64_patch, 0, 0x0001);
        put_u16_le(&mut z64_patch, 2, 16);
        put_u64_le(&mut z64_patch, 4, uncompressed_size);
        put_u64_le(&mut z64_patch, 12, compressed_size);
        stream.seek(SeekFrom::Start(reserved_offset))?;
        stream.write_all(&z64_patch)?;
    }
    stream.seek(SeekFrom::Start(data_end))?;
    Ok(())
}
