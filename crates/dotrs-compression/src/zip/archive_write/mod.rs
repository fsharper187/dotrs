use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use dotrs_core::System::IO::Hashing::Crc32;
use dotrs_core::System::IO::{IoError, IoErrorKind, IoResult, Read, Seek, SeekFrom, Write};

use crate::archive_common::is_apple_double_or_macos_meta;
use crate::common::{CompressionError, CompressionResult, FlushMode, SansIoEncoder};
use crate::deflate::DeflateEncoder;
#[cfg(feature = "zstd")]
use crate::zstd::{ZstdEncoder, ZstdEncoderOptions};

use self::format::{
    PreparedEntryHeader, ZIP64_THRESHOLD, corrupt_err, finalize_archive_dyn, invalid_param,
    patch_lfh_final_dyn, put_u16_le, put_u32_le, write_lfh_for_create_dyn,
};
use super::archive_read::ZipArchive;
use super::entry::{
    ZipArchiveEntryMeta, ZipArchiveMode, ZipCompressionMethod, ZipEntryOptions, ZipOpenOptions,
};
use super::headers::{
    LFH_FIXED_LEN, LFH_SIGNATURE, find_eocd_and_read_cd, read_u16_le, read_u16_le_or_zero,
    read_u32_le,
};

mod format;

const COPY_BUF_SIZE: usize = 64 * 1024;

/// `Update` / 再書込時に保持する Central Directory 生メタデータ
#[derive(Clone, Debug)]
pub(crate) struct CdEntryRawMeta {
    pub(crate) version_made_by: u16,
    pub(crate) version_needed: u16,
    pub(crate) gp_flag: u16,
    pub(crate) compression_method: u16,
    pub(crate) dos_time: u16,
    pub(crate) dos_date: u16,
    pub(crate) crc32: u32,
    pub(crate) compressed_size: u64,
    pub(crate) uncompressed_size: u64,
    pub(crate) raw_name: Vec<u8>,
    pub(crate) raw_cd_extra: Vec<u8>,
    pub(crate) raw_comment: Vec<u8>,
    pub(crate) external_attributes: u32,
    pub(crate) local_header_offset: u64,
    pub(crate) force_zip64: bool,
}

/// `ZipArchive` の作成・更新モード用内部状態
pub(crate) struct ZipWriteState {
    pub(crate) initial_stream_len: u64,
    pub(crate) write_cursor: u64,
    pub(crate) active_entry: bool,
    pub(crate) records: Vec<CdEntryRawMeta>,
}

impl ZipWriteState {
    pub(crate) const fn new_empty() -> Self {
        Self {
            initial_stream_len: 0,
            write_cursor: 0,
            active_entry: false,
            records: Vec::new(),
        }
    }

    pub(crate) fn new_update(cd_offset: u64, file_len: u64, records: Vec<CdEntryRawMeta>) -> Self {
        Self {
            initial_stream_len: file_len,
            write_cursor: cd_offset,
            active_entry: false,
            records,
        }
    }
}

fn repack_entries_in_place_dyn<S: Read + Write + Seek>(
    stream: &mut S,
    records: &mut [CdEntryRawMeta],
    entries: &mut [ZipArchiveEntryMeta],
) -> CompressionResult<u64> {
    let mut dst_pos = 0u64;
    let mut spans: Vec<(u64, u64, u64)> = Vec::with_capacity(records.len());
    for rec in records.iter() {
        let old_off = rec.local_header_offset;
        if old_off < dst_pos {
            return repack_entries_via_memory_dyn(stream, records, entries);
        }
        stream.seek(SeekFrom::Start(old_off))?;
        let mut lfh = [0u8; LFH_FIXED_LEN];
        stream.read_exact(&mut lfh)?;
        if read_u32_le(&lfh, 0) != Some(LFH_SIGNATURE) {
            return Err(corrupt_err(
                "Update 再配置中に Local File Header シグネチャが一致しませんでした",
            ));
        }
        let fn_len = u64::from(read_u16_le_or_zero(&lfh, 26));
        let ex_len = u64::from(read_u16_le_or_zero(&lfh, 28));
        let hdr_len = (LFH_FIXED_LEN as u64)
            .saturating_add(fn_len)
            .saturating_add(ex_len);
        spans.push((old_off, hdr_len, rec.compressed_size));
        dst_pos = dst_pos
            .saturating_add(hdr_len)
            .saturating_add(rec.compressed_size);
    }

    let mut copy_buf = vec![0u8; COPY_BUF_SIZE];
    let mut cur_dst = 0u64;
    for (idx, &(old_off, hdr_len, comp_size)) in spans.iter().enumerate() {
        let Some(rec) = records.get_mut(idx) else {
            break;
        };
        let has_dd = (rec.gp_flag & 0x0008) != 0;
        if old_off == cur_dst && !has_dd {
            cur_dst = cur_dst.saturating_add(hdr_len).saturating_add(comp_size);
            continue;
        }
        let hdr_usize = usize::try_from(hdr_len)
            .map_err(|_| corrupt_err("Local File Header 長がアドレス上限を超過しました"))?;
        let mut hdr_buf = vec![0u8; hdr_usize];
        stream.seek(SeekFrom::Start(old_off))?;
        stream.read_exact(&mut hdr_buf)?;
        if has_dd {
            rec.gp_flag &= !0x0008;
            if let Some(m) = entries.get_mut(idx) {
                m.gp_flag = rec.gp_flag;
            }
            put_u16_le(&mut hdr_buf, 6, rec.gp_flag);
            put_u32_le(&mut hdr_buf, 14, rec.crc32);
            put_u32_le(
                &mut hdr_buf,
                18,
                if rec.compressed_size >= ZIP64_THRESHOLD {
                    0xFFFF_FFFF
                } else {
                    rec.compressed_size as u32
                },
            );
            put_u32_le(
                &mut hdr_buf,
                22,
                if rec.uncompressed_size >= ZIP64_THRESHOLD {
                    0xFFFF_FFFF
                } else {
                    rec.uncompressed_size as u32
                },
            );
        }
        stream.seek(SeekFrom::Start(cur_dst))?;
        stream.write_all(&hdr_buf)?;
        let (mut remaining, mut src_pos, mut dst_pos_data) = (
            comp_size,
            old_off.saturating_add(hdr_len),
            cur_dst.saturating_add(hdr_len),
        );
        while remaining > 0 {
            let step = usize::try_from(remaining)
                .unwrap_or(copy_buf.len())
                .min(copy_buf.len());
            let Some(chunk) = copy_buf.get_mut(..step) else {
                break;
            };
            stream.seek(SeekFrom::Start(src_pos))?;
            stream.read_exact(chunk)?;
            stream.seek(SeekFrom::Start(dst_pos_data))?;
            stream.write_all(chunk)?;
            src_pos = src_pos.saturating_add(step as u64);
            dst_pos_data = dst_pos_data.saturating_add(step as u64);
            remaining = remaining.saturating_sub(step as u64);
        }
        rec.local_header_offset = cur_dst;
        if let Some(m) = entries.get_mut(idx) {
            m.local_header_offset = cur_dst;
        }
        cur_dst = dst_pos_data;
    }
    Ok(cur_dst)
}

fn repack_entries_via_memory_dyn<S: Read + Write + Seek>(
    stream: &mut S,
    records: &mut [CdEntryRawMeta],
    entries: &mut [ZipArchiveEntryMeta],
) -> CompressionResult<u64> {
    let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(records.len());
    for rec in records.iter() {
        stream.seek(SeekFrom::Start(rec.local_header_offset))?;
        let mut lfh = [0u8; LFH_FIXED_LEN];
        stream.read_exact(&mut lfh)?;
        let fn_len = u64::from(read_u16_le(&lfh, 26).unwrap_or(0));
        let ex_len = u64::from(read_u16_le(&lfh, 28).unwrap_or(0));
        let total = (LFH_FIXED_LEN as u64)
            .saturating_add(fn_len)
            .saturating_add(ex_len)
            .saturating_add(rec.compressed_size);
        let total_usize = usize::try_from(total)
            .map_err(|_| corrupt_err("Update 再配置バッファサイズが上限を超過しました"))?;
        let mut blob = vec![0u8; total_usize];
        stream.seek(SeekFrom::Start(rec.local_header_offset))?;
        stream.read_exact(&mut blob)?;
        blobs.push(blob);
    }
    let mut cur_dst = 0u64;
    stream.seek(SeekFrom::Start(0))?;
    for (idx, blob) in blobs.iter().enumerate() {
        stream.write_all(blob)?;
        if let Some(rec) = records.get_mut(idx) {
            rec.local_header_offset = cur_dst;
        }
        if let Some(meta) = entries.get_mut(idx) {
            meta.local_header_offset = cur_dst;
        }
        cur_dst = cur_dst.saturating_add(blob.len() as u64);
    }
    Ok(cur_dst)
}

impl<S: Write + Seek> ZipArchive<S> {
    /// 既定オプションで新規の ZIP アーカイブを書き込みモード (`Create`) で作成します。
    pub fn create(stream: S) -> CompressionResult<Self> {
        Self::create_with_options(stream, ZipOpenOptions::new())
    }

    /// 指定オプションを用いて新規の ZIP アーカイブを書き込みモード (`Create`) で作成します。
    pub fn create_with_options(mut stream: S, options: ZipOpenOptions) -> CompressionResult<Self> {
        stream.seek(SeekFrom::Start(0))?;
        Ok(Self {
            stream,
            mode: ZipArchiveMode::Create,
            options,
            entries: Vec::new(),
            has_macos_sig: false,
            comment: String::new(),
            write_state: ZipWriteState::new_empty(),
        })
    }

    /// 新しい ZIP エントリを作成し、データ書き込み用の `ZipEntryWriter` を返します。
    pub fn create_entry(
        &mut self,
        entry_name: &str,
        options: ZipEntryOptions,
    ) -> CompressionResult<ZipEntryWriter<'_, S>> {
        if self.mode == ZipArchiveMode::Read {
            return Err(invalid_param(
                "Read モードの ZIP アーカイブへエントリを作成することはできません",
            ));
        }
        if self.write_state.active_entry {
            return Err(invalid_param(
                "前の ZipEntryWriter が finish() される前に次の create_entry() は呼び出せません",
            ));
        }
        let encoder = match options.method {
            ZipCompressionMethod::Stored => EntryEncoder::Stored,
            ZipCompressionMethod::Deflate => {
                EntryEncoder::Deflate(DeflateEncoder::new(options.level))
            }
            #[cfg(feature = "zstd")]
            ZipCompressionMethod::Zstandard => EntryEncoder::Zstd(ZstdEncoder::with_options(
                ZstdEncoderOptions::new().with_level(options.level),
            )),
        };
        let prep = write_lfh_for_create_dyn(
            &mut self.stream,
            self.write_state.write_cursor,
            entry_name,
            &options,
            self.options.text_encoding,
        )?;
        self.write_state.active_entry = true;
        Ok(ZipEntryWriter {
            archive: self,
            prep,
            options,
            encoder,
            crc: Crc32::new(),
            uncompressed_size: 0,
            compressed_size: 0,
            out_buf: Vec::new(),
            finished: false,
        })
    }

    /// Central Directory・ZIP64 EOCD（必要時）・EOCD を書き出してアーカイブを確定し、内部ストリームを返します。
    pub fn finish(mut self) -> CompressionResult<S> {
        if self.mode == ZipArchiveMode::Read {
            return Err(invalid_param(
                "Read モードの ZIP アーカイブで finish() は呼び出せません",
            ));
        }
        if self.write_state.active_entry {
            return Err(invalid_param(
                "未完了の ZipEntryWriter を finish() してからアーカイブを確定してください",
            ));
        }
        finalize_archive_dyn(
            &mut self.stream,
            &self.write_state.records,
            self.write_state.write_cursor,
            self.write_state.initial_stream_len,
            self.mode == ZipArchiveMode::Update,
            self.comment.as_bytes(),
        )?;
        Ok(self.stream)
    }
}

impl<S: Read + Write + Seek> ZipArchive<S> {
    /// 指定された動作モード (`Read` / `Create` / `Update`) とオプションで ZIP アーカイブを開きます。
    pub fn open_mode(
        mut stream: S,
        mode: ZipArchiveMode,
        options: ZipOpenOptions,
    ) -> CompressionResult<Self> {
        match mode {
            ZipArchiveMode::Read => Self::open_with_options(stream, options),
            ZipArchiveMode::Create => Self::create_with_options(stream, options),
            ZipArchiveMode::Update => {
                let file_len = stream.seek(SeekFrom::End(0))?;
                if file_len == 0 {
                    return Ok(Self {
                        stream,
                        mode: ZipArchiveMode::Update,
                        options,
                        entries: Vec::new(),
                        has_macos_sig: false,
                        comment: String::new(),
                        write_state: ZipWriteState::new_update(0, 0, Vec::new()),
                    });
                }
                let parsed = find_eocd_and_read_cd(&mut stream, &options, true)?;
                let write_state = ZipWriteState::new_update(
                    parsed.cd_offset,
                    parsed.file_len,
                    parsed.raw_records,
                );
                Ok(Self {
                    stream,
                    mode: ZipArchiveMode::Update,
                    options,
                    entries: parsed.entries,
                    has_macos_sig: parsed.has_macos_sig,
                    comment: parsed.comment,
                    write_state,
                })
            }
        }
    }

    /// 指定名（無変換フルパス）のエントリをアーカイブから削除し、削除できた場合は `true` を返します。
    pub fn delete_entry(&mut self, entry_name: &str) -> CompressionResult<bool> {
        if self.mode == ZipArchiveMode::Read {
            return Err(invalid_param(
                "Read モードの ZIP アーカイブからエントリを削除することはできません",
            ));
        }
        if self.write_state.active_entry {
            return Err(invalid_param(
                "ZipEntryWriter の書き込み中に delete_entry() は呼び出せません",
            ));
        }
        let Some(pos) = self
            .entries
            .iter()
            .position(|entry| entry.name() == entry_name)
        else {
            return Ok(false);
        };
        self.entries.remove(pos);
        if pos < self.write_state.records.len() {
            self.write_state.records.remove(pos);
        }
        let new_cursor = repack_entries_in_place_dyn(
            &mut self.stream,
            &mut self.write_state.records,
            &mut self.entries,
        )?;
        self.write_state.write_cursor = new_cursor;
        Ok(true)
    }
}

enum EntryEncoder {
    Stored,
    Deflate(DeflateEncoder),
    #[cfg(feature = "zstd")]
    Zstd(ZstdEncoder),
}

fn encode_with_sans_io(
    stream: &mut dyn Write,
    enc: &mut dyn SansIoEncoder,
    buf: &[u8],
    out_buf: &mut Vec<u8>,
    compressed_size: &mut u64,
    flush: FlushMode,
) -> IoResult<()> {
    out_buf.clear();
    enc.encode_chunk(buf, out_buf, flush)
        .map_err(IoError::from)?;
    if !out_buf.is_empty() {
        stream.write_all(out_buf)?;
        *compressed_size = compressed_size.saturating_add(out_buf.len() as u64);
    }
    Ok(())
}

/// ZIP エントリのデータを圧縮して書き込むストリームライター
pub struct ZipEntryWriter<'a, S: Write + Seek> {
    archive: &'a mut ZipArchive<S>,
    prep: PreparedEntryHeader,
    options: ZipEntryOptions,
    encoder: EntryEncoder,
    crc: Crc32,
    uncompressed_size: u64,
    compressed_size: u64,
    out_buf: Vec<u8>,
    finished: bool,
}

impl<S: Write + Seek> ZipEntryWriter<'_, S> {
    fn encode_and_write(&mut self, buf: &[u8], flush: FlushMode) -> IoResult<()> {
        if !buf.is_empty() {
            self.crc.update(buf);
            self.uncompressed_size = self.uncompressed_size.saturating_add(buf.len() as u64);
        }
        match &mut self.encoder {
            EntryEncoder::Stored => {
                if !buf.is_empty() {
                    self.archive.stream.write_all(buf)?;
                    self.compressed_size = self.compressed_size.saturating_add(buf.len() as u64);
                }
                Ok(())
            }
            EntryEncoder::Deflate(enc) => encode_with_sans_io(
                &mut self.archive.stream,
                enc,
                buf,
                &mut self.out_buf,
                &mut self.compressed_size,
                flush,
            ),
            #[cfg(feature = "zstd")]
            EntryEncoder::Zstd(enc) => encode_with_sans_io(
                &mut self.archive.stream,
                enc,
                buf,
                &mut self.out_buf,
                &mut self.compressed_size,
                flush,
            ),
        }
    }

    /// エントリの圧縮終端・CRC-32・サイズを確定し、必要に応じて単一パス ZIP64 ヘッダ差し替えを実行します。
    pub fn finish(mut self) -> CompressionResult<()> {
        self.encode_and_write(&[], FlushMode::Finish)
            .map_err(CompressionError::from_io)?;
        let crc32 = self.crc.current_hash_u32();
        let data_end = self
            .prep
            .data_start
            .checked_add(self.compressed_size)
            .ok_or_else(|| corrupt_err("エントリ終端オフセットがオーバーフローしました"))?;
        let use_z64 = self.uncompressed_size >= ZIP64_THRESHOLD
            || self.compressed_size >= ZIP64_THRESHOLD
            || self.options.force_zip64;

        patch_lfh_final_dyn(
            &mut self.archive.stream,
            self.prep.lfh_offset,
            self.prep.reserved_offset,
            data_end,
            crc32,
            self.compressed_size,
            self.uncompressed_size,
            use_z64,
        )?;

        let ver_needed = if use_z64 { 45 } else { 20 };
        let ver_made = (u16::from(self.prep.host_os) << 8) | ver_needed;
        let method_u16 = self.options.method.as_u16();
        if is_apple_double_or_macos_meta(&self.prep.normalized_name) {
            self.archive.has_macos_sig = true;
        }

        self.archive.entries.push(ZipArchiveEntryMeta {
            name: core::mem::take(&mut self.prep.normalized_name),
            comment: String::new(),
            compressed_length: self.compressed_size,
            length: self.uncompressed_size,
            crc32,
            compression_method: method_u16,
            last_write_time: Some(self.prep.modified_time),
            external_attributes: self.options.external_attributes,
            host_os: self.prep.host_os,
            gp_flag: self.prep.gp_flag,
            is_dir: self.prep.is_dir,
            local_header_offset: self.prep.lfh_offset,
        });
        self.archive.write_state.records.push(CdEntryRawMeta {
            version_made_by: ver_made,
            version_needed: ver_needed,
            gp_flag: self.prep.gp_flag,
            compression_method: method_u16,
            dos_time: self.prep.dos_time,
            dos_date: self.prep.dos_date,
            crc32,
            compressed_size: self.compressed_size,
            uncompressed_size: self.uncompressed_size,
            raw_name: core::mem::take(&mut self.prep.raw_name),
            raw_cd_extra: core::mem::take(&mut self.prep.cd_extra_no_zip64),
            raw_comment: Vec::new(),
            external_attributes: self.options.external_attributes,
            local_header_offset: self.prep.lfh_offset,
            force_zip64: self.options.force_zip64,
        });

        self.archive.write_state.write_cursor = data_end;
        self.archive.write_state.active_entry = false;
        self.finished = true;
        Ok(())
    }
}

impl<S: Write + Seek> Write for ZipEntryWriter<'_, S> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        if self.finished {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "既に完了した ZipEntryWriter へ書き込むことはできません",
            ));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        self.encode_and_write(buf, FlushMode::None)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> IoResult<()> {
        self.archive.stream.flush()
    }
}

impl<S: Write + Seek> Drop for ZipEntryWriter<'_, S> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self
                .archive
                .stream
                .seek(SeekFrom::Start(self.prep.lfh_offset));
            self.archive.write_state.active_entry = false;
        }
    }
}
