use alloc::string::String;
use alloc::vec::Vec;

use dotrs_core::System::Environment;
use dotrs_core::System::IO::{
    Directory, File, IoErrorKind, Path, PathBuf, Read, Seek, SeekFrom, Write,
};
use dotrs_core::System::Threading::CancellationToken;

use crate::archive_common::{
    QuotaTracker, SafeRelativePath, compose_japanese_voiced_marks, ensure_no_symlink_ancestors,
    should_compose_for_extract,
};
#[cfg(any(feature = "gzip", feature = "zstd"))]
use crate::common::CompressionMode;
use crate::common::{
    CompressionError, CompressionErrorKind, CompressionResult, ExtractOptions, SymlinkPolicy,
    UnicodeNameNormalization,
};
#[cfg(feature = "gzip")]
use crate::gzip::GZipStream;
use crate::tar::header::TarEntryType;
use crate::tar::reader::{TarEntry, TarReadOptions, TarReader};
#[cfg(feature = "zstd")]
use crate::zstd::ZstandardStream;

use super::{ResolvedCompression, check_token, invalid_param, unsupported};

const FILE_IO_BUF_SIZE: usize = 16 * 1024;
const ZSTD_FRAME_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_SKIPPABLE_MIN: u32 = 0x184D_2A50;
const ZSTD_SKIPPABLE_MAX: u32 = 0x184D_2A5F;

#[inline]
const fn unsafe_path(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::UnsafePath, msg)
}

fn detect_archive_compression(file: &mut File) -> CompressionResult<ResolvedCompression> {
    let mut magic = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        let Some(dst) = magic.get_mut(filled..) else {
            break;
        };
        match file.read(dst) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
            Err(err) => return Err(CompressionError::from_io(err)),
        }
    }
    file.seek(SeekFrom::Start(0))
        .map_err(CompressionError::from_io)?;

    if filled >= 2 && matches!(magic, [0x1F, 0x8B, ..]) {
        #[cfg(feature = "gzip")]
        return Ok(ResolvedCompression::GZip);
        #[cfg(not(feature = "gzip"))]
        return Err(unsupported(
            "gzip フィーチャが無効なため GZip 圧縮 TAR アーカイブを展開できません",
        ));
    }
    if filled == 4 {
        let [b0, b1, b2, b3] = magic;
        let magic_u32 = u32::from_le_bytes([b0, b1, b2, b3]);
        if magic_u32 == ZSTD_FRAME_MAGIC
            || (ZSTD_SKIPPABLE_MIN..=ZSTD_SKIPPABLE_MAX).contains(&magic_u32)
        {
            #[cfg(feature = "zstd")]
            return Ok(ResolvedCompression::Zstandard);
            #[cfg(not(feature = "zstd"))]
            return Err(unsupported(
                "zstd フィーチャが無効なため Zstandard 圧縮 TAR アーカイブを展開できません",
            ));
        }
    }
    Ok(ResolvedCompression::None)
}

fn ensure_destination_root_safe(destination_dir: &str) -> CompressionResult<()> {
    match File::symlink_metadata(destination_dir) {
        Ok(meta) => {
            if meta.is_symlink() {
                return Err(unsafe_path(
                    "展開先ルートディレクトリがシンボリックリンクです",
                ));
            }
            if !meta.is_dir() {
                return Err(unsafe_path("展開先ルートパスがディレクトリではありません"));
            }
            Ok(())
        }
        Err(err) if err.kind() == IoErrorKind::NotFound => {
            Directory::create_all(destination_dir).map_err(CompressionError::from_io)
        }
        Err(err) => Err(CompressionError::from_io(err)),
    }
}

fn cleanup_extracted_files(files: &[PathBuf]) {
    for path in files.iter().rev() {
        let _ = File::set_readonly(path, false);
        let _ = File::delete(path);
    }
}

pub(super) fn extract_to_directory_impl(
    source_archive: &str,
    destination_dir: &str,
    options: ExtractOptions,
    token: Option<&CancellationToken>,
) -> CompressionResult<()> {
    check_token(token)?;
    if source_archive.is_empty() || destination_dir.is_empty() {
        return Err(invalid_param(
            "展開元 TAR ファイルパスまたは展開先ディレクトリが空です",
        ));
    }

    ensure_destination_root_safe(destination_dir)?;
    let mut src_file = File::open(source_archive).map_err(CompressionError::from_io)?;
    let compression = detect_archive_compression(&mut src_file)?;
    let mut quota = QuotaTracker::new(options.quota);
    let mut created_files: Vec<PathBuf> = Vec::new();

    let res = match compression {
        ResolvedCompression::None => extract_entries_from_reader(
            &mut src_file,
            0,
            destination_dir,
            options,
            token,
            &mut quota,
            &mut created_files,
        ),
        #[cfg(feature = "gzip")]
        ResolvedCompression::GZip => {
            let archive_len = src_file.len().map_err(CompressionError::from_io)?;
            let mut gz = GZipStream::new(src_file, CompressionMode::Decompress);
            extract_entries_from_reader(
                &mut gz,
                archive_len,
                destination_dir,
                options,
                token,
                &mut quota,
                &mut created_files,
            )
        }
        #[cfg(feature = "zstd")]
        ResolvedCompression::Zstandard => {
            let archive_len = src_file.len().map_err(CompressionError::from_io)?;
            let mut zst = ZstandardStream::new(src_file, CompressionMode::Decompress);
            extract_entries_from_reader(
                &mut zst,
                archive_len,
                destination_dir,
                options,
                token,
                &mut quota,
                &mut created_files,
            )
        }
    };
    if res.is_err() {
        cleanup_extracted_files(&created_files);
    }
    res
}

fn build_path_from_segments(dest_root: Path<'_>, segments: &[String]) -> PathBuf {
    let mut out = dest_root.to_path_buf();
    for seg in segments {
        out.push(seg.as_str());
    }
    out
}

fn update_created_paths_after_rename(
    created_files: &mut [PathBuf],
    from_path: &PathBuf,
    to_path: &PathBuf,
    is_dir: bool,
) {
    for path in created_files.iter_mut() {
        if *path == *from_path {
            *path = to_path.clone();
        } else if is_dir && let Some(tail) = path.as_path().strip_prefix(from_path.as_path()) {
            *path = to_path.as_path().join(tail);
        }
    }
}

fn retroactive_compose_created(
    dest_root: Path<'_>,
    pending: &[(SafeRelativePath, bool)],
    created_files: &mut [PathBuf],
    overwrite: bool,
) -> CompressionResult<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let mut tasks: Vec<(Vec<String>, bool)> = Vec::new();
    for (rel, is_dir) in pending {
        let segs = rel.segments();
        for depth in 1..=segs.len() {
            let Some(prefix) = segs.get(..depth) else {
                continue;
            };
            let Some(last) = prefix.last() else {
                continue;
            };
            if compose_japanese_voiced_marks(last) == *last {
                continue;
            }
            let item_is_dir = depth < segs.len() || *is_dir;
            if let Some((_, existing_dir)) = tasks.iter_mut().find(|(p, _)| p.as_slice() == prefix)
            {
                *existing_dir = *existing_dir || item_is_dir;
            } else {
                tasks.push((prefix.to_vec(), item_is_dir));
            }
        }
    }
    tasks.sort_by(|a, b| b.0.len().cmp(&a.0.len()));

    for (prefix, item_is_dir) in tasks {
        let Some(last) = prefix.last() else {
            continue;
        };
        let mut to_segs = prefix.clone();
        if let Some(slot) = to_segs.last_mut() {
            *slot = compose_japanese_voiced_marks(last);
        }
        let safe_to = SafeRelativePath::parse(&to_segs.join("/"))?;
        let to_path = ensure_no_symlink_ancestors(dest_root, &safe_to, false)?;
        let from_path = build_path_from_segments(dest_root, &prefix);

        let from_meta = match File::symlink_metadata(&from_path) {
            Ok(m) if m.is_symlink() => {
                return Err(unsafe_path(
                    "NFD 正規化リネーム元パスがシンボリックリンクです",
                ));
            }
            Ok(m) => m,
            Err(err) if err.kind() == IoErrorKind::NotFound => continue,
            Err(err) => return Err(CompressionError::from_io(err)),
        };

        match File::symlink_metadata(&to_path) {
            Ok(existing) => {
                if existing.is_symlink() {
                    return Err(unsafe_path(
                        "NFD 正規化リネーム先パスがシンボリックリンクです",
                    ));
                }
                if item_is_dir {
                    if !existing.is_dir() {
                        return Err(unsafe_path(
                            "NFD 正規化リネーム先がディレクトリではありません",
                        ));
                    }
                    let _ = Directory::delete(&from_path);
                    update_created_paths_after_rename(created_files, &from_path, &to_path, true);
                    continue;
                }
                if !overwrite {
                    return Err(CompressionError::new(
                        CompressionErrorKind::Io,
                        "NFD 正規化先の展開先ファイルが既に存在するため上書きできません",
                    ));
                }
                let _ = File::set_readonly(&to_path, false);
                let _ = File::delete(&to_path);
            }
            Err(err) if err.kind() == IoErrorKind::NotFound => {}
            Err(err) => return Err(CompressionError::from_io(err)),
        }

        let was_readonly = !item_is_dir && from_meta.is_readonly();
        if was_readonly {
            let _ = File::set_readonly(&from_path, false);
        }
        File::rename(&from_path, &to_path).map_err(CompressionError::from_io)?;
        if was_readonly {
            File::set_readonly(&to_path, true).map_err(CompressionError::from_io)?;
        }
        update_created_paths_after_rename(created_files, &from_path, &to_path, item_is_dir);
    }
    Ok(())
}

fn prepare_extract_target(
    target_path: &PathBuf,
    is_dir: bool,
    overwrite: bool,
) -> CompressionResult<()> {
    match File::symlink_metadata(target_path) {
        Ok(existing) => {
            if is_dir {
                if existing.is_symlink() || !existing.is_dir() {
                    return Err(unsafe_path(
                        "展開先ディレクトリパスにシンボリックリンクまたは非ディレクトリが存在します",
                    ));
                }
            } else {
                if existing.is_symlink() || existing.is_dir() {
                    return Err(unsafe_path(
                        "展開先ファイルパスにシンボリックリンクまたはディレクトリが存在します",
                    ));
                }
                if !overwrite {
                    return Err(CompressionError::new(
                        CompressionErrorKind::Io,
                        "展開先ファイルが既に存在するため上書きできません",
                    ));
                }
                let _ = File::set_readonly(target_path, false);
            }
            Ok(())
        }
        Err(err) if err.kind() == IoErrorKind::NotFound => {
            if is_dir {
                Directory::create_all(target_path).map_err(CompressionError::from_io)?;
            }
            Ok(())
        }
        Err(err) => Err(CompressionError::from_io(err)),
    }
}

fn extract_entries_from_reader(
    src_reader: &mut dyn Read,
    compressed_hint: u64,
    destination_dir: &str,
    options: ExtractOptions,
    token: Option<&CancellationToken>,
    quota: &mut QuotaTracker,
    created_files: &mut Vec<PathBuf>,
) -> CompressionResult<()> {
    let read_opts = TarReadOptions::new()
        .with_filename_encoding(options.filename_encoding)
        .with_max_entry_bytes(options.quota.max_entry_size);
    #[cfg(feature = "encoding")]
    let read_opts = read_opts.with_glyph_style(options.glyph_style);

    let mut reader = TarReader::with_options(src_reader, read_opts);
    let dest_root = Path::new(destination_dir);
    let need_nfd_tracking = !Environment::is_windows()
        && options.unicode_normalization == UnicodeNameNormalization::Auto;
    let mut macos_retro_done = false;
    let mut pending_nfd_paths: Vec<(SafeRelativePath, bool)> = Vec::new();

    while let Some(entry) = reader.get_next_entry()? {
        check_token(token)?;
        if need_nfd_tracking && !macos_retro_done && reader.is_macos_origin() {
            macos_retro_done = true;
            retroactive_compose_created(
                dest_root,
                &pending_nfd_paths,
                created_files,
                options.overwrite,
            )?;
            pending_nfd_paths.clear();
        }

        match entry.entry_type() {
            TarEntryType::SymbolicLink | TarEntryType::HardLink => match options.symlink_policy {
                SymlinkPolicy::Reject => {
                    return Err(unsafe_path(
                        "TAR アーカイブ内のシンボリックリンクまたはハードリンクエントリは許可されていません",
                    ));
                }
                SymlinkPolicy::Ignore => continue,
            },
            TarEntryType::Directory | TarEntryType::RegularFile => {}
            TarEntryType::Fifo
            | TarEntryType::CharacterDevice
            | TarEntryType::BlockDevice
            | TarEntryType::Other(_) => {
                return Err(unsupported(
                    "通常ファイルおよびディレクトリ以外の特殊 TAR エントリは展開できません",
                ));
            }
        }

        let compose_now =
            should_compose_for_extract(options.unicode_normalization, reader.is_macos_origin());
        let normalized_name = if compose_now {
            compose_japanese_voiced_marks(entry.name())
        } else {
            String::from(entry.name())
        };
        let safe_rel = SafeRelativePath::parse(&normalized_name)?;
        let target_path = ensure_no_symlink_ancestors(dest_root, &safe_rel, true)?;
        quota.begin_entry(Some(entry.length()))?;

        let is_dir = entry.entry_type() == TarEntryType::Directory;
        prepare_extract_target(&target_path, is_dir, options.overwrite)?;
        if !is_dir {
            write_extracted_file(
                &entry,
                &target_path,
                compressed_hint,
                token,
                quota,
                created_files,
            )?;
            if options.preserve_modified_time
                && let Some(mtime) = entry.modified_time()
            {
                File::set_modified(&target_path, mtime).map_err(CompressionError::from_io)?;
            }
            if options.preserve_readonly && (entry.mode() & 0o222) == 0 {
                File::set_readonly(&target_path, true).map_err(CompressionError::from_io)?;
            }
        }

        if need_nfd_tracking
            && !macos_retro_done
            && compose_japanese_voiced_marks(safe_rel.as_str()) != safe_rel.as_str()
        {
            pending_nfd_paths.push((safe_rel, is_dir));
        }
        check_token(token)?;
    }

    Ok(())
}

fn write_extracted_file(
    entry: &TarEntry,
    target_path: &PathBuf,
    compressed_hint: u64,
    token: Option<&CancellationToken>,
    quota: &mut QuotaTracker,
    created_files: &mut Vec<PathBuf>,
) -> CompressionResult<()> {
    let mut out_file = File::create(target_path).map_err(CompressionError::from_io)?;
    created_files.push(target_path.clone());

    let data = entry.data();
    let mut offset = 0usize;
    while offset < data.len() {
        check_token(token)?;
        let end = offset.saturating_add(FILE_IO_BUF_SIZE).min(data.len());
        let Some(chunk) = data.get(offset..end) else {
            break;
        };
        quota.record_written(chunk.len() as u64, compressed_hint)?;
        out_file
            .write_all(chunk)
            .map_err(CompressionError::from_io)?;
        offset = end;
    }

    out_file.sync_all().map_err(CompressionError::from_io)?;
    Ok(())
}
