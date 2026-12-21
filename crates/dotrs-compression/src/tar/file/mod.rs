use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use dotrs_core::System::IO::{
    AsPath, Directory, File, FileMetadata, IoError, IoErrorKind, IoResult, Path, PathComponent,
    Read, WalkEntry, WalkOptions, Write,
};
use dotrs_core::System::Threading::{CancellationToken, Task};

use crate::common::{
    CompressionError, CompressionErrorKind, CompressionLevel, CompressionResult, ExtractOptions,
};
#[cfg(feature = "gzip")]
use crate::gzip::GZipStream;
#[cfg(feature = "zstd")]
use crate::zstd::ZstandardStream;

use self::extract::extract_to_directory_impl;
use super::header::TarEntryType;
use super::reader::TarEntry;
use super::writer::{TarFormat, TarWriter};

mod extract;

#[inline]
pub(super) const fn invalid_param(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::InvalidParameter, msg)
}

#[inline]
pub(super) const fn unsupported(msg: &'static str) -> CompressionError {
    CompressionError::new(CompressionErrorKind::UnsupportedFeature, msg)
}

/// `TarFile` で作成するアーカイブの圧縮形式指定
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TarCompression {
    /// 出力ファイル名の拡張子（`.tar.gz` / `.tgz` / `.tar.zst` / `.tzst` / `.tar`）から自動判定します。
    #[default]
    Auto,
    /// 無圧縮の素 TAR 形式
    None,
    /// GZip 圧縮 TAR（`.tar.gz` / `.tgz`）
    #[cfg(feature = "gzip")]
    GZip,
    /// Zstandard 圧縮 TAR（`.tar.zst` / `.tzst`）
    #[cfg(feature = "zstd")]
    Zstandard,
}

/// `TarFile::create_from_directory_with_options` 用の作成オプション
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TarCreateOptions {
    /// 出力圧縮形式
    pub compression: TarCompression,
    /// 圧縮レベル（`GZip` / `Zstandard` 圧縮時に適用）
    pub level: CompressionLevel,
    /// TAR ヘッダフォーマット（既定: `TarFormat::Pax`）
    pub format: TarFormat,
    /// アーカイブ直下に基準ディレクトリ名を含めるかどうか
    pub include_base_dir: bool,
    /// 走査時にシンボリックリンク先を辿って格納するかどうか（既定: `false` で除外）
    pub follow_symlinks: bool,
}

impl TarCreateOptions {
    /// 既定値（自動圧縮判定・標準レベル・PAX 形式・ベースディレクトリ除外・Symlink 非追従）で生成します。
    pub const fn new() -> Self {
        Self {
            compression: TarCompression::Auto,
            level: CompressionLevel::Optimal,
            format: TarFormat::Pax,
            include_base_dir: false,
            follow_symlinks: false,
        }
    }

    /// 出力圧縮形式を設定します。
    pub const fn with_compression(mut self, compression: TarCompression) -> Self {
        self.compression = compression;
        self
    }

    /// 圧縮レベルを設定します。
    pub const fn with_level(mut self, level: CompressionLevel) -> Self {
        self.level = level;
        self
    }

    /// TAR 出力フォーマットを設定します。
    pub const fn with_format(mut self, format: TarFormat) -> Self {
        self.format = format;
        self
    }

    /// アーカイブ内に基準ディレクトリ名を含めるかどうかを設定します。
    pub const fn with_include_base_dir(mut self, include: bool) -> Self {
        self.include_base_dir = include;
        self
    }

    /// シンボリックリンクを辿って実体を格納するかどうかを設定します。
    pub const fn with_follow_symlinks(mut self, follow: bool) -> Self {
        self.follow_symlinks = follow;
        self
    }
}

impl Default for TarCreateOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// ディスク上のディレクトリと TAR / `.tar.gz` / `.tar.zst` アーカイブを相互変換する高水準ユーティリティ
pub struct TarFile;

impl TarFile {
    /// 指定ディレクトリ配下から TAR 系アーカイブを作成します（拡張子から圧縮形式を自動判定）。
    pub fn create_from_directory(
        source_dir: impl AsPath,
        destination_archive: impl AsPath,
    ) -> CompressionResult<()> {
        Self::create_from_directory_with_options(
            source_dir,
            destination_archive,
            TarCreateOptions::new(),
        )
    }

    /// オプションを指定してディレクトリから TAR 系アーカイブを作成します。
    pub fn create_from_directory_with_options(
        source_dir: impl AsPath,
        destination_archive: impl AsPath,
        options: TarCreateOptions,
    ) -> CompressionResult<()> {
        create_from_directory_impl(
            source_dir.as_path().as_str(),
            destination_archive.as_path().as_str(),
            options,
            None,
        )
    }

    /// 安全既定オプションおよびマジックナンバー自動判別で TAR 系アーカイブを指定ディレクトリへ展開します。
    pub fn extract_to_directory(
        source_archive: impl AsPath,
        destination_dir: impl AsPath,
    ) -> CompressionResult<()> {
        Self::extract_to_directory_with_options(
            source_archive,
            destination_dir,
            ExtractOptions::new(),
        )
    }

    /// 展開オプションを指定して TAR 系アーカイブを指定ディレクトリへ展開します。
    pub fn extract_to_directory_with_options(
        source_archive: impl AsPath,
        destination_dir: impl AsPath,
        options: ExtractOptions,
    ) -> CompressionResult<()> {
        extract_to_directory_impl(
            source_archive.as_path().as_str(),
            destination_dir.as_path().as_str(),
            options,
            None,
        )
    }

    /// 指定ディレクトリ配下を非同期で TAR 系アーカイブへまとめます。
    pub async fn create_from_directory_async(
        source_dir: impl AsPath,
        destination_archive: impl AsPath,
    ) -> CompressionResult<()> {
        let token = CancellationToken::none();
        Self::create_from_directory_with_token_async(
            source_dir,
            destination_archive,
            TarCreateOptions::new(),
            &token,
        )
        .await
    }

    /// キャンセルトークンおよびオプション付きでディレクトリを非同期 TAR 作成します。
    pub async fn create_from_directory_with_token_async(
        source_dir: impl AsPath,
        destination_archive: impl AsPath,
        options: TarCreateOptions,
        token: &CancellationToken,
    ) -> CompressionResult<()> {
        let (src, dst, tok) = (
            String::from(source_dir.as_path().as_str()),
            String::from(destination_archive.as_path().as_str()),
            token.clone(),
        );
        Task::run(move || create_from_directory_impl(&src, &dst, options, Some(&tok))).await
    }

    /// 安全既定オプションで TAR 系アーカイブを非同期展開します。
    pub async fn extract_to_directory_async(
        source_archive: impl AsPath,
        destination_dir: impl AsPath,
    ) -> CompressionResult<()> {
        let token = CancellationToken::none();
        Self::extract_to_directory_with_token_async(
            source_archive,
            destination_dir,
            ExtractOptions::new(),
            &token,
        )
        .await
    }

    /// キャンセルトークンおよび展開オプション付きで TAR 系アーカイブを非同期展開します。
    pub async fn extract_to_directory_with_token_async(
        source_archive: impl AsPath,
        destination_dir: impl AsPath,
        options: ExtractOptions,
        token: &CancellationToken,
    ) -> CompressionResult<()> {
        let (src, dst, tok) = (
            String::from(source_archive.as_path().as_str()),
            String::from(destination_dir.as_path().as_str()),
            token.clone(),
        );
        Task::run(move || extract_to_directory_impl(&src, &dst, options, Some(&tok))).await
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ResolvedCompression {
    None,
    #[cfg(feature = "gzip")]
    GZip,
    #[cfg(feature = "zstd")]
    Zstandard,
}

pub(super) fn check_token(token: Option<&CancellationToken>) -> CompressionResult<()> {
    if let Some(tok) = token {
        tok.check()?;
    }
    Ok(())
}

fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    let (h_len, s_len) = (haystack.len(), suffix.len());
    h_len >= s_len
        && haystack
            .get(h_len - s_len..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn resolve_create_compression(
    mode: TarCompression,
    dst: &str,
) -> CompressionResult<ResolvedCompression> {
    match mode {
        TarCompression::None => Ok(ResolvedCompression::None),
        #[cfg(feature = "gzip")]
        TarCompression::GZip => Ok(ResolvedCompression::GZip),
        #[cfg(feature = "zstd")]
        TarCompression::Zstandard => Ok(ResolvedCompression::Zstandard),
        TarCompression::Auto => {
            if ends_with_ignore_ascii_case(dst, ".tar.gz")
                || ends_with_ignore_ascii_case(dst, ".tgz")
            {
                #[cfg(feature = "gzip")]
                return Ok(ResolvedCompression::GZip);
                #[cfg(not(feature = "gzip"))]
                return Err(unsupported(
                    "gzip フィーチャが無効なため .tar.gz / .tgz を作成できません",
                ));
            }
            if ends_with_ignore_ascii_case(dst, ".tar.zst")
                || ends_with_ignore_ascii_case(dst, ".tzst")
            {
                #[cfg(feature = "zstd")]
                return Ok(ResolvedCompression::Zstandard);
                #[cfg(not(feature = "zstd"))]
                return Err(unsupported(
                    "zstd フィーチャが無効なため .tar.zst / .tzst を作成できません",
                ));
            }
            Ok(ResolvedCompression::None)
        }
    }
}

fn build_archive_rel_path(
    entry_path: Path<'_>,
    source_root: Path<'_>,
    base_dir_name: Option<&str>,
) -> Option<String> {
    let rel_buf;
    let rel_path = match entry_path.strip_prefix(source_root) {
        Some(rel) => rel,
        None => {
            rel_buf = entry_path.relative_to(source_root)?;
            rel_buf.as_path()
        }
    };
    let mut segments: Vec<&str> = Vec::new();
    if let Some(base) = base_dir_name
        && !base.is_empty()
    {
        segments.push(base);
    }
    for comp in rel_path.components() {
        if let PathComponent::Normal(seg) = comp
            && !seg.is_empty()
        {
            segments.push(seg);
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("/"))
    }
}

struct CancelCheckReader<'a> {
    inner: File,
    token: Option<&'a CancellationToken>,
}

impl Read for CancelCheckReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        check_token(self.token).map_err(IoError::from)?;
        loop {
            match self.inner.read(buf) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == IoErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

fn create_from_directory_impl(
    source_dir: &str,
    destination_archive: &str,
    options: TarCreateOptions,
    token: Option<&CancellationToken>,
) -> CompressionResult<()> {
    check_token(token)?;
    if source_dir.is_empty() || destination_archive.is_empty() {
        return Err(invalid_param(
            "圧縮元ディレクトリまたは出力 TAR ファイルパスが空です",
        ));
    }

    let compression = resolve_create_compression(options.compression, destination_archive)?;
    let src_meta = if options.follow_symlinks {
        File::metadata(source_dir)
    } else {
        File::symlink_metadata(source_dir)
    }
    .map_err(CompressionError::from_io)?;
    if (!options.follow_symlinks && src_meta.is_symlink()) || !src_meta.is_dir() {
        return Err(invalid_param("圧縮元パスが通常ディレクトリではありません"));
    }
    let base_dir_name = options
        .include_base_dir
        .then(|| Path::new(source_dir).file_name())
        .flatten();
    if let Some(parent) = Path::new(destination_archive).parent()
        && !parent.as_str().is_empty()
    {
        Directory::create_all(parent).map_err(CompressionError::from_io)?;
    }

    let res = create_from_directory_inner(
        source_dir,
        destination_archive,
        options,
        compression,
        token,
        base_dir_name,
        &src_meta,
    );
    if res.is_err() {
        let _ = File::delete(destination_archive);
    }
    res
}

fn create_from_directory_inner(
    source_dir: &str,
    destination_archive: &str,
    options: TarCreateOptions,
    compression: ResolvedCompression,
    token: Option<&CancellationToken>,
    base_dir_name: Option<&str>,
    root_meta: &FileMetadata,
) -> CompressionResult<()> {
    let walk_entries = if options.follow_symlinks {
        let mut walk_opts = WalkOptions::new();
        walk_opts.follow_symlinks = true;
        Directory::walk_dir_with_options(source_dir, walk_opts)
    } else {
        Directory::walk_dir(source_dir)
    }
    .map_err(CompressionError::from_io)?;
    check_token(token)?;

    let out_file = File::create(destination_archive).map_err(CompressionError::from_io)?;
    match compression {
        ResolvedCompression::None => {
            let mut sink = out_file;
            write_tar_entries_dyn(
                &mut sink,
                source_dir,
                options,
                token,
                base_dir_name,
                root_meta,
                &walk_entries,
            )?;
            sink.sync_all().map_err(CompressionError::from_io)
        }
        #[cfg(feature = "gzip")]
        ResolvedCompression::GZip => {
            let mut gz = GZipStream::with_level(out_file, options.level);
            write_tar_entries_dyn(
                &mut gz,
                source_dir,
                options,
                token,
                base_dir_name,
                root_meta,
                &walk_entries,
            )?;
            gz.finish()?.sync_all().map_err(CompressionError::from_io)
        }
        #[cfg(feature = "zstd")]
        ResolvedCompression::Zstandard => {
            let mut zst = ZstandardStream::with_level(out_file, options.level);
            write_tar_entries_dyn(
                &mut zst,
                source_dir,
                options,
                token,
                base_dir_name,
                root_meta,
                &walk_entries,
            )?;
            zst.finish()?.sync_all().map_err(CompressionError::from_io)
        }
    }
}

fn write_tar_entries_dyn(
    sink: &mut dyn Write,
    source_dir: &str,
    options: TarCreateOptions,
    token: Option<&CancellationToken>,
    base_dir_name: Option<&str>,
    root_meta: &FileMetadata,
    walk_entries: &[WalkEntry],
) -> CompressionResult<()> {
    let mut writer = TarWriter::with_format(sink, options.format);
    if let Some(base) = base_dir_name
        && !base.is_empty()
    {
        let mut dir_entry = TarEntry::new(TarEntryType::Directory, format!("{base}/"))?;
        dir_entry.set_mode(0o755);
        dir_entry.set_modified_time(root_meta.modified());
        writer.write_entry(&dir_entry)?;
    }

    let src_root = Path::new(source_dir);
    for walked in walk_entries {
        check_token(token)?;
        let meta = if options.follow_symlinks {
            walked.entry.metadata().map_err(CompressionError::from_io)?
        } else {
            if walked.entry.is_symlink() {
                continue;
            }
            let m = walked
                .entry
                .symlink_metadata()
                .map_err(CompressionError::from_io)?;
            if m.is_symlink() {
                continue;
            }
            m
        };
        let Some(rel_name) = build_archive_rel_path(walked.entry.path(), src_root, base_dir_name)
        else {
            continue;
        };

        if meta.is_dir() {
            let mut dir_entry = TarEntry::new(TarEntryType::Directory, format!("{rel_name}/"))?;
            dir_entry.set_mode(0o755);
            dir_entry.set_modified_time(meta.modified());
            writer.write_entry(&dir_entry)?;
        } else if meta.is_file() {
            let src_file = File::open(walked.entry.path()).map_err(CompressionError::from_io)?;
            let file_len = src_file.len().map_err(CompressionError::from_io)?;
            let mut file_entry = TarEntry::new(TarEntryType::RegularFile, rel_name)?;
            file_entry.set_mode(if meta.is_readonly() { 0o444 } else { 0o644 });
            file_entry.set_modified_time(meta.modified());
            file_entry.set_length(file_len);
            let mut cancel_reader = CancelCheckReader {
                inner: src_file,
                token,
            };
            writer.write_entry_from_reader(&file_entry, &mut cancel_reader)?;
        }
        check_token(token)?;
    }

    let _ = writer.finish()?;
    Ok(())
}
