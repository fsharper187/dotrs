use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use dotrs_pal::fs::{self, FileOpenMode};

use super::error::{IoError, IoErrorKind, IoResult};
use super::fs::{Directory, File, open_str};
use super::path::{AsPath, Path, PathBuf};
use super::traits::{Read, Seek, SeekFrom, Write};

const MAX_CREATE_ATTEMPTS: usize = 16;
static FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn nibble_to_hex(n: u8) -> u8 {
    let v = n & 0x0F;
    if v < 10 { b'0' + v } else { b'a' + (v - 10) }
}

fn generate_random_hex_32() -> String {
    let mut raw = [0u8; 16];
    if !dotrs_pal::fill_random_bytes(&mut raw) {
        let seq = FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = dotrs_pal::env::process_id() as u64;
        let tid = dotrs_pal::current_thread_id();
        let seed = dotrs_pal::now_nanos()
            ^ (dotrs_pal::utc_now_nanos() as u64)
            ^ pid.rotate_left(17)
            ^ tid.rotate_left(33)
            ^ seq;
        let hi = splitmix64(seed);
        let lo = splitmix64(seed ^ 0xA076_1D64_78BD_642F);
        if let Some(dst) = raw.get_mut(..8) {
            dst.copy_from_slice(&hi.to_le_bytes());
        }
        if let Some(dst) = raw.get_mut(8..16) {
            dst.copy_from_slice(&lo.to_le_bytes());
        }
    }

    let mut out = String::with_capacity(32);
    for b in raw {
        out.push(nibble_to_hex(b >> 4) as char);
        out.push(nibble_to_hex(b) as char);
    }
    out
}

fn validate_affix(affix: &str) -> IoResult<()> {
    if affix.bytes().any(|b| b == b'/' || b == b'\\' || b == 0) {
        return Err(IoError::new(
            IoErrorKind::InvalidInput,
            "一時ファイル名の接頭辞／接尾辞にパス区切り文字または NUL は指定できません",
        ));
    }
    Ok(())
}

fn build_candidate_path(dir: &str, prefix: &str, suffix: &str) -> PathBuf {
    let rand_hex = generate_random_hex_32();
    let mut file_name = String::with_capacity(
        prefix
            .len()
            .saturating_add(rand_hex.len())
            .saturating_add(suffix.len()),
    );
    file_name.push_str(prefix);
    file_name.push_str(&rand_hex);
    file_name.push_str(suffix);
    Path::new(dir).join(&file_name)
}

fn create_temp_file_str(dir: &str, prefix: &str, suffix: &str) -> IoResult<TempFile> {
    if dir.is_empty() {
        return Err(IoError::new(
            IoErrorKind::InvalidInput,
            "一時ファイルの作成先ディレクトリが空です",
        ));
    }
    validate_affix(prefix)?;
    validate_affix(suffix)?;

    for _ in 0..MAX_CREATE_ATTEMPTS {
        let candidate = build_candidate_path(dir, prefix, suffix);
        match open_str(candidate.as_str(), FileOpenMode::CreateNewRw) {
            Ok(file) => {
                return Ok(TempFile {
                    file: Some(file),
                    path: candidate,
                    auto_delete: true,
                });
            }
            Err(err) if err.kind() == IoErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }

    Err(IoError::new(
        IoErrorKind::AlreadyExists,
        "一時ファイル名の生成が最大リトライ回数内で衝突しました",
    ))
}

fn create_temp_dir_str(dir: &str, prefix: &str) -> IoResult<TempDirectory> {
    if dir.is_empty() {
        return Err(IoError::new(
            IoErrorKind::InvalidInput,
            "一時ディレクトリの作成先が空です",
        ));
    }
    validate_affix(prefix)?;

    for _ in 0..MAX_CREATE_ATTEMPTS {
        let candidate = build_candidate_path(dir, prefix, "");
        match fs::create_dir(candidate.as_str()) {
            Ok(()) => {
                return Ok(TempDirectory {
                    path: candidate,
                    auto_delete: true,
                });
            }
            Err(code) => {
                let err = IoError::from_os_error(code);
                if err.kind() == IoErrorKind::AlreadyExists {
                    continue;
                }
                return Err(err);
            }
        }
    }

    Err(IoError::new(
        IoErrorKind::AlreadyExists,
        "一時ディレクトリ名の生成が最大リトライ回数内で衝突しました",
    ))
}

/// スコープ終了時に自動削除される RAII 一時ファイル
pub struct TempFile {
    file: Option<File>,
    path: PathBuf,
    auto_delete: bool,
}

impl TempFile {
    /// OS の標準一時ディレクトリに一時ファイルを作成します。
    pub fn create() -> IoResult<Self> {
        let base = Path::temp_dir()?;
        create_temp_file_str(base.as_str(), "dotrs_", ".tmp")
    }

    /// 指定したディレクトリ内に一時ファイルを作成します。
    pub fn create_in(dir: impl AsPath) -> IoResult<Self> {
        create_temp_file_str(dir.as_path().as_str(), "dotrs_", ".tmp")
    }

    /// 指定したディレクトリ・接頭辞・接尾辞で一時ファイルを作成します。
    pub fn with_prefix_suffix(dir: impl AsPath, prefix: &str, suffix: &str) -> IoResult<Self> {
        create_temp_file_str(dir.as_path().as_str(), prefix, suffix)
    }

    /// 一時ファイルのパスを返します。
    pub fn path(&self) -> Path<'_> {
        self.path.as_path()
    }

    /// 内部の `File` への不変参照を返します。
    pub fn as_file(&self) -> IoResult<&File> {
        self.file.as_ref().ok_or_else(|| {
            IoError::new(
                IoErrorKind::InvalidInput,
                "一時ファイルハンドルは既に閉じられています",
            )
        })
    }

    /// 内部の `File` への可変参照を返します。
    pub fn as_file_mut(&mut self) -> IoResult<&mut File> {
        self.file.as_mut().ok_or_else(|| {
            IoError::new(
                IoErrorKind::InvalidInput,
                "一時ファイルハンドルは既に閉じられています",
            )
        })
    }

    fn persist_str(mut self, target: &str) -> IoResult<PathBuf> {
        if target.is_empty() {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "保存先のファイルパスが空です",
            ));
        }
        // Windows では開いたハンドルを残したままリネームすると共有違反になるため先行クローズする
        drop(self.file.take());
        fs::rename(self.path.as_str(), target).map_err(IoError::from_os_error)?;
        self.auto_delete = false;
        Ok(PathBuf::from(target))
    }

    /// 一時ファイルを閉じ、指定した保存先へ原子的に移動・上書きして確定します。
    pub fn persist(self, target: impl AsPath) -> IoResult<PathBuf> {
        self.persist_str(target.as_path().as_str())
    }

    /// 自動削除を無効化し、ファイルを残したままパスを返します。
    pub fn keep(mut self) -> PathBuf {
        self.auto_delete = false;
        drop(self.file.take());
        core::mem::take(&mut self.path)
    }
}

impl Read for TempFile {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.as_file_mut()?.read(buf)
    }
}

impl Write for TempFile {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        self.as_file_mut()?.write(buf)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.as_file_mut()?.flush()
    }
}

impl Seek for TempFile {
    fn seek(&mut self, pos: SeekFrom) -> IoResult<u64> {
        self.as_file_mut()?.seek(pos)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        // 先に OS ハンドルを閉じてから削除することで Windows の共有違反を防ぐ
        drop(self.file.take());
        if self.auto_delete && !self.path.as_str().is_empty() {
            let _ = fs::delete_file(self.path.as_str());
        }
    }
}

/// スコープ終了時に配下ごと自動削除される RAII 一時ディレクトリ
pub struct TempDirectory {
    path: PathBuf,
    auto_delete: bool,
}

/// `TempDirectory` の短縮別名
pub type TempDir = TempDirectory;

impl TempDirectory {
    /// OS の標準一時ディレクトリに一時ディレクトリを作成します。
    pub fn create() -> IoResult<Self> {
        let base = Path::temp_dir()?;
        create_temp_dir_str(base.as_str(), "dotrs_dir_")
    }

    /// 指定した親ディレクトリ内に一時ディレクトリを作成します。
    pub fn create_in(dir: impl AsPath) -> IoResult<Self> {
        create_temp_dir_str(dir.as_path().as_str(), "dotrs_dir_")
    }

    /// 指定した親ディレクトリと接頭辞で一時ディレクトリを作成します。
    pub fn with_prefix(dir: impl AsPath, prefix: &str) -> IoResult<Self> {
        create_temp_dir_str(dir.as_path().as_str(), prefix)
    }

    /// 一時ディレクトリのパスを返します。
    pub fn path(&self) -> Path<'_> {
        self.path.as_path()
    }

    /// 自動削除を無効化し、ディレクトリを残したままパスを返します。
    pub fn keep(mut self) -> PathBuf {
        self.auto_delete = false;
        core::mem::take(&mut self.path)
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        if self.auto_delete && !self.path.as_str().is_empty() {
            let _ = Directory::delete_all(&self.path);
        }
    }
}

fn write_atomic_str(path: &str, bytes: &[u8]) -> IoResult<()> {
    if path.is_empty() {
        return Err(IoError::new(
            IoErrorKind::InvalidInput,
            "保存先のファイルパスが空です",
        ));
    }
    let Some(parent) = Path::new(path).parent() else {
        return Err(IoError::new(
            IoErrorKind::InvalidInput,
            "保存先パスから親ディレクトリを特定できません",
        ));
    };
    let parent_dir = if parent.as_str().is_empty() {
        "."
    } else {
        parent.as_str()
    };
    let mut temp = create_temp_file_str(parent_dir, ".tmp_", ".atomic")?;
    temp.write_all(bytes)?;
    temp.as_file()?.sync_all()?;
    let _ = temp.persist_str(path)?;
    Ok(())
}

async fn write_atomic_owned_async(path: PathBuf, bytes: Vec<u8>) -> IoResult<()> {
    dotrs_async::Task::run(move || write_atomic_str(path.as_str(), &bytes)).await
}

impl File {
    /// 同一ディレクトリの一時ファイル経由でバイト列を原子的に書き込み・置換します。
    pub fn write_atomic(path: impl AsPath, bytes: &[u8]) -> IoResult<()> {
        write_atomic_str(path.as_path().as_str(), bytes)
    }

    /// 同一ディレクトリの一時ファイル経由で UTF-8 テキストを原子的に書き込み・置換します。
    pub fn write_atomic_text(path: impl AsPath, text: &str) -> IoResult<()> {
        write_atomic_str(path.as_path().as_str(), text.as_bytes())
    }

    /// 非同期ワーカー上でバイト列を原子的に書き込み・置換します。
    pub async fn write_atomic_async(path: impl AsPath, bytes: &[u8]) -> IoResult<()> {
        write_atomic_owned_async(path.as_path().to_path_buf(), bytes.to_vec()).await
    }

    /// 非同期ワーカー上で UTF-8 テキストを原子的に書き込み・置換します。
    pub async fn write_atomic_text_async(path: impl AsPath, text: &str) -> IoResult<()> {
        write_atomic_owned_async(path.as_path().to_path_buf(), text.as_bytes().to_vec()).await
    }
}
