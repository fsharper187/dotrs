use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use dotrs_pal::process::{self, StdioMode};

use crate::io::{IoError, IoErrorKind, IoResult};

/// 子プロセスの標準入出力ストリーム接続方法
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Stdio {
    /// 親プロセスの標準入出力をそのまま共有します（`start` / `run` の既定値）。
    #[default]
    Inherit,
    /// 親プロセスと子プロセスの間を匿名パイプで接続します（`output` の `stdout` / `stderr` 既定値）。
    Piped,
    /// OS の `NUL` デバイスへ接続し、入力を即 EOF・出力を破棄します（`output` の `stdin` 既定値）。
    Null,
}

impl Stdio {
    pub(super) const fn to_pal(self) -> StdioMode {
        match self {
            Self::Inherit => StdioMode::Inherit,
            Self::Piped => StdioMode::Piped,
            Self::Null => StdioMode::Null,
        }
    }
}

/// プロセス出力バイト列の明示的デコード用エンコーディング
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProcessEncoding {
    /// UTF-8（先頭に UTF-8 BOM がある場合は除去します）。
    #[default]
    Utf8,
    /// UTF-16 リトルエンディアン（`wsl.exe --status` / `--list` 等向け。先頭 BOM があれば除去します）。
    Utf16Le,
    /// UTF-16 ビッグエンディアン（先頭 BOM があれば除去します）。
    Utf16Be,
    /// OS のコンソール出力コードページ（日本語 Windows 環境では既定で CP932 / Shift-JIS）。
    Console,
    /// 明示的なコードページ番号（例: `ProcessEncoding::SHIFT_JIS`）。
    CodePage(u32),
}

impl ProcessEncoding {
    /// 日本語 Shift-JIS（Windows-31J / CP932）
    pub const SHIFT_JIS: Self = Self::CodePage(932);

    /// 指定したエンコーディングでバイト列を厳密にデコードします。
    pub fn decode(self, bytes: &[u8]) -> IoResult<String> {
        match self {
            Self::Utf8 => {
                let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
                core::str::from_utf8(body).map(String::from).map_err(|_| {
                    IoError::new(
                        IoErrorKind::InvalidUtf8,
                        "プロセス出力が有効な UTF-8 ではありません",
                    )
                })
            }
            Self::Utf16Le => decode_utf16(bytes, true, true),
            Self::Utf16Be => decode_utf16(bytes, false, true),
            Self::Console => Self::CodePage(process::console_code_page()).decode(bytes),
            Self::CodePage(65001) => Self::Utf8.decode(bytes),
            Self::CodePage(cp) => {
                process::decode_code_page(cp, bytes, true).map_err(IoError::from_os_error)
            }
        }
    }

    /// 不正なバイト列を置換文字（U+FFFD）へ置き換えてデコードします。
    pub fn decode_lossy(self, bytes: &[u8]) -> String {
        match self {
            Self::Utf8 => {
                let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
                String::from_utf8_lossy(body).into_owned()
            }
            Self::Utf16Le => decode_utf16_lossy(bytes, true),
            Self::Utf16Be => decode_utf16_lossy(bytes, false),
            Self::Console => Self::CodePage(process::console_code_page()).decode_lossy(bytes),
            Self::CodePage(65001) => Self::Utf8.decode_lossy(bytes),
            Self::CodePage(cp) => process::decode_code_page(cp, bytes, false)
                .unwrap_or_else(|_| String::from_utf8_lossy(bytes).into_owned()),
        }
    }
}

fn decode_utf16(bytes: &[u8], little_endian: bool, strict: bool) -> IoResult<String> {
    let body = if little_endian {
        bytes.strip_prefix(&[0xFF, 0xFE]).unwrap_or(bytes)
    } else {
        bytes.strip_prefix(&[0xFE, 0xFF]).unwrap_or(bytes)
    };

    if strict && !body.len().is_multiple_of(2) {
        return Err(IoError::new(
            IoErrorKind::InvalidData,
            "UTF-16 出力のバイト長が奇数です",
        ));
    }

    let units = body.chunks_exact(2).filter_map(|pair| {
        let &[b0, b1] = pair else {
            return None;
        };
        Some(if little_endian {
            u16::from_le_bytes([b0, b1])
        } else {
            u16::from_be_bytes([b0, b1])
        })
    });

    let mut out = String::with_capacity(body.len() / 2);
    for decoded in core::char::decode_utf16(units) {
        match decoded {
            Ok(ch) => out.push(ch),
            Err(_) if !strict => out.push('\u{FFFD}'),
            Err(_) => {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "UTF-16 出力に不正なサロゲートが含まれています",
                ));
            }
        }
    }
    if !strict && !body.len().is_multiple_of(2) {
        out.push('\u{FFFD}');
    }
    Ok(out)
}

fn decode_utf16_lossy(bytes: &[u8], little_endian: bool) -> String {
    decode_utf16(bytes, little_endian, false).unwrap_or_default()
}

/// 終了したプロセスの終了ステータス
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitStatus {
    code: u32,
}

impl ExitStatus {
    pub const fn from_raw(code: u32) -> Self {
        Self { code }
    }

    /// 符号付き 32 ビット終了コードを返します（.NET の `ExitCode` に相当）。
    pub const fn code(self) -> i32 {
        self.code as i32
    }

    /// OS 生の 32 ビット符号なし終了コードを返します。
    pub const fn raw_code(self) -> u32 {
        self.code
    }

    /// 終了コードが `0`（正常終了）であるかを返します。
    pub const fn success(self) -> bool {
        self.code == 0
    }
}

impl fmt::Display for ExitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ExitStatus({})", self.code())
    }
}

/// 完了した子プロセスの終了ステータスと標準出力・標準エラー生バイト列
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl ProcessOutput {
    pub const fn success(&self) -> bool {
        self.status.success()
    }

    pub const fn exit_code(&self) -> i32 {
        self.status.code()
    }

    /// 標準出力を UTF-8 文字列スライスとして参照します（先頭 BOM があれば除去、ゼロアロケーション）。
    pub fn stdout_str(&self) -> IoResult<&str> {
        let body = self
            .stdout
            .strip_prefix(&[0xEF, 0xBB, 0xBF])
            .unwrap_or(&self.stdout);
        core::str::from_utf8(body).map_err(|_| {
            IoError::new(
                IoErrorKind::InvalidUtf8,
                "標準出力が有効な UTF-8 ではありません",
            )
        })
    }

    /// 標準エラー出力を UTF-8 文字列スライスとして参照します（先頭 BOM があれば除去、ゼロアロケーション）。
    pub fn stderr_str(&self) -> IoResult<&str> {
        let body = self
            .stderr
            .strip_prefix(&[0xEF, 0xBB, 0xBF])
            .unwrap_or(&self.stderr);
        core::str::from_utf8(body).map_err(|_| {
            IoError::new(
                IoErrorKind::InvalidUtf8,
                "標準エラー出力が有効な UTF-8 ではありません",
            )
        })
    }

    /// 指定したエンコーディングで標準出力を `String` へデコードします。
    pub fn stdout_string(&self, encoding: ProcessEncoding) -> IoResult<String> {
        encoding.decode(&self.stdout)
    }

    /// 指定したエンコーディングで標準エラー出力を `String` へデコードします。
    pub fn stderr_string(&self, encoding: ProcessEncoding) -> IoResult<String> {
        encoding.decode(&self.stderr)
    }

    /// 指定したエンコーディングで標準出力を置換文字付きで `String` へデコードします。
    pub fn stdout_string_lossy(&self, encoding: ProcessEncoding) -> String {
        encoding.decode_lossy(&self.stdout)
    }

    /// 指定したエンコーディングで標準エラー出力を置換文字付きで `String` へデコードします。
    pub fn stderr_string_lossy(&self, encoding: ProcessEncoding) -> String {
        encoding.decode_lossy(&self.stderr)
    }
}
