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
    /// US-ASCII（CP20127）
    pub const ASCII: Self = Self::CodePage(20127);
    /// Latin-1 / ISO-8859-1（CP28591）
    pub const LATIN1: Self = Self::CodePage(28591);
    /// ISO-2022-JP（CP50220）
    pub const ISO_2022_JP: Self = Self::CodePage(50220);
    /// EUC-JP（CP51932）
    pub const EUC_JP: Self = Self::CodePage(51932);
    /// IBM EBCDIC カタカナ拡張（CP930 / CCSID 290+300）
    pub const CP930: Self = Self::CodePage(930);
    /// IBM EBCDIC 英小文字拡張（CP939 / CCSID 1027+300）
    pub const CP939: Self = Self::CodePage(939);

    /// `System::Text::Encoding` から対応する `ProcessEncoding` を構築します。
    #[cfg(feature = "encoding")]
    pub const fn from_encoding(encoding: crate::text::encoding::Encoding) -> Self {
        use crate::text::encoding::Encoding;
        match encoding {
            Encoding::Utf8 | Encoding::Utf8Bom => Self::Utf8,
            Encoding::Utf16Le => Self::Utf16Le,
            Encoding::Utf16Be => Self::Utf16Be,
            Encoding::Utf32Le => Self::CodePage(12000),
            Encoding::Utf32Be => Self::CodePage(12001),
            Encoding::Ascii => Self::ASCII,
            Encoding::Latin1 => Self::LATIN1,
            Encoding::ShiftJis => Self::SHIFT_JIS,
            Encoding::EucJp => Self::EUC_JP,
            Encoding::Iso2022Jp => Self::ISO_2022_JP,
            Encoding::Cp930 => Self::CP930,
            Encoding::Cp939 => Self::CP939,
        }
    }

    /// 対応する `System::Text::Encoding` へ解決します（非対応の OS 固有コードページは `None`）。
    #[cfg(feature = "encoding")]
    pub fn to_encoding(self) -> Option<crate::text::encoding::Encoding> {
        use crate::text::encoding::Encoding;
        match self {
            Self::Utf8 => Some(Encoding::Utf8),
            Self::Utf16Le => Some(Encoding::Utf16Le),
            Self::Utf16Be => Some(Encoding::Utf16Be),
            Self::Console => Encoding::from_code_page(process::console_code_page()),
            Self::CodePage(cp) => Encoding::from_code_page(cp),
        }
    }

    /// 指定したエンコーディングでバイト列を厳密にデコードします。
    pub fn decode(self, bytes: &[u8]) -> IoResult<String> {
        #[cfg(feature = "encoding")]
        {
            if let Some(enc) = self.to_encoding() {
                return enc.decode(bytes).map_err(IoError::from);
            }
            let cp = match self {
                Self::Console => process::console_code_page(),
                Self::CodePage(cp) => cp,
                _ => 65001,
            };
            process::decode_code_page(cp, bytes, true).map_err(IoError::from_os_error)
        }
        #[cfg(not(feature = "encoding"))]
        {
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
    }

    /// 不正なバイト列を置換文字（U+FFFD）へ置き換えてデコードします。
    pub fn decode_lossy(self, bytes: &[u8]) -> String {
        #[cfg(feature = "encoding")]
        {
            if let Some(enc) = self.to_encoding() {
                return enc.decode_lossy(bytes);
            }
            let cp = match self {
                Self::Console => process::console_code_page(),
                Self::CodePage(cp) => cp,
                _ => 65001,
            };
            process::decode_code_page(cp, bytes, false)
                .unwrap_or_else(|_| String::from_utf8_lossy(bytes).into_owned())
        }
        #[cfg(not(feature = "encoding"))]
        {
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

    /// 指定したエンコーディングで文字列を厳密にバイト列へエンコードします。
    pub fn encode(self, text: &str) -> IoResult<Vec<u8>> {
        #[cfg(feature = "encoding")]
        {
            if let Some(enc) = self.to_encoding() {
                enc.encode(text).map_err(IoError::from)
            } else {
                Err(IoError::new(
                    IoErrorKind::InvalidInput,
                    "指定されたコードページへのエンコードには対応していません",
                ))
            }
        }
        #[cfg(not(feature = "encoding"))]
        {
            match self {
                Self::Utf8 | Self::CodePage(65001) => Ok(Vec::from(text.as_bytes())),
                Self::Utf16Le | Self::CodePage(1200) => Ok(encode_utf16_inline(text, true)),
                Self::Utf16Be | Self::CodePage(1201) => Ok(encode_utf16_inline(text, false)),
                Self::CodePage(20127) => encode_ascii_inline(text),
                Self::CodePage(28591) => encode_latin1_inline(text),
                Self::Console => Self::CodePage(process::console_code_page()).encode(text),
                Self::CodePage(_) => Err(IoError::new(
                    IoErrorKind::InvalidInput,
                    "この文字コードへのエンコードには encoding feature が必要です",
                )),
            }
        }
    }

    /// 表現できない文字を代替バイト（`'?'` 等）へ置き換えてエンコードします。
    pub fn encode_lossy(self, text: &str) -> Vec<u8> {
        #[cfg(feature = "encoding")]
        {
            if let Some(enc) = self.to_encoding() {
                enc.encode_lossy(text)
            } else {
                encode_ascii_lossy(text)
            }
        }
        #[cfg(not(feature = "encoding"))]
        {
            match self {
                Self::Utf8 | Self::CodePage(65001) => Vec::from(text.as_bytes()),
                Self::Utf16Le | Self::CodePage(1200) => encode_utf16_inline(text, true),
                Self::Utf16Be | Self::CodePage(1201) => encode_utf16_inline(text, false),
                Self::CodePage(20127) => encode_ascii_lossy(text),
                Self::CodePage(28591) => encode_latin1_lossy(text),
                Self::Console => Self::CodePage(process::console_code_page()).encode_lossy(text),
                Self::CodePage(_) => encode_ascii_lossy(text),
            }
        }
    }
}

#[cfg(feature = "encoding")]
impl From<crate::text::encoding::Encoding> for ProcessEncoding {
    fn from(encoding: crate::text::encoding::Encoding) -> Self {
        Self::from_encoding(encoding)
    }
}

#[cfg(feature = "encoding")]
impl TryFrom<ProcessEncoding> for crate::text::encoding::Encoding {
    type Error = IoError;

    fn try_from(value: ProcessEncoding) -> Result<Self, Self::Error> {
        value.to_encoding().ok_or_else(|| {
            IoError::new(
                IoErrorKind::InvalidInput,
                "指定された ProcessEncoding に対応する Encoding が存在しません",
            )
        })
    }
}

fn encode_ascii_lossy(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for ch in text.chars() {
        out.push(if ch.is_ascii() { ch as u8 } else { b'?' });
    }
    out
}

#[cfg(not(feature = "encoding"))]
fn encode_utf16_inline(text: &str, little_endian: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len().saturating_mul(2));
    let mut buf = [0u16; 2];
    for ch in text.chars() {
        for &mut unit in ch.encode_utf16(&mut buf) {
            if little_endian {
                out.extend_from_slice(&unit.to_le_bytes());
            } else {
                out.extend_from_slice(&unit.to_be_bytes());
            }
        }
    }
    out
}

#[cfg(not(feature = "encoding"))]
fn encode_ascii_inline(text: &str) -> IoResult<Vec<u8>> {
    if text.is_ascii() {
        return Ok(Vec::from(text.as_bytes()));
    }
    Err(IoError::new(
        IoErrorKind::InvalidData,
        "ASCII で表現できない文字が含まれています",
    ))
}

#[cfg(not(feature = "encoding"))]
fn encode_latin1_inline(text: &str) -> IoResult<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    for ch in text.chars() {
        let cp = ch as u32;
        if cp <= 0xFF {
            out.push(cp as u8);
        } else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "Latin-1 で表現できない文字が含まれています",
            ));
        }
    }
    Ok(out)
}

#[cfg(not(feature = "encoding"))]
fn encode_latin1_lossy(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for ch in text.chars() {
        let cp = ch as u32;
        out.push(if cp <= 0xFF { cp as u8 } else { b'?' });
    }
    out
}

#[cfg(not(feature = "encoding"))]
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

#[cfg(not(feature = "encoding"))]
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
