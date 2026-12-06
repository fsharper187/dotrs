use crate::System::IO::{
    AsPath, AsyncRead, AsyncWrite, IoError, IoErrorKind, IoResult, PathBuf, Read, Write,
};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// プロセス環境・OS 情報へのアクセスを提供します（.NET の System.Environment に相当）。
pub struct Environment;

impl Environment {
    /// 現在のプラットフォームの標準改行文字列（.NET の Environment.NewLine に相当）。
    pub const NEW_LINE: &'static str = dotrs_pal::env::NEW_LINE;

    pub const fn new_line() -> &'static str {
        Self::NEW_LINE
    }

    /// 生のコマンドライン文字列を取得します（.NET の Environment.CommandLine に相当）。
    pub fn command_line() -> String {
        dotrs_pal::env::command_line()
    }

    /// コマンドライン引数の一覧を取得します（先頭要素は実行ファイルパス）。
    pub fn args() -> Vec<String> {
        dotrs_pal::env::args()
    }

    /// 任意のコマンドライン文字列を Windows 標準規則で引数配列へ分割します。
    pub fn parse_args(command_line: &str) -> Vec<String> {
        let wide: Vec<u16> = command_line.encode_utf16().collect();
        dotrs_pal::env::parse_command_line_utf16(&wide)
    }

    /// 指定した名前の環境変数を取得します（存在しない場合は None）。
    pub fn get_var(name: &str) -> Option<String> {
        dotrs_pal::env::get_var(name)
    }

    /// 現在のプロセスに環境変数を設定します。
    pub fn set_var(name: &str, value: &str) -> IoResult<()> {
        dotrs_pal::env::set_var(name, value).map_err(IoError::from_os_error)
    }

    /// 現在のプロセスから指定した環境変数を削除します。
    pub fn remove_var(name: &str) -> IoResult<()> {
        dotrs_pal::env::remove_var(name).map_err(IoError::from_os_error)
    }

    /// 現在のプロセスの全環境変数（キーと値のペア）を取得します。
    pub fn vars() -> Vec<(String, String)> {
        dotrs_pal::env::vars()
    }

    /// カレントディレクトリのパスを取得します。
    pub fn current_dir() -> IoResult<PathBuf> {
        dotrs_pal::env::current_dir()
            .map(PathBuf::from)
            .map_err(IoError::from_os_error)
    }

    /// カレントディレクトリを変更します。
    pub fn set_current_dir(path: impl AsPath) -> IoResult<()> {
        dotrs_pal::env::set_current_dir(path.as_path().as_str()).map_err(IoError::from_os_error)
    }

    /// 実行中のバイナリ自身のファイルパスを取得します（.NET の Environment.ProcessPath に相当）。
    pub fn current_exe() -> IoResult<PathBuf> {
        dotrs_pal::env::current_exe()
            .map(PathBuf::from)
            .map_err(IoError::from_os_error)
    }

    /// 現在のプロセス ID を取得します（.NET の Environment.ProcessId に相当）。
    pub fn process_id() -> u32 {
        dotrs_pal::env::process_id()
    }

    /// 論理プロセッサ数を取得します（.NET の Environment.ProcessorCount に相当）。
    pub fn processor_count() -> usize {
        dotrs_pal::env::processor_count()
    }

    /// コンピューター名を取得します（.NET の Environment.MachineName に相当）。
    pub fn machine_name() -> IoResult<String> {
        dotrs_pal::env::machine_name().map_err(IoError::from_os_error)
    }

    /// 指定した終了コードでプロセスを即座に終了します（.NET の Environment.Exit に相当）。
    pub fn exit(code: i32) -> ! {
        dotrs_pal::exit_process(code as u32)
    }
}

fn decode_utf8(bytes: Vec<u8>) -> IoResult<String> {
    String::from_utf8(bytes).map_err(|_| {
        IoError::new(
            IoErrorKind::InvalidUtf8,
            "標準入力に UTF-8 として不正なバイト列が含まれています",
        )
    })
}

/// 標準入力ストリーム（Read / AsyncRead 実装）
#[derive(Clone, Copy, Debug, Default)]
pub struct Stdin;

impl Stdin {
    pub const fn new() -> Self {
        Self
    }

    /// 1 行読み取ります（末尾の \r\n または \n は除去され、EOF の場合は Ok(None) を返します）。
    pub fn read_line(&mut self) -> IoResult<Option<String>> {
        match dotrs_pal::env::read_stdin_line().map_err(IoError::from_os_error)? {
            Some(bytes) => decode_utf8(bytes).map(Some),
            None => Ok(None),
        }
    }

    /// Task::run を用いて非同期で 1 行読み取ります。
    pub async fn read_line_async(&mut self) -> IoResult<Option<String>> {
        dotrs_async::Task::run(|| {
            let mut s = Stdin;
            s.read_line()
        })
        .await
    }
}

impl Read for Stdin {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        dotrs_pal::env::read_stdin(buf).map_err(IoError::from_os_error)
    }
}

impl AsyncRead for Stdin {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let max_len = buf.len();
        let chunk = dotrs_async::Task::run(move || -> IoResult<Vec<u8>> {
            let mut temp = vec![0u8; max_len];
            let n = dotrs_pal::env::read_stdin(&mut temp).map_err(IoError::from_os_error)?;
            temp.truncate(n);
            Ok(temp)
        })
        .await?;
        let Some(dst) = buf.get_mut(..chunk.len()) else {
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "標準入力の読み取りサイズがバッファ長を超えました",
            ));
        };
        dst.copy_from_slice(&chunk);
        Ok(chunk.len())
    }
}

/// 標準出力ストリーム（Write / AsyncWrite 実装）
#[derive(Clone, Copy, Debug, Default)]
pub struct Stdout;

impl Stdout {
    pub const fn new() -> Self {
        Self
    }

    pub fn write_str(&mut self, text: &str) -> IoResult<()> {
        dotrs_pal::env::write_stdout_str(text).map_err(IoError::from_os_error)
    }
}

impl Write for Stdout {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        dotrs_pal::env::write_stdout_bytes(buf).map_err(IoError::from_os_error)
    }

    fn flush(&mut self) -> IoResult<()> {
        dotrs_pal::env::flush_stdout().map_err(IoError::from_os_error)
    }
}

impl AsyncWrite for Stdout {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let owned = buf.to_vec();
        dotrs_async::Task::run(move || {
            dotrs_pal::env::write_stdout_bytes(&owned).map_err(IoError::from_os_error)
        })
        .await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        dotrs_async::Task::run(|| dotrs_pal::env::flush_stdout().map_err(IoError::from_os_error))
            .await
    }
}

/// 標準エラー出力ストリーム（Write / AsyncWrite 実装）
#[derive(Clone, Copy, Debug, Default)]
pub struct Stderr;

impl Stderr {
    pub const fn new() -> Self {
        Self
    }

    pub fn write_str(&mut self, text: &str) -> IoResult<()> {
        dotrs_pal::env::write_stderr_str(text).map_err(IoError::from_os_error)
    }
}

impl Write for Stderr {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        dotrs_pal::env::write_stderr_bytes(buf).map_err(IoError::from_os_error)
    }

    fn flush(&mut self) -> IoResult<()> {
        dotrs_pal::env::flush_stderr().map_err(IoError::from_os_error)
    }
}

impl AsyncWrite for Stderr {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let owned = buf.to_vec();
        dotrs_async::Task::run(move || {
            dotrs_pal::env::write_stderr_bytes(&owned).map_err(IoError::from_os_error)
        })
        .await
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        dotrs_async::Task::run(|| dotrs_pal::env::flush_stderr().map_err(IoError::from_os_error))
            .await
    }
}

// System::Console の拡張メソッド（既存の write / write_line はそのまま維持）
impl crate::System::Console {
    /// 標準エラー出力へ文字列を出力します（.NET の Console.Error.Write に相当）。
    pub fn write_error(text: &str) {
        let _ = dotrs_pal::env::write_stderr_str(text);
    }

    /// 標準エラー出力へ改行付きで文字列を出力します（.NET の Console.Error.WriteLine に相当）。
    pub fn write_error_line(text: &str) {
        Self::write_error(text);
        Self::write_error(Environment::NEW_LINE);
    }

    /// 標準入力から 1 行読み取ります（EOF の場合は Ok(None)）。
    pub fn read_line() -> IoResult<Option<String>> {
        let mut stdin = Stdin;
        stdin.read_line()
    }

    /// 標準入力から非同期で 1 行読み取ります。
    pub async fn read_line_async() -> IoResult<Option<String>> {
        let mut stdin = Stdin;
        stdin.read_line_async().await
    }

    /// 標準出力をフラッシュします。
    pub fn flush() -> IoResult<()> {
        let mut stdout = Stdout;
        stdout.flush()
    }

    /// 標準エラー出力をフラッシュします。
    pub fn flush_error() -> IoResult<()> {
        let mut stderr = Stderr;
        stderr.flush()
    }

    /// 標準入力ストリームを取得します。
    pub const fn stdin() -> Stdin {
        Stdin
    }

    /// 標準出力ストリームを取得します。
    pub const fn stdout() -> Stdout {
        Stdout
    }

    /// 標準エラー出力ストリームを取得します。
    pub const fn stderr() -> Stderr {
        Stderr
    }
}
