use alloc::string::String;

/// 子プロセスの標準入出力接続方式
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StdioMode {
    Inherit,
    Piped,
    Null,
}

/// プロセス起動設定
pub struct ProcessConfig<'a> {
    pub program: &'a str,
    pub args: &'a [String],
    pub raw_args: Option<&'a str>,
    pub working_dir: Option<&'a str>,
    pub env_vars: Option<&'a [(String, String)]>,
    pub stdin: StdioMode,
    pub stdout: StdioMode,
    pub stderr: StdioMode,
    pub create_no_window: bool,
    pub kill_on_parent_exit: bool,
}

/// 起動済みプロセスと取得済みパイプハンドル群
pub struct SpawnedProcess {
    pub process: RawProcess,
    pub stdin: Option<RawPipeWriter>,
    pub stdout: Option<RawPipeReader>,
    pub stderr: Option<RawPipeReader>,
}

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "windows")]
pub use windows::{
    RawPipeReader, RawPipeWriter, RawProcess, WaitCancel, console_code_page, decode_code_page,
    spawn,
};

#[cfg(target_os = "linux")]
pub use linux::{
    RawPipeReader, RawPipeWriter, RawProcess, WaitCancel, console_code_page, decode_code_page,
    spawn,
};
