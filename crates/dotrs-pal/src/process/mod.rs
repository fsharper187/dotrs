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

/// プロセスのメモリ・CPU リソース使用量
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PalProcessResourceUsage {
    pub pid: u32,
    pub working_set_bytes: u64,
    pub peak_working_set_bytes: u64,
    pub user_cpu_nanos: u64,
    pub system_cpu_nanos: u64,
}

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "windows")]
pub use windows::{
    RawPipeReader, RawPipeWriter, RawProcess, WaitCancel, console_code_page,
    current_resource_usage, decode_code_page, is_running, spawn,
};

#[cfg(target_os = "linux")]
pub use linux::{
    RawPipeReader, RawPipeWriter, RawProcess, WaitCancel, console_code_page,
    current_resource_usage, decode_code_page, is_running, spawn,
};

#[cfg(target_os = "uefi")]
pub use crate::sys::uefi::stubs::process::{
    RawPipeReader, RawPipeWriter, RawProcess, WaitCancel, console_code_page,
    current_resource_usage, decode_code_page, is_running, spawn,
};

#[cfg(target_os = "none")]
pub use crate::sys::none::stubs::process::{
    RawPipeReader, RawPipeWriter, RawProcess, WaitCancel, console_code_page,
    current_resource_usage, decode_code_page, is_running, spawn,
};
