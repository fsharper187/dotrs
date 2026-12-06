use alloc::string::String;
use alloc::vec::Vec;

use dotrs_async::CancellationToken;

use crate::io::{AsPath, IoResult, PathBuf};

use super::child::Process;
use super::encoding::{ExitStatus, ProcessOutput, Stdio};

#[derive(Clone, Debug)]
enum EnvChange {
    Set(String, String),
    Remove(String),
}

/// 外部プロセス起動設定ビルダー（クローンして再利用可能）
#[derive(Clone, Debug)]
pub struct ProcessStartInfo {
    pub(super) program: String,
    pub(super) args: Vec<String>,
    pub(super) raw_args: Option<String>,
    pub(super) working_dir: Option<PathBuf>,
    inherit_env: bool,
    env_changes: Vec<EnvChange>,
    pub(super) stdin: Option<Stdio>,
    pub(super) stdout: Option<Stdio>,
    pub(super) stderr: Option<Stdio>,
    pub(super) create_no_window: bool,
    pub(super) kill_on_parent_exit: bool,
}

impl ProcessStartInfo {
    pub fn new(program: impl AsRef<str>) -> Self {
        Self::from_program_str(program.as_ref())
    }

    fn from_program_str(program: &str) -> Self {
        Self {
            program: String::from(program),
            args: Vec::new(),
            raw_args: None,
            working_dir: None,
            inherit_env: true,
            env_changes: Vec::new(),
            stdin: None,
            stdout: None,
            stderr: None,
            create_no_window: false,
            kill_on_parent_exit: false,
        }
    }

    pub fn arg(mut self, arg: impl AsRef<str>) -> Self {
        self.push_arg_str(arg.as_ref());
        self
    }

    fn push_arg_str(&mut self, arg: &str) {
        self.args.push(String::from(arg));
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for item in args {
            self.push_arg_str(item.as_ref());
        }
        self
    }

    /// エスケープを行わずに生のコマンドライン文字列を末尾へ追加します（`cmd.exe /c` 等向け）。
    pub fn raw_args(mut self, raw: impl AsRef<str>) -> Self {
        self.set_raw_args_str(raw.as_ref());
        self
    }

    fn set_raw_args_str(&mut self, raw: &str) {
        self.raw_args = Some(String::from(raw));
    }

    pub fn working_dir(mut self, dir: impl AsPath) -> Self {
        self.set_working_dir_str(dir.as_path().as_str());
        self
    }

    fn set_working_dir_str(&mut self, dir: &str) {
        self.working_dir = Some(PathBuf::from(dir));
    }

    pub fn env(mut self, key: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        self.set_env_str(key.as_ref(), value.as_ref());
        self
    }

    fn set_env_str(&mut self, key: &str, value: &str) {
        self.env_changes
            .push(EnvChange::Set(String::from(key), String::from(value)));
    }

    pub fn envs<I, K, V>(mut self, vars: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        for (k, v) in vars {
            self.set_env_str(k.as_ref(), v.as_ref());
        }
        self
    }

    pub fn env_remove(mut self, key: impl AsRef<str>) -> Self {
        self.remove_env_str(key.as_ref());
        self
    }

    fn remove_env_str(&mut self, key: &str) {
        self.env_changes.push(EnvChange::Remove(String::from(key)));
    }

    /// 親プロセスの環境変数を引き継がず、明示追加した環境変数のみで起動します。
    pub fn env_clear(mut self) -> Self {
        self.inherit_env = false;
        self.env_changes.clear();
        self
    }

    pub const fn stdin(mut self, stdio: Stdio) -> Self {
        self.stdin = Some(stdio);
        self
    }

    pub const fn stdout(mut self, stdio: Stdio) -> Self {
        self.stdout = Some(stdio);
        self
    }

    pub const fn stderr(mut self, stdio: Stdio) -> Self {
        self.stderr = Some(stdio);
        self
    }

    /// 新しいコンソールウィンドウを生成せずにバックグラウンド起動します（`CREATE_NO_WINDOW`）。
    pub const fn create_no_window(mut self, no_window: bool) -> Self {
        self.create_no_window = no_window;
        self
    }

    /// 親プロセスが終了・クラッシュした際、OS の Job Object によって子プロセスも道連れで自動終了させます。
    pub const fn kill_on_parent_exit(mut self, enable: bool) -> Self {
        self.kill_on_parent_exit = enable;
        self
    }

    pub fn program(&self) -> &str {
        &self.program
    }

    pub fn get_args(&self) -> &[String] {
        &self.args
    }

    pub const fn get_working_dir(&self) -> Option<&PathBuf> {
        self.working_dir.as_ref()
    }

    pub(super) fn build_effective_env(&self) -> Option<Vec<(String, String)>> {
        if self.inherit_env && self.env_changes.is_empty() {
            return None;
        }
        let mut vars = if self.inherit_env {
            dotrs_pal::env::vars()
        } else {
            Vec::new()
        };
        for change in &self.env_changes {
            match change {
                EnvChange::Set(k, v) => {
                    if let Some((_, existing_val)) =
                        vars.iter_mut().find(|(ek, _)| ek.eq_ignore_ascii_case(k))
                    {
                        *existing_val = v.clone();
                    } else {
                        vars.push((k.clone(), v.clone()));
                    }
                }
                EnvChange::Remove(k) => {
                    vars.retain(|(ek, _)| !ek.eq_ignore_ascii_case(k));
                }
            }
        }
        Some(vars)
    }

    /// 子プロセスを起動し、実行中ハンドル（`Process`）を返します。
    pub fn start(&self) -> IoResult<Process> {
        Process::start(self)
    }

    /// 子プロセスを起動して完了まで待機し、終了ステータスを返します。
    pub fn run(&self) -> IoResult<ExitStatus> {
        Process::run(self)
    }

    /// 標準出力・標準エラーをパイプで並行回収しながら完了まで待機し、結果を返します。
    pub fn output(&self) -> IoResult<ProcessOutput> {
        Process::output(self)
    }

    pub async fn run_async(&self) -> IoResult<ExitStatus> {
        Process::run_async(self).await
    }

    pub async fn run_with_token_async(&self, token: &CancellationToken) -> IoResult<ExitStatus> {
        Process::run_with_token_async(self, token).await
    }

    pub async fn output_async(&self) -> IoResult<ProcessOutput> {
        Process::output_async(self).await
    }

    pub async fn output_with_token_async(
        &self,
        token: &CancellationToken,
    ) -> IoResult<ProcessOutput> {
        Process::output_with_token_async(self, token).await
    }
}
