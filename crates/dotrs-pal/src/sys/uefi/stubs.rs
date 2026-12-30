/// スレッド生成非対応環境向けのダミースレッドハンドル。
pub struct ThreadHandle;

impl ThreadHandle {
    pub fn join(self) -> bool {
        false
    }
}

pub mod console {
    use alloc::vec::Vec;

    use crate::baremetal_common::vtable::ERR_UNSUPPORTED_PLATFORM;
    use crate::console::KeyEvent;

    pub struct RawModeGuard;

    pub fn is_stdin_terminal() -> bool {
        false
    }

    pub fn is_stdout_terminal() -> bool {
        false
    }

    pub fn is_stderr_terminal() -> bool {
        false
    }

    pub fn terminal_size() -> Option<(u16, u16)> {
        None
    }

    pub fn enable_virtual_terminal() -> Result<bool, u32> {
        Ok(false)
    }

    pub fn enable_raw_mode() -> Result<RawModeGuard, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn poll_key(_timeout_ms: Option<u32>) -> Result<Option<KeyEvent>, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn read_password_line() -> Result<Option<Vec<u8>>, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }
}

pub mod env {
    use alloc::string::String;
    use alloc::vec::Vec;

    use crate::baremetal_common::vtable::{
        ERR_IO_ERROR, ERR_UNSUPPORTED_PLATFORM, console_read_hook, runtime_error_to_code,
    };

    pub const NEW_LINE: &str = "\r\n";

    pub fn write_stdout_bytes(bytes: &[u8]) -> Result<usize, u32> {
        if crate::sys::uefi::console_time::write_stdout(bytes) {
            Ok(bytes.len())
        } else {
            Err(ERR_IO_ERROR)
        }
    }

    pub fn write_stdout_str(text: &str) -> Result<(), u32> {
        let _ = write_stdout_bytes(text.as_bytes())?;
        Ok(())
    }

    pub fn flush_stdout() -> Result<(), u32> {
        Ok(())
    }

    pub fn write_stderr_bytes(bytes: &[u8]) -> Result<usize, u32> {
        if crate::sys::uefi::console_time::write_stderr(bytes) {
            Ok(bytes.len())
        } else {
            Err(ERR_IO_ERROR)
        }
    }

    pub fn write_stderr_str(text: &str) -> Result<(), u32> {
        let _ = write_stderr_bytes(text.as_bytes())?;
        Ok(())
    }

    pub fn flush_stderr() -> Result<(), u32> {
        Ok(())
    }

    pub fn read_stdin(out: &mut [u8]) -> Result<usize, u32> {
        if let Some(hook) = console_read_hook() {
            return hook(out).map_err(runtime_error_to_code);
        }
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn read_stdin_line() -> Result<Option<Vec<u8>>, u32> {
        let Some(hook) = console_read_hook() else {
            return Err(ERR_UNSUPPORTED_PLATFORM);
        };
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = hook(&mut byte).map_err(runtime_error_to_code)?;
            if n == 0 {
                return if line.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(line))
                };
            }
            let b = byte.first().copied().unwrap_or(0);
            if b == b'\n' {
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some(line));
            }
            line.push(b);
        }
    }

    pub fn command_line() -> String {
        String::new()
    }

    pub fn args() -> Vec<String> {
        Vec::new()
    }

    pub fn get_var(_name: &str) -> Option<String> {
        None
    }

    pub fn set_var(_name: &str, _value: &str) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn remove_var(_name: &str) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn vars() -> Vec<(String, String)> {
        Vec::new()
    }

    pub fn current_dir() -> Result<String, u32> {
        Ok(String::from("\\"))
    }

    pub fn set_current_dir(_path: &str) -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn current_exe() -> Result<String, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn process_id() -> u32 {
        1
    }

    pub fn processor_count() -> usize {
        1
    }

    pub fn machine_name() -> Result<String, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub const fn os_name() -> &'static str {
        "uefi"
    }

    pub const fn is_windows() -> bool {
        false
    }

    pub const fn is_linux() -> bool {
        false
    }

    pub fn is_privileged_process() -> bool {
        true
    }

    pub fn uptime_nanos() -> u64 {
        crate::sys::uefi::console_time::now_nanos()
    }
}

#[cfg(feature = "fs-watch")]
pub mod fs_watch {
    use alloc::vec::Vec;

    use crate::baremetal_common::vtable::ERR_UNSUPPORTED_PLATFORM;
    use crate::fs::PalWatchEvent;

    pub struct WatchCancel;

    impl WatchCancel {
        pub fn new() -> Result<Self, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn cancel(&self) {}
    }

    pub struct RawFsWatcher;

    impl RawFsWatcher {
        pub fn open(_root: &str, _recursive: bool) -> Result<Self, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn is_closed(&self) -> bool {
            true
        }

        pub fn next_events(
            &self,
            _timeout_ms: Option<u32>,
            _cancel: Option<&WatchCancel>,
        ) -> Result<Vec<PalWatchEvent>, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn close(&self) {}
    }
}

#[cfg(feature = "process")]
pub mod process {
    use alloc::string::String;

    use crate::baremetal_common::vtable::ERR_UNSUPPORTED_PLATFORM;
    use crate::process::{PalProcessResourceUsage, ProcessConfig, SpawnedProcess};

    pub struct RawPipeReader;

    impl RawPipeReader {
        pub fn read(&self, _buf: &mut [u8]) -> Result<usize, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }
    }

    pub struct RawPipeWriter;

    impl RawPipeWriter {
        pub fn write(&self, _buf: &[u8]) -> Result<usize, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn flush(&self) -> Result<(), u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }
    }

    pub struct WaitCancel;

    impl WaitCancel {
        pub fn new() -> Result<Self, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn cancel(&self) {}
    }

    pub struct RawProcess;

    impl RawProcess {
        pub const fn id(&self) -> u32 {
            0
        }

        pub fn try_wait(&self) -> Result<Option<u32>, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn wait_timeout_ms(&self, _millis: u32) -> Result<Option<u32>, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn wait_infinite(&self) -> Result<u32, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn wait_cancellable(&self, _cancel: &WaitCancel) -> Result<Option<u32>, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn kill(&self) -> Result<(), u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }
    }

    pub fn console_code_page() -> u32 {
        65001
    }

    pub fn decode_code_page(_code_page: u32, _bytes: &[u8], _strict: bool) -> Result<String, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn current_resource_usage() -> Result<PalProcessResourceUsage, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn is_running(_pid: u32) -> bool {
        false
    }

    pub fn spawn(_config: &ProcessConfig<'_>) -> Result<SpawnedProcess, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }
}

pub mod signal {
    use core::sync::atomic::{AtomicBool, Ordering};

    use crate::baremetal_common::vtable::ERR_UNSUPPORTED_PLATFORM;

    static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

    pub struct SignalWaitCancel;

    impl SignalWaitCancel {
        pub fn new() -> Result<Self, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn cancel(&self) {}
    }

    pub fn install_shutdown_handler() -> Result<(), u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }

    pub fn is_shutdown_requested() -> bool {
        SHUTDOWN_REQUESTED.load(Ordering::Acquire)
    }

    pub fn trigger_shutdown() {
        SHUTDOWN_REQUESTED.store(true, Ordering::Release);
    }

    pub fn wait_shutdown_cancellable(
        _timeout_ms: Option<u32>,
        _cancel: Option<&SignalWaitCancel>,
    ) -> Result<bool, u32> {
        Err(ERR_UNSUPPORTED_PLATFORM)
    }
}

#[cfg(feature = "tls")]
pub mod tls {
    use alloc::string::String;
    use alloc::vec::Vec;

    use crate::baremetal_common::vtable::ERR_UNSUPPORTED_PLATFORM;
    use crate::tls::{
        DecryptStep, HandshakeStep, SEC_E_NO_CREDENTIALS, SecurityStatus, TlsClientSessionConfig,
        TlsServerSessionConfig,
    };

    pub struct CertificateContext;

    impl CertificateContext {
        pub fn create_self_signed(_subject_x500: &str) -> Result<Self, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn from_pem(_cert_chain_pem: &str, _private_key_pem: &str) -> Result<Self, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn from_pfx(_pfx_bytes: &[u8], _password: &str) -> Result<Self, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn to_cert_pem(&self) -> Result<String, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn export_pem(&self) -> Result<(String, String), u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn export_pfx(&self, _password: &str) -> Result<Vec<u8>, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }
    }

    pub struct RootCertStore;

    impl RootCertStore {
        pub fn new() -> Result<Self, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub fn add_pem(&mut self, _pem: &str) -> Result<(), u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }

        pub const fn len(&self) -> usize {
            0
        }

        pub const fn is_empty(&self) -> bool {
            true
        }

        pub fn try_clone(&self) -> Result<Self, u32> {
            Err(ERR_UNSUPPORTED_PLATFORM)
        }
    }

    pub struct TlsSession;

    impl TlsSession {
        pub fn new_client(
            _verify_certs: bool,
            _enabled_protocols: u32,
        ) -> Result<Self, SecurityStatus> {
            Err(SEC_E_NO_CREDENTIALS)
        }

        pub fn new_client_with_config(
            _cfg: &TlsClientSessionConfig<'_>,
        ) -> Result<Self, SecurityStatus> {
            Err(SEC_E_NO_CREDENTIALS)
        }

        pub fn new_server(
            _cert: &CertificateContext,
            _enabled_protocols: u32,
        ) -> Result<Self, SecurityStatus> {
            Err(SEC_E_NO_CREDENTIALS)
        }

        pub fn new_server_with_config(
            _cfg: &TlsServerSessionConfig<'_>,
        ) -> Result<Self, SecurityStatus> {
            Err(SEC_E_NO_CREDENTIALS)
        }

        pub fn step_handshake(
            &mut self,
            _target_name: Option<&str>,
            _in_data: &[u8],
            _out_token: &mut Vec<u8>,
        ) -> Result<HandshakeStep, SecurityStatus> {
            Err(SEC_E_NO_CREDENTIALS)
        }

        pub fn encrypt(
            &self,
            _plaintext: &[u8],
            _out_record: &mut Vec<u8>,
        ) -> Result<usize, SecurityStatus> {
            Err(SEC_E_NO_CREDENTIALS)
        }

        pub fn decrypt(
            &mut self,
            _in_data: &[u8],
            _out_plaintext: &mut Vec<u8>,
        ) -> Result<DecryptStep, SecurityStatus> {
            Err(SEC_E_NO_CREDENTIALS)
        }

        pub fn begin_renegotiate(
            &mut self,
            _out_token: &mut Vec<u8>,
        ) -> Result<HandshakeStep, SecurityStatus> {
            Err(SEC_E_NO_CREDENTIALS)
        }

        pub fn build_shutdown_token(
            &mut self,
            _out_token: &mut Vec<u8>,
        ) -> Result<(), SecurityStatus> {
            Err(SEC_E_NO_CREDENTIALS)
        }

        pub fn negotiated_protocol(&self) -> Option<u32> {
            None
        }

        pub fn negotiated_alpn(&self) -> Option<&[u8]> {
            None
        }

        pub fn peer_certificate_present(&self) -> bool {
            false
        }
    }
}
