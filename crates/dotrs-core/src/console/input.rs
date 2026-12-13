use super::Console;
use crate::System::IO::{IoError, IoErrorKind, IoResult};
use crate::time::TimeSpan;
use alloc::string::String;
use core::fmt;

pub use dotrs_pal::console::{KeyCode, KeyEvent, KeyModifiers};

/// コンソールを Raw モードに維持し、スコープ終了時（`Drop`）に元の端末状態へ復元する RAII ガードです。
pub struct RawModeGuard {
    _inner: dotrs_pal::console::RawModeGuard,
}

impl fmt::Debug for RawModeGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawModeGuard").finish()
    }
}

impl Console {
    /// 標準入力を Raw モードへ切り替え、自動復元ガードを返します。
    /// 標準入力が対話端末でない場合は `IoErrorKind::InvalidInput` を返します。
    pub fn enable_raw_mode() -> IoResult<RawModeGuard> {
        let inner = dotrs_pal::console::enable_raw_mode().map_err(IoError::from_os_error)?;
        Ok(RawModeGuard { _inner: inner })
    }

    /// 待機せずに現在の入力バッファからキー入力を 1 件読み取ります。
    pub fn try_read_key() -> IoResult<Option<KeyEvent>> {
        dotrs_pal::console::poll_key(Some(0)).map_err(IoError::from_os_error)
    }

    /// 指定時間内に入力されたキーイベントを 1 件待機して読み取ります。
    pub fn poll_key(timeout: TimeSpan) -> IoResult<Option<KeyEvent>> {
        let total_nanos = timeout.total_nanos();
        if total_nanos <= 0 {
            return dotrs_pal::console::poll_key(Some(0)).map_err(IoError::from_os_error);
        }

        const MAX_CHUNK_MS: i128 = (u32::MAX - 1) as i128;
        let mut rem_ms = ((total_nanos - 1) / 1_000_000) + 1;
        while rem_ms > 0 {
            let step = rem_ms.min(MAX_CHUNK_MS) as u32;
            if let Some(ev) =
                dotrs_pal::console::poll_key(Some(step)).map_err(IoError::from_os_error)?
            {
                return Ok(Some(ev));
            }
            rem_ms = rem_ms.saturating_sub(step as i128);
        }
        Ok(None)
    }

    /// 次のキー入力が到着するまでブロッキング待機し、1 件読み取ります。
    pub fn read_key() -> IoResult<KeyEvent> {
        match dotrs_pal::console::poll_key(None).map_err(IoError::from_os_error)? {
            Some(ev) => Ok(ev),
            None => Err(IoError::new(
                IoErrorKind::UnexpectedEof,
                "標準入力の終端に到達したためキー入力を読み取れませんでした",
            )),
        }
    }

    /// 端末エコーを抑止してパスワードを 1 行読み取ります。
    pub fn read_password(prompt: Option<&str>) -> IoResult<String> {
        if let Some(p) = prompt
            && !p.is_empty()
        {
            dotrs_pal::env::write_stdout_str(p).map_err(IoError::from_os_error)?;
            dotrs_pal::env::flush_stdout().map_err(IoError::from_os_error)?;
        }

        let Some(bytes) =
            dotrs_pal::console::read_password_line().map_err(IoError::from_os_error)?
        else {
            return Err(IoError::new(
                IoErrorKind::UnexpectedEof,
                "パスワード入力中に標準入力の終端に到達しました",
            ));
        };

        String::from_utf8(bytes).map_err(|_| {
            IoError::new(
                IoErrorKind::InvalidUtf8,
                "パスワード入力に UTF-8 として不正なバイト列が含まれています",
            )
        })
    }
}
