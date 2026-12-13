use super::{KeyCode, KeyEvent, KeyModifiers};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::{align_of, size_of};

type Handle = *mut c_void;

const STD_INPUT_HANDLE: u32 = -10i32 as u32;
const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
const STD_ERROR_HANDLE: u32 = -12i32 as u32;

const ERROR_INVALID_PARAMETER: u32 = 87;
const INFINITE: u32 = 0xFFFF_FFFF;
const WAIT_TIMEOUT: u32 = 258;
const WAIT_FAILED: u32 = 0xFFFF_FFFF;

const ENABLE_PROCESSED_INPUT: u32 = 0x0001;
const ENABLE_LINE_INPUT: u32 = 0x0002;
const ENABLE_ECHO_INPUT: u32 = 0x0004;
const ENABLE_WINDOW_INPUT: u32 = 0x0008;
const ENABLE_EXTENDED_FLAGS: u32 = 0x0080;
const ENABLE_VIRTUAL_TERMINAL_INPUT: u32 = 0x0200;

const ENABLE_PROCESSED_OUTPUT: u32 = 0x0001;
const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

const KEY_EVENT: u16 = 0x0001;
const RIGHT_ALT_PRESSED: u32 = 0x0001;
const LEFT_ALT_PRESSED: u32 = 0x0002;
const RIGHT_CTRL_PRESSED: u32 = 0x0004;
const LEFT_CTRL_PRESSED: u32 = 0x0008;
const SHIFT_PRESSED: u32 = 0x0010;

#[repr(C)]
#[derive(Clone, Copy)]
struct COORD {
    X: i16,
    Y: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SMALL_RECT {
    Left: i16,
    Top: i16,
    Right: i16,
    Bottom: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CONSOLE_SCREEN_BUFFER_INFO {
    dwSize: COORD,
    dwCursorPosition: COORD,
    wAttributes: u16,
    srWindow: SMALL_RECT,
    dwMaximumWindowSize: COORD,
}

const _: [(); 22] = [(); size_of::<CONSOLE_SCREEN_BUFFER_INFO>()];

#[repr(C)]
#[derive(Clone, Copy)]
struct KEY_EVENT_RECORD {
    bKeyDown: i32,
    wRepeatCount: u16,
    wVirtualKeyCode: u16,
    wVirtualScanCode: u16,
    uChar: u16,
    dwControlKeyState: u32,
}

const _: [(); 16] = [(); size_of::<KEY_EVENT_RECORD>()];

#[repr(C)]
#[derive(Clone, Copy)]
union INPUT_RECORD_EVENT {
    KeyEvent: KEY_EVENT_RECORD,
    _raw: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct INPUT_RECORD {
    EventType: u16,
    Event: INPUT_RECORD_EVENT,
}

const _: [(); 20] = [(); size_of::<INPUT_RECORD>()];
const _: [(); 4] = [(); align_of::<INPUT_RECORD>()];

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
    fn GetStdHandle(nStdHandle: u32) -> Handle;
    fn GetConsoleMode(hConsoleHandle: Handle, lpMode: *mut u32) -> i32;
    fn SetConsoleMode(hConsoleHandle: Handle, dwMode: u32) -> i32;
    fn GetConsoleScreenBufferInfo(
        hConsoleOutput: Handle,
        lpConsoleScreenBufferInfo: *mut CONSOLE_SCREEN_BUFFER_INFO,
    ) -> i32;
    fn WaitForSingleObject(hHandle: Handle, dwMilliseconds: u32) -> u32;
    fn GetNumberOfConsoleInputEvents(hConsoleInput: Handle, lpcNumberOfEvents: *mut u32) -> i32;
    fn ReadConsoleInputW(
        hConsoleInput: Handle,
        lpBuffer: *mut INPUT_RECORD,
        nLength: u32,
        lpNumberOfEventsRead: *mut u32,
    ) -> i32;
}

static PENDING_SURROGATE: crate::Mutex<Option<u16>> = crate::Mutex::new(None);

fn valid_std_handle(kind: u32) -> Option<Handle> {
    let h = unsafe { GetStdHandle(kind) };
    if h.is_null() || h == (-1isize as Handle) {
        None
    } else {
        Some(h)
    }
}

fn console_mode(handle: Handle) -> Option<u32> {
    let mut mode: u32 = 0;
    if unsafe { GetConsoleMode(handle, &mut mode) } != 0 {
        Some(mode)
    } else {
        None
    }
}

fn is_std_terminal(kind: u32) -> bool {
    valid_std_handle(kind).is_some_and(|h| console_mode(h).is_some())
}

/// 標準入力が対話端末（コンソール）であるかを返します。
pub fn is_stdin_terminal() -> bool {
    is_std_terminal(STD_INPUT_HANDLE)
}

/// 標準出力が対話端末（コンソール）であるかを返します。
pub fn is_stdout_terminal() -> bool {
    is_std_terminal(STD_OUTPUT_HANDLE)
}

/// 標準エラー出力が対話端末（コンソール）であるかを返します。
pub fn is_stderr_terminal() -> bool {
    is_std_terminal(STD_ERROR_HANDLE)
}

/// 端末の現在サイズ `(cols, rows)` を取得します。端末でない場合は `None` を返します。
pub fn terminal_size() -> Option<(u16, u16)> {
    for kind in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        let Some(handle) = valid_std_handle(kind) else {
            continue;
        };
        let mut info = core::mem::MaybeUninit::<CONSOLE_SCREEN_BUFFER_INFO>::zeroed();
        if unsafe { GetConsoleScreenBufferInfo(handle, info.as_mut_ptr()) } == 0 {
            continue;
        }
        let info = unsafe { info.assume_init() };
        let cols_i32 = (info.srWindow.Right as i32)
            .saturating_sub(info.srWindow.Left as i32)
            .saturating_add(1);
        let rows_i32 = (info.srWindow.Bottom as i32)
            .saturating_sub(info.srWindow.Top as i32)
            .saturating_add(1);
        if let (Ok(cols), Ok(rows)) = (u16::try_from(cols_i32), u16::try_from(rows_i32))
            && cols > 0
            && rows > 0
        {
            return Some((cols, rows));
        }
    }
    None
}

/// 標準出力・標準エラー出力の ANSI / Virtual Terminal エスケープ処理を有効化します。
pub fn enable_virtual_terminal() -> Result<bool, u32> {
    let mut enabled_any = false;
    for kind in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        let Some(handle) = valid_std_handle(kind) else {
            continue;
        };
        let Some(mode) = console_mode(handle) else {
            continue;
        };
        let next_mode = mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
        if (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0 {
            if unsafe { SetConsoleMode(handle, next_mode) } == 0 {
                return Err(unsafe { GetLastError() });
            }
        }
        enabled_any = true;
    }
    Ok(enabled_any)
}

/// コンソールを Raw モードへ移行し、`Drop` 時に元のモードへ自動復元する RAII ガードです。
pub struct RawModeGuard {
    stdin_handle: Handle,
    orig_in_mode: u32,
    stdout_handle: Option<(Handle, u32)>,
}

// OS のコンソールモードハンドルはプロセス全体で共有されるため Send として扱えます。
unsafe impl Send for RawModeGuard {}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        *PENDING_SURROGATE.lock() = None;
        unsafe {
            if SetConsoleMode(self.stdin_handle, self.orig_in_mode | ENABLE_EXTENDED_FLAGS) == 0 {
                let _ = SetConsoleMode(self.stdin_handle, self.orig_in_mode);
            }
            if let Some((out_h, orig_out)) = self.stdout_handle {
                let _ = SetConsoleMode(out_h, orig_out);
            }
        }
    }
}

/// 標準入力を Raw モード（非カノニカル・エコー無効・Ctrl+C 透過）へ切り替えます。
pub fn enable_raw_mode() -> Result<RawModeGuard, u32> {
    let Some(stdin_handle) = valid_std_handle(STD_INPUT_HANDLE) else {
        return Err(ERROR_INVALID_PARAMETER);
    };
    let Some(orig_in_mode) = console_mode(stdin_handle) else {
        return Err(ERROR_INVALID_PARAMETER);
    };

    let raw_in = (orig_in_mode
        & !(ENABLE_PROCESSED_INPUT
            | ENABLE_LINE_INPUT
            | ENABLE_ECHO_INPUT
            | ENABLE_VIRTUAL_TERMINAL_INPUT))
        | ENABLE_WINDOW_INPUT
        | ENABLE_EXTENDED_FLAGS;

    if unsafe { SetConsoleMode(stdin_handle, raw_in) } == 0 {
        let fallback_in = orig_in_mode
            & !(ENABLE_PROCESSED_INPUT
                | ENABLE_LINE_INPUT
                | ENABLE_ECHO_INPUT
                | ENABLE_VIRTUAL_TERMINAL_INPUT);
        if unsafe { SetConsoleMode(stdin_handle, fallback_in) } == 0 {
            return Err(unsafe { GetLastError() });
        }
    }

    let stdout_handle = valid_std_handle(STD_OUTPUT_HANDLE).and_then(|out_h| {
        let orig_out = console_mode(out_h)?;
        let raw_out = orig_out | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
        if raw_out != orig_out {
            let _ = unsafe { SetConsoleMode(out_h, raw_out) };
        }
        Some((out_h, orig_out))
    });

    *PENDING_SURROGATE.lock() = None;

    Ok(RawModeGuard {
        stdin_handle,
        orig_in_mode,
        stdout_handle,
    })
}

fn modifiers_from_state(state: u32) -> KeyModifiers {
    let mut mods = KeyModifiers::NONE;
    if (state & SHIFT_PRESSED) != 0 {
        mods |= KeyModifiers::SHIFT;
    }
    if (state & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0 {
        mods |= KeyModifiers::CONTROL;
    }
    if (state & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) != 0 {
        mods |= KeyModifiers::ALT;
    }
    mods
}

fn is_modifier_only_vk(vk: u16) -> bool {
    matches!(
        vk,
        0x10..=0x14 | 0x5B | 0x5C | 0x90 | 0x91 | 0xA0..=0xA5
    )
}

fn translate_key_record(key: KEY_EVENT_RECORD) -> Option<KeyEvent> {
    if key.bKeyDown == 0 || is_modifier_only_vk(key.wVirtualKeyCode) {
        return None;
    }

    let u_char = key.uChar;
    let vk = key.wVirtualKeyCode;
    let mods = modifiers_from_state(key.dwControlKeyState);

    // UTF-16 サロゲートペア入力の結合
    if (0xD800..=0xDBFF).contains(&u_char) {
        *PENDING_SURROGATE.lock() = Some(u_char);
        return None;
    }
    if (0xDC00..=0xDFFF).contains(&u_char) {
        let hi = PENDING_SURROGATE.lock().take()?;
        let code_point =
            0x1_0000u32 + ((((hi as u32) - 0xD800) << 10) | ((u_char as u32) - 0xDC00));
        let ch = char::from_u32(code_point)?;
        return Some(KeyEvent::new(KeyCode::Char(ch), mods));
    }
    *PENDING_SURROGATE.lock() = None;

    let code = match vk {
        0x08 => KeyCode::Backspace,
        0x09 => {
            if mods.contains(KeyModifiers::SHIFT) {
                KeyCode::BackTab
            } else {
                KeyCode::Tab
            }
        }
        0x0D => KeyCode::Enter,
        0x1B => KeyCode::Escape,
        0x21 => KeyCode::PageUp,
        0x22 => KeyCode::PageDown,
        0x23 => KeyCode::End,
        0x24 => KeyCode::Home,
        0x25 => KeyCode::Left,
        0x26 => KeyCode::Up,
        0x27 => KeyCode::Right,
        0x28 => KeyCode::Down,
        0x2D => KeyCode::Insert,
        0x2E => KeyCode::Delete,
        0x70..=0x7B => KeyCode::F((vk.saturating_sub(0x70).saturating_add(1)) as u8),
        _ => {
            if u_char == 0x7F {
                KeyCode::Backspace
            } else if mods.contains(KeyModifiers::CONTROL) && (0x01..=0x1A).contains(&u_char) {
                let ch = ((u_char as u8).saturating_sub(1).saturating_add(b'a')) as char;
                KeyCode::Char(ch)
            } else if u_char >= 0x20 {
                let ch = char::from_u32(u_char as u32)?;
                KeyCode::Char(ch)
            } else if u_char == 0
                && (mods.contains(KeyModifiers::CONTROL) || mods.contains(KeyModifiers::ALT))
                && (0x41..=0x5A).contains(&vk)
            {
                let ch = ((vk as u8).saturating_sub(b'A').saturating_add(b'a')) as char;
                KeyCode::Char(ch)
            } else {
                return None;
            }
        }
    };

    Some(KeyEvent::new(code, mods))
}

/// 指定タイムアウト（ミリ秒、`None` で無期限）内にキー入力を 1 件読み取ります。
pub fn poll_key(timeout_ms: Option<u32>) -> Result<Option<KeyEvent>, u32> {
    let Some(handle) = valid_std_handle(STD_INPUT_HANDLE) else {
        return Err(ERROR_INVALID_PARAMETER);
    };
    if console_mode(handle).is_none() {
        return Err(ERROR_INVALID_PARAMETER);
    }

    let start_ns = crate::now_nanos();
    loop {
        let mut num_events: u32 = 0;
        if unsafe { GetNumberOfConsoleInputEvents(handle, &mut num_events) } == 0 {
            return Err(unsafe { GetLastError() });
        }

        if num_events == 0 {
            let wait_ms = match timeout_ms {
                None => INFINITE,
                Some(0) => return Ok(None),
                Some(total_ms) => {
                    let elapsed_ms = crate::now_nanos().saturating_sub(start_ns) / 1_000_000;
                    if elapsed_ms >= (total_ms as u64) {
                        return Ok(None);
                    }
                    (total_ms as u64).saturating_sub(elapsed_ms) as u32
                }
            };
            let rc = unsafe { WaitForSingleObject(handle, wait_ms) };
            if rc == WAIT_TIMEOUT {
                return Ok(None);
            }
            if rc == WAIT_FAILED {
                return Err(unsafe { GetLastError() });
            }
            continue;
        }

        let mut rec = core::mem::MaybeUninit::<INPUT_RECORD>::zeroed();
        let mut read_count: u32 = 0;
        if unsafe { ReadConsoleInputW(handle, rec.as_mut_ptr(), 1, &mut read_count) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        if read_count == 0 {
            continue;
        }
        let rec = unsafe { rec.assume_init() };
        if rec.EventType != KEY_EVENT {
            continue;
        }
        let key = unsafe { rec.Event.KeyEvent };
        if let Some(ev) = translate_key_record(key) {
            return Ok(Some(ev));
        }
    }
}

struct EchoSuppressGuard {
    handle: Handle,
    orig_mode: u32,
}

impl Drop for EchoSuppressGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = SetConsoleMode(self.handle, self.orig_mode);
        }
    }
}

/// 端末入力時はエコーを抑止し、1 行のパスワード入力を読み取ります。
pub fn read_password_line() -> Result<Option<Vec<u8>>, u32> {
    if let Some(handle) = valid_std_handle(STD_INPUT_HANDLE)
        && let Some(orig_mode) = console_mode(handle)
    {
        let masked_mode = orig_mode & !ENABLE_ECHO_INPUT;
        if unsafe { SetConsoleMode(handle, masked_mode) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        let guard = EchoSuppressGuard { handle, orig_mode };
        let res = crate::env::read_stdin_line();
        drop(guard);
        let _ = crate::env::write_stdout_str(crate::env::NEW_LINE);
        return res;
    }

    crate::env::read_stdin_line()
}
