mod input;

pub use input::{KeyCode, KeyEvent, KeyModifiers, RawModeGuard};

use crate::System::IO::{IoError, IoResult};
use crate::env::Environment;
use alloc::string::String;
use core::fmt::Write as _;

/// コンソール出力の文字色・背景色を表す ANSI カラー指定です。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ConsoleColor {
    #[default]
    Default,
    Black,
    Red,
    Green,
    Yellow,
    Blue,
    Magenta,
    Cyan,
    White,
    BrightBlack,
    BrightRed,
    BrightGreen,
    BrightYellow,
    BrightBlue,
    BrightMagenta,
    BrightCyan,
    BrightWhite,
    Ansi256(u8),
    Rgb(u8, u8, u8),
}

impl ConsoleColor {
    /// 前景色を設定する ANSI SGR エスケープシーケンスを文字列バッファへ追記します。
    pub fn write_fg_ansi(self, out: &mut String) {
        match self {
            Self::Default => out.push_str("\x1b[39m"),
            Self::Black => out.push_str("\x1b[30m"),
            Self::Red => out.push_str("\x1b[31m"),
            Self::Green => out.push_str("\x1b[32m"),
            Self::Yellow => out.push_str("\x1b[33m"),
            Self::Blue => out.push_str("\x1b[34m"),
            Self::Magenta => out.push_str("\x1b[35m"),
            Self::Cyan => out.push_str("\x1b[36m"),
            Self::White => out.push_str("\x1b[37m"),
            Self::BrightBlack => out.push_str("\x1b[90m"),
            Self::BrightRed => out.push_str("\x1b[91m"),
            Self::BrightGreen => out.push_str("\x1b[92m"),
            Self::BrightYellow => out.push_str("\x1b[93m"),
            Self::BrightBlue => out.push_str("\x1b[94m"),
            Self::BrightMagenta => out.push_str("\x1b[95m"),
            Self::BrightCyan => out.push_str("\x1b[96m"),
            Self::BrightWhite => out.push_str("\x1b[97m"),
            Self::Ansi256(n) => {
                let _ = write!(out, "\x1b[38;5;{n}m");
            }
            Self::Rgb(r, g, b) => {
                let _ = write!(out, "\x1b[38;2;{r};{g};{b}m");
            }
        }
    }

    /// 背景色を設定する ANSI SGR エスケープシーケンスを文字列バッファへ追記します。
    pub fn write_bg_ansi(self, out: &mut String) {
        match self {
            Self::Default => out.push_str("\x1b[49m"),
            Self::Black => out.push_str("\x1b[40m"),
            Self::Red => out.push_str("\x1b[41m"),
            Self::Green => out.push_str("\x1b[42m"),
            Self::Yellow => out.push_str("\x1b[43m"),
            Self::Blue => out.push_str("\x1b[44m"),
            Self::Magenta => out.push_str("\x1b[45m"),
            Self::Cyan => out.push_str("\x1b[46m"),
            Self::White => out.push_str("\x1b[47m"),
            Self::BrightBlack => out.push_str("\x1b[100m"),
            Self::BrightRed => out.push_str("\x1b[101m"),
            Self::BrightGreen => out.push_str("\x1b[102m"),
            Self::BrightYellow => out.push_str("\x1b[103m"),
            Self::BrightBlue => out.push_str("\x1b[104m"),
            Self::BrightMagenta => out.push_str("\x1b[105m"),
            Self::BrightCyan => out.push_str("\x1b[106m"),
            Self::BrightWhite => out.push_str("\x1b[107m"),
            Self::Ansi256(n) => {
                let _ = write!(out, "\x1b[48;5;{n}m");
            }
            Self::Rgb(r, g, b) => {
                let _ = write!(out, "\x1b[48;2;{r};{g};{b}m");
            }
        }
    }
}

/// 標準入出力およびコンソール端末制御へのアクセスを提供します（.NET の System.Console 相当）。
pub struct Console;

impl Console {
    /// 標準出力へ文字列を出力します（改行なし）。
    pub fn write(text: &str) {
        let _ = dotrs_pal::env::write_stdout_str(text);
    }

    /// 標準出力へ改行付きで文字列を出力します。
    pub fn write_line(text: &str) {
        Self::write(text);
        Self::write(Environment::NEW_LINE);
    }

    /// 標準入力が対話端末（TTY）に接続されているかを返します。
    pub fn is_stdin_terminal() -> bool {
        dotrs_pal::console::is_stdin_terminal()
    }

    /// 標準出力が対話端末（TTY）に接続されているかを返します。
    pub fn is_stdout_terminal() -> bool {
        dotrs_pal::console::is_stdout_terminal()
    }

    /// 標準エラー出力が対話端末（TTY）に接続されているかを返します。
    pub fn is_stderr_terminal() -> bool {
        dotrs_pal::console::is_stderr_terminal()
    }

    /// 標準入力および標準出力の双方が対話端末（TTY）であるかを返します。
    pub fn is_terminal() -> bool {
        Self::is_stdin_terminal() && Self::is_stdout_terminal()
    }

    /// 現在の端末ウィンドウサイズ `(cols, rows)` を取得します。非端末時は `None` を返します。
    pub fn terminal_size() -> Option<(u16, u16)> {
        dotrs_pal::console::terminal_size()
    }

    /// 標準出力・標準エラー出力の Virtual Terminal (ANSI) 処理を有効化します。
    /// 非端末リダイレクト時はエラーとせず `Ok(false)` を返します。
    pub fn enable_virtual_terminal() -> IoResult<bool> {
        dotrs_pal::console::enable_virtual_terminal().map_err(IoError::from_os_error)
    }

    /// 標準出力の前景色を変更します。
    pub fn set_foreground_color(color: ConsoleColor) {
        let mut seq = String::with_capacity(20);
        color.write_fg_ansi(&mut seq);
        Self::write(&seq);
    }

    /// 標準出力の背景色を変更します。
    pub fn set_background_color(color: ConsoleColor) {
        let mut seq = String::with_capacity(20);
        color.write_bg_ansi(&mut seq);
        Self::write(&seq);
    }

    /// 標準出力の色および文字装飾を既定状態へリセットします。
    pub fn reset_color() {
        Self::write("\x1b[0m");
    }

    /// カーソル位置を 0 始まりの `(col, row)` へ移動します（ANSI `\x1b[{row+1};{col+1}H`）。
    pub fn set_cursor_position(col: u16, row: u16) {
        let r = (row as u32).saturating_add(1);
        let c = (col as u32).saturating_add(1);
        let mut seq = String::with_capacity(20);
        let _ = write!(seq, "\x1b[{r};{c}H");
        Self::write(&seq);
    }

    /// カーソルを上へ `n` 行移動します（`0` 指定時は何もしません）。
    pub fn move_cursor_up(n: u16) {
        if n > 0 {
            let mut seq = String::with_capacity(12);
            let _ = write!(seq, "\x1b[{n}A");
            Self::write(&seq);
        }
    }

    /// カーソルを下へ `n` 行移動します（`0` 指定時は何もしません）。
    pub fn move_cursor_down(n: u16) {
        if n > 0 {
            let mut seq = String::with_capacity(12);
            let _ = write!(seq, "\x1b[{n}B");
            Self::write(&seq);
        }
    }

    /// カーソルを右へ `n` 列移動します（`0` 指定時は何もしません）。
    pub fn move_cursor_right(n: u16) {
        if n > 0 {
            let mut seq = String::with_capacity(12);
            let _ = write!(seq, "\x1b[{n}C");
            Self::write(&seq);
        }
    }

    /// カーソルを左へ `n` 列移動します（`0` 指定時は何もしません）。
    pub fn move_cursor_left(n: u16) {
        if n > 0 {
            let mut seq = String::with_capacity(12);
            let _ = write!(seq, "\x1b[{n}D");
            Self::write(&seq);
        }
    }

    /// カーソルの表示・非表示を切り替えます。
    pub fn set_cursor_visible(visible: bool) {
        if visible {
            Self::write("\x1b[?25h");
        } else {
            Self::write("\x1b[?25l");
        }
    }

    /// 画面全体を消去し、カーソルを左上原点へ移動します。
    pub fn clear_screen() {
        Self::write("\x1b[2J\x1b[H");
    }

    /// 現在行全体を消去します。
    pub fn clear_line() {
        Self::write("\x1b[2K");
    }

    /// 代替スクリーンバッファへ切り替えます。
    pub fn enter_alternate_screen() {
        Self::write("\x1b[?1049h");
    }

    /// 通常のスクリーンバッファへ復帰します。
    pub fn leave_alternate_screen() {
        Self::write("\x1b[?1049l");
    }
}
