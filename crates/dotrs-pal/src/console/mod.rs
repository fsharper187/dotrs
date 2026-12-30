#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "windows")]
pub use windows::{
    RawModeGuard, enable_raw_mode, enable_virtual_terminal, is_stderr_terminal, is_stdin_terminal,
    is_stdout_terminal, poll_key, read_password_line, terminal_size,
};

#[cfg(target_os = "linux")]
pub use linux::{
    RawModeGuard, enable_raw_mode, enable_virtual_terminal, is_stderr_terminal, is_stdin_terminal,
    is_stdout_terminal, poll_key, read_password_line, terminal_size,
};

#[cfg(target_os = "uefi")]
pub use crate::sys::uefi::stubs::console::{
    RawModeGuard, enable_raw_mode, enable_virtual_terminal, is_stderr_terminal, is_stdin_terminal,
    is_stdout_terminal, poll_key, read_password_line, terminal_size,
};

#[cfg(target_os = "none")]
pub use crate::sys::none::stubs::console::{
    RawModeGuard, enable_raw_mode, enable_virtual_terminal, is_stderr_terminal, is_stdin_terminal,
    is_stdout_terminal, poll_key, read_password_line, terminal_size,
};

use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

/// キーボード入力の論理キー種別を表します。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyCode {
    Char(char),
    Enter,
    Escape,
    Backspace,
    Tab,
    BackTab,
    Delete,
    Insert,
    Home,
    End,
    PageUp,
    PageDown,
    Up,
    Down,
    Left,
    Right,
    F(u8),
}

/// キー入力に付随する修飾キー（Shift / Control / Alt）のビットフラグです。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyModifiers(u8);

impl KeyModifiers {
    pub const NONE: Self = Self(0);
    pub const SHIFT: Self = Self(1 << 0);
    pub const CONTROL: Self = Self(1 << 1);
    pub const ALT: Self = Self(1 << 2);

    /// 指定された修飾キーフラグがすべて含まれているかを返します。
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// 修飾キーが 1 つも押されていない場合に `true` を返します。
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// 生のビット値を返します。
    pub const fn bits(self) -> u8 {
        self.0
    }
}

impl BitOr for KeyModifiers {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for KeyModifiers {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for KeyModifiers {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for KeyModifiers {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// 1 回のキー押下イベント（キー種別＋修飾キー）を表します。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyEvent {
    pub code: KeyCode,
    pub modifiers: KeyModifiers,
}

impl KeyEvent {
    /// 指定されたキー種別と修飾キーから `KeyEvent` を生成します。
    pub const fn new(code: KeyCode, modifiers: KeyModifiers) -> Self {
        Self { code, modifiers }
    }

    /// ANSI / VT エスケープシーケンスまたは UTF-8 キー入力バイト列から
    /// 先頭 1 イベントをデコードし、`(KeyEvent, 消費バイト数)` を返します。
    pub fn parse_ansi_sequence(bytes: &[u8]) -> Option<(KeyEvent, usize)> {
        let &first = bytes.first()?;
        if first != 0x1B {
            return parse_non_esc_key(bytes);
        }

        let Some(&second) = bytes.get(1) else {
            return Some((KeyEvent::new(KeyCode::Escape, KeyModifiers::NONE), 1));
        };

        match second {
            b'[' => parse_csi_sequence(bytes),
            b'O' => parse_ss3_sequence(bytes),
            0x1B => Some((KeyEvent::new(KeyCode::Escape, KeyModifiers::NONE), 1)),
            _ => {
                let rest = bytes.get(1..)?;
                let (mut ev, inner_len) = parse_non_esc_key(rest)?;
                ev.modifiers |= KeyModifiers::ALT;
                Some((ev, inner_len.saturating_add(1)))
            }
        }
    }
}

const fn utf8_seq_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first <= 0xDF {
        2
    } else if first <= 0xEF {
        3
    } else {
        4
    }
}

fn parse_non_esc_key(bytes: &[u8]) -> Option<(KeyEvent, usize)> {
    let &b0 = bytes.first()?;
    match b0 {
        b'\r' | b'\n' => Some((KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE), 1)),
        b'\t' => Some((KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE), 1)),
        0x7F | 0x08 => Some((KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE), 1)),
        0x00 => Some((KeyEvent::new(KeyCode::Char(' '), KeyModifiers::CONTROL), 1)),
        0x01..=0x1A => {
            let ch = (b0.saturating_sub(1).saturating_add(b'a')) as char;
            Some((KeyEvent::new(KeyCode::Char(ch), KeyModifiers::CONTROL), 1))
        }
        0x20..=0x7E => Some((
            KeyEvent::new(KeyCode::Char(b0 as char), KeyModifiers::NONE),
            1,
        )),
        0xC2..=0xF4 => {
            let need = utf8_seq_len(b0);
            let slice = bytes.get(..need)?;
            let s = core::str::from_utf8(slice).ok()?;
            let ch = s.chars().next()?;
            Some((KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), need))
        }
        _ => None,
    }
}

fn decode_xterm_modifiers(param: u16) -> KeyModifiers {
    if param <= 1 {
        return KeyModifiers::NONE;
    }
    let bits = param.saturating_sub(1);
    let mut mods = KeyModifiers::NONE;
    if (bits & 1) != 0 {
        mods |= KeyModifiers::SHIFT;
    }
    if (bits & 2) != 0 {
        mods |= KeyModifiers::ALT;
    }
    if (bits & 4) != 0 {
        mods |= KeyModifiers::CONTROL;
    }
    mods
}

fn parse_csi_sequence(bytes: &[u8]) -> Option<(KeyEvent, usize)> {
    // Linux コンソールの F1..=F5 (`\x1b[[A` .. `\x1b[[E`)
    if bytes.get(2) == Some(&b'[') {
        if let Some(&ch) = bytes.get(3)
            && (b'A'..=b'E').contains(&ch)
        {
            let fn_num = ch.saturating_sub(b'A').saturating_add(1);
            return Some((KeyEvent::new(KeyCode::F(fn_num), KeyModifiers::NONE), 4));
        }
        return None;
    }

    let mut params: [Option<u16>; 3] = [None; 3];
    let mut p_idx = 0usize;
    let mut cur: Option<u16> = None;
    let mut idx = 2usize;

    while let Some(&b) = bytes.get(idx) {
        if b.is_ascii_digit() {
            let digit = (b.saturating_sub(b'0')) as u16;
            cur = Some(cur.unwrap_or(0).saturating_mul(10).saturating_add(digit));
            idx = idx.saturating_add(1);
            continue;
        }
        if b == b';' {
            if let Some(slot) = params.get_mut(p_idx) {
                *slot = cur;
            }
            cur = None;
            p_idx = p_idx.saturating_add(1);
            idx = idx.saturating_add(1);
            continue;
        }

        if let Some(slot) = params.get_mut(p_idx) {
            *slot = cur;
        }
        let p0 = params.first().copied().flatten();
        let p1 = params.get(1).copied().flatten();
        let mut mods = p1.map(decode_xterm_modifiers).unwrap_or(KeyModifiers::NONE);

        let code = match b {
            b'A' => Some(KeyCode::Up),
            b'B' => Some(KeyCode::Down),
            b'C' => Some(KeyCode::Right),
            b'D' => Some(KeyCode::Left),
            b'H' => Some(KeyCode::Home),
            b'F' => Some(KeyCode::End),
            b'Z' => {
                mods |= KeyModifiers::SHIFT;
                Some(KeyCode::BackTab)
            }
            b'P' => Some(KeyCode::F(1)),
            b'Q' => Some(KeyCode::F(2)),
            b'R' => Some(KeyCode::F(3)),
            b'S' => Some(KeyCode::F(4)),
            b'~' => match p0 {
                Some(1 | 7) => Some(KeyCode::Home),
                Some(2) => Some(KeyCode::Insert),
                Some(3) => Some(KeyCode::Delete),
                Some(4 | 8) => Some(KeyCode::End),
                Some(5) => Some(KeyCode::PageUp),
                Some(6) => Some(KeyCode::PageDown),
                Some(11) => Some(KeyCode::F(1)),
                Some(12) => Some(KeyCode::F(2)),
                Some(13) => Some(KeyCode::F(3)),
                Some(14) => Some(KeyCode::F(4)),
                Some(15) => Some(KeyCode::F(5)),
                Some(17) => Some(KeyCode::F(6)),
                Some(18) => Some(KeyCode::F(7)),
                Some(19) => Some(KeyCode::F(8)),
                Some(20) => Some(KeyCode::F(9)),
                Some(21) => Some(KeyCode::F(10)),
                Some(23) => Some(KeyCode::F(11)),
                Some(24) => Some(KeyCode::F(12)),
                _ => None,
            },
            _ => None,
        };

        return code.map(|c| (KeyEvent::new(c, mods), idx.saturating_add(1)));
    }

    // `\x1b[` 単独の 2 バイト入力は Alt+'[' として扱う
    if bytes.len() == 2 {
        Some((KeyEvent::new(KeyCode::Char('['), KeyModifiers::ALT), 2))
    } else {
        None
    }
}

fn parse_ss3_sequence(bytes: &[u8]) -> Option<(KeyEvent, usize)> {
    match bytes.get(2) {
        Some(&b'P') => Some((KeyEvent::new(KeyCode::F(1), KeyModifiers::NONE), 3)),
        Some(&b'Q') => Some((KeyEvent::new(KeyCode::F(2), KeyModifiers::NONE), 3)),
        Some(&b'R') => Some((KeyEvent::new(KeyCode::F(3), KeyModifiers::NONE), 3)),
        Some(&b'S') => Some((KeyEvent::new(KeyCode::F(4), KeyModifiers::NONE), 3)),
        Some(&b'A') => Some((KeyEvent::new(KeyCode::Up, KeyModifiers::NONE), 3)),
        Some(&b'B') => Some((KeyEvent::new(KeyCode::Down, KeyModifiers::NONE), 3)),
        Some(&b'C') => Some((KeyEvent::new(KeyCode::Right, KeyModifiers::NONE), 3)),
        Some(&b'D') => Some((KeyEvent::new(KeyCode::Left, KeyModifiers::NONE), 3)),
        Some(&b'H') => Some((KeyEvent::new(KeyCode::Home, KeyModifiers::NONE), 3)),
        Some(&b'F') => Some((KeyEvent::new(KeyCode::End, KeyModifiers::NONE), 3)),
        _ => Some((KeyEvent::new(KeyCode::Char('O'), KeyModifiers::ALT), 2)),
    }
}

/// Linux `poll_key` においてエスケープシーケンスや UTF-8 マルチバイト文字の
/// 後続バイト到着待ちが必要かどうかを判定します。
#[cfg(target_os = "linux")]
pub(crate) fn is_incomplete_escape_or_utf8(bytes: &[u8]) -> bool {
    let Some(&b0) = bytes.first() else {
        return false;
    };
    if b0 == 0x1B {
        return match bytes.get(1) {
            None => true,
            Some(&b'[') => {
                if bytes.len() == 2 {
                    return true;
                }
                if bytes == b"\x1b[[" {
                    return true;
                }
                bytes
                    .get(2..)
                    .is_some_and(|rest| rest.iter().all(|&b| b.is_ascii_digit() || b == b';'))
            }
            Some(&b'O') => bytes.len() == 2,
            _ => false,
        };
    }
    if (0xC2..=0xF4).contains(&b0) {
        return bytes.len() < utf8_seq_len(b0);
    }
    false
}
