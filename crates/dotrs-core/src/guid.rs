use core::fmt;

/// 128ビット識別子（.NET の System.Guid / UUID v4 相当）
#[derive(Copy, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Guid {
    bytes: [u8; 16],
}

impl Guid {
    pub const EMPTY: Self = Self { bytes: [0u8; 16] };

    /// OS の暗号論的乱数から新しい UUID v4 を生成します。
    pub fn create() -> crate::io::IoResult<Self> {
        let mut bytes = [0u8; 16];
        if !dotrs_pal::fill_random_bytes(&mut bytes) {
            return Err(crate::io::IoError::new(
                crate::io::IoErrorKind::Other,
                "OS の暗号論的乱数生成に失敗しました",
            ));
        }

        // RFC 9562 (UUID v4): version = 4 (0100), variant = RFC 4122 (10xx)
        if let Some(b6) = bytes.get_mut(6) {
            *b6 = (*b6 & 0x0F) | 0x40;
        }
        if let Some(b8) = bytes.get_mut(8) {
            *b8 = (*b8 & 0x3F) | 0x80;
        }
        Ok(Self { bytes })
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self { bytes }
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.bytes
    }

    pub const fn to_bytes(&self) -> [u8; 16] {
        self.bytes
    }

    pub fn is_empty(&self) -> bool {
        self.bytes == [0u8; 16]
    }

    /// ハイフン付き（36文字）またはハイフンなし（32文字）の16進文字列をパースします。
    pub fn try_parse(text: &str) -> Option<Self> {
        let b = text.as_bytes();
        let mut bytes = [0u8; 16];

        if b.len() == 36 {
            if b.get(8) != Some(&b'-')
                || b.get(13) != Some(&b'-')
                || b.get(18) != Some(&b'-')
                || b.get(23) != Some(&b'-')
            {
                return None;
            }
            const OFFSETS: [usize; 16] =
                [0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34];
            for (dst, &pos) in bytes.iter_mut().zip(OFFSETS.iter()) {
                let hi = *b.get(pos)?;
                let lo = *b.get(pos + 1)?;
                *dst = parse_hex_byte(hi, lo)?;
            }
            Some(Self { bytes })
        } else if b.len() == 32 {
            for (dst, pair) in bytes.iter_mut().zip(b.chunks_exact(2)) {
                let &[hi, lo] = pair else {
                    return None;
                };
                *dst = parse_hex_byte(hi, lo)?;
            }
            Some(Self { bytes })
        } else {
            None
        }
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut buf = [0u8; 36];
        let mut out = 0usize;
        for (i, &b) in self.bytes.iter().enumerate() {
            if i == 4 || i == 6 || i == 8 || i == 10 {
                if let Some(slot) = buf.get_mut(out) {
                    *slot = b'-';
                }
                out += 1;
            }
            let hi = HEX.get((b >> 4) as usize).copied().unwrap_or(b'0');
            let lo = HEX.get((b & 0x0F) as usize).copied().unwrap_or(b'0');
            if let Some(slot) = buf.get_mut(out) {
                *slot = hi;
            }
            if let Some(slot) = buf.get_mut(out + 1) {
                *slot = lo;
            }
            out += 2;
        }
        let s = core::str::from_utf8(&buf).unwrap_or("");
        f.write_str(s)
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guid({self})")
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((hex_val(hi)? << 4) | hex_val(lo)?)
}
