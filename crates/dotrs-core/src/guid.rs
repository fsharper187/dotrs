use core::fmt;

/// 128ビット識別子（.NET の System.Guid / UUID v4 相当）
#[derive(Copy, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Guid {
    bytes: [u8; 16],
}

impl Guid {
    pub const EMPTY: Self = Self { bytes: [0u8; 16] };

    /// OS の暗号論的乱数から新しい UUID v4 を生成します（Guid.NewGuid 相当）。
    pub fn new_guid() -> Self {
        let mut bytes = [0u8; 16];
        let ok = dotrs_pal::fill_random_bytes(&mut bytes);
        assert!(ok, "OS乱数生成 (BCryptGenRandom) に失敗しました");

        // RFC 9562 (UUID v4): version = 4 (0100), variant = RFC 4122 (10xx)
        bytes[6] = (bytes[6] & 0x0F) | 0x40;
        bytes[8] = (bytes[8] & 0x3F) | 0x80;
        Self { bytes }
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
            if b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
                return None;
            }
            const OFFSETS: [usize; 16] =
                [0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34];
            for (i, &pos) in OFFSETS.iter().enumerate() {
                bytes[i] = parse_hex_byte(b[pos], b[pos + 1])?;
            }
            Some(Self { bytes })
        } else if b.len() == 32 {
            for i in 0..16 {
                bytes[i] = parse_hex_byte(b[i * 2], b[i * 2 + 1])?;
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
        let mut out = 0;
        for (i, &b) in self.bytes.iter().enumerate() {
            if i == 4 || i == 6 || i == 8 || i == 10 {
                buf[out] = b'-';
                out += 1;
            }
            buf[out] = HEX[(b >> 4) as usize];
            buf[out + 1] = HEX[(b & 0x0F) as usize];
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
