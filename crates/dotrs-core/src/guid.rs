use alloc::string::String;
use core::fmt;
use core::str::FromStr;

static V7_STATE: dotrs_pal::Mutex<(u64, u16)> = dotrs_pal::Mutex::new((0, 0));
const MAX_V7_TIMESTAMP_MS: u64 = 0x0000_FFFF_FFFF_FFFF;

/// 128ビット識別子（.NET の System.Guid / UUID v4・v7 相当）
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

    /// RFC 9562 UUID v7（48 bit Unix ミリ秒＋12 bit 単調増加カウンタ＋62 bit 暗号乱数）を生成します。
    pub fn create_v7() -> crate::io::IoResult<Self> {
        let mut rand = [0u8; 10];
        if !dotrs_pal::fill_random_bytes(&mut rand) {
            return Err(crate::io::IoError::new(
                crate::io::IoErrorKind::Other,
                "OS の暗号論的乱数生成に失敗しました",
            ));
        }
        let [r0, r1, r2, r3, r4, r5, r6, r7, r8, r9] = rand;
        let rand_12bit = u16::from_be_bytes([r0, r1]) & 0x0FFF;

        let (ts_ms, seq) = {
            let mut guard = V7_STATE.lock();
            let (last_ms, last_seq) = *guard;
            let now_ms = (dotrs_pal::utc_now_nanos().max(0) / 1_000_000) as u64;
            let next = if now_ms > last_ms {
                (now_ms, rand_12bit & 0x07FF)
            } else if last_seq < 0x0FFF {
                (last_ms, last_seq + 1)
            } else {
                (last_ms.saturating_add(1), 0)
            };
            *guard = next;
            next
        };

        Ok(Self {
            bytes: build_v7_bytes(ts_ms, seq, [r2, r3, r4, r5, r6, r7, r8, r9]),
        })
    }

    /// 指定 UTC 時刻のタイムスタンプを用いて UUID v7 を生成します（テスト・再現用）。
    pub fn create_v7_with_timestamp(utc: crate::time::UtcDateTime) -> crate::io::IoResult<Self> {
        let mut rand = [0u8; 10];
        if !dotrs_pal::fill_random_bytes(&mut rand) {
            return Err(crate::io::IoError::new(
                crate::io::IoErrorKind::Other,
                "OS の暗号論的乱数生成に失敗しました",
            ));
        }
        let [r0, r1, r2, r3, r4, r5, r6, r7, r8, r9] = rand;
        let seq = u16::from_be_bytes([r0, r1]) & 0x0FFF;
        let ts_ms = (utc.unix_millis().max(0) as u64).min(MAX_V7_TIMESTAMP_MS);
        Ok(Self {
            bytes: build_v7_bytes(ts_ms, seq, [r2, r3, r4, r5, r6, r7, r8, r9]),
        })
    }

    /// UUID バージョン番号（例: v4 は `4`, v7 は `7`）を返します。
    pub const fn version(&self) -> u8 {
        let [_, _, _, _, _, _, b6, ..] = self.bytes;
        b6 >> 4
    }

    /// UUID v7 の場合のみ先頭 48 bit Unix ミリ秒タイムスタンプを返します。
    pub const fn timestamp_millis_v7(&self) -> Option<u64> {
        if self.version() != 7 {
            return None;
        }
        let [b0, b1, b2, b3, b4, b5, ..] = self.bytes;
        Some(u64::from_be_bytes([0, 0, b0, b1, b2, b3, b4, b5]))
    }

    /// ハイフンなし 32 文字の小文字 16 進文字列（.NET `"N"` 書式）を返します。
    pub fn to_string_n(&self) -> String {
        let mut buf = [0u8; 32];
        write_hex_compact(&self.bytes, &mut buf);
        String::from(core::str::from_utf8(&buf).unwrap_or(""))
    }

    /// 波括弧付き 38 文字の小文字 16 進文字列（.NET `"B"` 書式）を返します。
    pub fn to_string_b(&self) -> String {
        let mut buf = [0u8; 38];
        if let Some(slot) = buf.get_mut(0) {
            *slot = b'{';
        }
        if let Some(inner) = buf.get_mut(1..37) {
            write_hex_dashed(&self.bytes, inner);
        }
        if let Some(slot) = buf.get_mut(37) {
            *slot = b'}';
        }
        String::from(core::str::from_utf8(&buf).unwrap_or(""))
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

    /// D / N / B (`{...}`) / P (`(...)`) 書式の 16 進 GUID 文字列をパースします。
    pub fn try_parse(text: &str) -> Option<Self> {
        let trimmed = text.trim();
        let inner = if trimmed.len() == 38 {
            if let Some(s) = trimmed.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
                s
            } else if let Some(s) = trimmed.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
                s
            } else {
                return None;
            }
        } else {
            trimmed
        };

        let b = inner.as_bytes();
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
        } else if b.len() == 32 && trimmed.len() == 32 {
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

impl FromStr for Guid {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_parse(s).ok_or(())
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 36];
        write_hex_dashed(&self.bytes, &mut buf);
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

fn build_v7_bytes(ts_ms: u64, seq_12bit: u16, rand_tail: [u8; 8]) -> [u8; 16] {
    let ts = ts_ms.min(MAX_V7_TIMESTAMP_MS);
    let [_, _, t0, t1, t2, t3, t4, t5] = ts.to_be_bytes();
    let [r2, r3, r4, r5, r6, r7, r8, r9] = rand_tail;
    let seq_hi = ((seq_12bit >> 8) & 0x0F) as u8;
    let seq_lo = (seq_12bit & 0xFF) as u8;
    [
        t0,
        t1,
        t2,
        t3,
        t4,
        t5,
        0x70 | seq_hi,
        seq_lo,
        (r2 & 0x3F) | 0x80,
        r3,
        r4,
        r5,
        r6,
        r7,
        r8,
        r9,
    ]
}

fn write_hex_compact(bytes: &[u8; 16], out_buf: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = 0usize;
    for &b in bytes.iter() {
        let hi = HEX.get((b >> 4) as usize).copied().unwrap_or(b'0');
        let lo = HEX.get((b & 0x0F) as usize).copied().unwrap_or(b'0');
        if let Some(slot) = out_buf.get_mut(out) {
            *slot = hi;
        }
        if let Some(slot) = out_buf.get_mut(out + 1) {
            *slot = lo;
        }
        out += 2;
    }
}

fn write_hex_dashed(bytes: &[u8; 16], out_buf: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            if let Some(slot) = out_buf.get_mut(out) {
                *slot = b'-';
            }
            out += 1;
        }
        let hi = HEX.get((b >> 4) as usize).copied().unwrap_or(b'0');
        let lo = HEX.get((b & 0x0F) as usize).copied().unwrap_or(b'0');
        if let Some(slot) = out_buf.get_mut(out) {
            *slot = hi;
        }
        if let Some(slot) = out_buf.get_mut(out + 1) {
            *slot = lo;
        }
        out += 2;
    }
}
