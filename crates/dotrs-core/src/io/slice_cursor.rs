use super::error::{IoError, IoErrorKind, IoResult};
use super::traits::{AsyncRead, Read};

/// メモリ上のバイトスライスから境界安全かつゼロコピーでバイナリ読み取りを行うカーソル
#[derive(Clone, Copy, Debug, Default)]
pub struct SliceCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SliceCursor<'a> {
    /// 先頭位置 0 から読み取る新しいカーソルを生成します。
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    /// 元になっているバイトスライス全体を返します。
    pub const fn as_slice(&self) -> &'a [u8] {
        self.bytes
    }

    /// 現在の読み取り位置（バイト単位）を返します。
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// 元スライス全体のバイト長を返します。
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// 未読の残りバイト数を返します。
    pub const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    /// 未読の残りバイト数が 0 かどうかを返します。
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// 読み取り位置を設定します（`pos > len()` の場合は `InvalidInput` を返します）。
    pub fn set_position(&mut self, pos: usize) -> IoResult<()> {
        if pos > self.bytes.len() {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "カーソル位置がスライス範囲外です",
            ));
        }
        self.pos = pos;
        Ok(())
    }

    /// 現在位置から末尾までの未読スライスをゼロコピーで返します。
    pub fn remaining_slice(&self) -> &'a [u8] {
        self.bytes.get(self.pos..).unwrap_or(&[])
    }

    /// 位置を進めずに次の 1 バイトを覗き見します。
    pub fn peek_u8(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    /// 位置を進めずに現在位置から `len` バイトのスライスを覗き見します。
    pub fn peek_slice(&self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        self.bytes.get(self.pos..end)
    }

    /// 指定バイト数をスキップします（残量不足時は位置を進めず `UnexpectedEof` を返します）。
    pub fn skip(&mut self, len: usize) -> IoResult<()> {
        self.read_exact_slice(len).map(|_| ())
    }

    /// 現在位置から正確に `len` バイトのスライスをゼロコピーで読み取り、位置を進めます。
    ///
    /// 残りバイト数が不足している場合は現在位置を変更せず `IoErrorKind::UnexpectedEof` を返します。
    pub fn read_exact_slice(&mut self, len: usize) -> IoResult<&'a [u8]> {
        let Some(end) = self.pos.checked_add(len) else {
            return Err(IoError::new(
                IoErrorKind::UnexpectedEof,
                "必要なバイト数を読み取る前にスライス終端へ到達しました",
            ));
        };
        let Some(slice) = self.bytes.get(self.pos..end) else {
            return Err(IoError::new(
                IoErrorKind::UnexpectedEof,
                "必要なバイト数を読み取る前にスライス終端へ到達しました",
            ));
        };
        self.pos = end;
        Ok(slice)
    }

    /// 区切りバイト `delim` の手前までのスライスを返し、カーソル位置を `delim` の直後へ進めます。
    ///
    /// `delim` が見つからない場合はカーソル位置を変更せず `None` を返します。
    pub fn read_until(&mut self, delim: u8) -> Option<&'a [u8]> {
        let rem = self.remaining_slice();
        let rel = rem.iter().position(|&b| b == delim)?;
        let head = rem.get(..rel)?;
        self.pos = self.pos.saturating_add(rel).saturating_add(1);
        Some(head)
    }

    fn read_array<const N: usize>(&mut self) -> IoResult<[u8; N]> {
        let slice = self.read_exact_slice(N)?;
        <[u8; N]>::try_from(slice).map_err(|_| {
            IoError::new(
                IoErrorKind::UnexpectedEof,
                "必要なバイト数を読み取る前にスライス終端へ到達しました",
            )
        })
    }

    /// 符号なし 8 bit 整数を 1 バイト読み取ります。
    pub fn read_u8(&mut self) -> IoResult<u8> {
        let [b] = self.read_array::<1>()?;
        Ok(b)
    }

    /// 符号付き 8 bit 整数を 1 バイト読み取ります。
    pub fn read_i8(&mut self) -> IoResult<i8> {
        let [b] = self.read_array::<1>()?;
        Ok(i8::from_le_bytes([b]))
    }

    /// リトルエンディアンで `u16` を読み取ります。
    pub fn read_u16_le(&mut self) -> IoResult<u16> {
        self.read_array::<2>().map(u16::from_le_bytes)
    }

    /// ビッグエンディアンで `u16` を読み取ります。
    pub fn read_u16_be(&mut self) -> IoResult<u16> {
        self.read_array::<2>().map(u16::from_be_bytes)
    }

    /// リトルエンディアンで `i16` を読み取ります。
    pub fn read_i16_le(&mut self) -> IoResult<i16> {
        self.read_array::<2>().map(i16::from_le_bytes)
    }

    /// ビッグエンディアンで `i16` を読み取ります。
    pub fn read_i16_be(&mut self) -> IoResult<i16> {
        self.read_array::<2>().map(i16::from_be_bytes)
    }

    /// リトルエンディアンで `u32` を読み取ります。
    pub fn read_u32_le(&mut self) -> IoResult<u32> {
        self.read_array::<4>().map(u32::from_le_bytes)
    }

    /// ビッグエンディアンで `u32` を読み取ります。
    pub fn read_u32_be(&mut self) -> IoResult<u32> {
        self.read_array::<4>().map(u32::from_be_bytes)
    }

    /// リトルエンディアンで `i32` を読み取ります。
    pub fn read_i32_le(&mut self) -> IoResult<i32> {
        self.read_array::<4>().map(i32::from_le_bytes)
    }

    /// ビッグエンディアンで `i32` を読み取ります。
    pub fn read_i32_be(&mut self) -> IoResult<i32> {
        self.read_array::<4>().map(i32::from_be_bytes)
    }

    /// リトルエンディアンで `u64` を読み取ります。
    pub fn read_u64_le(&mut self) -> IoResult<u64> {
        self.read_array::<8>().map(u64::from_le_bytes)
    }

    /// ビッグエンディアンで `u64` を読み取ります。
    pub fn read_u64_be(&mut self) -> IoResult<u64> {
        self.read_array::<8>().map(u64::from_be_bytes)
    }

    /// リトルエンディアンで `i64` を読み取ります。
    pub fn read_i64_le(&mut self) -> IoResult<i64> {
        self.read_array::<8>().map(i64::from_le_bytes)
    }

    /// ビッグエンディアンで `i64` を読み取ります。
    pub fn read_i64_be(&mut self) -> IoResult<i64> {
        self.read_array::<8>().map(i64::from_be_bytes)
    }

    /// リトルエンディアンで `u128` を読み取ります。
    pub fn read_u128_le(&mut self) -> IoResult<u128> {
        self.read_array::<16>().map(u128::from_le_bytes)
    }

    /// ビッグエンディアンで `u128` を読み取ります。
    pub fn read_u128_be(&mut self) -> IoResult<u128> {
        self.read_array::<16>().map(u128::from_be_bytes)
    }

    /// リトルエンディアンで `i128` を読み取ります。
    pub fn read_i128_le(&mut self) -> IoResult<i128> {
        self.read_array::<16>().map(i128::from_le_bytes)
    }

    /// ビッグエンディアンで `i128` を読み取ります。
    pub fn read_i128_be(&mut self) -> IoResult<i128> {
        self.read_array::<16>().map(i128::from_be_bytes)
    }

    /// リトルエンディアンで IEEE 754 単精度浮動小数点数 `f32` を読み取ります。
    pub fn read_f32_le(&mut self) -> IoResult<f32> {
        self.read_array::<4>().map(f32::from_le_bytes)
    }

    /// ビッグエンディアンで IEEE 754 単精度浮動小数点数 `f32` を読み取ります。
    pub fn read_f32_be(&mut self) -> IoResult<f32> {
        self.read_array::<4>().map(f32::from_be_bytes)
    }

    /// リトルエンディアンで IEEE 754 倍精度浮動小数点数 `f64` を読み取ります。
    pub fn read_f64_le(&mut self) -> IoResult<f64> {
        self.read_array::<8>().map(f64::from_le_bytes)
    }

    /// ビッグエンディアンで IEEE 754 倍精度浮動小数点数 `f64` を読み取ります。
    pub fn read_f64_be(&mut self) -> IoResult<f64> {
        self.read_array::<8>().map(f64::from_be_bytes)
    }
}

impl Read for SliceCursor<'_> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        let available = self.remaining_slice();
        let amt = buf.len().min(available.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..amt), available.get(..amt)) {
            dst.copy_from_slice(src);
            self.pos = self.pos.saturating_add(amt);
            Ok(amt)
        } else {
            Ok(0)
        }
    }
}

impl AsyncRead for SliceCursor<'_> {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.read(buf)
    }
}
