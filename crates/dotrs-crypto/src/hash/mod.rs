mod blake2b;
mod keccak;
mod ripemd160;
mod sha1;
mod sha2;
mod sha3;

pub use self::blake2b::Blake2b;
pub use self::ripemd160::Ripemd160;
pub use self::sha1::Sha1;
pub use self::sha2::{Sha256, Sha384, Sha512};
pub use self::sha3::{Keccak256, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};

use crate::ct::zeroize_bytes;

/// 64 バイトブロック型のハッシュに対して入力チャンクを供給します。
pub(super) fn update_block64<S>(
    state: &mut S,
    buffer: &mut [u8; 64],
    buffer_len: &mut usize,
    total_bytes: &mut u64,
    data: &[u8],
    compress: fn(&mut S, &[u8; 64]),
) {
    if data.is_empty() {
        return;
    }
    *total_bytes = total_bytes.wrapping_add(data.len() as u64);

    let combined = buffer_len.saturating_add(data.len());
    if combined < 64 {
        if let Some(dst) = buffer.get_mut(*buffer_len..combined) {
            dst.copy_from_slice(data);
            *buffer_len = combined;
        }
        return;
    }

    let mut rest = data;
    if *buffer_len > 0 {
        let need = 64usize.saturating_sub(*buffer_len);
        if let (Some(dst), Some(src)) = (buffer.get_mut(*buffer_len..64), data.get(..need)) {
            dst.copy_from_slice(src);
            compress(state, buffer);
        }
        *buffer_len = 0;
        rest = data.get(need..).unwrap_or(&[]);
    }

    let mut chunks = rest.chunks_exact(64);
    for chunk in &mut chunks {
        if let Ok(block) = <&[u8; 64]>::try_from(chunk) {
            compress(state, block);
        }
    }

    let rem = chunks.remainder();
    if !rem.is_empty()
        && let Some(dst) = buffer.get_mut(..rem.len())
    {
        dst.copy_from_slice(rem);
        *buffer_len = rem.len();
    }
}

/// 64 バイトブロック型のハッシュに対して終端パディングとビット長を適用し圧縮します。
pub(super) fn pad_block64<S>(
    state: &mut S,
    buffer: &mut [u8; 64],
    buffer_len: &mut usize,
    bit_len_bytes: [u8; 8],
    compress: fn(&mut S, &[u8; 64]),
) {
    let pos = *buffer_len;
    if let Some(slot) = buffer.get_mut(pos) {
        *slot = 0x80;
    }
    let next_pos = pos.saturating_add(1);
    if let Some(tail) = buffer.get_mut(next_pos..) {
        tail.fill(0);
    }
    if next_pos > 56 {
        compress(state, buffer);
        buffer.fill(0);
    }
    if let Some(len_slot) = buffer.get_mut(56..64) {
        len_slot.copy_from_slice(&bit_len_bytes);
    }
    compress(state, buffer);
    zeroize_bytes(buffer);
    *buffer_len = 0;
}

/// 128 バイトブロック型のハッシュに対して入力チャンクを供給します。
pub(super) fn update_block128(
    state: &mut [u64; 8],
    buffer: &mut [u8; 128],
    buffer_len: &mut usize,
    total_bytes: &mut u128,
    data: &[u8],
    compress: fn(&mut [u64; 8], &[u8; 128]),
) {
    if data.is_empty() {
        return;
    }
    *total_bytes = total_bytes.wrapping_add(data.len() as u128);

    let combined = buffer_len.saturating_add(data.len());
    if combined < 128 {
        if let Some(dst) = buffer.get_mut(*buffer_len..combined) {
            dst.copy_from_slice(data);
            *buffer_len = combined;
        }
        return;
    }

    let mut rest = data;
    if *buffer_len > 0 {
        let need = 128usize.saturating_sub(*buffer_len);
        if let (Some(dst), Some(src)) = (buffer.get_mut(*buffer_len..128), data.get(..need)) {
            dst.copy_from_slice(src);
            compress(state, buffer);
        }
        *buffer_len = 0;
        rest = data.get(need..).unwrap_or(&[]);
    }

    let mut chunks = rest.chunks_exact(128);
    for chunk in &mut chunks {
        if let Ok(block) = <&[u8; 128]>::try_from(chunk) {
            compress(state, block);
        }
    }

    let rem = chunks.remainder();
    if !rem.is_empty()
        && let Some(dst) = buffer.get_mut(..rem.len())
    {
        dst.copy_from_slice(rem);
        *buffer_len = rem.len();
    }
}

/// 128 バイトブロック型のハッシュに対して終端パディングとビット長を適用し圧縮します。
pub(super) fn pad_block128(
    state: &mut [u64; 8],
    buffer: &mut [u8; 128],
    buffer_len: &mut usize,
    bit_len_bytes: [u8; 16],
    compress: fn(&mut [u64; 8], &[u8; 128]),
) {
    let pos = *buffer_len;
    if let Some(slot) = buffer.get_mut(pos) {
        *slot = 0x80;
    }
    let next_pos = pos.saturating_add(1);
    if let Some(tail) = buffer.get_mut(next_pos..) {
        tail.fill(0);
    }
    if next_pos > 112 {
        compress(state, buffer);
        buffer.fill(0);
    }
    if let Some(len_slot) = buffer.get_mut(112..128) {
        len_slot.copy_from_slice(&bit_len_bytes);
    }
    compress(state, buffer);
    zeroize_bytes(buffer);
    *buffer_len = 0;
}
