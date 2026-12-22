use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::error::{CryptoError, CryptoErrorKind, CryptoResult};
use crate::hash::keccak::KeccakCore;

macro_rules! impl_fixed_keccak_hash {
    (
        struct_doc: $struct_doc:literal,
        name: $name:ident,
        rate: $rate:expr,
        output_size: $output_size:expr,
        suffix: $suffix:expr,
        debug_label: $debug_label:literal
    ) => {
        #[doc = $struct_doc]
        #[derive(Clone)]
        pub struct $name {
            core: KeccakCore,
        }

        impl $name {
            /// ブロックサイズ（スポンジ rate・バイト単位）です。
            pub const BLOCK_SIZE: usize = $rate;
            /// ダイジェスト出力サイズ（バイト単位）です。
            pub const OUTPUT_SIZE: usize = $output_size;

            /// 初期状態のインスタンスを生成します。
            pub const fn new() -> Self {
                Self {
                    core: KeccakCore::new($rate, $suffix),
                }
            }

            /// 入力バイト列を追加してハッシュ状態を更新します。
            pub fn update(&mut self, data: &[u8]) {
                let _ = self.core.absorb(data);
            }

            /// 計算を確定して固定長ダイジェストを返します（完了時に内部状態は消去されます）。
            pub fn finalize(mut self) -> [u8; Self::OUTPUT_SIZE] {
                self.finalize_reset()
            }

            /// 計算を確定して固定長ダイジェストを返し、インスタンスを初期状態へリセットします。
            pub fn finalize_reset(&mut self) -> [u8; Self::OUTPUT_SIZE] {
                let mut out = [0u8; Self::OUTPUT_SIZE];
                self.core.squeeze(&mut out);
                self.core.reset();
                out
            }

            /// 内部状態とバッファを安全にゼロ消去したうえで初期状態へ戻します。
            pub fn reset(&mut self) {
                self.core.reset();
            }

            /// 入力バイト列のダイジェストをワンショットで計算します。
            pub fn hash(data: &[u8]) -> [u8; Self::OUTPUT_SIZE] {
                let mut hasher = Self::new();
                hasher.update(data);
                hasher.finalize()
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($debug_label)
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                self.core.clear();
            }
        }
    };
}

macro_rules! impl_shake_xof {
    (
        struct_doc: $struct_doc:literal,
        name: $name:ident,
        rate: $rate:expr,
        debug_label: $debug_label:literal
    ) => {
        #[doc = $struct_doc]
        #[derive(Clone)]
        pub struct $name {
            core: KeccakCore,
        }

        impl $name {
            /// ブロックサイズ（スポンジ rate・バイト単位）です。
            pub const BLOCK_SIZE: usize = $rate;
            /// スポンジ rate（バイト単位）です。
            pub const RATE: usize = $rate;

            /// 初期状態の XOF インスタンスを生成します。
            pub const fn new() -> Self {
                Self {
                    core: KeccakCore::new($rate, 0x1F),
                }
            }

            /// 搾り出しフェーズへ遷移済みかを返します。
            pub const fn is_squeezing(&self) -> bool {
                self.core.is_squeezing()
            }

            /// 入力バイト列を追加して状態を吸収更新します。
            ///
            /// 既に `squeeze` 開始後の場合は状態破壊を防ぐため吸収を無視します。
            /// エラー検出が必要な場合は `try_update` を使用してください。
            pub fn update(&mut self, data: &[u8]) {
                let _ = self.core.absorb(data);
            }

            /// 入力バイト列を追加して状態を吸収更新します。
            ///
            /// 既に `squeeze` 開始後の場合は `CryptoErrorKind::InvalidParameter` を返します。
            pub fn try_update(&mut self, data: &[u8]) -> CryptoResult<()> {
                if self.core.absorb(data) {
                    Ok(())
                } else {
                    Err(CryptoError::new(
                        CryptoErrorKind::InvalidParameter,
                        "SHAKE の squeeze 開始後に update を呼び出すことはできません",
                    ))
                }
            }

            /// 必要に応じて搾り出しフェーズへ自動遷移し、`out` の長さだけ連続抽出します。
            ///
            /// 何回でも分割して連続抽出でき、一括抽出と完全に同一のストリームが得られます。
            pub fn squeeze(&mut self, out: &mut [u8]) {
                self.core.squeeze(out);
            }

            /// 必要に応じて搾り出しフェーズへ自動遷移し、`output_len` バイトを `Vec<u8>` で抽出します。
            pub fn squeeze_to_vec(&mut self, output_len: usize) -> Vec<u8> {
                let mut out = vec![0u8; output_len];
                self.core.squeeze(&mut out);
                out
            }

            /// 計算を確定して `output_len` バイトを抽出し、内部状態を消去します。
            pub fn finalize_boxed(mut self, output_len: usize) -> Vec<u8> {
                self.squeeze_to_vec(output_len)
            }

            /// 内部状態とバッファを安全にゼロ消去し、吸収フェーズ初期状態へ戻します。
            pub fn reset(&mut self) {
                self.core.reset();
            }

            /// 入力バイト列から固定長 `N` バイトの XOF 出力をワンショットで生成します。
            pub fn hash<const N: usize>(data: &[u8]) -> [u8; N] {
                let mut out = [0u8; N];
                Self::hash_into(data, &mut out);
                out
            }

            /// 入力バイト列から `out` の長さ分の XOF 出力をワンショットで書き込みます。
            pub fn hash_into(data: &[u8], out: &mut [u8]) {
                let mut xof = Self::new();
                xof.update(data);
                xof.squeeze(out);
            }

            /// 入力バイト列から `output_len` バイトの XOF 出力を `Vec<u8>` として生成します。
            pub fn hash_to_vec(data: &[u8], output_len: usize) -> Vec<u8> {
                let mut xof = Self::new();
                xof.update(data);
                xof.finalize_boxed(output_len)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($debug_label)
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                self.core.clear();
            }
        }
    };
}

impl_fixed_keccak_hash!(
    struct_doc: "NIST FIPS 202 準拠の SHA3-256 暗号学的ハッシュ計算機です（rate = 136B, 出力 = 32B）。",
    name: Sha3_256,
    rate: 136,
    output_size: 32,
    suffix: 0x06,
    debug_label: "Sha3_256([REDACTED])"
);

impl_fixed_keccak_hash!(
    struct_doc: "NIST FIPS 202 準拠の SHA3-384 暗号学的ハッシュ計算機です（rate = 104B, 出力 = 48B）。",
    name: Sha3_384,
    rate: 104,
    output_size: 48,
    suffix: 0x06,
    debug_label: "Sha3_384([REDACTED])"
);

impl_fixed_keccak_hash!(
    struct_doc: "NIST FIPS 202 準拠の SHA3-512 暗号学的ハッシュ計算機です（rate = 72B, 出力 = 64B）。",
    name: Sha3_512,
    rate: 72,
    output_size: 64,
    suffix: 0x06,
    debug_label: "Sha3_512([REDACTED])"
);

impl_fixed_keccak_hash!(
    struct_doc: "Ethereum 互換 Keccak-256 ハッシュ計算機です（rate = 136B, 出力 = 32B, ドメイン分離サフィックス `0x01`）。",
    name: Keccak256,
    rate: 136,
    output_size: 32,
    suffix: 0x01,
    debug_label: "Keccak256([REDACTED])"
);

impl_shake_xof!(
    struct_doc: "NIST FIPS 202 準拠の SHAKE128 拡張可能出力関数（XOF）です（rate = 168B）。",
    name: Shake128,
    rate: 168,
    debug_label: "Shake128([REDACTED])"
);

impl_shake_xof!(
    struct_doc: "NIST FIPS 202 準拠の SHAKE256 拡張可能出力関数（XOF）です（rate = 136B）。",
    name: Shake256,
    rate: 136,
    debug_label: "Shake256([REDACTED])"
);
