/// FIPS 205 §4.2 のアドレス種別定数です。
pub(crate) const WOTS_HASH: u32 = 0;
pub(crate) const WOTS_PK: u32 = 1;
pub(crate) const TREE: u32 = 2;
pub(crate) const FORS_TREE: u32 = 3;
pub(crate) const FORS_ROOTS: u32 = 4;
pub(crate) const WOTS_PRF: u32 = 5;
pub(crate) const FORS_PRF: u32 = 6;

/// FIPS 205 §4.2 準拠の 32 バイトハッシュ関数アドレス `ADRS` です。
#[derive(Clone, Copy)]
pub(crate) struct Adrs {
    bytes: [u8; 32],
}

impl Adrs {
    pub(crate) const fn new() -> Self {
        Self { bytes: [0u8; 32] }
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    fn write_u32(&mut self, offset: usize, val: u32) {
        let be = val.to_be_bytes();
        if let Some(dst) = self.bytes.get_mut(offset..offset.saturating_add(4)) {
            dst.copy_from_slice(&be);
        }
    }

    pub(crate) fn set_layer_address(&mut self, layer: u32) {
        self.write_u32(0, layer);
    }

    pub(crate) fn set_tree_address(&mut self, tree: u64) {
        // バイト 4..16（12 バイト・上位 4 バイトは 0、下位 8 バイトにビッグエンディアン u64）
        if let Some(dst) = self.bytes.get_mut(4..8) {
            dst.fill(0);
        }
        let be = tree.to_be_bytes();
        if let Some(dst) = self.bytes.get_mut(8..16) {
            dst.copy_from_slice(&be);
        }
    }

    pub(crate) fn set_type_and_clear(&mut self, kind: u32) {
        self.write_u32(16, kind);
        if let Some(tail) = self.bytes.get_mut(20..32) {
            tail.fill(0);
        }
    }

    pub(crate) fn set_key_pair_address(&mut self, key_pair: u32) {
        self.write_u32(20, key_pair);
    }

    pub(crate) fn get_key_pair_address(&self) -> u32 {
        let s = self.bytes.get(20..24).unwrap_or(&[]);
        if let Ok(arr) = <[u8; 4]>::try_from(s) {
            u32::from_be_bytes(arr)
        } else {
            0
        }
    }

    pub(crate) fn set_chain_address(&mut self, chain: u32) {
        self.write_u32(24, chain);
    }

    pub(crate) fn set_hash_address(&mut self, hash: u32) {
        self.write_u32(28, hash);
    }

    pub(crate) fn set_tree_height(&mut self, height: u32) {
        self.write_u32(24, height);
    }

    pub(crate) fn set_tree_index(&mut self, index: u32) {
        self.write_u32(28, index);
    }

    /// FIPS 205 §11.2 の 22 バイト圧縮アドレスを構築します。
    ///
    /// 構成：第 3 バイト（1B）‖ 第 8〜15 バイト（8B）‖ 第 19 バイト（1B）‖ 第 20〜31 バイト（12B）。
    pub(crate) fn to_compressed_22(&self) -> [u8; 22] {
        let mut out = [0u8; 22];
        if let Some(d) = out.get_mut(0) {
            *d = self.bytes.get(3).copied().unwrap_or(0);
        }
        if let (Some(d), Some(s)) = (out.get_mut(1..9), self.bytes.get(8..16)) {
            d.copy_from_slice(s);
        }
        if let Some(d) = out.get_mut(9) {
            *d = self.bytes.get(19).copied().unwrap_or(0);
        }
        if let (Some(d), Some(s)) = (out.get_mut(10..22), self.bytes.get(20..32)) {
            d.copy_from_slice(s);
        }
        out
    }
}
