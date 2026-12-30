const SECTOR_SIZE: usize = 512;
const TOTAL_SECTORS: usize = 65_536; // 32 MiB
const PART_START_LBA: usize = 2_048;
const PART_SECTORS: usize = TOTAL_SECTORS - PART_START_LBA; // 63,488
const SECTORS_PER_CLUSTER: usize = 4; // 2 KiB / cluster
const CLUSTER_SIZE: usize = SECTOR_SIZE * SECTORS_PER_CLUSTER;
const RESERVED_SECTORS: usize = 1;
const NUM_FATS: usize = 2;
const ROOT_ENTRY_COUNT: usize = 512;
const ROOT_DIR_SECTORS: usize = (ROOT_ENTRY_COUNT * 32) / SECTOR_SIZE; // 32
const SECTORS_PER_FAT: usize = 64; // 最大 16,384 クラスタ
const DATA_START_SECTOR: usize = RESERVED_SECTORS + NUM_FATS * SECTORS_PER_FAT + ROOT_DIR_SECTORS; // 161
const DATA_CLUSTER_COUNT: usize = (PART_SECTORS - DATA_START_SECTOR) / SECTORS_PER_CLUSTER; // 15,831 (真正 FAT16)

const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_ARCHIVE: u8 = 0x20;
const FAT_DATE_2026_01_01: u16 = ((2026 - 1980) << 9) | (1 << 5) | 1;

fn write_slice(dst: &mut [u8], offset: usize, src: &[u8]) -> Result<(), String> {
    let end = offset
        .checked_add(src.len())
        .ok_or_else(|| String::from("FAT16 オフセットが桁あふれしました"))?;
    if end > dst.len() {
        return Err(String::from("FAT16 バッファ境界を超過しました"));
    }
    for (idx, &byte) in src.iter().enumerate() {
        let pos = offset
            .checked_add(idx)
            .ok_or_else(|| String::from("FAT16 書き込み位置が桁あふれしました"))?;
        let slot = dst
            .get_mut(pos)
            .ok_or_else(|| String::from("FAT16 書き込みスロットが存在しません"))?;
        *slot = byte;
    }
    Ok(())
}

fn write_u16_le(dst: &mut [u8], offset: usize, value: u16) -> Result<(), String> {
    write_slice(dst, offset, &value.to_le_bytes())
}

fn write_u32_le(dst: &mut [u8], offset: usize, value: u32) -> Result<(), String> {
    write_slice(dst, offset, &value.to_le_bytes())
}

fn format_short_name(name: &str) -> Result<[u8; 11], String> {
    let mut out = [b' '; 11];
    let (base, ext) = match name.split_once('.') {
        Some((b, e)) => (b, e),
        None => (name, ""),
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 {
        return Err(format!("FAT16 8.3 名として無効です: {name}"));
    }
    for (idx, b) in base.bytes().enumerate() {
        let slot = out
            .get_mut(idx)
            .ok_or_else(|| String::from("FAT16 ベース名書き込み範囲外"))?;
        *slot = b.to_ascii_uppercase();
    }
    for (idx, b) in ext.bytes().enumerate() {
        let pos = 8usize
            .checked_add(idx)
            .ok_or_else(|| String::from("FAT16 拡張子位置桁あふれ"))?;
        let slot = out
            .get_mut(pos)
            .ok_or_else(|| String::from("FAT16 拡張子書き込み範囲外"))?;
        *slot = b.to_ascii_uppercase();
    }
    Ok(out)
}

fn format_dot_entry(two_dots: bool) -> [u8; 11] {
    let mut out = [b' '; 11];
    if let Some(s) = out.get_mut(0) {
        *s = b'.';
    }
    if two_dots && let Some(s) = out.get_mut(1) {
        *s = b'.';
    }
    out
}

struct Fat16Builder {
    image: Vec<u8>,
    next_cluster: u16,
    root_used_entries: usize,
}

impl Fat16Builder {
    fn new() -> Result<Self, String> {
        if !(4_085..65_525).contains(&DATA_CLUSTER_COUNT) {
            return Err(format!(
                "FAT16 データクラスタ数が範囲外です: {DATA_CLUSTER_COUNT}"
            ));
        }
        let total_bytes = TOTAL_SECTORS
            .checked_mul(SECTOR_SIZE)
            .ok_or_else(|| String::from("FAT16 イメージサイズが桁あふれしました"))?;
        let mut builder = Self {
            image: vec![0u8; total_bytes],
            next_cluster: 2,
            root_used_entries: 0,
        };
        builder.write_mbr()?;
        builder.write_vbr()?;
        builder.set_fat_entry(0, 0xFFF8)?;
        builder.set_fat_entry(1, 0xFFFF)?;
        Ok(builder)
    }

    fn part_offset(&self, rel_sector: usize) -> Result<usize, String> {
        PART_START_LBA
            .checked_add(rel_sector)
            .and_then(|s| s.checked_mul(SECTOR_SIZE))
            .ok_or_else(|| String::from("FAT16 パーティションオフセット桁あふれ"))
    }

    fn cluster_offset(&self, cluster: u16) -> Result<usize, String> {
        if cluster < 2 {
            return Err(String::from("FAT16 クラスタ番号は 2 以上が必要です"));
        }
        let rel = (cluster as usize)
            .checked_sub(2)
            .and_then(|c| c.checked_mul(SECTORS_PER_CLUSTER))
            .and_then(|s| DATA_START_SECTOR.checked_add(s))
            .ok_or_else(|| String::from("FAT16 クラスタオフセット桁あふれ"))?;
        self.part_offset(rel)
    }

    fn write_mbr(&mut self) -> Result<(), String> {
        let entry_off = 446usize;
        write_slice(&mut self.image, entry_off, &[0x80])?;
        write_slice(&mut self.image, entry_off + 1, &[0xFE, 0xFF, 0xFF])?;
        write_slice(&mut self.image, entry_off + 4, &[0xEF])?; // EFI System Partition
        write_slice(&mut self.image, entry_off + 5, &[0xFE, 0xFF, 0xFF])?;
        write_u32_le(&mut self.image, entry_off + 8, PART_START_LBA as u32)?;
        write_u32_le(&mut self.image, entry_off + 12, PART_SECTORS as u32)?;
        write_u16_le(&mut self.image, 510, 0xAA55)?;
        Ok(())
    }

    fn write_vbr(&mut self) -> Result<(), String> {
        let base = self.part_offset(0)?;
        write_slice(&mut self.image, base, &[0xEB, 0x3C, 0x90])?;
        write_slice(&mut self.image, base + 3, b"DOTRSFAT")?;
        write_u16_le(&mut self.image, base + 11, SECTOR_SIZE as u16)?;
        write_slice(&mut self.image, base + 13, &[SECTORS_PER_CLUSTER as u8])?;
        write_u16_le(&mut self.image, base + 14, RESERVED_SECTORS as u16)?;
        write_slice(&mut self.image, base + 16, &[NUM_FATS as u8])?;
        write_u16_le(&mut self.image, base + 17, ROOT_ENTRY_COUNT as u16)?;
        write_u16_le(&mut self.image, base + 19, 0)?; // total_sectors_16 = 0
        write_slice(&mut self.image, base + 21, &[0xF8])?;
        write_u16_le(&mut self.image, base + 22, SECTORS_PER_FAT as u16)?;
        write_u16_le(&mut self.image, base + 24, 63)?;
        write_u16_le(&mut self.image, base + 26, 255)?;
        write_u32_le(&mut self.image, base + 28, PART_START_LBA as u32)?;
        write_u32_le(&mut self.image, base + 32, PART_SECTORS as u32)?;
        write_slice(&mut self.image, base + 36, &[0x80, 0x00, 0x29])?;
        write_u32_le(&mut self.image, base + 39, 0x2026_0101)?;
        write_slice(&mut self.image, base + 43, b"DOTRS_ESP  ")?;
        write_slice(&mut self.image, base + 54, b"FAT16   ")?;
        write_u16_le(&mut self.image, base + 510, 0xAA55)?;
        Ok(())
    }

    fn set_fat_entry(&mut self, cluster: u16, value: u16) -> Result<(), String> {
        let entry_byte = (cluster as usize)
            .checked_mul(2)
            .ok_or_else(|| String::from("FAT16 エントリ位置桁あふれ"))?;
        for fat_idx in 0..NUM_FATS {
            let fat_sector = RESERVED_SECTORS
                .checked_add(
                    fat_idx
                        .checked_mul(SECTORS_PER_FAT)
                        .ok_or_else(|| String::from("FAT16 FAT オフセット桁あふれ"))?,
                )
                .ok_or_else(|| String::from("FAT16 FAT セクタ桁あふれ"))?;
            let off = self
                .part_offset(fat_sector)?
                .checked_add(entry_byte)
                .ok_or_else(|| String::from("FAT16 FAT 書き込み桁あふれ"))?;
            write_u16_le(&mut self.image, off, value)?;
        }
        Ok(())
    }

    fn alloc_chain(&mut self, data: &[u8]) -> Result<u16, String> {
        let clusters_needed = if data.is_empty() {
            1usize
        } else {
            data.len().div_ceil(CLUSTER_SIZE)
        };
        let first = self.next_cluster;
        let end_exclusive = (first as usize)
            .checked_add(clusters_needed)
            .ok_or_else(|| String::from("FAT16 クラスタ確保桁あふれ"))?;
        if end_exclusive > DATA_CLUSTER_COUNT.saturating_add(2) {
            return Err(format!(
                "FAT16 ESP イメージ容量不足です (必要クラスタ: {clusters_needed})"
            ));
        }

        for i in 0..clusters_needed {
            let cur = first
                .checked_add(i as u16)
                .ok_or_else(|| String::from("FAT16 クラスタ番号桁あふれ"))?;
            let next_val = if i.saturating_add(1) == clusters_needed {
                0xFFFF
            } else {
                cur.checked_add(1)
                    .ok_or_else(|| String::from("FAT16 次クラスタ桁あふれ"))?
            };
            self.set_fat_entry(cur, next_val)?;
        }

        for (i, chunk) in data.chunks(CLUSTER_SIZE).enumerate() {
            let cur = first
                .checked_add(i as u16)
                .ok_or_else(|| String::from("FAT16 データクラスタ桁あふれ"))?;
            let off = self.cluster_offset(cur)?;
            write_slice(&mut self.image, off, chunk)?;
        }

        self.next_cluster = end_exclusive as u16;
        Ok(first)
    }

    fn write_dir_entry(
        &mut self,
        entry_off: usize,
        short_name: &[u8; 11],
        attr: u8,
        first_cluster: u16,
        file_size: u32,
    ) -> Result<(), String> {
        write_slice(&mut self.image, entry_off, short_name)?;
        write_slice(&mut self.image, entry_off + 11, &[attr])?;
        write_u16_le(&mut self.image, entry_off + 22, 0)?;
        write_u16_le(&mut self.image, entry_off + 24, FAT_DATE_2026_01_01)?;
        write_u16_le(&mut self.image, entry_off + 26, first_cluster)?;
        write_u32_le(&mut self.image, entry_off + 28, file_size)?;
        Ok(())
    }

    fn add_root_entry(
        &mut self,
        short_name: &[u8; 11],
        attr: u8,
        first_cluster: u16,
        file_size: u32,
    ) -> Result<(), String> {
        if self.root_used_entries >= ROOT_ENTRY_COUNT {
            return Err(String::from("FAT16 ルートディレクトリエントリ上限超過"));
        }
        let root_base = self.part_offset(RESERVED_SECTORS + NUM_FATS * SECTORS_PER_FAT)?;
        let off = root_base
            .checked_add(
                self.root_used_entries
                    .checked_mul(32)
                    .ok_or_else(|| String::from("FAT16 ルートエントリ位置桁あふれ"))?,
            )
            .ok_or_else(|| String::from("FAT16 ルートエントリオフセット桁あふれ"))?;
        self.write_dir_entry(off, short_name, attr, first_cluster, file_size)?;
        self.root_used_entries = self.root_used_entries.saturating_add(1);
        Ok(())
    }

    fn add_subdir_entry(
        &mut self,
        dir_cluster: u16,
        slot_index: usize,
        short_name: &[u8; 11],
        attr: u8,
        first_cluster: u16,
        file_size: u32,
    ) -> Result<(), String> {
        let max_slots = CLUSTER_SIZE / 32;
        if slot_index >= max_slots {
            return Err(String::from("FAT16 サブディレクトリエントリ上限超過"));
        }
        let off = self
            .cluster_offset(dir_cluster)?
            .checked_add(
                slot_index
                    .checked_mul(32)
                    .ok_or_else(|| String::from("FAT16 サブディレクトリ位置桁あふれ"))?,
            )
            .ok_or_else(|| String::from("FAT16 サブディレクトリオフセット桁あふれ"))?;
        self.write_dir_entry(off, short_name, attr, first_cluster, file_size)
    }

    fn create_subdir(&mut self, parent_cluster: u16) -> Result<u16, String> {
        let cluster = self.alloc_chain(&[])?;
        let dot = format_dot_entry(false);
        let dotdot = format_dot_entry(true);
        self.add_subdir_entry(cluster, 0, &dot, ATTR_DIRECTORY, cluster, 0)?;
        self.add_subdir_entry(cluster, 1, &dotdot, ATTR_DIRECTORY, parent_cluster, 0)?;
        Ok(cluster)
    }

    fn add_file_to_subdir(
        &mut self,
        dir_cluster: u16,
        slot_index: usize,
        name: &str,
        data: &[u8],
    ) -> Result<(), String> {
        let file_cluster = self.alloc_chain(data)?;
        let short = format_short_name(name)?;
        let len_u32 =
            u32::try_from(data.len()).map_err(|_| String::from("FAT16 ファイルサイズ上限超過"))?;
        self.add_subdir_entry(
            dir_cluster,
            slot_index,
            &short,
            ATTR_ARCHIVE,
            file_cluster,
            len_u32,
        )
    }

    fn build(self) -> Vec<u8> {
        self.image
    }
}

/// QEMU + OVMF 向けの真正 FAT16 ESP ディスクイメージ（32 MiB / 15,831 データクラスタ）を生成します。
///
/// 格納レイアウト:
/// - `/EFI/BOOT/BOOTX64.EFI`
/// - `/DOTRS/HELLO.TXT`
/// - `/DOTRS/SUB/DATA.TXT`
pub fn build_uefi_esp_image(
    bootx64_efi: &[u8],
    hello_txt: &[u8],
    sub_data_txt: &[u8],
) -> Result<Vec<u8>, String> {
    let mut builder = Fat16Builder::new()?;

    // /EFI/BOOT/BOOTX64.EFI
    let efi_dir = builder.create_subdir(0)?;
    let boot_dir = builder.create_subdir(efi_dir)?;
    builder.add_root_entry(&format_short_name("EFI")?, ATTR_DIRECTORY, efi_dir, 0)?;
    builder.add_subdir_entry(
        efi_dir,
        2,
        &format_short_name("BOOT")?,
        ATTR_DIRECTORY,
        boot_dir,
        0,
    )?;
    builder.add_file_to_subdir(boot_dir, 2, "BOOTX64.EFI", bootx64_efi)?;

    // /DOTRS/HELLO.TXT および /DOTRS/SUB/DATA.TXT
    let dotrs_dir = builder.create_subdir(0)?;
    let sub_dir = builder.create_subdir(dotrs_dir)?;
    builder.add_root_entry(&format_short_name("DOTRS")?, ATTR_DIRECTORY, dotrs_dir, 0)?;
    builder.add_file_to_subdir(dotrs_dir, 2, "HELLO.TXT", hello_txt)?;
    builder.add_subdir_entry(
        dotrs_dir,
        3,
        &format_short_name("SUB")?,
        ATTR_DIRECTORY,
        sub_dir,
        0,
    )?;
    builder.add_file_to_subdir(sub_dir, 2, "DATA.TXT", sub_data_txt)?;

    Ok(builder.build())
}
