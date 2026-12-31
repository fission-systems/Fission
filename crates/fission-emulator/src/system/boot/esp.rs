//! Cleanroom GPT (UEFI 2.70 §5.3) partition table parser and read-only FAT32
//! EFI System Partition (ESP) file reader for locating `\EFI\BOOT\BOOTX64.EFI`
//! and `\EFI\MICROSOFT\BOOT\BOOTMGFW.EFI` directly from disk images.

use crate::system::boot::uefi_dispatch::{LoadedPeImage, load_pe32_plus_image};
use crate::system::boot::uefi_stub::UefiError;
use crate::system::bus::SystemBus;
use crate::system::devices::BlockBackend;
use crate::system::devices::ata::SECTOR_SIZE;

/// `"EFI PART"` signature at LBA 1.
pub const GPT_SIGNATURE: u64 = 0x5452_4150_2049_4645;

/// EFI System Partition Type GUID (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`).
pub const EFI_SYSTEM_PARTITION_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

const FAT32_EOC: u32 = 0x0FFF_FFF8;
const FAT32_MASK: u32 = 0x0FFF_FFFF;

/// Errors raised while parsing GPT or FAT32 ESP images.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EspError {
    #[error("disk read failed: {0}")]
    Io(&'static str),
    #[error("invalid GPT signature 0x{0:016X}")]
    BadGptSignature(u64),
    #[error("no EFI System Partition found")]
    NoEspPartition,
    #[error("invalid FAT32 BPB: {0}")]
    BadFat32(&'static str),
    #[error("file not found on ESP: {0}")]
    FileNotFound(String),
    #[error("FAT32 cluster chain corrupted or exceeded limit")]
    BadClusterChain,
    #[error(transparent)]
    Pe(#[from] UefiError),
}

/// Parsed GPT partition entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GptPartition {
    pub type_guid: [u8; 16],
    pub unique_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: u64,
    pub name: String,
}

impl GptPartition {
    pub fn is_esp(&self) -> bool {
        self.type_guid == EFI_SYSTEM_PARTITION_GUID
    }
}

/// Parse all non-empty GPT partition entries from `disk` (LBA 1 header).
pub fn parse_gpt(disk: &dyn BlockBackend) -> Result<Vec<GptPartition>, EspError> {
    let mut hdr = [0u8; SECTOR_SIZE];
    disk.read_sectors(1, &mut hdr).map_err(EspError::Io)?;
    let sig = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
    if sig != GPT_SIGNATURE {
        return Err(EspError::BadGptSignature(sig));
    }
    let entry_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap()) as usize;
    let entry_size = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as usize;
    const MAX_GPT_TABLE_BYTES: usize = 4 * 1024 * 1024;
    if entry_size < 128 || entry_size > 4096 || num_entries > 4096 {
        return Err(EspError::BadFat32("invalid GPT entry geometry"));
    }

    let total_bytes = num_entries
        .checked_mul(entry_size)
        .filter(|&n| n <= MAX_GPT_TABLE_BYTES)
        .ok_or(EspError::BadFat32("invalid GPT entry geometry"))?;
    let sectors = total_bytes.div_ceil(SECTOR_SIZE);
    let mut table = vec![0u8; sectors * SECTOR_SIZE];
    disk.read_sectors(entry_lba, &mut table)
        .map_err(EspError::Io)?;

    let mut out = Vec::new();
    for i in 0..num_entries {
        let base = i * entry_size;
        let e = &table[base..base + 128];
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&e[0..16]);
        if type_guid == [0u8; 16] {
            continue;
        }
        let mut unique_guid = [0u8; 16];
        unique_guid.copy_from_slice(&e[16..32]);
        let first_lba = u64::from_le_bytes(e[32..40].try_into().unwrap());
        let last_lba = u64::from_le_bytes(e[40..48].try_into().unwrap());
        let attributes = u64::from_le_bytes(e[48..56].try_into().unwrap());
        let mut name_units = Vec::new();
        for chunk in e[56..128].chunks_exact(2) {
            let u = u16::from_le_bytes([chunk[0], chunk[1]]);
            if u == 0 {
                break;
            }
            name_units.push(u);
        }
        out.push(GptPartition {
            type_guid,
            unique_guid,
            first_lba,
            last_lba,
            attributes,
            name: String::from_utf16_lossy(&name_units),
        });
    }
    Ok(out)
}

/// Find the first GPT EFI System Partition on `disk`.
pub fn find_esp(disk: &dyn BlockBackend) -> Result<GptPartition, EspError> {
    parse_gpt(disk)?
        .into_iter()
        .find(GptPartition::is_esp)
        .ok_or(EspError::NoEspPartition)
}

/// Read-only FAT32 filesystem view over a partition starting at `part_lba`.
#[derive(Clone, Copy, Debug)]
pub struct Fat32Volume {
    part_lba: u64,
    bytes_per_sector: u32,
    sectors_per_cluster: u32,
    reserved_sectors: u32,
    num_fats: u32,
    fat_size_sectors: u32,
    root_cluster: u32,
}

impl Fat32Volume {
    /// Parse a FAT32 BPB at `part_lba`.
    pub fn mount(disk: &dyn BlockBackend, part_lba: u64) -> Result<Self, EspError> {
        let mut bpb = [0u8; SECTOR_SIZE];
        disk.read_sectors(part_lba, &mut bpb)
            .map_err(EspError::Io)?;
        if bpb[510] != 0x55 || bpb[511] != 0xAA {
            return Err(EspError::BadFat32("missing 0x55AA boot signature"));
        }
        let bytes_per_sector = u32::from(u16::from_le_bytes([bpb[11], bpb[12]]));
        let sectors_per_cluster = u32::from(bpb[13]);
        let reserved_sectors = u32::from(u16::from_le_bytes([bpb[14], bpb[15]]));
        let num_fats = u32::from(bpb[16]);
        let fat_size_sectors = u32::from_le_bytes(bpb[36..40].try_into().unwrap());
        let root_cluster = u32::from_le_bytes(bpb[44..48].try_into().unwrap());
        if bytes_per_sector != SECTOR_SIZE as u32
            || sectors_per_cluster == 0
            || num_fats == 0
            || fat_size_sectors == 0
            || root_cluster < 2
        {
            return Err(EspError::BadFat32("unsupported BPB geometry"));
        }
        Ok(Self {
            part_lba,
            bytes_per_sector,
            sectors_per_cluster,
            reserved_sectors,
            num_fats,
            fat_size_sectors,
            root_cluster,
        })
    }

    fn fat_start_lba(&self) -> u64 {
        self.part_lba + u64::from(self.reserved_sectors)
    }

    fn data_start_lba(&self) -> u64 {
        self.fat_start_lba() + u64::from(self.num_fats) * u64::from(self.fat_size_sectors)
    }

    fn cluster_lba(&self, cluster: u32) -> u64 {
        self.data_start_lba() + u64::from(cluster - 2) * u64::from(self.sectors_per_cluster)
    }

    fn cluster_bytes(&self) -> usize {
        (self.bytes_per_sector * self.sectors_per_cluster) as usize
    }

    fn next_cluster(&self, disk: &dyn BlockBackend, cluster: u32) -> Result<Option<u32>, EspError> {
        let byte_off = u64::from(cluster) * 4;
        let sector = self.fat_start_lba() + byte_off / u64::from(self.bytes_per_sector);
        let in_sec = (byte_off % u64::from(self.bytes_per_sector)) as usize;
        let mut buf = [0u8; SECTOR_SIZE];
        disk.read_sectors(sector, &mut buf).map_err(EspError::Io)?;
        let val = u32::from_le_bytes(buf[in_sec..in_sec + 4].try_into().unwrap()) & FAT32_MASK;
        if val >= FAT32_EOC {
            Ok(None)
        } else if val < 2 {
            Err(EspError::BadClusterChain)
        } else {
            Ok(Some(val))
        }
    }

    fn read_chain(
        &self,
        disk: &dyn BlockBackend,
        start_cluster: u32,
        max_bytes: Option<usize>,
    ) -> Result<Vec<u8>, EspError> {
        const MAX_FAT32_READ_BYTES: usize = 256 * 1024 * 1024;
        const MAX_FAT32_DIR_BYTES: usize = 16 * 1024 * 1024;
        let cap = match max_bytes {
            Some(n) if n > MAX_FAT32_READ_BYTES => return Err(EspError::BadClusterChain),
            Some(n) => n,
            None => MAX_FAT32_DIR_BYTES,
        };
        let mut out = Vec::new();
        let mut visited = std::collections::HashSet::new();
        let mut cur = start_cluster;
        let mut tmp = vec![0u8; self.cluster_bytes()];
        for _ in 0..65_536 {
            if cur < 2 || !visited.insert(cur) {
                return Err(EspError::BadClusterChain);
            }
            disk.read_sectors(self.cluster_lba(cur), &mut tmp)
                .map_err(EspError::Io)?;
            out.extend_from_slice(&tmp);
            if out.len() >= cap {
                out.truncate(cap);
                return Ok(out);
            }
            match self.next_cluster(disk, cur)? {
                Some(next) => cur = next,
                None => return Ok(out),
            }
        }
        Err(EspError::BadClusterChain)
    }

    fn find_entry(
        &self,
        disk: &dyn BlockBackend,
        dir_cluster: u32,
        target: &str,
    ) -> Result<Option<(u32, u32, bool)>, EspError> {
        let data = self.read_chain(disk, dir_cluster, None)?;
        let want_upper = target.to_ascii_uppercase();
        let mut lfn_parts: Vec<(u8, String)> = Vec::new();

        for ent in data.chunks_exact(32) {
            if ent[0] == 0x00 {
                break;
            }
            if ent[0] == 0xE5 {
                lfn_parts.clear();
                continue;
            }
            let attr = ent[11];
            if attr == 0x0F {
                // Long File Name (LFN) fragment (UTF-16LE split across 3 sub-slices).
                if (ent[0] & 0x40) != 0 {
                    lfn_parts.clear();
                }
                let seq = ent[0] & 0x3F;
                let mut units = Vec::with_capacity(13);
                'lfn: for range in [1..11, 14..26, 28..32] {
                    for ch in ent[range].chunks_exact(2) {
                        let u = u16::from_le_bytes([ch[0], ch[1]]);
                        if u == 0x0000 || u == 0xFFFF {
                            break 'lfn;
                        }
                        units.push(u);
                    }
                }
                lfn_parts.push((seq, String::from_utf16_lossy(&units)));
                continue;
            }
            if (attr & 0x08) != 0 {
                // Volume label entry.
                lfn_parts.clear();
                continue;
            }

            let short_name = decode_8_3_name(&ent[0..11]);
            let long_name = if !lfn_parts.is_empty() {
                lfn_parts.sort_by_key(|(seq, _)| *seq);
                let joined: String = lfn_parts.iter().map(|(_, s)| s.as_str()).collect();
                lfn_parts.clear();
                Some(joined)
            } else {
                None
            };

            let matched = short_name.eq_ignore_ascii_case(&want_upper)
                || long_name
                    .as_deref()
                    .is_some_and(|l| l.eq_ignore_ascii_case(&want_upper));
            if matched {
                let cl_hi = u32::from(u16::from_le_bytes([ent[20], ent[21]]));
                let cl_lo = u32::from(u16::from_le_bytes([ent[26], ent[27]]));
                let cluster = (cl_hi << 16) | cl_lo;
                let file_size = u32::from_le_bytes(ent[28..32].try_into().unwrap());
                let is_dir = (attr & 0x10) != 0;
                return Ok(Some((cluster, file_size, is_dir)));
            }
        }
        Ok(None)
    }

    /// Read a file at a `/`- or `\`-separated path from the root directory.
    pub fn read_path(&self, disk: &dyn BlockBackend, path: &str) -> Result<Vec<u8>, EspError> {
        let parts: Vec<&str> = path.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            return Err(EspError::FileNotFound(path.to_string()));
        }
        let mut dir_cluster = self.root_cluster;
        for (i, part) in parts.iter().enumerate() {
            let Some((cluster, size, is_dir)) = self.find_entry(disk, dir_cluster, part)? else {
                return Err(EspError::FileNotFound(path.to_string()));
            };
            let is_last = i + 1 == parts.len();
            if is_last {
                if is_dir || size == 0 {
                    return if is_dir {
                        Err(EspError::FileNotFound(path.to_string()))
                    } else {
                        Ok(Vec::new())
                    };
                }
                return self.read_chain(disk, cluster, Some(size as usize));
            }
            if !is_dir {
                return Err(EspError::FileNotFound(path.to_string()));
            }
            // Per FAT32 spec, cluster 0 in a directory entry aliases the root directory.
            dir_cluster = if cluster == 0 {
                self.root_cluster
            } else {
                cluster
            };
        }
        Err(EspError::FileNotFound(path.to_string()))
    }
}

fn decode_8_3_name(raw: &[u8]) -> String {
    let name = std::str::from_utf8(&raw[0..8]).unwrap_or("").trim_end();
    let ext = std::str::from_utf8(&raw[8..11]).unwrap_or("").trim_end();
    if ext.is_empty() {
        name.to_string()
    } else {
        format!("{name}.{ext}")
    }
}

/// Discover the GPT ESP, read the first available EFI boot binary
/// (`\EFI\MICROSOFT\BOOT\BOOTMGFW.EFI` or `\EFI\BOOT\BOOTX64.EFI`), and load
/// its PE32+ sections into `bus` at `load_base`.
pub fn load_efi_boot_image(
    disk: &dyn BlockBackend,
    bus: &mut SystemBus,
    load_base: u64,
) -> Result<(String, LoadedPeImage), EspError> {
    let esp = find_esp(disk)?;
    let vol = Fat32Volume::mount(disk, esp.first_lba)?;
    let candidates = [
        r"\EFI\MICROSOFT\BOOT\BOOTMGFW.EFI",
        r"\EFI\BOOT\BOOTX64.EFI",
    ];
    for path in candidates {
        if let Ok(bytes) = vol.read_path(disk, path) {
            let loaded = load_pe32_plus_image(bus, &bytes, load_base)?;
            return Ok((path.to_string(), loaded));
        }
    }
    Err(EspError::FileNotFound(
        "BOOTMGFW.EFI / BOOTX64.EFI".to_string(),
    ))
}

/// Complete disk-boot plan returned by [`prepare_uefi_disk_boot`].
pub struct EfiDiskBootPlan {
    pub boot_path: String,
    pub image: LoadedPeImage,
    pub uefi_env: crate::system::boot::UefiInstalledEnv,
    pub firmware: crate::system::boot::UefiFirmware,
}

/// One-shot UEFI disk boot helper: discovers the GPT ESP, loads
/// `BOOTMGFW.EFI`/`BOOTX64.EFI` into `bus` at `load_base`, and installs
/// `LoadedImage`, `SimpleFileSystem`, and `BlockIo` protocols directly over
/// `disk` so `SystemRunner::with_uefi` can execute the loader unmodified.
pub fn prepare_uefi_disk_boot(
    disk: Box<dyn BlockBackend>,
    bus: &mut SystemBus,
    uefi_env: crate::system::boot::UefiInstalledEnv,
    mut firmware: crate::system::boot::UefiFirmware,
    load_base: u64,
    proto_base: u64,
) -> Result<EfiDiskBootPlan, EspError> {
    let esp = find_esp(disk.as_ref())?;
    let vol = Fat32Volume::mount(disk.as_ref(), esp.first_lba)?;
    let (boot_path, image) = load_efi_boot_image(disk.as_ref(), bus, load_base)?;

    crate::system::boot::install_loaded_image_protocol(
        &mut firmware,
        bus,
        proto_base,
        uefi_env.system_table,
        image.image_base,
        u64::from(image.size_of_image),
    )
    .map_err(|_| EspError::Io("failed to install LoadedImage"))?;
    let part_num = parse_gpt(disk.as_ref())?
        .iter()
        .position(|p| p.first_lba == esp.first_lba && p.unique_guid == esp.unique_guid)
        .map_or(1u32, |idx| (idx + 1) as u32);
    crate::system::boot::attach_esp_device_paths(
        &mut firmware,
        bus,
        proto_base,
        proto_base + 0x300,
        proto_base + 0x380,
        part_num,
        esp.first_lba,
        esp.last_lba.saturating_sub(esp.first_lba).saturating_add(1),
        esp.unique_guid,
        &boot_path,
    )
    .map_err(|_| EspError::Io("failed to install ESP device paths"))?;
    crate::system::boot::install_simple_fs_protocol(
        &mut firmware,
        bus,
        proto_base + 0x100,
        proto_base + 0x140,
        disk,
        vol,
    )
    .map_err(|_| EspError::Io("failed to install SimpleFileSystem"))?;
    crate::system::boot::install_block_io_protocol(
        &mut firmware,
        bus,
        proto_base + 0x200,
        proto_base + 0x240,
    )
    .map_err(|_| EspError::Io("failed to install BlockIo"))?;

    Ok(EfiDiskBootPlan {
        boot_path,
        image,
        uefi_env,
        firmware,
    })
}

#[cfg(test)]
pub(crate) fn build_synthetic_gpt_fat32_disk(pe_bytes: &[u8]) -> Vec<u8> {
    let pe_clusters = pe_bytes.len().div_ceil(SECTOR_SIZE).max(1);
    let total_sectors = (16 + pe_clusters).max(64);
    let mut disk = vec![0u8; total_sectors * SECTOR_SIZE];
    let esp_lba = 8usize;

    let hdr = &mut disk[SECTOR_SIZE..2 * SECTOR_SIZE];
    hdr[0..8].copy_from_slice(&GPT_SIGNATURE.to_le_bytes());
    hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
    hdr[80..84].copy_from_slice(&4u32.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());

    let ent0 = &mut disk[2 * SECTOR_SIZE..2 * SECTOR_SIZE + 128];
    ent0[0..16].copy_from_slice(&EFI_SYSTEM_PARTITION_GUID);
    ent0[32..40].copy_from_slice(&(esp_lba as u64).to_le_bytes());
    ent0[40..48].copy_from_slice(&((total_sectors - 1) as u64).to_le_bytes());

    let bpb = &mut disk[esp_lba * SECTOR_SIZE..(esp_lba + 1) * SECTOR_SIZE];
    bpb[11..13].copy_from_slice(&512u16.to_le_bytes());
    bpb[13] = 1;
    bpb[14..16].copy_from_slice(&1u16.to_le_bytes());
    bpb[16] = 1;
    bpb[36..40].copy_from_slice(&1u32.to_le_bytes());
    bpb[44..48].copy_from_slice(&2u32.to_le_bytes());
    bpb[510] = 0x55;
    bpb[511] = 0xAA;

    let fat = &mut disk[(esp_lba + 1) * SECTOR_SIZE..(esp_lba + 2) * SECTOR_SIZE];
    for (c, next) in [(2usize, 0x0FFF_FFFFu32), (3, 0x0FFF_FFFF), (4, 0x0FFF_FFFF)] {
        fat[c * 4..c * 4 + 4].copy_from_slice(&next.to_le_bytes());
    }
    for i in 0..pe_clusters {
        let cur = 5 + i;
        let next = if i + 1 < pe_clusters {
            (cur + 1) as u32
        } else {
            0x0FFF_FFFFu32
        };
        fat[cur * 4..cur * 4 + 4].copy_from_slice(&next.to_le_bytes());
    }

    let write_entry = |dst: &mut [u8], name83: &[u8; 11], attr: u8, cluster: u32, size: u32| {
        dst[0..11].copy_from_slice(name83);
        dst[11] = attr;
        dst[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
        dst[26..28].copy_from_slice(&((cluster & 0xFFFF) as u16).to_le_bytes());
        dst[28..32].copy_from_slice(&size.to_le_bytes());
    };
    let data_lba = esp_lba + 2;
    let sec = |cluster: usize| (data_lba + (cluster - 2)) * SECTOR_SIZE;
    write_entry(&mut disk[sec(2)..sec(2) + 32], b"EFI        ", 0x10, 3, 0);
    write_entry(&mut disk[sec(3)..sec(3) + 32], b"BOOT       ", 0x10, 4, 0);
    write_entry(
        &mut disk[sec(4)..sec(4) + 32],
        b"BOOTX64 EFI",
        0x20,
        5,
        pe_bytes.len() as u32,
    );
    disk[sec(5)..sec(5) + pe_bytes.len()].copy_from_slice(pe_bytes);
    disk
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::devices::MemoryDisk;

    fn build_minimal_pe32_plus(entry_rva: u32, code: &[u8]) -> Vec<u8> {
        let mut img = vec![0u8; 0x400];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let pe = 0x80;
        img[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let coff = pe + 4;
        img[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // x86-64
        img[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        img[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes()); // opt size
        let opt = coff + 20;
        img[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        img[opt + 16..opt + 20].copy_from_slice(&entry_rva.to_le_bytes());
        img[opt + 24..opt + 32].copy_from_slice(&0x10_0000u64.to_le_bytes()); // ImageBase
        img[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        img[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        img[opt + 68..opt + 70].copy_from_slice(&10u16.to_le_bytes()); // EFI_APPLICATION
        let sh = opt + 0xF0;
        img[sh..sh + 5].copy_from_slice(b".text");
        img[sh + 8..sh + 12].copy_from_slice(&(code.len() as u32).to_le_bytes());
        img[sh + 12..sh + 16].copy_from_slice(&entry_rva.to_le_bytes());
        img[sh + 16..sh + 20].copy_from_slice(&(code.len() as u32).to_le_bytes());
        img[sh + 20..sh + 24].copy_from_slice(&0x200u32.to_le_bytes());
        img[0x200..0x200 + code.len()].copy_from_slice(code);
        img
    }

    fn write_dir_entry(dst: &mut [u8], name83: &[u8; 11], attr: u8, cluster: u32, size: u32) {
        dst[0..11].copy_from_slice(name83);
        dst[11] = attr;
        dst[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
        dst[26..28].copy_from_slice(&((cluster & 0xFFFF) as u16).to_le_bytes());
        dst[28..32].copy_from_slice(&size.to_le_bytes());
    }

    #[test]
    fn gpt_fat32_esp_discovers_and_loads_windows_bootmgfw_efi() {
        let mut disk = vec![0u8; 64 * SECTOR_SIZE];
        let esp_lba = 8usize;

        // GPT header at LBA 1.
        let hdr = &mut disk[SECTOR_SIZE..2 * SECTOR_SIZE];
        hdr[0..8].copy_from_slice(&GPT_SIGNATURE.to_le_bytes());
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes()); // entries at LBA 2
        hdr[80..84].copy_from_slice(&4u32.to_le_bytes()); // 4 entries
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes());

        // Partition 0: EFI System Partition at LBA 8..64.
        let ent0 = &mut disk[2 * SECTOR_SIZE..2 * SECTOR_SIZE + 128];
        ent0[0..16].copy_from_slice(&EFI_SYSTEM_PARTITION_GUID);
        ent0[32..40].copy_from_slice(&(esp_lba as u64).to_le_bytes());
        ent0[40..48].copy_from_slice(&63u64.to_le_bytes());
        let label = "EFI System";
        for (i, u) in label.encode_utf16().enumerate() {
            ent0[56 + i * 2..58 + i * 2].copy_from_slice(&u.to_le_bytes());
        }

        // FAT32 BPB at esp_lba (1 sector/cluster, 1 reserved, 1 FAT of 1 sector, root=2).
        let bpb = &mut disk[esp_lba * SECTOR_SIZE..(esp_lba + 1) * SECTOR_SIZE];
        bpb[11..13].copy_from_slice(&512u16.to_le_bytes());
        bpb[13] = 1;
        bpb[14..16].copy_from_slice(&1u16.to_le_bytes());
        bpb[16] = 1;
        bpb[36..40].copy_from_slice(&1u32.to_le_bytes());
        bpb[44..48].copy_from_slice(&2u32.to_le_bytes());
        bpb[510] = 0x55;
        bpb[511] = 0xAA;

        // FAT at esp_lba + 1: clusters 2(root), 3(EFI), 4(MICROSOFT), 5(BOOT), 6->7(BOOTMGFW.EFI).
        let fat = &mut disk[(esp_lba + 1) * SECTOR_SIZE..(esp_lba + 2) * SECTOR_SIZE];
        for (c, next) in [
            (2usize, 0x0FFF_FFFFu32),
            (3, 0x0FFF_FFFF),
            (4, 0x0FFF_FFFF),
            (5, 0x0FFF_FFFF),
            (6, 7),
            (7, 0x0FFF_FFFF),
        ] {
            fat[c * 4..c * 4 + 4].copy_from_slice(&next.to_le_bytes());
        }

        let data_lba = esp_lba + 2;
        let sec = |cluster: usize| (data_lba + (cluster - 2)) * SECTOR_SIZE;
        write_dir_entry(&mut disk[sec(2)..sec(2) + 32], b"EFI        ", 0x10, 3, 0);
        // LFN entry for "MICROSOFT" right before short name "MICROS~1".
        let lfn = &mut disk[sec(3)..sec(3) + 32];
        lfn[0] = 0x41;
        lfn[11] = 0x0F;
        let chars: Vec<u16> = "MICROSOFT".encode_utf16().collect();
        for i in 0..13 {
            let u = if i < chars.len() {
                chars[i]
            } else if i == chars.len() {
                0
            } else {
                0xFFFF
            };
            let off = match i {
                0..=4 => 1 + i * 2,
                5..=10 => 14 + (i - 5) * 2,
                _ => 28 + (i - 11) * 2,
            };
            lfn[off..off + 2].copy_from_slice(&u.to_le_bytes());
        }
        write_dir_entry(
            &mut disk[sec(3) + 32..sec(3) + 64],
            b"MICROS~1   ",
            0x10,
            4,
            0,
        );
        write_dir_entry(&mut disk[sec(4)..sec(4) + 32], b"BOOT       ", 0x10, 5, 0);

        let pe_bytes = build_minimal_pe32_plus(0x1000, &[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]);
        assert!(pe_bytes.len() > SECTOR_SIZE); // spans clusters 6 -> 7!
        write_dir_entry(
            &mut disk[sec(5)..sec(5) + 32],
            b"BOOTMGFWEFI",
            0x20,
            6,
            pe_bytes.len() as u32,
        );
        disk[sec(6)..sec(6) + pe_bytes.len()].copy_from_slice(&pe_bytes);

        let mem_disk = MemoryDisk::from_bytes(disk);
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();

        let (found_path, loaded) = load_efi_boot_image(&mem_disk, &mut bus, 0x10_0000).unwrap();
        assert_eq!(found_path, r"\EFI\MICROSOFT\BOOT\BOOTMGFW.EFI");
        assert_eq!(loaded.entry_point, 0x10_1000);
        let mut entry_code = [0u8; 6];
        bus.read_phys_bytes(0x10_1000, &mut entry_code).unwrap();
        assert_eq!(entry_code, [0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]);
    }

    #[test]
    fn full_gpt_esp_disk_boots_real_x64_pe32_on_standard_modern() {
        use std::sync::{Arc, Mutex};

        use crate::arch::ArchInfo;
        use crate::core::Emulator;
        use crate::pcode::state::MachineState;
        use crate::system::boot::EFI_SIMPLE_FILE_SYSTEM_GUID;
        use crate::system::env::SystemEnv;
        use crate::system::machine::PcMachine;
        use crate::system::runner::SystemRunner;
        use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
        use fission_sleigh::runtime::RuntimeSleighFrontend;

        // Real x86-64 EFI application stub:
        //   ConOut->OutputString(L"DISK OK\n")
        //   BS->HandleProtocol(ImageHandle, &EFI_SIMPLE_FILE_SYSTEM_GUID, &sfs)
        //   sfs->OpenVolume(&root)
        //   out dx=0x604, ax=0x2000; hlt
        let mut code = Vec::new();
        code.extend_from_slice(&[0x48, 0x89, 0xD3]); // mov rbx, rdx (SystemTable)
        code.extend_from_slice(&[0x48, 0x89, 0xCF]); // mov rdi, rcx (ImageHandle)
        code.extend_from_slice(&[0x48, 0x8B, 0x4B, 0x40]); // mov rcx, [rbx+0x40] (ConOut)
        code.extend_from_slice(&[0x48, 0xBA]); // mov rdx, 0x13_0000
        code.extend_from_slice(&0x13_0000u64.to_le_bytes());
        code.extend_from_slice(&[0xFF, 0x51, 0x08]); // call [rcx+0x08] (OutputString)
        code.extend_from_slice(&[0x48, 0x8B, 0x43, 0x60]); // mov rax, [rbx+0x60] (BootServices)
        code.extend_from_slice(&[0x48, 0x89, 0xF9]); // mov rcx, rdi (ImageHandle)
        code.extend_from_slice(&[0x48, 0xBA]); // mov rdx, 0x13_0100 (SFS GUID)
        code.extend_from_slice(&0x13_0100u64.to_le_bytes());
        code.extend_from_slice(&[0x48, 0xBE]); // mov rsi, 0x13_0200 (&sfs_out)
        code.extend_from_slice(&0x13_0200u64.to_le_bytes());
        code.extend_from_slice(&[0x49, 0x89, 0xF0]); // mov r8, rsi
        code.extend_from_slice(&[0xFF, 0x90, 0x98, 0x00, 0x00, 0x00]); // call [rax+0x98] (HandleProtocol)
        code.extend_from_slice(&[0x48, 0x8B, 0x0E]); // mov rcx, [rsi] (sfs)
        code.extend_from_slice(&[0x48, 0xBA]); // mov rdx, 0x13_0208 (&root_out)
        code.extend_from_slice(&0x13_0208u64.to_le_bytes());
        code.extend_from_slice(&[0xFF, 0x51, 0x08]); // call [rcx+0x08] (OpenVolume)
        code.extend_from_slice(&[0x66, 0xBA, 0x04, 0x06]); // mov dx, 0x604
        code.extend_from_slice(&[0x66, 0xB8, 0x00, 0x20]); // mov ax, 0x2000
        code.extend_from_slice(&[0x66, 0xEF]); // out dx, ax
        code.push(0xF4); // hlt

        // Construct GPT + FAT32 disk with \EFI\BOOT\BOOTX64.EFI.
        let mut disk = vec![0u8; 32 * SECTOR_SIZE];
        let esp_lba = 8usize;
        disk[SECTOR_SIZE..SECTOR_SIZE + 8].copy_from_slice(&GPT_SIGNATURE.to_le_bytes());
        disk[SECTOR_SIZE + 72..SECTOR_SIZE + 80].copy_from_slice(&2u64.to_le_bytes());
        disk[SECTOR_SIZE + 80..SECTOR_SIZE + 84].copy_from_slice(&4u32.to_le_bytes());
        disk[SECTOR_SIZE + 84..SECTOR_SIZE + 88].copy_from_slice(&128u32.to_le_bytes());
        disk[2 * SECTOR_SIZE..2 * SECTOR_SIZE + 16].copy_from_slice(&EFI_SYSTEM_PARTITION_GUID);
        disk[2 * SECTOR_SIZE + 32..2 * SECTOR_SIZE + 40]
            .copy_from_slice(&(esp_lba as u64).to_le_bytes());
        disk[2 * SECTOR_SIZE + 40..2 * SECTOR_SIZE + 48].copy_from_slice(&31u64.to_le_bytes());
        let bpb = &mut disk[esp_lba * SECTOR_SIZE..(esp_lba + 1) * SECTOR_SIZE];
        bpb[11..13].copy_from_slice(&512u16.to_le_bytes());
        bpb[13] = 1;
        bpb[14..16].copy_from_slice(&1u16.to_le_bytes());
        bpb[16] = 1;
        bpb[36..40].copy_from_slice(&1u32.to_le_bytes());
        bpb[44..48].copy_from_slice(&2u32.to_le_bytes());
        bpb[510] = 0x55;
        bpb[511] = 0xAA;
        let fat = &mut disk[(esp_lba + 1) * SECTOR_SIZE..(esp_lba + 2) * SECTOR_SIZE];
        for (c, n) in [
            (2usize, 0x0FFF_FFFFu32),
            (3, 0x0FFF_FFFF),
            (4, 0x0FFF_FFFF),
            (5, 6),
            (6, 0x0FFF_FFFF),
        ] {
            fat[c * 4..c * 4 + 4].copy_from_slice(&n.to_le_bytes());
        }
        let sec = |c: usize| (esp_lba + 2 + (c - 2)) * SECTOR_SIZE;
        write_dir_entry(&mut disk[sec(2)..sec(2) + 32], b"EFI        ", 0x10, 3, 0);
        write_dir_entry(&mut disk[sec(3)..sec(3) + 32], b"BOOT       ", 0x10, 4, 0);
        let pe = build_minimal_pe32_plus(0x1000, &code);
        write_dir_entry(
            &mut disk[sec(4)..sec(4) + 32],
            b"BOOTX64 EFI",
            0x20,
            5,
            pe.len() as u32,
        );
        disk[sec(5)..sec(5) + pe.len()].copy_from_slice(&pe);

        // Wire PcMachine::standard_modern + prepare_uefi_disk_boot (identity physical addressing).
        let (mut machine, _ids, uefi_env, uefi_fw) =
            PcMachine::standard_modern(0x80_0000, 2, 128).unwrap();
        machine.cpu.cr0 &= !crate::system::x86::cr0::PG;
        let plan = prepare_uefi_disk_boot(
            Box::new(MemoryDisk::from_bytes(disk)),
            &mut machine.bus,
            uefi_env,
            uefi_fw,
            0x10_0000,
            0xE2000,
        )
        .unwrap();
        assert_eq!(plan.boot_path, r"\EFI\BOOT\BOOTX64.EFI");

        // Seed UTF-16 string and GUID buffer in guest RAM.
        for (i, u) in "DISK OK\n\0".encode_utf16().enumerate() {
            machine.bus.write_phys_u16(0x13_0000 + (i as u64) * 2, u);
        }
        machine
            .bus
            .write_phys_bytes(0x13_0100, &EFI_SIMPLE_FILE_SYSTEM_GUID)
            .unwrap();

        let shared = Arc::new(Mutex::new(machine));
        let fw_shared = Arc::new(Mutex::new(plan.firmware));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("bootx64.efi".into(), DataBuffer::Heap(code.clone()))
            .format("raw")
            .is_64bit(true)
            .image_base(plan.image.entry_point)
            .entry_point(plan.image.entry_point)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: plan.image.entry_point,
                virtual_size: code.len() as u64,
                file_offset: 0,
                file_size: code.len() as u64,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .arch_spec("x86:LE:64:default")
            .build()
            .unwrap();
        let load_spec = binary.load_spec().unwrap().clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let arch = ArchInfo::from_language_id("x86:LE:64:default", Some(&binary)).unwrap();
        let mut state = MachineState::new();
        state.system_ram = Some(Arc::new(crate::system::SystemBusRamAdapter::new(
            Arc::clone(&shared),
        )));
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();
        emu.write_register_u64("RSP", 0x18_0000).unwrap();
        emu.write_register_u64("RCX", 1).unwrap();
        emu.write_register_u64("RDX", plan.uefi_env.system_table)
            .unwrap();

        let stats = SystemRunner::new(Arc::clone(&shared))
            .with_uefi(Arc::clone(&fw_shared))
            .run(&mut emu, 128)
            .unwrap();

        assert!(stats.powered_off);
        assert_eq!(stats.uefi_calls, 3);
        assert_eq!(fw_shared.lock().unwrap().console_output(), "DISK OK\n");
        let mut m = shared.lock().unwrap();
        assert_eq!(m.bus.read_phys_u64(0x13_0200), 0xE2100); // SFS ptr
        assert_eq!(m.bus.read_phys_u64(0x13_0208), 0xE2140); // root file ptr
    }

    #[test]
    fn lfn_stops_at_null_terminator_across_sub_slices() {
        let mut disk = vec![0u8; 8 * SECTOR_SIZE];
        let bpb = &mut disk[0..SECTOR_SIZE];
        bpb[11..13].copy_from_slice(&512u16.to_le_bytes());
        bpb[13] = 1;
        bpb[14..16].copy_from_slice(&1u16.to_le_bytes());
        bpb[16] = 1;
        bpb[36..40].copy_from_slice(&1u32.to_le_bytes());
        bpb[44..48].copy_from_slice(&2u32.to_le_bytes());
        bpb[510] = 0x55;
        bpb[511] = 0xAA;
        let fat = &mut disk[SECTOR_SIZE..2 * SECTOR_SIZE];
        fat[8..12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes()); // cluster 2
        fat[12..16].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes()); // cluster 3

        let sec = |c: usize| (2 + (c - 2)) * SECTOR_SIZE;
        // LFN for "bcd" ending inside slice 1..11, with non-0xFFFF garbage in slice 14..26.
        let lfn = &mut disk[sec(2)..sec(2) + 32];
        lfn[0] = 0x41;
        lfn[11] = 0x0F;
        for (i, u) in [b'b' as u16, b'c' as u16, b'd' as u16, 0u16, 0xFFFF]
            .into_iter()
            .enumerate()
        {
            lfn[1 + i * 2..3 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        // Trailing garbage after NUL in slice 14..26 (must NOT be appended).
        lfn[14..16].copy_from_slice(&(b'X' as u16).to_le_bytes());
        write_dir_entry(
            &mut disk[sec(2) + 32..sec(2) + 64],
            b"NO_MATCH   ",
            0x20,
            3,
            5,
        );
        disk[sec(3)..sec(3) + 5].copy_from_slice(b"HELLO");

        let mem = MemoryDisk::from_bytes(disk);
        let vol = Fat32Volume::mount(&mem, 0).unwrap();
        assert_eq!(vol.read_path(&mem, "bcd").unwrap(), b"HELLO");
        assert!(vol.read_path(&mem, "bcdX").is_err());

        // Cluster 0/1 in read_chain must return BadClusterChain rather than underflowing `cluster - 2`.
        assert!(matches!(
            vol.read_chain(&mem, 0, Some(16)),
            Err(EspError::BadClusterChain)
        ));
        assert!(matches!(
            vol.read_chain(&mem, 1, Some(16)),
            Err(EspError::BadClusterChain)
        ));
    }

    #[test]
    fn parse_gpt_rejects_oversized_entry_size_without_oom() {
        let mut disk = vec![0u8; 4 * SECTOR_SIZE];
        let hdr = &mut disk[SECTOR_SIZE..2 * SECTOR_SIZE];
        hdr[0..8].copy_from_slice(&GPT_SIGNATURE.to_le_bytes());
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
        hdr[80..84].copy_from_slice(&128u32.to_le_bytes());
        hdr[84..88].copy_from_slice(&u32::MAX.to_le_bytes());
        let mem = MemoryDisk::from_bytes(disk);
        assert!(matches!(parse_gpt(&mem), Err(EspError::BadFat32(_))));
    }

    #[test]
    fn fat32_read_chain_rejects_cycles_and_oversized_reads() {
        let sec = |n: usize| n * SECTOR_SIZE;
        let mut disk = vec![0u8; sec(6)];
        let bpb = &mut disk[0..SECTOR_SIZE];
        bpb[11..13].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
        bpb[13] = 1; // 1 sector per cluster
        bpb[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved
        bpb[16] = 1; // 1 FAT
        bpb[36..40].copy_from_slice(&1u32.to_le_bytes()); // FAT size
        bpb[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster = 2
        bpb[510] = 0x55;
        bpb[511] = 0xAA;

        // Cyclic FAT chain: cluster 2 -> 3 -> 2.
        let fat = &mut disk[sec(1)..sec(2)];
        fat[8..12].copy_from_slice(&3u32.to_le_bytes());
        fat[12..16].copy_from_slice(&2u32.to_le_bytes());

        let mem = MemoryDisk::from_bytes(disk);
        let vol = Fat32Volume::mount(&mem, 0).unwrap();
        assert!(matches!(
            vol.read_chain(&mem, 2, None),
            Err(EspError::BadClusterChain)
        ));
        assert!(matches!(
            vol.read_chain(&mem, 2, Some(usize::MAX)),
            Err(EspError::BadClusterChain)
        ));
    }
}
