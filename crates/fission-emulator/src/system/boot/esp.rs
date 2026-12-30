//! GPT partition table (UEFI 2.70 §5.3) and read-only FAT32 reader: finds the
//! EFI System Partition of a disk image and the boot loader on it.
//!
//! Everything read from the disk is untrusted. Table sizes, sector numbers and
//! clusters are checked against the size of the disk before they are used, and
//! a cluster chain can never visit more clusters than the volume has.
//!
//! Limits: 512-byte sectors; the CRCs and the backup copy of the GPT are not
//! checked; names compare case-insensitively for ASCII only.

use crate::system::boot::memory_map::{EFI_PAGE_SIZE, memory_type};
use crate::system::boot::pe_image::{
    LoadedPeImage, Pe32PlusEntry, UefiError, load_pe32_plus_image,
};
use crate::system::boot::uefi_services::UefiFirmware;
use crate::system::boot::uefi_tables::{
    UefiInstalledEnv, install_block_io_protocol, install_loaded_image_protocol,
    install_simple_fs_protocol,
};
use crate::system::bus::{BusError, SystemBus};
use crate::system::devices::BlockBackend;
use crate::system::devices::ata::SECTOR_SIZE;

/// `"EFI PART"` signature at LBA 1.
pub const GPT_SIGNATURE: u64 = 0x5452_4150_2049_4645;

/// EFI System Partition Type GUID (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`).
pub const EFI_SYSTEM_PARTITION_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

const MAX_GPT_ENTRIES: u32 = 4096;
const MAX_GPT_ENTRY_SIZE: u32 = 4096;

const FAT32_EOC: u32 = 0x0FFF_FFF8;
const FAT32_MASK: u32 = 0x0FFF_FFFF;
/// Most clusters a FAT32 volume can have; the numbers above are reserved.
const FAT32_MAX_CLUSTERS: u64 = 0x0FFF_FFF5;
const DIR_ENTRY_SIZE: usize = 32;
/// The FAT specification's limit for one directory: 65,536 entries.
const MAX_DIRECTORY_BYTES: u32 = 65_536 * DIR_ENTRY_SIZE as u32;
/// The FAT specification's limit for a path, in UTF-16 code units with the NUL.
const MAX_PATH: usize = 260;

const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_LONG_NAME: u8 = 0x0F;
const ATTR_LONG_NAME_MASK: u8 = 0x3F;

/// Errors raised while booting from a GPT disk with a FAT32 ESP.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EspError {
    #[error("disk read failed: {0}")]
    Io(&'static str),
    #[error("invalid GPT signature 0x{0:016X}")]
    BadGptSignature(u64),
    #[error("invalid GPT header: {0}")]
    BadGpt(&'static str),
    #[error("no EFI System Partition found")]
    NoEspPartition,
    #[error("invalid FAT32 volume: {0}")]
    BadFat32(&'static str),
    #[error("file not found on ESP: {0}")]
    FileNotFound(String),
    #[error("FAT32 cluster chain is corrupt")]
    BadClusterChain,
    #[error("boot image of {0} bytes is larger than guest RAM")]
    ImageTooLarge(u32),
    #[error("guest memory [0x{start:X}, +0x{len:X}) for {what} is not RAM or already in use")]
    MemoryInUse {
        what: &'static str,
        start: u64,
        len: u64,
    },
    #[error(transparent)]
    Pe(#[from] UefiError),
    #[error(transparent)]
    Bus(#[from] BusError),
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

/// The `N` bytes at `at` of a sector or directory entry. The caller has checked
/// the length.
fn field<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&bytes[at..at + N]);
    out
}

/// Parse all non-empty GPT partition entries from `disk` (LBA 1 header).
pub fn parse_gpt(disk: &dyn BlockBackend) -> Result<Vec<GptPartition>, EspError> {
    let mut header = [0u8; SECTOR_SIZE];
    disk.read_sectors(1, &mut header).map_err(EspError::Io)?;
    let signature = u64::from_le_bytes(field(&header, 0));
    if signature != GPT_SIGNATURE {
        return Err(EspError::BadGptSignature(signature));
    }
    let entry_lba = u64::from_le_bytes(field(&header, 72));
    let count = u32::from_le_bytes(field(&header, 80));
    let entry_size = u32::from_le_bytes(field(&header, 84));
    if !(128..=MAX_GPT_ENTRY_SIZE).contains(&entry_size) || !entry_size.is_power_of_two() {
        return Err(EspError::BadGpt("SizeOfPartitionEntry"));
    }
    if count > MAX_GPT_ENTRIES {
        return Err(EspError::BadGpt("NumberOfPartitionEntries"));
    }
    let sectors = (count as usize * entry_size as usize).div_ceil(SECTOR_SIZE);
    if entry_lba
        .checked_add(sectors as u64)
        .is_none_or(|end| end > disk.sector_count())
    {
        return Err(EspError::BadGpt("partition entries outside the disk"));
    }
    let mut table = vec![0u8; sectors * SECTOR_SIZE];
    disk.read_sectors(entry_lba, &mut table)
        .map_err(EspError::Io)?;

    let entries = table
        .chunks_exact(entry_size as usize)
        .take(count as usize)
        .filter(|entry| entry[0..16] != [0u8; 16]);
    Ok(entries
        .map(|entry| {
            let name: Vec<u16> = entry[56..128]
                .chunks_exact(2)
                .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
                .take_while(|&unit| unit != 0)
                .collect();
            GptPartition {
                type_guid: field(entry, 0),
                unique_guid: field(entry, 16),
                first_lba: u64::from_le_bytes(field(entry, 32)),
                last_lba: u64::from_le_bytes(field(entry, 40)),
                attributes: u64::from_le_bytes(field(entry, 48)),
                name: String::from_utf16_lossy(&name),
            }
        })
        .collect())
}

/// Find the first GPT EFI System Partition on `disk`.
pub fn find_esp(disk: &dyn BlockBackend) -> Result<GptPartition, EspError> {
    parse_gpt(disk)?
        .into_iter()
        .find(GptPartition::is_esp)
        .ok_or(EspError::NoEspPartition)
}

/// Read-only FAT32 volume of a partition.
#[derive(Clone, Copy, Debug)]
pub struct Fat32Volume {
    /// First sector of the active FAT.
    fat_lba: u64,
    data_lba: u64,
    sectors_per_cluster: u32,
    /// Clusters `2 .. 2 + cluster_count` exist: they have a FAT entry and all
    /// their sectors are on the disk.
    cluster_count: u32,
    root_cluster: u32,
}

/// What a path leads to.
pub(super) enum FatNode {
    Root,
    Directory,
    File(FatFile),
}

/// An open file: where its data is and the read position.
pub(super) struct FatFile {
    first_cluster: u32,
    size: u32,
    pub position: u64,
    /// The last cluster looked up, as `(index in the chain, cluster)`, so that
    /// sequential reads do not walk the chain from its start.
    reached: (u32, u32),
}

impl FatFile {
    pub fn size(&self) -> u64 {
        u64::from(self.size)
    }
}

struct DirEntry {
    cluster: u32,
    size: u32,
    is_dir: bool,
}

impl Fat32Volume {
    /// Parse the FAT32 BPB at `part_lba`.
    pub fn mount(disk: &dyn BlockBackend, part_lba: u64) -> Result<Self, EspError> {
        if part_lba >= disk.sector_count() {
            return Err(EspError::BadFat32("partition outside the disk"));
        }
        let mut bpb = [0u8; SECTOR_SIZE];
        disk.read_sectors(part_lba, &mut bpb)
            .map_err(EspError::Io)?;
        if bpb[510..512] != [0x55, 0xAA] {
            return Err(EspError::BadFat32("missing 0x55AA boot signature"));
        }
        let bytes_per_sector = u16::from_le_bytes(field(&bpb, 11));
        let sectors_per_cluster = u32::from(bpb[13]);
        let reserved_sectors = u16::from_le_bytes(field(&bpb, 14));
        let num_fats = bpb[16];
        let fat_size_16 = u16::from_le_bytes(field(&bpb, 22));
        let total_sectors = u32::from_le_bytes(field(&bpb, 32));
        let fat_size = u32::from_le_bytes(field(&bpb, 36));
        let ext_flags = u16::from_le_bytes(field(&bpb, 40));
        let root_cluster = u32::from_le_bytes(field(&bpb, 44));
        if fat_size_16 != 0 {
            return Err(EspError::BadFat32("FAT12 or FAT16 volume"));
        }
        if usize::from(bytes_per_sector) != SECTOR_SIZE
            || !sectors_per_cluster.is_power_of_two()
            || num_fats == 0
            || fat_size == 0
        {
            return Err(EspError::BadFat32("unsupported BPB geometry"));
        }
        // With mirroring off (bit 7), only the FAT that bits 0..=3 name is kept
        // up to date.
        let active_fat = if ext_flags & 0x80 != 0 {
            (ext_flags & 0x0F) as u8
        } else {
            0
        };
        if active_fat >= num_fats {
            return Err(EspError::BadFat32("BPB_ExtFlags names a missing FAT"));
        }

        let before_data = u64::from(reserved_sectors) + u64::from(num_fats) * u64::from(fat_size);
        let mut volume_sectors = disk.sector_count() - part_lba;
        // Disk images made by hand often leave TotSec32 at 0.
        if total_sectors != 0 {
            volume_sectors = volume_sectors.min(u64::from(total_sectors));
        }
        let data_sectors = volume_sectors.saturating_sub(before_data);
        // A FAT sector holds 128 entries, the first two of which are no cluster.
        let cluster_count = (data_sectors / u64::from(sectors_per_cluster))
            .min(u64::from(fat_size) * 128 - 2)
            .min(FAT32_MAX_CLUSTERS) as u32;
        let volume = Self {
            fat_lba: part_lba
                + u64::from(reserved_sectors)
                + u64::from(active_fat) * u64::from(fat_size),
            data_lba: part_lba + before_data,
            sectors_per_cluster,
            cluster_count,
            root_cluster,
        };
        if !volume.has_cluster(root_cluster) {
            return Err(EspError::BadFat32("root directory outside the volume"));
        }
        Ok(volume)
    }

    fn has_cluster(&self, cluster: u32) -> bool {
        cluster
            .checked_sub(2)
            .is_some_and(|index| index < self.cluster_count)
    }

    /// First sector of `cluster`, which must exist.
    fn cluster_lba(&self, cluster: u32) -> Result<u64, EspError> {
        if !self.has_cluster(cluster) {
            return Err(EspError::BadClusterChain);
        }
        Ok(self.data_lba + u64::from(cluster - 2) * u64::from(self.sectors_per_cluster))
    }

    fn cluster_bytes(&self) -> u32 {
        self.sectors_per_cluster * SECTOR_SIZE as u32
    }

    /// The cluster after `cluster`, or `None` at the end of the chain.
    fn next_cluster(&self, disk: &dyn BlockBackend, cluster: u32) -> Result<Option<u32>, EspError> {
        let at = u64::from(cluster) * 4;
        let mut sector = [0u8; SECTOR_SIZE];
        disk.read_sectors(self.fat_lba + at / SECTOR_SIZE as u64, &mut sector)
            .map_err(EspError::Io)?;
        let next = u32::from_le_bytes(field(&sector, at as usize % SECTOR_SIZE)) & FAT32_MASK;
        if next >= FAT32_EOC {
            Ok(None)
        } else if self.has_cluster(next) {
            Ok(Some(next))
        } else {
            Err(EspError::BadClusterChain)
        }
    }

    fn find_entry(
        &self,
        disk: &dyn BlockBackend,
        directory: u32,
        name: &str,
    ) -> Result<Option<DirEntry>, EspError> {
        let max_clusters = (MAX_DIRECTORY_BYTES / self.cluster_bytes())
            .max(1)
            .min(self.cluster_count);
        let mut cluster = directory;
        let mut long_name = LongName::default();
        let mut sector = [0u8; SECTOR_SIZE];
        for _ in 0..max_clusters {
            let lba = self.cluster_lba(cluster)?;
            for i in 0..u64::from(self.sectors_per_cluster) {
                disk.read_sectors(lba + i, &mut sector)
                    .map_err(EspError::Io)?;
                for entry in sector.chunks_exact(DIR_ENTRY_SIZE) {
                    match entry[0] {
                        0x00 => return Ok(None),
                        0xE5 => {
                            long_name = LongName::default();
                            continue;
                        }
                        _ => {}
                    }
                    let attributes = entry[11];
                    if attributes & ATTR_LONG_NAME_MASK == ATTR_LONG_NAME {
                        long_name.push(entry);
                        continue;
                    }
                    let long = std::mem::take(&mut long_name).finish(&entry[..11]);
                    if attributes & ATTR_VOLUME_ID != 0 {
                        continue;
                    }
                    if short_name(entry).is_some_and(|short| short.eq_ignore_ascii_case(name))
                        || long.is_some_and(|long| long.eq_ignore_ascii_case(name))
                    {
                        let high = u16::from_le_bytes(field(entry, 20));
                        let low = u16::from_le_bytes(field(entry, 26));
                        return Ok(Some(DirEntry {
                            cluster: u32::from(high) << 16 | u32::from(low),
                            size: u32::from_le_bytes(field(entry, 28)),
                            is_dir: attributes & ATTR_DIRECTORY != 0,
                        }));
                    }
                }
            }
            match self.next_cluster(disk, cluster)? {
                Some(next) => cluster = next,
                None => return Ok(None),
            }
        }
        Err(EspError::BadClusterChain)
    }

    /// Follow a `/`- or `\`-separated path from the root directory.
    pub(super) fn open(&self, disk: &dyn BlockBackend, path: &str) -> Result<FatNode, EspError> {
        let not_found = || EspError::FileNotFound(path.to_string());
        if path.encode_utf16().count() >= MAX_PATH {
            return Err(not_found());
        }
        let mut node = FatNode::Root;
        let mut directory = self.root_cluster;
        for name in path
            .split(['/', '\\'])
            .filter(|name| !matches!(*name, "" | "."))
        {
            if matches!(node, FatNode::File(_)) {
                return Err(not_found());
            }
            let entry = self
                .find_entry(disk, directory, name)?
                .ok_or_else(not_found)?;
            if !entry.is_dir {
                node = FatNode::File(self.file(&entry)?);
            } else if entry.cluster == 0 || entry.cluster == self.root_cluster {
                // `..` of a first-level directory stores 0 for the root.
                directory = self.root_cluster;
                node = FatNode::Root;
            } else {
                directory = entry.cluster;
                node = FatNode::Directory;
            }
        }
        Ok(node)
    }

    fn file(&self, entry: &DirEntry) -> Result<FatFile, EspError> {
        let clusters = entry.size.div_ceil(self.cluster_bytes());
        if clusters > self.cluster_count || (clusters > 0 && !self.has_cluster(entry.cluster)) {
            return Err(EspError::BadClusterChain);
        }
        Ok(FatFile {
            first_cluster: entry.cluster,
            size: entry.size,
            position: 0,
            reached: (0, entry.cluster),
        })
    }

    /// Fill `buf` from the file position and advance it. The caller keeps the
    /// read inside the file.
    pub(super) fn read(
        &self,
        disk: &dyn BlockBackend,
        file: &mut FatFile,
        buf: &mut [u8],
    ) -> Result<(), EspError> {
        let cluster_bytes = u64::from(self.cluster_bytes());
        let mut sector = [0u8; SECTOR_SIZE];
        let mut done = 0;
        while done < buf.len() {
            let index = (file.position / cluster_bytes) as u32;
            if index < file.reached.0 {
                file.reached = (0, file.first_cluster);
            }
            while file.reached.0 < index {
                let next = self
                    .next_cluster(disk, file.reached.1)?
                    .ok_or(EspError::BadClusterChain)?;
                file.reached = (file.reached.0 + 1, next);
            }
            let sector_index = file.position % cluster_bytes / SECTOR_SIZE as u64;
            let lba = self.cluster_lba(file.reached.1)? + sector_index;
            disk.read_sectors(lba, &mut sector).map_err(EspError::Io)?;
            let from = file.position as usize % SECTOR_SIZE;
            let len = (SECTOR_SIZE - from).min(buf.len() - done);
            buf[done..done + len].copy_from_slice(&sector[from..from + len]);
            done += len;
            file.position += len as u64;
        }
        Ok(())
    }

    /// Read the file at a `/`- or `\`-separated path from the root directory.
    /// `max_bytes` bounds what a disk image can make the caller allocate.
    pub fn read_path(
        &self,
        disk: &dyn BlockBackend,
        path: &str,
        max_bytes: u64,
    ) -> Result<Vec<u8>, EspError> {
        let FatNode::File(mut file) = self.open(disk, path)? else {
            return Err(EspError::FileNotFound(path.to_string()));
        };
        if file.size() > max_bytes {
            return Err(EspError::ImageTooLarge(file.size));
        }
        let mut data = vec![0u8; file.size as usize];
        self.read(disk, &mut file, &mut data)?;
        Ok(data)
    }
}

/// The 8.3 name of a directory entry. `None` for one with OEM characters.
fn short_name(entry: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(&entry[..8]).ok()?.trim_end();
    let extension = std::str::from_utf8(&entry[8..11]).ok()?.trim_end();
    Some(if extension.is_empty() {
        name.to_string()
    } else {
        format!("{name}.{extension}")
    })
}

/// Checksum of an 8.3 name that ties long-name entries to it.
pub(super) fn short_name_checksum(name: &[u8]) -> u8 {
    name.iter()
        .fold(0u8, |sum, &byte| sum.rotate_right(1).wrapping_add(byte))
}

/// Long name collected from the entries that precede its short entry, last
/// fragment first.
#[derive(Default)]
struct LongName {
    units: Vec<u16>,
    /// Number of the fragment that must come next, counting down; 0 when all
    /// are there.
    missing: usize,
    checksum: u8,
}

impl LongName {
    const LAST_ENTRY: u8 = 0x40;
    const UNITS_PER_ENTRY: usize = 13;
    const MAX_ENTRIES: usize = 20;

    fn push(&mut self, entry: &[u8]) {
        let number = usize::from(entry[0] & !Self::LAST_ENTRY);
        let checksum = entry[13];
        if entry[0] & Self::LAST_ENTRY != 0 && number <= Self::MAX_ENTRIES {
            *self = Self {
                units: vec![0; number * Self::UNITS_PER_ENTRY],
                missing: number,
                checksum,
            };
        }
        if number == 0 || number != self.missing || checksum != self.checksum {
            *self = Self::default();
            return;
        }
        let units = [1..11, 14..26, 28..32]
            .into_iter()
            .flat_map(|range| entry[range].chunks_exact(2))
            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]));
        let start = (number - 1) * Self::UNITS_PER_ENTRY;
        for (slot, unit) in self.units[start..].iter_mut().zip(units) {
            *slot = unit;
        }
        self.missing = number - 1;
    }

    /// The name, if all its fragments came right before the entry `short`.
    fn finish(self, short: &[u8]) -> Option<String> {
        if self.units.is_empty() || self.missing != 0 || self.checksum != short_name_checksum(short)
        {
            return None;
        }
        let len = self.units.iter().position(|&unit| unit == 0);
        String::from_utf16(&self.units[..len.unwrap_or(self.units.len())]).ok()
    }
}

/// Read the first boot loader present on `vol`. Only a missing file falls
/// through to the next candidate; a damaged one is an error.
fn read_boot_image(
    disk: &dyn BlockBackend,
    vol: &Fat32Volume,
    ram_bytes: u64,
) -> Result<(String, Vec<u8>), EspError> {
    for path in [
        r"\EFI\MICROSOFT\BOOT\BOOTMGFW.EFI",
        r"\EFI\BOOT\BOOTX64.EFI",
    ] {
        match vol.read_path(disk, path, ram_bytes) {
            Ok(bytes) => return Ok((path.to_string(), bytes)),
            Err(EspError::FileNotFound(_)) => {}
            Err(error) => return Err(error),
        }
    }
    Err(EspError::FileNotFound(
        "BOOTMGFW.EFI / BOOTX64.EFI".to_string(),
    ))
}

/// Discover the GPT ESP, read the first available EFI boot binary
/// (`\EFI\MICROSOFT\BOOT\BOOTMGFW.EFI` or `\EFI\BOOT\BOOTX64.EFI`), and load
/// its PE32+ image into `bus` at `load_base`.
pub fn load_efi_boot_image(
    disk: &dyn BlockBackend,
    bus: &mut SystemBus,
    load_base: u64,
) -> Result<(String, LoadedPeImage), EspError> {
    let vol = Fat32Volume::mount(disk, find_esp(disk)?.first_lba)?;
    let ram_bytes = bus.ram_ranges().map(|(start, end)| end - start).sum();
    let (path, bytes) = read_boot_image(disk, &vol, ram_bytes)?;
    Ok((path, load_pe32_plus_image(bus, &bytes, load_base)?))
}

/// Load the boot application `image` at `load_base` and install its
/// `LoadedImage` protocol at the start of the page `proto_base`. Both ranges
/// leave the memory the firmware hands out, and both must be RAM nobody uses.
pub(super) fn load_boot_application(
    bus: &mut SystemBus,
    firmware: &mut UefiFirmware,
    image: &[u8],
    load_base: u64,
    proto_base: u64,
    system_table: u64,
) -> Result<LoadedPeImage, EspError> {
    let image_size = u64::from(Pe32PlusEntry::parse(image)?.size_of_image);
    for (what, start, len, mem_type) in [
        (
            "the boot image",
            load_base,
            image_size,
            memory_type::LOADER_CODE,
        ),
        (
            "the boot protocols",
            proto_base,
            EFI_PAGE_SIZE,
            memory_type::BOOT_SERVICES_DATA,
        ),
    ] {
        if !firmware.memory.claim(start, len, mem_type) {
            return Err(EspError::MemoryInUse { what, start, len });
        }
    }
    let loaded = load_pe32_plus_image(bus, image, load_base)?;
    install_loaded_image_protocol(
        firmware,
        bus,
        proto_base,
        system_table,
        loaded.image_base,
        image_size,
    )?;
    Ok(loaded)
}

/// Complete disk-boot plan returned by [`prepare_uefi_disk_boot`].
pub struct EfiDiskBootPlan {
    pub boot_path: String,
    pub image: LoadedPeImage,
    pub uefi_env: UefiInstalledEnv,
    pub firmware: UefiFirmware,
}

/// Prepare a boot from `disk`: load `BOOTMGFW.EFI` or `BOOTX64.EFI` at
/// `load_base` and install the `LoadedImage`, `SimpleFileSystem` and `BlockIo`
/// protocols in the page at `proto_base`. Both ranges leave the memory the
/// firmware hands out, and both must be RAM nobody uses.
///
/// The caller sets up the CPU: long mode with identity-mapped page tables, a
/// stack, `RCX` = [`EFI_HANDLE`](crate::system::boot::EFI_HANDLE), `RDX` =
/// `uefi_env.system_table`, `RIP` = `image.entry_point`. RAM below 640 KiB
/// (outside `proto_base`) is never allocated to the guest and is the place for
/// the page tables and the stack.
pub fn prepare_uefi_disk_boot(
    disk: Box<dyn BlockBackend>,
    bus: &mut SystemBus,
    uefi_env: UefiInstalledEnv,
    mut firmware: UefiFirmware,
    load_base: u64,
    proto_base: u64,
) -> Result<EfiDiskBootPlan, EspError> {
    let vol = Fat32Volume::mount(disk.as_ref(), find_esp(disk.as_ref())?.first_lba)?;
    let (boot_path, bytes) = read_boot_image(disk.as_ref(), &vol, firmware.memory.ram_bytes())?;
    let image = load_boot_application(
        bus,
        &mut firmware,
        &bytes,
        load_base,
        proto_base,
        uefi_env.system_table,
    )?;
    install_simple_fs_protocol(
        &mut firmware,
        bus,
        proto_base + 0x100,
        proto_base + 0x140,
        disk,
        vol,
    )?;
    install_block_io_protocol(&mut firmware, bus, proto_base + 0x200, proto_base + 0x240)?;

    Ok(EfiDiskBootPlan {
        boot_path,
        image,
        uefi_env,
        firmware,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::system::boot::test_images::{
        ESP_LBA, Mutator, build_disk, build_pe, cluster_offset, dir_entry, emulator,
        long_name_entry, set_fat, small_pe, utf16z,
    };
    use crate::system::boot::{EFI_HANDLE, EFI_SIMPLE_FILE_SYSTEM_GUID};
    use crate::system::devices::MemoryDisk;
    use crate::system::machine::PcMachine;
    use crate::system::runner::SystemRunner;

    const BOOTX64: &str = r"\EFI\BOOT\BOOTX64.EFI";

    /// Counts the bytes read from a disk image.
    struct CountingDisk {
        disk: MemoryDisk,
        read: AtomicU64,
    }

    impl CountingDisk {
        fn new(bytes: Vec<u8>) -> Self {
            Self {
                disk: MemoryDisk::from_bytes(bytes),
                read: AtomicU64::new(0),
            }
        }

        fn volume(&self) -> Fat32Volume {
            Fat32Volume::mount(self, ESP_LBA as u64).unwrap()
        }
    }

    impl BlockBackend for CountingDisk {
        fn sector_count(&self) -> u64 {
            self.disk.sector_count()
        }
        fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
            self.read.fetch_add(buf.len() as u64, Ordering::Relaxed);
            self.disk.read_sectors(lba, buf)
        }
        fn write_sectors(&mut self, lba: u64, data: &[u8]) -> Result<(), &'static str> {
            self.disk.write_sectors(lba, data)
        }
    }

    fn put(disk: &mut [u8], at: usize, bytes: &[u8]) {
        disk[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn read_all(disk: &CountingDisk, path: &str) -> Result<Vec<u8>, EspError> {
        disk.volume().read_path(disk, path, u64::MAX)
    }

    fn load(disk: Vec<u8>) -> Result<(String, LoadedPeImage), EspError> {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x20_0000).unwrap();
        load_efi_boot_image(&MemoryDisk::from_bytes(disk), &mut bus, 0x10_0000)
    }

    /// Add `\EFI\MICROSOFT` (a long name) with `BOOT\BOOTMGFW.EFI` in it.
    #[test]
    fn the_bootmgfw_path_is_tried_first_and_found_by_its_long_name() {
        let pe = small_pe();
        let mut disk = build_disk(&pe, 1);
        let short = b"MICROS~1   ";
        let efi = cluster_offset(&disk, 3) + 3 * 32;
        put(&mut disk, efi, &long_name_entry("Microsoft", short));
        put(&mut disk, efi + 32, &dir_entry(short, 0x10, 5, 0));
        let microsoft = cluster_offset(&disk, 5);
        put(&mut disk, microsoft, &dir_entry(b"BOOT       ", 0x10, 4, 0));
        let boot = cluster_offset(&disk, 4) + 3 * 32;
        put(
            &mut disk,
            boot,
            &dir_entry(b"BOOTMGFWEFI", 0x20, 6, pe.len() as u32),
        );
        let (path, image) = load(disk).unwrap();
        assert_eq!(path, r"\EFI\MICROSOFT\BOOT\BOOTMGFW.EFI");
        assert_eq!(image.entry_point, 0x10_1000);
    }

    #[test]
    fn long_name_ends_at_its_nul_and_belongs_to_the_entry_it_names() {
        let short = b"NO_MATCH   ";
        let mut entry = long_name_entry("bcd", short);
        entry[14..16].copy_from_slice(&u16::from(b'X').to_le_bytes()); // after the NUL
        let mut disk = build_disk(b"HELLO", 1);
        let root = cluster_offset(&disk, 2) + 32;
        put(&mut disk, root, &entry);
        put(&mut disk, root + 32, &dir_entry(short, 0x20, 6, 5));
        let image = CountingDisk::new(disk.clone());
        assert_eq!(read_all(&image, "BCD").unwrap(), b"HELLO");
        assert!(read_all(&image, "bcdX").is_err());

        // The checksum of another short name: an orphan left by a tool that
        // does not know long names.
        disk[root + 13] ^= 1;
        let image = CountingDisk::new(disk);
        assert!(read_all(&image, "bcd").is_err());
        assert_eq!(read_all(&image, "no_match").unwrap(), b"HELLO");
    }

    /// `SizeOfPartitionEntry` 0xFFFF_FF80 with 4096 entries asked for a 16 TiB
    /// table and aborted the process.
    #[test]
    fn gpt_geometry_is_checked_before_the_table_is_allocated() {
        let header = SECTOR_SIZE;
        for (at, value) in [
            (header + 84, 0xFFFF_FF80u32), // SizeOfPartitionEntry
            (header + 84, 0x8000_0000),
            (header + 84, 192),
            (header + 84, 64),
            (header + 80, u32::MAX), // NumberOfPartitionEntries
            (header + 80, 4096),     // past the end of this disk
            (header + 72, u32::MAX), // PartitionEntryLBA
            (header + 76, u32::MAX),
        ] {
            let mut disk = build_disk(&small_pe(), 1);
            put(&mut disk, header + 80, &128u32.to_le_bytes());
            disk.resize(disk.len().max(64 * SECTOR_SIZE), 0);
            assert!(parse_gpt(&MemoryDisk::from_bytes(disk.clone())).is_ok());
            put(&mut disk, at, &value.to_le_bytes());
            assert!(
                matches!(
                    parse_gpt(&MemoryDisk::from_bytes(disk)),
                    Err(EspError::BadGpt(_))
                ),
                "0x{value:X} at header offset {}",
                at - header
            );
        }
    }

    /// `..` of a first-level directory stores cluster 0, which became
    /// `0 - 2` and a panic.
    #[test]
    fn dotdot_leads_back_to_the_root() {
        let pe = small_pe();
        let image = CountingDisk::new(build_disk(&pe, 1));
        for path in [
            r"\EFI\..\EFI\BOOT\BOOTX64.EFI",
            r"\EFI\BOOT\..\BOOT\.\BOOTX64.EFI",
        ] {
            assert_eq!(read_all(&image, path).unwrap(), pe);
        }
        assert!(matches!(
            image.volume().open(&image, r"\EFI\.."),
            Ok(FatNode::Root)
        ));
        assert!(matches!(
            image.volume().open(&image, r"\EFI"),
            Ok(FatNode::Directory)
        ));
        assert!(read_all(&image, r"\EFI\BOOT\BOOTX64.EFI\X").is_err());
        // 259 units and the NUL are the longest FAT path.
        let long = |round_trips| r"\EFI\..".repeat(round_trips) + r"\EFI\BOOT\BOOTX64.EFI";
        assert_eq!(read_all(&image, &long(34)).unwrap(), pe);
        assert!(read_all(&image, &long(35)).is_err());
    }

    #[test]
    fn clusters_that_do_not_exist_are_a_corrupt_chain() {
        for first in [0, 1, 9999, 0x0FFF_FFF7] {
            let mut disk = build_disk(&small_pe(), 1);
            let entry = cluster_offset(&disk, 4) + 2 * 32;
            put(
                &mut disk,
                entry,
                &dir_entry(b"BOOTX64 EFI", 0x20, first, 600),
            );
            let image = CountingDisk::new(disk);
            assert_eq!(read_all(&image, BOOTX64), Err(EspError::BadClusterChain));
        }
        for next in [0, 1, 9999, 0x0FFF_FFF7] {
            let mut disk = build_disk(&small_pe(), 1);
            set_fat(&mut disk, 6, next);
            let image = CountingDisk::new(disk);
            assert_eq!(read_all(&image, BOOTX64), Err(EspError::BadClusterChain));
        }
    }

    /// With mirroring off, one FAT is kept up to date and the others are stale.
    /// The first was read whatever `BPB_ExtFlags` said, and a file came back
    /// with its clusters in an order it once had.
    #[test]
    fn the_active_fat_is_the_one_that_is_read() {
        let file: Vec<u8> = (1..=3u8).flat_map(|n| [n; SECTOR_SIZE]).collect();
        let mut disk = build_disk(&file, 1);
        let fat = (ESP_LBA + 1) * SECTOR_SIZE;
        let fat_bytes = cluster_offset(&disk, 2) - fat;
        // A second FAT behind the first, which then goes on to say 6, 8, 7.
        let second = disk[fat..fat + fat_bytes].to_vec();
        disk.splice(fat + fat_bytes..fat + fat_bytes, second);
        for (cluster, next) in [(6, 8), (8, 7), (7, 0x0FFF_FFFF)] {
            set_fat(&mut disk, cluster, next);
        }
        let bpb = ESP_LBA * SECTOR_SIZE;
        disk[bpb + 16] = 2;
        let read = |ext_flags: u16| {
            let mut disk = disk.clone();
            put(&mut disk, bpb + 40, &ext_flags.to_le_bytes());
            let disk = MemoryDisk::from_bytes(disk);
            let volume = Fat32Volume::mount(&disk, ESP_LBA as u64)?;
            volume.read_path(&disk, BOOTX64, u64::MAX)
        };
        let stale: Vec<u8> = [1, 3, 2]
            .into_iter()
            .flat_map(|n| [n; SECTOR_SIZE])
            .collect();
        assert_eq!(read(0x0081), Ok(file));
        // The FAT number means nothing while the FATs are mirrored.
        for ext_flags in [0x0000, 0x0001, 0x0080] {
            assert_eq!(read(ext_flags), Ok(stale.clone()), "0x{ext_flags:04X}");
        }
        for ext_flags in [0x0082, 0x008F] {
            assert!(matches!(read(ext_flags), Err(EspError::BadFat32(_))));
        }
    }

    /// A root directory that is its own next cluster was read 65,536 times
    /// into memory, up to 8.5 GB.
    #[test]
    fn looped_directory_chain_is_bounded_by_the_volume() {
        let mut disk = build_disk(&small_pe(), 8);
        let root = cluster_offset(&disk, 2);
        for entry in disk[root..root + 8 * SECTOR_SIZE].chunks_exact_mut(32) {
            entry.copy_from_slice(&dir_entry(b"FILLER     ", 0x20, 0, 0));
        }
        set_fat(&mut disk, 2, 2);
        let size = disk.len() as u64;
        let image = CountingDisk::new(disk);
        assert_eq!(read_all(&image, "EFI"), Err(EspError::BadClusterChain));
        let read = image.read.load(Ordering::Relaxed);
        assert!(read < 2 * size, "read {read} bytes of a {size}-byte disk");
    }

    /// 67,584 clusters: the fixed limit of 65,536 refused every file over
    /// 32 MiB on a volume with 512-byte clusters.
    #[test]
    fn file_of_33_mib_in_512_byte_clusters_reads() {
        let mut file = vec![0u8; 33 << 20];
        for (i, sector) in file.chunks_exact_mut(SECTOR_SIZE).enumerate() {
            sector.fill(i as u8);
        }
        let image = CountingDisk::new(build_disk(&file, 1));
        assert!(read_all(&image, BOOTX64).unwrap() == file);
        assert_eq!(
            image.volume().read_path(&image, BOOTX64, 32 << 20),
            Err(EspError::ImageTooLarge(33 << 20))
        );
    }

    #[test]
    fn damaged_boot_loader_is_an_error() {
        // The size says three clusters more than the chain has.
        let mut disk = build_disk(&small_pe(), 1);
        set_fat(&mut disk, 6, 0x0FFF_FFFF);
        assert_eq!(load(disk), Err(EspError::BadClusterChain));

        let mut fat16 = build_disk(&small_pe(), 1);
        put(&mut fat16, ESP_LBA * SECTOR_SIZE + 22, &[8, 0]);
        assert!(matches!(load(fat16), Err(EspError::BadFat32(_))));
        assert!(matches!(
            load(build_disk(b"not a PE image", 1)),
            Err(EspError::Pe(_))
        ));
    }

    /// Mutated headers, FAT and directories: an error or a result, within a
    /// disk-sized amount of reading, and no panic.
    #[test]
    fn mutated_disks_neither_panic_nor_read_without_bound() {
        let base = build_disk(&small_pe(), 1);
        let bpb = ESP_LBA * SECTOR_SIZE;
        let cluster = |n| cluster_offset(&base, n);
        let targets = [
            (SECTOR_SIZE + 72, 16),
            (2 * SECTOR_SIZE, 128),
            (bpb + 11, 37),
            (bpb + SECTOR_SIZE, 64),
            (cluster(2), 96),
            (cluster(3), 96),
            (cluster(4), 96),
            (cluster(6), 0x240),
        ];
        let mut mutator = Mutator::new();
        let mut loaded = 0;
        for _ in 0..5_000 {
            let mut disk = base.clone();
            mutator.mutate(&mut disk, &targets);
            let size = disk.len() as u64;
            let image = CountingDisk::new(disk);
            let mut bus = SystemBus::new();
            bus.map_ram(0, 0x20_0000).unwrap();
            loaded += u32::from(load_efi_boot_image(&image, &mut bus, 0x10_0000).is_ok());
            // Two candidate paths of up to four components.
            let read = image.read.load(Ordering::Relaxed);
            assert!(read < 20 * size, "read {read} bytes of a {size}-byte disk");
        }
        assert!(loaded > 100, "only {loaded} mutated disks still boot");
    }

    /// Any EFI loader over 1 MiB reached into the heap at 2 MiB, and the first
    /// allocation of the firmware overwrote it.
    #[test]
    fn firmware_memory_never_overlaps_the_loaded_image() {
        let pe = build_pe(
            &[
                (0x1000, 0x40, vec![0x90; 0x40]),
                (0x10_0000, 0x200, vec![0xCC; 0x200]),
            ],
            0x18_0000,
            0x1000,
        );
        let boot = |load_base| {
            let (mut machine, _ids, env, fw) = PcMachine::standard_modern(16 << 20, 64).unwrap();
            let plan = prepare_uefi_disk_boot(
                Box::new(MemoryDisk::from_bytes(build_disk(&pe, 1))),
                &mut machine.bus,
                env,
                fw,
                load_base,
                0xE2000,
            );
            (machine, plan)
        };
        let (mut machine, plan) = boot(0x10_0000);
        let mut fw = plan.unwrap().firmware;
        let image = 0x10_0000..0x28_0000u64;
        let handle = fw.file_open(0xE2140, BOOTX64, 1).unwrap();
        let pool = fw.allocate_pool(memory_type::LOADER_DATA, 1).unwrap();
        for addr in [handle, pool] {
            assert!(addr >= image.end, "0x{addr:X} is inside the image");
            machine.bus.write_phys_u64(addr, 0);
        }
        assert_eq!(machine.bus.read_phys_u8(0x20_0000), 0xCC);
        let descriptor = fw
            .memory
            .descriptors()
            .into_iter()
            .find(|d| d.physical_start == image.start)
            .unwrap();
        assert_eq!(descriptor.mem_type, memory_type::LOADER_CODE);
        assert_eq!(
            descriptor.number_of_pages * EFI_PAGE_SIZE,
            image.end - image.start
        );

        // Over the firmware's own tables, and outside RAM.
        for load_base in [0xE0000, 15 << 20] {
            assert!(matches!(
                boot(load_base).1.map(|_| ()),
                Err(EspError::MemoryInUse { .. })
            ));
        }
    }

    #[test]
    fn a_hand_written_uefi_program_runs_from_a_gpt_disk() {
        // ConOut->OutputString(L"DISK OK\n")
        // BS->HandleProtocol(ImageHandle, &EFI_SIMPLE_FILE_SYSTEM_GUID, &sfs)
        // sfs->OpenVolume(sfs, &root)
        // out dx=0x604, ax=0x2000; hlt
        #[rustfmt::skip]
        let code: &[u8] = &[
            0x48, 0x83, 0xEC, 0x28,                   // sub rsp, 0x28
            0x48, 0x89, 0xD3,                         // mov rbx, rdx (SystemTable)
            0x48, 0x89, 0xCF,                         // mov rdi, rcx (ImageHandle)
            0x48, 0x8B, 0x4B, 0x40,                   // mov rcx, [rbx+0x40] (ConOut)
            0xBA, 0x00, 0x00, 0x13, 0x00,             // mov edx, 0x13_0000
            0xFF, 0x51, 0x08,                         // call [rcx+0x08] (OutputString)
            0x48, 0x8B, 0x43, 0x60,                   // mov rax, [rbx+0x60] (BootServices)
            0x48, 0x89, 0xF9,                         // mov rcx, rdi
            0xBA, 0x00, 0x01, 0x13, 0x00,             // mov edx, 0x13_0100 (SFS GUID)
            0xBE, 0x00, 0x02, 0x13, 0x00,             // mov esi, 0x13_0200 (&sfs)
            0x49, 0x89, 0xF0,                         // mov r8, rsi
            0xFF, 0x90, 0x98, 0x00, 0x00, 0x00,       // call [rax+0x98] (HandleProtocol)
            0x48, 0x8B, 0x0E,                         // mov rcx, [rsi] (sfs)
            0xBA, 0x08, 0x02, 0x13, 0x00,             // mov edx, 0x13_0208 (&root)
            0xFF, 0x51, 0x08,                         // call [rcx+0x08] (OpenVolume)
            0x66, 0xBA, 0x04, 0x06,                   // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,                   // mov ax, 0x2000
            0x66, 0xEF,                               // out dx, ax
            0xF4,                                     // hlt
        ];
        let pe = build_pe(
            &[(0x1000, code.len() as u32, code.to_vec())],
            0x3000,
            0x1000,
        );

        let (mut machine, _ids, env, fw) = PcMachine::standard_modern(0x80_0000, 128).unwrap();
        machine.cpu.cr0 &= !crate::system::x86::cr0::PG;
        let plan = prepare_uefi_disk_boot(
            Box::new(MemoryDisk::from_bytes(build_disk(&pe, 1))),
            &mut machine.bus,
            env,
            fw,
            0x10_0000,
            0xE2000,
        )
        .unwrap();
        assert_eq!(plan.boot_path, BOOTX64);
        machine
            .bus
            .load_phys_bytes(0x13_0000, &utf16z("DISK OK\n"))
            .unwrap();
        machine
            .bus
            .load_phys_bytes(0x13_0100, &EFI_SIMPLE_FILE_SYSTEM_GUID)
            .unwrap();

        let machine = Arc::new(Mutex::new(machine));
        let fw = Arc::new(Mutex::new(plan.firmware));
        let mut emu = emulator(&machine, plan.image.entry_point);
        emu.write_register_u64("RSP", 0x9_0000 - 8).unwrap();
        emu.write_register_u64("RCX", EFI_HANDLE).unwrap();
        emu.write_register_u64("RDX", plan.uefi_env.system_table)
            .unwrap();
        let stats = SystemRunner::new(Arc::clone(&machine))
            .with_uefi(Arc::clone(&fw))
            .run(&mut emu, 128)
            .unwrap();

        assert!(stats.powered_off, "{stats:?}");
        assert_eq!(stats.uefi_calls, 3);
        assert_eq!(fw.lock().unwrap().console_output(), "DISK OK\n");
        let mut machine = machine.lock().unwrap();
        assert_eq!(machine.bus.read_phys_u64(0x13_0200), 0xE2100);
        assert_eq!(machine.bus.read_phys_u64(0x13_0208), 0xE2140);
    }
}
