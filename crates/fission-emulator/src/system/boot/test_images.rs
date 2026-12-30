//! Synthetic boot images and the emulator setup shared by the boot tests.

use std::sync::{Arc, Mutex};

use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

use crate::arch::ArchInfo;
use crate::core::Emulator;
use crate::pcode::state::MachineState;
use crate::system::boot::esp::{EFI_SYSTEM_PARTITION_GUID, GPT_SIGNATURE, short_name_checksum};
use crate::system::devices::ata::SECTOR_SIZE;
use crate::system::env::SystemEnv;
use crate::system::machine::PcMachine;

/// File offset of the base relocation directory entry in [`build_pe`] images.
pub(super) const RELOCATION_DIRECTORY: usize = 0x98 + 112 + 5 * 8;

/// First sector of the ESP in [`build_disk`] images.
pub(super) const ESP_LBA: usize = 8;

/// An x86-64 EFI application with ImageBase `0x10_0000`. Sections are
/// `(RVA, virtual size, file data)`; the data starts at file offset 0x400 and
/// each section's is padded to 0x200.
pub(super) fn build_pe(
    sections: &[(u32, u32, Vec<u8>)],
    size_of_image: u32,
    entry: u32,
) -> Vec<u8> {
    const HEADERS: usize = 0x400;
    let mut image = vec![0u8; HEADERS];
    let mut put = |at: usize, bytes: &[u8]| image[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, b"MZ");
    put(0x3C, &0x80u32.to_le_bytes());
    put(0x80, b"PE\0\0");
    put(0x84, &0x8664u16.to_le_bytes());
    put(0x86, &(sections.len() as u16).to_le_bytes());
    put(0x94, &0xF0u16.to_le_bytes()); // SizeOfOptionalHeader
    let optional = 0x98;
    put(optional, &0x020Bu16.to_le_bytes());
    put(optional + 16, &entry.to_le_bytes());
    put(optional + 24, &0x10_0000u64.to_le_bytes());
    put(optional + 56, &size_of_image.to_le_bytes());
    put(optional + 60, &(HEADERS as u32).to_le_bytes());
    put(optional + 68, &10u16.to_le_bytes()); // EFI application
    put(optional + 108, &16u32.to_le_bytes()); // NumberOfRvaAndSizes
    let mut raw = HEADERS;
    for (i, (rva, virtual_size, data)) in sections.iter().enumerate() {
        let header = optional + 0xF0 + i * 40;
        put(header, b".sec");
        put(header + 8, &virtual_size.to_le_bytes());
        put(header + 12, &rva.to_le_bytes());
        put(header + 16, &(data.len() as u32).to_le_bytes());
        put(header + 20, &(raw as u32).to_le_bytes());
        raw += data.len().next_multiple_of(0x200);
    }
    for (_, _, data) in sections {
        image.extend_from_slice(data);
        image.resize(image.len().next_multiple_of(0x200), 0);
    }
    image
}

/// 64 `NOP`s at RVA 0x1000 in an image of 0x3000 bytes.
pub(super) fn small_pe() -> Vec<u8> {
    build_pe(&[(0x1000, 0x40, vec![0x90; 0x40])], 0x3000, 0x1000)
}

pub(super) fn dir_entry(name: &[u8; 11], attributes: u8, cluster: u32, size: u32) -> [u8; 32] {
    let mut entry = [0u8; 32];
    entry[..11].copy_from_slice(name);
    entry[11] = attributes;
    entry[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    entry[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
    entry[28..32].copy_from_slice(&size.to_le_bytes());
    entry
}

/// The one long-name entry of a name of up to 13 characters for `short`.
pub(super) fn long_name_entry(name: &str, short: &[u8; 11]) -> [u8; 32] {
    let mut entry = [0xFFu8; 32];
    entry[0] = 0x41;
    entry[11] = 0x0F;
    entry[12] = 0;
    entry[13] = short_name_checksum(short);
    entry[26..28].fill(0);
    let slots = (1..11)
        .step_by(2)
        .chain((14..26).step_by(2))
        .chain([28, 30]);
    for (at, unit) in slots.zip(name.encode_utf16().chain([0])) {
        entry[at..at + 2].copy_from_slice(&unit.to_le_bytes());
    }
    entry
}

/// Byte offset of FAT32 cluster `cluster` in a [`build_disk`] image.
pub(super) fn cluster_offset(disk: &[u8], cluster: usize) -> usize {
    let bpb = &disk[ESP_LBA * SECTOR_SIZE..];
    let fat_sectors = u32::from_le_bytes(bpb[36..40].try_into().unwrap()) as usize;
    let sectors_per_cluster = usize::from(bpb[13]);
    (ESP_LBA + 1 + fat_sectors + (cluster - 2) * sectors_per_cluster) * SECTOR_SIZE
}

/// Set the FAT entry of `cluster`.
pub(super) fn set_fat(disk: &mut [u8], cluster: usize, next: u32) {
    let at = (ESP_LBA + 1) * SECTOR_SIZE + cluster * 4;
    disk[at..at + 4].copy_from_slice(&next.to_le_bytes());
}

/// A GPT disk whose FAT32 ESP holds `\EFI\BOOT\BOOTX64.EFI` with the contents
/// `file`: root in cluster 2, `EFI` in 3, `BOOT` in 4, an unused cluster 5 and
/// the file from cluster 6 on.
pub(super) fn build_disk(file: &[u8], sectors_per_cluster: usize) -> Vec<u8> {
    let file_clusters = file
        .len()
        .div_ceil(sectors_per_cluster * SECTOR_SIZE)
        .max(1);
    let clusters = 6 + file_clusters + 2;
    let fat_sectors = (clusters * 4).div_ceil(SECTOR_SIZE);
    let total = ESP_LBA + 1 + fat_sectors + clusters * sectors_per_cluster;
    let mut disk = vec![0u8; total * SECTOR_SIZE];
    let mut put = |at: usize, bytes: &[u8]| disk[at..at + bytes.len()].copy_from_slice(bytes);

    // GPT header, then the first of 4 partition entries at LBA 2.
    put(SECTOR_SIZE, &GPT_SIGNATURE.to_le_bytes());
    put(SECTOR_SIZE + 72, &2u64.to_le_bytes());
    put(SECTOR_SIZE + 80, &4u32.to_le_bytes());
    put(SECTOR_SIZE + 84, &128u32.to_le_bytes());
    put(2 * SECTOR_SIZE, &EFI_SYSTEM_PARTITION_GUID);
    put(2 * SECTOR_SIZE + 32, &(ESP_LBA as u64).to_le_bytes());
    put(2 * SECTOR_SIZE + 40, &(total as u64 - 1).to_le_bytes());

    // BPB: 1 reserved sector, 1 FAT, root directory in cluster 2.
    let bpb = ESP_LBA * SECTOR_SIZE;
    put(bpb + 11, &(SECTOR_SIZE as u16).to_le_bytes());
    put(bpb + 13, &[sectors_per_cluster as u8]);
    put(bpb + 14, &1u16.to_le_bytes());
    put(bpb + 16, &[1]);
    put(bpb + 36, &(fat_sectors as u32).to_le_bytes());
    put(bpb + 44, &2u32.to_le_bytes());
    put(bpb + 510, &[0x55, 0xAA]);

    for cluster in 2..6 + file_clusters {
        let last = cluster < 6 || cluster + 1 == 6 + file_clusters;
        let next = if last {
            0x0FFF_FFFF
        } else {
            cluster as u32 + 1
        };
        set_fat(&mut disk, cluster, next);
    }
    let size = file.len() as u32;
    for (cluster, entries) in [
        (2, vec![dir_entry(b"EFI        ", 0x10, 3, 0)]),
        (
            3,
            vec![
                dir_entry(b".          ", 0x10, 3, 0),
                dir_entry(b"..         ", 0x10, 0, 0),
                dir_entry(b"BOOT       ", 0x10, 4, 0),
            ],
        ),
        (
            4,
            vec![
                dir_entry(b".          ", 0x10, 4, 0),
                dir_entry(b"..         ", 0x10, 3, 0),
                dir_entry(b"BOOTX64 EFI", 0x20, 6, size),
            ],
        ),
        (6, vec![]),
    ] {
        let at = cluster_offset(&disk, cluster);
        let bytes = entries.concat();
        disk[at..at + bytes.len()].copy_from_slice(&bytes);
    }
    let at = cluster_offset(&disk, 6);
    disk[at..at + file.len()].copy_from_slice(file);
    disk
}

/// Overwrites fields of an image with values that boundary checks miss, the
/// same ones on every run.
pub(super) struct Mutator(u64);

impl Mutator {
    pub fn new() -> Self {
        Self(0x1234_5678_9ABC_DEF1)
    }

    pub fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 as usize % n
    }

    /// Write one to four values of 1 to 8 bytes into the `(start, length)`
    /// ranges `targets`.
    pub fn mutate(&mut self, image: &mut [u8], targets: &[(usize, usize)]) {
        const VALUES: [u64; 12] = [
            0,
            1,
            2,
            7,
            0x7F,
            0x80,
            0xFF,
            0x1000,
            0x7FFF_FFFF,
            0x8000_0000,
            0xFFFF_FFFF,
            u64::MAX,
        ];
        for _ in 0..=self.below(4) {
            let (start, len) = targets[self.below(targets.len())];
            let at = start + self.below(len);
            let value = VALUES[self.below(VALUES.len())].to_le_bytes();
            let size = (1 << self.below(4)).min(image.len() - at);
            image[at..at + size].copy_from_slice(&value[..size]);
        }
    }
}

/// `text` as NUL-terminated UTF-16LE.
pub(super) fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// An x86-64 emulator that runs what is in the RAM of `machine` from `entry`.
pub(super) fn emulator(machine: &Arc<Mutex<PcMachine>>, entry: u64) -> Emulator {
    let binary = LoadedBinaryBuilder::new("boot".into(), DataBuffer::Heap(vec![0x90]))
        .format("raw")
        .is_64bit(true)
        .image_base(entry)
        .entry_point(entry)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: entry,
            virtual_size: 1,
            file_offset: 0,
            file_size: 1,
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
        Arc::clone(machine),
    )));
    let env = SystemEnv::from_shared(Arc::clone(machine));
    Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap()
}

/// `name`, also with an LLVM version suffix as Linux distributions install it,
/// or `None` when it does not run.
pub(super) fn llvm_tool(name: &str) -> Option<String> {
    std::iter::once(name.to_string())
        .chain((14..=22).rev().map(|version| format!("{name}-{version}")))
        // Windows takes the `.lld` of `ld.lld` for an extension.
        .map(|tool| tool + std::env::consts::EXE_SUFFIX)
        .find(|tool| {
            std::process::Command::new(tool)
                .arg("--version")
                .output()
                .is_ok_and(|output| output.status.success())
        })
}

/// Run `tool` in `dir` with whitespace-separated `args`; it must succeed.
pub(super) fn run_tool(dir: &std::path::Path, tool: &str, args: &str) {
    let output = std::process::Command::new(tool)
        .current_dir(dir)
        .args(args.split_whitespace())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{tool} {args}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
