//! Cleanroom Multiboot1 header parser and loader (`magic = 0x1BADB002`).

use crate::system::bus::{BusError, SystemBus};

pub const MULTIBOOT1_HEADER_MAGIC: u32 = 0x1BAD_B002;
pub const MULTIBOOT1_BOOTLOADER_MAGIC: u32 = 0x2BAD_B002;
pub const MULTIBOOT_INFO_ADDR: u64 = 0x0000_9000;
pub const MULTIBOOT_MMAP_ADDR: u64 = 0x0000_9100;
pub const MULTIBOOT_CMDLINE_ADDR: u64 = 0x0000_9400;

const FLAG_AOUT_KLUDGE: u32 = 1 << 16;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MultibootError {
    #[error("no valid Multiboot1 header found in first 8 KiB")]
    HeaderNotFound,
    #[error("Multiboot1 image missing a.out load address fields (flag bit 16)")]
    MissingLoadAddresses,
    #[error("invalid Multiboot1 load address range")]
    InvalidRange,
    #[error("bus error loading Multiboot1 image: {0}")]
    Bus(#[from] BusError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultibootHeader {
    pub offset: usize,
    pub flags: u32,
    pub header_addr: u32,
    pub load_addr: u32,
    pub load_end_addr: u32,
    pub bss_end_addr: u32,
    pub entry_addr: u32,
}

impl MultibootHeader {
    /// Scan the first 8192 bytes (4-byte aligned) for a valid Multiboot1 header.
    pub fn find(image: &[u8]) -> Result<Self, MultibootError> {
        let limit = image.len().min(8192);
        let mut off = 0usize;
        while off + 12 <= limit {
            let magic =
                u32::from_le_bytes([image[off], image[off + 1], image[off + 2], image[off + 3]]);
            if magic == MULTIBOOT1_HEADER_MAGIC {
                let flags = u32::from_le_bytes([
                    image[off + 4],
                    image[off + 5],
                    image[off + 6],
                    image[off + 7],
                ]);
                let checksum = u32::from_le_bytes([
                    image[off + 8],
                    image[off + 9],
                    image[off + 10],
                    image[off + 11],
                ]);
                if magic.wrapping_add(flags).wrapping_add(checksum) == 0 {
                    let read_u32 = |rel: usize| -> u32 {
                        let p = off + rel;
                        if p + 4 <= image.len() {
                            u32::from_le_bytes([image[p], image[p + 1], image[p + 2], image[p + 3]])
                        } else {
                            0
                        }
                    };
                    return Ok(Self {
                        offset: off,
                        flags,
                        header_addr: read_u32(12),
                        load_addr: read_u32(16),
                        load_end_addr: read_u32(20),
                        bss_end_addr: read_u32(24),
                        entry_addr: read_u32(28),
                    });
                }
            }
            off += 4;
        }
        Err(MultibootError::HeaderNotFound)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultibootPlan {
    pub header: MultibootHeader,
    pub entry_eip: u32,
    pub magic_eax: u32,
    pub info_ebx: u32,
}

/// Load a Multiboot1 image carrying a.out kludge addresses into `bus`.
pub fn load_multiboot1(
    bus: &mut SystemBus,
    image: &[u8],
    cmdline: &str,
    ram_bytes: u64,
) -> Result<MultibootPlan, MultibootError> {
    let header = MultibootHeader::find(image)?;
    if (header.flags & FLAG_AOUT_KLUDGE) == 0 {
        return Err(MultibootError::MissingLoadAddresses);
    }
    if header.load_addr > header.header_addr {
        return Err(MultibootError::InvalidRange);
    }
    let file_start = header
        .offset
        .checked_sub((header.header_addr - header.load_addr) as usize)
        .ok_or(MultibootError::InvalidRange)?;
    let load_len = if header.load_end_addr == 0 {
        image.len().saturating_sub(file_start)
    } else if header.load_end_addr < header.load_addr {
        return Err(MultibootError::InvalidRange);
    } else {
        (header.load_end_addr - header.load_addr) as usize
    };
    let file_end = file_start
        .checked_add(load_len)
        .filter(|&e| e <= image.len())
        .ok_or(MultibootError::InvalidRange)?;

    bus.load_phys_bytes(u64::from(header.load_addr), &image[file_start..file_end])?;

    // Zero-fill `.bss` range `[bss_start, bss_end_addr)` per Multiboot1 §3.1.3.
    if header.bss_end_addr != 0 {
        let bss_start = u64::from(header.load_addr)
            .checked_add(load_len as u64)
            .ok_or(MultibootError::InvalidRange)?;
        let bss_end = u64::from(header.bss_end_addr);
        if bss_end < bss_start {
            return Err(MultibootError::InvalidRange);
        }
        let mut cur = bss_start;
        let zeros = [0u8; 4096];
        while cur < bss_end {
            let chunk = ((bss_end - cur) as usize).min(zeros.len());
            bus.load_phys_bytes(cur, &zeros[..chunk])?;
            cur += chunk as u64;
        }
    }

    // Write NUL-terminated command line.
    let mut cmd = cmdline.as_bytes().to_vec();
    cmd.push(0);
    bus.load_phys_bytes(MULTIBOOT_CMDLINE_ADDR, &cmd)?;

    // Write minimal 2-entry Multiboot memory map (low RAM + high RAM).
    let mut mmap = [0u8; 48];
    let write_entry = |buf: &mut [u8], base: u64, len: u64, kind: u32| {
        buf[0..4].copy_from_slice(&20u32.to_le_bytes()); // size excluding this field
        buf[4..12].copy_from_slice(&base.to_le_bytes());
        buf[12..20].copy_from_slice(&len.to_le_bytes());
        buf[20..24].copy_from_slice(&kind.to_le_bytes());
    };
    write_entry(&mut mmap[0..24], 0, 0x9FC00, 1);
    write_entry(
        &mut mmap[24..48],
        0x10_0000,
        ram_bytes.saturating_sub(0x10_0000),
        1,
    );
    bus.load_phys_bytes(MULTIBOOT_MMAP_ADDR, &mmap)?;

    // Populate Multiboot info struct (flags: mem_lower/upper | cmdline | mmap).
    let mem_upper_kb = ram_bytes
        .saturating_sub(0x10_0000)
        .checked_div(1024)
        .unwrap_or(0)
        .min(u64::from(u32::MAX)) as u32;
    let mut mbi = [0u8; 64];
    mbi[0..4].copy_from_slice(&((1u32 << 0) | (1u32 << 2) | (1u32 << 6)).to_le_bytes());
    mbi[4..8].copy_from_slice(&640u32.to_le_bytes()); // mem_lower (KiB)
    mbi[8..12].copy_from_slice(&mem_upper_kb.to_le_bytes());
    mbi[16..20].copy_from_slice(&(MULTIBOOT_CMDLINE_ADDR as u32).to_le_bytes());
    mbi[44..48].copy_from_slice(&(mmap.len() as u32).to_le_bytes());
    mbi[48..52].copy_from_slice(&(MULTIBOOT_MMAP_ADDR as u32).to_le_bytes());
    bus.load_phys_bytes(MULTIBOOT_INFO_ADDR, &mbi)?;

    Ok(MultibootPlan {
        entry_eip: header.entry_addr,
        header,
        magic_eax: MULTIBOOT1_BOOTLOADER_MAGIC,
        info_ebx: MULTIBOOT_INFO_ADDR as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiboot1_loader_validates_checksum_and_populates_mbi() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let mut img = vec![0u8; 128];
        let flags: u32 = FLAG_AOUT_KLUDGE;
        let checksum = 0u32
            .wrapping_sub(MULTIBOOT1_HEADER_MAGIC)
            .wrapping_sub(flags);
        img[0..4].copy_from_slice(&MULTIBOOT1_HEADER_MAGIC.to_le_bytes());
        img[4..8].copy_from_slice(&flags.to_le_bytes());
        img[8..12].copy_from_slice(&checksum.to_le_bytes());
        img[12..16].copy_from_slice(&0x10_0000u32.to_le_bytes()); // header_addr
        img[16..20].copy_from_slice(&0x10_0000u32.to_le_bytes()); // load_addr
        img[20..24].copy_from_slice(&0x10_0080u32.to_le_bytes()); // load_end_addr
        img[24..28].copy_from_slice(&0x10_0200u32.to_le_bytes()); // bss_end_addr
        img[28..32].copy_from_slice(&0x10_0040u32.to_le_bytes()); // entry_addr
        img[0x40] = 0xF4;
        // Dirty `.bss` RAM before loading to prove loader zeroes `[0x10_0080, 0x10_0200)`.
        bus.write_phys_u64(0x10_0100, 0xDEAD_BEEF_CAFE_BABE);

        let plan = load_multiboot1(&mut bus, &img, "quiet", 0x40_0000).unwrap();
        assert_eq!(plan.magic_eax, MULTIBOOT1_BOOTLOADER_MAGIC);
        assert_eq!(plan.entry_eip, 0x10_0040);
        assert_eq!(bus.read_phys_u8(0x10_0040), 0xF4);
        assert_eq!(bus.read_phys_u64(0x10_0100), 0);
        assert_eq!(bus.read_phys_u32(MULTIBOOT_INFO_ADDR + 4), 640);
    }
}
