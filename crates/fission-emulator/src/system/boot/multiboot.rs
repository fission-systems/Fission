//! Cleanroom Multiboot1 header parser and loader (`magic = 0x1BADB002`).
//!
//! Only images that carry their load addresses in the header (flag bit 16) are
//! loaded, not ELF ones. There are no modules and no video mode information;
//! an image that requires anything but page-aligned modules and the memory
//! information (flag bits 0 and 1) is refused, as the specification says.

use std::ops::Range;

use crate::system::bus::{BusError, SystemBus};

pub const MULTIBOOT1_HEADER_MAGIC: u32 = 0x1BAD_B002;
pub const MULTIBOOT1_BOOTLOADER_MAGIC: u32 = 0x2BAD_B002;
pub const MULTIBOOT_INFO_ADDR: u64 = 0x0000_9000;
pub const MULTIBOOT_MMAP_ADDR: u64 = 0x0000_9100;
pub const MULTIBOOT_CMDLINE_ADDR: u64 = 0x0000_9400;

/// End of the room for the command line and its NUL.
const CMDLINE_END: u64 = 0x0001_0000;
/// End of usable low memory; the EBDA, ROMs and firmware tables follow.
const LOW_MEMORY_END: u64 = 0x0009_FC00;
const HIGH_MEMORY: u64 = 0x0010_0000;

const FLAG_AOUT_KLUDGE: u32 = 1 << 16;
/// Requirements (flag bits 0 to 15) this loader does not meet.
const UNSUPPORTED_REQUIREMENTS: u32 = 0xFFFC;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MultibootError {
    #[error("no valid Multiboot1 header found in first 8 KiB")]
    HeaderNotFound,
    #[error("Multiboot1 image requires unsupported features (flags 0x{0:04X})")]
    UnsupportedRequirements(u32),
    #[error("Multiboot1 image missing a.out load address fields (flag bit 16)")]
    MissingLoadAddresses,
    #[error("invalid Multiboot1 load address range")]
    InvalidRange,
    #[error("Multiboot1 image [0x{0:X}, 0x{1:X}) is not in free RAM")]
    DoesNotFit(u64, u64),
    #[error("Multiboot1 command line has a NUL or is too long")]
    CommandLine,
    #[error("bus error loading Multiboot1 image: {0}")]
    Bus(#[from] BusError),
}

/// A header with load addresses.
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
        let word = |at: usize| {
            let bytes = image.get(at..at + 4)?;
            Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        };
        let limit = image.len().min(8192);
        for offset in (0..limit.saturating_sub(11)).step_by(4) {
            if word(offset) != Some(MULTIBOOT1_HEADER_MAGIC) {
                continue;
            }
            let (Some(flags), Some(checksum)) = (word(offset + 4), word(offset + 8)) else {
                break;
            };
            let sum = MULTIBOOT1_HEADER_MAGIC.wrapping_add(flags);
            if sum.wrapping_add(checksum) != 0 {
                continue;
            }
            if flags & UNSUPPORTED_REQUIREMENTS != 0 {
                return Err(MultibootError::UnsupportedRequirements(flags & 0xFFFF));
            }
            if flags & FLAG_AOUT_KLUDGE == 0 {
                return Err(MultibootError::MissingLoadAddresses);
            }
            let address = |field: usize| {
                word(offset + 12 + 4 * field).ok_or(MultibootError::MissingLoadAddresses)
            };
            return Ok(Self {
                offset,
                flags,
                header_addr: address(0)?,
                load_addr: address(1)?,
                load_end_addr: address(2)?,
                bss_end_addr: address(3)?,
                entry_addr: address(4)?,
            });
        }
        Err(MultibootError::HeaderNotFound)
    }

    /// Where the text and data are in an image of `len` bytes.
    fn file_range(&self, len: usize) -> Option<Range<usize>> {
        let before_header = self.header_addr.checked_sub(self.load_addr)?;
        let start = self.offset.checked_sub(before_header as usize)?;
        let end = match self.load_end_addr {
            0 => len,
            end => start.checked_add(end.checked_sub(self.load_addr)? as usize)?,
        };
        (start < end && end <= len).then_some(start..end)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultibootPlan {
    pub header: MultibootHeader,
    pub entry_eip: u32,
    pub magic_eax: u32,
    pub info_ebx: u32,
}

/// Load a Multiboot1 image carrying a.out kludge addresses into `bus`, which
/// has RAM from 0 to `ram_bytes` except for the hole below 1 MiB.
///
/// The caller puts the CPU in 32-bit protected mode with the plan's registers.
/// On an error nothing has been written, unless the bus refused a write.
pub fn load_multiboot1(
    bus: &mut SystemBus,
    image: &[u8],
    cmdline: &str,
    ram_bytes: u64,
) -> Result<MultibootPlan, MultibootError> {
    let header = MultibootHeader::find(image)?;
    let file = header
        .file_range(image.len())
        .ok_or(MultibootError::InvalidRange)?;
    let start = u64::from(header.load_addr);
    let load_end = start + file.len() as u64;
    let end = match u64::from(header.bss_end_addr) {
        0 => load_end,
        bss_end if bss_end < load_end => return Err(MultibootError::InvalidRange),
        bss_end => bss_end,
    };
    if !(start..load_end).contains(&u64::from(header.entry_addr)) {
        return Err(MultibootError::InvalidRange);
    }

    let mut cmd = cmdline.as_bytes().to_vec();
    if cmd.contains(&0) || cmd.len() as u64 >= CMDLINE_END - MULTIBOOT_CMDLINE_ADDR {
        return Err(MultibootError::CommandLine);
    }
    cmd.push(0);
    let info = MULTIBOOT_INFO_ADDR..MULTIBOOT_CMDLINE_ADDR + cmd.len() as u64;

    let low = 0..LOW_MEMORY_END.min(ram_bytes);
    let high = HIGH_MEMORY..ram_bytes;
    let in_ram = [&low, &high]
        .iter()
        .any(|ram| ram.start <= start && end <= ram.end);
    if !in_ram || (start < info.end && info.start < end) {
        return Err(MultibootError::DoesNotFit(start, end));
    }

    bus.load_phys_bytes(start, &image[file])?;
    super::zero(bus, load_end, end - load_end)?;
    bus.load_phys_bytes(MULTIBOOT_CMDLINE_ADDR, &cmd)?;

    // The memory map: low RAM and high RAM.
    let mut mmap = Vec::with_capacity(48);
    for ram in [&low, &high] {
        mmap.extend_from_slice(&20u32.to_le_bytes()); // size excluding this field
        mmap.extend_from_slice(&ram.start.to_le_bytes());
        mmap.extend_from_slice(&ram.end.saturating_sub(ram.start).to_le_bytes());
        mmap.extend_from_slice(&1u32.to_le_bytes());
    }
    bus.load_phys_bytes(MULTIBOOT_MMAP_ADDR, &mmap)?;

    // Populate Multiboot info struct (flags: mem_lower/upper | cmdline | mmap).
    let mem_lower_kb = (low.end / 1024) as u32;
    let mem_upper_kb = u32::try_from(high.end.saturating_sub(high.start) / 1024);
    let mut mbi = [0u8; 64];
    mbi[0..4].copy_from_slice(&((1u32 << 0) | (1u32 << 2) | (1u32 << 6)).to_le_bytes());
    mbi[4..8].copy_from_slice(&mem_lower_kb.to_le_bytes());
    mbi[8..12].copy_from_slice(&mem_upper_kb.unwrap_or(u32::MAX).to_le_bytes());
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
    use crate::system::boot::test_images::Mutator;

    const RAM: u64 = 0x40_0000;

    /// 0x80 bytes with the header first; `addresses` are its fields from
    /// `header_addr` to `entry_addr`.
    fn image(flags: u32, addresses: [u32; 5]) -> Vec<u8> {
        let checksum = 0u32
            .wrapping_sub(MULTIBOOT1_HEADER_MAGIC)
            .wrapping_sub(flags);
        let mut image: Vec<u8> = [MULTIBOOT1_HEADER_MAGIC, flags, checksum]
            .into_iter()
            .chain(addresses)
            .flat_map(u32::to_le_bytes)
            .collect();
        image.resize(0x80, 0);
        image[0x40] = 0xF4;
        image
    }

    fn load(image: &[u8], cmdline: &str) -> (SystemBus, Result<MultibootPlan, MultibootError>) {
        let mut bus = SystemBus::new();
        bus.map_ram(0, RAM).unwrap();
        bus.write_phys_u64(0x10_0800, 0xDEAD_BEEF);
        let plan = load_multiboot1(&mut bus, image, cmdline, RAM);
        (bus, plan)
    }

    const GOOD: [u32; 5] = [0x10_0000, 0x10_0000, 0x10_0080, 0x10_1000, 0x10_0040];

    #[test]
    fn multiboot1_loader_validates_checksum_and_populates_mbi() {
        let good = image(FLAG_AOUT_KLUDGE | 3, GOOD);
        let (mut bus, plan) = load(&good, "quiet");
        let plan = plan.unwrap();
        assert_eq!(plan.magic_eax, MULTIBOOT1_BOOTLOADER_MAGIC);
        assert_eq!(plan.entry_eip, 0x10_0040);
        assert_eq!(bus.read_phys_u8(0x10_0040), 0xF4);
        // `.bss` was left as it was.
        assert_eq!(bus.read_phys_u64(0x10_0800), 0);
        // mem_lower, mem_upper, and the same in the memory map.
        assert_eq!(bus.read_phys_u32(MULTIBOOT_INFO_ADDR + 4), 639);
        assert_eq!(bus.read_phys_u32(MULTIBOOT_INFO_ADDR + 8), 3 * 1024);
        assert_eq!(bus.read_phys_u64(MULTIBOOT_MMAP_ADDR + 12), 639 * 1024);
        assert_eq!(bus.read_phys_u64(MULTIBOOT_MMAP_ADDR + 36), 3 << 20);

        let mut damaged = good;
        damaged[8] ^= 1;
        assert_eq!(
            load(&damaged, "").1.unwrap_err(),
            MultibootError::HeaderNotFound
        );
    }

    #[test]
    fn requirements_that_are_not_met_are_refused() {
        for bit in 2..16 {
            assert_eq!(
                load(&image(FLAG_AOUT_KLUDGE | 1 << bit, GOOD), "").1,
                Err(MultibootError::UnsupportedRequirements(1 << bit))
            );
        }
        assert_eq!(
            load(&image(0, GOOD), "").1,
            Err(MultibootError::MissingLoadAddresses)
        );
        // The address fields would lie past the end of the file.
        assert_eq!(
            load(&image(FLAG_AOUT_KLUDGE, GOOD)[..0x1C], "").1,
            Err(MultibootError::MissingLoadAddresses)
        );
    }

    #[test]
    fn addresses_must_describe_memory_the_image_can_have() {
        let error = |addresses| load(&image(FLAG_AOUT_KLUDGE, addresses), "").1.unwrap_err();
        for addresses in [
            [0x10_0000, 0x10_0004, 0, 0, 0x10_0040], // load_addr after the header
            [0x10_0004, 0x10_0000, 0, 0, 0x10_0040], // starts before the file
            [0x10_0000, 0x10_0000, 0x10_0081, 0, 0x10_0040], // ends after it
            [0x10_0000, 0x10_0000, 0xF_0000, 0, 0x10_0040],
            [0x10_0000, 0x10_0000, 0, 0x10_0010, 0x10_0040], // bss inside the data
            [0x10_0000, 0x10_0000, 0, 0, 0x20_0000],         // entry elsewhere
        ] {
            assert_eq!(error(addresses), MultibootError::InvalidRange);
        }
        for (start, bss_end) in [
            (0x9080, 0),              // over the information for the image
            (0x8000, 0x9001),         // the same with its `.bss`
            (0x9_FC00, 0),            // EBDA
            (0xE_0000, 0),            // firmware tables
            (0x3F_FFC0, 0),           // past the end of RAM
            (0x10_0000, 0x4000_0000), // `.bss` past the end of RAM
        ] {
            let addresses = [start, start, 0, bss_end, start + 0x40];
            assert!(
                matches!(error(addresses), MultibootError::DoesNotFit(..)),
                "0x{start:X}"
            );
        }
        let low = image(FLAG_AOUT_KLUDGE, [0x8000, 0x8000, 0, 0x9000, 0x8040]);
        assert!(load(&low, "").1.is_ok());
        let long = "a".repeat(0x6BFF);
        assert!(load(&low, &long).1.is_ok());
        for cmdline in [format!("{long}a").as_str(), "a\0b"] {
            assert_eq!(load(&low, cmdline).1, Err(MultibootError::CommandLine));
        }
    }

    #[test]
    fn mutated_images_are_errors_or_load() {
        let good = image(FLAG_AOUT_KLUDGE, GOOD);
        let mut mutator = Mutator::new();
        let mut loaded = 0;
        for _ in 0..5_000 {
            let mut image = good.clone();
            mutator.mutate(&mut image, &[(12, 28)]);
            let len = image.len() - mutator.below(4) / 3 * mutator.below(0x80);
            loaded += u32::from(load(&image[..len], "quiet").1.is_ok());
        }
        assert!(loaded > 50, "only {loaded} mutated images still load");
    }
}
