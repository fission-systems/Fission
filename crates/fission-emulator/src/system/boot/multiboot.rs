//! Cleanroom Multiboot1 header parser and loader (`magic = 0x1BADB002`).
//!
//! An image carries its load addresses in the header (flag bit 16) or is a
//! 32-bit ELF executable, whose `PT_LOAD` segments go to their physical
//! addresses. There are no modules, no symbols and no video mode information;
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
    #[error("Multiboot1 image has no load addresses and is not a 32-bit x86 ELF executable")]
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultibootHeader {
    pub offset: usize,
    pub flags: u32,
    /// Where the image goes, unless its ELF headers say so.
    pub addresses: Option<LoadAddresses>,
}

/// The address fields of a header (flag bit 16).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadAddresses {
    pub header_addr: u32,
    pub load_addr: u32,
    pub load_end_addr: u32,
    pub bss_end_addr: u32,
    pub entry_addr: u32,
}

impl MultibootHeader {
    /// Scan the first 8192 bytes (4-byte aligned) for a valid Multiboot1 header.
    pub fn find(image: &[u8]) -> Result<Self, MultibootError> {
        let word = |at: usize| word_at(image, at);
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
            let address = |field: usize| {
                word(offset + 12 + 4 * field).ok_or(MultibootError::MissingLoadAddresses)
            };
            let addresses = if flags & FLAG_AOUT_KLUDGE == 0 {
                None
            } else {
                Some(LoadAddresses {
                    header_addr: address(0)?,
                    load_addr: address(1)?,
                    load_end_addr: address(2)?,
                    bss_end_addr: address(3)?,
                    entry_addr: address(4)?,
                })
            };
            return Ok(Self {
                offset,
                flags,
                addresses,
            });
        }
        Err(MultibootError::HeaderNotFound)
    }
}

/// A run of memory the image fills.
struct Segment {
    start: u64,
    /// The bytes for the start of it; the rest is zero.
    file: Range<usize>,
    end: u64,
}

impl Segment {
    fn file_end(&self) -> u64 {
        self.start + self.file.len() as u64
    }
}

impl LoadAddresses {
    /// The one segment and the entry point of an image of `len` bytes whose
    /// header is at `offset`.
    fn segments(&self, offset: usize, len: usize) -> Option<(Vec<Segment>, u32)> {
        let before_header = self.header_addr.checked_sub(self.load_addr)?;
        let file_start = offset.checked_sub(before_header as usize)?;
        let file_end = match self.load_end_addr {
            0 => len,
            end => file_start.checked_add(end.checked_sub(self.load_addr)? as usize)?,
        };
        if file_start >= file_end || file_end > len {
            return None;
        }
        let start = u64::from(self.load_addr);
        let loaded_end = start + (file_end - file_start) as u64;
        let end = match u64::from(self.bss_end_addr) {
            0 => loaded_end,
            bss_end if bss_end < loaded_end => return None,
            bss_end => bss_end,
        };
        if !(start..loaded_end).contains(&u64::from(self.entry_addr)) {
            return None;
        }
        let segment = Segment {
            start,
            file: file_start..file_end,
            end,
        };
        Some((vec![segment], self.entry_addr))
    }
}

/// Whether `image` is an ELF executable for 32-bit x86.
fn is_elf32_executable(image: &[u8]) -> bool {
    // ELFCLASS32, ELFDATA2LSB, EV_CURRENT; ET_EXEC, EM_386.
    image.starts_with(b"\x7FELF\x01\x01\x01") && image.get(16..20) == Some(&[2, 0, 3, 0])
}

/// The `PT_LOAD` segments of an ELF executable and its entry point, both at
/// their physical addresses.
fn elf32_segments(image: &[u8]) -> Option<(Vec<Segment>, u32)> {
    const PT_LOAD: u32 = 1;
    const PROGRAM_HEADER: usize = 32;
    let half = |at: usize| {
        let bytes = image.get(at..at.checked_add(2)?)?;
        Some(usize::from(u16::from_le_bytes([bytes[0], bytes[1]])))
    };
    let entry = word_at(image, 0x18)?;
    let table = word_at(image, 0x1C)? as usize;
    let (size, count) = (half(0x2A)?, half(0x2C)?);
    if size < PROGRAM_HEADER {
        return None;
    }
    let mut segments = Vec::new();
    let mut physical_entry = None;
    for i in 0..count {
        let header = table.checked_add(i * size)?;
        let field = |index: usize| word_at(image, header.checked_add(4 * index)?);
        if field(0)? != PT_LOAD {
            continue;
        }
        let (offset, linear, physical) = (field(1)? as usize, field(2)?, field(3)?);
        let (file_size, memory_size) = (field(4)?, field(5)?);
        let file = offset..offset.checked_add(file_size as usize)?;
        if file_size > memory_size || file.end > image.len() {
            return None;
        }
        if memory_size == 0 {
            continue;
        }
        // The entry point is a linear address.
        if let Some(inside) = entry.checked_sub(linear).filter(|at| *at < file_size) {
            physical_entry = physical_entry.or(physical.checked_add(inside));
        }
        let start = u64::from(physical);
        segments.push(Segment {
            start,
            file,
            end: start + u64::from(memory_size),
        });
    }
    Some((segments, physical_entry?))
}

fn word_at(image: &[u8], at: usize) -> Option<u32> {
    let bytes = image.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultibootPlan {
    pub header: MultibootHeader,
    pub entry_eip: u32,
    pub magic_eax: u32,
    pub info_ebx: u32,
}

/// Load a Multiboot1 image into `bus`, which has RAM from 0 to `ram_bytes`
/// except for the hole below 1 MiB.
///
/// The caller puts the CPU in 32-bit protected mode with the plan's registers
/// ([`X86SystemState::protected_flat`](crate::system::x86::X86SystemState::protected_flat)).
/// On an error nothing has been written, unless the bus refused a write.
pub fn load_multiboot1(
    bus: &mut SystemBus,
    image: &[u8],
    cmdline: &str,
    ram_bytes: u64,
) -> Result<MultibootPlan, MultibootError> {
    let header = MultibootHeader::find(image)?;
    let (segments, entry) = match &header.addresses {
        Some(addresses) => addresses.segments(header.offset, image.len()),
        None if is_elf32_executable(image) => elf32_segments(image),
        None => return Err(MultibootError::MissingLoadAddresses),
    }
    .ok_or(MultibootError::InvalidRange)?;

    let mut cmd = cmdline.as_bytes().to_vec();
    if cmd.contains(&0) || cmd.len() as u64 >= CMDLINE_END - MULTIBOOT_CMDLINE_ADDR {
        return Err(MultibootError::CommandLine);
    }
    cmd.push(0);
    let info = MULTIBOOT_INFO_ADDR..MULTIBOOT_CMDLINE_ADDR + cmd.len() as u64;

    let low = 0..LOW_MEMORY_END.min(ram_bytes);
    let high = HIGH_MEMORY..ram_bytes;
    for &Segment { start, end, .. } in &segments {
        let in_ram = [&low, &high]
            .iter()
            .any(|ram| ram.start <= start && end <= ram.end);
        if !in_ram || (start < info.end && info.start < end) {
            return Err(MultibootError::DoesNotFit(start, end));
        }
    }

    for segment in &segments {
        bus.load_phys_bytes(segment.start, &image[segment.file.clone()])?;
        let file_end = segment.file_end();
        super::zero(bus, file_end, segment.end - file_end)?;
    }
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
        entry_eip: entry,
        header,
        magic_eax: MULTIBOOT1_BOOTLOADER_MAGIC,
        info_ebx: MULTIBOOT_INFO_ADDR as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::boot::test_images::{Mutator, llvm_tool, run_tool};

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

    // ---- ELF -----------------------------------------------------------

    /// An ELF executable: header, program headers (`PT_LOAD` unless the first
    /// word says otherwise), the Multiboot header at 0x100, and one page of
    /// `NOP`s at 0x1000.
    fn elf(entry: u32, programs: &[[u32; 8]]) -> Vec<u8> {
        let mut image = vec![0u8; 0x2000];
        image[..7].copy_from_slice(b"\x7FELF\x01\x01\x01");
        image[16..20].copy_from_slice(&[2, 0, 3, 0]);
        image[0x18..0x1C].copy_from_slice(&entry.to_le_bytes());
        image[0x1C..0x20].copy_from_slice(&0x34u32.to_le_bytes());
        image[0x2A..0x2C].copy_from_slice(&32u16.to_le_bytes());
        image[0x2C..0x2E].copy_from_slice(&(programs.len() as u16).to_le_bytes());
        for (at, field) in (0x34..).step_by(4).zip(programs.iter().flatten()) {
            image[at..at + 4].copy_from_slice(&field.to_le_bytes());
        }
        image[0x100..0x10C].copy_from_slice(&self::image(0, GOOD)[..0xC]);
        image[0x1000..].fill(0x90);
        image
    }

    /// `PT_LOAD` of file offset 0x1000: linear and physical address, size in
    /// the file and in memory.
    fn program(linear: u32, physical: u32, file: u32, memory: u32) -> [u32; 8] {
        [1, 0x1000, linear, physical, file, memory, 7, 0x1000]
    }

    #[test]
    fn elf_segments_go_to_their_physical_addresses() {
        // A kernel linked at 3 GiB, and its data without anything in the file.
        let image = elf(
            0xC010_0010,
            &[
                program(0xC010_0000, 0x10_0000, 0x800, 0x1000),
                [4, 0, 0, 0, 0x100, 0x100, 0, 0], // PT_NOTE
                program(0xC020_0000, 0x20_0000, 0, 0x1000),
                program(0, 0, 0, 0),
            ],
        );
        let (mut bus, plan) = load(&image, "");
        assert_eq!(plan.unwrap().entry_eip, 0x10_0010);
        assert_eq!(bus.read_phys_u64(0x10_07F8), 0x9090_9090_9090_9090);
        // `.bss` was left as it was.
        assert_eq!(bus.read_phys_u64(0x10_0800), 0);
    }

    #[test]
    fn elf_images_that_cannot_be_loaded_are_refused() {
        let good = program(0x10_0000, 0x10_0000, 0x1000, 0x1000);
        let error = |entry, programs: &[[u32; 8]]| load(&elf(entry, programs), "").1.unwrap_err();
        for (entry, programs) in [
            (0x10_0000, vec![]),
            (0x20_0000, vec![good]), // entry elsewhere
            (
                0x10_1000,
                vec![program(0x10_0000, 0x10_0000, 0x1000, 0x2000)],
            ), // entry in `.bss`
            (
                0x10_0000,
                vec![program(0x10_0000, 0x10_0000, 0x1000, 0x800)],
            ), // more file than memory
            (
                0x10_0000,
                vec![program(0x10_0000, 0x10_0000, 0x1001, 0x1001)],
            ), // past the end of the file
            (
                0x10_0010,
                vec![program(0x10_0000, u32::MAX, 0x1000, 0x1000)],
            ),
        ] {
            assert_eq!(
                error(entry, &programs),
                MultibootError::InvalidRange,
                "entry 0x{entry:X}, {programs:X?}"
            );
        }
        for physical in [0x9000, 0xE_0000, 0x3F_F800, 0xFFFF_F000] {
            let programs = [good, program(0x20_0000, physical, 0x1000, 0x1000)];
            assert!(
                matches!(error(0x10_0000, &programs), MultibootError::DoesNotFit(..)),
                "0x{physical:X}"
            );
        }
        // 64-bit, big-endian, relocatable, for another processor.
        for (at, value) in [(4, 2), (5, 2), (16, 1), (18, 40)] {
            let mut image = elf(0x10_0000, &[good]);
            assert!(load(&image, "").1.is_ok());
            image[at] = value;
            assert_eq!(
                load(&image, "").1,
                Err(MultibootError::MissingLoadAddresses)
            );
        }
    }

    #[test]
    fn mutated_elf_images_are_errors_or_load() {
        let good = elf(
            0x10_0010,
            &[
                program(0x10_0000, 0x10_0000, 0x800, 0x1000),
                program(0x20_0000, 0x20_0000, 0x100, 0x1000),
            ],
        );
        let mut mutator = Mutator::new();
        let mut loaded = 0;
        for _ in 0..5_000 {
            let mut image = good.clone();
            mutator.mutate(&mut image, &[(0x18, 0x18), (0x34, 0x40)]);
            let len = image.len() - mutator.below(4) / 3 * mutator.below(0x2000);
            loaded += u32::from(load(&image[..len], "quiet").1.is_ok());
        }
        assert!(loaded > 50, "only {loaded} mutated images still load");
    }

    /// Where QEMU is installed it has to print the same.
    #[test]
    #[cfg_attr(target_os = "macos", ignore = "Xcode has no lld")]
    fn clang_multiboot1_elf32_matches_qemu_serial_output_if_available() {
        use crate::system::boot::{SystemBootConfig, SystemBootKind, boot_system_bytes};

        let (Some(clang), Some(lld)) = (llvm_tool("clang"), llvm_tool("ld.lld")) else {
            fission_core::test_inputs::absent("clang and ld.lld");
            return;
        };
        let source = r#"
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

__attribute__((section(".multiboot"), used))
const u32 mb_header[3] = { 0x1BADB002u, 0u, (u32)(0u - 0x1BADB002u) };

static volatile u32 bss_word;
static u8 stack[4096] __attribute__((aligned(16)));

static inline void outb(u16 port, u8 val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}
static inline void outw(u16 port, u16 val) {
    __asm__ volatile("outw %0, %1" : : "a"(val), "Nd"(port));
}
static void putc(char c) { outb(0x3F8, (u8)c); }
static void puts(const char *s) { while (*s) putc(*s++); }
static u32 add3(u32 x) { return x + 3u; }
static u32 add7(u32 x) { return x + 7u; }
static u32 (*volatile fn_ptr)(u32) = add7;

static void puthex(u32 v) {
    const char *hex = "0123456789ABCDEF";
    for (int i = 28; i >= 0; i -= 4) putc(hex[(v >> i) & 0xFu]);
}

void kmain(u32 magic) {
    u32 acc = 0;
    for (u32 i = 0; i < 100u; i++) {
        acc = add3(acc);
        acc = fn_ptr(acc);
    }
    puts(magic == 0x2BADB002u ? "MB1=OK " : "MB1=ERR ");
    puts(bss_word == 0u ? "BSS=OK " : "BSS=ERR ");
    puts("SUM=");
    puthex(acc);
    putc('\n');
    outw(0x604, 0x2000);
    for (;;) __asm__ volatile("cli; hlt");
}

__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "mov %0, %%esp\n"
        "push %%eax\n"
        "call kmain\n"
        "cli; hlt\n"
        : : "c"(&stack[sizeof(stack)])
    );
}
"#;
        let script = r#"
ENTRY(_start)
SECTIONS {
    . = 0x100000;
    .multiboot ALIGN(4) : { KEEP(*(.multiboot)) }
    .text ALIGN(16) : { *(.text*) }
    .rodata ALIGN(16) : { *(.rodata*) }
    .data ALIGN(16) : { *(.data*) }
    .bss ALIGN(16) : { *(COMMON) *(.bss*) }
}
"#;
        let dir = std::env::temp_dir().join(format!("fission_multiboot_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("kernel.c"), source).unwrap();
        std::fs::write(dir.join("link.ld"), script).unwrap();
        run_tool(
            &dir,
            &clang,
            "-target i686-unknown-none-elf -O2 -ffreestanding -fno-stack-protector -fno-pic \
             -c kernel.c -o kernel.o",
        );
        run_tool(&dir, &lld, "-T link.ld -o kernel.elf kernel.o");
        let kernel = std::fs::read(dir.join("kernel.elf")).unwrap();
        let expected = b"MB1=OK BSS=OK SUM=000003E8\n";

        if let Some(qemu) = llvm_tool("qemu-system-x86_64") {
            let output = std::process::Command::new(qemu)
                .args("-machine q35 -m 16M -no-reboot -monitor none -serial stdio".split(' '))
                .args(["-display", "none", "-kernel"])
                .arg(dir.join("kernel.elf"))
                .output()
                .unwrap();
            assert_eq!(output.stdout, expected, "QEMU");
        }
        std::fs::remove_dir_all(&dir).unwrap();

        for use_jit in [false, true] {
            let config = SystemBootConfig {
                ram_bytes: 16 * 1024 * 1024,
                max_steps: 20_000,
                use_jit,
                ..SystemBootConfig::default()
            };
            let report = boot_system_bytes(&kernel, &config).unwrap();
            assert_eq!(report.kind, SystemBootKind::Multiboot1);
            assert!(report.stats.powered_off, "{report:?}");
            assert_eq!(report.stats.serial_output, expected);
        }
    }
}
