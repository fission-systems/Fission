//! Cleanroom Linux x86 `bzImage` direct boot protocol loader.
//!
//! Reference: Linux `Documentation/arch/x86/boot.rst` (header magic `"HdrS"` at
//! offset `0x202`, `boot_params` zero page, E820 memory map, command line,
//! initramfs, and 64-bit initial identity page tables).
//!
//! Only the 64-bit entry point (`startup_64`) is used, so a kernel must have
//! one: boot protocol 2.12 or later with `XLF_KERNEL_64` set. The kernel goes
//! to its preferred address and never anywhere else. It, its `init_size` and
//! the initrd must fit in RAM without overlapping; the loader checks that
//! before it writes anything.

use crate::system::bus::{BusError, SystemBus};

pub const BOOT_PARAMS_ADDR: u64 = 0x0001_0000;
pub const CMDLINE_ADDR: u64 = 0x0002_0000;
pub const GDT_ADDR: u64 = 0x0000_0500;
/// The page tables, which take this page and the two behind it.
pub const PML4_ADDR: u64 = 0x0000_1000;
/// Lowest address a kernel is loaded at; the loader's own data is below.
pub const KERNEL_LOAD_ADDR: u64 = 0x0010_0000;
pub const STACK_TOP_ADDR: u64 = 0x0009_0000;

const HDRS_MAGIC: &[u8; 4] = b"HdrS";
const BOOT_FLAG_MAGIC: u16 = 0xAA55;
/// First protocol version with `xloadflags`.
const MIN_PROTOCOL: u16 = 0x020C;
/// End of the header fields of [`MIN_PROTOCOL`].
const HEADER_END: usize = 0x268;
/// End of the setup header's room in `boot_params`.
const BOOT_PARAMS_HEADER_END: usize = 0x290;
const LOADED_HIGH: u8 = 1 << 0;
const KEEP_SEGMENTS: u8 = 1 << 6;
const XLF_KERNEL_64: u16 = 1 << 0;
/// Offset of `startup_64` in the protected-mode code.
const STARTUP_64: u64 = 0x200;
/// Room for the command line and its NUL at [`CMDLINE_ADDR`].
const CMDLINE_ROOM: usize = 0x1_0000;
/// The initrd is placed below this address.
const INITRD_LIMIT: u64 = 0x2000_0000;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BzImageError {
    #[error("bzImage too small ({0} bytes)")]
    TooSmall(usize),
    #[error("missing boot flag 0xAA55 at offset 0x1FE")]
    InvalidBootFlag,
    #[error("missing HdrS magic at offset 0x202")]
    InvalidMagic,
    #[error("unsupported boot protocol version 0x{0:04X} (0x020C or later needed)")]
    UnsupportedProtocol(u16),
    #[error("unsupported bzImage: {0}")]
    Unsupported(&'static str),
    #[error("kernel payload of 0x{size:X} bytes at 0x{offset:X} exceeds image length 0x{len:X}")]
    TruncatedPayload {
        offset: usize,
        size: u64,
        len: usize,
    },
    #[error("bzImage boot does not fit: {0}")]
    DoesNotFit(&'static str),
    #[error("bus error loading bzImage: {0}")]
    Bus(#[from] BusError),
}

/// Parsed fields of the Linux x86 real-mode setup header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BzImageHeader {
    pub setup_sects: u8,
    /// Offset of the end of the header in the image.
    pub header_end: usize,
    pub version: u16,
    pub loadflags: u8,
    pub code32_start: u32,
    pub initrd_addr_max: u32,
    pub kernel_alignment: u32,
    pub relocatable_kernel: u8,
    pub xloadflags: u16,
    pub cmdline_size: u32,
    pub init_size: u32,
    pub pref_address: u64,
    /// The protected-mode code in the image. The last 16-byte paragraph that
    /// `syssize` counts may be cut short.
    pub payload_offset: usize,
    pub payload_size: usize,
}

impl BzImageHeader {
    /// Parse the header of a kernel with a 64-bit entry point.
    pub fn parse(image: &[u8]) -> Result<Self, BzImageError> {
        if image.len() < HEADER_END {
            return Err(BzImageError::TooSmall(image.len()));
        }
        let u16_at = |at: usize| u16::from_le_bytes([image[at], image[at + 1]]);
        let u32_at = |at: usize| u32::from(u16_at(at)) | u32::from(u16_at(at + 2)) << 16;
        if u16_at(0x1FE) != BOOT_FLAG_MAGIC {
            return Err(BzImageError::InvalidBootFlag);
        }
        if &image[0x202..0x206] != HDRS_MAGIC {
            return Err(BzImageError::InvalidMagic);
        }
        let version = u16_at(0x206);
        if version < MIN_PROTOCOL {
            return Err(BzImageError::UnsupportedProtocol(version));
        }
        let header_end = 0x202 + usize::from(image[0x201]);
        if !(HEADER_END..=BOOT_PARAMS_HEADER_END.min(image.len())).contains(&header_end) {
            return Err(BzImageError::Unsupported("setup header length"));
        }
        let loadflags = image[0x211];
        if loadflags & LOADED_HIGH == 0 {
            return Err(BzImageError::Unsupported("zImage, loaded below 1 MiB"));
        }
        let xloadflags = u16_at(0x236);
        if xloadflags & XLF_KERNEL_64 == 0 {
            return Err(BzImageError::Unsupported("no 64-bit entry point"));
        }
        let setup_sects = match image[0x1F1] {
            0 => 4,
            n => n,
        };
        let payload_offset = (usize::from(setup_sects) + 1) * 512;
        let size = u64::from(u32_at(0x1F4)) * 16;
        let available = image.len().saturating_sub(payload_offset);
        if size <= STARTUP_64 || size > available as u64 + 15 {
            return Err(BzImageError::TruncatedPayload {
                offset: payload_offset,
                size,
                len: image.len(),
            });
        }
        Ok(Self {
            setup_sects,
            header_end,
            version,
            loadflags,
            code32_start: u32_at(0x214),
            initrd_addr_max: u32_at(0x22C),
            kernel_alignment: u32_at(0x230),
            relocatable_kernel: image[0x234],
            xloadflags,
            cmdline_size: u32_at(0x238),
            init_size: u32_at(0x260),
            pref_address: u64::from(u32_at(0x258)) | u64::from(u32_at(0x25C)) << 32,
            payload_offset,
            payload_size: available.min(size as usize),
        })
    }

    /// End of the memory the kernel uses, loaded at `pref_address`, before it
    /// reads its memory map.
    fn kernel_end(&self) -> Option<u64> {
        let runtime_start = if self.relocatable_kernel == 0 {
            self.pref_address
        } else {
            self.pref_address
                .checked_next_multiple_of(u64::from(self.kernel_alignment))?
        };
        let loaded_end = self.pref_address.checked_add(self.payload_size as u64)?;
        let init_end = runtime_start.checked_add(u64::from(self.init_size))?;
        Some(loaded_end.max(init_end))
    }
}

/// E820 physical memory map entry written into `boot_params` (`0x2D0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct E820Entry {
    pub addr: u64,
    pub size: u64,
    /// `1` = usable RAM, `2` = reserved.
    pub kind: u32,
}

/// Resulting CPU and memory entry state after loading a `bzImage`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxBootPlan {
    pub header: BzImageHeader,
    pub entry_rip: u64,
    pub boot_params_rsi: u64,
    pub cr3: u64,
    pub gdt_base: u64,
    pub gdt_limit: u16,
    pub stack_top: u64,
    pub kernel_addr: u64,
    pub initrd_addr: Option<u64>,
}

/// Load a Linux `bzImage` (plus optional `cmdline` and `initrd`) into `bus`,
/// which has RAM from 0 to `ram_bytes` except for the hole below 1 MiB.
///
/// Sets up:
/// - `boot_params` zero page at `BOOT_PARAMS_ADDR` with copied setup header,
///   loader type (`0xFF` = undefined), command-line pointer, initrd bounds,
///   and E820 memory map;
/// - flat 64-bit GDT (null, 0x08 unused, 0x10 code64, 0x18 data64);
/// - page tables that map the first 4 GiB, devices included, to themselves.
///
/// The caller puts the CPU in the state the plan describes. On an error
/// nothing has been written, unless the bus refused a write.
pub fn load_linux_bzimage(
    bus: &mut SystemBus,
    image: &[u8],
    cmdline: &str,
    initrd: Option<&[u8]>,
    ram_bytes: u64,
) -> Result<LinuxBootPlan, BzImageError> {
    let header = BzImageHeader::parse(image)?;
    if header.relocatable_kernel != 0 && !header.kernel_alignment.is_power_of_two() {
        return Err(BzImageError::Unsupported("kernel_alignment"));
    }
    let kernel_addr = header.pref_address;
    if kernel_addr < KERNEL_LOAD_ADDR {
        return Err(BzImageError::Unsupported("pref_address below 1 MiB"));
    }
    let kernel_end = header
        .kernel_end()
        .filter(|&end| end <= ram_bytes.min(super::IDENTITY_MAP_SIZE))
        .ok_or(BzImageError::DoesNotFit("kernel and its init_size"))?;

    let mut cmdline = cmdline.as_bytes().to_vec();
    if cmdline.contains(&0) {
        return Err(BzImageError::Unsupported("NUL in the command line"));
    }
    if cmdline.len() > header.cmdline_size as usize || cmdline.len() >= CMDLINE_ROOM {
        return Err(BzImageError::DoesNotFit("command line"));
    }
    cmdline.push(0);

    // The initrd goes as high as it can, page-aligned.
    let initrd = match initrd {
        Some(data) => {
            // `initrd_addr_max` is the highest address the initrd may occupy.
            let limit = (u64::from(header.initrd_addr_max) + 1)
                .min(ram_bytes)
                .min(INITRD_LIMIT);
            let addr = limit
                .checked_sub(data.len() as u64)
                .map(|addr| addr & !0xFFF)
                .filter(|&addr| addr >= kernel_end)
                .ok_or(BzImageError::DoesNotFit("initrd above the kernel"))?;
            Some((addr, data))
        }
        None => None,
    };

    let payload = &image[header.payload_offset..][..header.payload_size];
    bus.load_phys_bytes(kernel_addr, payload)?;
    bus.load_phys_bytes(CMDLINE_ADDR, &cmdline)?;
    if let Some((addr, data)) = initrd {
        bus.load_phys_bytes(addr, data)?;
    }

    // Build boot_params zero page (4096 bytes).
    let mut bp = vec![0u8; 4096];
    bp[0x1F1..header.header_end].copy_from_slice(&image[0x1F1..header.header_end]);
    // type_of_loader = 0xFF (undefined/direct)
    bp[0x210] = 0xFF;
    bp[0x211] |= KEEP_SEGMENTS | LOADED_HIGH;
    // cmd_line_ptr
    bp[0x228..0x22C].copy_from_slice(&(CMDLINE_ADDR as u32).to_le_bytes());
    // ramdisk_image / ramdisk_size: both end below 512 MiB.
    if let Some((addr, data)) = initrd {
        bp[0x218..0x21C].copy_from_slice(&(addr as u32).to_le_bytes());
        bp[0x21C..0x220].copy_from_slice(&(data.len() as u32).to_le_bytes());
    }

    // E820 table: low RAM, reserved EBDA/ROM, high RAM.
    let e820 = [
        E820Entry {
            addr: 0x0000_0000,
            size: 0x0009_FC00,
            kind: 1,
        },
        E820Entry {
            addr: 0x0009_FC00,
            size: 0x0006_0400,
            kind: 2,
        },
        E820Entry {
            addr: 0x0010_0000,
            size: ram_bytes.saturating_sub(0x0010_0000),
            kind: 1,
        },
    ];
    bp[0x1E8] = e820.len() as u8;
    for (i, entry) in e820.iter().enumerate() {
        let off = 0x2D0 + i * 20;
        bp[off..off + 8].copy_from_slice(&entry.addr.to_le_bytes());
        bp[off + 8..off + 16].copy_from_slice(&entry.size.to_le_bytes());
        bp[off + 16..off + 20].copy_from_slice(&entry.kind.to_le_bytes());
    }
    bus.load_phys_bytes(BOOT_PARAMS_ADDR, &bp)?;

    // Flat 64-bit GDT: null (0x00), unused (0x08), code64 (0x10), data64 (0x18).
    let gdt: [u64; 4] = [0, 0, 0x00AF_9A00_0000_FFFF, 0x00CF_9200_0000_FFFF];
    for (i, &desc) in gdt.iter().enumerate() {
        bus.write_phys_u64(GDT_ADDR + (i as u64) * 8, desc);
    }

    super::write_identity_map(bus, PML4_ADDR);

    Ok(LinuxBootPlan {
        entry_rip: kernel_addr + STARTUP_64,
        header,
        boot_params_rsi: BOOT_PARAMS_ADDR,
        cr3: PML4_ADDR,
        gdt_base: GDT_ADDR,
        gdt_limit: (gdt.len() * 8 - 1) as u16,
        stack_top: STACK_TOP_ADDR,
        kernel_addr,
        initrd_addr: initrd.map(|(addr, _)| addr),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::boot::test_images::{Mutator, emulator, llvm_tool, run_tool};
    use crate::system::machine::PcMachine;
    use crate::system::runner::SystemRunner;
    use crate::system::x86::{AccessType, X86Mmu, X86SystemState};
    use std::sync::{Arc, Mutex};

    const RAM: u64 = 64 << 20;
    const PREF: u64 = 16 << 20;

    fn put(image: &mut [u8], at: usize, bytes: &[u8]) {
        image[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// A 64-bit kernel of protocol 2.15 that prefers 16 MiB.
    fn make_synthetic_bzimage(payload: &[u8]) -> Vec<u8> {
        let setup_sects = 4u8;
        let hdr_size = (usize::from(setup_sects) + 1) * 512;
        let mut img = vec![0u8; hdr_size];
        img[0x1F1] = setup_sects;
        let paragraphs = payload.len().div_ceil(16) as u32;
        put(&mut img, 0x1F4, &paragraphs.to_le_bytes());
        put(&mut img, 0x1FE, &0xAA55u16.to_le_bytes());
        img[0x201] = 0x6A;
        put(&mut img, 0x202, b"HdrS");
        put(&mut img, 0x206, &0x020Fu16.to_le_bytes());
        img[0x211] = LOADED_HIGH;
        put(&mut img, 0x22C, &0x7FFF_FFFFu32.to_le_bytes());
        put(&mut img, 0x230, &0x20_0000u32.to_le_bytes());
        img[0x234] = 1;
        put(&mut img, 0x236, &XLF_KERNEL_64.to_le_bytes());
        put(&mut img, 0x238, &0x7FFu32.to_le_bytes());
        put(&mut img, 0x258, &PREF.to_le_bytes());
        put(&mut img, 0x260, &0x1000u32.to_le_bytes());
        img.extend_from_slice(payload);
        img
    }

    fn load(
        image: &[u8],
        cmdline: &str,
        initrd: Option<&[u8]>,
    ) -> (SystemBus, Result<LinuxBootPlan, BzImageError>) {
        let mut bus = SystemBus::new();
        bus.map_ram(0, RAM).unwrap();
        let plan = load_linux_bzimage(&mut bus, image, cmdline, initrd, RAM);
        (bus, plan)
    }

    #[test]
    fn bzimage_loader_populates_boot_params_e820_initrd_and_identity_pt() {
        let mut payload = vec![0x90u8; 0x300];
        payload[0x200] = 0xF4; // HLT at startup_64
        let mut img = make_synthetic_bzimage(&payload);
        // Something appended to the image, such as a signature, is not kernel.
        img.extend_from_slice(&[0xEE; 0x40]);
        let initrd = b"INITRD_DATA";

        let (mut bus, plan) = load(&img, "console=ttyS0 earlyprintk=serial", Some(initrd));
        let plan = plan.unwrap();

        assert_eq!(plan.kernel_addr, PREF);
        assert_eq!(plan.entry_rip, PREF + 0x200);
        assert_eq!(bus.read_phys_u8(plan.entry_rip), 0xF4);
        assert_eq!(bus.read_phys_u8(PREF + 0x2FF), 0x90);
        assert_eq!(bus.read_phys_u8(PREF + 0x300), 0);
        assert_eq!(bus.read_phys_u8(BOOT_PARAMS_ADDR + 0x1E8), 3);
        // The setup header ends at 0x202 + 0x6A; what follows is not copied.
        assert_eq!(bus.read_phys_u32(BOOT_PARAMS_ADDR + 0x260), 0x1000);

        // Verify cmdline written.
        let mut cmd = vec![0u8; 13];
        bus.read_phys_bytes(CMDLINE_ADDR, &mut cmd).unwrap();
        assert_eq!(&cmd, b"console=ttyS0");

        // Verify initrd readable at reported address.
        let rd_addr = plan.initrd_addr.unwrap();
        assert_eq!(rd_addr, RAM - 0x1000);
        let mut rd_out = vec![0u8; initrd.len()];
        bus.read_phys_bytes(rd_addr, &mut rd_out).unwrap();
        assert_eq!(&rd_out, initrd);

        // Verify initial 64-bit page tables translate kernel entry properly.
        let cpu = X86SystemState::long_mode_flat(plan.cr3);
        let mut mmu = X86Mmu::new();
        let tr = mmu
            .translate(&cpu, &mut bus, plan.entry_rip, AccessType::Execute, 0)
            .unwrap();
        assert_eq!(tr.phys_addr, plan.entry_rip);
        assert_eq!(tr.page_size, 2 * 1024 * 1024);

        // Verify 1..4 GiB identity map covers PCIe ECAM, GOP, IOAPIC, HPET, and LAPIC.
        for mmio_addr in [
            0xB000_0000u64,
            0xE000_0000,
            0xFEC0_0000,
            0xFED0_0000,
            0xFEE0_0000,
        ] {
            let mt = mmu
                .translate(&cpu, &mut bus, mmio_addr, AccessType::Read, 0)
                .unwrap();
            assert_eq!(mt.phys_addr, mmio_addr);
            assert_eq!(mt.page_size, 1024 * 1024 * 1024);
        }
    }

    /// A 32-bit kernel was entered at `startup_64`, and `pref_address` of an
    /// old kernel was read out of its setup code.
    #[test]
    fn kernels_without_a_64_bit_entry_point_are_refused() {
        let good = make_synthetic_bzimage(&[0x90; 0x300]);
        assert!(load(&good, "", None).1.is_ok());
        let refused = |at: usize, bytes: &[u8]| {
            let mut image = good.clone();
            put(&mut image, at, bytes);
            load(&image, "", None).1.unwrap_err()
        };
        assert_eq!(
            refused(0x206, &0x0204u16.to_le_bytes()),
            BzImageError::UnsupportedProtocol(0x0204)
        );
        assert_eq!(
            refused(0x236, &0u16.to_le_bytes()),
            BzImageError::Unsupported("no 64-bit entry point")
        );
        for (at, bytes) in [
            (0x211, &[0u8][..]),                 // not LOADED_HIGH
            (0x201, &[0x10]),                    // header ends before xloadflags
            (0x201, &[0xFF]),                    // header longer than its room
            (0x230, &0x3000u32.to_le_bytes()),   // kernel_alignment
            (0x258, &0x8_0000u64.to_le_bytes()), // over the loader's own data
        ] {
            let error = refused(at, bytes);
            assert!(matches!(error, BzImageError::Unsupported(_)), "{error}");
        }
    }

    /// The initrd was put at the top of RAM whatever was there.
    #[test]
    fn kernel_and_initrd_must_fit_without_overlap() {
        const MIB: usize = 1 << 20;
        let mut image = make_synthetic_bzimage(&[0x5A; MIB]);
        put(&mut image, 0x260, &(24u32 << 20).to_le_bytes()); // init_size
        let initrd = vec![0xAA; 56 * MIB];

        // Over the kernel, in its decompression area, and just above it.
        for (size, fits) in [(56, false), (30, false), (24, true)] {
            let (mut bus, plan) = load(&image, "", Some(&initrd[..size * MIB]));
            if fits {
                assert_eq!(plan.unwrap().initrd_addr, Some(PREF + (24 << 20)));
                assert_eq!(bus.read_phys_u8(PREF), 0x5A);
            } else {
                assert_eq!(
                    plan.unwrap_err(),
                    BzImageError::DoesNotFit("initrd above the kernel")
                );
                assert_eq!(bus.read_phys_u8(PREF), 0, "written before the check");
            }
        }

        // The kernel's own limit for the initrd.
        let mut low = image.clone();
        put(&mut low, 0x22C, &0x02FF_FFFFu32.to_le_bytes());
        let plan = load(&low, "", Some(b"rd")).1.unwrap();
        assert_eq!(plan.initrd_addr, Some(0x02FF_F000));

        // init_size counts from the aligned address.
        let mut unaligned = image.clone();
        put(&mut unaligned, 0x230, &(32u32 << 20).to_le_bytes());
        assert!(load(&unaligned, "", Some(&initrd[..8 * MIB])).1.is_ok());
        assert!(load(&unaligned, "", Some(&initrd[..9 * MIB])).1.is_err());

        for (at, bytes) in [
            (0x260, &(49u32 << 20).to_le_bytes()[..]), // init_size past RAM
            (0x258, &(48u64 << 20).to_le_bytes()),
            (0x258, &u64::MAX.to_le_bytes()),
        ] {
            let mut image = image.clone();
            put(&mut image, at, bytes);
            assert_eq!(
                load(&image, "", None).1.unwrap_err(),
                BzImageError::DoesNotFit("kernel and its init_size")
            );
        }
    }

    #[test]
    fn command_line_is_limited_by_the_kernel() {
        let image = make_synthetic_bzimage(&[0x90; 0x300]);
        assert!(load(&image, &"a".repeat(0x7FF), None).1.is_ok());
        assert_eq!(
            load(&image, &"a".repeat(0x800), None).1.unwrap_err(),
            BzImageError::DoesNotFit("command line")
        );
        assert!(load(&image, "a\0b", None).1.is_err());
    }

    #[test]
    fn truncated_and_mutated_images_are_errors_or_load() {
        let good = make_synthetic_bzimage(&[0x90; 0x300]);
        for len in [0, 0x100, 0x267, 0x268, 5 * 512, good.len() - 16] {
            assert!(load(&good[..len], "", None).1.is_err(), "length 0x{len:X}");
        }
        let mut mutator = Mutator::new();
        let mut loaded = 0;
        for _ in 0..5_000 {
            let mut image = good.clone();
            mutator.mutate(&mut image, &[(0x1F1, 0x77)]);
            let len = image.len() - mutator.below(4) / 3 * mutator.below(0x500);
            loaded += u32::from(load(&image[..len], "quiet", Some(b"rd")).1.is_ok());
        }
        assert!(loaded > 100, "only {loaded} mutated images still load");
    }

    /// A SysV x86-64 kernel that checks `boot_params`, writes the command line
    /// and the initrd to COM1, and powers off through ACPI PM1a_CNT.
    #[test]
    #[cfg_attr(target_os = "macos", ignore = "Xcode has no lld")]
    fn a_clang_built_test_kernel_runs_from_the_bzimage_loader() {
        let (Some(clang), Some(lld)) = (llvm_tool("clang"), llvm_tool("ld.lld")) else {
            fission_core::test_inputs::absent("clang and ld.lld");
            return;
        };
        let src = r#"
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
static inline void outb(u16 port, u8 val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}
static inline void outw(u16 port, u16 val) {
    __asm__ volatile("outw %0, %1" : : "a"(val), "Nd"(port));
}
static void puts_com1(const char *s) {
    while (*s) outb(0x3F8, (u8)*s++);
}
__attribute__((naked, section(".text.entry")))
void _start(void) {
    __asm__ volatile("mov %rsi, %rdi; call kernel_main; cli; hlt");
}
void kernel_main(const u8 *bp) {
    if (bp[0x210] != 0xFF || bp[0x1E8] != 3) {
        puts_com1("BAD BP\n");
        outw(0x604, 0x2000);
        return;
    }
    const char *cmd = (const char *)(u64)(*(const u32 *)(bp + 0x228));
    puts_com1(cmd);
    u32 rd_addr = *(const u32 *)(bp + 0x218);
    u32 rd_size = *(const u32 *)(bp + 0x21C);
    const char *rd = (const char *)(u64)rd_addr;
    for (u32 i = 0; i < rd_size; i++) outb(0x3F8, (u8)rd[i]);
    outb(0x3F8, '\n');
    outw(0x604, 0x2000);
}
"#;
        let ld_script = r#"
ENTRY(_start)
SECTIONS {
    . = 0x100200;
    .text : { *(.text.entry) *(.text*) }
    .rodata : { *(.rodata*) }
    .data : { *(.data*) }
    .bss : { *(.bss*) *(COMMON) }
}
"#;
        let dir = std::env::temp_dir().join(format!("fission_linux_e2e_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("kernel.c"), src).unwrap();
        std::fs::write(dir.join("linker.ld"), ld_script).unwrap();
        run_tool(
            &dir,
            &clang,
            "-target x86_64-unknown-none-elf -ffreestanding -fno-stack-protector \
             -mno-red-zone -O2 -c kernel.c -o kernel.o",
        );
        run_tool(
            &dir,
            &lld,
            "-T linker.ld --oformat binary -o kernel.bin kernel.o",
        );
        let flat = std::fs::read(dir.join("kernel.bin")).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        // The linker script puts the kernel at startup_64.
        let mut payload = vec![0x90u8; 0x200];
        payload.extend_from_slice(&flat);
        let mut img = make_synthetic_bzimage(&payload);
        put(&mut img, 0x258, &KERNEL_LOAD_ADDR.to_le_bytes());
        img[0x234] = 0;

        let ram = 16 << 20;
        let (mut m, _ids, _env, _fw) = PcMachine::standard_modern(ram, 128).unwrap();
        let plan = load_linux_bzimage(
            &mut m.bus,
            &img,
            "console=ttyS0 root=/dev/vda1",
            Some(b" [initrd OK]"),
            ram,
        )
        .unwrap();
        // Run with real 4-level PML4 2 MiB huge-page translation enabled (CR0.PG = 1).
        m.cpu = X86SystemState::long_mode_flat(plan.cr3);

        let machine = Arc::new(Mutex::new(m));
        let mut emu = emulator(&machine, plan.entry_rip);
        emu.write_register_u64("RSP", plan.stack_top).unwrap();
        emu.write_register_u64("RSI", plan.boot_params_rsi).unwrap();
        let stats = SystemRunner::new(machine).run(&mut emu, 2000).unwrap();

        assert!(stats.powered_off, "{stats:?} pc=0x{:X}", emu.pc);
        assert_eq!(
            stats.serial_output,
            b"console=ttyS0 root=/dev/vda1 [initrd OK]\n"
        );
    }
}
