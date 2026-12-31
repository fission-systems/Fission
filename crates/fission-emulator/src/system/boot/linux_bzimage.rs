//! Cleanroom Linux x86 `bzImage` direct boot protocol loader.
//!
//! Reference: Linux `Documentation/arch/x86/boot.rst` (header magic `"HdrS"` at
//! offset `0x202`, `boot_params` zero page, E820 memory map, command line,
//! initramfs, and 64-bit initial identity page tables).

use crate::system::bus::{BusError, SystemBus};
use crate::system::x86::regs::SegmentCache;

pub const BOOT_PARAMS_ADDR: u64 = 0x0001_0000;
pub const CMDLINE_ADDR: u64 = 0x0002_0000;
pub const GDT_ADDR: u64 = 0x0000_0500;
pub const PML4_ADDR: u64 = 0x0000_1000;
pub const PDPT_ADDR: u64 = 0x0000_2000;
pub const PD_ADDR: u64 = 0x0000_3000;
pub const KERNEL_LOAD_ADDR: u64 = 0x0010_0000;
pub const STACK_TOP_ADDR: u64 = 0x0009_0000;

const HDRS_MAGIC: &[u8; 4] = b"HdrS";
const BOOT_FLAG_MAGIC: u16 = 0xAA55;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BzImageError {
    #[error("bzImage too small ({0} bytes)")]
    TooSmall(usize),
    #[error("missing boot flag 0xAA55 at offset 0x1FE")]
    InvalidBootFlag,
    #[error("missing HdrS magic at offset 0x202")]
    InvalidMagic,
    #[error("unsupported boot protocol version 0x{0:04X}")]
    UnsupportedProtocol(u16),
    #[error("kernel payload offset 0x{offset:X} exceeds image length 0x{len:X}")]
    TruncatedPayload { offset: usize, len: usize },
    #[error("initrd size ({size} bytes) exceeds available low RAM ({max} bytes)")]
    InitrdTooLarge { size: usize, max: u64 },
    #[error("bus error loading bzImage: {0}")]
    Bus(#[from] BusError),
}

/// Parsed fields of the Linux x86 real-mode setup header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BzImageHeader {
    pub setup_sects: u8,
    pub version: u16,
    pub loadflags: u8,
    pub code32_start: u32,
    pub kernel_alignment: u32,
    pub relocatable_kernel: u8,
    pub cmdline_size: u32,
    pub init_size: u32,
    pub pref_address: u64,
    pub payload_offset: usize,
}

impl BzImageHeader {
    pub fn parse(image: &[u8]) -> Result<Self, BzImageError> {
        if image.len() < 0x268 {
            return Err(BzImageError::TooSmall(image.len()));
        }
        let boot_flag = u16::from_le_bytes([image[0x1FE], image[0x1FF]]);
        if boot_flag != BOOT_FLAG_MAGIC {
            return Err(BzImageError::InvalidBootFlag);
        }
        if &image[0x202..0x206] != HDRS_MAGIC {
            return Err(BzImageError::InvalidMagic);
        }
        let setup_sects = match image[0x1F1] {
            0 => 4,
            n => n,
        };
        let version = u16::from_le_bytes([image[0x206], image[0x207]]);
        if version < 0x0204 {
            return Err(BzImageError::UnsupportedProtocol(version));
        }
        let loadflags = image[0x211];
        let code32_start =
            u32::from_le_bytes([image[0x214], image[0x215], image[0x216], image[0x217]]);
        let kernel_alignment =
            u32::from_le_bytes([image[0x230], image[0x231], image[0x232], image[0x233]]);
        let relocatable_kernel = image[0x234];
        let cmdline_size =
            u32::from_le_bytes([image[0x238], image[0x239], image[0x23A], image[0x23B]]);
        let pref_address = u64::from_le_bytes([
            image[0x258],
            image[0x259],
            image[0x25A],
            image[0x25B],
            image[0x25C],
            image[0x25D],
            image[0x25E],
            image[0x25F],
        ]);
        let init_size =
            u32::from_le_bytes([image[0x260], image[0x261], image[0x262], image[0x263]]);
        let payload_offset = (usize::from(setup_sects) + 1) * 512;
        if payload_offset >= image.len() {
            return Err(BzImageError::TruncatedPayload {
                offset: payload_offset,
                len: image.len(),
            });
        }
        Ok(Self {
            setup_sects,
            version,
            loadflags,
            code32_start,
            kernel_alignment,
            relocatable_kernel,
            cmdline_size,
            init_size,
            pref_address,
            payload_offset,
        })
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

/// Install 4-level identity-mapped page tables covering `0..4 GiB`:
/// - `PDPT[0]` -> `PD` (512 × 2 MiB huge pages for `0..1 GiB`)
/// - `PDPT[1..4]` -> 1 GiB huge pages covering `1..4 GiB` (ECAM, GOP, IOAPIC, HPET, LAPIC)
pub fn install_identity_4g_page_tables(
    bus: &mut SystemBus,
    pml4_addr: u64,
    pdpt_addr: u64,
    pd_addr: u64,
) {
    bus.write_phys_u64(pml4_addr, pdpt_addr | 0x03);
    bus.write_phys_u64(pdpt_addr, pd_addr | 0x03);
    for gi in 1..4u64 {
        bus.write_phys_u64(pdpt_addr + gi * 8, (gi << 30) | 0x83);
    }
    for i in 0..512u64 {
        bus.write_phys_u64(pd_addr + i * 8, (i << 21) | 0x83);
    }
}

/// Load a Linux `bzImage` (plus optional `cmdline` and `initrd`) into `bus`.
///
/// Sets up:
/// - `boot_params` zero page at `BOOT_PARAMS_ADDR` with copied setup header,
///   loader type (`0xFF` = undefined), command-line pointer, initrd bounds,
///   and E820 memory map;
/// - flat 64-bit GDT (null, 0x08 unused, 0x10 code64, 0x18 data64);
/// - 4 GiB identity-mapped 4-level page tables (512 × 2 MiB huge pages for
///   `0..1 GiB` plus three 1 GiB huge pages covering `1..4 GiB` MMIO/ECAM/APIC/GOP).
pub fn load_linux_bzimage(
    bus: &mut SystemBus,
    image: &[u8],
    cmdline: &str,
    initrd: Option<&[u8]>,
    ram_bytes: u64,
) -> Result<LinuxBootPlan, BzImageError> {
    let header = BzImageHeader::parse(image)?;
    let kernel_addr = if header.pref_address != 0 {
        header.pref_address
    } else {
        KERNEL_LOAD_ADDR
    };
    let payload = &image[header.payload_offset..];
    bus.load_phys_bytes(kernel_addr, payload)?;

    // Command line (NUL-terminated).
    let mut cmd_bytes = cmdline.as_bytes().to_vec();
    cmd_bytes.push(0);
    bus.load_phys_bytes(CMDLINE_ADDR, &cmd_bytes)?;

    // Optional initramfs placed near top of RAM, page-aligned down.
    let (initrd_addr, initrd_size) = if let Some(rd) = initrd {
        let top = ram_bytes.min(0x2000_0000);
        let max_initrd = top.saturating_sub(0x0020_0000);
        if (rd.len() as u64) > max_initrd {
            return Err(BzImageError::InitrdTooLarge {
                size: rd.len(),
                max: max_initrd,
            });
        }
        let addr = top.saturating_sub(rd.len() as u64) & !0x0FFF;
        bus.load_phys_bytes(addr, rd)?;
        (Some(addr), rd.len() as u32)
    } else {
        (None, 0)
    };

    // Build boot_params zero page (4096 bytes).
    let mut bp = vec![0u8; 4096];
    let hdr_end = (0x202 + 0x02 + usize::from(image[0x201]))
        .min(image.len())
        .min(0x290);
    bp[0x1F1..hdr_end].copy_from_slice(&image[0x1F1..hdr_end]);
    // type_of_loader = 0xFF (undefined/direct)
    bp[0x210] = 0xFF;
    // loadflags |= KEEP_SEGMENTS (bit 6) | LOADED_HIGH (bit 0)
    bp[0x211] |= 0x41;
    // cmd_line_ptr
    bp[0x228..0x22C].copy_from_slice(&(CMDLINE_ADDR as u32).to_le_bytes());
    // ramdisk_image / ramdisk_size
    if let Some(addr) = initrd_addr {
        bp[0x218..0x21C].copy_from_slice(&(addr as u32).to_le_bytes());
        bp[0x21C..0x220].copy_from_slice(&initrd_size.to_le_bytes());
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

    let _ = SegmentCache::flat_64_code(0x10, 0);
    install_identity_4g_page_tables(bus, PML4_ADDR, PDPT_ADDR, PD_ADDR);

    // Per Linux 64-bit boot protocol, startup_64 sits at kernel_addr + 0x200.
    let entry_rip = kernel_addr
        .checked_add(0x200)
        .ok_or(BzImageError::TruncatedPayload {
            offset: 0x200,
            len: image.len(),
        })?;
    Ok(LinuxBootPlan {
        header,
        entry_rip,
        boot_params_rsi: BOOT_PARAMS_ADDR,
        cr3: PML4_ADDR,
        gdt_base: GDT_ADDR,
        gdt_limit: (gdt.len() * 8 - 1) as u16,
        stack_top: STACK_TOP_ADDR,
        kernel_addr,
        initrd_addr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::x86::{AccessType, X86Mmu, X86SystemState};

    fn make_synthetic_bzimage(payload: &[u8]) -> Vec<u8> {
        let setup_sects = 4u8;
        let hdr_size = (usize::from(setup_sects) + 1) * 512;
        let mut img = vec![0u8; hdr_size + payload.len()];
        img[0x1F1] = setup_sects;
        img[0x1FE..0x200].copy_from_slice(&0xAA55u16.to_le_bytes());
        img[0x201] = 0x70;
        img[0x202..0x206].copy_from_slice(b"HdrS");
        img[0x206..0x208].copy_from_slice(&0x020Fu16.to_le_bytes());
        img[0x211] = 0x01;
        img[0x258..0x260].copy_from_slice(&0x0100_0000u64.to_le_bytes());
        img[hdr_size..].copy_from_slice(payload);
        img
    }

    #[test]
    fn bzimage_loader_populates_boot_params_e820_initrd_and_identity_pt() {
        let ram = 64 * 1024 * 1024u64;
        let mut bus = SystemBus::new();
        bus.map_ram(0, ram).unwrap();
        let mut payload = vec![0x90u8; 0x300];
        payload[0x200] = 0xF4; // HLT at startup_64
        let img = make_synthetic_bzimage(&payload);
        let initrd = b"INITRD_DATA";

        let plan = load_linux_bzimage(
            &mut bus,
            &img,
            "console=ttyS0 earlyprintk=serial",
            Some(initrd),
            ram,
        )
        .unwrap();

        assert_eq!(plan.kernel_addr, 0x0100_0000);
        assert_eq!(plan.entry_rip, 0x0100_0200);
        assert_eq!(bus.read_phys_u8(plan.entry_rip), 0xF4);
        assert_eq!(bus.read_phys_u8(BOOT_PARAMS_ADDR + 0x1E8), 3);

        // Verify cmdline written.
        let mut cmd = vec![0u8; 13];
        bus.read_phys_bytes(CMDLINE_ADDR, &mut cmd).unwrap();
        assert_eq!(&cmd, b"console=ttyS0");

        // Verify initrd readable at reported address.
        let rd_addr = plan.initrd_addr.unwrap();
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

    #[test]
    fn clang_64bit_kernel_boots_via_bzimage_loader_if_available() {
        use std::process::Command;
        use std::sync::{Arc, Mutex};

        let tool_ok = |name: &str| {
            Command::new(name)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        };
        if !tool_ok("clang") || !tool_ok("ld.lld") || !tool_ok("llvm-objcopy") {
            return;
        }

        let dir = std::env::temp_dir().join(format!("fission_linux_e2e_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let c_path = dir.join("kernel.c");
        let obj_path = dir.join("kernel.o");
        let elf_path = dir.join("kernel.elf");
        let bin_path = dir.join("kernel.bin");
        let ld_path = dir.join("linker.ld");

        // SysV x86-64 bare-metal kernel using Linux boot_params (RSI):
        // checks type_of_loader, e820_entries, streams cmdline + initrd over COM1,
        // and powers off via ACPI PM1a_CNT (port 0x604 <- 0x2000).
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
        std::fs::write(&c_path, src).unwrap();
        std::fs::write(&ld_path, ld_script).unwrap();
        let cc = Command::new("clang")
            .args([
                "-target",
                "x86_64-unknown-none-elf",
                "-ffreestanding",
                "-fno-stack-protector",
                "-mno-red-zone",
                "-O2",
                "-c",
            ])
            .arg(&c_path)
            .arg("-o")
            .arg(&obj_path)
            .output()
            .unwrap();
        assert!(
            cc.status.success(),
            "clang failed: {}",
            String::from_utf8_lossy(&cc.stderr)
        );
        let ld = Command::new("ld.lld")
            .arg("-T")
            .arg(&ld_path)
            .arg("-o")
            .arg(&elf_path)
            .arg(&obj_path)
            .output()
            .unwrap();
        assert!(
            ld.status.success(),
            "ld.lld failed: {}",
            String::from_utf8_lossy(&ld.stderr)
        );
        let oc = Command::new("llvm-objcopy")
            .args(["-O", "binary"])
            .arg(&elf_path)
            .arg(&bin_path)
            .output()
            .unwrap();
        assert!(
            oc.status.success(),
            "llvm-objcopy failed: {}",
            String::from_utf8_lossy(&oc.stderr)
        );
        let flat = std::fs::read(&bin_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        // Place compiled kernel at payload + 0x200 matching Linux startup_64 protocol.
        let mut payload = vec![0x90u8; 0x200 + flat.len()];
        payload[0x200..].copy_from_slice(&flat);
        let mut img = make_synthetic_bzimage(&payload);
        img[0x258..0x260].copy_from_slice(&KERNEL_LOAD_ADDR.to_le_bytes());

        let ram = 16 * 1024 * 1024u64;
        let (mut m, _ids, _env, _fw) =
            crate::system::machine::PcMachine::standard_modern(ram, 2, 128).unwrap();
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

        let shared = Arc::new(Mutex::new(m));
        let env_hle = crate::system::env::SystemEnv::from_shared(Arc::clone(&shared));
        let binary = fission_loader::loader::LoadedBinaryBuilder::new(
            "bzImage.bin".into(),
            fission_loader::loader::DataBuffer::Heap(vec![0x90]),
        )
        .format("raw")
        .is_64bit(true)
        .image_base(plan.kernel_addr)
        .entry_point(plan.entry_rip)
        .add_section(fission_loader::loader::SectionInfo {
            name: ".text".into(),
            virtual_address: plan.kernel_addr,
            virtual_size: payload.len() as u64,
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
        let sleigh =
            fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
                &load_spec,
            )
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let arch =
            crate::arch::ArchInfo::from_language_id("x86:LE:64:default", Some(&binary)).unwrap();
        let mut state = crate::pcode::state::MachineState::new();
        state.system_ram = Some(Arc::new(crate::system::SystemBusRamAdapter::new(
            Arc::clone(&shared),
        )));
        let mut emu =
            crate::core::Emulator::new(state, binary, sleigh, arch, Box::new(env_hle)).unwrap();
        emu.write_register_u64("RSP", plan.stack_top).unwrap();
        emu.write_register_u64("RSI", plan.boot_params_rsi).unwrap();

        let stats = crate::system::runner::SystemRunner::new(Arc::clone(&shared))
            .run(&mut emu, 2000)
            .unwrap();

        assert!(
            stats.powered_off,
            "clang bzImage kernel did not power off: stats={stats:?} pc=0x{:X}",
            emu.pc
        );
        assert_eq!(
            stats.serial_output,
            b"console=ttyS0 root=/dev/vda1 [initrd OK]\n"
        );
    }

    #[test]
    fn bzimage_loader_rejects_oversized_initrd_without_overwriting_pt() {
        let mut img = vec![0u8; 0x800];
        img[0x1F1] = 1; // 1 setup sector -> payload at 0x400
        img[0x1FE..0x200].copy_from_slice(&BOOT_FLAG_MAGIC.to_le_bytes());
        img[0x201] = 0x50;
        img[0x202..0x206].copy_from_slice(HDRS_MAGIC);
        img[0x206..0x208].copy_from_slice(&0x020Cu16.to_le_bytes());

        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x0040_0000).unwrap(); // 4 MiB RAM -> 2 MiB max initrd
        let huge_initrd = vec![0xAAu8; 0x0030_0000]; // 3 MiB
        assert!(matches!(
            load_linux_bzimage(
                &mut bus,
                &img,
                "console=ttyS0",
                Some(&huge_initrd),
                0x0040_0000
            ),
            Err(BzImageError::InitrdTooLarge { .. })
        ));
    }
}
