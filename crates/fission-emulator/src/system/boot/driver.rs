//! One entry point for every kind of guest image: UEFI disk, UEFI application,
//! Linux `bzImage` and Multiboot 1 kernel, each on
//! [`PcMachine::standard_modern`].
//!
//! The driver picks the loader, puts the processor in the state the boot
//! protocol asks for and runs [`SystemRunner`]. What an image needs and the
//! machine does not have is an error, from the loader or from the run.

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail, ensure};
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

use crate::arch::ArchInfo;
use crate::core::Emulator;
use crate::pcode::state::MachineState;
use crate::system::boot::esp::{load_boot_application, prepare_uefi_disk_boot};
use crate::system::boot::{
    EFI_HANDLE, MultibootError, MultibootHeader, UefiFirmware, load_linux_bzimage, load_multiboot1,
    write_identity_map,
};
use crate::system::devices::MemoryDisk;
use crate::system::devices::ata::SECTOR_SIZE;
use crate::system::env::SystemEnv;
use crate::system::machine::{PcMachine, SystemBusRamAdapter};
use crate::system::runner::{SystemRunStats, SystemRunner};
use crate::system::x86::{DescriptorTableReg, X86SystemState};

/// The least RAM a machine has: the UEFI heap and every loader's own data are
/// in the first 4 MiB.
const MIN_RAM: u64 = 4 << 20;

const UEFI_LOAD_BASE: u64 = 0x0010_0000;
/// The page of the boot protocols and the one with the `HLT` that `efi_main`
/// returns to. Both are in the legacy area, which the memory map reserves.
const UEFI_PROTOCOLS: u64 = 0x000E_2000;
const UEFI_RETURN: u64 = 0x000F_0000;
/// Page tables and stack, in RAM below 640 KiB, which the firmware never hands
/// out. The specification asks for 128 KiB of stack.
const UEFI_PAGE_TABLES: u64 = 0x0000_1000;
const UEFI_STACK_TOP: u64 = 0x0009_0000;

/// Supported full-system boot image formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemBootKind {
    /// Decide by the magic numbers in the image ([`detect_boot_kind`]).
    Auto,
    /// Raw GPT disk image carrying a FAT32 EFI System Partition (`BOOTMGFW.EFI` / `BOOTX64.EFI`).
    UefiDisk,
    /// Standalone 64-bit PE32+ UEFI application (`bootmgfw.efi`, Linux `CONFIG_EFI_STUB`, etc.).
    UefiPe,
    /// Linux x86 `bzImage` (`"HdrS"` magic at offset `0x202`).
    LinuxBzImage,
    /// Multiboot1 kernel image (`0x1BADB002` header in first 8 KiB).
    Multiboot1,
}

/// Configuration for [`boot_system_bytes`] and [`boot_system_file`].
#[derive(Clone, Debug)]
pub struct SystemBootConfig {
    pub kind: SystemBootKind,
    /// From 4 MiB up to the PCIe window at `0xB000_0000`.
    pub ram_bytes: u64,
    /// Only 1 is accepted: no other processor would ever start.
    pub cpus: u16,
    /// See [`SystemRunner::run`].
    pub max_steps: u64,
    /// See [`SystemRunner::cycles_per_instruction`].
    pub cycles_per_instruction: u64,
    /// For a Linux or Multiboot kernel.
    pub cmdline: String,
    /// For a Linux kernel.
    pub initrd: Option<Vec<u8>>,
    /// Offer the guest's code to a `JitSession` (feature `jit`). It takes none
    /// of it today: a booted guest has its memory on the bus, where compiled
    /// code does not run (ADR 0044), so that the run is interpreted and
    /// [`SystemRunStats::jit_blocks_run`] is 0.
    pub use_jit: bool,
    pub jit_slab_bytes: usize,
    pub jit_hot_threshold: u32,
}

impl Default for SystemBootConfig {
    fn default() -> Self {
        Self {
            kind: SystemBootKind::Auto,
            ram_bytes: 64 * 1024 * 1024,
            cpus: 1,
            max_steps: 100_000,
            cycles_per_instruction: 1000,
            cmdline: String::new(),
            initrd: None,
            use_jit: false,
            jit_slab_bytes: 2 * 1024 * 1024,
            jit_hot_threshold: 8,
        }
    }
}

/// Structured outcome returned after running a full-system guest image.
#[derive(Clone, Debug)]
pub struct SystemBootReport {
    pub kind: SystemBootKind,
    pub entry_pc: u64,
    pub stats: SystemRunStats,
    pub console_output: String,
    pub vga_lines: Vec<String>,
    pub boot_path: Option<String>,
}

/// The report of a run that ended in an error: what the guest had done and
/// written by then. [`boot_system_bytes`] returns it as the context of that
/// error, for `anyhow::Error::downcast_ref`.
#[derive(Clone, Debug)]
pub struct StoppedBoot(pub SystemBootReport);

impl std::fmt::Display for StoppedBoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let instructions = self.0.stats.instructions;
        write!(f, "the guest stopped after {instructions} instructions")
    }
}

/// The format of an image by its magic numbers. Whether it can be booted is for
/// its loader to say, whose error names the reason.
pub fn detect_boot_kind(image: &[u8]) -> SystemBootKind {
    let has = |at: usize, magic: &[u8]| image.get(at..).is_some_and(|rest| rest.starts_with(magic));
    let pe = || {
        let at = image.get(0x3C..0x40)?;
        Some(u32::from_le_bytes([at[0], at[1], at[2], at[3]]) as usize)
    };
    // A Linux kernel with an EFI stub is a PE image too.
    if has(0x1FE, &[0x55, 0xAA]) && has(0x202, b"HdrS") {
        SystemBootKind::LinuxBzImage
    } else if has(0, b"MZ") && pe().is_some_and(|at| has(at, b"PE\0\0")) {
        SystemBootKind::UefiPe
    } else if !matches!(
        MultibootHeader::find(image),
        Err(MultibootError::HeaderNotFound)
    ) {
        SystemBootKind::Multiboot1
    } else {
        SystemBootKind::UefiDisk
    }
}

/// Load and execute a guest OS image from disk via [`boot_system_bytes`].
pub fn boot_system_file(path: &Path, cfg: &SystemBootConfig) -> Result<SystemBootReport> {
    let bytes = std::fs::read(path)?;
    boot_system_bytes(&bytes, cfg)
}

/// An emulator of the SLEIGH language `language` that runs what is in the RAM
/// of `machine` from `entry`.
pub(super) fn build_emulator(
    machine: &Arc<Mutex<PcMachine>>,
    language: &str,
    entry: u64,
) -> Result<Emulator> {
    // The emulator wants a binary, but nothing is read from it.
    let binary = LoadedBinaryBuilder::new("guest.bin".into(), DataBuffer::Heap(vec![0x90]))
        .format("raw")
        .is_64bit(language == LANGUAGE_64)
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
        .arch_spec(language)
        .build()?;
    let load_spec = binary
        .load_spec()
        .ok_or_else(|| anyhow::anyhow!("missing load spec for {language}"))?
        .clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no SLEIGH frontend available for {language}"))?;
    let arch = ArchInfo::from_language_id(language, Some(&binary))?;
    let mut state = MachineState::new();
    state.system_ram = Some(Arc::new(SystemBusRamAdapter::new(Arc::clone(machine))));
    let env = SystemEnv::from_shared(Arc::clone(machine));
    Emulator::new(state, binary, sleigh, arch, Box::new(env))
}

pub(super) const LANGUAGE_64: &str = "x86:LE:64:default";
const LANGUAGE_32: &str = "x86:LE:32:default";

/// How the guest starts, once its image is in memory.
struct Entry {
    pc: u64,
    language: &'static str,
    registers: Vec<(&'static str, u64)>,
    firmware: Option<UefiFirmware>,
    boot_path: Option<String>,
}

/// Put the processor in the state firmware calls `efi_main` in (UEFI 2.70
/// §2.3.4): long mode with memory mapped one to one, and a call frame whose
/// return address is a `HLT`.
fn enter_uefi_application(
    machine: &mut PcMachine,
    entry_point: u64,
    system_table: u64,
    firmware: UefiFirmware,
    boot_path: Option<String>,
) -> Result<Entry> {
    write_identity_map(&mut machine.bus, UEFI_PAGE_TABLES);
    machine.cpu = X86SystemState::long_mode_flat(UEFI_PAGE_TABLES);
    machine.bus.write_phys_bytes(UEFI_RETURN, &[0xF4])?;
    // The return address with the four argument slots of the caller above it;
    // a function starts 8 bytes off 16-byte alignment.
    let rsp = UEFI_STACK_TOP - 0x28;
    machine.bus.write_phys_u64(rsp, UEFI_RETURN);
    Ok(Entry {
        pc: entry_point,
        language: LANGUAGE_64,
        registers: vec![("RSP", rsp), ("RCX", EFI_HANDLE), ("RDX", system_table)],
        firmware: Some(firmware),
        boot_path,
    })
}

/// Load `image` on a new machine and run it until it powers off, resets, shuts
/// down or has used up its steps. An error of the run itself, as opposed to one
/// of loading the image, has a [`StoppedBoot`] for its context.
pub fn boot_system_bytes(image: &[u8], cfg: &SystemBootConfig) -> Result<SystemBootReport> {
    ensure!(!image.is_empty(), "cannot boot empty guest image");
    ensure!(
        cfg.cpus == 1,
        "{} processors were asked for, but only one is modelled",
        cfg.cpus
    );
    ensure!(
        cfg.ram_bytes >= MIN_RAM,
        "{} bytes of RAM are less than the {MIN_RAM} a machine needs",
        cfg.ram_bytes
    );
    let kind = match cfg.kind {
        SystemBootKind::Auto => detect_boot_kind(image),
        explicit => explicit,
    };
    let disk_sectors = image.len().div_ceil(SECTOR_SIZE).max(128) as u64;
    let (mut machine, _ids, uefi_env, mut firmware) =
        PcMachine::standard_modern(cfg.ram_bytes, disk_sectors)?;

    let entry = match kind {
        SystemBootKind::UefiPe => {
            let loaded = load_boot_application(
                &mut machine.bus,
                &mut firmware,
                image,
                UEFI_LOAD_BASE,
                UEFI_PROTOCOLS,
                uefi_env.system_table,
            )?;
            enter_uefi_application(
                &mut machine,
                loaded.entry_point,
                uefi_env.system_table,
                firmware,
                None,
            )?
        }
        SystemBootKind::UefiDisk => {
            let plan = prepare_uefi_disk_boot(
                Box::new(MemoryDisk::from_bytes(image.to_vec())),
                &mut machine.bus,
                uefi_env,
                firmware,
                UEFI_LOAD_BASE,
                UEFI_PROTOCOLS,
            )?;
            enter_uefi_application(
                &mut machine,
                plan.image.entry_point,
                plan.uefi_env.system_table,
                plan.firmware,
                Some(plan.boot_path),
            )?
        }
        SystemBootKind::LinuxBzImage => {
            let plan = load_linux_bzimage(
                &mut machine.bus,
                image,
                &cfg.cmdline,
                cfg.initrd.as_deref(),
                cfg.ram_bytes,
            )?;
            machine.cpu = X86SystemState::long_mode_flat(plan.cr3);
            machine.cpu.gdtr = DescriptorTableReg {
                base: plan.gdt_base,
                limit: plan.gdt_limit,
            };
            Entry {
                pc: plan.entry_rip,
                language: LANGUAGE_64,
                registers: vec![("RSP", plan.stack_top), ("RSI", plan.boot_params_rsi)],
                firmware: None,
                boot_path: None,
            }
        }
        SystemBootKind::Multiboot1 => {
            let plan = load_multiboot1(&mut machine.bus, image, &cfg.cmdline, cfg.ram_bytes)?;
            machine.cpu = X86SystemState::protected_flat();
            Entry {
                pc: u64::from(plan.entry_eip),
                language: LANGUAGE_32,
                registers: vec![
                    ("EAX", u64::from(plan.magic_eax)),
                    ("EBX", u64::from(plan.info_ebx)),
                    // Undefined by the specification; loaders leave a usable one.
                    ("ESP", UEFI_STACK_TOP),
                ],
                firmware: None,
                boot_path: None,
            }
        }
        SystemBootKind::Auto => bail!("the format of the image was not decided"),
    };

    let shared = Arc::new(Mutex::new(machine));
    let mut emu = build_emulator(&shared, entry.language, entry.pc)?;
    for (register, value) in entry.registers {
        emu.write_register_u64(register, value)?;
    }

    let mut runner = SystemRunner::new(Arc::clone(&shared));
    runner.cycles_per_instruction = cfg.cycles_per_instruction.max(1);
    let firmware = entry.firmware.map(|fw| Arc::new(Mutex::new(fw)));
    if let Some(fw) = &firmware {
        runner = runner.with_uefi(Arc::clone(fw));
    }
    #[cfg(feature = "jit")]
    if cfg.use_jit && crate::system::jit::JitSession::is_supported_host() {
        let session =
            crate::system::jit::JitSession::new(cfg.jit_slab_bytes, cfg.jit_hot_threshold)?;
        runner = runner.with_jit(Arc::new(Mutex::new(session)));
    }

    let mut stats = SystemRunStats::default();
    let ended = runner.run_into(&mut emu, cfg.max_steps, &mut stats);
    let console_output = firmware.map_or_else(String::new, |fw| {
        let fw = fw.lock().expect("UefiFirmware lock poisoned");
        fw.console_output().to_string()
    });
    let vga_lines = shared.lock().expect("PcMachine lock poisoned").vga_lines();

    let report = SystemBootReport {
        kind,
        entry_pc: entry.pc,
        stats,
        console_output,
        vga_lines,
        boot_path: entry.boot_path,
    };
    match ended {
        Ok(()) => Ok(report),
        Err(error) => Err(error.context(StoppedBoot(report))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::UnsupportedGuest;
    use crate::system::boot::linux_bzimage::KERNEL_LOAD_ADDR;
    use crate::system::boot::multiboot::MULTIBOOT1_HEADER_MAGIC;
    use crate::system::boot::test_images::{build_disk, build_pe, llvm_tool, run_tool};

    /// The UEFI application `source` as clang and lld build it, or `None`
    /// without them.
    fn compile_uefi_application(name: &str, source: &str) -> Option<Vec<u8>> {
        let (Some(clang), Some(lld)) = (llvm_tool("clang"), llvm_tool("lld-link")) else {
            fission_core::test_inputs::absent("clang and lld-link");
            return None;
        };
        let dir = std::env::temp_dir().join(format!("fission_{name}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("app.c"), source).unwrap();
        run_tool(
            &dir,
            &clang,
            "-target x86_64-unknown-windows -ffreestanding -fno-stack-protector \
             -mno-red-zone -O2 -c app.c -o app.obj",
        );
        run_tool(
            &dir,
            &lld,
            "/subsystem:efi_application /entry:efi_main /nodefaultlib /out:app.efi app.obj",
        );
        let image = std::fs::read(dir.join("app.efi")).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        Some(image)
    }

    #[test]
    fn detect_boot_kind_identifies_all_formats() {
        // Synthetic bzImage.
        let mut bz = vec![0u8; 0xC00];
        bz[0x1F1] = 4;
        bz[0x1FE..0x200].copy_from_slice(&0xAA55u16.to_le_bytes());
        bz[0x202..0x206].copy_from_slice(b"HdrS");
        bz[0x206..0x208].copy_from_slice(&0x020Fu16.to_le_bytes());
        assert_eq!(detect_boot_kind(&bz), SystemBootKind::LinuxBzImage);

        // Synthetic PE32+.
        let mut pe = vec![0u8; 0x200];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x58..0x5A].copy_from_slice(&0x020Bu16.to_le_bytes());
        assert_eq!(detect_boot_kind(&pe), SystemBootKind::UefiPe);

        // Synthetic Multiboot1.
        let mut mb = vec![0u8; 64];
        let flags = 1u32 << 16;
        let csum = 0u32
            .wrapping_sub(MULTIBOOT1_HEADER_MAGIC)
            .wrapping_sub(flags);
        mb[0..4].copy_from_slice(&MULTIBOOT1_HEADER_MAGIC.to_le_bytes());
        mb[4..8].copy_from_slice(&flags.to_le_bytes());
        mb[8..12].copy_from_slice(&csum.to_le_bytes());
        assert_eq!(detect_boot_kind(&mb), SystemBootKind::Multiboot1);

        // Fallback raw disk image.
        assert_eq!(detect_boot_kind(&[0u8; 512]), SystemBootKind::UefiDisk);
    }

    #[test]
    fn driver_boots_linux_bzimage_and_multiboot1_end_to_end() {
        // 1) Linux bzImage (64-bit, CR0.PG=1 2 MiB huge pages): print 'L' to COM1 & power off.
        let mut payload = vec![0x90u8; 0x240];
        #[rustfmt::skip]
        let code64: &[u8] = &[
            0x66, 0xBA, 0xF8, 0x03, // mov dx, 0x3F8
            0xB0, b'L',             // mov al, 'L'
            0xEE,                   // out dx, al
            0x66, 0xBA, 0x04, 0x06, // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20, // mov ax, 0x2000
            0x66, 0xEF,             // out dx, ax
            0xF4,                   // hlt
        ];
        payload[0x200..0x200 + code64.len()].copy_from_slice(code64);
        let setup_sects = 4u8;
        let hdr_size = (usize::from(setup_sects) + 1) * 512;
        let mut bz = vec![0u8; hdr_size + payload.len()];
        bz[0x1F1] = setup_sects;
        // `syssize`, a 64-bit entry point and room for the kernel are what the
        // loader now checks.
        bz[0x1F4..0x1F8].copy_from_slice(&(payload.len() as u32 / 16).to_le_bytes());
        bz[0x236] = 1;
        bz[0x260..0x264].copy_from_slice(&0x1000u32.to_le_bytes());
        bz[0x1FE..0x200].copy_from_slice(&0xAA55u16.to_le_bytes());
        bz[0x201] = 0x6A;
        bz[0x202..0x206].copy_from_slice(b"HdrS");
        bz[0x206..0x208].copy_from_slice(&0x020Fu16.to_le_bytes());
        bz[0x211] = 0x01;
        bz[0x258..0x260].copy_from_slice(&KERNEL_LOAD_ADDR.to_le_bytes());
        bz[hdr_size..].copy_from_slice(&payload);

        let cfg = SystemBootConfig {
            ram_bytes: 16 * 1024 * 1024,
            max_steps: 128,
            ..Default::default()
        };
        let report = boot_system_bytes(&bz, &cfg).unwrap();
        assert_eq!(report.kind, SystemBootKind::LinuxBzImage);
        assert!(report.stats.powered_off);
        assert_eq!(report.stats.serial_output, b"L");

        // 2) Multiboot1 (32-bit protected mode): print 'M' to COM1 & power off.
        let mut mb = vec![0u8; 128];
        let flags = 1u32 << 16;
        let csum = 0u32
            .wrapping_sub(MULTIBOOT1_HEADER_MAGIC)
            .wrapping_sub(flags);
        mb[0..4].copy_from_slice(&MULTIBOOT1_HEADER_MAGIC.to_le_bytes());
        mb[4..8].copy_from_slice(&flags.to_le_bytes());
        mb[8..12].copy_from_slice(&csum.to_le_bytes());
        mb[12..16].copy_from_slice(&0x10_0000u32.to_le_bytes());
        mb[16..20].copy_from_slice(&0x10_0000u32.to_le_bytes());
        mb[20..24].copy_from_slice(&0x10_0080u32.to_le_bytes());
        mb[24..28].copy_from_slice(&0x10_0080u32.to_le_bytes());
        mb[28..32].copy_from_slice(&0x10_0040u32.to_le_bytes());
        #[rustfmt::skip]
        let code32: &[u8] = &[
            0x66, 0xBA, 0xF8, 0x03, // mov dx, 0x3F8
            0xB0, b'M',             // mov al, 'M'
            0xEE,                   // out dx, al
            0x66, 0xBA, 0x04, 0x06, // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20, // mov ax, 0x2000
            0x66, 0xEF,             // out dx, ax
            0xF4,                   // hlt
        ];
        mb[0x40..0x40 + code32.len()].copy_from_slice(code32);

        let mb_report = boot_system_bytes(&mb, &cfg).unwrap();
        assert_eq!(mb_report.kind, SystemBootKind::Multiboot1);
        assert!(mb_report.stats.powered_off);
        assert_eq!(mb_report.stats.serial_output, b"M");
    }

    #[test]
    #[cfg_attr(target_os = "macos", ignore = "Xcode has no lld")]
    fn driver_boots_clang_uefi_pe_and_gpt_disk_with_jit_if_available() {
        let src = r#"
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef uint64_t EFI_STATUS;
typedef void* EFI_HANDLE;
typedef struct { uint64_t Sig; uint32_t Rev; uint32_t HdrSz; uint32_t Crc; uint32_t Res; } EFI_TABLE_HEADER;
typedef struct STO { EFI_STATUS (*Reset)(struct STO*, uint8_t); EFI_STATUS (*OutputString)(struct STO*, uint16_t*); } STO;
typedef struct {
    EFI_TABLE_HEADER Hdr;
    uint64_t (*RaiseTPL)(uint64_t);
    void (*RestoreTPL)(uint64_t);
    EFI_STATUS (*AllocatePages)(uint32_t, uint32_t, uint64_t, uint64_t*);
    EFI_STATUS (*FreePages)(uint64_t, uint64_t);
    EFI_STATUS (*GetMemoryMap)(uint64_t*, void*, uint64_t*, uint64_t*, uint32_t*);
    EFI_STATUS (*AllocatePool)(uint32_t, uint64_t, void**);
    EFI_STATUS (*FreePool)(void*);
    uint64_t _pad1[19];
    EFI_STATUS (*ExitBootServices)(EFI_HANDLE, uint64_t);
} EFI_BOOT_SERVICES;
typedef struct { EFI_TABLE_HEADER Hdr; uint64_t _pad[10]; void (*ResetSystem)(uint32_t, EFI_STATUS, uint64_t, void*); } EFI_RUNTIME_SERVICES;
typedef struct {
    EFI_TABLE_HEADER Hdr;
    uint16_t *Vendor; uint32_t Rev;
    EFI_HANDLE InH; void *ConIn;
    EFI_HANDLE OutH; STO *ConOut;
    EFI_HANDLE ErrH; STO *StdErr;
    EFI_RUNTIME_SERVICES *RT;
    EFI_BOOT_SERVICES *BS;
} EFI_SYSTEM_TABLE;
static uint16_t g_msg[] = u"DRV EFI OK\n";
uint16_t *g_msg_ptr = g_msg;
EFI_STATUS efi_main(EFI_HANDLE img, EFI_SYSTEM_TABLE *st) {
    (void)img;
    // Exercise a hot loop + UEFI ConOut + ResetSystem(EfiResetShutdown) under JIT.
    volatile uint64_t acc = 0;
    for (uint64_t i = 0; i < 64; i++) acc += (i * 3) ^ 5;
    if (acc == 0) return 1;
    st->ConOut->OutputString(st->ConOut, g_msg_ptr);
    st->RT->ResetSystem(2, 0, 0, 0);
    return 0;
}
"#;
        let Some(efi_bytes) = compile_uefi_application("drv", src) else {
            return;
        };

        // 1) Standalone PE32+ through boot_system_bytes with JIT enabled.
        let cfg = SystemBootConfig {
            ram_bytes: 16 * 1024 * 1024,
            max_steps: 2000,
            use_jit: true,
            jit_hot_threshold: 2,
            ..Default::default()
        };
        let pe_report = boot_system_bytes(&efi_bytes, &cfg).unwrap();
        assert_eq!(pe_report.kind, SystemBootKind::UefiPe);
        assert!(pe_report.stats.powered_off, "pe_report={pe_report:?}");
        assert_eq!(pe_report.console_output, "DRV EFI OK\n");
        assert_eq!(pe_report.stats.uefi_calls, 2);

        // 2) Same real clang PE32+ packaged inside a GPT+FAT32 ESP disk image.
        let disk = build_disk(&efi_bytes, 1);
        let disk_report = boot_system_bytes(&disk, &cfg).unwrap();
        assert_eq!(disk_report.kind, SystemBootKind::UefiDisk);
        assert!(disk_report.stats.powered_off, "disk_report={disk_report:?}");
        assert_eq!(disk_report.console_output, "DRV EFI OK\n");
        assert_eq!(disk_report.stats.uefi_calls, 2);
        assert!(disk_report.boot_path.is_some());
    }

    #[test]
    #[cfg_attr(target_os = "macos", ignore = "Xcode has no lld")]
    fn driver_clang_uefi_events_timers_and_nvram_if_available() {
        let src = r#"
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef uint64_t EFI_STATUS;
typedef void* EFI_HANDLE;
typedef void* EFI_EVENT;
typedef struct { uint64_t Sig; uint32_t Rev; uint32_t Size; uint32_t Crc; uint32_t Rsv; } EFI_TABLE_HEADER;
typedef struct { uint8_t b[16]; } EFI_GUID;
typedef struct STO { EFI_STATUS (*Reset)(struct STO*, uint8_t); EFI_STATUS (*OutputString)(struct STO*, uint16_t*); } STO;
typedef struct {
    EFI_TABLE_HEADER Hdr;
    uint64_t _pad0[7];
    EFI_STATUS (*CreateEvent)(uint32_t, uint64_t, void*, void*, EFI_EVENT*);
    EFI_STATUS (*SetTimer)(EFI_EVENT, uint32_t, uint64_t);
    EFI_STATUS (*WaitForEvent)(uint64_t, EFI_EVENT*, uint64_t*);
    EFI_STATUS (*SignalEvent)(EFI_EVENT);
    EFI_STATUS (*CloseEvent)(EFI_EVENT);
    EFI_STATUS (*CheckEvent)(EFI_EVENT);
} EFI_BOOT_SERVICES;
typedef struct {
    EFI_TABLE_HEADER Hdr;
    uint64_t _pad0[6];
    EFI_STATUS (*GetVariable)(uint16_t*, EFI_GUID*, uint32_t*, uint64_t*, void*);
    EFI_STATUS (*GetNextVariableName)(uint64_t*, uint16_t*, EFI_GUID*);
    EFI_STATUS (*SetVariable)(uint16_t*, EFI_GUID*, uint32_t, uint64_t, void*);
    uint64_t _pad1[1];
    void (*ResetSystem)(uint32_t, EFI_STATUS, uint64_t, void*);
} EFI_RUNTIME_SERVICES;
typedef struct {
    EFI_TABLE_HEADER Hdr;
    uint16_t *Vendor; uint32_t Rev;
    EFI_HANDLE InH; void *ConIn;
    EFI_HANDLE OutH; STO *ConOut;
    EFI_HANDLE ErrH; STO *StdErr;
    EFI_RUNTIME_SERVICES *RT;
    EFI_BOOT_SERVICES *BS;
} EFI_SYSTEM_TABLE;
static const EFI_STATUS NOT_READY = 0x8000000000000006ULL;
static const EFI_STATUS NOT_FOUND = 0x800000000000000EULL;
static const uint32_t EVT_TIMER = 0x80000000U;
static int eq_utf16(const uint16_t *a, const uint16_t *b) {
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}
static uint16_t g_ok[] = u"EV+NV OK\n";
static uint16_t g_v1[] = u"Alpha";
static uint16_t g_v2[] = u"Beta";
EFI_STATUS efi_main(EFI_HANDLE img, EFI_SYSTEM_TABLE *st) {
    (void)img;
    EFI_EVENT ev = 0, tev = 0;
    uint64_t idx = 99;
    // 1) CreateEvent -> CheckEvent(NOT_READY) -> SignalEvent -> WaitForEvent(0) -> CheckEvent(NOT_READY) -> CloseEvent.
    if (st->BS->CreateEvent(0, 4, 0, 0, &ev) != 0) return 1;
    if (st->BS->CheckEvent(ev) != NOT_READY) return 2;
    if (st->BS->SignalEvent(ev) != 0) return 3;
    if (st->BS->WaitForEvent(1, &ev, &idx) != 0 || idx != 0) return 4;
    if (st->BS->CheckEvent(ev) != NOT_READY) return 5;
    if (st->BS->CloseEvent(ev) != 0) return 6;
    // 2) TimerRelative(0) fires once and disarms.
    if (st->BS->CreateEvent(EVT_TIMER, 4, 0, 0, &tev) != 0) return 7;
    if (st->BS->SetTimer(tev, 2, 0) != 0) return 8;
    if (st->BS->CheckEvent(tev) != 0) return 9;
    if (st->BS->CheckEvent(tev) != NOT_READY) return 10;
    if (st->BS->CloseEvent(tev) != 0) return 11;
    // 3) SetVariable + sorted GetNextVariableName enumeration.
    EFI_GUID g = {{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16}};
    uint8_t d1 = 1, d2 = 2;
    if (st->RT->SetVariable(g_v2, &g, 7, 1, &d2) != 0) return 12;
    if (st->RT->SetVariable(g_v1, &g, 7, 1, &d1) != 0) return 13;
    uint16_t name[32]; name[0] = 0;
    uint64_t nsz = sizeof(name);
    if (st->RT->GetNextVariableName(&nsz, name, &g) != 0 || !eq_utf16(name, g_v1)) return 14;
    nsz = sizeof(name);
    if (st->RT->GetNextVariableName(&nsz, name, &g) != 0 || !eq_utf16(name, g_v2)) return 15;
    nsz = sizeof(name);
    if (st->RT->GetNextVariableName(&nsz, name, &g) != NOT_FOUND) return 16;
    st->ConOut->OutputString(st->ConOut, g_ok);
    st->RT->ResetSystem(2, 0, 0, 0);
    return 0;
}
"#;
        let Some(efi_bytes) = compile_uefi_application("events", src) else {
            return;
        };

        for use_jit in [false, true] {
            let cfg = SystemBootConfig {
                ram_bytes: 16 * 1024 * 1024,
                max_steps: 4000,
                use_jit,
                jit_hot_threshold: 2,
                ..Default::default()
            };
            let report = boot_system_bytes(&efi_bytes, &cfg).unwrap();
            assert!(
                report.stats.powered_off,
                "use_jit={use_jit} failed to power off: report={report:?}"
            );
            assert_eq!(report.console_output, "EV+NV OK\n", "use_jit={use_jit}");
        }
    }

    /// A Multiboot 1 kernel of `code` at 1 MiB, its entry point at 0x10_0040.
    fn multiboot_kernel(code: &[u8]) -> Vec<u8> {
        let flags = 1u32 << 16;
        let checksum = 0u32
            .wrapping_sub(MULTIBOOT1_HEADER_MAGIC)
            .wrapping_sub(flags);
        let mut image: Vec<u8> = [
            MULTIBOOT1_HEADER_MAGIC,
            flags,
            checksum,
            0x10_0000,
            0x10_0000,
            0,
            0,
            0x10_0040,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        image.resize(0x40, 0);
        image.extend_from_slice(code);
        image
    }

    /// What `code` sends to COM1 before it halts for good.
    fn run_protected(code: &[u8]) -> Result<Vec<u8>> {
        let config = SystemBootConfig {
            ram_bytes: 8 << 20,
            max_steps: 100,
            ..SystemBootConfig::default()
        };
        boot_system_bytes(&multiboot_kernel(code), &config).map(|r| r.stats.serial_output)
    }

    /// The instructions the emulator runs itself instead of their p-code, with
    /// 32-bit operands and addresses.
    #[test]
    fn a_multiboot_kernel_runs_in_flat_32_bit_mode() {
        #[rustfmt::skip]
        let code: &[u8] = &[
            0x66, 0xBA, 0xF8, 0x03,                         // mov dx, 0x3F8
            0xBE, 0x90, 0x00, 0x10, 0x00,                   // mov esi, message
            0xB9, 0x02, 0x00, 0x00, 0x00,                   // mov ecx, 2
            0xFC,                                           // cld
            0xF3, 0x6E,                                     // rep outsb
            0x52,                                           // push edx
            0xC7, 0x05, 0x00, 0x00, 0x20, 0x00, 7, 0, 0, 0, // mov dword [0x200000], 7
            0x31, 0xD2,                                     // xor edx, edx
            0xB8, 0x94, 0x02, 0x00, 0x00,                   // mov eax, 660
            // An address mod=0 rm=5 is absolute here, and FS is flat.
            0x64, 0xF7, 0x35, 0x00, 0x00, 0x20, 0x00,       // div dword fs:[0x200000]
            0x92,                                           // xchg eax, edx
            0x04, 0x30,                                     // add al, '0'
            0x5A,                                           // pop edx
            0xEE,                                           // out dx, al
            0xF9,                                           // stc
            0x9C,                                           // pushfd
            0xF8,                                           // clc
            0x9D,                                           // popfd
            0x19, 0xC0,                                     // sbb eax, eax
            0x24, 0x43,                                     // and al, 'C'
            0xEE,                                           // out dx, al
            0x89, 0xE0,                                     // mov eax, esp
            0x3D, 0x00, 0x00, 0x09, 0x00,                   // cmp eax, 0x90000
            0x0F, 0x94, 0xC0,                               // sete al
            0x04, 0x30,                                     // add al, '0'
            0xEE,                                           // out dx, al
            0xF4,                                           // hlt
        ];
        let mut kernel = code.to_vec();
        kernel.resize(0x50, 0);
        kernel.extend_from_slice(b"ok");
        // 660 = 94 * 7 + 2.
        assert_eq!(run_protected(&kernel).unwrap(), b"ok2C1");
    }

    /// There is no 32-bit paging, task state or change of mode. What the
    /// kernel's own tables may hold: `tests/integration/system_x86/flat32.rs`.
    #[test]
    fn what_a_multiboot_kernel_cannot_have_stops_the_run() {
        for (code, what) in [
            (
                &[0x0F, 0x22, 0xC0][..], // mov cr0, eax
                "a system instruction outside 64-bit mode",
            ),
            (
                &[0x0F, 0x00, 0xD8], // ltr ax
                "a system instruction outside 64-bit mode",
            ),
            (&[0x1E], "a segment register on the stack"), // push ds
            (
                &[0x9A, 0x40, 0, 0x10, 0, 0x10, 0], // call 0x10:0x100040
                "loading a segment from a far pointer",
            ),
        ] {
            let error = run_protected(code).unwrap_err();
            let refusal = error
                .downcast_ref::<UnsupportedGuest>()
                .unwrap_or_else(|| panic!("{code:02X?}: {error}"));
            assert!(refusal.what.contains(what), "{code:02X?}: {refusal}");
        }
    }

    /// What the guest wrote before it is often all that explains the error.
    #[test]
    fn a_run_that_ends_in_an_error_keeps_what_the_guest_wrote() {
        #[rustfmt::skip]
        let code = [
            0x66, 0xBA, 0xF8, 0x03, // mov dx, 0x3F8
            0xB0, b'K',             // mov al, 'K'
            0xEE,                   // out dx, al
            0x1E,                   // push ds, which is refused
        ];
        let error = run_protected(&code).unwrap_err();
        assert!(error.downcast_ref::<UnsupportedGuest>().is_some());
        let StoppedBoot(report) = error.downcast_ref::<StoppedBoot>().expect("a report");
        assert_eq!(report.stats.serial_output, b"K");
        assert_eq!(report.stats.instructions, 3);

        // The firmware's console.
        #[rustfmt::skip]
        let code = [
            0x48, 0x83, 0xEC, 0x28,             // sub rsp, 0x28
            0x48, 0x8B, 0x4A, 0x40,             // mov rcx, [rdx + 0x40]
            0x48, 0x8D, 0x15, 0x05, 0, 0, 0,    // lea rdx, [rip + 5]
            0xFF, 0x51, 0x08,                   // call [rcx + 8]
            0xD9, 0xF8,                         // fprem, which is refused
            b'O', 0, b'K', 0, 0, 0,
        ];
        let image = build_pe(&[(0x1000, 0x1000, code.to_vec())], 0x2000, 0x1000);
        let error = boot_system_bytes(&image, &SystemBootConfig::default()).unwrap_err();
        let StoppedBoot(report) = error.downcast_ref::<StoppedBoot>().expect("a report");
        assert_eq!(report.console_output, "OK");

        // A machine that never ran has nothing to report.
        let error = boot_system_bytes(&[], &SystemBootConfig::default()).unwrap_err();
        assert!(error.downcast_ref::<StoppedBoot>().is_none());
    }

    #[test]
    fn a_machine_that_cannot_be_built_is_an_error() {
        let kernel = multiboot_kernel(&[0xF4]);
        let boot = |config| boot_system_bytes(&kernel, &config).map(drop);
        let config = SystemBootConfig {
            max_steps: 2,
            ..SystemBootConfig::default()
        };
        assert!(boot(config.clone()).is_ok());
        for (cpus, ram_bytes, reason) in [
            (0, 64 << 20, "0 processors"),
            (2, 64 << 20, "2 processors"),
            (1, (4 << 20) - 1, "bytes of RAM"),
        ] {
            let error = boot(SystemBootConfig {
                cpus,
                ram_bytes,
                ..config.clone()
            });
            let error = error.unwrap_err().to_string();
            assert!(error.contains(reason), "{error}");
        }
        assert!(boot_system_bytes(&[], &config).is_err());
        // The format is given, but the image has another.
        let config = SystemBootConfig {
            kind: SystemBootKind::LinuxBzImage,
            ..config
        };
        assert!(boot_system_bytes(&kernel, &config).is_err());
    }

    /// Boot managers are larger than the first MiB they are loaded in, and
    /// reach devices, which are above 3 GiB.
    #[test]
    fn a_large_uefi_application_reaches_the_devices() {
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xB8, 0xF0, 0x00, 0xE0, 0xFE,       // mov eax, 0xFEE000F0
            0xC7, 0x00, 0xFF, 0x01, 0x00, 0x00, // mov dword [rax], 0x1FF
            0x8B, 0x18,                         // mov ebx, [rax]
            0x66, 0xBA, 0xF8, 0x03,             // mov dx, 0x3F8
            0x88, 0xF8,                         // mov al, bh
            0x04, 0x30,                         // add al, '0'
            0xEE,                               // out dx, al
            0xC3,                               // ret, to a HLT
        ];
        let image = build_pe(
            &[(0x1000, 5 << 20, code.to_vec())],
            0x1000 + (5 << 20),
            0x1000,
        );
        let boot = |ram_bytes| {
            let config = SystemBootConfig {
                ram_bytes,
                max_steps: 20,
                ..SystemBootConfig::default()
            };
            boot_system_bytes(&image, &config)
        };
        for ram_bytes in [64 << 20, 16 << 20] {
            let report = boot(ram_bytes).unwrap();
            assert_eq!(report.kind, SystemBootKind::UefiPe);
            assert_eq!(report.stats.serial_output, b"1");
        }
        // It ends at 6 MiB.
        assert!(boot(4 << 20).is_err());
    }
}
