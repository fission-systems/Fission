//! High-level full-system boot driver unifying UEFI disk, PE32+ EFI, Linux `bzImage`,
//! and Multiboot1 execution behind one typed safe-Rust entry point.
//!
//! Keeps all boot orchestration inside `fission-emulator` (no semantic logic in CLI)
//! and preserves `#![forbid(unsafe_code)]` even when `--features jit` is enabled.

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

use crate::arch::ArchInfo;
use crate::core::Emulator;
use crate::pcode::state::MachineState;
use crate::system::boot::{
    BzImageHeader, MultibootHeader, Pe32PlusEntry, load_linux_bzimage, load_multiboot1,
    load_pe32_plus_image, prepare_uefi_disk_boot,
};
use crate::system::devices::MemoryDisk;
use crate::system::devices::ata::SECTOR_SIZE;
use crate::system::env::SystemEnv;
use crate::system::machine::{PcMachine, SystemBusRamAdapter};
use crate::system::mode_switch::{DecodeWidth, ModeSwitcher};
use crate::system::runner::{SystemRunStats, SystemRunner};
use crate::system::x86::{X86SystemState, cr0};

const DEFAULT_UEFI_LOAD_BASE: u64 = 0x0010_0000;
const DEFAULT_UEFI_PROTO_BASE: u64 = 0x000E_2000;
const DEFAULT_UEFI_STACK_TOP: u64 = 0x0009_0000;
const DEFAULT_UEFI_RETURN_SENTINEL: u64 = 0x000F_0000;

/// Supported full-system boot image formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemBootKind {
    /// Detect format from image headers (`bzImage` → PE32+ → Multiboot1 → GPT/ESP disk).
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
    pub ram_bytes: u64,
    pub cpus: u16,
    pub max_steps: u64,
    pub cycles_per_instruction: u64,
    pub cmdline: String,
    pub initrd: Option<Vec<u8>>,
    pub use_jit: bool,
    pub jit_slab_bytes: usize,
    pub jit_hot_threshold: u32,
}

impl Default for SystemBootConfig {
    fn default() -> Self {
        Self {
            kind: SystemBootKind::Auto,
            ram_bytes: 64 * 1024 * 1024,
            cpus: 2,
            max_steps: 100_000,
            cycles_per_instruction: 1000,
            cmdline: String::new(),
            initrd: None,
            use_jit: true,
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

/// Auto-detect boot format from raw guest image bytes.
pub fn detect_boot_kind(image: &[u8]) -> SystemBootKind {
    if BzImageHeader::parse(image).is_ok() {
        SystemBootKind::LinuxBzImage
    } else if Pe32PlusEntry::parse(image).is_ok() {
        SystemBootKind::UefiPe
    } else if MultibootHeader::find(image).is_ok() {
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

fn build_emulator(
    shared: Arc<Mutex<PcMachine>>,
    name: &str,
    lang: &str,
    is_64bit: bool,
    image_base: u64,
    entry_point: u64,
    image_size: u64,
) -> Result<Emulator> {
    let env = SystemEnv::from_shared(Arc::clone(&shared));
    let binary = LoadedBinaryBuilder::new(name.into(), DataBuffer::Heap(vec![0x90]))
        .format("raw")
        .is_64bit(is_64bit)
        .image_base(image_base)
        .entry_point(entry_point)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: image_base,
            virtual_size: image_size.max(1),
            file_offset: 0,
            file_size: 1,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .arch_spec(lang)
        .build()?;
    let load_spec = binary
        .load_spec()
        .ok_or_else(|| anyhow::anyhow!("missing load spec for {lang}"))?
        .clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no SLEIGH frontend available for {lang}"))?;
    let arch = ArchInfo::from_language_id(lang, Some(&binary))?;
    let mut state = MachineState::new();
    state.system_ram = Some(Arc::new(SystemBusRamAdapter::new(shared)));
    Emulator::new(state, binary, sleigh, arch, Box::new(env))
}

/// Load and execute a guest image (`UefiDisk`, `UefiPe`, `LinuxBzImage`, or `Multiboot1`)
/// on [`PcMachine::standard_modern`] with `ModeSwitcher`, `#PF` IDT delivery, and
/// optional `fission-jit` acceleration (`--features jit`).
pub fn boot_system_bytes(image: &[u8], cfg: &SystemBootConfig) -> Result<SystemBootReport> {
    if image.is_empty() {
        bail!("cannot boot empty guest image");
    }
    let resolved = match cfg.kind {
        SystemBootKind::Auto => detect_boot_kind(image),
        explicit => explicit,
    };
    let ram_bytes = cfg.ram_bytes.max(0x0040_0000);
    let disk_sectors = image.len().div_ceil(SECTOR_SIZE).max(128) as u64;
    let (mut machine, _ids, uefi_env, uefi_fw) =
        PcMachine::standard_modern(ram_bytes, cfg.cpus, disk_sectors)?;

    let mut boot_path = None;
    let (entry_pc, lang, is_64bit, width, uefi_opt, regs): (
        u64,
        &'static str,
        bool,
        DecodeWidth,
        Option<Arc<Mutex<crate::system::boot::UefiFirmware>>>,
        Vec<(&'static str, u64)>,
    ) = match resolved {
        SystemBootKind::UefiPe => {
            machine.cpu.cr0 &= !cr0::PG;
            let loaded = load_pe32_plus_image(&mut machine.bus, image, DEFAULT_UEFI_LOAD_BASE)?;
            machine
                .bus
                .write_phys_u64(DEFAULT_UEFI_STACK_TOP, DEFAULT_UEFI_RETURN_SENTINEL);
            (
                loaded.entry_point,
                "x86:LE:64:default",
                true,
                DecodeWidth::Bits64,
                Some(Arc::new(Mutex::new(uefi_fw))),
                vec![
                    ("RSP", DEFAULT_UEFI_STACK_TOP),
                    ("RCX", 1),
                    ("RDX", uefi_env.system_table),
                ],
            )
        }
        SystemBootKind::UefiDisk => {
            machine.cpu.cr0 &= !cr0::PG;
            let disk = Box::new(MemoryDisk::from_bytes(image.to_vec()));
            let plan = prepare_uefi_disk_boot(
                disk,
                &mut machine.bus,
                uefi_env,
                uefi_fw,
                DEFAULT_UEFI_LOAD_BASE,
                DEFAULT_UEFI_PROTO_BASE,
            )?;
            boot_path = Some(plan.boot_path);
            machine
                .bus
                .write_phys_u64(DEFAULT_UEFI_STACK_TOP, DEFAULT_UEFI_RETURN_SENTINEL);
            (
                plan.image.entry_point,
                "x86:LE:64:default",
                true,
                DecodeWidth::Bits64,
                Some(Arc::new(Mutex::new(plan.firmware))),
                vec![
                    ("RSP", DEFAULT_UEFI_STACK_TOP),
                    ("RCX", 1),
                    ("RDX", plan.uefi_env.system_table),
                ],
            )
        }
        SystemBootKind::LinuxBzImage => {
            let plan = load_linux_bzimage(
                &mut machine.bus,
                image,
                &cfg.cmdline,
                cfg.initrd.as_deref(),
                ram_bytes,
            )?;
            machine.cpu = X86SystemState::long_mode_flat(plan.cr3);
            (
                plan.entry_rip,
                "x86:LE:64:default",
                true,
                DecodeWidth::Bits64,
                None,
                vec![("RSP", plan.stack_top), ("RSI", plan.boot_params_rsi)],
            )
        }
        SystemBootKind::Multiboot1 => {
            let plan = load_multiboot1(&mut machine.bus, image, &cfg.cmdline, ram_bytes)?;
            machine.cpu.cr0 = cr0::PE | cr0::ET;
            machine.cpu.msrs.efer = 0;
            machine.cpu.cs = crate::system::x86::SegmentCache {
                selector: 0x08,
                base: 0,
                limit: 0xFFFF_FFFF,
                access: 0xC09A,
            };
            (
                u64::from(plan.entry_eip),
                "x86:LE:32:default",
                false,
                DecodeWidth::Bits32,
                None,
                vec![
                    ("EAX", u64::from(plan.magic_eax)),
                    ("EBX", u64::from(plan.info_ebx)),
                    ("ESP", DEFAULT_UEFI_STACK_TOP),
                ],
            )
        }
        SystemBootKind::Auto => unreachable!(),
    };

    let shared = Arc::new(Mutex::new(machine));
    let mut emu = build_emulator(
        Arc::clone(&shared),
        "guest.bin",
        lang,
        is_64bit,
        entry_pc,
        entry_pc,
        image.len() as u64,
    )?;
    for (reg, val) in regs {
        let _ = emu.write_register_u64(reg, val);
    }

    let mut runner = SystemRunner::new(Arc::clone(&shared))
        .with_mode_switcher(Arc::new(Mutex::new(ModeSwitcher::new(width))));
    runner.cycles_per_instruction = cfg.cycles_per_instruction.max(1);
    if let Some(fw) = &uefi_opt {
        runner = runner.with_uefi(Arc::clone(fw));
    }
    #[cfg(feature = "jit")]
    if cfg.use_jit && fission_jit::JitEngine::is_supported_host() {
        let session = crate::system::jit::JitSession::from_machine_state(
            &emu.state,
            cfg.jit_slab_bytes.max(64 * 1024),
            cfg.jit_hot_threshold.max(1),
        )?;
        runner = runner.with_jit(Arc::new(Mutex::new(session)));
    }

    let stats = runner.run(&mut emu, cfg.max_steps)?;
    let console_output = uefi_opt
        .map(|fw| {
            fw.lock()
                .expect("UefiFirmware lock poisoned")
                .console_output()
                .to_string()
        })
        .unwrap_or_default();
    let vga_lines = shared.lock().expect("PcMachine lock poisoned").vga_lines();

    Ok(SystemBootReport {
        kind: resolved,
        entry_pc,
        stats,
        console_output,
        vga_lines,
        boot_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::boot::linux_bzimage::KERNEL_LOAD_ADDR;
    use crate::system::boot::multiboot::MULTIBOOT1_HEADER_MAGIC;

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
        bz[0x1FE..0x200].copy_from_slice(&0xAA55u16.to_le_bytes());
        bz[0x201] = 0x70;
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
}
