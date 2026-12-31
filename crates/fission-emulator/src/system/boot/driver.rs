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
use crate::system::boot::linux_bzimage::{
    PD_ADDR, PDPT_ADDR, PML4_ADDR, install_identity_4g_page_tables,
};
use crate::system::boot::{
    BzImageHeader, MultibootHeader, Pe32PlusEntry, install_loaded_image_protocol,
    load_linux_bzimage, load_multiboot1, load_pe32_plus_image, prepare_uefi_disk_boot,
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
/// Win64 / UEFI x86-64 ABI entry `RSP`: `call efi_main` pushes an 8-byte return
/// address onto a 16-byte-aligned frame, so `RSP % 16 == 8` at function entry.
const DEFAULT_UEFI_ENTRY_RSP: u64 = DEFAULT_UEFI_STACK_TOP - 8;
const DEFAULT_UEFI_RETURN_SENTINEL: u64 = 0x000F_0000;

fn install_uefi_entry_stack(bus: &mut crate::system::bus::SystemBus) -> Result<u64> {
    // Place `hlt` at the return sentinel so returning from efi_main halts cleanly.
    bus.write_phys_bytes(DEFAULT_UEFI_RETURN_SENTINEL, &[0xF4])?;
    bus.write_phys_u64(DEFAULT_UEFI_ENTRY_RSP, DEFAULT_UEFI_RETURN_SENTINEL);
    Ok(DEFAULT_UEFI_ENTRY_RSP)
}

fn enable_uefi_identity_paging(machine: &mut PcMachine) {
    // UEFI 2.70 §2.3.4 mandates x86-64 entry with paging enabled (CR0.PG=1)
    // and an identity-mapped 4-level CR3 covering RAM and MMIO (0..4 GiB).
    install_identity_4g_page_tables(&mut machine.bus, PML4_ADDR, PDPT_ADDR, PD_ADDR);
    machine.cpu = X86SystemState::long_mode_flat(PML4_ADDR);
}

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
    let (mut machine, _ids, uefi_env, mut uefi_fw) =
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
            enable_uefi_identity_paging(&mut machine);
            let loaded = load_pe32_plus_image(&mut machine.bus, image, DEFAULT_UEFI_LOAD_BASE)?;
            install_loaded_image_protocol(
                &mut uefi_fw,
                &mut machine.bus,
                DEFAULT_UEFI_PROTO_BASE,
                uefi_env.system_table,
                loaded.image_base,
                u64::from(loaded.size_of_image),
            )?;
            let entry_rsp = install_uefi_entry_stack(&mut machine.bus)?;
            (
                loaded.entry_point,
                "x86:LE:64:default",
                true,
                DecodeWidth::Bits64,
                Some(Arc::new(Mutex::new(uefi_fw))),
                vec![
                    ("RSP", entry_rsp),
                    ("RCX", 1),
                    ("RDX", uefi_env.system_table),
                    ("CR0", machine.cpu.cr0),
                    ("CR3", machine.cpu.cr3),
                    ("CR4", machine.cpu.cr4),
                ],
            )
        }
        SystemBootKind::UefiDisk => {
            enable_uefi_identity_paging(&mut machine);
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
            let entry_rsp = install_uefi_entry_stack(&mut machine.bus)?;
            (
                plan.image.entry_point,
                "x86:LE:64:default",
                true,
                DecodeWidth::Bits64,
                Some(Arc::new(Mutex::new(plan.firmware))),
                vec![
                    ("RSP", entry_rsp),
                    ("RCX", 1),
                    ("RDX", plan.uefi_env.system_table),
                    ("CR0", machine.cpu.cr0),
                    ("CR3", machine.cpu.cr3),
                    ("CR4", machine.cpu.cr4),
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
            machine.cpu.gdtr.base = plan.gdt_base;
            machine.cpu.gdtr.limit = plan.gdt_limit;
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
            machine.cpu.cr4 = 0;
            machine.cpu.msrs.efer = 0;
            machine.cpu.cs = crate::system::x86::SegmentCache {
                selector: 0x08,
                base: 0,
                limit: 0xFFFF_FFFF,
                access: 0xC09A,
            };
            let data = crate::system::x86::SegmentCache {
                selector: 0x10,
                base: 0,
                limit: 0xFFFF_FFFF,
                access: 0xC092,
            };
            machine.cpu.ds = data;
            machine.cpu.es = data;
            machine.cpu.fs = data;
            machine.cpu.gs = data;
            machine.cpu.ss = data;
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
        // 1) Linux bzImage (64-bit, CR0.PG=1 2 MiB huge pages): verify SGDT exposes the
        //    boot GDT (base=0x500, limit=31), print 'L' (or 'E' on mismatch), & power off.
        let mut payload = vec![0x90u8; 0x260];
        #[rustfmt::skip]
        let code64: &[u8] = &[
            0x48, 0x83, 0xEC, 0x10,       // sub rsp, 16
            0x0F, 0x01, 0x04, 0x24,       // sgdt [rsp]
            0xB0, b'E',                   // mov al, 'E'
            0x66, 0x83, 0x3C, 0x24, 0x1F, // cmp word [rsp], 0x1F
            0x75, 0x0D,                   // jne out_char
            0x48, 0x81, 0x7C, 0x24, 0x02, 0x00, 0x05, 0x00, 0x00, // cmp qword [rsp+2], 0x500
            0x75, 0x02,                   // jne out_char
            0xB0, b'L',                   // mov al, 'L'
            // out_char:
            0x66, 0xBA, 0xF8, 0x03,       // mov dx, 0x3F8
            0xEE,                         // out dx, al
            0x66, 0xBA, 0x04, 0x06,       // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,       // mov ax, 0x2000
            0x66, 0xEF,                   // out dx, ax
            0xF4,                         // hlt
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

    #[test]
    fn driver_boots_clang_uefi_pe_and_gpt_disk_with_jit_if_available() {
        use std::process::Command;

        let tool_ok = |name: &str| {
            Command::new(name)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        };
        if !tool_ok("clang") || !tool_ok("lld-link") {
            return;
        }

        let dir = std::env::temp_dir().join(format!("fission_drv_uefi_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let c_path = dir.join("drv.c");
        let obj_path = dir.join("drv.obj");
        let efi_path = dir.join("drv.efi");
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
        std::fs::write(&c_path, src).unwrap();
        let cc = Command::new("clang")
            .args([
                "-target",
                "x86_64-unknown-windows",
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
        let ld = Command::new("lld-link")
            .args([
                "/subsystem:efi_application",
                "/entry:efi_main",
                "/nodefaultlib",
            ])
            .arg(format!("/out:{}", efi_path.display()))
            .arg(&obj_path)
            .output()
            .unwrap();
        assert!(
            ld.status.success(),
            "lld-link failed: {}",
            String::from_utf8_lossy(&ld.stderr)
        );
        let efi_bytes = std::fs::read(&efi_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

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
        let disk = crate::system::boot::esp::build_synthetic_gpt_fat32_disk(&efi_bytes);
        let disk_report = boot_system_bytes(&disk, &cfg).unwrap();
        assert_eq!(disk_report.kind, SystemBootKind::UefiDisk);
        assert!(disk_report.stats.powered_off, "disk_report={disk_report:?}");
        assert_eq!(disk_report.console_output, "DRV EFI OK\n");
        assert_eq!(disk_report.stats.uefi_calls, 2);
        assert!(disk_report.boot_path.is_some());
    }

    #[test]
    fn driver_clang_uefi_events_timers_and_nvram_if_available() {
        use std::process::Command;
        let has_clang = Command::new("clang")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        let has_lld = Command::new("lld-link")
            .arg("/version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_clang || !has_lld {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "fission_drv_uefi_ev_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let c_path = dir.join("ev.c");
        let obj_path = dir.join("ev.obj");
        let efi_path = dir.join("ev.efi");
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
        std::fs::write(&c_path, src).unwrap();
        let cc = Command::new("clang")
            .args([
                "-target",
                "x86_64-unknown-windows",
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
        let ld = Command::new("lld-link")
            .args([
                "/subsystem:efi_application",
                "/entry:efi_main",
                "/nodefaultlib",
            ])
            .arg(format!("/out:{}", efi_path.display()))
            .arg(&obj_path)
            .output()
            .unwrap();
        assert!(
            ld.status.success(),
            "lld-link failed: {}",
            String::from_utf8_lossy(&ld.stderr)
        );
        let efi_bytes = std::fs::read(&efi_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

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

    #[test]
    fn driver_uefi_pe_enters_with_win64_rsp_and_loaded_image() {
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x54..0x56].copy_from_slice(&0x00F0u16.to_le_bytes()); // SizeOfOptionalHeader
        let opt = 0x58usize;
        pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        pe[opt + 16..opt + 20].copy_from_slice(&0x200u32.to_le_bytes()); // entry_rva
        pe[opt + 24..opt + 32].copy_from_slice(&DEFAULT_UEFI_LOAD_BASE.to_le_bytes());
        pe[opt + 56..opt + 60].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfImage
        pe[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
        pe[opt + 68..opt + 70].copy_from_slice(&10u16.to_le_bytes()); // EFI Application

        let guid_addr = DEFAULT_UEFI_LOAD_BASE + 0x300;
        pe[0x300..0x310].copy_from_slice(&crate::system::boot::EFI_LOADED_IMAGE_GUID);

        // Build code verifying:
        // 1) entry RSP % 16 == 8 (Win64 ABI / UEFI 2.70 §2.3.4)
        // 2) BS->HandleProtocol(ImageHandle, &EFI_LOADED_IMAGE_GUID, &li) == EFI_SUCCESS
        // 3) li->{SystemTable, DeviceHandle=1, FilePath!=0, ImageBase} match
        let mut code = Vec::new();
        let mut fail_jumps = Vec::new();
        let emit_jcc_fail = |code: &mut Vec<u8>, jumps: &mut Vec<usize>, op: u8| {
            code.push(op);
            jumps.push(code.len());
            code.push(0);
        };
        code.extend_from_slice(&[0x48, 0x89, 0xE0]); // mov rax, rsp
        code.extend_from_slice(&[0x83, 0xE0, 0x0F]); // and eax, 0x0F
        code.extend_from_slice(&[0x83, 0xF8, 0x08]); // cmp eax, 8
        emit_jcc_fail(&mut code, &mut fail_jumps, 0x75); // jne fail
        // Verify UEFI 2.70 §2.3.4 identity paging: CR0.PG == 1 and CR3 == PML4_ADDR (0x1000).
        code.extend_from_slice(&[0x0F, 0x20, 0xC0]); // mov rax, cr0
        code.extend_from_slice(&[0xA9, 0x00, 0x00, 0x00, 0x80]); // test eax, 0x8000_0000
        emit_jcc_fail(&mut code, &mut fail_jumps, 0x74); // je fail
        code.extend_from_slice(&[0x0F, 0x20, 0xD8]); // mov rax, cr3
        code.extend_from_slice(&[0x48, 0x3D, 0x00, 0x10, 0x00, 0x00]); // cmp rax, 0x1000
        emit_jcc_fail(&mut code, &mut fail_jumps, 0x75); // jne fail
        code.extend_from_slice(&[0x49, 0x89, 0xD4]); // mov r12, rdx (SystemTable)
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 0x28 (32B shadow + align)
        code.extend_from_slice(&[0x48, 0xBA]); // mov rdx, guid_addr
        code.extend_from_slice(&guid_addr.to_le_bytes());
        code.extend_from_slice(&[0x4C, 0x8D, 0x44, 0x24, 0x20]); // lea r8, [rsp+0x20]
        code.extend_from_slice(&[0x49, 0x8B, 0x44, 0x24, 0x60]); // mov rax, [r12+0x60]
        code.extend_from_slice(&[0xFF, 0x90, 0x98, 0x00, 0x00, 0x00]); // call [rax+0x98]
        code.extend_from_slice(&[0x48, 0x85, 0xC0]); // test rax, rax
        emit_jcc_fail(&mut code, &mut fail_jumps, 0x75); // jnz fail
        code.extend_from_slice(&[0x48, 0x8B, 0x4C, 0x24, 0x20]); // mov rcx, [rsp+0x20]
        code.extend_from_slice(&[0x4C, 0x39, 0x61, 0x10]); // cmp [rcx+0x10], r12
        emit_jcc_fail(&mut code, &mut fail_jumps, 0x75);
        code.extend_from_slice(&[0x48, 0x83, 0x79, 0x18, 0x01]); // cmp qword [rcx+0x18], 1
        emit_jcc_fail(&mut code, &mut fail_jumps, 0x75);
        code.extend_from_slice(&[0x48, 0x83, 0x79, 0x20, 0x00]); // cmp qword [rcx+0x20], 0
        emit_jcc_fail(&mut code, &mut fail_jumps, 0x74); // je fail
        code.extend_from_slice(&[0x48, 0x81, 0x79, 0x40]); // cmp qword [rcx+0x40], DEFAULT_UEFI_LOAD_BASE
        code.extend_from_slice(&(DEFAULT_UEFI_LOAD_BASE as u32).to_le_bytes());
        emit_jcc_fail(&mut code, &mut fail_jumps, 0x75);
        code.extend_from_slice(&[0xB0, b'O', 0xEB, 0x02]); // mov al, 'O'; jmp emit
        let fail_off = code.len();
        for pos in fail_jumps {
            code[pos] = (fail_off - (pos + 1)) as u8;
        }
        code.extend_from_slice(&[0xB0, b'E']); // mov al, 'E'
        code.extend_from_slice(&[0x66, 0xBA, 0xF8, 0x03, 0xEE]); // out 0x3F8, al
        code.extend_from_slice(&[0x66, 0xBA, 0x04, 0x06, 0x66, 0xB8, 0x00, 0x20, 0x66, 0xEF]); // out 0x604, 0x2000
        code.push(0xF4); // hlt
        pe[0x200..0x200 + code.len()].copy_from_slice(&code);

        let cfg = SystemBootConfig {
            ram_bytes: 16 * 1024 * 1024,
            max_steps: 256,
            use_jit: false,
            ..Default::default()
        };
        let report = boot_system_bytes(&pe, &cfg).unwrap();
        assert_eq!(report.kind, SystemBootKind::UefiPe);
        assert!(report.stats.powered_off, "report={report:?}");
        assert_eq!(report.stats.serial_output, b"O");
        assert_eq!(report.stats.uefi_calls, 1);
    }
}
