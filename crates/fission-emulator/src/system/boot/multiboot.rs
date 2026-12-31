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

/// Load a Multiboot1 image (ELF32 `PT_LOAD` segments or a.out kludge) into `bus`.
pub fn load_multiboot1(
    bus: &mut SystemBus,
    image: &[u8],
    cmdline: &str,
    ram_bytes: u64,
) -> Result<MultibootPlan, MultibootError> {
    let header = MultibootHeader::find(image)?;
    let entry_eip = if (header.flags & FLAG_AOUT_KLUDGE) != 0 {
        load_aout_kludge(bus, image, &header)?
    } else if image.starts_with(b"\x7FELF") {
        load_elf32_segments(bus, image)?
    } else {
        return Err(MultibootError::MissingLoadAddresses);
    };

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
        entry_eip,
        header,
        magic_eax: MULTIBOOT1_BOOTLOADER_MAGIC,
        info_ebx: MULTIBOOT_INFO_ADDR as u32,
    })
}

fn zero_phys_range(bus: &mut SystemBus, start: u64, end: u64) -> Result<(), MultibootError> {
    const MAX_ZERO_FILL_BYTES: u64 = 256 * 1024 * 1024;
    if end < start || (end - start) > MAX_ZERO_FILL_BYTES {
        return Err(MultibootError::InvalidRange);
    }
    let mut cur = start;
    let zeros = [0u8; 4096];
    while cur < end {
        let chunk = ((end - cur) as usize).min(zeros.len());
        bus.load_phys_bytes(cur, &zeros[..chunk])?;
        cur += chunk as u64;
    }
    Ok(())
}

fn load_aout_kludge(
    bus: &mut SystemBus,
    image: &[u8],
    header: &MultibootHeader,
) -> Result<u32, MultibootError> {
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
    if header.bss_end_addr != 0 {
        let bss_start = u64::from(header.load_addr)
            .checked_add(load_len as u64)
            .ok_or(MultibootError::InvalidRange)?;
        zero_phys_range(bus, bss_start, u64::from(header.bss_end_addr))?;
    }
    Ok(header.entry_addr)
}

fn load_elf32_segments(bus: &mut SystemBus, image: &[u8]) -> Result<u32, MultibootError> {
    const PT_LOAD: u32 = 1;
    // ELF32 little-endian header validation.
    if image.len() < 52 || image[4] != 1 || image[5] != 1 {
        return Err(MultibootError::InvalidRange);
    }
    let u16_at = |o: usize| u16::from_le_bytes([image[o], image[o + 1]]);
    let u32_at =
        |o: usize| u32::from_le_bytes([image[o], image[o + 1], image[o + 2], image[o + 3]]);
    let entry = u32_at(24);
    let phoff = u32_at(28) as usize;
    let phentsize = u16_at(42) as usize;
    let phnum = u16_at(44) as usize;
    if phentsize < 32 {
        return Err(MultibootError::InvalidRange);
    }
    let mut loaded_any = false;
    for i in 0..phnum {
        let off = i
            .checked_mul(phentsize)
            .and_then(|d| phoff.checked_add(d))
            .ok_or(MultibootError::InvalidRange)?;
        if off + 32 > image.len() {
            return Err(MultibootError::InvalidRange);
        }
        if u32_at(off) != PT_LOAD {
            continue;
        }
        let p_offset = u32_at(off + 4) as usize;
        let p_paddr = u64::from(u32_at(off + 12));
        let p_filesz = u32_at(off + 16) as usize;
        let p_memsz = u32_at(off + 20) as usize;
        if p_memsz < p_filesz {
            return Err(MultibootError::InvalidRange);
        }
        let end = p_offset
            .checked_add(p_filesz)
            .filter(|&e| e <= image.len())
            .ok_or(MultibootError::InvalidRange)?;
        if p_filesz > 0 {
            bus.load_phys_bytes(p_paddr, &image[p_offset..end])?;
        }
        if p_memsz > p_filesz {
            let bss_start = p_paddr
                .checked_add(p_filesz as u64)
                .ok_or(MultibootError::InvalidRange)?;
            let bss_end = p_paddr
                .checked_add(p_memsz as u64)
                .ok_or(MultibootError::InvalidRange)?;
            zero_phys_range(bus, bss_start, bss_end)?;
        }
        loaded_any = true;
    }
    if !loaded_any {
        return Err(MultibootError::InvalidRange);
    }
    Ok(entry)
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

    #[test]
    fn clang_multiboot1_elf32_matches_qemu_serial_output_if_available() {
        use std::process::Command;
        let has_tool = |name: &str| {
            Command::new(name)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        };
        if !has_tool("clang") || !has_tool("ld.lld") || !has_tool("qemu-system-x86_64") {
            return;
        }
        let dir = std::env::temp_dir().join(format!("fission_mb_qemu_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("kernel.c");
        let ld_path = dir.join("link.ld");
        let obj_path = dir.join("kernel.o");
        let elf_path = dir.join("kernel.elf");

        // Freestanding 32-bit Multiboot1 ELF32 kernel exercising:
        // - `.bss` zero-fill verification
        // - Direct C calls, indirect function-pointer call, loop checksum
        // - COM1 serial output (`0x3F8`)
        // - ACPI PM1a S5 poweroff (`0x604 = 0x2000`)
        let c_src = r#"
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
        let ld_src = r#"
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
        std::fs::write(&src_path, c_src).unwrap();
        std::fs::write(&ld_path, ld_src).unwrap();

        let cc = Command::new("clang")
            .args([
                "-target",
                "i686-unknown-none-elf",
                "-O2",
                "-ffreestanding",
                "-fno-stack-protector",
                "-fno-pic",
                "-c",
            ])
            .arg(&src_path)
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
        let elf_bytes = std::fs::read(&elf_path).unwrap();

        // 1) Oracle: real qemu-system-x86_64 (-machine q35 -kernel).
        let q_out = Command::new("qemu-system-x86_64")
            .args([
                "-machine",
                "q35",
                "-m",
                "16M",
                "-no-reboot",
                "-monitor",
                "none",
                "-serial",
                "stdio",
                "-display",
                "none",
                "-kernel",
            ])
            .arg(&elf_path)
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            q_out.status.success(),
            "qemu failed: {}",
            String::from_utf8_lossy(&q_out.stderr)
        );
        let qemu_serial = q_out.stdout;
        assert_eq!(qemu_serial, b"MB1=OK BSS=OK SUM=000003E8\n");

        // 2a) Subject: pure interpreter (no JIT).
        let interp_cfg = crate::system::boot::SystemBootConfig {
            kind: crate::system::boot::SystemBootKind::Multiboot1,
            ram_bytes: 16 * 1024 * 1024,
            cpus: 1,
            max_steps: 20_000,
            use_jit: false,
            ..crate::system::boot::SystemBootConfig::default()
        };
        let interp_report =
            crate::system::boot::boot_system_bytes(&elf_bytes, &interp_cfg).unwrap();
        assert!(
            interp_report.stats.powered_off,
            "interp_report={interp_report:?}"
        );
        assert_eq!(
            interp_report.stats.serial_output, qemu_serial,
            "interp diverged"
        );

        // 2b) Subject: Fission PcMachine::standard_modern + SystemRunner (with JIT if enabled).
        let cfg = crate::system::boot::SystemBootConfig {
            kind: crate::system::boot::SystemBootKind::Multiboot1,
            ram_bytes: 16 * 1024 * 1024,
            cpus: 1,
            max_steps: 20_000,
            use_jit: cfg!(feature = "jit"),
            jit_hot_threshold: 2,
            ..crate::system::boot::SystemBootConfig::default()
        };
        let report = crate::system::boot::boot_system_bytes(&elf_bytes, &cfg).unwrap();
        assert!(report.stats.powered_off, "report={report:?}");
        assert_eq!(
            report.stats.serial_output,
            qemu_serial,
            "Fission JIT COM1 output diverged from qemu-system-x86_64: got={:?} want={:?}",
            String::from_utf8_lossy(&report.stats.serial_output),
            String::from_utf8_lossy(&qemu_serial)
        );
    }

    #[test]
    fn multiboot1_rejects_oversized_bss_zero_fill_without_oom() {
        let mut img = vec![0u8; 64];
        let magic = MULTIBOOT1_HEADER_MAGIC;
        let flags = FLAG_AOUT_KLUDGE;
        let checksum = 0u32.wrapping_sub(magic.wrapping_add(flags));
        img[0..4].copy_from_slice(&magic.to_le_bytes());
        img[4..8].copy_from_slice(&flags.to_le_bytes());
        img[8..12].copy_from_slice(&checksum.to_le_bytes());
        img[12..16].copy_from_slice(&0x10_0000u32.to_le_bytes()); // header_addr
        img[16..20].copy_from_slice(&0x10_0000u32.to_le_bytes()); // load_addr
        img[20..24].copy_from_slice(&0x10_0040u32.to_le_bytes()); // load_end_addr
        img[24..28].copy_from_slice(&0xF000_0000u32.to_le_bytes()); // huge bss_end_addr
        img[28..32].copy_from_slice(&0x10_0000u32.to_le_bytes()); // entry_addr

        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x0040_0000).unwrap();
        assert!(matches!(
            load_multiboot1(&mut bus, &img, "", 0x0040_0000),
            Err(MultibootError::InvalidRange)
        ));
    }
}
