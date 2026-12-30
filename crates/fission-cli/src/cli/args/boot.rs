//! Arguments for `fission_cli boot` (full-system OS/firmware boot driver).

use clap::{Args, ValueEnum};
use std::path::PathBuf;

/// Guest boot format passed to `fission_emulator::system::boot_system_file`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum BootFormatArg {
    /// Detect format from headers (`bzImage`, PE32+, Multiboot1, or GPT/FAT32 ESP disk).
    #[default]
    Auto,
    /// Raw GPT disk image carrying a FAT32 EFI System Partition.
    UefiDisk,
    /// Standalone 64-bit PE32+ UEFI application (`bootmgfw.efi`, Linux EFI stub, ...).
    UefiPe,
    /// Linux x86 `bzImage` (`HdrS`).
    Bzimage,
    /// Multiboot1 kernel image (`0x1BADB002`).
    Multiboot1,
}

/// `fission_cli boot`: boot a guest OS/firmware image on `PcMachine::standard_modern`.
#[derive(Args, Clone, Debug, PartialEq, Eq)]
pub struct BootArgs {
    /// Path to the guest image (`bootmgfw.efi`, GPT disk image, `bzImage`, or Multiboot1 ELF/bin).
    pub image: PathBuf,

    /// Boot protocol format (defaults to auto-detection from image headers).
    #[arg(long, value_enum, default_value_t = BootFormatArg::Auto)]
    pub format: BootFormatArg,

    /// Guest RAM size in MiB.
    #[arg(long, default_value_t = 64)]
    pub ram_mib: u64,

    /// Virtual CPU count. One processor is modelled; any other count is an error.
    #[arg(long, default_value_t = 1)]
    pub cpus: u16,

    /// Steps before stopping: guest instructions, firmware calls, and one
    /// instruction's time spent halted each count as one.
    #[arg(long, default_value_t = 100_000)]
    pub max_steps: u64,

    /// Machine time per guest instruction in nanoseconds, for the platform timers.
    #[arg(long, default_value_t = 1000)]
    pub cycles_per_instruction: u64,

    /// Optional kernel command line (`bzImage` / Multiboot1).
    #[arg(long, default_value = "")]
    pub cmdline: String,

    /// Optional initrd image path (`bzImage`).
    #[arg(long)]
    pub initrd: Option<PathBuf>,

    /// Offer the guest's code to `fission-jit` (needs a `--features jit` build).
    /// No effect today: a booted guest has its memory on the machine's bus,
    /// where compiled code does not run, so every boot is interpreted.
    #[arg(long, default_value_t = false)]
    pub jit: bool,

    /// JIT code slab size in KiB (when `--jit` is enabled).
    #[arg(long, default_value_t = 2048)]
    pub jit_slab_kib: usize,

    /// Hot-block hit threshold before JIT compilation (when `--jit` is enabled).
    #[arg(long, default_value_t = 8)]
    pub jit_hot_threshold: u32,

    /// Emit machine-readable JSON output.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}
