//! Direct OS kernel boot loaders (cleanroom, pure Rust).

pub mod linux_bzimage;
pub mod multiboot;
pub mod uefi_stub;

pub use linux_bzimage::{
    BzImageError, BzImageHeader, E820Entry, LinuxBootPlan, load_linux_bzimage,
};
pub use multiboot::{
    MULTIBOOT1_BOOTLOADER_MAGIC, MULTIBOOT1_HEADER_MAGIC, MultibootError, MultibootHeader,
    MultibootPlan, load_multiboot1,
};
pub use uefi_stub::{
    ACPI_20_TABLE_GUID, EFI_BOOT_SERVICES_SIG, EFI_RUNTIME_SERVICES_SIG, EFI_SYSTEM_TABLE_SIG,
    Pe32PlusEntry, UefiError, UefiTableLayout, install_uefi_tables,
};
