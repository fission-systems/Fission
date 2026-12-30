//! Boot loaders and firmware for the system emulator (cleanroom, pure Rust).
//!
//! - [`linux_bzimage`]: Linux 64-bit boot protocol, straight into the kernel.
//! - [`multiboot`]: Multiboot 1 images with load addresses in their header.
//! - UEFI 2.70: [`esp`] finds the boot loader on a GPT disk, [`pe_image`]
//!   loads it, [`uefi_tables`] builds what it sees in memory, and the runner
//!   passes its calls to [`uefi_dispatch`].
//!
//! A loader returns an error for an image it cannot load as the image asks.
//!
//! # What the UEFI firmware does not do
//!
//! Every function pointer in the tables can be called. One that is not
//! implemented returns `EFI_UNSUPPORTED` and counts in
//! [`UefiFirmware::unsupported_calls`]:
//!
//! - events and timers, driver and image services (`LoadImage`, `StartImage`,
//!   `Exit`), installing protocols, monotonic counters, capsules;
//! - `SetVirtualAddressMap` and `ConvertPointer`: runtime services must be
//!   called with the memory map's physical addresses mapped one to one, or
//!   through any mapping of the trap page the caller makes itself;
//! - writing, deleting and describing files (`GetInfo`), and directories other
//!   than the root; authenticated variables;
//! - console and graphics modes: there is one of each and it cannot be set.
//!
//! There is one handle, [`EFI_HANDLE`], no device paths and no watchdog. After
//! `ExitBootServices` only the runtime services answer; a call of a function
//! that has no status to refuse with (`CopyMem`) stops the run with
//! [`UefiCallError`]. Pointers go through the caller's page tables.

pub mod esp;
mod guest_memory;
pub mod linux_bzimage;
pub mod memory_map;
pub mod multiboot;
pub mod pe_image;
#[cfg(test)]
mod test_images;
pub mod uefi_dispatch;
pub mod uefi_services;
pub mod uefi_tables;

pub use esp::{
    EFI_SYSTEM_PARTITION_GUID, EfiDiskBootPlan, EspError, Fat32Volume, GPT_SIGNATURE, GptPartition,
    find_esp, load_efi_boot_image, parse_gpt, prepare_uefi_disk_boot,
};
pub use guest_memory::BadGuestAddress;
pub use linux_bzimage::{
    BzImageError, BzImageHeader, E820Entry, LinuxBootPlan, load_linux_bzimage,
};
pub use memory_map::{
    EFI_MEMORY_DESCRIPTOR_SIZE, EFI_MEMORY_DESCRIPTOR_VERSION, EfiMemoryDescriptor, PhysMemoryMap,
};
pub use multiboot::{
    MULTIBOOT1_BOOTLOADER_MAGIC, MULTIBOOT1_HEADER_MAGIC, MultibootError, MultibootHeader,
    MultibootPlan, load_multiboot1,
};
pub use pe_image::{LoadedPeImage, Pe32PlusEntry, UefiError, load_pe32_plus_image};
pub use uefi_dispatch::{UEFI_TRAP_BASE, UefiCallError, UefiServiceId, dispatch_uefi_call};
pub use uefi_services::{
    EFI_BAD_BUFFER_SIZE, EFI_BLOCK_IO_GUID, EFI_BUFFER_TOO_SMALL, EFI_DEVICE_ERROR, EFI_GOP_GUID,
    EFI_HANDLE, EFI_INVALID_PARAMETER, EFI_LOADED_IMAGE_GUID, EFI_MEDIA_CHANGED, EFI_NOT_FOUND,
    EFI_NOT_READY, EFI_OUT_OF_RESOURCES, EFI_SIMPLE_FILE_SYSTEM_GUID, EFI_SUCCESS, EFI_UNSUPPORTED,
    EFI_VOLUME_CORRUPTED, EFI_WRITE_PROTECTED, UefiFirmware,
};
pub use uefi_tables::{
    ACPI_20_TABLE_GUID, EFI_BOOT_SERVICES_SIG, EFI_RUNTIME_SERVICES_SIG, EFI_SYSTEM_TABLE_SIG,
    GopMode, UefiInstalledEnv, install_block_io_protocol, install_loaded_image_protocol,
    install_simple_fs_protocol, install_uefi_dispatch_env,
};

use crate::system::bus::{BusError, SystemBus};

/// Zero `len` bytes of RAM at `start`.
fn zero(bus: &mut SystemBus, start: u64, len: u64) -> Result<(), BusError> {
    let zeros = [0u8; 4096];
    for offset in (0..len).step_by(zeros.len()) {
        let chunk = (len - offset).min(zeros.len() as u64) as usize;
        bus.load_phys_bytes(start + offset, &zeros[..chunk])?;
    }
    Ok(())
}
