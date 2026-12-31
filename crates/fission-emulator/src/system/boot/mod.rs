//! Direct OS kernel boot loaders (cleanroom, pure Rust).

pub mod driver;
pub mod esp;
pub mod linux_bzimage;
pub mod multiboot;
pub mod uefi_dispatch;
pub mod uefi_handles;
pub mod uefi_services;
pub mod uefi_stub;

pub use driver::{
    SystemBootConfig, SystemBootKind, SystemBootReport, boot_system_bytes, boot_system_file,
    detect_boot_kind,
};

pub use esp::{
    EFI_SYSTEM_PARTITION_GUID, EfiDiskBootPlan, EspError, Fat32Volume, GPT_SIGNATURE, GptPartition,
    find_esp, load_efi_boot_image, parse_gpt, prepare_uefi_disk_boot,
};

pub use linux_bzimage::{
    BzImageError, BzImageHeader, E820Entry, LinuxBootPlan, load_linux_bzimage,
};
pub use multiboot::{
    MULTIBOOT1_BOOTLOADER_MAGIC, MULTIBOOT1_HEADER_MAGIC, MultibootError, MultibootHeader,
    MultibootPlan, load_multiboot1,
};
pub use uefi_dispatch::{
    LoadedPeImage, UEFI_TRAP_BASE, UefiInstalledEnv, UefiServiceId, attach_esp_device_paths,
    dispatch_uefi_call, encode_filepath_device_path, encode_gpt_harddrive_device_path,
    install_block_io_protocol, install_loaded_image_protocol, install_simple_fs_protocol,
    install_uefi_dispatch_env, load_pe32_plus_image,
};
pub use uefi_services::{
    EFI_BAD_BUFFER_SIZE, EFI_BLOCK_IO_GUID, EFI_BUFFER_TOO_SMALL, EFI_DEVICE_PATH_GUID,
    EFI_GOP_GUID, EFI_INVALID_PARAMETER, EFI_LOADED_IMAGE_GUID, EFI_MEDIA_CHANGED,
    EFI_MEMORY_DESCRIPTOR_SIZE, EFI_MEMORY_DESCRIPTOR_VERSION, EFI_NOT_FOUND, EFI_NOT_READY,
    EFI_OUT_OF_RESOURCES, EFI_SIMPLE_FILE_SYSTEM_GUID, EFI_SUCCESS, EFI_UNSUPPORTED,
    EfiAllocateType, EfiMemoryDescriptor, EfiMemoryType, GopMode, UefiFirmware,
};
pub use uefi_stub::{
    ACPI_20_TABLE_GUID, EFI_BOOT_SERVICES_SIG, EFI_RUNTIME_SERVICES_SIG, EFI_SYSTEM_TABLE_SIG,
    Pe32PlusEntry, UefiError, UefiTableLayout, install_uefi_tables,
};
