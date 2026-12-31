//! The UEFI 2.70 tables and protocol interfaces a guest finds in memory.
//!
//! Every function pointer in them is the address of a slot in the trap page
//! ([`UefiServiceId::trap_addr`]). A function that is not implemented points at
//! [`UefiServiceId::Unsupported`]: no slot is NULL, so calling one returns
//! `EFI_UNSUPPORTED` instead of jumping to address 0.

use crate::system::boot::esp::Fat32Volume;
use crate::system::boot::memory_map::{EFI_PAGE_SIZE, PhysMemoryMap, memory_type};
use crate::system::boot::uefi_dispatch::{UEFI_TRAP_BASE, UefiServiceId, efi_crc32};
use crate::system::boot::uefi_events::KEY_EVENT;
use crate::system::boot::uefi_services::{
    EFI_BLOCK_IO_GUID, EFI_GOP_GUID, EFI_HANDLE, EFI_LOADED_IMAGE_GUID,
    EFI_SIMPLE_FILE_SYSTEM_GUID, MEDIA_ID, UefiFirmware,
};
use crate::system::bus::{BusError, SystemBus};
use crate::system::devices::BlockBackend;
use crate::system::devices::ata::SECTOR_SIZE;

pub const EFI_SYSTEM_TABLE_SIG: u64 = 0x5453_5953_2049_4249; // "IBI SYST"
pub const EFI_BOOT_SERVICES_SIG: u64 = 0x5652_4553_544F_4F42; // "BOOTSERV"
pub const EFI_RUNTIME_SERVICES_SIG: u64 = 0x5652_4553_544E_5552; // "RUNTSERV"
const EFI_2_70_REVISION: u32 = (2 << 16) | 70;
/// Sizes in UEFI 2.70 §4.3 to §4.5.
pub(super) const SYSTEM_TABLE_SIZE: usize = 0x78;
pub(super) const BOOT_SERVICES_SIZE: usize = 0x178;
pub(super) const RUNTIME_SERVICES_SIZE: usize = 0x88;
/// `EFI_BOOT_SERVICES.Reserved`, the one slot that must be NULL.
pub(super) const BOOT_SERVICES_RESERVED: usize = 0xA0;

/// ACPI 2.0 Table GUID (`8868E871-E4F1-11D3-BC22-0080C73C8881`).
pub const ACPI_20_TABLE_GUID: [u8; 16] = [
    0x71, 0xE8, 0x68, 0x88, 0xF1, 0xE4, 0xD3, 0x11, 0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81,
];

/// Protocol revision 1.0 of Block I/O, simple file system and file protocols.
const PROTOCOL_REVISION_1: u64 = 0x0001_0000;

/// Size of `EFI_GRAPHICS_OUTPUT_MODE_INFORMATION`.
const GOP_INFO_SIZE: usize = 36;

/// Linear 32-bpp BGRA framebuffer of the Graphics Output Protocol (GOP).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GopMode {
    pub frame_buffer_base: u64,
    pub frame_buffer_size: u64,
    pub width: u32,
    pub height: u32,
    pub pixels_per_scan_line: u32,
}

impl GopMode {
    pub fn default_1024x768(fb_base: u64) -> Self {
        Self {
            frame_buffer_base: fb_base,
            frame_buffer_size: 1024 * 768 * 4,
            width: 1024,
            height: 768,
            pixels_per_scan_line: 1024,
        }
    }

    /// `EFI_GRAPHICS_OUTPUT_MODE_INFORMATION`; version 0.
    pub(super) fn info(&self) -> [u8; GOP_INFO_SIZE] {
        let mut table = [0u8; GOP_INFO_SIZE];
        put(&mut table, 4, &self.width.to_le_bytes());
        put(&mut table, 8, &self.height.to_le_bytes());
        put(&mut table, 12, &1u32.to_le_bytes()); // PixelBlueGreenRedReserved8BitPerColor
        put(&mut table, 32, &self.pixels_per_scan_line.to_le_bytes());
        table
    }

    /// Write `EFI_GRAPHICS_OUTPUT_PROTOCOL` with its one mode at `gop`.
    fn install(&self, bus: &mut SystemBus, gop: u64) -> Result<(), BusError> {
        let mode = gop + 0x40;
        let info = gop + 0x80;
        bus.load_phys_bytes(info, &self.info())?;

        // EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE; current mode 0.
        let mut table = [0u8; 40];
        put(&mut table, 0, &1u32.to_le_bytes()); // MaxMode
        put(&mut table, 8, &info.to_le_bytes());
        put(&mut table, 16, &(GOP_INFO_SIZE as u64).to_le_bytes());
        put(&mut table, 24, &self.frame_buffer_base.to_le_bytes());
        put(&mut table, 32, &self.frame_buffer_size.to_le_bytes());
        bus.load_phys_bytes(mode, &table)?;

        // Blt, at 0x10, is not implemented.
        let mut table = [0u8; 32];
        put_services(
            &mut table,
            0..0x18,
            &[
                (0x00, UefiServiceId::GopQueryMode),
                (0x08, UefiServiceId::GopSetMode),
            ],
        );
        put(&mut table, 0x18, &mode.to_le_bytes());
        bus.load_phys_bytes(gop, &table)
    }
}

/// Addresses of the installed tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UefiInstalledEnv {
    pub system_table: u64,
    pub con_out: u64,
    pub boot_services: u64,
    pub runtime_services: u64,
    pub config_table: u64,
    pub gop_protocol: u64,
}

fn put(table: &mut [u8], at: usize, value: &[u8]) {
    table[at..at + value.len()].copy_from_slice(value);
}

/// Fill the function pointers in `slots` (byte offsets): `services` where
/// given, [`UefiServiceId::Unsupported`] elsewhere.
fn put_services(
    table: &mut [u8],
    slots: std::ops::Range<usize>,
    services: &[(usize, UefiServiceId)],
) {
    for at in slots.step_by(8) {
        let service = services
            .iter()
            .find(|(offset, _)| *offset == at)
            .map_or(UefiServiceId::Unsupported, |(_, service)| *service);
        put(table, at, &service.trap_addr().to_le_bytes());
    }
}

/// Fill in `EFI_TABLE_HEADER`. The rest of the table must be complete.
fn put_header(table: &mut [u8], signature: u64) {
    let size = table.len() as u32;
    put(table, 0, &signature.to_le_bytes());
    put(table, 8, &EFI_2_70_REVISION.to_le_bytes());
    put(table, 12, &size.to_le_bytes());
    let crc = efi_crc32(table);
    put(table, 16, &crc.to_le_bytes());
}

fn boot_services() -> [u8; BOOT_SERVICES_SIZE] {
    use UefiServiceId as S;
    let mut table = [0u8; BOOT_SERVICES_SIZE];
    put_services(
        &mut table,
        0x18..BOOT_SERVICES_SIZE,
        &[
            (0x18, S::BsRaiseTpl),
            (0x20, S::BsRestoreTpl),
            (0x28, S::BsAllocatePages),
            (0x30, S::BsFreePages),
            (0x38, S::BsGetMemoryMap),
            (0x40, S::BsAllocatePool),
            (0x48, S::BsFreePool),
            (0x50, S::BsCreateEvent),
            (0x58, S::BsSetTimer),
            (0x60, S::BsWaitForEvent),
            (0x68, S::BsSignalEvent),
            (0x70, S::BsCloseEvent),
            (0x78, S::BsCheckEvent),
            (0x98, S::BsHandleProtocol),
            (0xB0, S::BsLocateHandle),
            (0xE8, S::BsExitBootServices),
            (0xF0, S::BsGetNextMonotonicCount),
            (0xF8, S::BsStall),
            (0x100, S::BsSetWatchdogTimer),
            (0x118, S::BsOpenProtocol),
            (0x120, S::BsCloseProtocol),
            (0x138, S::BsLocateHandleBuffer),
            (0x140, S::BsLocateProtocol),
            (0x158, S::BsCalculateCrc32),
            (0x160, S::BsCopyMem),
            (0x168, S::BsSetMem),
            (0x170, S::BsCreateEventEx),
        ],
    );
    put(&mut table, BOOT_SERVICES_RESERVED, &[0; 8]);
    put_header(&mut table, EFI_BOOT_SERVICES_SIG);
    table
}

fn runtime_services() -> [u8; RUNTIME_SERVICES_SIZE] {
    use UefiServiceId as S;
    let mut table = [0u8; RUNTIME_SERVICES_SIZE];
    put_services(
        &mut table,
        0x18..RUNTIME_SERVICES_SIZE,
        &[
            (0x18, S::RsGetTime),
            (0x38, S::RsSetVirtualAddressMap),
            (0x40, S::RsConvertPointer),
            (0x48, S::RsGetVariable),
            (0x50, S::RsGetNextVariableName),
            (0x58, S::RsSetVariable),
            (0x60, S::RsGetNextHighMonotonicCount),
            (0x68, S::RsResetSystem),
            (0x80, S::RsQueryVariableInfo),
        ],
    );
    put_header(&mut table, EFI_RUNTIME_SERVICES_SIG);
    table
}

/// `SetVirtualAddressMap`: turn the pointers a runtime caller follows, those of
/// `EFI_SYSTEM_TABLE` and the functions of `EFI_RUNTIME_SERVICES`, into virtual
/// addresses. One that points at memory without any, such as the boot services,
/// stays.
pub(super) fn convert_runtime_tables(
    bus: &mut SystemBus,
    system_table: u64,
    runtime_services: u64,
    convert: impl Fn(u64) -> Option<u64>,
) -> Result<(), BusError> {
    // FirmwareVendor, RuntimeServices, ConfigurationTable.
    let system_pointers = [0x18, 0x58, 0x70];
    let functions: Vec<usize> = (0x18..RUNTIME_SERVICES_SIZE).step_by(8).collect();
    for (table, size, pointers) in [
        (system_table, SYSTEM_TABLE_SIZE, &system_pointers[..]),
        (runtime_services, RUNTIME_SERVICES_SIZE, &functions[..]),
    ] {
        let mut raw = vec![0u8; size];
        bus.read_phys_bytes(table, &mut raw)?;
        for &at in pointers {
            let mut pointer = [0u8; 8];
            pointer.copy_from_slice(&raw[at..at + 8]);
            if let Some(address) = convert(u64::from_le_bytes(pointer)) {
                put(&mut raw, at, &address.to_le_bytes());
            }
        }
        put(&mut raw, 16, &[0; 4]);
        let crc = efi_crc32(&raw);
        put(&mut raw, 16, &crc.to_le_bytes());
        bus.load_phys_bytes(table, &raw)?;
    }
    Ok(())
}

/// Take `len` bytes at `start` out of the memory the guest can get.
fn claim(memory: &mut PhysMemoryMap, start: u64, len: u64, mem_type: u32) -> Result<(), BusError> {
    if memory.claim(start, len, mem_type) {
        Ok(())
    } else {
        Err(BusError::OverlappingRegion {
            kind: "UEFI firmware",
            start,
            end: start.saturating_add(len),
        })
    }
}

/// Install the firmware: its tables in the page at `table_base`, the trap page
/// at [`UEFI_TRAP_BASE`], the framebuffer `gop` describes, and a memory map of
/// all RAM on `bus` whose allocatable part is `heap_base .. + heap_size`.
///
/// The memory map describes the RAM mapped before this call. RAM outside the
/// heap stays with whoever builds the machine (page tables, boot stack, a
/// loaded image) and is never handed to the guest by an allocation.
pub fn install_uefi_dispatch_env(
    bus: &mut SystemBus,
    table_base: u64,
    rsdp_addr: u64,
    heap_base: u64,
    heap_size: u64,
    gop: GopMode,
) -> Result<(UefiInstalledEnv, UefiFirmware), BusError> {
    let mut memory = PhysMemoryMap::new(bus.ram_ranges());
    let page = EFI_PAGE_SIZE;
    if !table_base.is_multiple_of(page) {
        return Err(BusError::InvalidRange {
            start: table_base,
            len: page,
        });
    }
    if !memory.open_heap(heap_base, heap_size) {
        return Err(BusError::UnmappedRange {
            addr: heap_base,
            size: heap_size as usize,
        });
    }
    claim(
        &mut memory,
        table_base,
        page,
        memory_type::RUNTIME_SERVICES_DATA,
    )?;
    claim(
        &mut memory,
        UEFI_TRAP_BASE,
        page,
        memory_type::RUNTIME_SERVICES_CODE,
    )?;
    claim(&mut memory, rsdp_addr, 1, memory_type::ACPI_RECLAIM)?;
    bus.map_ram(gop.frame_buffer_base, gop.frame_buffer_size)?;

    // UD2: a jump into the trap page that is not a service call faults.
    bus.load_phys_bytes(UEFI_TRAP_BASE, &[0x0F, 0x0B].repeat(page as usize / 2))?;

    let system_table = table_base;
    let con_out = table_base + 0x100;
    let con_out_mode = table_base + 0x150;
    let vendor = table_base + 0x168;
    let con_in = table_base + 0x180;
    let boot_services_addr = table_base + 0x200;
    let runtime_services_addr = table_base + 0x400;
    let config_table = table_base + 0x500;
    let gop_protocol = table_base + 0x600;

    gop.install(bus, gop_protocol)?;

    // EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL. TestString accepts what OutputString
    // does; Reset and ClearScreen have nothing to do for a text capture.
    let mut table = [0u8; 0x50];
    put_services(
        &mut table,
        0..0x48,
        &[
            (0x00, UefiServiceId::ConOutNoopSuccess),
            (0x08, UefiServiceId::ConOutOutputString),
            (0x10, UefiServiceId::ConOutNoopSuccess),
            (0x30, UefiServiceId::ConOutNoopSuccess),
        ],
    );
    put(&mut table, 0x48, &con_out_mode.to_le_bytes());
    bus.load_phys_bytes(con_out, &table)?;

    // SIMPLE_TEXT_OUTPUT_MODE: one mode, light gray on black, cursor hidden.
    let mut table = [0u8; 0x18];
    put(&mut table, 0, &1u32.to_le_bytes()); // MaxMode
    put(&mut table, 8, &7u32.to_le_bytes()); // Attribute
    bus.load_phys_bytes(con_out_mode, &table)?;

    // EFI_SIMPLE_TEXT_INPUT_PROTOCOL.
    let mut table = [0u8; 0x18];
    put_services(
        &mut table,
        0..0x10,
        &[
            (0x00, UefiServiceId::ConInReset),
            (0x08, UefiServiceId::ConInReadKeyStroke),
        ],
    );
    put(&mut table, 0x10, &KEY_EVENT.to_le_bytes());
    bus.load_phys_bytes(con_in, &table)?;

    bus.load_phys_bytes(boot_services_addr, &boot_services())?;
    bus.load_phys_bytes(runtime_services_addr, &runtime_services())?;

    // EFI_CONFIGURATION_TABLE[0]: ACPI 2.0 GUID -> RSDP.
    let mut table = [0u8; 0x18];
    put(&mut table, 0, &ACPI_20_TABLE_GUID);
    put(&mut table, 0x10, &rsdp_addr.to_le_bytes());
    bus.load_phys_bytes(config_table, &table)?;

    let vendor_name: Vec<u8> = "Fission\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    bus.load_phys_bytes(vendor, &vendor_name)?;

    let mut table = [0u8; SYSTEM_TABLE_SIZE];
    for (at, value) in [
        (0x18, vendor),
        (0x28, EFI_HANDLE), // ConsoleInHandle
        (0x30, con_in),
        (0x38, EFI_HANDLE), // ConsoleOutHandle
        (0x40, con_out),
        (0x48, EFI_HANDLE), // StandardErrorHandle
        (0x50, con_out),
        (0x58, runtime_services_addr),
        (0x60, boot_services_addr),
        (0x68, 1), // NumberOfTableEntries
        (0x70, config_table),
    ] {
        put(&mut table, at, &value.to_le_bytes());
    }
    put_header(&mut table, EFI_SYSTEM_TABLE_SIG);
    bus.load_phys_bytes(system_table, &table)?;

    let mut firmware = UefiFirmware::new(memory);
    firmware.graphics = Some(gop);
    firmware.system_table = system_table;
    firmware.runtime_services = runtime_services_addr;
    firmware.register_protocol(EFI_GOP_GUID, gop_protocol);
    Ok((
        UefiInstalledEnv {
            system_table,
            con_out,
            boot_services: boot_services_addr,
            runtime_services: runtime_services_addr,
            config_table,
            gop_protocol,
        },
        firmware,
    ))
}

/// Install `EFI_BLOCK_IO_PROTOCOL` for the disk mounted by
/// [`install_simple_fs_protocol`].
pub fn install_block_io_protocol(
    fw: &mut UefiFirmware,
    bus: &mut SystemBus,
    bio_addr: u64,
    media_addr: u64,
) -> Result<(), BusError> {
    // EFI_BLOCK_IO_MEDIA (UEFI 2.70 §13.9). IoAlign 0: any buffer will do.
    let mut media = [0u8; 0x20];
    put(&mut media, 0x00, &MEDIA_ID.to_le_bytes());
    media[0x05] = 1; // MediaPresent
    put(&mut media, 0x0C, &(SECTOR_SIZE as u32).to_le_bytes());
    let last_block = fw.block_sector_count().saturating_sub(1);
    put(&mut media, 0x18, &last_block.to_le_bytes());
    bus.load_phys_bytes(media_addr, &media)?;

    let mut table = [0u8; 0x30];
    put(&mut table, 0x00, &PROTOCOL_REVISION_1.to_le_bytes());
    put(&mut table, 0x08, &media_addr.to_le_bytes());
    put_services(
        &mut table,
        0x10..0x30,
        &[
            (0x10, UefiServiceId::BlockIoReset),
            (0x18, UefiServiceId::BlockIoReadBlocks),
            (0x20, UefiServiceId::BlockIoWriteBlocks),
            (0x28, UefiServiceId::BlockIoFlushBlocks),
        ],
    );
    bus.load_phys_bytes(bio_addr, &table)?;
    fw.register_protocol(EFI_BLOCK_IO_GUID, bio_addr);
    Ok(())
}

/// Write an `EFI_FILE_PROTOCOL` (revision 1) at `addr`.
pub(super) fn write_file_protocol(bus: &mut SystemBus, addr: u64) -> Result<(), BusError> {
    let mut table = [0u8; 0x58];
    put(&mut table, 0x00, &PROTOCOL_REVISION_1.to_le_bytes());
    put_services(
        &mut table,
        0x08..0x58,
        &[
            (0x08, UefiServiceId::FileOpen),
            (0x10, UefiServiceId::FileClose),
            (0x20, UefiServiceId::FileRead),
            (0x30, UefiServiceId::FileGetPosition),
            (0x38, UefiServiceId::FileSetPosition),
        ],
    );
    bus.load_phys_bytes(addr, &table)
}

/// Install `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` at `sfs_addr` and the root
/// directory's `EFI_FILE_PROTOCOL` at `root_addr` for `vol` on `disk`.
pub fn install_simple_fs_protocol(
    fw: &mut UefiFirmware,
    bus: &mut SystemBus,
    sfs_addr: u64,
    root_addr: u64,
    disk: Box<dyn BlockBackend>,
    vol: Fat32Volume,
) -> Result<(), BusError> {
    let mut table = [0u8; 0x10];
    put(&mut table, 0x00, &PROTOCOL_REVISION_1.to_le_bytes());
    put_services(
        &mut table,
        0x08..0x10,
        &[(0x08, UefiServiceId::SfsOpenVolume)],
    );
    bus.load_phys_bytes(sfs_addr, &table)?;
    write_file_protocol(bus, root_addr)?;
    fw.attach_esp(disk, vol, root_addr);
    fw.register_protocol(EFI_SIMPLE_FILE_SYSTEM_GUID, sfs_addr);
    Ok(())
}

/// Install `EFI_LOADED_IMAGE_PROTOCOL` for the boot application. There is no
/// device path of the file and no load options.
pub fn install_loaded_image_protocol(
    fw: &mut UefiFirmware,
    bus: &mut SystemBus,
    table_addr: u64,
    system_table: u64,
    image_base: u64,
    image_size: u64,
) -> Result<(), BusError> {
    let mut table = [0u8; 0x60];
    put(&mut table, 0x00, &0x1000u32.to_le_bytes()); // Revision
    put(&mut table, 0x10, &system_table.to_le_bytes());
    put(&mut table, 0x18, &EFI_HANDLE.to_le_bytes()); // DeviceHandle
    put(&mut table, 0x40, &image_base.to_le_bytes());
    put(&mut table, 0x48, &image_size.to_le_bytes());
    put(&mut table, 0x50, &memory_type::LOADER_CODE.to_le_bytes());
    put(&mut table, 0x54, &memory_type::LOADER_DATA.to_le_bytes());
    bus.load_phys_bytes(table_addr, &table)?;
    fw.register_protocol(EFI_LOADED_IMAGE_GUID, table_addr);
    Ok(())
}
