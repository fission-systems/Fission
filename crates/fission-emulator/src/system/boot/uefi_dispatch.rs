//! Cleanroom UEFI 2.70 PE32+ section loader and Win64 ABI service trap dispatcher.
//!
//! Maps a PE32+ EFI application (`bootmgfw.efi`, Linux `CONFIG_EFI_STUB`, custom
//! EFI test stubs) into guest physical RAM, installs UEFI 2.70 pointer tables
//! backed by synthetic firmware trap addresses, and dispatches Win64 ABI calls
//! (`RCX, RDX, R8, R9, [RSP+0x28]`) into [`UefiFirmware`].

use crate::system::boot::uefi_services::{
    EFI_INVALID_PARAMETER, EFI_MEMORY_DESCRIPTOR_SIZE, EFI_MEMORY_DESCRIPTOR_VERSION, EFI_SUCCESS,
    EfiAllocateType, EfiMemoryType, GopMode, UefiFirmware,
};
use crate::system::boot::uefi_stub::{
    ACPI_20_TABLE_GUID, EFI_2_70_REVISION, EFI_BOOT_SERVICES_SIG, EFI_RUNTIME_SERVICES_SIG,
    EFI_SYSTEM_TABLE_SIG, Pe32PlusEntry, UefiError,
};
use crate::system::bus::{BusError, SystemBus};

/// Base of the synthetic firmware trap stub window (one 8-byte slot per service).
pub const UEFI_TRAP_BASE: u64 = 0x000F_8000;
const TRAP_STRIDE: u64 = 8;

/// UEFI service trap identifiers matched against guest `RIP`.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UefiServiceId {
    ConOutOutputString = 0,
    BsAllocatePages = 1,
    BsFreePages = 2,
    BsGetMemoryMap = 3,
    BsAllocatePool = 4,
    BsFreePool = 5,
    BsExitBootServices = 6,
    BsLocateProtocol = 7,
    RsGetVariable = 8,
    RsSetVariable = 9,
    BsHandleProtocol = 10,
    BsStall = 11,
    BsCopyMem = 12,
    BsSetMem = 13,
    RsSetVirtualAddressMap = 14,
    SfsOpenVolume = 15,
    FileOpen = 16,
    FileClose = 17,
    FileRead = 18,
    FileGetPosition = 19,
    FileSetPosition = 20,
    BlockIoReset = 21,
    BlockIoReadBlocks = 22,
    BlockIoWriteBlocks = 23,
    BlockIoFlushBlocks = 24,
    ConInReset = 25,
    ConInReadKeyStroke = 26,
    ConOutNoopSuccess = 27,
    BsCalculateCrc32 = 28,
    BsOpenProtocol = 29,
    BsCloseProtocol = 30,
    RsGetTime = 31,
    RsResetSystem = 32,
    BsCreateEvent = 33,
    BsEventNoop = 34,
    BsWaitForEvent = 35,
    BsLocateHandle = 36,
    BsLocateHandleBuffer = 37,
    BsRaiseTpl = 38,
    BsRestoreTpl = 39,
    BsSetWatchdogTimer = 40,
    RsGetNextVariableName = 41,
    RsQueryVariableInfo = 42,
    BsSetTimer = 43,
    BsSignalEvent = 44,
    BsCloseEvent = 45,
    BsCheckEvent = 46,
    BsCreateEventEx = 47,
    RsConvertPointer = 48,
    BsGetNextMonotonicCount = 49,
    BsUnsupported = 50,
    RsUnsupported = 51,
    RsGetNextHighMonotonicCount = 52,
    GopQueryMode = 53,
    GopSetMode = 54,
    GopBlt = 55,
    BsLocateDevicePath = 56,
    BsExit = 57,
    BsInstallConfigurationTable = 58,
    ConOutQueryMode = 59,
}

impl UefiServiceId {
    pub const fn trap_addr(self) -> u64 {
        UEFI_TRAP_BASE + (self as u64) * TRAP_STRIDE
    }

    pub const fn from_trap_addr(addr: u64) -> Option<Self> {
        if addr < UEFI_TRAP_BASE || !addr.is_multiple_of(TRAP_STRIDE) {
            return None;
        }
        match (addr - UEFI_TRAP_BASE) / TRAP_STRIDE {
            0 => Some(Self::ConOutOutputString),
            1 => Some(Self::BsAllocatePages),
            2 => Some(Self::BsFreePages),
            3 => Some(Self::BsGetMemoryMap),
            4 => Some(Self::BsAllocatePool),
            5 => Some(Self::BsFreePool),
            6 => Some(Self::BsExitBootServices),
            7 => Some(Self::BsLocateProtocol),
            8 => Some(Self::RsGetVariable),
            9 => Some(Self::RsSetVariable),
            10 => Some(Self::BsHandleProtocol),
            11 => Some(Self::BsStall),
            12 => Some(Self::BsCopyMem),
            13 => Some(Self::BsSetMem),
            14 => Some(Self::RsSetVirtualAddressMap),
            15 => Some(Self::SfsOpenVolume),
            16 => Some(Self::FileOpen),
            17 => Some(Self::FileClose),
            18 => Some(Self::FileRead),
            19 => Some(Self::FileGetPosition),
            20 => Some(Self::FileSetPosition),
            21 => Some(Self::BlockIoReset),
            22 => Some(Self::BlockIoReadBlocks),
            23 => Some(Self::BlockIoWriteBlocks),
            24 => Some(Self::BlockIoFlushBlocks),
            25 => Some(Self::ConInReset),
            26 => Some(Self::ConInReadKeyStroke),
            27 => Some(Self::ConOutNoopSuccess),
            28 => Some(Self::BsCalculateCrc32),
            29 => Some(Self::BsOpenProtocol),
            30 => Some(Self::BsCloseProtocol),
            31 => Some(Self::RsGetTime),
            32 => Some(Self::RsResetSystem),
            33 => Some(Self::BsCreateEvent),
            34 => Some(Self::BsEventNoop),
            35 => Some(Self::BsWaitForEvent),
            36 => Some(Self::BsLocateHandle),
            37 => Some(Self::BsLocateHandleBuffer),
            38 => Some(Self::BsRaiseTpl),
            39 => Some(Self::BsRestoreTpl),
            40 => Some(Self::BsSetWatchdogTimer),
            41 => Some(Self::RsGetNextVariableName),
            42 => Some(Self::RsQueryVariableInfo),
            43 => Some(Self::BsSetTimer),
            44 => Some(Self::BsSignalEvent),
            45 => Some(Self::BsCloseEvent),
            46 => Some(Self::BsCheckEvent),
            47 => Some(Self::BsCreateEventEx),
            48 => Some(Self::RsConvertPointer),
            49 => Some(Self::BsGetNextMonotonicCount),
            50 => Some(Self::BsUnsupported),
            51 => Some(Self::RsUnsupported),
            52 => Some(Self::RsGetNextHighMonotonicCount),
            53 => Some(Self::GopQueryMode),
            54 => Some(Self::GopSetMode),
            55 => Some(Self::GopBlt),
            56 => Some(Self::BsLocateDevicePath),
            57 => Some(Self::BsExit),
            58 => Some(Self::BsInstallConfigurationTable),
            59 => Some(Self::ConOutQueryMode),
            _ => None,
        }
    }
}

/// Standard IEEE 802.3 CRC32 (polynomial `0xEDB8_8320`) used by UEFI 2.70
/// `EFI_TABLE_HEADER.CRC32` and `BootServices->CalculateCrc32`.
pub fn efi_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Complete installed UEFI 2.70 memory layout with live service dispatch tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UefiInstalledEnv {
    pub system_table: u64,
    pub con_out: u64,
    pub boot_services: u64,
    pub runtime_services: u64,
    pub config_table: u64,
    pub gop_protocol: u64,
}

/// Result of mapping a PE32+ EFI executable into guest RAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedPeImage {
    pub image_base: u64,
    pub entry_point: u64,
    pub size_of_image: u32,
}

/// Load a PE32+ image and all its COFF sections into `bus` at `load_base`.
pub fn load_pe32_plus_image(
    bus: &mut SystemBus,
    image: &[u8],
    load_base: u64,
) -> Result<LoadedPeImage, UefiError> {
    let entry = Pe32PlusEntry::parse(image)?;
    let pe_off = u32::from_le_bytes([image[0x3C], image[0x3D], image[0x3E], image[0x3F]]) as usize;
    let coff = pe_off + 4;
    let num_sections = u16::from_le_bytes([image[coff + 2], image[coff + 3]]) as usize;
    let opt_size = u16::from_le_bytes([image[coff + 16], image[coff + 17]]) as usize;
    let opt = coff + 20;
    let size_of_headers = u32::from_le_bytes([
        image[opt + 60],
        image[opt + 61],
        image[opt + 62],
        image[opt + 63],
    ]) as usize;

    // Copy headers.
    let hdr_len = size_of_headers.min(image.len());
    bus.load_phys_bytes(load_base, &image[..hdr_len])?;

    // Copy each COFF section (40 bytes per header) and zero-fill `.bss` tails.
    let sec_table = opt
        .checked_add(opt_size)
        .ok_or(UefiError::TooSmall(image.len()))?;
    for i in 0..num_sections {
        let sh = sec_table
            .checked_add(i * 40)
            .ok_or(UefiError::TooSmall(image.len()))?;
        if sh.checked_add(40).is_none_or(|end| end > image.len()) {
            return Err(UefiError::TooSmall(image.len()));
        }
        let virt_size =
            u32::from_le_bytes([image[sh + 8], image[sh + 9], image[sh + 10], image[sh + 11]])
                as usize;
        let virt_addr = u32::from_le_bytes([
            image[sh + 12],
            image[sh + 13],
            image[sh + 14],
            image[sh + 15],
        ]) as u64;
        let raw_size = u32::from_le_bytes([
            image[sh + 16],
            image[sh + 17],
            image[sh + 18],
            image[sh + 19],
        ]) as usize;
        let raw_ptr = u32::from_le_bytes([
            image[sh + 20],
            image[sh + 21],
            image[sh + 22],
            image[sh + 23],
        ]) as usize;

        let sec_base = load_base
            .checked_add(virt_addr)
            .ok_or(UefiError::TooSmall(image.len()))?;
        let mut copied = 0usize;
        if raw_size > 0
            && let Some(raw_end) = raw_ptr.checked_add(raw_size)
            && raw_end <= image.len()
        {
            let copy_len = if virt_size > 0 {
                raw_size.min(virt_size)
            } else {
                raw_size
            };
            bus.load_phys_bytes(sec_base, &image[raw_ptr..raw_ptr + copy_len])?;
            copied = copy_len;
        }
        if virt_size > copied {
            let zero_len = virt_size - copied;
            let zeros = vec![0u8; zero_len.min(4096)];
            let mut off = 0usize;
            while off < zero_len {
                let chunk = (zero_len - off).min(zeros.len());
                bus.load_phys_bytes(sec_base + (copied + off) as u64, &zeros[..chunk])?;
                off += chunk;
            }
        }
    }

    // Apply PE32+ base relocations (IMAGE_DIRECTORY_ENTRY_BASERELOC, index 5)
    // whenever the image is loaded away from its preferred ImageBase.
    let delta = load_base.wrapping_sub(entry.image_base);
    if delta != 0
        && opt
            .checked_add(112 + 6 * 8)
            .is_some_and(|e| e <= image.len())
    {
        let num_dirs = u32::from_le_bytes([
            image[opt + 108],
            image[opt + 109],
            image[opt + 110],
            image[opt + 111],
        ]) as usize;
        if num_dirs > 5 {
            let dir_off = opt + 112 + 5 * 8;
            let reloc_rva = u32::from_le_bytes([
                image[dir_off],
                image[dir_off + 1],
                image[dir_off + 2],
                image[dir_off + 3],
            ]) as u64;
            let reloc_size = u32::from_le_bytes([
                image[dir_off + 4],
                image[dir_off + 5],
                image[dir_off + 6],
                image[dir_off + 7],
            ]) as usize;
            const MAX_RELOC_BYTES: usize = 4 * 1024 * 1024;
            if reloc_rva != 0
                && reloc_size >= 8
                && reloc_size <= MAX_RELOC_BYTES
                && reloc_rva
                    .checked_add(reloc_size as u64)
                    .is_some_and(|e| e <= u64::from(entry.size_of_image))
                && let Some(reloc_addr) = load_base.checked_add(reloc_rva)
            {
                let mut reloc_buf = vec![0u8; reloc_size];
                if bus.read_phys_bytes(reloc_addr, &mut reloc_buf).is_ok() {
                    let mut pos = 0usize;
                    while pos + 8 <= reloc_buf.len() {
                        let page_rva = u32::from_le_bytes([
                            reloc_buf[pos],
                            reloc_buf[pos + 1],
                            reloc_buf[pos + 2],
                            reloc_buf[pos + 3],
                        ]) as u64;
                        let block_size = u32::from_le_bytes([
                            reloc_buf[pos + 4],
                            reloc_buf[pos + 5],
                            reloc_buf[pos + 6],
                            reloc_buf[pos + 7],
                        ]) as usize;
                        if block_size < 8 || pos + block_size > reloc_buf.len() {
                            break;
                        }
                        let entries = (block_size - 8) / 2;
                        for j in 0..entries {
                            let e_off = pos + 8 + j * 2;
                            let entry_val =
                                u16::from_le_bytes([reloc_buf[e_off], reloc_buf[e_off + 1]]);
                            let kind = entry_val >> 12;
                            let offset = u64::from(entry_val & 0x0FFF);
                            let Some(target) = load_base
                                .checked_add(page_rva)
                                .and_then(|p| p.checked_add(offset))
                            else {
                                continue;
                            };
                            match kind {
                                0 => {} // IMAGE_REL_BASED_ABSOLUTE (padding)
                                3 => {
                                    // IMAGE_REL_BASED_HIGHLOW (32-bit)
                                    let old = bus.read_phys_u32(target);
                                    bus.write_phys_u32(target, old.wrapping_add(delta as u32));
                                }
                                10 => {
                                    // IMAGE_REL_BASED_DIR64 (64-bit)
                                    let old = bus.read_phys_u64(target);
                                    bus.write_phys_u64(target, old.wrapping_add(delta));
                                }
                                _ => {}
                            }
                        }
                        pos += block_size;
                    }
                }
            }
        }
    }

    Ok(LoadedPeImage {
        image_base: load_base,
        entry_point: load_base + u64::from(entry.entry_rva),
        size_of_image: entry.size_of_image,
    })
}

/// Install full UEFI 2.70 pointer tables (`SystemTable`, `ConOut`, `BootServices`,
/// `RuntimeServices`, `ConfigurationTable`, and GOP) backed by trap addresses.
pub fn install_uefi_dispatch_env(
    bus: &mut SystemBus,
    table_base: u64,
    rsdp_addr: u64,
    heap_base: u64,
    heap_size: u64,
    gop: GopMode,
) -> Result<(UefiInstalledEnv, UefiFirmware), BusError> {
    let system_table = table_base;
    let con_out = table_base + 0x0100;
    let boot_services = table_base + 0x0200;
    let runtime_services = table_base + 0x0400;
    let config_table = table_base + 0x0500;
    let gop_base = table_base + 0x0600;
    let con_in = table_base + 0x0180;

    let gop_protocol = gop.install(bus, gop_base)?;
    // Wire EFI_GRAPHICS_OUTPUT_PROTOCOL function slots (UEFI 2.70 §12.9).
    let mut gop_fns = [0u8; 24];
    gop_fns[0x00..0x08].copy_from_slice(&UefiServiceId::GopQueryMode.trap_addr().to_le_bytes());
    gop_fns[0x08..0x10].copy_from_slice(&UefiServiceId::GopSetMode.trap_addr().to_le_bytes());
    gop_fns[0x10..0x18].copy_from_slice(&UefiServiceId::GopBlt.trap_addr().to_le_bytes());
    bus.load_phys_bytes(gop_protocol, &gop_fns)?;

    // EFI_SIMPLE_TEXT_OUTPUT_MODE (UEFI 2.70 §12.4, 24B at table_base + 0x0150).
    let con_out_mode = table_base + 0x0150;
    let mut co_mode = [0u8; 24];
    co_mode[0x00..0x04].copy_from_slice(&1i32.to_le_bytes()); // MaxMode = 1
    co_mode[0x08..0x0C].copy_from_slice(&0x07i32.to_le_bytes()); // Attribute = light gray on black
    bus.load_phys_bytes(con_out_mode, &co_mode)?;

    // EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL (UEFI 2.70 §12.4: function slots +0x00..=+0x40, Mode +0x48).
    let mut co = [0u8; 80];
    let noop = UefiServiceId::ConOutNoopSuccess.trap_addr().to_le_bytes();
    for off in [0x00usize, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40] {
        co[off..off + 8].copy_from_slice(&noop);
    }
    co[0x08..0x10].copy_from_slice(&UefiServiceId::ConOutOutputString.trap_addr().to_le_bytes());
    co[0x18..0x20].copy_from_slice(&UefiServiceId::ConOutQueryMode.trap_addr().to_le_bytes());
    co[0x48..0x50].copy_from_slice(&con_out_mode.to_le_bytes());
    bus.load_phys_bytes(con_out, &co)?;

    let mut fw = UefiFirmware::new(heap_base, heap_size, gop, gop_protocol);
    let wait_for_key = fw.create_event_typed(0);
    fw.set_wait_for_key_event(wait_for_key);

    // EFI_SIMPLE_TEXT_INPUT_PROTOCOL (Reset +0x00, ReadKeyStroke +0x08, WaitForKey +0x10).
    let mut ci = [0u8; 32];
    ci[0x00..0x08].copy_from_slice(&UefiServiceId::ConInReset.trap_addr().to_le_bytes());
    ci[0x08..0x10].copy_from_slice(&UefiServiceId::ConInReadKeyStroke.trap_addr().to_le_bytes());
    ci[0x10..0x18].copy_from_slice(&wait_for_key.to_le_bytes());
    bus.load_phys_bytes(con_in, &ci)?;

    // EFI_BOOT_SERVICES (376 bytes covering up to SetMem at +0x168).
    let mut bs = [0u8; 376];
    let bs_len = bs.len() as u32;
    bs[0..8].copy_from_slice(&EFI_BOOT_SERVICES_SIG.to_le_bytes());
    bs[8..12].copy_from_slice(&EFI_2_70_REVISION.to_le_bytes());
    bs[12..16].copy_from_slice(&bs_len.to_le_bytes());
    let bs_entries = [
        (0x18usize, UefiServiceId::BsRaiseTpl),
        (0x20, UefiServiceId::BsRestoreTpl),
        (0x28, UefiServiceId::BsAllocatePages),
        (0x30, UefiServiceId::BsFreePages),
        (0x38, UefiServiceId::BsGetMemoryMap),
        (0x40, UefiServiceId::BsAllocatePool),
        (0x48, UefiServiceId::BsFreePool),
        (0x50, UefiServiceId::BsCreateEvent),
        (0x58, UefiServiceId::BsSetTimer),
        (0x60, UefiServiceId::BsWaitForEvent),
        (0x68, UefiServiceId::BsSignalEvent),
        (0x70, UefiServiceId::BsCloseEvent),
        (0x78, UefiServiceId::BsCheckEvent),
        (0x80, UefiServiceId::BsUnsupported), // InstallProtocolInterface
        (0x88, UefiServiceId::BsUnsupported), // ReinstallProtocolInterface
        (0x90, UefiServiceId::BsUnsupported), // UninstallProtocolInterface
        (0x98, UefiServiceId::BsHandleProtocol),
        // 0xA0 is Reserved per UEFI 2.70 §4.4.
        (0xA8, UefiServiceId::BsUnsupported), // RegisterProtocolNotify
        (0xB0, UefiServiceId::BsLocateHandle),
        (0xB8, UefiServiceId::BsLocateDevicePath),
        (0xC0, UefiServiceId::BsInstallConfigurationTable),
        (0xC8, UefiServiceId::BsUnsupported), // LoadImage
        (0xD0, UefiServiceId::BsUnsupported), // StartImage
        (0xD8, UefiServiceId::BsExit),
        (0xE0, UefiServiceId::BsUnsupported), // UnloadImage
        (0xE8, UefiServiceId::BsExitBootServices),
        (0xF0, UefiServiceId::BsGetNextMonotonicCount),
        (0xF8, UefiServiceId::BsStall),
        (0x100, UefiServiceId::BsSetWatchdogTimer),
        (0x108, UefiServiceId::BsUnsupported), // ConnectController
        (0x110, UefiServiceId::BsUnsupported), // DisconnectController
        (0x118, UefiServiceId::BsOpenProtocol),
        (0x120, UefiServiceId::BsCloseProtocol),
        (0x128, UefiServiceId::BsUnsupported), // OpenProtocolInformation
        (0x130, UefiServiceId::BsUnsupported), // ProtocolsPerHandle
        (0x138, UefiServiceId::BsLocateHandleBuffer),
        (0x140, UefiServiceId::BsLocateProtocol),
        (0x148, UefiServiceId::BsUnsupported), // InstallMultipleProtocolInterfaces
        (0x150, UefiServiceId::BsUnsupported), // UninstallMultipleProtocolInterfaces
        (0x158, UefiServiceId::BsCalculateCrc32),
        (0x160, UefiServiceId::BsCopyMem),
        (0x168, UefiServiceId::BsSetMem),
        (0x170, UefiServiceId::BsCreateEventEx),
    ];
    for (off, id) in bs_entries {
        bs[off..off + 8].copy_from_slice(&id.trap_addr().to_le_bytes());
    }
    let bs_crc = efi_crc32(&bs);
    bs[16..20].copy_from_slice(&bs_crc.to_le_bytes());
    bus.load_phys_bytes(boot_services, &bs)?;

    // EFI_RUNTIME_SERVICES (144 bytes covering up to QueryVariableInfo at +0x80 per UEFI 2.70 §4.5).
    let mut rs = [0u8; 144];
    let rs_len = rs.len() as u32;
    rs[0..8].copy_from_slice(&EFI_RUNTIME_SERVICES_SIG.to_le_bytes());
    rs[8..12].copy_from_slice(&EFI_2_70_REVISION.to_le_bytes());
    rs[12..16].copy_from_slice(&rs_len.to_le_bytes());
    rs[0x18..0x20].copy_from_slice(&UefiServiceId::RsGetTime.trap_addr().to_le_bytes());
    rs[0x20..0x28].copy_from_slice(&UefiServiceId::RsUnsupported.trap_addr().to_le_bytes()); // SetTime
    rs[0x28..0x30].copy_from_slice(&UefiServiceId::RsUnsupported.trap_addr().to_le_bytes()); // GetWakeupTime
    rs[0x30..0x38].copy_from_slice(&UefiServiceId::RsUnsupported.trap_addr().to_le_bytes()); // SetWakeupTime
    rs[0x38..0x40].copy_from_slice(
        &UefiServiceId::RsSetVirtualAddressMap
            .trap_addr()
            .to_le_bytes(),
    );
    rs[0x40..0x48].copy_from_slice(&UefiServiceId::RsConvertPointer.trap_addr().to_le_bytes());
    rs[0x48..0x50].copy_from_slice(&UefiServiceId::RsGetVariable.trap_addr().to_le_bytes());
    rs[0x50..0x58].copy_from_slice(
        &UefiServiceId::RsGetNextVariableName
            .trap_addr()
            .to_le_bytes(),
    );
    rs[0x58..0x60].copy_from_slice(&UefiServiceId::RsSetVariable.trap_addr().to_le_bytes());
    rs[0x60..0x68].copy_from_slice(
        &UefiServiceId::RsGetNextHighMonotonicCount
            .trap_addr()
            .to_le_bytes(),
    );
    rs[0x68..0x70].copy_from_slice(&UefiServiceId::RsResetSystem.trap_addr().to_le_bytes());
    rs[0x70..0x78].copy_from_slice(&UefiServiceId::RsUnsupported.trap_addr().to_le_bytes()); // UpdateCapsule
    rs[0x78..0x80].copy_from_slice(&UefiServiceId::RsUnsupported.trap_addr().to_le_bytes()); // QueryCapsuleCapabilities
    rs[0x80..0x88].copy_from_slice(&UefiServiceId::RsQueryVariableInfo.trap_addr().to_le_bytes());
    let rs_crc = efi_crc32(&rs);
    rs[16..20].copy_from_slice(&rs_crc.to_le_bytes());
    bus.load_phys_bytes(runtime_services, &rs)?;

    // EFI_CONFIGURATION_TABLE[0]: ACPI 2.0 GUID -> RSDP.
    let mut cfg = [0u8; 24];
    cfg[0..16].copy_from_slice(&ACPI_20_TABLE_GUID);
    cfg[16..24].copy_from_slice(&rsdp_addr.to_le_bytes());
    bus.load_phys_bytes(config_table, &cfg)?;
    fw.set_config_table_layout(
        system_table,
        config_table,
        vec![(ACPI_20_TABLE_GUID, rsdp_addr)],
    );

    // EFI_SYSTEM_TABLE (120 bytes per UEFI 2.70 §4.3).
    let mut st = [0u8; 120];
    st[0..8].copy_from_slice(&EFI_SYSTEM_TABLE_SIG.to_le_bytes());
    st[8..12].copy_from_slice(&EFI_2_70_REVISION.to_le_bytes());
    st[12..16].copy_from_slice(&120u32.to_le_bytes());
    st[0x30..0x38].copy_from_slice(&con_in.to_le_bytes()); // ConIn
    st[0x38..0x40].copy_from_slice(&2u64.to_le_bytes()); // ConsoleOutHandle
    st[0x40..0x48].copy_from_slice(&con_out.to_le_bytes()); // ConOut
    st[0x48..0x50].copy_from_slice(&2u64.to_le_bytes()); // StandardErrorHandle
    st[0x50..0x58].copy_from_slice(&con_out.to_le_bytes()); // StdErr -> ConOut
    st[0x58..0x60].copy_from_slice(&runtime_services.to_le_bytes());
    st[0x60..0x68].copy_from_slice(&boot_services.to_le_bytes());
    st[0x68..0x70].copy_from_slice(&1u64.to_le_bytes());
    st[0x70..0x78].copy_from_slice(&config_table.to_le_bytes());
    let st_crc = efi_crc32(&st);
    st[16..20].copy_from_slice(&st_crc.to_le_bytes());
    bus.load_phys_bytes(system_table, &st)?;

    let env = UefiInstalledEnv {
        system_table,
        con_out,
        boot_services,
        runtime_services,
        config_table,
        gop_protocol,
    };
    Ok((env, fw))
}

fn parse_virtual_mapping(bus: &SystemBus, base: u64) -> Option<(u64, u64, u64)> {
    let mut raw = [0u8; 40];
    bus.read_phys_bytes(base, &mut raw).ok()?;
    let phys_start = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let virt_start = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    let pages = u64::from_le_bytes(raw[24..32].try_into().unwrap());
    if virt_start == 0 || pages == 0 {
        return None;
    }
    let phys_end = phys_start.saturating_add(pages.saturating_mul(4096));
    (phys_end > phys_start).then_some((phys_start, phys_end, virt_start))
}

fn dispatch_set_virtual_address_map(
    fw: &mut UefiFirmware,
    bus: &SystemBus,
    map_size: u64,
    desc_size: u64,
    desc_ver: u64,
    map_ptr: u64,
) -> u64 {
    let status = fw.set_virtual_address_map();
    if status != EFI_SUCCESS {
        return status;
    }
    if map_size == 0 || desc_size < 40 || map_ptr == 0 || desc_ver > 1 {
        return EFI_SUCCESS;
    }
    let count = (map_size / desc_size).min(4096) as usize;
    let mappings: Vec<(u64, u64, u64)> = (0..count)
        .filter_map(|i| {
            let base = map_ptr.wrapping_add((i as u64).saturating_mul(desc_size));
            parse_virtual_mapping(bus, base)
        })
        .collect();
    fw.set_virtual_mappings(mappings);
    EFI_SUCCESS
}

fn dispatch_convert_pointer(
    fw: &UefiFirmware,
    bus: &mut SystemBus,
    disposition: u64,
    addr_ptr: u64,
) -> u64 {
    if addr_ptr == 0 {
        return EFI_INVALID_PARAMETER;
    }
    let mut raw = [0u8; 8];
    if bus.read_phys_bytes(addr_ptr, &mut raw).is_err() {
        return EFI_INVALID_PARAMETER;
    }
    let old_addr = u64::from_le_bytes(raw);
    match fw.convert_pointer(disposition, old_addr) {
        Ok(new_addr) => {
            if old_addr != 0 {
                let _ = bus.write_phys_bytes(addr_ptr, &new_addr.to_le_bytes());
            }
            EFI_SUCCESS
        }
        Err(status) => status,
    }
}

fn dispatch_monotonic_count(fw: &mut UefiFirmware, bus: &mut SystemBus, out_ptr: u64) -> u64 {
    if out_ptr == 0 {
        return EFI_INVALID_PARAMETER;
    }
    let val = fw.get_next_monotonic_count();
    let _ = bus.write_phys_bytes(out_ptr, &val.to_le_bytes());
    EFI_SUCCESS
}

fn dispatch_gop_query_mode(
    fw: &mut UefiFirmware,
    bus: &mut SystemBus,
    mode_number: u64,
    size_ptr: u64,
    info_out_ptr: u64,
) -> u64 {
    if mode_number != 0 || size_ptr == 0 || info_out_ptr == 0 {
        return EFI_INVALID_PARAMETER;
    }
    let mode = fw.gop;
    let info_addr = match fw.allocate_pool(36) {
        Ok(addr) => addr,
        Err(st) => return st,
    };
    let mut info = [0u8; 36];
    info[4..8].copy_from_slice(&mode.width.to_le_bytes());
    info[8..12].copy_from_slice(&mode.height.to_le_bytes());
    info[12..16].copy_from_slice(&1u32.to_le_bytes()); // PixelBlueGreenRedReserved8BitPerColor
    info[32..36].copy_from_slice(&mode.pixels_per_scan_line.to_le_bytes());
    if bus.write_phys_bytes(info_addr, &info).is_err()
        || bus
            .write_phys_bytes(size_ptr, &36u64.to_le_bytes())
            .is_err()
        || bus
            .write_phys_bytes(info_out_ptr, &info_addr.to_le_bytes())
            .is_err()
    {
        return EFI_INVALID_PARAMETER;
    }
    EFI_SUCCESS
}

fn dispatch_high_monotonic_count(fw: &mut UefiFirmware, bus: &mut SystemBus, out_ptr: u64) -> u64 {
    if out_ptr == 0 {
        return EFI_INVALID_PARAMETER;
    }
    let hi = (fw.get_next_monotonic_count() >> 32) as u32;
    let _ = bus.write_phys_bytes(out_ptr, &hi.to_le_bytes());
    EFI_SUCCESS
}

fn dispatch_create_event_ex(fw: &mut UefiFirmware, bus: &mut SystemBus, rcx: u64, rsp: u64) -> u64 {
    // Win64 ABI: RCX=Type, RDX=NotifyTpl, R8=NotifyFunction, R9=NotifyContext,
    //            [RSP+0x28]=EventGroup (nullable), [RSP+0x30]=Event
    let group_ptr = bus.read_phys_u64(rsp.wrapping_add(0x28));
    let event_ptr = bus.read_phys_u64(rsp.wrapping_add(0x30));
    if event_ptr == 0 {
        return EFI_INVALID_PARAMETER;
    }
    let group = if group_ptr != 0 {
        let mut guid = [0u8; 16];
        if bus.read_phys_bytes(group_ptr, &mut guid).is_err() {
            return EFI_INVALID_PARAMETER;
        }
        Some(guid)
    } else {
        None
    };
    let handle = fw.create_event_ex(rcx as u32, group);
    let _ = bus.write_phys_bytes(event_ptr, &handle.to_le_bytes());
    EFI_SUCCESS
}

fn dispatch_wait_for_event(
    fw: &mut UefiFirmware,
    bus: &mut SystemBus,
    count: u64,
    events_ptr: u64,
    index_ptr: u64,
) -> u64 {
    if count == 0 || events_ptr == 0 || index_ptr == 0 || count > 1024 {
        return EFI_INVALID_PARAMETER;
    }
    let mut handles = Vec::with_capacity(count as usize);
    for i in 0..count {
        let mut raw = [0u8; 8];
        if bus
            .read_phys_bytes(events_ptr.wrapping_add(i * 8), &mut raw)
            .is_err()
        {
            return EFI_INVALID_PARAMETER;
        }
        handles.push(u64::from_le_bytes(raw));
    }
    match fw.wait_for_event(&handles) {
        Ok(idx)
            if bus
                .write_phys_bytes(index_ptr, &(idx as u64).to_le_bytes())
                .is_ok() =>
        {
            EFI_SUCCESS
        }
        Ok(_) => EFI_INVALID_PARAMETER,
        Err(status) => status,
    }
}

fn write_handle_array(bus: &mut SystemBus, dst: u64, handles: &[u64]) {
    for (i, h) in handles.iter().enumerate() {
        let _ = bus.write_phys_bytes(dst + (i * 8) as u64, &h.to_le_bytes());
    }
}

fn dispatch_locate_handle(
    fw: &UefiFirmware,
    bus: &mut SystemBus,
    search_type: u64,
    proto_ptr: u64,
    buf_size_ptr: u64,
    rsp: u64,
) -> u64 {
    if search_type != 2 {
        return crate::system::boot::uefi_services::EFI_NOT_FOUND;
    }
    let mut guid = [0u8; 16];
    if bus.read_phys_bytes(proto_ptr, &mut guid).is_err() {
        return EFI_INVALID_PARAMETER;
    }
    let handles = fw.locate_handles_by_protocol(&guid);
    if handles.is_empty() {
        return crate::system::boot::uefi_services::EFI_NOT_FOUND;
    }
    let buf_addr = bus.read_phys_u64(rsp.wrapping_add(0x28));
    let caller_size = bus.read_phys_u64(buf_size_ptr);
    let needed = (handles.len() * 8) as u64;
    let _ = bus.write_phys_bytes(buf_size_ptr, &needed.to_le_bytes());
    if caller_size < needed {
        return crate::system::boot::uefi_services::EFI_BUFFER_TOO_SMALL;
    }
    write_handle_array(bus, buf_addr, &handles);
    EFI_SUCCESS
}

fn dispatch_locate_handle_buffer(
    fw: &mut UefiFirmware,
    bus: &mut SystemBus,
    search_type: u64,
    proto_ptr: u64,
    no_handles_ptr: u64,
    rsp: u64,
) -> u64 {
    if search_type != 2 {
        return crate::system::boot::uefi_services::EFI_NOT_FOUND;
    }
    let mut guid = [0u8; 16];
    if bus.read_phys_bytes(proto_ptr, &mut guid).is_err() {
        return EFI_INVALID_PARAMETER;
    }
    let handles = fw.locate_handles_by_protocol(&guid);
    if handles.is_empty() {
        return crate::system::boot::uefi_services::EFI_NOT_FOUND;
    }
    let out_buf_ptr = bus.read_phys_u64(rsp.wrapping_add(0x28));
    let arr = match fw.allocate_pool(handles.len() * 8) {
        Ok(addr) => addr,
        Err(st) => return st,
    };
    write_handle_array(bus, arr, &handles);
    let _ = bus.write_phys_bytes(no_handles_ptr, &(handles.len() as u64).to_le_bytes());
    let _ = bus.write_phys_bytes(out_buf_ptr, &arr.to_le_bytes());
    EFI_SUCCESS
}

/// Dispatch a trapped Win64 ABI UEFI firmware call (`RCX, RDX, R8, R9, [RSP+0x28]`),
/// returning the `EFI_STATUS` value to place in `RAX`.
pub fn dispatch_uefi_call(
    fw: &mut UefiFirmware,
    bus: &mut SystemBus,
    service: UefiServiceId,
    rcx: u64,
    rdx: u64,
    r8: u64,
    r9: u64,
    rsp: u64,
) -> u64 {
    match service {
        UefiServiceId::ConOutOutputString => fw.output_string_utf16(bus, rdx),
        UefiServiceId::BsAllocatePages => {
            let alloc_type = match rcx {
                0 => EfiAllocateType::AnyPages,
                1 => EfiAllocateType::MaxAddress,
                2 => EfiAllocateType::Address,
                _ => return EFI_INVALID_PARAMETER,
            };
            let mem_type = match rdx {
                1 => EfiMemoryType::LoaderCode,
                2 => EfiMemoryType::LoaderData,
                3 => EfiMemoryType::BootServicesCode,
                4 => EfiMemoryType::BootServicesData,
                5 => EfiMemoryType::RuntimeServicesCode,
                6 => EfiMemoryType::RuntimeServicesData,
                7 => EfiMemoryType::ConventionalMemory,
                9 => EfiMemoryType::AcpiReclaimMemory,
                _ => EfiMemoryType::LoaderData,
            };
            let requested = bus.read_phys_u64(r9);
            match fw.allocate_pages(alloc_type, mem_type, r8, requested) {
                Ok(addr) => {
                    let _ = bus.write_phys_bytes(r9, &addr.to_le_bytes());
                    EFI_SUCCESS
                }
                Err(status) => status,
            }
        }
        UefiServiceId::BsFreePages => fw.free_pages(rcx, rdx),
        UefiServiceId::BsGetMemoryMap => {
            let map_size_ptr = rcx;
            let map_buf = rdx;
            let map_key_ptr = r8;
            let desc_size_ptr = r9;
            let desc_ver_ptr = bus.read_phys_u64(rsp.wrapping_add(0x28));
            let caller_size = bus.read_phys_u64(map_size_ptr) as usize;
            let (status, required, key) = fw.get_memory_map(bus, map_buf, caller_size);
            let _ = bus.write_phys_bytes(map_size_ptr, &(required as u64).to_le_bytes());
            if map_key_ptr != 0 {
                let _ = bus.write_phys_bytes(map_key_ptr, &key.to_le_bytes());
            }
            if desc_size_ptr != 0 {
                let _ = bus.write_phys_bytes(
                    desc_size_ptr,
                    &(EFI_MEMORY_DESCRIPTOR_SIZE as u64).to_le_bytes(),
                );
            }
            if desc_ver_ptr != 0 {
                let _ = bus
                    .write_phys_bytes(desc_ver_ptr, &EFI_MEMORY_DESCRIPTOR_VERSION.to_le_bytes());
            }
            status
        }
        UefiServiceId::BsAllocatePool => match fw.allocate_pool(rdx as usize) {
            Ok(addr) => {
                let _ = bus.write_phys_bytes(r8, &addr.to_le_bytes());
                EFI_SUCCESS
            }
            Err(status) => status,
        },
        UefiServiceId::BsFreePool => fw.free_pool(rcx),
        UefiServiceId::BsExitBootServices => fw.exit_boot_services(rdx),
        UefiServiceId::BsLocateProtocol => {
            let mut guid = [0u8; 16];
            if bus.read_phys_bytes(rcx, &mut guid).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            match fw.locate_protocol(&guid) {
                Ok(iface) => {
                    let _ = bus.write_phys_bytes(r8, &iface.to_le_bytes());
                    EFI_SUCCESS
                }
                Err(status) => status,
            }
        }
        UefiServiceId::RsGetVariable => {
            let mut name_units = Vec::new();
            for i in 0..128u64 {
                let u = bus.read_phys_u16(rcx + i * 2);
                if u == 0 {
                    break;
                }
                name_units.push(u);
            }
            let name = String::from_utf16_lossy(&name_units);
            let mut guid = [0u8; 16];
            if bus.read_phys_bytes(rdx, &mut guid).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            let attr_ptr = r8;
            let data_size_ptr = r9;
            if data_size_ptr == 0 {
                return EFI_INVALID_PARAMETER;
            }
            let data_ptr = bus.read_phys_u64(rsp.wrapping_add(0x28));
            match fw.get_variable_attrs(guid, &name) {
                Ok((bytes, attrs)) => {
                    let cap = bus.read_phys_u64(data_size_ptr) as usize;
                    let _ =
                        bus.write_phys_bytes(data_size_ptr, &(bytes.len() as u64).to_le_bytes());
                    if cap < bytes.len() {
                        crate::system::boot::uefi_services::EFI_BUFFER_TOO_SMALL
                    } else {
                        if attr_ptr != 0 {
                            let _ = bus.write_phys_bytes(attr_ptr, &attrs.to_le_bytes());
                        }
                        if !bytes.is_empty() && data_ptr == 0 {
                            return EFI_INVALID_PARAMETER;
                        }
                        let _ = bus.write_phys_bytes(data_ptr, bytes);
                        EFI_SUCCESS
                    }
                }
                Err(status) => status,
            }
        }
        UefiServiceId::RsSetVariable => {
            let mut name_units = Vec::new();
            for i in 0..128u64 {
                let u = bus.read_phys_u16(rcx + i * 2);
                if u == 0 {
                    break;
                }
                name_units.push(u);
            }
            let name = String::from_utf16_lossy(&name_units);
            let mut guid = [0u8; 16];
            if bus.read_phys_bytes(rdx, &mut guid).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            const MAX_NVRAM_VALUE_BYTES: usize = 1024 * 1024;
            let data_size = r9 as usize;
            if data_size > MAX_NVRAM_VALUE_BYTES {
                return EFI_INVALID_PARAMETER;
            }
            let data_ptr = bus.read_phys_u64(rsp.wrapping_add(0x28));
            let mut data = vec![0u8; data_size];
            if data_size > 0 && bus.read_phys_bytes(data_ptr, &mut data).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            fw.set_variable_with_attrs(guid, &name, r8 as u32, data)
        }
        UefiServiceId::BsHandleProtocol => {
            let mut guid = [0u8; 16];
            if bus.read_phys_bytes(rdx, &mut guid).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            match fw.open_protocol_on_handle(rcx, &guid) {
                Ok(iface) => {
                    let _ = bus.write_phys_bytes(r8, &iface.to_le_bytes());
                    EFI_SUCCESS
                }
                Err(status) => status,
            }
        }
        UefiServiceId::BsStall => EFI_SUCCESS,
        UefiServiceId::BsCopyMem => {
            const MAX_MEMOP: usize = 64 * 1024 * 1024;
            let len = r8 as usize;
            if len > MAX_MEMOP {
                return EFI_INVALID_PARAMETER;
            }
            let mut tmp = vec![0u8; len];
            if len > 0 && bus.read_phys_bytes(rdx, &mut tmp).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            if len > 0 && bus.write_phys_bytes(rcx, &tmp).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            EFI_SUCCESS
        }
        UefiServiceId::BsSetMem => {
            const MAX_MEMOP: usize = 64 * 1024 * 1024;
            let len = rdx as usize;
            if len > MAX_MEMOP {
                return EFI_INVALID_PARAMETER;
            }
            let fill = vec![r8 as u8; len];
            if len > 0 && bus.write_phys_bytes(rcx, &fill).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            EFI_SUCCESS
        }
        UefiServiceId::RsSetVirtualAddressMap => {
            dispatch_set_virtual_address_map(fw, bus, rcx, rdx, r8, r9)
        }
        UefiServiceId::RsConvertPointer => dispatch_convert_pointer(fw, bus, rcx, rdx),
        UefiServiceId::BsGetNextMonotonicCount => dispatch_monotonic_count(fw, bus, rcx),
        UefiServiceId::RsGetNextHighMonotonicCount => dispatch_high_monotonic_count(fw, bus, rcx),
        UefiServiceId::BsUnsupported | UefiServiceId::RsUnsupported | UefiServiceId::GopBlt => {
            crate::system::boot::uefi_services::EFI_UNSUPPORTED
        }
        UefiServiceId::GopQueryMode => dispatch_gop_query_mode(fw, bus, rdx, r8, r9),
        UefiServiceId::GopSetMode => {
            if rdx == 0 {
                EFI_SUCCESS
            } else {
                crate::system::boot::uefi_services::EFI_UNSUPPORTED
            }
        }
        UefiServiceId::SfsOpenVolume => match fw.sfs_open_volume() {
            Ok(root_ptr) => {
                let _ = bus.write_phys_bytes(rdx, &root_ptr.to_le_bytes());
                EFI_SUCCESS
            }
            Err(status) => status,
        },
        UefiServiceId::FileOpen => {
            let mut name_units = Vec::new();
            for i in 0..260u64 {
                let u = bus.read_phys_u16(r8 + i * 2);
                if u == 0 {
                    break;
                }
                name_units.push(u);
            }
            let path = String::from_utf16_lossy(&name_units);
            match fw.file_open(&path) {
                Ok(handle) => {
                    let _ = write_file_protocol_table(bus, handle);
                    let _ = bus.write_phys_bytes(rdx, &handle.to_le_bytes());
                    EFI_SUCCESS
                }
                Err(status) => status,
            }
        }
        UefiServiceId::FileClose => fw.file_close(rcx),
        UefiServiceId::FileRead => {
            let req = bus.read_phys_u64(rdx) as usize;
            match fw.file_read(rcx, req) {
                Ok(bytes) => {
                    let _ = bus.write_phys_bytes(rdx, &(bytes.len() as u64).to_le_bytes());
                    if !bytes.is_empty() && bus.write_phys_bytes(r8, &bytes).is_err() {
                        return EFI_INVALID_PARAMETER;
                    }
                    EFI_SUCCESS
                }
                Err(status) => status,
            }
        }
        UefiServiceId::FileGetPosition => match fw.file_get_position(rcx) {
            Ok(pos) => {
                let _ = bus.write_phys_bytes(rdx, &pos.to_le_bytes());
                EFI_SUCCESS
            }
            Err(status) => status,
        },
        UefiServiceId::FileSetPosition => fw.file_set_position(rcx, rdx),
        UefiServiceId::BlockIoReset => EFI_SUCCESS,
        UefiServiceId::BlockIoReadBlocks => {
            // Win64 ABI: RCX=This, RDX=MediaId, R8=Lba, R9=BufferSize, [RSP+0x28]=Buffer
            let buf_addr = bus.read_phys_u64(rsp.wrapping_add(0x28));
            let lba = r8.saturating_add(fw.handles.block_io_lba_offset(rcx));
            match fw.block_read(rdx as u32, lba, r9 as usize) {
                Ok(bytes) => {
                    if bus.write_phys_bytes(buf_addr, &bytes).is_err() {
                        EFI_INVALID_PARAMETER
                    } else {
                        EFI_SUCCESS
                    }
                }
                Err(status) => status,
            }
        }
        UefiServiceId::BlockIoWriteBlocks => {
            const MAX_BLOCK_IO_BYTES: usize = 16 * 1024 * 1024;
            let buf_addr = bus.read_phys_u64(rsp.wrapping_add(0x28));
            let len = r9 as usize;
            if len == 0 || !len.is_multiple_of(512) {
                return crate::system::boot::uefi_services::EFI_BAD_BUFFER_SIZE;
            }
            if len > MAX_BLOCK_IO_BYTES {
                return EFI_INVALID_PARAMETER;
            }
            let mut data = vec![0u8; len];
            if bus.read_phys_bytes(buf_addr, &mut data).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            let lba = r8.saturating_add(fw.handles.block_io_lba_offset(rcx));
            fw.block_write(rdx as u32, lba, &data)
        }
        UefiServiceId::BlockIoFlushBlocks => fw.block_flush(),
        UefiServiceId::ConInReset => fw.reset_input(),
        UefiServiceId::ConInReadKeyStroke => match fw.read_key_stroke() {
            Ok((scan, ch)) => {
                let _ = bus.write_phys_u16(rdx, scan);
                let _ = bus.write_phys_u16(rdx + 2, ch);
                EFI_SUCCESS
            }
            Err(status) => status,
        },
        UefiServiceId::ConOutNoopSuccess => EFI_SUCCESS,
        UefiServiceId::ConOutQueryMode => {
            // UEFI 2.70 §12.4: QueryMode(This, ModeNumber, &Columns, &Rows).
            if rdx != 0 {
                return crate::system::boot::EFI_UNSUPPORTED;
            }
            if r8 == 0 || r9 == 0 {
                return EFI_INVALID_PARAMETER;
            }
            if bus.write_phys_bytes(r8, &80u64.to_le_bytes()).is_err()
                || bus.write_phys_bytes(r9, &25u64.to_le_bytes()).is_err()
            {
                return EFI_INVALID_PARAMETER;
            }
            EFI_SUCCESS
        }
        UefiServiceId::BsCalculateCrc32 => {
            const MAX_CRC: usize = 64 * 1024 * 1024;
            let len = rdx as usize;
            if len > MAX_CRC {
                return EFI_INVALID_PARAMETER;
            }
            let mut buf = vec![0u8; len];
            if len > 0 && bus.read_phys_bytes(rcx, &mut buf).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            let crc = efi_crc32(&buf);
            if bus.write_phys_bytes(r8, &crc.to_le_bytes()).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            EFI_SUCCESS
        }
        UefiServiceId::BsOpenProtocol => {
            let mut guid = [0u8; 16];
            if bus.read_phys_bytes(rdx, &mut guid).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            match fw.open_protocol_on_handle(rcx, &guid) {
                Ok(iface) => {
                    if r8 != 0 {
                        let _ = bus.write_phys_bytes(r8, &iface.to_le_bytes());
                    }
                    EFI_SUCCESS
                }
                Err(status) => status,
            }
        }
        UefiServiceId::BsCloseProtocol => EFI_SUCCESS,
        UefiServiceId::RsGetTime => {
            if rcx == 0 {
                return EFI_INVALID_PARAMETER;
            }
            // EFI_TIME (16B): deterministic default UTC timestamp 2026-12-30T00:00:00Z.
            let mut time = [0u8; 16];
            time[0..2].copy_from_slice(&2026u16.to_le_bytes());
            time[2] = 12;
            time[3] = 30;
            if bus.write_phys_bytes(rcx, &time).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            EFI_SUCCESS
        }
        UefiServiceId::RsResetSystem => {
            fw.reset_request = Some(rcx as u32);
            EFI_SUCCESS
        }
        UefiServiceId::BsCreateEvent => {
            // Win64 ABI: RCX=Type, RDX=NotifyTpl, R8=NotifyFunction, R9=NotifyContext, [RSP+0x28]=Event
            let event_ptr = bus.read_phys_u64(rsp.wrapping_add(0x28));
            if event_ptr == 0 {
                return EFI_INVALID_PARAMETER;
            }
            let handle = fw.create_event_typed(rcx as u32);
            let _ = bus.write_phys_bytes(event_ptr, &handle.to_le_bytes());
            EFI_SUCCESS
        }
        UefiServiceId::BsCreateEventEx => dispatch_create_event_ex(fw, bus, rcx, rsp),
        UefiServiceId::BsSetTimer => {
            // Win64 ABI: RCX=Event, RDX=Type, R8=TriggerTime
            fw.set_timer(rcx, rdx as u32, r8)
        }
        UefiServiceId::BsSignalEvent => fw.signal_event(rcx),
        UefiServiceId::BsCloseEvent => fw.close_event(rcx),
        UefiServiceId::BsCheckEvent => fw.check_event(rcx),
        UefiServiceId::BsEventNoop => EFI_SUCCESS,
        UefiServiceId::BsWaitForEvent => dispatch_wait_for_event(fw, bus, rcx, rdx, r8),
        UefiServiceId::BsLocateHandle => dispatch_locate_handle(fw, bus, rcx, rdx, r9, rsp),
        UefiServiceId::BsLocateHandleBuffer => {
            dispatch_locate_handle_buffer(fw, bus, rcx, rdx, r9, rsp)
        }
        UefiServiceId::BsRaiseTpl => {
            // Return previous TPL (TPL_APPLICATION = 4) per UEFI 2.70 §7.1.
            4
        }
        UefiServiceId::BsRestoreTpl | UefiServiceId::BsSetWatchdogTimer => EFI_SUCCESS,
        UefiServiceId::BsLocateDevicePath => {
            // UEFI 2.70 §7.3: LocateDevicePath(Protocol, &DevicePath, &Device).
            if rcx == 0 || rdx == 0 || r8 == 0 {
                return EFI_INVALID_PARAMETER;
            }
            let mut guid = [0u8; 16];
            if bus.read_phys_bytes(rcx, &mut guid).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            let mut dp_bytes = [0u8; 8];
            if bus.read_phys_bytes(rdx, &mut dp_bytes).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            if u64::from_le_bytes(dp_bytes) == 0 {
                return EFI_INVALID_PARAMETER;
            }
            crate::system::boot::uefi_services::EFI_NOT_FOUND
        }
        UefiServiceId::BsExit => {
            // UEFI 2.70 §7.4: Exit(ImageHandle, ExitStatus, ExitDataSize, ExitData).
            fw.exit_request = Some(rdx);
            rdx
        }
        UefiServiceId::BsInstallConfigurationTable => {
            // UEFI 2.70 §7.5: InstallConfigurationTable(Guid, Table).
            if rcx == 0 {
                return EFI_INVALID_PARAMETER;
            }
            let mut guid = [0u8; 16];
            if bus.read_phys_bytes(rcx, &mut guid).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            fw.install_configuration_table(bus, guid, rdx)
        }
        UefiServiceId::RsGetNextVariableName => {
            // RCX = &VariableNameSize, RDX = VariableName (CHAR16*), R8 = &VendorGuid
            if rcx == 0 || rdx == 0 || r8 == 0 {
                return EFI_INVALID_PARAMETER;
            }
            let caller_size = bus.read_phys_u64(rcx);
            let max_units = (caller_size / 2).min(1024);
            let mut name_units = Vec::new();
            for i in 0..max_units {
                let mut raw = [0u8; 2];
                if bus.read_phys_bytes(rdx + i * 2, &mut raw).is_err() {
                    return EFI_INVALID_PARAMETER;
                }
                let ch = u16::from_le_bytes(raw);
                if ch == 0 {
                    break;
                }
                name_units.push(ch);
            }
            let cur_name = String::from_utf16_lossy(&name_units);
            let mut cur_guid = [0u8; 16];
            if !cur_name.is_empty() && bus.read_phys_bytes(r8, &mut cur_guid).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            let (next_guid, next_name) = match fw.get_next_variable_name(cur_guid, &cur_name) {
                Ok(v) => v,
                Err(st) => return st,
            };
            let encoded: Vec<u16> = next_name.encode_utf16().chain(std::iter::once(0)).collect();
            let needed = (encoded.len() * 2) as u64;
            if bus.write_phys_bytes(rcx, &needed.to_le_bytes()).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            if caller_size < needed {
                return crate::system::boot::uefi_services::EFI_BUFFER_TOO_SMALL;
            }
            let mut bytes = Vec::with_capacity(encoded.len() * 2);
            for u in encoded {
                bytes.extend_from_slice(&u.to_le_bytes());
            }
            if bus.write_phys_bytes(rdx, &bytes).is_err()
                || bus.write_phys_bytes(r8, &next_guid).is_err()
            {
                return EFI_INVALID_PARAMETER;
            }
            EFI_SUCCESS
        }
        UefiServiceId::RsQueryVariableInfo => {
            // RCX=Attributes, RDX=MaxStorageSize, R8=RemainingStorageSize, R9=MaxVariableSize
            if rdx != 0 {
                let _ = bus.write_phys_bytes(rdx, &(64u64 * 1024).to_le_bytes());
            }
            if r8 != 0 {
                let _ = bus.write_phys_bytes(r8, &(64u64 * 1024).to_le_bytes());
            }
            if r9 != 0 {
                let _ = bus.write_phys_bytes(r9, &(16u64 * 1024).to_le_bytes());
            }
            EFI_SUCCESS
        }
    }
}

/// Install `EFI_BLOCK_IO_PROTOCOL` (48B) and `EFI_BLOCK_IO_MEDIA` (32B, UEFI 2.70 §13.9)
/// backed by the mounted ESP disk image. Must be called after `install_simple_fs_protocol`.
pub fn install_block_io_protocol(
    fw: &mut UefiFirmware,
    bus: &mut SystemBus,
    bio_addr: u64,
    media_addr: u64,
) -> Result<(), BusError> {
    let sectors = fw.block_sector_count().unwrap_or(0);
    // EFI_BLOCK_IO_MEDIA: MediaId(+0x00), MediaPresent(+0x05), BlockSize(+0x0C),
    // IoAlign(+0x10), pad(+0x14), LastBlock(+0x18).
    let mut media = [0u8; 32];
    media[0x00..0x04].copy_from_slice(&1u32.to_le_bytes()); // MediaId = 1
    media[0x05] = 1; // MediaPresent = true
    media[0x0C..0x10].copy_from_slice(&512u32.to_le_bytes()); // BlockSize
    media[0x18..0x20].copy_from_slice(&sectors.saturating_sub(1).to_le_bytes()); // LastBlock
    bus.load_phys_bytes(media_addr, &media)?;

    let mut bio = [0u8; 48];
    bio[0x00..0x08].copy_from_slice(&0x0001_0000u64.to_le_bytes());
    bio[0x08..0x10].copy_from_slice(&media_addr.to_le_bytes());
    bio[0x10..0x18].copy_from_slice(&UefiServiceId::BlockIoReset.trap_addr().to_le_bytes());
    bio[0x18..0x20].copy_from_slice(&UefiServiceId::BlockIoReadBlocks.trap_addr().to_le_bytes());
    bio[0x20..0x28].copy_from_slice(&UefiServiceId::BlockIoWriteBlocks.trap_addr().to_le_bytes());
    bio[0x28..0x30].copy_from_slice(&UefiServiceId::BlockIoFlushBlocks.trap_addr().to_le_bytes());
    bus.load_phys_bytes(bio_addr, &bio)?;
    fw.register_protocol(
        crate::system::boot::uefi_services::EFI_BLOCK_IO_GUID,
        bio_addr,
    );
    fw.handles.register(
        2,
        crate::system::boot::uefi_services::EFI_BLOCK_IO_GUID,
        bio_addr,
    );
    Ok(())
}

fn write_file_protocol_table(bus: &mut SystemBus, addr: u64) -> Result<(), BusError> {
    let mut fp = [0u8; 0x80];
    let unsup = UefiServiceId::BsUnsupported.trap_addr().to_le_bytes();
    fp[0x00..0x08].copy_from_slice(&0x0001_0000u64.to_le_bytes()); // EFI_FILE_PROTOCOL_REVISION
    fp[0x08..0x10].copy_from_slice(&UefiServiceId::FileOpen.trap_addr().to_le_bytes());
    fp[0x10..0x18].copy_from_slice(&UefiServiceId::FileClose.trap_addr().to_le_bytes());
    fp[0x18..0x20].copy_from_slice(&unsup); // Delete
    fp[0x20..0x28].copy_from_slice(&UefiServiceId::FileRead.trap_addr().to_le_bytes());
    fp[0x28..0x30].copy_from_slice(&unsup); // Write
    fp[0x30..0x38].copy_from_slice(&UefiServiceId::FileGetPosition.trap_addr().to_le_bytes());
    fp[0x38..0x40].copy_from_slice(&UefiServiceId::FileSetPosition.trap_addr().to_le_bytes());
    fp[0x40..0x48].copy_from_slice(&unsup); // GetInfo
    fp[0x48..0x50].copy_from_slice(&unsup); // SetInfo
    fp[0x50..0x58].copy_from_slice(&unsup); // Flush
    bus.load_phys_bytes(addr, &fp)
}

/// Install `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` (16B) and root `EFI_FILE_PROTOCOL`
/// (128B) backed by a mounted GPT/FAT32 ESP disk image.
pub fn install_simple_fs_protocol(
    fw: &mut UefiFirmware,
    bus: &mut SystemBus,
    sfs_addr: u64,
    file_proto_addr: u64,
    disk: Box<dyn crate::system::devices::BlockBackend>,
    vol: crate::system::boot::esp::Fat32Volume,
) -> Result<(), BusError> {
    let mut sfs = [0u8; 16];
    sfs[0x00..0x08].copy_from_slice(&0x0001_0000u64.to_le_bytes());
    sfs[0x08..0x10].copy_from_slice(&UefiServiceId::SfsOpenVolume.trap_addr().to_le_bytes());
    bus.load_phys_bytes(sfs_addr, &sfs)?;
    write_file_protocol_table(bus, file_proto_addr)?;
    fw.attach_esp(disk, vol, sfs_addr, file_proto_addr);
    Ok(())
}

/// Install an `EFI_LOADED_IMAGE_PROTOCOL` struct (80B) plus an End-of-Hardware
/// `EFI_DEVICE_PATH_PROTOCOL` node (`[0x7F, 0xFF, 0x04, 0x00]`) at `table_addr + 0x60`,
/// wiring `DeviceHandle = 1` and `FilePath = dp_addr` per UEFI 2.70 §9.1.
pub fn install_loaded_image_protocol(
    fw: &mut UefiFirmware,
    bus: &mut SystemBus,
    table_addr: u64,
    system_table: u64,
    image_base: u64,
    image_size: u64,
) -> Result<u64, BusError> {
    let dp_addr = table_addr + 0x60;
    // End of Hardware Device Path (Type 0x7F, SubType 0xFF, Length 4).
    bus.load_phys_bytes(dp_addr, &[0x7F, 0xFF, 0x04, 0x00])?;
    fw.register_protocol(
        crate::system::boot::uefi_services::EFI_DEVICE_PATH_GUID,
        dp_addr,
    );

    let mut li = [0u8; 80];
    li[0x00..0x04].copy_from_slice(&0x1000u32.to_le_bytes()); // EFI_LOADED_IMAGE_PROTOCOL_REVISION
    li[0x10..0x18].copy_from_slice(&system_table.to_le_bytes());
    li[0x18..0x20].copy_from_slice(&1u64.to_le_bytes()); // DeviceHandle
    li[0x20..0x28].copy_from_slice(&dp_addr.to_le_bytes()); // FilePath
    li[0x40..0x48].copy_from_slice(&image_base.to_le_bytes());
    li[0x48..0x50].copy_from_slice(&image_size.to_le_bytes());
    bus.load_phys_bytes(table_addr, &li)?;
    fw.register_protocol(
        crate::system::boot::uefi_services::EFI_LOADED_IMAGE_GUID,
        table_addr,
    );
    Ok(table_addr)
}

/// Encode a UEFI 2.70 §10.3.6.1 `HARDDRIVE_DEVICE_PATH` node (GPT, 42 bytes)
/// preceded by `ACPI(PNP0A03, 0)` + `PCI(0x01, 0x00)` and followed by End-of-Device-Path.
pub fn encode_gpt_harddrive_device_path(
    partition_number: u32,
    start_lba: u64,
    size_lbas: u64,
    partition_guid: [u8; 16],
) -> [u8; 64] {
    let mut dp = [0u8; 64];
    // ACPI_HID_DEVICE_PATH: PNP0A03 (EISA ID 0x0A0341D0), UID = 0 (12 bytes).
    dp[0] = 0x02; // ACPI_DEVICE_PATH
    dp[1] = 0x01; // ACPI_DP
    dp[2..4].copy_from_slice(&12u16.to_le_bytes());
    dp[4..8].copy_from_slice(&0x0A03_41D0u32.to_le_bytes());
    // PCI_DEVICE_PATH: Function = 0, Device = 1 (6 bytes).
    dp[12] = 0x01; // HARDWARE_DEVICE_PATH
    dp[13] = 0x01; // HW_PCI_DP
    dp[14..16].copy_from_slice(&6u16.to_le_bytes());
    dp[16] = 0x00;
    dp[17] = 0x01;
    // HARDDRIVE_DEVICE_PATH (42 bytes).
    let o = 18;
    dp[o] = 0x04; // MEDIA_DEVICE_PATH
    dp[o + 1] = 0x01; // MEDIA_HARDDRIVE_DP
    dp[o + 2..o + 4].copy_from_slice(&42u16.to_le_bytes());
    dp[o + 4..o + 8].copy_from_slice(&partition_number.to_le_bytes());
    dp[o + 8..o + 16].copy_from_slice(&start_lba.to_le_bytes());
    dp[o + 16..o + 24].copy_from_slice(&size_lbas.to_le_bytes());
    dp[o + 24..o + 40].copy_from_slice(&partition_guid);
    dp[o + 40] = 0x02; // MBRType = GPT
    dp[o + 41] = 0x02; // SignatureType = GUID
    dp[o + 42..o + 46].copy_from_slice(&[0x7F, 0xFF, 0x04, 0x00]); // End-of-Device-Path
    dp
}

/// Encode a UEFI 2.70 §10.3.6.4 `FILEPATH_DEVICE_PATH` node followed by End-of-Device-Path.
pub fn encode_filepath_device_path(path: &str) -> Vec<u8> {
    let mut utf16: Vec<u8> = path
        .encode_utf16()
        .chain(std::iter::once(0u16))
        .flat_map(u16::to_le_bytes)
        .collect();
    let node_len = (4 + utf16.len()).min(u16::MAX as usize);
    let mut dp = Vec::with_capacity(node_len + 4);
    dp.push(0x04); // MEDIA_DEVICE_PATH
    dp.push(0x04); // MEDIA_FILEPATH_DP
    dp.extend_from_slice(&(node_len as u16).to_le_bytes());
    utf16.truncate(node_len - 4);
    dp.extend_from_slice(&utf16);
    dp.extend_from_slice(&[0x7F, 0xFF, 0x04, 0x00]); // End-of-Device-Path
    dp
}

/// Replace the bare End-of-Device-Path installed by `install_loaded_image_protocol`
/// with a real GPT `HARDDRIVE_DEVICE_PATH` on `DeviceHandle` and a `FILEPATH_DEVICE_PATH`
/// in `LoadedImage->FilePath` (UEFI 2.70 §9.1 / §10.3.6).
pub fn attach_esp_device_paths(
    fw: &mut UefiFirmware,
    bus: &mut SystemBus,
    loaded_image_addr: u64,
    hd_dp_addr: u64,
    file_dp_addr: u64,
    partition_number: u32,
    start_lba: u64,
    size_lbas: u64,
    partition_guid: [u8; 16],
    boot_path: &str,
) -> Result<(), BusError> {
    let hd_dp =
        encode_gpt_harddrive_device_path(partition_number, start_lba, size_lbas, partition_guid);
    bus.load_phys_bytes(hd_dp_addr, &hd_dp)?;
    let file_dp = encode_filepath_device_path(boot_path);
    bus.load_phys_bytes(file_dp_addr, &file_dp)?;
    // Update LoadedImage->FilePath (+0x20) and registered EFI_DEVICE_PATH_PROTOCOL.
    bus.write_phys_bytes(loaded_image_addr + 0x20, &file_dp_addr.to_le_bytes())?;
    fw.register_protocol(
        crate::system::boot::uefi_services::EFI_DEVICE_PATH_GUID,
        hd_dp_addr,
    );
    fw.handles.register(
        1,
        crate::system::boot::uefi_services::EFI_DEVICE_PATH_GUID,
        hd_dp_addr,
    );
    // Parent raw-disk handle (handle 2): ACPI/PCI prefix + End-of-Device-Path.
    let parent_dp_addr = hd_dp_addr + 0x60;
    let mut parent_dp = [0u8; 22];
    parent_dp[..18].copy_from_slice(&hd_dp[..18]);
    parent_dp[18..22].copy_from_slice(&[0x7F, 0xFF, 0x04, 0x00]);
    bus.load_phys_bytes(parent_dp_addr, &parent_dp)?;
    fw.handles.register(
        2,
        crate::system::boot::uefi_services::EFI_DEVICE_PATH_GUID,
        parent_dp_addr,
    );
    // Partition BlockIo (LogicalPartition=1, LBA offset=start_lba) on handle 1.
    let part_bio = hd_dp_addr + 0x100;
    let part_media = hd_dp_addr + 0x140;
    let mut pmedia = [0u8; 32];
    pmedia[0x00..0x04].copy_from_slice(&1u32.to_le_bytes());
    pmedia[0x05] = 1; // MediaPresent
    pmedia[0x06] = 1; // LogicalPartition = true
    pmedia[0x0C..0x10].copy_from_slice(&512u32.to_le_bytes());
    pmedia[0x18..0x20].copy_from_slice(&size_lbas.saturating_sub(1).to_le_bytes());
    bus.load_phys_bytes(part_media, &pmedia)?;
    let mut pbio = [0u8; 48];
    pbio[0x00..0x08].copy_from_slice(&0x0001_0000u64.to_le_bytes());
    pbio[0x08..0x10].copy_from_slice(&part_media.to_le_bytes());
    pbio[0x10..0x18].copy_from_slice(&UefiServiceId::BlockIoReset.trap_addr().to_le_bytes());
    pbio[0x18..0x20].copy_from_slice(&UefiServiceId::BlockIoReadBlocks.trap_addr().to_le_bytes());
    pbio[0x20..0x28].copy_from_slice(&UefiServiceId::BlockIoWriteBlocks.trap_addr().to_le_bytes());
    pbio[0x28..0x30].copy_from_slice(&UefiServiceId::BlockIoFlushBlocks.trap_addr().to_le_bytes());
    bus.load_phys_bytes(part_bio, &pbio)?;
    fw.handles.set_block_io_lba_offset(part_bio, start_lba);
    fw.handles.register(
        1,
        crate::system::boot::uefi_services::EFI_BLOCK_IO_GUID,
        part_bio,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::boot::uefi_services::EFI_GOP_GUID;
    use crate::system::devices::install_acpi_tables;

    #[test]
    fn pe32_plus_loader_and_win64_uefi_trap_dispatch_end_to_end() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let acpi = install_acpi_tables(&mut bus, 0xE0000, 1).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        let (env, mut fw) =
            install_uefi_dispatch_env(&mut bus, 0xE1000, acpi.rsdp, 0x20_0000, 0x10_0000, gop)
                .unwrap();

        // Build synthetic PE32+ image with 1 `.text` section carrying marker bytes.
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
        let opt_size = 0xF0u16;
        pe[0x94..0x96].copy_from_slice(&opt_size.to_le_bytes());
        let opt = 0x98;
        pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // Entry RVA
        pe[opt + 24..opt + 32].copy_from_slice(&0x0010_0000u64.to_le_bytes()); // ImageBase
        pe[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        pe[opt + 68..opt + 70].copy_from_slice(&10u16.to_le_bytes()); // EFI App
        // Section header 0 at opt + opt_size: `.text` -> RVA 0x1000, raw 0x200, size 0x10.
        let sh = opt + opt_size as usize;
        pe[sh..sh + 5].copy_from_slice(b".text");
        pe[sh + 8..sh + 12].copy_from_slice(&0x10u32.to_le_bytes());
        pe[sh + 12..sh + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[sh + 16..sh + 20].copy_from_slice(&0x10u32.to_le_bytes());
        pe[sh + 20..sh + 24].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0x200..0x204].copy_from_slice(&[0x48, 0x89, 0xCA, 0xC3]);

        let loaded = load_pe32_plus_image(&mut bus, &pe, 0x10_0000).unwrap();
        assert_eq!(loaded.entry_point, 0x10_1000);
        let mut text = [0u8; 4];
        bus.read_phys_bytes(loaded.entry_point, &mut text).unwrap();
        assert_eq!(text, [0x48, 0x89, 0xCA, 0xC3]);

        // Walk EFI_SYSTEM_TABLE -> ConOut::OutputString trap address and invoke via Win64 ABI.
        let con_out = bus.read_phys_u64(env.system_table + 0x40);
        let out_fn = bus.read_phys_u64(con_out + 0x08);
        let svc = UefiServiceId::from_trap_addr(out_fn).unwrap();
        assert_eq!(svc, UefiServiceId::ConOutOutputString);
        let msg: Vec<u8> = "FISS EFI\n\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        bus.write_phys_bytes(0x12_0000, &msg).unwrap();
        assert_eq!(
            dispatch_uefi_call(&mut fw, &mut bus, svc, con_out, 0x12_0000, 0, 0, 0x18_0000),
            EFI_SUCCESS
        );
        assert_eq!(fw.console_output(), "FISS EFI\n");

        // LocateProtocol(EFI_GOP_GUID) -> returns GOP protocol pointer.
        let bs = bus.read_phys_u64(env.system_table + 0x60);
        let loc_fn = bus.read_phys_u64(bs + 0x140);
        let loc_svc = UefiServiceId::from_trap_addr(loc_fn).unwrap();
        bus.write_phys_bytes(0x12_1000, &EFI_GOP_GUID).unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw, &mut bus, loc_svc, 0x12_1000, 0, 0x12_1020, 0, 0x18_0000
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(0x12_1020), env.gop_protocol);

        // AllocatePages -> GetMemoryMap -> ExitBootServices.
        let alloc_fn = bus.read_phys_u64(bs + 0x28);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(alloc_fn).unwrap(),
                0,
                2,
                4,
                0x12_2000,
                0x18_0000
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(0x12_2000), 0x20_0000);

        let gmm_fn = bus.read_phys_u64(bs + 0x38);
        let rsp = 0x18_0000u64;
        bus.write_phys_bytes(0x12_3000, &256u64.to_le_bytes())
            .unwrap();
        bus.write_phys_bytes(rsp + 0x28, &0x12_3028u64.to_le_bytes())
            .unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(gmm_fn).unwrap(),
                0x12_3000,
                0x12_4000,
                0x12_3010,
                0x12_3018,
                rsp,
            ),
            EFI_SUCCESS
        );
        let map_key = bus.read_phys_u64(0x12_3010);
        assert_eq!(
            bus.read_phys_u64(0x12_3018),
            EFI_MEMORY_DESCRIPTOR_SIZE as u64
        );
        assert_eq!(bus.read_phys_u32(0x12_3028), EFI_MEMORY_DESCRIPTOR_VERSION);

        let exit_fn = bus.read_phys_u64(bs + 0xE8);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(exit_fn).unwrap(),
                1,
                map_key,
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        assert!(!fw.boot_services_active);
    }

    #[test]
    fn handle_protocol_memops_and_set_virtual_address_map() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        let (env, mut fw) =
            install_uefi_dispatch_env(&mut bus, 0xE1000, 0xE0000, 0x20_0000, 0x10_0000, gop)
                .unwrap();

        let li_addr = install_loaded_image_protocol(
            &mut fw,
            &mut bus,
            0x12_0000,
            env.system_table,
            0x10_0000,
            0x5000,
        )
        .unwrap();
        let guid_addr = 0x12_0100;
        bus.write_phys_bytes(
            guid_addr,
            &crate::system::boot::uefi_services::EFI_LOADED_IMAGE_GUID,
        )
        .unwrap();
        let out_ptr = 0x12_0200;

        // HandleProtocol resolves EFI_LOADED_IMAGE_PROTOCOL_GUID.
        let hp_fn = bus.read_phys_u64(env.boot_services + 0x98);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(hp_fn).unwrap(),
                1,
                guid_addr,
                out_ptr,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(out_ptr), li_addr);
        assert_eq!(bus.read_phys_u64(li_addr + 0x18), 1);
        let fp_addr = bus.read_phys_u64(li_addr + 0x20);
        assert_eq!(fp_addr, li_addr + 0x60);
        assert_eq!(bus.read_phys_u64(li_addr + 0x40), 0x10_0000);
        assert_eq!(bus.read_phys_u64(li_addr + 0x48), 0x5000);

        // HandleProtocol resolves EFI_DEVICE_PATH_PROTOCOL_GUID on DeviceHandle=1.
        let dp_guid_addr = 0x12_0120;
        bus.write_phys_bytes(
            dp_guid_addr,
            &crate::system::boot::uefi_services::EFI_DEVICE_PATH_GUID,
        )
        .unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(hp_fn).unwrap(),
                1,
                dp_guid_addr,
                out_ptr,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        let dp_ptr = bus.read_phys_u64(out_ptr);
        assert_eq!(dp_ptr, fp_addr);
        let mut node = [0u8; 4];
        bus.read_phys_bytes(dp_ptr, &mut node).unwrap();
        assert_eq!(node, [0x7F, 0xFF, 0x04, 0x00]);

        // SetMem + overlapping CopyMem.
        let set_fn = bus.read_phys_u64(env.boot_services + 0x168);
        let copy_fn = bus.read_phys_u64(env.boot_services + 0x160);
        let stall_fn = bus.read_phys_u64(env.boot_services + 0xF8);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(set_fn).unwrap(),
                0x13_0000,
                8,
                0xAB,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        bus.write_phys_bytes(0x13_0000, b"ABCDEFGH").unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(copy_fn).unwrap(),
                0x13_0002,
                0x13_0000,
                6,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        let mut got = [0u8; 8];
        bus.read_phys_bytes(0x13_0000, &mut got).unwrap();
        assert_eq!(&got, b"ABABCDEF");
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(stall_fn).unwrap(),
                1000,
                0,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );

        // SetVirtualAddressMap fails before ExitBootServices, succeeds after.
        let vam_fn = bus.read_phys_u64(env.runtime_services + 0x38);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(vam_fn).unwrap(),
                0,
                0,
                0,
                0,
                0x18_0000,
            ),
            crate::system::boot::uefi_services::EFI_UNSUPPORTED
        );
        let key = fw.map_key;
        assert_eq!(fw.exit_boot_services(key), EFI_SUCCESS);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(vam_fn).unwrap(),
                0,
                0,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert!(fw.virtual_address_map_set);
    }

    #[test]
    fn con_in_keystroke_queue_and_stderr_wired() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        let (env, mut fw) =
            install_uefi_dispatch_env(&mut bus, 0xE1000, 0xE0000, 0x20_0000, 0x10_0000, gop)
                .unwrap();
        let con_in = bus.read_phys_u64(env.system_table + 0x30);
        let std_err = bus.read_phys_u64(env.system_table + 0x50);
        assert_ne!(con_in, 0);
        assert_eq!(std_err, env.con_out);

        let read_key_fn = bus.read_phys_u64(con_in + 0x08);
        let reset_fn = bus.read_phys_u64(con_in);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(read_key_fn).unwrap(),
                con_in,
                0x13_0000,
                0,
                0,
                0x18_0000,
            ),
            crate::system::boot::uefi_services::EFI_NOT_READY
        );
        fw.push_key(0, u16::from(b'\r'));
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(read_key_fn).unwrap(),
                con_in,
                0x13_0000,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u16(0x13_0000), 0);
        assert_eq!(bus.read_phys_u16(0x13_0002), u16::from(b'\r'));
        fw.push_key(0x17, 0); // Escape
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(reset_fn).unwrap(),
                con_in,
                0,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(read_key_fn).unwrap(),
                con_in,
                0x13_0000,
                0,
                0,
                0x18_0000,
            ),
            crate::system::boot::uefi_services::EFI_NOT_READY
        );

        // Verify IEEE 802.3 CRC32 vector + valid header CRC32 on SystemTable/BootServices/RuntimeServices.
        assert_eq!(efi_crc32(b"123456789"), 0xCBF4_3926);
        for (base, len) in [
            (env.system_table, 120usize),
            (env.boot_services, 376),
            (env.runtime_services, 144),
        ] {
            let mut raw = vec![0u8; len];
            bus.read_phys_bytes(base, &mut raw).unwrap();
            let stored = u32::from_le_bytes(raw[16..20].try_into().unwrap());
            raw[16..20].fill(0);
            assert_eq!(stored, efi_crc32(&raw));
        }
        let crc_fn = bus.read_phys_u64(env.boot_services + 0x158);
        bus.write_phys_bytes(0x13_0500, b"123456789").unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(crc_fn).unwrap(),
                0x13_0500,
                9,
                0x13_0510,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u32(0x13_0510), 0xCBF4_3926);

        // OpenProtocol/CloseProtocol, RuntimeServices::GetTime, and ResetSystem.
        let open_p = bus.read_phys_u64(env.boot_services + 0x118);
        let close_p = bus.read_phys_u64(env.boot_services + 0x120);
        let get_time = bus.read_phys_u64(env.runtime_services + 0x18);
        let reset_sys = bus.read_phys_u64(env.runtime_services + 0x68);
        bus.write_phys_bytes(0x13_0600, &crate::system::boot::uefi_services::EFI_GOP_GUID)
            .unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(open_p).unwrap(),
                1,
                0x13_0600,
                0x13_0620,
                1,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(0x13_0620), env.gop_protocol);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(close_p).unwrap(),
                1,
                0x13_0600,
                1,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(get_time).unwrap(),
                0x13_0640,
                0,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u16(0x13_0640), 2026);
        assert_eq!(bus.read_phys_u8(0x13_0642), 12);
        assert_eq!(bus.read_phys_u8(0x13_0643), 30);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(reset_sys).unwrap(),
                2, // EfiResetShutdown
                0,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(fw.reset_request, Some(2));
    }

    #[test]
    fn uefi_events_and_locate_handle_buffer() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let (env, mut fw) = install_uefi_dispatch_env(
            &mut bus,
            0xE1000,
            0xE0000,
            0x20_0000,
            0x10_0000,
            GopMode::default_1024x768(0xE000_0000),
        )
        .unwrap();
        let bs = env.boot_services;
        let create_ev = bus.read_phys_u64(bs + 0x50);
        let wait_ev = bus.read_phys_u64(bs + 0x60);
        let signal_ev = bus.read_phys_u64(bs + 0x68);
        let close_ev = bus.read_phys_u64(bs + 0x70);
        let loc_hb = bus.read_phys_u64(bs + 0x138);

        bus.write_phys_u64(0x18_0028, 0x13_0700);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(create_ev).unwrap(),
                0,
                0,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        let ev = bus.read_phys_u64(0x13_0700);
        assert_ne!(ev, 0);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(wait_ev).unwrap(),
                1,
                0x13_0700,
                0x13_0708,
                0,
                0x18_0000,
            ),
            crate::system::boot::uefi_services::EFI_NOT_READY
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(signal_ev).unwrap(),
                ev,
                0,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(wait_ev).unwrap(),
                1,
                0x13_0700,
                0x13_0708,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(0x13_0708), 0);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(close_ev).unwrap(),
                ev,
                0,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );

        // LocateHandleBuffer(ByProtocol, &EFI_GOP_GUID) returns count=1 and handle=1.
        bus.write_phys_bytes(0x13_0710, &crate::system::boot::uefi_services::EFI_GOP_GUID)
            .unwrap();
        bus.write_phys_u64(0x18_0028, 0x13_0728);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(loc_hb).unwrap(),
                2,
                0x13_0710,
                0,
                0x13_0720,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(0x13_0720), 1);
        let arr = bus.read_phys_u64(0x13_0728);
        assert_eq!(bus.read_phys_u64(arr), 1);

        // Unknown GUID returns EFI_NOT_FOUND.
        bus.write_phys_bytes(0x13_0710, &[0xFF; 16]).unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(loc_hb).unwrap(),
                2,
                0x13_0710,
                0,
                0x13_0720,
                0x18_0000,
            ),
            crate::system::boot::uefi_services::EFI_NOT_FOUND
        );
    }

    #[test]
    fn simple_fs_protocol_reads_esp_file_via_open_seek_read_close() {
        use crate::system::boot::esp::Fat32Volume;
        use crate::system::devices::MemoryDisk;
        use crate::system::devices::ata::SECTOR_SIZE;

        // Build minimal FAT32 partition containing \EFI\BCD.
        let mut disk = vec![0u8; 16 * SECTOR_SIZE];
        let bpb = &mut disk[0..SECTOR_SIZE];
        bpb[11..13].copy_from_slice(&512u16.to_le_bytes());
        bpb[13] = 1;
        bpb[14..16].copy_from_slice(&1u16.to_le_bytes());
        bpb[16] = 1;
        bpb[36..40].copy_from_slice(&1u32.to_le_bytes());
        bpb[44..48].copy_from_slice(&2u32.to_le_bytes());
        bpb[510] = 0x55;
        bpb[511] = 0xAA;
        let fat = &mut disk[SECTOR_SIZE..2 * SECTOR_SIZE];
        for c in [2usize, 3, 4] {
            fat[c * 4..c * 4 + 4].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        }
        let sec = |cl: usize| (2 + (cl - 2)) * SECTOR_SIZE;
        // Root dir -> EFI (dir, cluster 3).
        disk[sec(2)..sec(2) + 11].copy_from_slice(b"EFI        ");
        disk[sec(2) + 11] = 0x10;
        disk[sec(2) + 26..sec(2) + 28].copy_from_slice(&3u16.to_le_bytes());
        // EFI dir -> BCD (file, cluster 4, payload "BCD-DATA-OK!").
        let payload = b"BCD-DATA-OK!";
        disk[sec(3)..sec(3) + 11].copy_from_slice(b"BCD        ");
        disk[sec(3) + 11] = 0x20;
        disk[sec(3) + 26..sec(3) + 28].copy_from_slice(&4u16.to_le_bytes());
        disk[sec(3) + 28..sec(3) + 32].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        disk[sec(4)..sec(4) + payload.len()].copy_from_slice(payload);

        let mem_disk = MemoryDisk::from_bytes(disk);
        let vol = Fat32Volume::mount(&mem_disk, 0).unwrap();

        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        let (env, mut fw) =
            install_uefi_dispatch_env(&mut bus, 0xE1000, 0xE0000, 0x20_0000, 0x10_0000, gop)
                .unwrap();
        install_simple_fs_protocol(
            &mut fw,
            &mut bus,
            0x12_0000,
            0x12_0100,
            Box::new(mem_disk),
            vol,
        )
        .unwrap();

        // HandleProtocol(SFS) -> OpenVolume -> Open(\EFI\BCD) -> SetPosition(4) -> GetPosition -> Read -> Close.
        let guid_addr = 0x12_1000;
        bus.write_phys_bytes(
            guid_addr,
            &crate::system::boot::uefi_services::EFI_SIMPLE_FILE_SYSTEM_GUID,
        )
        .unwrap();
        let hp_fn = bus.read_phys_u64(env.boot_services + 0x98);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(hp_fn).unwrap(),
                1,
                guid_addr,
                0x12_1100,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        let sfs = bus.read_phys_u64(0x12_1100);
        let open_vol_fn = bus.read_phys_u64(sfs + 0x08);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(open_vol_fn).unwrap(),
                sfs,
                0x12_1108,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        let root = bus.read_phys_u64(0x12_1108);
        let path_addr = 0x12_1200;
        let path_utf16: Vec<u16> = "\\EFI\\BCD\0".encode_utf16().collect();
        for (i, u) in path_utf16.iter().enumerate() {
            bus.write_phys_u16(path_addr + (i as u64) * 2, *u);
        }
        let open_fn = bus.read_phys_u64(root + 0x08);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(open_fn).unwrap(),
                root,
                0x12_1110,
                path_addr,
                1,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        // Verify FileOpen allocated its struct from the pool (never overlapping BlockIo at +0x200).
        let file = bus.read_phys_u64(0x12_1110);
        assert!(
            file >= 0x20_0000,
            "expected FileOpen handle from UEFI pool, got 0x{file:X}"
        );
        let set_pos_fn = bus.read_phys_u64(file + 0x38);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(set_pos_fn).unwrap(),
                file,
                4,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        let get_pos_fn = bus.read_phys_u64(file + 0x30);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(get_pos_fn).unwrap(),
                file,
                0x12_1118,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(0x12_1118), 4);

        let read_fn = bus.read_phys_u64(file + 0x20);
        bus.write_phys_u64(0x12_1120, 16);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(read_fn).unwrap(),
                file,
                0x12_1120,
                0x12_1300,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(0x12_1120), 8);
        let mut got = [0u8; 8];
        bus.read_phys_bytes(0x12_1300, &mut got).unwrap();
        assert_eq!(&got, b"DATA-OK!");

        let close_fn = bus.read_phys_u64(file + 0x10);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(close_fn).unwrap(),
                file,
                0,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );

        // EFI_BLOCK_IO_PROTOCOL over the same mounted disk image.
        install_block_io_protocol(&mut fw, &mut bus, 0x12_0200, 0x12_0240).unwrap();
        let bio_guid = 0x12_1400;
        bus.write_phys_bytes(
            bio_guid,
            &crate::system::boot::uefi_services::EFI_BLOCK_IO_GUID,
        )
        .unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(hp_fn).unwrap(),
                1,
                bio_guid,
                0x12_1420,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        let bio = bus.read_phys_u64(0x12_1420);
        // Verify EFI_BLOCK_IO_MEDIA offsets per UEFI 2.70 §13.9 (IoAlign at +0x10, LastBlock at +0x18).
        let media = bus.read_phys_u64(bio + 0x08);
        assert_eq!(bus.read_phys_u32(media + 0x0C), 512);
        assert_eq!(bus.read_phys_u32(media + 0x10), 0);
        assert_eq!(
            bus.read_phys_u64(media + 0x18),
            fw.block_sector_count().unwrap() - 1
        );
        // Verify EFI_FILE_PROTOCOL Delete/Write/GetInfo/SetInfo/Flush and ConOut slots are non-null.
        for off in [0x18u64, 0x28, 0x40, 0x48, 0x50] {
            assert_eq!(
                UefiServiceId::from_trap_addr(bus.read_phys_u64(0x12_0100 + off)),
                Some(UefiServiceId::BsUnsupported),
                "FileProtocol slot 0x{off:X}"
            );
        }
        for off in [0x00u64, 0x10, 0x20, 0x28, 0x30, 0x38, 0x40] {
            assert_eq!(
                UefiServiceId::from_trap_addr(bus.read_phys_u64(env.con_out + off)),
                Some(UefiServiceId::ConOutNoopSuccess),
                "ConOut slot 0x{off:X}"
            );
        }
        assert_eq!(
            UefiServiceId::from_trap_addr(bus.read_phys_u64(env.con_out + 0x18)),
            Some(UefiServiceId::ConOutQueryMode),
            "ConOut slot 0x18"
        );
        // ConOut->Mode (+0x48) must point to a valid SIMPLE_TEXT_OUTPUT_MODE struct.
        let co_mode = bus.read_phys_u64(env.con_out + 0x48);
        assert_ne!(co_mode, 0);
        assert_eq!(bus.read_phys_u32(co_mode), 1); // MaxMode
        assert_eq!(bus.read_phys_u32(co_mode + 0x04), 0); // Mode
        assert_eq!(bus.read_phys_u32(co_mode + 0x08), 0x07); // Attribute
        let write_fn = bus.read_phys_u64(bio + 0x20);
        let read_blocks_fn = bus.read_phys_u64(bio + 0x18);
        let flush_fn = bus.read_phys_u64(bio + 0x28);
        let pattern = vec![0x5Au8; 512];
        bus.write_phys_bytes(0x14_0000, &pattern).unwrap();
        bus.write_phys_u64(0x18_0028, 0x14_0000);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(write_fn).unwrap(),
                bio,
                1,
                10,
                512,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(flush_fn).unwrap(),
                bio,
                0,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        bus.write_phys_u64(0x18_0028, 0x14_1000);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(read_blocks_fn).unwrap(),
                bio,
                1,
                10,
                512,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        let mut read_back = vec![0u8; 512];
        bus.read_phys_bytes(0x14_1000, &mut read_back).unwrap();
        assert_eq!(read_back, pattern);
        // Misaligned buffer size returns EFI_BAD_BUFFER_SIZE.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(read_blocks_fn).unwrap(),
                bio,
                1,
                10,
                100,
                0x18_0000,
            ),
            crate::system::boot::uefi_services::EFI_BAD_BUFFER_SIZE
        );
    }

    #[test]
    fn uefi_tpl_watchdog_nvram_query_and_allocate_pages_mem_type() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let (env, mut fw) = install_uefi_dispatch_env(
            &mut bus,
            0xE1000,
            0xE0000,
            0x20_0000,
            0x10_0000,
            GopMode::default_1024x768(0xE000_0000),
        )
        .unwrap();

        // BootServices table CRC32 remains valid with RaiseTPL/RestoreTPL/SetWatchdogTimer wired.
        let mut bs = [0u8; 376];
        bus.read_phys_bytes(env.boot_services, &mut bs).unwrap();
        let stored_crc = u32::from_le_bytes(bs[16..20].try_into().unwrap());
        bs[16..20].fill(0);
        assert_eq!(efi_crc32(&bs), stored_crc);

        let raise_tpl = bus.read_phys_u64(env.boot_services + 0x18);
        let restore_tpl = bus.read_phys_u64(env.boot_services + 0x20);
        let set_watchdog = bus.read_phys_u64(env.boot_services + 0x100);
        let get_next_var = bus.read_phys_u64(env.runtime_services + 0x50);
        let query_var_info = bus.read_phys_u64(env.runtime_services + 0x80);

        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(raise_tpl).unwrap(),
                0x10,
                0,
                0,
                0,
                0x18_0000,
            ),
            4
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(restore_tpl).unwrap(),
                4,
                0,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(set_watchdog).unwrap(),
                0,
                0,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(get_next_var).unwrap(),
                0,
                0,
                0,
                0,
                0x18_0000,
            ),
            EFI_INVALID_PARAMETER
        );
        // Valid empty seed on empty NVRAM store returns EFI_NOT_FOUND per UEFI 2.70 §8.2.
        bus.write_phys_u64(0x16_0000, 64);
        bus.write_phys_u16(0x16_0100, 0);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(get_next_var).unwrap(),
                0x16_0000,
                0x16_0100,
                0x16_0200,
                0,
                0x18_0000,
            ),
            crate::system::boot::uefi_services::EFI_NOT_FOUND
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::from_trap_addr(query_var_info).unwrap(),
                7,
                0x15_0000,
                0x15_0008,
                0x15_0010,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(0x15_0000), 64 * 1024);
        assert_eq!(bus.read_phys_u64(0x15_0008), 64 * 1024);
        assert_eq!(bus.read_phys_u64(0x15_0010), 16 * 1024);

        // AllocatePages preserves caller's EfiMemoryType (6 = RuntimeServicesData).
        bus.write_phys_u64(0x15_0020, 0);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsAllocatePages,
                0,
                6,
                2,
                0x15_0020,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        bus.write_phys_u64(0x15_0030, 512);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsGetMemoryMap,
                0x15_0030,
                0x15_0100,
                0x15_0038,
                0x15_0040,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        let desc_count = (bus.read_phys_u64(0x15_0030) as usize) / EFI_MEMORY_DESCRIPTOR_SIZE;
        let saw_rt_data = (0..desc_count)
            .any(|i| bus.read_phys_u32(0x15_0100 + (i * EFI_MEMORY_DESCRIPTOR_SIZE) as u64) == 6);
        assert!(
            saw_rt_data,
            "GetMemoryMap must report RuntimeServicesData (6)"
        );
    }

    #[test]
    fn pe32_plus_loader_applies_basereloc_and_zeros_bss() {
        let mut img = vec![0u8; 0x600];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        let pe = 0x40usize;
        img[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let coff = pe + 4;
        img[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        img[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes()); // .data, .reloc
        img[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes()); // opt_size
        let opt = coff + 20;
        img[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        img[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
        img[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes()); // ImageBase
        img[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // SizeOfImage
        img[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        img[opt + 68..opt + 70].copy_from_slice(&10u16.to_le_bytes()); // EFI application
        img[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        // DataDirectory[5] = BASERELOC at RVA 0x2000, size 16.
        let dd5 = opt + 112 + 5 * 8;
        img[dd5..dd5 + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        img[dd5 + 4..dd5 + 8].copy_from_slice(&16u32.to_le_bytes());

        // Section 0: .data (RVA 0x1000, VirtSize 0x100, RawPtr 0x200, RawSize 0x10)
        let s0 = opt + 0xF0;
        img[s0..s0 + 5].copy_from_slice(b".data");
        img[s0 + 8..s0 + 12].copy_from_slice(&0x100u32.to_le_bytes());
        img[s0 + 12..s0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        img[s0 + 16..s0 + 20].copy_from_slice(&0x10u32.to_le_bytes());
        img[s0 + 20..s0 + 24].copy_from_slice(&0x200u32.to_le_bytes());

        // Section 1: .reloc (RVA 0x2000, VirtSize 16, RawPtr 0x400, RawSize 16)
        let s1 = s0 + 40;
        img[s1..s1 + 6].copy_from_slice(b".reloc");
        img[s1 + 8..s1 + 12].copy_from_slice(&16u32.to_le_bytes());
        img[s1 + 12..s1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        img[s1 + 16..s1 + 20].copy_from_slice(&16u32.to_le_bytes());
        img[s1 + 20..s1 + 24].copy_from_slice(&0x400u32.to_le_bytes());

        // .data contents: DIR64 slot @ +0x00, HIGHLOW slot @ +0x08.
        img[0x200..0x208].copy_from_slice(&0x0000_0001_4000_1234u64.to_le_bytes());
        img[0x208..0x20C].copy_from_slice(&0x4000_5678u32.to_le_bytes());

        // .reloc block for page 0x1000: DIR64(+0x00), HIGHLOW(+0x08), ABSOLUTE(0), ABSOLUTE(0).
        img[0x400..0x404].copy_from_slice(&0x1000u32.to_le_bytes());
        img[0x404..0x408].copy_from_slice(&16u32.to_le_bytes());
        img[0x408..0x40A].copy_from_slice(&((10u16 << 12) | 0x000).to_le_bytes());
        img[0x40A..0x40C].copy_from_slice(&((3u16 << 12) | 0x008).to_le_bytes());

        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x20_0000).unwrap();
        // Dirty RAM inside `.bss` tail to confirm loader zeroes it.
        bus.write_phys_u64(0x10_1080, 0xDEAD_BEEF_CAFE_BABE);

        let loaded = load_pe32_plus_image(&mut bus, &img, 0x10_0000).unwrap();
        assert_eq!(loaded.entry_point, 0x10_1000);
        assert_eq!(bus.read_phys_u64(0x10_1000), 0x10_1234);
        assert_eq!(bus.read_phys_u32(0x10_1008), 0x0010_5678);
        assert_eq!(bus.read_phys_u64(0x10_1080), 0);
    }

    #[test]
    fn clang_compiled_uefi_pe32_plus_boots_end_to_end_if_available() {
        use std::process::Command;
        use std::sync::{Arc, Mutex};

        let has_clang = Command::new("clang")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        let has_lld = Command::new("lld-link")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_clang || !has_lld {
            return;
        }

        let dir = std::env::temp_dir().join(format!("fission_uefi_e2e_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let c_path = dir.join("app.c");
        let obj_path = dir.join("app.obj");
        let efi_path = dir.join("app.efi");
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
    uint64_t _pad2;
    EFI_STATUS (*Stall)(uint64_t);
    EFI_STATUS (*SetWatchdogTimer)(uint64_t, uint64_t, uint64_t, uint16_t*);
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
static uint16_t g_msg[] = u"CLANG EFI OK\n";
uint16_t *g_msg_ptr = g_msg;
static uint8_t g_bss[64];
EFI_STATUS efi_main(EFI_HANDLE img, EFI_SYSTEM_TABLE *st) {
    if (g_bss[0] != 0 || g_bss[63] != 0) return 1;
    uint64_t tpl = st->BS->RaiseTPL(0x10);
    st->BS->SetWatchdogTimer(0, 0, 0, 0);
    st->ConOut->OutputString(st->ConOut, g_msg_ptr);
    uint64_t page = 0;
    if (st->BS->AllocatePages(0, 6, 2, &page) != 0) return 2;
    uint8_t map[512];
    uint64_t msz = sizeof(map), mkey = 0, dsz = 0; uint32_t dver = 0;
    if (st->BS->GetMemoryMap(&msz, map, &mkey, &dsz, &dver) != 0) return 3;
    int seen_rt = 0;
    for (uint64_t o = 0; o + dsz <= msz; o += dsz) {
        if (*(uint32_t*)(map + o) == 6) seen_rt = 1;
    }
    if (!seen_rt) return 4;
    st->BS->RestoreTPL(tpl);
    if (st->BS->ExitBootServices(img, mkey) != 0) return 5;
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

        let (mut m, _ids, uefi_env, fw) =
            crate::system::machine::PcMachine::standard_modern(16 * 1024 * 1024, 2, 128).unwrap();
        m.cpu.cr0 &= !crate::system::x86::cr0::PG;
        // Dirty `.bss` region before loading so reloc+zero-fill are genuinely tested.
        m.bus.write_phys_u64(0x10_2040, 0xDEAD_BEEF_DEAD_BEEF);
        let loaded = load_pe32_plus_image(&mut m.bus, &efi_bytes, 0x10_0000).unwrap();

        let shared = Arc::new(Mutex::new(m));
        let fw_shared = Arc::new(Mutex::new(fw));
        let env_hle = crate::system::env::SystemEnv::from_shared(Arc::clone(&shared));
        let binary = fission_loader::loader::LoadedBinaryBuilder::new(
            "clang.efi".into(),
            fission_loader::loader::DataBuffer::Heap(vec![0x90]),
        )
        .format("raw")
        .is_64bit(true)
        .image_base(loaded.image_base)
        .entry_point(loaded.entry_point)
        .add_section(fission_loader::loader::SectionInfo {
            name: ".text".into(),
            virtual_address: loaded.image_base,
            virtual_size: u64::from(loaded.size_of_image),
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
        shared
            .lock()
            .unwrap()
            .bus
            .write_phys_u64(0x60_3000, 0x000F_0000);
        emu.write_register_u64("RSP", 0x60_3000).unwrap();
        emu.write_register_u64("RCX", 1).unwrap();
        emu.write_register_u64("RDX", uefi_env.system_table)
            .unwrap();

        let stats = crate::system::runner::SystemRunner::new(Arc::clone(&shared))
            .with_uefi(Arc::clone(&fw_shared))
            .run(&mut emu, 2000)
            .unwrap();

        let rax = emu.read_register_u64("RAX").unwrap_or(0);
        assert!(
            stats.powered_off,
            "clang EFI did not shut down cleanly: stats={stats:?} pc=0x{:X} rax=0x{rax:X} console={:?}",
            emu.pc,
            fw_shared.lock().unwrap().console_output()
        );
        assert_eq!(fw_shared.lock().unwrap().console_output(), "CLANG EFI OK\n");
        assert!(!fw_shared.lock().unwrap().boot_services_active);
    }

    #[test]
    fn get_next_variable_name_enumerates_sorted_nvram_and_reports_sizes() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        let gop_addr = gop.install(&mut bus, 0x10_0000).unwrap();
        let mut fw = UefiFirmware::new(0x20_0000, 0x10_0000, gop, gop_addr);

        let g1 = [1u8; 16];
        let g2 = [2u8; 16];
        fw.set_variable(g2, "BootOrder", vec![0, 0]);
        fw.set_variable(g1, "SecureBoot", vec![0]);

        let size_ptr = 0x15_0000u64;
        let name_ptr = 0x15_0100u64;
        let guid_ptr = 0x15_0200u64;

        // Seed empty string with buffer too small -> EFI_BUFFER_TOO_SMALL + exact byte count.
        bus.write_phys_u64(size_ptr, 2);
        bus.write_phys_u16(name_ptr, 0);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsGetNextVariableName,
                size_ptr,
                name_ptr,
                guid_ptr,
                0,
                0,
            ),
            crate::system::boot::uefi_services::EFI_BUFFER_TOO_SMALL
        );
        assert_eq!(
            bus.read_phys_u64(size_ptr),
            ("SecureBoot".len() + 1) as u64 * 2
        );

        // Enumerate first entry (g1, "SecureBoot").
        bus.write_phys_u64(size_ptr, 64);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsGetNextVariableName,
                size_ptr,
                name_ptr,
                guid_ptr,
                0,
                0,
            ),
            EFI_SUCCESS
        );
        let mut out_guid = [0u8; 16];
        bus.read_phys_bytes(guid_ptr, &mut out_guid).unwrap();
        assert_eq!(out_guid, g1);

        // Enumerate second entry (g2, "BootOrder").
        bus.write_phys_u64(size_ptr, 64);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsGetNextVariableName,
                size_ptr,
                name_ptr,
                guid_ptr,
                0,
                0,
            ),
            EFI_SUCCESS
        );
        bus.read_phys_bytes(guid_ptr, &mut out_guid).unwrap();
        assert_eq!(out_guid, g2);

        // After final entry -> EFI_NOT_FOUND.
        bus.write_phys_u64(size_ptr, 64);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsGetNextVariableName,
                size_ptr,
                name_ptr,
                guid_ptr,
                0,
                0,
            ),
            crate::system::boot::uefi_services::EFI_NOT_FOUND
        );

        // Unknown non-empty name -> EFI_INVALID_PARAMETER.
        let bogus: Vec<u8> = "Missing\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        bus.write_phys_bytes(name_ptr, &bogus).unwrap();
        bus.write_phys_u64(size_ptr, 64);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsGetNextVariableName,
                size_ptr,
                name_ptr,
                guid_ptr,
                0,
                0,
            ),
            EFI_INVALID_PARAMETER
        );
    }

    #[test]
    fn uefi_event_lifecycle_create_timer_signal_check_wait_close() {
        use crate::system::boot::uefi_services::{EFI_NOT_READY, EVT_NOTIFY_SIGNAL, EVT_TIMER};

        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        let gop_addr = gop.install(&mut bus, 0x10_0000).unwrap();
        let mut fw = UefiFirmware::new(0x20_0000, 0x10_0000, gop, gop_addr);

        let rsp = 0x16_0000u64;
        let out_ev = 0x16_0100u64;
        let ev_array = 0x16_0200u64;
        let out_idx = 0x16_0300u64;
        bus.write_phys_u64(rsp + 0x28, out_ev);

        // Create plain event.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCreateEvent,
                0,
                4,
                0,
                0,
                rsp
            ),
            EFI_SUCCESS
        );
        let ev_plain = bus.read_phys_u64(out_ev);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCheckEvent,
                ev_plain,
                0,
                0,
                0,
                rsp,
            ),
            EFI_NOT_READY
        );
        // SetTimer rejects non-EVT_TIMER handle.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsSetTimer,
                ev_plain,
                2,
                0,
                0,
                rsp,
            ),
            EFI_INVALID_PARAMETER
        );

        // Signal -> CheckEvent returns EFI_SUCCESS once and clears signaled state.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsSignalEvent,
                ev_plain,
                0,
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCheckEvent,
                ev_plain,
                0,
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCheckEvent,
                ev_plain,
                0,
                0,
                0,
                rsp,
            ),
            EFI_NOT_READY
        );

        // Create timer event, test relative 0 tick firing & cancel.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCreateEvent,
                u64::from(EVT_TIMER),
                4,
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        let ev_timer = bus.read_phys_u64(out_ev);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsSetTimer,
                ev_timer,
                2, // TimerRelative
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCheckEvent,
                ev_timer,
                0,
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        // One-shot timer disarms after firing.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCheckEvent,
                ev_timer,
                0,
                0,
                0,
                rsp,
            ),
            EFI_NOT_READY
        );

        // Periodic timer stays armed across CheckEvent.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsSetTimer,
                ev_timer,
                1, // TimerPeriodic
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCheckEvent,
                ev_timer,
                0,
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCheckEvent,
                ev_timer,
                0,
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );

        // WaitForEvent returns index of signaled event and clears it; unsignaled returns EFI_NOT_READY.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsSetTimer,
                ev_timer,
                0, // TimerCancel
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        bus.write_phys_u64(ev_array, ev_plain);
        bus.write_phys_u64(ev_array + 8, ev_timer);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsWaitForEvent,
                2,
                ev_array,
                out_idx,
                0,
                rsp,
            ),
            EFI_NOT_READY
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsSignalEvent,
                ev_timer,
                0,
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsWaitForEvent,
                2,
                ev_array,
                out_idx,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(out_idx), 1);

        // WaitForEvent falls back to active non-zero timer so timeout waits never hang.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsSetTimer,
                ev_timer,
                2,
                10_000,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCheckEvent,
                ev_timer,
                0,
                0,
                0,
                rsp,
            ),
            EFI_NOT_READY
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsWaitForEvent,
                2,
                ev_array,
                out_idx,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(out_idx), 1);

        // EVT_NOTIFY_SIGNAL cannot be waited/checked directly.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCreateEvent,
                u64::from(EVT_NOTIFY_SIGNAL),
                8,
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        let ev_notify = bus.read_phys_u64(out_ev);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCheckEvent,
                ev_notify,
                0,
                0,
                0,
                rsp,
            ),
            EFI_INVALID_PARAMETER
        );

        // CloseEvent removes handle; second close/check returns EFI_INVALID_PARAMETER.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCloseEvent,
                ev_plain,
                0,
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCloseEvent,
                ev_plain,
                0,
                0,
                0,
                rsp,
            ),
            EFI_INVALID_PARAMETER
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCheckEvent,
                ev_plain,
                0,
                0,
                0,
                rsp,
            ),
            EFI_INVALID_PARAMETER
        );
    }

    #[test]
    fn uefi_create_event_ex_signals_exit_bs_and_va_change_groups() {
        use crate::system::boot::uefi_services::{
            EFI_EVENT_GROUP_EXIT_BOOT_SERVICES, EFI_EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE,
            EVT_NOTIFY_SIGNAL, EVT_SIGNAL_EXIT_BOOT_SERVICES,
        };

        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let (env, mut fw) = install_uefi_dispatch_env(
            &mut bus,
            0xE1000,
            0xE0000,
            0x20_0000,
            0x10_0000,
            GopMode::default_1024x768(0xE000_0000),
        )
        .unwrap();

        // BootServices table CRC32 remains valid with CreateEventEx at +0x170.
        let mut bs = [0u8; 376];
        bus.read_phys_bytes(env.boot_services, &mut bs).unwrap();
        let stored_crc = u32::from_le_bytes(bs[16..20].try_into().unwrap());
        bs[16..20].fill(0);
        assert_eq!(efi_crc32(&bs), stored_crc);
        assert_eq!(
            UefiServiceId::from_trap_addr(bus.read_phys_u64(env.boot_services + 0x170)),
            Some(UefiServiceId::BsCreateEventEx)
        );

        let rsp = 0x18_0000u64;
        let out_ev = 0x19_0000u64;
        let ebs_guid_addr = 0x19_0020u64;
        let vac_guid_addr = 0x19_0040u64;
        bus.write_phys_bytes(ebs_guid_addr, &EFI_EVENT_GROUP_EXIT_BOOT_SERVICES)
            .unwrap();
        bus.write_phys_bytes(vac_guid_addr, &EFI_EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE)
            .unwrap();

        // Register legacy ExitBootServices event via CreateEvent.
        bus.write_phys_bytes(rsp + 0x28, &out_ev.to_le_bytes())
            .unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCreateEvent,
                u64::from(EVT_SIGNAL_EXIT_BOOT_SERVICES),
                0x10,
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        let ev_legacy_ebs = bus.read_phys_u64(out_ev);

        // Register group ExitBootServices event via CreateEventEx.
        bus.write_phys_bytes(rsp + 0x28, &ebs_guid_addr.to_le_bytes())
            .unwrap();
        bus.write_phys_bytes(rsp + 0x30, &out_ev.to_le_bytes())
            .unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCreateEventEx,
                u64::from(EVT_NOTIFY_SIGNAL),
                0x10,
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        let ev_group_ebs = bus.read_phys_u64(out_ev);

        // Register group VirtualAddressChange event via CreateEventEx.
        bus.write_phys_bytes(rsp + 0x28, &vac_guid_addr.to_le_bytes())
            .unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsCreateEventEx,
                u64::from(EVT_NOTIFY_SIGNAL),
                0x10,
                0,
                0,
                rsp,
            ),
            EFI_SUCCESS
        );
        let ev_group_vac = bus.read_phys_u64(out_ev);

        // Stale ExitBootServices key must NOT signal any event.
        assert_eq!(
            fw.exit_boot_services(fw.map_key.wrapping_add(1)),
            EFI_INVALID_PARAMETER
        );
        assert_eq!(fw.is_event_signaled(ev_legacy_ebs), Some(false));
        assert_eq!(fw.is_event_signaled(ev_group_ebs), Some(false));
        assert_eq!(fw.is_event_signaled(ev_group_vac), Some(false));

        // Exact ExitBootServices signals both legacy and group EBS events only.
        assert_eq!(fw.exit_boot_services(fw.map_key), EFI_SUCCESS);
        assert_eq!(fw.is_event_signaled(ev_legacy_ebs), Some(true));
        assert_eq!(fw.is_event_signaled(ev_group_ebs), Some(true));
        assert_eq!(fw.is_event_signaled(ev_group_vac), Some(false));

        // SetVirtualAddressMap signals the VirtualAddressChange group event.
        assert_eq!(fw.set_virtual_address_map(), EFI_SUCCESS);
        assert_eq!(fw.is_event_signaled(ev_group_vac), Some(true));
    }

    #[test]
    fn uefi_runtime_convert_pointer_translates_virtual_map_entries() {
        use crate::system::boot::uefi_services::{
            EFI_NOT_FOUND, EFI_OPTIONAL_PTR, EFI_UNSUPPORTED, EfiMemoryDescriptor,
        };

        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let (env, mut fw) = install_uefi_dispatch_env(
            &mut bus,
            0xE1000,
            0xE0000,
            0x20_0000,
            0x10_0000,
            GopMode::default_1024x768(0xE000_0000),
        )
        .unwrap();

        // RuntimeServices CRC32 remains valid with ConvertPointer at +0x40.
        let mut rs = [0u8; 144];
        bus.read_phys_bytes(env.runtime_services, &mut rs).unwrap();
        let stored_crc = u32::from_le_bytes(rs[16..20].try_into().unwrap());
        rs[16..20].fill(0);
        assert_eq!(efi_crc32(&rs), stored_crc);
        assert_eq!(
            UefiServiceId::from_trap_addr(bus.read_phys_u64(env.runtime_services + 0x40)),
            Some(UefiServiceId::RsConvertPointer)
        );

        let ptr_slot = 0x19_0000u64;
        let map_buf = 0x19_0100u64;
        bus.write_phys_bytes(ptr_slot, &0x20_1234u64.to_le_bytes())
            .unwrap();

        // Before SetVirtualAddressMap, ConvertPointer returns EFI_UNSUPPORTED.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsConvertPointer,
                0,
                ptr_slot,
                0,
                0,
                0x18_0000,
            ),
            EFI_UNSUPPORTED
        );

        // Install a runtime virtual mapping: [0x20_0000, 0x20_4000) -> 0xFFFF_F800_0020_0000.
        assert_eq!(fw.exit_boot_services(fw.map_key), EFI_SUCCESS);
        let desc = EfiMemoryDescriptor {
            mem_type: EfiMemoryType::RuntimeServicesData,
            physical_start: 0x20_0000,
            virtual_start: 0xFFFF_F800_0020_0000,
            number_of_pages: 4,
            attribute: 0x8000_0000_0000_000F,
        };
        bus.write_phys_bytes(map_buf, &desc.encode()).unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsSetVirtualAddressMap,
                EFI_MEMORY_DESCRIPTOR_SIZE as u64,
                EFI_MEMORY_DESCRIPTOR_SIZE as u64,
                EFI_MEMORY_DESCRIPTOR_VERSION as u64,
                map_buf,
                0x18_0000,
            ),
            EFI_SUCCESS
        );

        // Mapped address translates cleanly.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsConvertPointer,
                0,
                ptr_slot,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(ptr_slot), 0xFFFF_F800_0020_1234);

        // Unmapped address returns EFI_NOT_FOUND.
        bus.write_phys_bytes(ptr_slot, &0x30_0000u64.to_le_bytes())
            .unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsConvertPointer,
                0,
                ptr_slot,
                0,
                0,
                0x18_0000,
            ),
            EFI_NOT_FOUND
        );

        // NULL address respects EFI_OPTIONAL_PTR.
        bus.write_phys_bytes(ptr_slot, &0u64.to_le_bytes()).unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsConvertPointer,
                0,
                ptr_slot,
                0,
                0,
                0x18_0000,
            ),
            EFI_INVALID_PARAMETER
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsConvertPointer,
                EFI_OPTIONAL_PTR,
                ptr_slot,
                0,
                0,
                0x18_0000,
            ),
            EFI_SUCCESS
        );
    }

    #[test]
    fn uefi_monotonic_count_and_non_null_unsupported_table_slots() {
        use crate::system::boot::uefi_services::EFI_UNSUPPORTED;

        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let (env, mut fw) = install_uefi_dispatch_env(
            &mut bus,
            0xE1000,
            0xE0000,
            0x20_0000,
            0x10_0000,
            GopMode::default_1024x768(0xE000_0000),
        )
        .unwrap();

        let mut bs = [0u8; 376];
        bus.read_phys_bytes(env.boot_services, &mut bs).unwrap();
        let bs_crc = u32::from_le_bytes(bs[16..20].try_into().unwrap());
        bs[16..20].fill(0);
        assert_eq!(efi_crc32(&bs), bs_crc);

        let mut rs = [0u8; 144];
        bus.read_phys_bytes(env.runtime_services, &mut rs).unwrap();
        let rs_crc = u32::from_le_bytes(rs[16..20].try_into().unwrap());
        rs[16..20].fill(0);
        assert_eq!(efi_crc32(&rs), rs_crc);

        for (off, expected) in [
            (0x80, UefiServiceId::BsUnsupported),
            (0x88, UefiServiceId::BsUnsupported),
            (0x90, UefiServiceId::BsUnsupported),
            (0xA8, UefiServiceId::BsUnsupported),
            (0xB8, UefiServiceId::BsLocateDevicePath),
            (0xC0, UefiServiceId::BsInstallConfigurationTable),
            (0xC8, UefiServiceId::BsUnsupported),
            (0xD0, UefiServiceId::BsUnsupported),
            (0xD8, UefiServiceId::BsExit),
            (0xE0, UefiServiceId::BsUnsupported), // UnloadImage
            (0xF0, UefiServiceId::BsGetNextMonotonicCount),
            (0x108, UefiServiceId::BsUnsupported),
            (0x110, UefiServiceId::BsUnsupported),
            (0x128, UefiServiceId::BsUnsupported),
            (0x130, UefiServiceId::BsUnsupported),
            (0x148, UefiServiceId::BsUnsupported),
            (0x150, UefiServiceId::BsUnsupported),
        ] {
            assert_eq!(
                UefiServiceId::from_trap_addr(bus.read_phys_u64(env.boot_services + off)),
                Some(expected),
                "BS slot 0x{off:X}"
            );
        }
        // Reserved slot 0xA0 stays NULL; every other BS slot 0x18..0x178 is non-null.
        assert_eq!(bus.read_phys_u64(env.boot_services + 0xA0), 0);
        for off in (0x18..0x178).step_by(8) {
            if off != 0xA0 {
                assert_ne!(
                    bus.read_phys_u64(env.boot_services + off),
                    0,
                    "BS slot 0x{off:X} must be non-null"
                );
            }
        }
        for (off, expected) in [
            (0x20, UefiServiceId::RsUnsupported),
            (0x28, UefiServiceId::RsUnsupported),
            (0x30, UefiServiceId::RsUnsupported),
            (0x60, UefiServiceId::RsGetNextHighMonotonicCount),
            (0x70, UefiServiceId::RsUnsupported),
            (0x78, UefiServiceId::RsUnsupported),
        ] {
            assert_eq!(
                UefiServiceId::from_trap_addr(bus.read_phys_u64(env.runtime_services + off)),
                Some(expected),
                "RS slot 0x{off:X}"
            );
        }
        for off in (0x18..0x88).step_by(8) {
            assert_ne!(
                bus.read_phys_u64(env.runtime_services + off),
                0,
                "RS slot 0x{off:X} must be non-null"
            );
        }

        let out = 0x19_0000u64;
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsGetNextMonotonicCount,
                0,
                0,
                0,
                0,
                0x18_0000
            ),
            EFI_INVALID_PARAMETER
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsGetNextMonotonicCount,
                out,
                0,
                0,
                0,
                0x18_0000
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(out), 1);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsGetNextHighMonotonicCount,
                out,
                0,
                0,
                0,
                0x18_0000
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u32(out), 0);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsUnsupported,
                0,
                0,
                0,
                0,
                0x18_0000
            ),
            EFI_UNSUPPORTED
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsUnsupported,
                0,
                0,
                0,
                0,
                0x18_0000
            ),
            EFI_UNSUPPORTED
        );
    }

    #[test]
    fn pe32_plus_loader_ignores_oversized_reloc_directory_without_oom() {
        let mut img = vec![0u8; 0x400];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        let pe = 0x40usize;
        img[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let coff = pe + 4;
        img[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // x86-64
        img[coff + 2..coff + 4].copy_from_slice(&0u16.to_le_bytes()); // 0 sections
        img[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes()); // opt size
        let opt = coff + 20;
        img[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        img[opt + 16..opt + 20].copy_from_slice(&0x100u32.to_le_bytes()); // EntryRVA
        img[opt + 24..opt + 32].copy_from_slice(&0x14000_0000u64.to_le_bytes()); // ImageBase
        img[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        img[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        img[opt + 108..opt + 112].copy_from_slice(&6u32.to_le_bytes()); // NumberOfRvaAndSizes
        // IMAGE_DIRECTORY_ENTRY_BASERELOC with adversarial reloc_size = u32::MAX.
        let dir = opt + 112 + 5 * 8;
        img[dir..dir + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        img[dir + 4..dir + 8].copy_from_slice(&u32::MAX.to_le_bytes());

        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let loaded = load_pe32_plus_image(&mut bus, &img, 0x10_0000).unwrap();
        assert_eq!(loaded.entry_point, 0x10_0100);
    }

    #[test]
    fn uefi_set_variable_and_block_write_reject_oversized_buffers_without_oom() {
        use crate::system::boot::uefi_services::EFI_BAD_BUFFER_SIZE;

        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let (_env, mut fw) = install_uefi_dispatch_env(
            &mut bus,
            0xE1000,
            0xE0000,
            0x20_0000,
            0x10_0000,
            GopMode::default_1024x768(0xE000_0000),
        )
        .unwrap();

        let name: Vec<u8> = "Var\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        bus.write_phys_bytes(0x19_0000, &name).unwrap();
        bus.write_phys_bytes(0x19_0100, &[0u8; 16]).unwrap();

        // SetVariable with huge data_size fails cleanly before allocating.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsSetVariable,
                0x19_0000,
                0x19_0100,
                0,
                usize::MAX as u64,
                0x18_0000,
            ),
            EFI_INVALID_PARAMETER
        );

        // BlockIoWriteBlocks rejects unaligned/zero and oversized lengths before allocating.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BlockIoWriteBlocks,
                0,
                1,
                0,
                513,
                0x18_0000,
            ),
            EFI_BAD_BUFFER_SIZE
        );
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BlockIoWriteBlocks,
                0,
                1,
                0,
                (usize::MAX & !511) as u64,
                0x18_0000,
            ),
            EFI_INVALID_PARAMETER
        );
    }

    #[test]
    fn uefi_gop_query_set_mode_and_blt() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        let (env, mut fw) =
            install_uefi_dispatch_env(&mut bus, 0xE1000, 0xE0000, 0x20_0000, 0x10_0000, gop)
                .unwrap();

        let qm = UefiServiceId::from_trap_addr(bus.read_phys_u64(env.gop_protocol)).unwrap();
        let sm = UefiServiceId::from_trap_addr(bus.read_phys_u64(env.gop_protocol + 0x08)).unwrap();
        let blt =
            UefiServiceId::from_trap_addr(bus.read_phys_u64(env.gop_protocol + 0x10)).unwrap();
        assert_eq!(qm, UefiServiceId::GopQueryMode);
        assert_eq!(sm, UefiServiceId::GopSetMode);
        assert_eq!(blt, UefiServiceId::GopBlt);

        let size_ptr = 0x12_0000;
        let info_out = 0x12_0010;
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                qm,
                env.gop_protocol,
                0,
                size_ptr,
                info_out,
                0
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(size_ptr), 36);
        let info_addr = bus.read_phys_u64(info_out);
        assert_eq!(bus.read_phys_u32(info_addr + 4), 1024);
        assert_eq!(bus.read_phys_u32(info_addr + 8), 768);
        assert_eq!(bus.read_phys_u32(info_addr + 12), 1);
        assert_eq!(bus.read_phys_u32(info_addr + 32), 1024);

        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                qm,
                env.gop_protocol,
                1,
                size_ptr,
                info_out,
                0
            ),
            EFI_INVALID_PARAMETER
        );
        assert_eq!(
            dispatch_uefi_call(&mut fw, &mut bus, sm, env.gop_protocol, 0, 0, 0, 0),
            EFI_SUCCESS
        );
        assert_eq!(
            dispatch_uefi_call(&mut fw, &mut bus, sm, env.gop_protocol, 1, 0, 0, 0),
            crate::system::boot::uefi_services::EFI_UNSUPPORTED
        );
        assert_eq!(
            dispatch_uefi_call(&mut fw, &mut bus, blt, env.gop_protocol, 0, 0, 0, 0),
            crate::system::boot::uefi_services::EFI_UNSUPPORTED
        );
    }

    #[test]
    fn uefi_nvram_roundtrips_attributes_and_conin_wait_for_key_tracks_queue() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x0040_0000).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        let (env, mut fw) =
            install_uefi_dispatch_env(&mut bus, 0xE1000, 0xE0000, 0x20_0000, 0x10_0000, gop)
                .unwrap();

        // 1) ConIn->WaitForKey (+0x10) is a valid non-null event tracking key_queue.
        let con_in = bus.read_phys_u64(env.system_table + 0x30);
        let wait_ev = bus.read_phys_u64(con_in + 0x10);
        assert_ne!(wait_ev, 0);
        let not_ready = crate::system::boot::uefi_services::EFI_NOT_READY;
        assert_eq!(fw.check_event(wait_ev), not_ready);
        fw.push_key(0, b'A' as u16);
        assert_eq!(fw.check_event(wait_ev), EFI_SUCCESS);
        assert_eq!(fw.read_key_stroke(), Ok((0, b'A' as u16)));
        assert_eq!(fw.check_event(wait_ev), not_ready);
        fw.push_key(0, b'B' as u16);
        assert_eq!(fw.wait_for_event(&[wait_ev]), Ok(0));
        assert_eq!(fw.reset_input(), EFI_SUCCESS);
        assert_eq!(fw.check_event(wait_ev), not_ready);

        // 2) SetVariable stores attributes (r8) and GetVariable writes them back (r8).
        let name_ptr = 0x12_0000u64;
        let guid_ptr = 0x12_0040u64;
        let data_in = 0x12_0080u64;
        let attrs_out = 0x12_0090u64;
        let size_ptr = 0x12_00A0u64;
        let data_out = 0x12_00B0u64;
        let rsp = 0x12_0100u64;
        let name_u16: Vec<u8> = "BootOrder\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let guid = [0x61u8; 16];
        bus.write_phys_bytes(name_ptr, &name_u16).unwrap();
        bus.write_phys_bytes(guid_ptr, &guid).unwrap();
        bus.write_phys_bytes(data_in, &[0x01, 0x02]).unwrap();
        bus.write_phys_u64(rsp + 0x28, data_in);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsSetVariable,
                name_ptr,
                guid_ptr,
                0x06, // EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS
                2,
                rsp
            ),
            EFI_SUCCESS
        );
        bus.write_phys_u32(attrs_out, 0xDEAD_BEEF);
        bus.write_phys_u64(size_ptr, 8);
        bus.write_phys_u64(rsp + 0x28, data_out);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::RsGetVariable,
                name_ptr,
                guid_ptr,
                attrs_out,
                size_ptr,
                rsp
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u32(attrs_out), 0x06);
        assert_eq!(bus.read_phys_u64(size_ptr), 2);
        let mut got = [0u8; 2];
        bus.read_phys_bytes(data_out, &mut got).unwrap();
        assert_eq!(got, [0x01, 0x02]);
    }

    #[test]
    fn locate_device_path_and_exit_follow_uefi_2_70_contract() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x0040_0000).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        let (env, mut fw) =
            install_uefi_dispatch_env(&mut bus, 0xE1000, 0xE0000, 0x20_0000, 0x10_0000, gop)
                .unwrap();

        // Verify BootServices table slots +0xB8 (LocateDevicePath) and +0xD8 (Exit).
        assert_eq!(
            bus.read_phys_u64(env.boot_services + 0xB8),
            UefiServiceId::BsLocateDevicePath.trap_addr()
        );
        assert_eq!(
            bus.read_phys_u64(env.boot_services + 0xD8),
            UefiServiceId::BsExit.trap_addr()
        );

        let guid_ptr = 0x0005_0000u64;
        let dp_ptr_ptr = 0x0005_0020u64;
        let dp_node = 0x0005_0040u64;
        let out_handle = 0x0005_0060u64;
        let rsp = 0x0006_0000u64;
        bus.load_phys_bytes(guid_ptr, &crate::system::boot::EFI_GOP_GUID)
            .unwrap();
        // End-of-device-path node (type 0x7F, subtype 0xFF, length 4).
        bus.load_phys_bytes(dp_node, &[0x7F, 0xFF, 0x04, 0x00])
            .unwrap();

        // Null pointer guards -> EFI_INVALID_PARAMETER.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsLocateDevicePath,
                0,
                dp_ptr_ptr,
                out_handle,
                0,
                rsp,
            ),
            EFI_INVALID_PARAMETER
        );
        bus.write_phys_u64(dp_ptr_ptr, 0);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsLocateDevicePath,
                guid_ptr,
                dp_ptr_ptr,
                out_handle,
                0,
                rsp,
            ),
            EFI_INVALID_PARAMETER
        );

        // Non-null device path with no matching handle -> EFI_NOT_FOUND (not EFI_UNSUPPORTED!).
        bus.write_phys_u64(dp_ptr_ptr, dp_node);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsLocateDevicePath,
                guid_ptr,
                dp_ptr_ptr,
                out_handle,
                0,
                rsp,
            ),
            crate::system::boot::uefi_services::EFI_NOT_FOUND
        );

        // Exit records ExitStatus on UefiFirmware and returns it verbatim.
        assert_eq!(fw.exit_request, None);
        let status = crate::system::boot::uefi_services::EFI_UNSUPPORTED;
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsExit,
                1,
                status,
                0,
                0,
                rsp,
            ),
            status
        );
        assert_eq!(fw.exit_request, Some(status));
    }

    #[test]
    fn esp_device_paths_expose_partition_and_parent_disk_handles() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x0040_0000).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        let (env, mut fw) =
            install_uefi_dispatch_env(&mut bus, 0xE1000, 0xE0000, 0x20_0000, 0x10_0000, gop)
                .unwrap();

        let disk_bytes = crate::system::boot::esp::build_synthetic_gpt_fat32_disk(&[0x90u8; 64]);
        let disk = Box::new(crate::system::devices::MemoryDisk::from_bytes(disk_bytes));
        let esp = crate::system::boot::find_esp(disk.as_ref()).unwrap();
        let vol = crate::system::boot::Fat32Volume::mount(disk.as_ref(), esp.first_lba).unwrap();
        install_loaded_image_protocol(
            &mut fw,
            &mut bus,
            0xE2000,
            env.system_table,
            0x10_0000,
            0x2000,
        )
        .unwrap();
        install_simple_fs_protocol(&mut fw, &mut bus, 0xE2100, 0xE2140, disk, vol).unwrap();
        install_block_io_protocol(&mut fw, &mut bus, 0xE2200, 0xE2240).unwrap();
        let part_guid = [0x11u8; 16];
        attach_esp_device_paths(
            &mut fw,
            &mut bus,
            0xE2000,
            0xE2300,
            0xE2380,
            1,
            esp.first_lba,
            esp.last_lba - esp.first_lba + 1,
            part_guid,
            "\\EFI\\BOOT\\BOOTX64.EFI",
        )
        .unwrap();

        // LocateHandle(ByProtocol, BlockIo) returns [1, 2].
        let handles = fw.locate_handles_by_protocol(&crate::system::boot::EFI_BLOCK_IO_GUID);
        assert_eq!(handles, vec![1, 2]);

        // Handle 1 has LogicalPartition=1 and LBA offset=esp.first_lba; Handle 2 has LogicalPartition=0 and offset=0.
        let bio1 = fw
            .open_protocol_on_handle(1, &crate::system::boot::EFI_BLOCK_IO_GUID)
            .unwrap();
        let bio2 = fw
            .open_protocol_on_handle(2, &crate::system::boot::EFI_BLOCK_IO_GUID)
            .unwrap();
        let media1 = bus.read_phys_u64(bio1 + 8);
        let media2 = bus.read_phys_u64(bio2 + 8);
        assert_eq!(bus.read_phys_u8(media1 + 0x06), 1);
        assert_eq!(bus.read_phys_u8(media2 + 0x06), 0);
        assert_eq!(fw.handles.block_io_lba_offset(bio1), esp.first_lba);
        assert_eq!(fw.handles.block_io_lba_offset(bio2), 0);

        // Handle 1 DevicePath is ACPI/PCI/HD(1, GPT, ...)/End; Handle 2 is ACPI/PCI/End prefix.
        let dp1 = fw
            .open_protocol_on_handle(1, &crate::system::boot::EFI_DEVICE_PATH_GUID)
            .unwrap();
        let dp2 = fw
            .open_protocol_on_handle(2, &crate::system::boot::EFI_DEVICE_PATH_GUID)
            .unwrap();
        let mut b1 = [0u8; 64];
        let mut b2 = [0u8; 22];
        bus.read_phys_bytes(dp1, &mut b1).unwrap();
        bus.read_phys_bytes(dp2, &mut b2).unwrap();
        assert_eq!(&b1[..18], &b2[..18]);
        assert_eq!(&b1[18..20], &[0x04, 0x01]); // MEDIA_HARDDRIVE_DP
        assert_eq!(&b1[58..64], &[0x02, 0x02, 0x7F, 0xFF, 0x04, 0x00]); // GPT + GUID + End
        assert_eq!(&b2[18..22], &[0x7F, 0xFF, 0x04, 0x00]); // End

        // LoadedImage->FilePath points to FILEPATH_DEVICE_PATH for \EFI\BOOT\BOOTX64.EFI.
        let fp_ptr = bus.read_phys_u64(0xE2000 + 0x20);
        assert_eq!(fp_ptr, 0xE2380);
        let mut fp_hdr = [0u8; 2];
        bus.read_phys_bytes(fp_ptr, &mut fp_hdr).unwrap();
        assert_eq!(fp_hdr, [0x04, 0x04]); // MEDIA_FILEPATH_DP
    }

    #[test]
    fn install_configuration_table_and_conout_query_mode_follow_uefi_2_70() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x0040_0000).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        let (env, mut fw) =
            install_uefi_dispatch_env(&mut bus, 0xE1000, 0xE0000, 0x20_0000, 0x10_0000, gop)
                .unwrap();

        // 1) ConOut->QueryMode (+0x18) returns 80x25 for mode 0, EFI_UNSUPPORTED otherwise.
        assert_eq!(
            bus.read_phys_u64(env.con_out + 0x18),
            UefiServiceId::ConOutQueryMode.trap_addr()
        );
        let cols_ptr = 0x0005_0000u64;
        let rows_ptr = 0x0005_0008u64;
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::ConOutQueryMode,
                env.con_out,
                0,
                cols_ptr,
                rows_ptr,
                0x0006_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(cols_ptr), 80);
        assert_eq!(bus.read_phys_u64(rows_ptr), 25);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::ConOutQueryMode,
                env.con_out,
                1,
                cols_ptr,
                rows_ptr,
                0x0006_0000,
            ),
            crate::system::boot::EFI_UNSUPPORTED
        );

        // 2) InstallConfigurationTable (+0xC0) inserts, updates, removes, and keeps CRC32 valid.
        assert_eq!(
            bus.read_phys_u64(env.boot_services + 0xC0),
            UefiServiceId::BsInstallConfigurationTable.trap_addr()
        );
        let guid_ptr = 0x0005_0020u64;
        let test_guid = [0x42u8; 16];
        bus.load_phys_bytes(guid_ptr, &test_guid).unwrap();
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsInstallConfigurationTable,
                guid_ptr,
                0x0012_3456,
                0,
                0,
                0x0006_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(env.system_table + 0x68), 2);
        let cfg_ptr = bus.read_phys_u64(env.system_table + 0x70);
        let mut stored_guid = [0u8; 16];
        bus.read_phys_bytes(cfg_ptr + 24, &mut stored_guid).unwrap();
        assert_eq!(stored_guid, test_guid);
        assert_eq!(bus.read_phys_u64(cfg_ptr + 24 + 16), 0x0012_3456);
        let mut st_raw = [0u8; 120];
        bus.read_phys_bytes(env.system_table, &mut st_raw).unwrap();
        let crc = u32::from_le_bytes(st_raw[16..20].try_into().unwrap());
        st_raw[16..20].fill(0);
        assert_eq!(efi_crc32(&st_raw), crc);

        // Remove entry -> count returns to 1; second remove -> EFI_NOT_FOUND.
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsInstallConfigurationTable,
                guid_ptr,
                0,
                0,
                0,
                0x0006_0000,
            ),
            EFI_SUCCESS
        );
        assert_eq!(bus.read_phys_u64(env.system_table + 0x68), 1);
        assert_eq!(
            dispatch_uefi_call(
                &mut fw,
                &mut bus,
                UefiServiceId::BsInstallConfigurationTable,
                guid_ptr,
                0,
                0,
                0,
                0x0006_0000,
            ),
            crate::system::boot::uefi_services::EFI_NOT_FOUND
        );
    }
}
