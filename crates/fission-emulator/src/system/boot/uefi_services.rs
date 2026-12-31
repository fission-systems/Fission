//! Cleanroom UEFI 2.70 BootServices, RuntimeServices, ConOut, and GOP stub.
//!
//! Provides the core runtime contract invoked by unmodified EFI loaders
//! (Windows `bootmgfw.efi` / `winload.efi`, Linux `CONFIG_EFI_STUB`):
//! - `AllocatePages` / `FreePages` (4 KiB page allocator with map-key tracking)
//! - `AllocatePool` / `FreePool`
//! - `GetMemoryMap` (`EFI_MEMORY_DESCRIPTOR`, 48 bytes, version 1)
//! - `LocateProtocol` (resolves `EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID`)
//! - `ExitBootServices` (enforces exact `map_key` match per UEFI 2.70 §7.4)
//! - `EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL::OutputString` (UTF-16 → UTF-8 capture)
//! - `EFI_RUNTIME_SERVICES::{GetVariable, SetVariable}` (in-memory NVRAM store)

use std::collections::BTreeMap;

use crate::system::boot::esp::Fat32Volume;
use crate::system::bus::{BusError, SystemBus};
use crate::system::devices::BlockBackend;

/// `EFI_SUCCESS`
pub const EFI_SUCCESS: u64 = 0;
/// `EFI_INVALID_PARAMETER` (`EFIERR(2)`)
pub const EFI_INVALID_PARAMETER: u64 = 0x8000_0000_0000_0002;
/// `EFI_UNSUPPORTED` (`EFIERR(3)`)
pub const EFI_UNSUPPORTED: u64 = 0x8000_0000_0000_0003;
/// `EFI_BUFFER_TOO_SMALL` (`EFIERR(5)`)
pub const EFI_BUFFER_TOO_SMALL: u64 = 0x8000_0000_0000_0005;
/// `EFI_OUT_OF_RESOURCES` (`EFIERR(9)`)
pub const EFI_OUT_OF_RESOURCES: u64 = 0x8000_0000_0000_0009;
/// `EFI_NOT_READY` (`EFIERR(6)`)
pub const EFI_NOT_READY: u64 = 0x8000_0000_0000_0006;
/// `EFI_NOT_FOUND` (`EFIERR(14)`)
pub const EFI_NOT_FOUND: u64 = 0x8000_0000_0000_000E;

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID` (`9042A9DE-23DC-4A38-96FB-7ADED080516A`).
pub const EFI_GOP_GUID: [u8; 16] = [
    0xDE, 0xA9, 0x42, 0x90, 0xDC, 0x23, 0x38, 0x4A, 0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A,
];

/// `EFI_LOADED_IMAGE_PROTOCOL_GUID` (`5B1B31A1-9562-11D2-8E3F-00A0C969723B`).
pub const EFI_LOADED_IMAGE_GUID: [u8; 16] = [
    0xA1, 0x31, 0x1B, 0x5B, 0x62, 0x95, 0xD2, 0x11, 0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B,
];

/// `EFI_DEVICE_PATH_PROTOCOL_GUID` (`09576E91-6D3F-11D2-8E39-00A0C969723B`).
pub const EFI_DEVICE_PATH_GUID: [u8; 16] = [
    0x91, 0x6E, 0x57, 0x09, 0x3F, 0x6D, 0xD2, 0x11, 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B,
];

/// `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID` (`964E5B22-6459-11D2-8E39-00A0C969723B`).
pub const EFI_SIMPLE_FILE_SYSTEM_GUID: [u8; 16] = [
    0x22, 0x5B, 0x4E, 0x96, 0x59, 0x64, 0xD2, 0x11, 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B,
];

/// `EFI_BLOCK_IO_PROTOCOL_GUID` (`964E5B21-6459-11D2-8E39-00A0C969723B`).
pub const EFI_BLOCK_IO_GUID: [u8; 16] = [
    0x21, 0x5B, 0x4E, 0x96, 0x59, 0x64, 0xD2, 0x11, 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B,
];

/// `EFI_BAD_BUFFER_SIZE` (`EFIERR(4)`).
pub const EFI_BAD_BUFFER_SIZE: u64 = 0x8000_0000_0000_0004;
/// `EFI_MEDIA_CHANGED` (`EFIERR(13)`).
pub const EFI_MEDIA_CHANGED: u64 = 0x8000_0000_0000_000D;

/// `EVT_TIMER` (UEFI 2.70 §7.1).
pub const EVT_TIMER: u32 = 0x8000_0000;
/// `EVT_NOTIFY_SIGNAL` (UEFI 2.70 §7.1).
pub const EVT_NOTIFY_SIGNAL: u32 = 0x0000_0200;
/// `EVT_SIGNAL_EXIT_BOOT_SERVICES` (UEFI 2.70 §7.1).
pub const EVT_SIGNAL_EXIT_BOOT_SERVICES: u32 = 0x0000_0201;
/// `EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE` (UEFI 2.70 §7.1).
pub const EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE: u32 = 0x6000_0202;
/// `EFI_OPTIONAL_PTR` disposition flag for `ConvertPointer` (UEFI 2.70 §8.4).
pub const EFI_OPTIONAL_PTR: u64 = 1;

/// `EFI_EVENT_GROUP_EXIT_BOOT_SERVICES` (`27ABF055-B1B8-4C26-8048-748F37BAA2DF`).
pub const EFI_EVENT_GROUP_EXIT_BOOT_SERVICES: [u8; 16] = [
    0x55, 0xF0, 0xAB, 0x27, 0xB8, 0xB1, 0x26, 0x4C, 0x80, 0x48, 0x74, 0x8F, 0x37, 0xBA, 0xA2, 0xDF,
];

/// `EFI_EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE` (`13FA7698-C831-49C7-87EA-8F43FC321C85`).
pub const EFI_EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE: [u8; 16] = [
    0x98, 0x76, 0xFA, 0x13, 0x31, 0xC8, 0xC7, 0x49, 0x87, 0xEA, 0x8F, 0x43, 0xFC, 0x32, 0x1C, 0x85,
];

/// Per-handle state backing `CreateEvent` / `CreateEventEx` / `SetTimer` /
/// `SignalEvent` / `CheckEvent` / `WaitForEvent` / `CloseEvent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UefiEventState {
    event_type: u32,
    event_group: Option<[u8; 16]>,
    signaled: bool,
    timer_active: bool,
    timer_periodic: bool,
    trigger_time: u64,
}

struct OpenEfiFile {
    data: Vec<u8>,
    pos: usize,
}

struct MountedEsp {
    disk: Box<dyn BlockBackend>,
    vol: Fat32Volume,
    file_proto_addr: u64,
    files: BTreeMap<u64, OpenEfiFile>,
    next_slot: u64,
}

/// `EFI_MEMORY_DESCRIPTOR` size (UEFI 2.70 §7.2: 40B struct padded to 48B).
pub const EFI_MEMORY_DESCRIPTOR_SIZE: usize = 48;
pub const EFI_MEMORY_DESCRIPTOR_VERSION: u32 = 1;
pub const EFI_PAGE_SIZE: u64 = 4096;

/// `EFI_MEMORY_TYPE` values used in memory maps.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EfiMemoryType {
    LoaderCode = 1,
    LoaderData = 2,
    BootServicesCode = 3,
    BootServicesData = 4,
    RuntimeServicesCode = 5,
    RuntimeServicesData = 6,
    ConventionalMemory = 7,
    AcpiReclaimMemory = 9,
}

/// `EFI_ALLOCATE_TYPE` modes for `AllocatePages`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EfiAllocateType {
    AnyPages = 0,
    MaxAddress = 1,
    Address = 2,
}

/// Single UEFI memory map descriptor (`EFI_MEMORY_DESCRIPTOR`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EfiMemoryDescriptor {
    pub mem_type: EfiMemoryType,
    pub physical_start: u64,
    pub virtual_start: u64,
    pub number_of_pages: u64,
    pub attribute: u64,
}

impl EfiMemoryDescriptor {
    pub fn encode(&self) -> [u8; EFI_MEMORY_DESCRIPTOR_SIZE] {
        let mut out = [0u8; EFI_MEMORY_DESCRIPTOR_SIZE];
        out[0..4].copy_from_slice(&(self.mem_type as u32).to_le_bytes());
        out[8..16].copy_from_slice(&self.physical_start.to_le_bytes());
        out[16..24].copy_from_slice(&self.virtual_start.to_le_bytes());
        out[24..32].copy_from_slice(&self.number_of_pages.to_le_bytes());
        out[32..40].copy_from_slice(&self.attribute.to_le_bytes());
        out
    }
}

/// Linear 32-bpp BGRA Graphics Output Protocol (GOP) framebuffer configuration.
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

    /// Install `EFI_GRAPHICS_OUTPUT_PROTOCOL`, `Mode`, and `ModeInfo` in guest RAM.
    pub fn install(&self, bus: &mut SystemBus, base_phys: u64) -> Result<u64, BusError> {
        let gop_addr = base_phys;
        let mode_addr = base_phys + 0x40;
        let info_addr = base_phys + 0x80;

        // EFI_GRAPHICS_OUTPUT_MODE_INFORMATION (36 bytes).
        let mut info = [0u8; 36];
        info[0..4].copy_from_slice(&0u32.to_le_bytes()); // Version
        info[4..8].copy_from_slice(&self.width.to_le_bytes());
        info[8..12].copy_from_slice(&self.height.to_le_bytes());
        info[12..16].copy_from_slice(&1u32.to_le_bytes()); // PixelBlueGreenRedReserved8BitPerColor
        info[32..36].copy_from_slice(&self.pixels_per_scan_line.to_le_bytes());
        bus.load_phys_bytes(info_addr, &info)?;

        // EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE (40 bytes).
        let mut mode = [0u8; 40];
        mode[0..4].copy_from_slice(&1u32.to_le_bytes()); // MaxMode
        mode[4..8].copy_from_slice(&0u32.to_le_bytes()); // Mode
        mode[8..16].copy_from_slice(&info_addr.to_le_bytes());
        mode[16..24].copy_from_slice(&(info.len() as u64).to_le_bytes());
        mode[24..32].copy_from_slice(&self.frame_buffer_base.to_le_bytes());
        mode[32..40].copy_from_slice(&self.frame_buffer_size.to_le_bytes());
        bus.load_phys_bytes(mode_addr, &mode)?;

        // EFI_GRAPHICS_OUTPUT_PROTOCOL (32 bytes, Mode pointer at offset +24).
        let mut gop = [0u8; 32];
        gop[24..32].copy_from_slice(&mode_addr.to_le_bytes());
        bus.load_phys_bytes(gop_addr, &gop)?;

        Ok(gop_addr)
    }
}

/// Cleanroom UEFI runtime state backing BootServices / RuntimeServices / ConOut / GOP.
pub struct UefiFirmware {
    pub boot_services_active: bool,
    pub map_key: u64,
    heap_start: u64,
    alloc_limit: u64,
    allocated_pages: BTreeMap<u64, (u64, EfiMemoryType)>, // start_phys -> (page_count, mem_type)
    pool_allocs: BTreeMap<u64, usize>,
    gop_addr: u64,
    pub gop: GopMode,
    protocols: BTreeMap<[u8; 16], u64>,
    pub handles: crate::system::boot::uefi_handles::HandleRegistry,
    pub virtual_address_map_set: bool,
    virtual_mappings: Vec<(u64, u64, u64)>, // (phys_start, phys_end, virt_start)
    pub reset_request: Option<u32>,
    pub exit_request: Option<u64>,
    system_table_addr: u64,
    config_table_base: u64,
    config_table_overflow: Option<(u64, usize)>, // (phys_addr, entry_capacity)
    config_tables: Vec<([u8; 16], u64)>,
    next_event_id: u64,
    monotonic_count: u64,
    events: BTreeMap<u64, UefiEventState>,
    esp: Option<MountedEsp>,
    key_queue: std::collections::VecDeque<(u16, u16)>, // (ScanCode, UnicodeChar)
    wait_for_key_event: Option<u64>,
    nvram: BTreeMap<([u8; 16], String), Vec<u8>>,
    nvram_attrs: BTreeMap<([u8; 16], String), u32>,
    console: String,
}

impl UefiFirmware {
    pub fn new(heap_base: u64, heap_size: u64, gop: GopMode, gop_addr: u64) -> Self {
        let base = heap_base.next_multiple_of(EFI_PAGE_SIZE);
        let limit = (heap_base.saturating_add(heap_size)) & !(EFI_PAGE_SIZE - 1);
        Self {
            boot_services_active: true,
            map_key: 1,
            heap_start: base,
            alloc_limit: limit,
            allocated_pages: BTreeMap::new(),
            pool_allocs: BTreeMap::new(),
            gop_addr,
            gop,
            protocols: BTreeMap::new(),
            handles: crate::system::boot::uefi_handles::HandleRegistry::default(),
            virtual_address_map_set: false,
            virtual_mappings: Vec::new(),
            reset_request: None,
            exit_request: None,
            system_table_addr: 0,
            config_table_base: 0,
            config_table_overflow: None,
            config_tables: Vec::new(),
            next_event_id: 1,
            monotonic_count: 0,
            events: BTreeMap::new(),
            esp: None,
            key_queue: std::collections::VecDeque::new(),
            wait_for_key_event: None,
            nvram: BTreeMap::new(),
            nvram_attrs: BTreeMap::new(),
            console: String::new(),
        }
    }

    /// Record the live `EFI_SYSTEM_TABLE` address and initial `EFI_CONFIGURATION_TABLE` entries.
    pub fn set_config_table_layout(
        &mut self,
        system_table_addr: u64,
        config_table_base: u64,
        initial: Vec<([u8; 16], u64)>,
    ) {
        self.system_table_addr = system_table_addr;
        self.config_table_base = config_table_base;
        self.config_tables = initial;
    }

    /// Update an `EFI_CONFIGURATION_TABLE` entry (`InstallConfigurationTable`, UEFI 2.70 §7.5).
    pub fn install_configuration_table(
        &mut self,
        bus: &mut SystemBus,
        guid: [u8; 16],
        table: u64,
    ) -> u64 {
        let existing = self.config_tables.iter().position(|(g, _)| *g == guid);
        if table == 0 {
            let Some(idx) = existing else {
                return EFI_NOT_FOUND;
            };
            self.config_tables.remove(idx);
        } else if let Some(idx) = existing {
            self.config_tables[idx].1 = table;
        } else {
            self.config_tables.push((guid, table));
        }

        if self.system_table_addr == 0 {
            return EFI_SUCCESS;
        }
        const INLINE_CAPACITY: usize = 10; // 10 * 24 = 240B fits in table_base+0x500..0x600
        let count = self.config_tables.len();
        let target_addr = match self.config_table_overflow {
            _ if count <= INLINE_CAPACITY => self.config_table_base,
            Some((addr, cap)) if count <= cap => addr,
            _ => {
                let needed_bytes = (count.saturating_mul(24)) as u64;
                let pages = needed_bytes.div_ceil(EFI_PAGE_SIZE).max(1);
                let Ok(addr) = self.allocate_pages(
                    EfiAllocateType::AnyPages,
                    EfiMemoryType::RuntimeServicesData,
                    pages,
                    0,
                ) else {
                    return EFI_OUT_OF_RESOURCES;
                };
                let cap = (pages.saturating_mul(EFI_PAGE_SIZE) / 24) as usize;
                self.config_table_overflow = Some((addr, cap));
                addr
            }
        };
        for (i, (g, ptr)) in self.config_tables.iter().enumerate() {
            let mut entry = [0u8; 24];
            entry[0..16].copy_from_slice(g);
            entry[16..24].copy_from_slice(&ptr.to_le_bytes());
            if bus
                .write_phys_bytes(target_addr + (i * 24) as u64, &entry)
                .is_err()
            {
                return EFI_INVALID_PARAMETER;
            }
        }
        let mut st = [0u8; 120];
        if bus
            .read_phys_bytes(self.system_table_addr, &mut st)
            .is_err()
        {
            return EFI_INVALID_PARAMETER;
        }
        st[0x68..0x70].copy_from_slice(&(count as u64).to_le_bytes());
        st[0x70..0x78].copy_from_slice(&target_addr.to_le_bytes());
        st[16..20].copy_from_slice(&0u32.to_le_bytes());
        let crc = crate::system::boot::uefi_dispatch::efi_crc32(&st);
        st[16..20].copy_from_slice(&crc.to_le_bytes());
        if bus.write_phys_bytes(self.system_table_addr, &st).is_err() {
            return EFI_INVALID_PARAMETER;
        }
        EFI_SUCCESS
    }

    /// Allocate a monotonically increasing synthetic `EFI_EVENT` handle.
    pub fn create_event(&mut self) -> u64 {
        self.create_event_typed(0)
    }

    /// Allocate a tracked `EFI_EVENT` handle with its UEFI 2.70 §7.1 event type mask.
    pub fn create_event_typed(&mut self, event_type: u32) -> u64 {
        self.create_event_ex(event_type, None)
    }

    /// Allocate a tracked `EFI_EVENT` handle with optional `EventGroup` GUID (`CreateEventEx`).
    pub fn create_event_ex(&mut self, event_type: u32, event_group: Option<[u8; 16]>) -> u64 {
        let id = 0xE700_0000u64 | self.next_event_id;
        self.next_event_id = self.next_event_id.saturating_add(1);
        self.events.insert(
            id,
            UefiEventState {
                event_type,
                event_group,
                signaled: false,
                timer_active: false,
                timer_periodic: false,
                trigger_time: 0,
            },
        );
        id
    }

    /// Query whether a tracked event is currently signaled (for lifecycle tests/telemetry).
    pub fn is_event_signaled(&self, handle: u64) -> Option<bool> {
        self.events.get(&handle).map(|ev| ev.signaled)
    }

    fn signal_events_matching(&mut self, legacy_type: u32, group: [u8; 16]) {
        for ev in self.events.values_mut() {
            if ev.event_type == legacy_type || ev.event_group == Some(group) {
                ev.signaled = true;
            }
        }
    }

    /// `EFI_BOOT_SERVICES::SetTimer` (UEFI 2.70 §7.1).
    /// `timer_type`: 0 = `TimerCancel`, 1 = `TimerPeriodic`, 2 = `TimerRelative`.
    pub fn set_timer(&mut self, handle: u64, timer_type: u32, trigger_time: u64) -> u64 {
        let Some(ev) = self.events.get_mut(&handle) else {
            return EFI_INVALID_PARAMETER;
        };
        if (ev.event_type & EVT_TIMER) == 0 {
            return EFI_INVALID_PARAMETER;
        }
        match timer_type {
            0 => {
                ev.timer_active = false;
                ev.timer_periodic = false;
                ev.trigger_time = 0;
            }
            1 => {
                ev.timer_active = true;
                ev.timer_periodic = true;
                ev.trigger_time = trigger_time;
            }
            2 => {
                ev.timer_active = true;
                ev.timer_periodic = false;
                ev.trigger_time = trigger_time;
            }
            _ => return EFI_INVALID_PARAMETER,
        }
        ev.signaled = false;
        EFI_SUCCESS
    }

    /// `EFI_BOOT_SERVICES::SignalEvent` (UEFI 2.70 §7.1).
    pub fn signal_event(&mut self, handle: u64) -> u64 {
        let Some(ev) = self.events.get_mut(&handle) else {
            return EFI_INVALID_PARAMETER;
        };
        ev.signaled = true;
        EFI_SUCCESS
    }

    /// `EFI_BOOT_SERVICES::CloseEvent` (UEFI 2.70 §7.1).
    pub fn close_event(&mut self, handle: u64) -> u64 {
        if self.events.remove(&handle).is_some() {
            EFI_SUCCESS
        } else {
            EFI_INVALID_PARAMETER
        }
    }

    /// `EFI_BOOT_SERVICES::CheckEvent` (UEFI 2.70 §7.1).
    pub fn check_event(&mut self, handle: u64) -> u64 {
        let Some(ev) = self.events.get_mut(&handle) else {
            return EFI_INVALID_PARAMETER;
        };
        if (ev.event_type & EVT_NOTIFY_SIGNAL) != 0 {
            return EFI_INVALID_PARAMETER;
        }
        if ev.signaled {
            ev.signaled = false;
            return EFI_SUCCESS;
        }
        if ev.timer_active && ev.trigger_time == 0 {
            if !ev.timer_periodic {
                ev.timer_active = false;
            }
            return EFI_SUCCESS;
        }
        EFI_NOT_READY
    }

    /// `EFI_BOOT_SERVICES::WaitForEvent` (UEFI 2.70 §7.1).
    /// Returns the index of the first signaled event (clearing its signaled state).
    pub fn wait_for_event(&mut self, handles: &[u64]) -> Result<usize, u64> {
        if handles.is_empty() || handles.iter().any(|h| !self.is_waitable_event(*h)) {
            return Err(EFI_INVALID_PARAMETER);
        }
        if let Some(idx) = handles.iter().position(|h| self.take_signaled(*h)) {
            return Ok(idx);
        }
        if let Some(idx) = handles.iter().position(|h| self.take_active_timer(*h)) {
            return Ok(idx);
        }
        Err(EFI_NOT_READY)
    }

    fn is_waitable_event(&self, handle: u64) -> bool {
        self.events
            .get(&handle)
            .is_some_and(|ev| (ev.event_type & EVT_NOTIFY_SIGNAL) == 0)
    }

    fn take_signaled(&mut self, handle: u64) -> bool {
        let Some(ev) = self.events.get_mut(&handle) else {
            return false;
        };
        if !ev.signaled {
            return false;
        }
        ev.signaled = false;
        true
    }

    fn take_active_timer(&mut self, handle: u64) -> bool {
        let Some(ev) = self.events.get_mut(&handle) else {
            return false;
        };
        if !ev.timer_active {
            return false;
        }
        if !ev.timer_periodic {
            ev.timer_active = false;
        }
        true
    }

    /// Bind the `EFI_EVENT` handle exposed as `EFI_SIMPLE_TEXT_INPUT_PROTOCOL->WaitForKey`.
    pub fn set_wait_for_key_event(&mut self, handle: u64) {
        self.wait_for_key_event = Some(handle);
        self.sync_wait_for_key();
    }

    fn sync_wait_for_key(&mut self) {
        if let Some(h) = self.wait_for_key_event
            && let Some(ev) = self.events.get_mut(&h)
        {
            ev.signaled = !self.key_queue.is_empty();
        }
    }

    /// Push a synthetic keystroke `(scan_code, unicode_char)` into `ConIn`.
    pub fn push_key(&mut self, scan_code: u16, unicode_char: u16) {
        self.key_queue.push_back((scan_code, unicode_char));
        self.sync_wait_for_key();
    }

    /// `EFI_SIMPLE_TEXT_INPUT_PROTOCOL::ReadKeyStroke`.
    pub fn read_key_stroke(&mut self) -> Result<(u16, u16), u64> {
        let key = self.key_queue.pop_front().ok_or(EFI_NOT_READY);
        self.sync_wait_for_key();
        key
    }

    /// `EFI_SIMPLE_TEXT_INPUT_PROTOCOL::Reset`.
    pub fn reset_input(&mut self) -> u64 {
        self.key_queue.clear();
        self.sync_wait_for_key();
        EFI_SUCCESS
    }

    /// Mount a GPT/FAT32 EFI System Partition behind `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL`.
    pub fn attach_esp(
        &mut self,
        disk: Box<dyn BlockBackend>,
        vol: Fat32Volume,
        sfs_addr: u64,
        file_proto_addr: u64,
    ) {
        self.esp = Some(MountedEsp {
            disk,
            vol,
            file_proto_addr,
            files: BTreeMap::new(),
            next_slot: 1,
        });
        self.protocols.insert(EFI_SIMPLE_FILE_SYSTEM_GUID, sfs_addr);
    }

    /// `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL::OpenVolume` (returns synthetic root handle).
    pub fn sfs_open_volume(&mut self) -> Result<u64, u64> {
        let esp = self.esp.as_mut().ok_or(EFI_NOT_FOUND)?;
        Ok(esp.file_proto_addr)
    }

    /// `EFI_FILE_PROTOCOL::Open` (returns `file_struct_ptr` or `EFI_NOT_FOUND`).
    /// Allocates each handle's 128-byte protocol struct cleanly from the UEFI
    /// pool so opened files can never overwrite adjacent `BlockIo`/table structs.
    pub fn file_open(&mut self, path: &str) -> Result<u64, u64> {
        let data = {
            let esp = self.esp.as_ref().ok_or(EFI_NOT_FOUND)?;
            esp.vol
                .read_path(esp.disk.as_ref(), path)
                .map_err(|_| EFI_NOT_FOUND)?
        };
        let handle = if self.boot_services_active {
            self.allocate_pool(0x80)?
        } else {
            let esp = self.esp.as_mut().ok_or(EFI_NOT_FOUND)?;
            let slot = esp.next_slot;
            esp.next_slot = esp.next_slot.saturating_add(1);
            esp.file_proto_addr
                .wrapping_add(0x400)
                .wrapping_add(slot.saturating_mul(0x80))
        };
        let esp = self.esp.as_mut().ok_or(EFI_NOT_FOUND)?;
        esp.files.insert(handle, OpenEfiFile { data, pos: 0 });
        Ok(handle)
    }

    pub fn file_close(&mut self, handle: u64) -> u64 {
        let (is_root, removed) = {
            let Some(esp) = self.esp.as_mut() else {
                return EFI_NOT_FOUND;
            };
            if handle == esp.file_proto_addr {
                (true, false)
            } else {
                (false, esp.files.remove(&handle).is_some())
            }
        };
        if is_root {
            EFI_SUCCESS
        } else if removed {
            if self.pool_allocs.contains_key(&handle) {
                let _ = self.free_pool(handle);
            }
            EFI_SUCCESS
        } else {
            EFI_INVALID_PARAMETER
        }
    }

    pub fn file_read(&mut self, handle: u64, max_len: usize) -> Result<Vec<u8>, u64> {
        let esp = self.esp.as_mut().ok_or(EFI_NOT_FOUND)?;
        let file = esp.files.get_mut(&handle).ok_or(EFI_INVALID_PARAMETER)?;
        let end = file.pos.saturating_add(max_len).min(file.data.len());
        let chunk = file.data[file.pos..end].to_vec();
        file.pos = end;
        Ok(chunk)
    }

    pub fn file_get_position(&self, handle: u64) -> Result<u64, u64> {
        let esp = self.esp.as_ref().ok_or(EFI_NOT_FOUND)?;
        let file = esp.files.get(&handle).ok_or(EFI_INVALID_PARAMETER)?;
        Ok(file.pos as u64)
    }

    pub fn file_set_position(&mut self, handle: u64, pos: u64) -> u64 {
        let Some(esp) = self.esp.as_mut() else {
            return EFI_NOT_FOUND;
        };
        let Some(file) = esp.files.get_mut(&handle) else {
            return EFI_INVALID_PARAMETER;
        };
        file.pos = if pos == u64::MAX {
            file.data.len()
        } else {
            (pos as usize).min(file.data.len())
        };
        EFI_SUCCESS
    }

    /// Expose sector count of the attached ESP/boot block device.
    pub fn block_sector_count(&self) -> Option<u64> {
        self.esp.as_ref().map(|e| e.disk.sector_count())
    }

    /// `EFI_BLOCK_IO_PROTOCOL::ReadBlocks`.
    pub fn block_read(&self, media_id: u32, lba: u64, len: usize) -> Result<Vec<u8>, u64> {
        const MAX_BLOCK_IO_BYTES: usize = 16 * 1024 * 1024;
        if media_id != 1 {
            return Err(EFI_MEDIA_CHANGED);
        }
        if len == 0 || !len.is_multiple_of(512) {
            return Err(EFI_BAD_BUFFER_SIZE);
        }
        if len > MAX_BLOCK_IO_BYTES {
            return Err(EFI_INVALID_PARAMETER);
        }
        let esp = self.esp.as_ref().ok_or(EFI_NOT_FOUND)?;
        let sectors = (len / 512) as u64;
        if lba
            .checked_add(sectors)
            .is_none_or(|end| end > esp.disk.sector_count())
        {
            return Err(EFI_INVALID_PARAMETER);
        }
        let mut buf = vec![0u8; len];
        esp.disk
            .read_sectors(lba, &mut buf)
            .map_err(|_| EFI_INVALID_PARAMETER)?;
        Ok(buf)
    }

    /// `EFI_BLOCK_IO_PROTOCOL::WriteBlocks`.
    pub fn block_write(&mut self, media_id: u32, lba: u64, data: &[u8]) -> u64 {
        const MAX_BLOCK_IO_BYTES: usize = 16 * 1024 * 1024;
        if media_id != 1 {
            return EFI_MEDIA_CHANGED;
        }
        if data.is_empty() || !data.len().is_multiple_of(512) {
            return EFI_BAD_BUFFER_SIZE;
        }
        if data.len() > MAX_BLOCK_IO_BYTES {
            return EFI_INVALID_PARAMETER;
        }
        let Some(esp) = self.esp.as_mut() else {
            return EFI_NOT_FOUND;
        };
        let sectors = (data.len() / 512) as u64;
        if lba
            .checked_add(sectors)
            .is_none_or(|end| end > esp.disk.sector_count())
        {
            return EFI_INVALID_PARAMETER;
        }
        esp.disk
            .write_sectors(lba, data)
            .map_or(EFI_INVALID_PARAMETER, |()| EFI_SUCCESS)
    }

    /// `EFI_BLOCK_IO_PROTOCOL::FlushBlocks`.
    pub fn block_flush(&mut self) -> u64 {
        let Some(esp) = self.esp.as_mut() else {
            return EFI_NOT_FOUND;
        };
        esp.disk
            .flush()
            .map_or(EFI_INVALID_PARAMETER, |()| EFI_SUCCESS)
    }

    /// Register a protocol interface address returned by `LocateProtocol`/`HandleProtocol`.
    pub fn register_protocol(&mut self, guid: [u8; 16], iface_addr: u64) {
        self.protocols.insert(guid, iface_addr);
    }

    pub(crate) fn open_protocol_on_handle(&self, handle: u64, guid: &[u8; 16]) -> Result<u64, u64> {
        self.handles
            .open_on_handle(handle, guid, self.locate_protocol(guid).ok())
    }

    pub(crate) fn locate_handles_by_protocol(&self, guid: &[u8; 16]) -> Vec<u64> {
        self.handles
            .locate_handles(guid, self.locate_protocol(guid).is_ok())
    }

    pub fn console_output(&self) -> &str {
        &self.console
    }

    /// Find the lowest free page-aligned span of `bytes` within
    /// `[self.heap_start, self.alloc_limit]` (and `<= max_addr_inclusive` when set).
    fn find_free_span(&self, bytes: u64, max_addr_inclusive: Option<u64>) -> Option<u64> {
        let mut cursor = self.heap_start;
        for (&start, &(cnt, _)) in &self.allocated_pages {
            if start > cursor
                && let Some(end) = cursor.checked_add(bytes)
                && end <= start
                && end <= self.alloc_limit
                && max_addr_inclusive.is_none_or(|m| end.saturating_sub(1) <= m)
            {
                return Some(cursor);
            }
            let entry_end = start.saturating_add(cnt.saturating_mul(EFI_PAGE_SIZE));
            if entry_end > cursor {
                cursor = entry_end;
            }
            if let Some(m) = max_addr_inclusive
                && cursor > m
            {
                return None;
            }
        }
        let end = cursor.checked_add(bytes)?;
        if end <= self.alloc_limit && max_addr_inclusive.is_none_or(|m| end.saturating_sub(1) <= m)
        {
            Some(cursor)
        } else {
            None
        }
    }

    /// `EFI_BOOT_SERVICES::GetNextMonotonicCount` (UEFI 2.70 §7.5).
    pub fn get_next_monotonic_count(&mut self) -> u64 {
        self.monotonic_count = self.monotonic_count.wrapping_add(1);
        self.monotonic_count
    }

    /// `EFI_BOOT_SERVICES::AllocatePages`.
    pub fn allocate_pages(
        &mut self,
        alloc_type: EfiAllocateType,
        mem_type: EfiMemoryType,
        pages: u64,
        requested: u64,
    ) -> Result<u64, u64> {
        if !self.boot_services_active || pages == 0 {
            return Err(EFI_INVALID_PARAMETER);
        }
        let bytes = pages
            .checked_mul(EFI_PAGE_SIZE)
            .ok_or(EFI_OUT_OF_RESOURCES)?;
        let addr = match alloc_type {
            EfiAllocateType::AnyPages => self
                .find_free_span(bytes, None)
                .ok_or(EFI_OUT_OF_RESOURCES)?,
            EfiAllocateType::MaxAddress => self
                .find_free_span(bytes, Some(requested))
                .ok_or(EFI_OUT_OF_RESOURCES)?,
            EfiAllocateType::Address => {
                if !requested.is_multiple_of(EFI_PAGE_SIZE) {
                    return Err(EFI_INVALID_PARAMETER);
                }
                let end = requested.checked_add(bytes).ok_or(EFI_OUT_OF_RESOURCES)?;
                if requested < self.heap_start || end > self.alloc_limit {
                    return Err(EFI_OUT_OF_RESOURCES);
                }
                let overlaps = self.allocated_pages.iter().any(|(&s, &(cnt, _))| {
                    let s_end = s.saturating_add(cnt.saturating_mul(EFI_PAGE_SIZE));
                    requested < s_end && end > s
                });
                if overlaps {
                    return Err(EFI_OUT_OF_RESOURCES);
                }
                requested
            }
        };
        self.allocated_pages.insert(addr, (pages, mem_type));
        self.map_key = self.map_key.wrapping_add(1);
        Ok(addr)
    }

    /// `EFI_BOOT_SERVICES::FreePages`.
    pub fn free_pages(&mut self, addr: u64, pages: u64) -> u64 {
        if !self.boot_services_active {
            return EFI_UNSUPPORTED;
        }
        match self.allocated_pages.remove(&addr) {
            Some((count, _)) if count == pages => {
                self.map_key = self.map_key.wrapping_add(1);
                EFI_SUCCESS
            }
            Some((count, ty)) => {
                self.allocated_pages.insert(addr, (count, ty));
                EFI_INVALID_PARAMETER
            }
            None => EFI_NOT_FOUND,
        }
    }

    /// `EFI_BOOT_SERVICES::AllocatePool`.
    pub fn allocate_pool(&mut self, size: usize) -> Result<u64, u64> {
        if size == 0 {
            return Err(EFI_INVALID_PARAMETER);
        }
        let pages = (size as u64).div_ceil(EFI_PAGE_SIZE);
        let addr = self.allocate_pages(
            EfiAllocateType::AnyPages,
            EfiMemoryType::BootServicesData,
            pages,
            0,
        )?;
        self.pool_allocs.insert(addr, size);
        Ok(addr)
    }

    /// `EFI_BOOT_SERVICES::FreePool`.
    pub fn free_pool(&mut self, addr: u64) -> u64 {
        let Some(size) = self.pool_allocs.remove(&addr) else {
            return EFI_INVALID_PARAMETER;
        };
        let pages = (size as u64).div_ceil(EFI_PAGE_SIZE);
        self.free_pages(addr, pages)
    }

    fn build_memory_map(&self) -> Vec<EfiMemoryDescriptor> {
        let mut out = Vec::new();
        let mut cursor = self.heap_start;
        for (&start, &(pages, mem_type)) in &self.allocated_pages {
            if start > cursor {
                out.push(EfiMemoryDescriptor {
                    mem_type: EfiMemoryType::ConventionalMemory,
                    physical_start: cursor,
                    virtual_start: cursor,
                    number_of_pages: (start - cursor) / EFI_PAGE_SIZE,
                    attribute: 0x0F,
                });
            }
            out.push(EfiMemoryDescriptor {
                mem_type,
                physical_start: start,
                virtual_start: start,
                number_of_pages: pages,
                attribute: 0x0F,
            });
            cursor = start.saturating_add(pages.saturating_mul(EFI_PAGE_SIZE));
        }
        if self.alloc_limit > cursor {
            out.push(EfiMemoryDescriptor {
                mem_type: EfiMemoryType::ConventionalMemory,
                physical_start: cursor,
                virtual_start: cursor,
                number_of_pages: (self.alloc_limit - cursor) / EFI_PAGE_SIZE,
                attribute: 0x0F,
            });
        }
        out
    }

    /// `EFI_BOOT_SERVICES::GetMemoryMap` (returns `(status, required_bytes, map_key)`).
    pub fn get_memory_map(
        &self,
        bus: &mut SystemBus,
        buf_addr: u64,
        buf_bytes: usize,
    ) -> (u64, usize, u64) {
        let map = self.build_memory_map();
        let required = map.len() * EFI_MEMORY_DESCRIPTOR_SIZE;
        if buf_bytes < required {
            return (EFI_BUFFER_TOO_SMALL, required, self.map_key);
        }
        for (i, desc) in map.iter().enumerate() {
            let encoded = desc.encode();
            let dst = buf_addr + (i * EFI_MEMORY_DESCRIPTOR_SIZE) as u64;
            if bus.write_phys_bytes(dst, &encoded).is_err() {
                return (EFI_INVALID_PARAMETER, required, self.map_key);
            }
        }
        (EFI_SUCCESS, required, self.map_key)
    }

    /// `EFI_BOOT_SERVICES::LocateProtocol` / `HandleProtocol` lookup.
    pub fn locate_protocol(&self, guid: &[u8; 16]) -> Result<u64, u64> {
        if *guid == EFI_GOP_GUID {
            Ok(self.gop_addr)
        } else if let Some(&addr) = self.protocols.get(guid) {
            Ok(addr)
        } else {
            Err(EFI_NOT_FOUND)
        }
    }

    /// `EFI_RUNTIME_SERVICES::SetVirtualAddressMap`.
    pub fn set_virtual_address_map(&mut self) -> u64 {
        if self.boot_services_active {
            return EFI_UNSUPPORTED;
        }
        self.virtual_address_map_set = true;
        self.signal_events_matching(
            EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE,
            EFI_EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE,
        );
        EFI_SUCCESS
    }

    /// Install parsed virtual-to-physical mappings from `SetVirtualAddressMap`.
    pub fn set_virtual_mappings(&mut self, entries: Vec<(u64, u64, u64)>) {
        self.virtual_mappings = entries;
    }

    /// `EFI_RUNTIME_SERVICES::ConvertPointer` (UEFI 2.70 §8.4).
    pub fn convert_pointer(&self, debug_disposition: u64, old_addr: u64) -> Result<u64, u64> {
        if !self.virtual_address_map_set {
            return Err(EFI_UNSUPPORTED);
        }
        if old_addr == 0 {
            return if (debug_disposition & EFI_OPTIONAL_PTR) != 0 {
                Ok(0)
            } else {
                Err(EFI_INVALID_PARAMETER)
            };
        }
        self.virtual_mappings
            .iter()
            .find(|&&(ps, pe, _)| old_addr >= ps && old_addr < pe)
            .map(|&(ps, _, vs)| vs.wrapping_add(old_addr - ps))
            .ok_or(EFI_NOT_FOUND)
    }

    /// `EFI_BOOT_SERVICES::ExitBootServices` (requires exact current `map_key`).
    pub fn exit_boot_services(&mut self, map_key: u64) -> u64 {
        if !self.boot_services_active || map_key != self.map_key {
            return EFI_INVALID_PARAMETER;
        }
        self.boot_services_active = false;
        self.signal_events_matching(
            EVT_SIGNAL_EXIT_BOOT_SERVICES,
            EFI_EVENT_GROUP_EXIT_BOOT_SERVICES,
        );
        EFI_SUCCESS
    }

    /// `EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL::OutputString` (reads null-terminated UTF-16LE).
    pub fn output_string_utf16(&mut self, bus: &SystemBus, guest_str: u64) -> u64 {
        let mut units = Vec::new();
        for i in 0..512u64 {
            let mut raw = [0u8; 2];
            if bus.read_phys_bytes(guest_str + i * 2, &mut raw).is_err() {
                return EFI_INVALID_PARAMETER;
            }
            let ch = u16::from_le_bytes(raw);
            if ch == 0 {
                break;
            }
            units.push(ch);
        }
        self.console.push_str(&String::from_utf16_lossy(&units));
        EFI_SUCCESS
    }

    /// `EFI_RUNTIME_SERVICES::SetVariable` (default attributes: NV|BS|RT = `0x07`).
    pub fn set_variable(&mut self, vendor_guid: [u8; 16], name: &str, data: Vec<u8>) -> u64 {
        self.set_variable_with_attrs(vendor_guid, name, 0x07, data)
    }

    /// `EFI_RUNTIME_SERVICES::SetVariable` preserving caller-supplied `Attributes`.
    pub fn set_variable_with_attrs(
        &mut self,
        vendor_guid: [u8; 16],
        name: &str,
        attributes: u32,
        data: Vec<u8>,
    ) -> u64 {
        let key = (vendor_guid, name.to_string());
        if data.is_empty() {
            self.nvram.remove(&key);
            self.nvram_attrs.remove(&key);
        } else {
            self.nvram.insert(key.clone(), data);
            self.nvram_attrs.insert(key, attributes);
        }
        EFI_SUCCESS
    }

    /// `EFI_RUNTIME_SERVICES::GetVariable`.
    pub fn get_variable(&self, vendor_guid: [u8; 16], name: &str) -> Result<&[u8], u64> {
        self.nvram
            .get(&(vendor_guid, name.to_string()))
            .map(Vec::as_slice)
            .ok_or(EFI_NOT_FOUND)
    }

    /// `EFI_RUNTIME_SERVICES::GetVariable` returning both payload and stored `Attributes`.
    pub fn get_variable_attrs(
        &self,
        vendor_guid: [u8; 16],
        name: &str,
    ) -> Result<(&[u8], u32), u64> {
        let key = (vendor_guid, name.to_string());
        let data = self
            .nvram
            .get(&key)
            .map(Vec::as_slice)
            .ok_or(EFI_NOT_FOUND)?;
        let attrs = self.nvram_attrs.get(&key).copied().unwrap_or(0x07);
        Ok((data, attrs))
    }

    /// `EFI_RUNTIME_SERVICES::GetNextVariableName` (UEFI 2.70 §8.2).
    /// Empty `name` returns the first stored variable; non-empty `(vendor_guid, name)`
    /// must exist (else `EFI_INVALID_PARAMETER`) and returns the next entry in
    /// sorted order (or `EFI_NOT_FOUND` at the end).
    pub fn get_next_variable_name(
        &self,
        vendor_guid: [u8; 16],
        name: &str,
    ) -> Result<([u8; 16], &str), u64> {
        if name.is_empty() {
            return self
                .nvram
                .iter()
                .next()
                .map(|((g, n), _)| (*g, n.as_str()))
                .ok_or(EFI_NOT_FOUND);
        }
        let key = (vendor_guid, name.to_string());
        if !self.nvram.contains_key(&key) {
            return Err(EFI_INVALID_PARAMETER);
        }
        use std::ops::Bound::{Excluded, Unbounded};
        self.nvram
            .range((Excluded(key), Unbounded))
            .next()
            .map(|((g, n), _)| (*g, n.as_str()))
            .ok_or(EFI_NOT_FOUND)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uefi_boot_services_gop_conout_exit_and_nvram() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        let gop_addr = gop.install(&mut bus, 0x10_0000).unwrap();
        let mut fw = UefiFirmware::new(0x20_0000, 0x10_0000, gop, gop_addr);

        // LocateProtocol resolves GOP and framebuffer descriptor matches 1024x768x32.
        assert_eq!(fw.locate_protocol(&EFI_GOP_GUID), Ok(gop_addr));
        let mode_ptr = bus.read_phys_u64(gop_addr + 24);
        assert_eq!(bus.read_phys_u64(mode_ptr + 24), 0xE000_0000);
        assert_eq!(bus.read_phys_u64(mode_ptr + 32), 1024 * 768 * 4);

        // AllocatePages / FreePages / AllocatePool / FreePool update map_key.
        let k0 = fw.map_key;
        let p = fw
            .allocate_pages(EfiAllocateType::AnyPages, EfiMemoryType::LoaderData, 4, 0)
            .unwrap();
        assert_eq!(p, 0x20_0000);
        assert!(fw.map_key > k0);
        let pool = fw.allocate_pool(100).unwrap();
        assert_eq!(fw.free_pool(pool), EFI_SUCCESS);
        assert_eq!(fw.free_pages(p, 4), EFI_SUCCESS);

        // GetMemoryMap enforces buffer size and returns current map_key.
        let (st, need, key) = fw.get_memory_map(&mut bus, 0x11_0000, 8);
        assert_eq!(st, EFI_BUFFER_TOO_SMALL);
        assert_eq!(need, EFI_MEMORY_DESCRIPTOR_SIZE);
        let (st2, _, key2) = fw.get_memory_map(&mut bus, 0x11_0000, need);
        assert_eq!(st2, EFI_SUCCESS);
        assert_eq!(key, key2);
        assert_eq!(
            bus.read_phys_u32(0x11_0000),
            EfiMemoryType::ConventionalMemory as u32
        );

        // ConOut UTF-16LE string capture.
        let msg: Vec<u8> = "Windows Boot\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        bus.write_phys_bytes(0x12_0000, &msg).unwrap();
        assert_eq!(fw.output_string_utf16(&bus, 0x12_0000), EFI_SUCCESS);
        assert_eq!(fw.console_output(), "Windows Boot");

        // ExitBootServices rejects stale key and accepts exact current key.
        assert_eq!(fw.exit_boot_services(key2 - 1), EFI_INVALID_PARAMETER);
        assert!(fw.boot_services_active);
        assert_eq!(fw.exit_boot_services(key2), EFI_SUCCESS);
        assert!(!fw.boot_services_active);

        // RuntimeServices NVRAM works even after ExitBootServices.
        assert_eq!(
            fw.set_variable(EFI_GOP_GUID, "BootOrder", vec![1, 0]),
            EFI_SUCCESS
        );
        assert_eq!(
            fw.get_variable(EFI_GOP_GUID, "BootOrder"),
            Ok(&[1u8, 0][..])
        );
    }

    #[test]
    fn allocate_pages_address_rejects_under_heap_and_overlapping_ranges() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x40_0000).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        let mut fw = UefiFirmware::new(0x20_0000, 0x10_0000, gop, 0x10_0000);

        // Below heap_start must be rejected so bootloader .text/.data is protected.
        assert_eq!(
            fw.allocate_pages(
                EfiAllocateType::Address,
                EfiMemoryType::LoaderData,
                2,
                0x10_0000
            ),
            Err(EFI_OUT_OF_RESOURCES)
        );
        // First valid fixed allocation: [0x20_0000, 0x20_4000).
        assert_eq!(
            fw.allocate_pages(
                EfiAllocateType::Address,
                EfiMemoryType::RuntimeServicesData,
                4,
                0x20_0000
            ),
            Ok(0x20_0000)
        );
        // Partially overlapping range [0x20_2000, 0x20_6000) must be rejected.
        assert_eq!(
            fw.allocate_pages(
                EfiAllocateType::Address,
                EfiMemoryType::LoaderData,
                4,
                0x20_2000
            ),
            Err(EFI_OUT_OF_RESOURCES)
        );
        // Adjacent non-overlapping range [0x20_4000, 0x20_6000) succeeds.
        assert_eq!(
            fw.allocate_pages(
                EfiAllocateType::Address,
                EfiMemoryType::LoaderData,
                2,
                0x20_4000
            ),
            Ok(0x20_4000)
        );
        // Verify GetMemoryMap descriptors remain strictly sorted and non-overlapping.
        let (st, need, _) = fw.get_memory_map(&mut bus, 0x11_0000, 512);
        assert_eq!(st, EFI_SUCCESS);
        let count = need / EFI_MEMORY_DESCRIPTOR_SIZE;
        let mut prev_end = 0u64;
        for i in 0..count {
            let base = 0x11_0000 + (i * EFI_MEMORY_DESCRIPTOR_SIZE) as u64;
            let phys = bus.read_phys_u64(base + 8);
            let pages = bus.read_phys_u64(base + 24);
            assert!(phys >= prev_end, "memory map descriptors must not overlap");
            prev_end = phys + pages * EFI_PAGE_SIZE;
        }
    }

    #[test]
    fn block_read_rejects_oversized_and_out_of_range_lengths_without_oom() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x20_0000).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        let gop_addr = gop.install(&mut bus, 0x10_0000).unwrap();
        let fw = UefiFirmware::new(0x12_0000, 0x0C_0000, gop, gop_addr);

        // Oversized buffer must fail with EFI_INVALID_PARAMETER before allocating.
        assert_eq!(
            fw.block_read(1, 0, usize::MAX & !511),
            Err(EFI_INVALID_PARAMETER)
        );
        // Unaligned / zero lengths return EFI_BAD_BUFFER_SIZE.
        assert_eq!(fw.block_read(1, 0, 0), Err(EFI_BAD_BUFFER_SIZE));
        assert_eq!(fw.block_read(1, 0, 513), Err(EFI_BAD_BUFFER_SIZE));
        // Wrong media ID returns EFI_MEDIA_CHANGED.
        assert_eq!(fw.block_read(2, 0, 512), Err(EFI_MEDIA_CHANGED));
    }

    #[test]
    fn allocate_pages_reuses_freed_holes_for_any_and_max_address() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x24_0000).unwrap();
        let gop = GopMode::default_1024x768(0xE000_0000);
        // Small 8-page (32 KiB) heap to verify churn exceeds total capacity.
        let mut fw = UefiFirmware::new(0x20_0000, 8 * EFI_PAGE_SIZE, gop, 0x10_0000);

        let a = fw
            .allocate_pages(EfiAllocateType::AnyPages, EfiMemoryType::LoaderData, 4, 0)
            .unwrap();
        let b = fw
            .allocate_pages(EfiAllocateType::AnyPages, EfiMemoryType::LoaderData, 4, 0)
            .unwrap();
        assert_eq!((a, b), (0x20_0000, 0x20_4000));
        assert_eq!(
            fw.allocate_pages(EfiAllocateType::AnyPages, EfiMemoryType::LoaderData, 1, 0),
            Err(EFI_OUT_OF_RESOURCES)
        );

        // Free first 4 pages and confirm AnyPages + MaxAddress reuse the freed hole.
        assert_eq!(fw.free_pages(a, 4), EFI_SUCCESS);
        let c = fw
            .allocate_pages(
                EfiAllocateType::MaxAddress,
                EfiMemoryType::BootServicesData,
                2,
                0x20_3FFF,
            )
            .unwrap();
        assert_eq!(c, 0x20_0000);
        let d = fw
            .allocate_pages(EfiAllocateType::AnyPages, EfiMemoryType::LoaderData, 2, 0)
            .unwrap();
        assert_eq!(d, 0x20_2000);

        assert_eq!(fw.free_pages(b, 4), EFI_SUCCESS);
        assert_eq!(fw.free_pages(c, 2), EFI_SUCCESS);
        assert_eq!(fw.free_pages(d, 2), EFI_SUCCESS);

        // Repeated pool churn far exceeding the 8-page heap must never OOM.
        for _ in 0..32 {
            let p = fw.allocate_pool(4 * EFI_PAGE_SIZE as usize).unwrap();
            assert_eq!(p, 0x20_0000);
            assert_eq!(fw.free_pool(p), EFI_SUCCESS);
        }

        // Memory map stays sorted and non-overlapping.
        let (st, need, _) = fw.get_memory_map(&mut bus, 0x11_0000, 512);
        assert_eq!(st, EFI_SUCCESS);
        assert_eq!(need, EFI_MEMORY_DESCRIPTOR_SIZE);
    }
}
