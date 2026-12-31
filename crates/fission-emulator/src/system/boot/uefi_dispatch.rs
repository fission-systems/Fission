//! UEFI service calls: a guest calls a function pointer of a UEFI table, lands
//! on a slot of the trap page, and the runner hands the Win64 arguments to
//! [`dispatch_uefi_call`] instead of executing anything there.

use crate::system::boot::guest_memory::{BadGuestAddress, GuestMemory, PAGE, offset};
use crate::system::boot::memory_map::{
    EFI_MEMORY_DESCRIPTOR_SIZE, EFI_MEMORY_DESCRIPTOR_VERSION, EFI_PAGE_SIZE, EfiMemoryDescriptor,
    Holder, Placement, memory_type,
};
use crate::system::boot::uefi_events::{
    EFI_EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE, EventError, MAX_EVENTS, NewEvent,
};
use crate::system::boot::uefi_services::{
    EFI_BUFFER_TOO_SMALL, EFI_DEVICE_ERROR, EFI_HANDLE, EFI_INVALID_PARAMETER, EFI_NOT_FOUND,
    EFI_NOT_READY, EFI_OUT_OF_RESOURCES, EFI_SUCCESS, EFI_UNSUPPORTED, MAX_VARIABLE_SIZE,
    MAX_VARIABLE_STORAGE, UefiFirmware,
};
use crate::system::boot::uefi_tables::{convert_runtime_tables, write_file_protocol};
use crate::system::boot::uefi_virtual_map::VirtualMap;
use crate::system::boot::zero;
use crate::system::machine::PcMachine;
use crate::system::x86::{AccessType, X86Mode};

/// Physical page of the firmware trap slots, one 8-byte slot per service.
pub const UEFI_TRAP_BASE: u64 = 0x000F_8000;
const TRAP_STRIDE: u64 = 8;

/// A firmware function a table can point to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UefiServiceId {
    /// Every function that is not implemented: returns `EFI_UNSUPPORTED`.
    Unsupported,
    ConInReset,
    ConInReadKeyStroke,
    ConOutNoopSuccess,
    ConOutOutputString,
    BsRaiseTpl,
    BsRestoreTpl,
    BsAllocatePages,
    BsFreePages,
    BsGetMemoryMap,
    BsAllocatePool,
    BsFreePool,
    BsHandleProtocol,
    BsLocateHandle,
    BsExitBootServices,
    BsStall,
    BsSetWatchdogTimer,
    BsOpenProtocol,
    BsCloseProtocol,
    BsLocateHandleBuffer,
    BsLocateProtocol,
    BsCalculateCrc32,
    BsCopyMem,
    BsSetMem,
    BsCreateEvent,
    BsSetTimer,
    BsWaitForEvent,
    BsSignalEvent,
    BsCloseEvent,
    BsCheckEvent,
    BsCreateEventEx,
    BsGetNextMonotonicCount,
    SfsOpenVolume,
    FileOpen,
    FileClose,
    FileRead,
    FileGetPosition,
    FileSetPosition,
    BlockIoReset,
    BlockIoReadBlocks,
    BlockIoWriteBlocks,
    BlockIoFlushBlocks,
    GopQueryMode,
    GopSetMode,
    // Runtime services: they also answer after ExitBootServices.
    RsGetTime,
    RsGetVariable,
    RsGetNextVariableName,
    RsSetVariable,
    RsResetSystem,
    RsQueryVariableInfo,
    RsSetVirtualAddressMap,
    RsConvertPointer,
    RsGetNextHighMonotonicCount,
}

impl UefiServiceId {
    /// Every service, in slot order.
    pub const ALL: [Self; 53] = [
        Self::Unsupported,
        Self::ConInReset,
        Self::ConInReadKeyStroke,
        Self::ConOutNoopSuccess,
        Self::ConOutOutputString,
        Self::BsRaiseTpl,
        Self::BsRestoreTpl,
        Self::BsAllocatePages,
        Self::BsFreePages,
        Self::BsGetMemoryMap,
        Self::BsAllocatePool,
        Self::BsFreePool,
        Self::BsHandleProtocol,
        Self::BsLocateHandle,
        Self::BsExitBootServices,
        Self::BsStall,
        Self::BsSetWatchdogTimer,
        Self::BsOpenProtocol,
        Self::BsCloseProtocol,
        Self::BsLocateHandleBuffer,
        Self::BsLocateProtocol,
        Self::BsCalculateCrc32,
        Self::BsCopyMem,
        Self::BsSetMem,
        Self::BsCreateEvent,
        Self::BsSetTimer,
        Self::BsWaitForEvent,
        Self::BsSignalEvent,
        Self::BsCloseEvent,
        Self::BsCheckEvent,
        Self::BsCreateEventEx,
        Self::BsGetNextMonotonicCount,
        Self::SfsOpenVolume,
        Self::FileOpen,
        Self::FileClose,
        Self::FileRead,
        Self::FileGetPosition,
        Self::FileSetPosition,
        Self::BlockIoReset,
        Self::BlockIoReadBlocks,
        Self::BlockIoWriteBlocks,
        Self::BlockIoFlushBlocks,
        Self::GopQueryMode,
        Self::GopSetMode,
        Self::RsGetTime,
        Self::RsGetVariable,
        Self::RsGetNextVariableName,
        Self::RsSetVariable,
        Self::RsResetSystem,
        Self::RsQueryVariableInfo,
        Self::RsSetVirtualAddressMap,
        Self::RsConvertPointer,
        Self::RsGetNextHighMonotonicCount,
    ];

    pub const fn trap_addr(self) -> u64 {
        UEFI_TRAP_BASE + self as u64 * TRAP_STRIDE
    }

    pub fn from_trap_addr(addr: u64) -> Option<Self> {
        let slot = addr.checked_sub(UEFI_TRAP_BASE)?;
        if !slot.is_multiple_of(TRAP_STRIDE) {
            return None;
        }
        Self::ALL.get((slot / TRAP_STRIDE) as usize).copied()
    }

    /// The service a fetch from `rip` calls: 64-bit kernel-mode code whose
    /// `rip` maps to a slot of the trap page. An address that is a slot only
    /// linearly belongs to the guest, for example a user process of an
    /// operating system that left boot services.
    pub fn called_at(machine: &mut PcMachine, rip: u64) -> Option<Self> {
        // The page offset survives translation and rules out nearly every
        // address without a page walk.
        Self::from_trap_addr(UEFI_TRAP_BASE + rip % EFI_PAGE_SIZE)?;
        if machine.cpu.mode() != X86Mode::Long64 || machine.cpu.cpl() != 0 {
            return None;
        }
        let rflags = machine.current_rflags;
        let page = machine
            .mmu
            .translate(
                &machine.cpu,
                &mut machine.bus,
                rip,
                AccessType::Execute,
                rflags,
            )
            .ok()?;
        Self::from_trap_addr(page.phys_addr)
    }

    const fn is_runtime(self) -> bool {
        matches!(
            self,
            Self::Unsupported
                | Self::RsGetTime
                | Self::RsGetVariable
                | Self::RsGetNextVariableName
                | Self::RsSetVariable
                | Self::RsResetSystem
                | Self::RsQueryVariableInfo
                | Self::RsSetVirtualAddressMap
                | Self::RsConvertPointer
                | Self::RsGetNextHighMonotonicCount
        )
    }

    /// Services that return no `EFI_STATUS`, so an error cannot be reported to
    /// the guest.
    const fn is_statusless(self) -> bool {
        matches!(
            self,
            Self::BsRaiseTpl | Self::BsRestoreTpl | Self::BsCopyMem | Self::BsSetMem
        )
    }
}

/// CRC-32 (IEEE 802.3, polynomial `0xEDB8_8320`) of `EFI_TABLE_HEADER.CRC32`
/// and `CalculateCrc32`.
pub fn efi_crc32(data: &[u8]) -> u32 {
    !crc32_update(!0, data)
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

/// A call the firmware can neither perform nor refuse with a status. The run
/// must stop: the guest would go on as if it had worked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UefiCallError {
    #[error("guest called {0:?} after ExitBootServices")]
    AfterExitBootServices(UefiServiceId),
    #[error("{service:?} over 0x{len:X} bytes, more than the machine's RAM")]
    TooLong { service: UefiServiceId, len: u64 },
    #[error("{service:?}: {fault}")]
    Memory {
        service: UefiServiceId,
        fault: BadGuestAddress,
    },
    #[error(
        "{service:?} makes the event notification function at 0x{function:X} due, which the firmware cannot call"
    )]
    Notify {
        service: UefiServiceId,
        function: u64,
    },
    #[error("WaitForEvent on events that nothing is left to signal")]
    WaitsForever,
}

/// Perform `service` with the Win64 arguments `RCX, RDX, R8, R9` and the rest
/// on the stack at `rsp + 0x28`, where `rsp` points at the return address.
/// Returns the value for `RAX`.
pub fn dispatch_uefi_call(
    fw: &mut UefiFirmware,
    machine: &mut PcMachine,
    service: UefiServiceId,
    args: [u64; 4],
    rsp: u64,
) -> Result<u64, UefiCallError> {
    if !fw.boot_services_active && !service.is_runtime() {
        return if service.is_statusless() {
            Err(UefiCallError::AfterExitBootServices(service))
        } else {
            Ok(EFI_UNSUPPORTED)
        };
    }
    let mut mem = GuestMemory { machine };
    let [a, b, c, _] = args;
    let done = match service {
        UefiServiceId::BsRaiseTpl | UefiServiceId::BsRestoreTpl => return Ok(fw.set_tpl(a)),
        UefiServiceId::BsCopyMem | UefiServiceId::BsSetMem => {
            let len = if service == UefiServiceId::BsCopyMem {
                c
            } else {
                b
            };
            if len > fw.memory.ram_bytes() {
                return Err(UefiCallError::TooLong { service, len });
            }
            if service == UefiServiceId::BsCopyMem {
                copy_mem(&mut mem, a, b, len)
            } else {
                set_mem(&mut mem, a, len, c as u8)
            }
        }
        UefiServiceId::BsSignalEvent
        | UefiServiceId::BsCheckEvent
        | UefiServiceId::BsWaitForEvent
        | UefiServiceId::BsExitBootServices
        | UefiServiceId::RsSetVirtualAddressMap => {
            return match call_with_events(fw, &mut mem, service, args) {
                Ok(()) => Ok(EFI_SUCCESS),
                Err(EventError::Status(status)) => Ok(status),
                Err(EventError::Notify { function }) => {
                    Err(UefiCallError::Notify { service, function })
                }
                Err(EventError::WaitsForever) => Err(UefiCallError::WaitsForever),
            };
        }
        _ => {
            return Ok(call_with_status(fw, &mut mem, service, args, rsp)
                .map_or_else(|status| status, |()| EFI_SUCCESS));
        }
    };
    done.map(|()| EFI_SUCCESS)
        .map_err(|fault| UefiCallError::Memory { service, fault })
}

/// `CopyMem`: the ranges may overlap.
fn copy_mem(
    mem: &mut GuestMemory<'_>,
    dst: u64,
    src: u64,
    len: u64,
) -> Result<(), BadGuestAddress> {
    let mut buf = [0u8; PAGE];
    let mut done = 0;
    while done < len {
        let n = (len - done).min(PAGE as u64);
        // Copy away from the overlap: from the end when moving up.
        let at = if dst > src { len - done - n } else { done };
        let chunk = &mut buf[..n as usize];
        mem.read(offset(src, at)?, chunk)?;
        mem.write(offset(dst, at)?, chunk)?;
        done += n;
    }
    Ok(())
}

fn set_mem(
    mem: &mut GuestMemory<'_>,
    dst: u64,
    len: u64,
    value: u8,
) -> Result<(), BadGuestAddress> {
    let fill = [value; PAGE];
    for at in (0..len).step_by(PAGE) {
        let n = (len - at).min(PAGE as u64) as usize;
        mem.write(offset(dst, at)?, &fill[..n])?;
    }
    Ok(())
}

/// A protocol of `handle`; `missing` is the status when it has none of `guid`.
fn protocol(
    fw: &UefiFirmware,
    mem: &mut GuestMemory<'_>,
    handle: u64,
    guid: u64,
    missing: u64,
) -> Result<u64, u64> {
    if handle != EFI_HANDLE {
        return Err(EFI_INVALID_PARAMETER);
    }
    fw.protocol(&mem.guid(guid)?).ok_or(missing)
}

/// Whether a `LocateHandle` search finds [`EFI_HANDLE`].
fn search_handles(
    fw: &UefiFirmware,
    mem: &mut GuestMemory<'_>,
    search_type: u64,
    guid: u64,
) -> Result<(), u64> {
    const ALL_HANDLES: u32 = 0;
    const BY_PROTOCOL: u32 = 2;
    match search_type as u32 {
        ALL_HANDLES => Ok(()),
        BY_PROTOCOL => protocol(fw, mem, EFI_HANDLE, guid, EFI_NOT_FOUND).map(drop),
        // ByRegisterNotify: RegisterProtocolNotify is not implemented.
        _ => Err(EFI_INVALID_PARAMETER),
    }
}

/// The services that signal or look at events, which can make a notification
/// function due.
fn call_with_events(
    fw: &mut UefiFirmware,
    mem: &mut GuestMemory<'_>,
    service: UefiServiceId,
    [a, b, c, d]: [u64; 4],
) -> Result<(), EventError> {
    match service {
        UefiServiceId::BsSignalEvent => fw.events.signal(a),
        UefiServiceId::BsCheckEvent => fw.check_event(a, mem.machine.elapsed()),
        UefiServiceId::BsWaitForEvent => wait_for_event(fw, mem, a, b, c),
        UefiServiceId::BsExitBootServices => fw.exit_boot_services(a, b),
        _ => set_virtual_address_map(fw, mem, a, b, c as u32, d),
    }
}

/// `WaitForEvent`: look at the events in turn, and while none is signaled let
/// the time pass until the next timer among them is due.
fn wait_for_event(
    fw: &mut UefiFirmware,
    mem: &mut GuestMemory<'_>,
    count: u64,
    list: u64,
    index: u64,
) -> Result<(), EventError> {
    if !fw.may_wait() {
        return Err(EFI_UNSUPPORTED.into());
    }
    // A longer list names an event twice or none.
    if count == 0 || count > MAX_EVENTS as u64 {
        return Err(EFI_INVALID_PARAMETER.into());
    }
    let mut events = Vec::with_capacity(count as usize);
    for i in 0..count {
        let event = offset(list, i * 8).and_then(|at| mem.u64(at));
        events.push(event.map_err(u64::from)?);
    }
    loop {
        for (i, &event) in (0u64..).zip(&events) {
            let checked = fw.check_event(event, mem.machine.elapsed());
            if checked == Err(EFI_NOT_READY.into()) {
                continue;
            }
            // For an event that cannot be waited for, too.
            mem.write(index, &i.to_le_bytes()).map_err(u64::from)?;
            return checked;
        }
        let deadline = fw
            .events
            .next_deadline(&events)
            .ok_or(EventError::WaitsForever)?;
        let left = deadline.saturating_sub(mem.machine.elapsed());
        mem.machine.tick_and_route(left);
    }
}

/// `SetVirtualAddressMap`.
fn set_virtual_address_map(
    fw: &mut UefiFirmware,
    mem: &mut GuestMemory<'_>,
    map_size: u64,
    descriptor_size: u64,
    version: u32,
    map: u64,
) -> Result<(), EventError> {
    /// More than any memory map takes.
    const MAX_MAP: u64 = 1 << 20;
    if fw.boot_services_active || fw.virtual_map.is_some() {
        return Err(EFI_UNSUPPORTED.into());
    }
    if version != EFI_MEMORY_DESCRIPTOR_VERSION
        || map_size > MAX_MAP
        || descriptor_size < EFI_MEMORY_DESCRIPTOR_SIZE as u64
        || !map_size.is_multiple_of(descriptor_size)
    {
        return Err(EFI_INVALID_PARAMETER.into());
    }
    let mut raw = vec![0u8; map_size as usize];
    mem.read(map, &mut raw).map_err(u64::from)?;
    let virtual_map = VirtualMap::parse(&raw, descriptor_size as usize, &fw.memory.descriptors())?;
    fw.events
        .signal_group(&EFI_EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE)?;
    convert_runtime_tables(
        &mut mem.machine.bus,
        fw.system_table,
        fw.runtime_services,
        |address| virtual_map.convert(address),
    )
    .map_err(|_| EFI_INVALID_PARAMETER)?;
    fw.virtual_map = Some(virtual_map);
    Ok(())
}

/// The services that return an `EFI_STATUS`; `Err` holds one that is not
/// `EFI_SUCCESS`.
fn call_with_status(
    fw: &mut UefiFirmware,
    mem: &mut GuestMemory<'_>,
    service: UefiServiceId,
    [a, b, c, d]: [u64; 4],
    rsp: u64,
) -> Result<(), u64> {
    let fifth =
        |mem: &mut GuestMemory<'_>| -> Result<u64, u64> { Ok(mem.u64(offset(rsp, 0x28)?)?) };
    match service {
        UefiServiceId::Unsupported => {
            fw.unsupported_calls = fw.unsupported_calls.saturating_add(1);
            return Err(EFI_UNSUPPORTED);
        }

        // ---- console
        UefiServiceId::ConInReset => fw.reset_input(),
        UefiServiceId::ConInReadKeyStroke => {
            let (scan, unicode) = fw.read_key_stroke()?;
            let key = u32::from(scan) | u32::from(unicode) << 16;
            mem.write(b, &key.to_le_bytes())?;
        }
        UefiServiceId::ConOutNoopSuccess | UefiServiceId::BlockIoReset => {}
        UefiServiceId::ConOutOutputString => fw.output_string(&mem.utf16(b)?)?,

        // ---- memory
        UefiServiceId::BsAllocatePages => {
            let placement = match a as u32 {
                0 => Placement::Any,
                1 => Placement::Below(mem.u64(d)?),
                2 => Placement::At(mem.u64(d)?),
                _ => return Err(EFI_INVALID_PARAMETER),
            };
            let addr = fw.memory.allocate(placement, b as u32, c, Holder::Pages)?;
            if let Err(fault) = mem.write(d, &addr.to_le_bytes()) {
                fw.memory.free_pages(addr, c)?;
                return Err(fault.into());
            }
        }
        UefiServiceId::BsFreePages => fw.memory.free_pages(a, b)?,
        UefiServiceId::BsGetMemoryMap => {
            let version = fifth(mem)?;
            let capacity = mem.u64(a)?;
            let map: Vec<u8> = fw
                .memory
                .descriptors()
                .iter()
                .flat_map(EfiMemoryDescriptor::encode)
                .collect();
            // The sizes are also reported when the buffer is too small: a
            // caller learns from them how much to allocate.
            mem.write(a, &(map.len() as u64).to_le_bytes())?;
            mem.write_optional(c, &fw.map_key().to_le_bytes())?;
            mem.write_optional(d, &(EFI_MEMORY_DESCRIPTOR_SIZE as u64).to_le_bytes())?;
            mem.write_optional(version, &EFI_MEMORY_DESCRIPTOR_VERSION.to_le_bytes())?;
            if capacity < map.len() as u64 {
                return Err(EFI_BUFFER_TOO_SMALL);
            }
            mem.write(b, &map)?;
        }
        UefiServiceId::BsAllocatePool => {
            let addr = fw.allocate_pool(a as u32, b)?;
            if let Err(fault) = mem.write(c, &addr.to_le_bytes()) {
                fw.free_pool(addr)?;
                return Err(fault.into());
            }
        }
        UefiServiceId::BsFreePool => fw.free_pool(a)?,

        // ---- protocols
        UefiServiceId::BsHandleProtocol => {
            let interface = protocol(fw, mem, a, b, EFI_UNSUPPORTED)?;
            mem.write(c, &interface.to_le_bytes())?;
        }
        UefiServiceId::BsOpenProtocol => {
            const TEST_PROTOCOL: u32 = 0x04;
            let attributes = mem.u64(offset(rsp, 0x30)?)? as u32;
            let interface = protocol(fw, mem, a, b, EFI_UNSUPPORTED)?;
            if attributes != TEST_PROTOCOL {
                mem.write(c, &interface.to_le_bytes())?;
            }
        }
        UefiServiceId::BsCloseProtocol => {
            protocol(fw, mem, a, b, EFI_NOT_FOUND)?;
        }
        UefiServiceId::BsLocateProtocol => {
            let interface = protocol(fw, mem, EFI_HANDLE, a, EFI_NOT_FOUND)?;
            mem.write(c, &interface.to_le_bytes())?;
        }
        UefiServiceId::BsLocateHandle => {
            search_handles(fw, mem, a, b)?;
            let buffer = fifth(mem)?;
            let capacity = mem.u64(d)?;
            mem.write(d, &8u64.to_le_bytes())?;
            if capacity < 8 {
                return Err(EFI_BUFFER_TOO_SMALL);
            }
            mem.write(buffer, &EFI_HANDLE.to_le_bytes())?;
        }
        UefiServiceId::BsLocateHandleBuffer => {
            search_handles(fw, mem, a, b)?;
            let buffer = fifth(mem)?;
            let handles = fw.allocate_pool(memory_type::BOOT_SERVICES_DATA, 8)?;
            mem.machine.bus.write_phys_u64(handles, EFI_HANDLE);
            let reported = mem
                .write(d, &1u64.to_le_bytes())
                .and_then(|()| mem.write(buffer, &handles.to_le_bytes()));
            if let Err(fault) = reported {
                fw.free_pool(handles)?;
                return Err(fault.into());
            }
        }

        // ---- the rest of the boot services
        UefiServiceId::BsStall => {
            // A cycle is a nanosecond on every clock of the machine.
            const CYCLES_PER_MICROSECOND: u64 = 1000;
            mem.machine
                .tick_and_route(a.saturating_mul(CYCLES_PER_MICROSECOND));
        }
        // There is no watchdog, so it can only be turned off.
        UefiServiceId::BsSetWatchdogTimer => {
            if a != 0 {
                return Err(EFI_UNSUPPORTED);
            }
        }
        UefiServiceId::BsGetNextMonotonicCount => {
            // Not counted unless it is reported.
            mem.write(a, &[0; 8])?;
            mem.write(a, &fw.next_monotonic_count().to_le_bytes())?;
        }
        UefiServiceId::BsCalculateCrc32 => {
            if b == 0 || b > fw.memory.ram_bytes() {
                return Err(EFI_INVALID_PARAMETER);
            }
            let mut buf = [0u8; PAGE];
            let mut crc = !0;
            for at in (0..b).step_by(PAGE) {
                let chunk = &mut buf[..(b - at).min(PAGE as u64) as usize];
                mem.read(offset(a, at)?, chunk)?;
                crc = crc32_update(crc, chunk);
            }
            mem.write(c, &(!crc).to_le_bytes())?;
        }

        // ---- events
        UefiServiceId::BsCreateEvent | UefiServiceId::BsCreateEventEx => {
            let mut out = fifth(mem)?;
            let mut group = None;
            if service == UefiServiceId::BsCreateEventEx {
                if out != 0 {
                    group = Some(mem.guid(out)?);
                }
                out = mem.u64(offset(rsp, 0x30)?)?;
            }
            let created = fw.events.create(NewEvent {
                event_type: a as u32,
                notify_tpl: b,
                notify_function: c,
                group,
            });
            let event = count_unsupported(fw, created)?;
            if let Err(fault) = mem.write(out, &event.to_le_bytes()) {
                fw.events.close(event)?;
                return Err(fault.into());
            }
        }
        UefiServiceId::BsSetTimer => {
            let set = fw.events.set_timer(a, b as u32, c, mem.machine.elapsed());
            count_unsupported(fw, set)?;
        }
        UefiServiceId::BsCloseEvent => fw.events.close(a)?,

        // ---- files
        UefiServiceId::SfsOpenVolume => {
            let root = fw.open_volume()?;
            mem.write(b, &root.to_le_bytes())?;
        }
        UefiServiceId::FileOpen => {
            let path = String::from_utf16(&mem.utf16(c)?).map_err(|_| EFI_NOT_FOUND)?;
            let handle = fw.file_open(a, &path, d)?;
            write_file_protocol(&mut mem.machine.bus, handle).map_err(|_| EFI_OUT_OF_RESOURCES)?;
            if let Err(fault) = mem.write(b, &handle.to_le_bytes()) {
                fw.file_close(handle)?;
                return Err(fault.into());
            }
        }
        UefiServiceId::FileClose => fw.file_close(a)?,
        UefiServiceId::FileRead => {
            let wanted = mem.u64(b)?;
            let read =
                fw.file_read(a, wanted, |at, bytes| Ok(mem.write(offset(c, at)?, bytes)?))?;
            mem.write(b, &read.to_le_bytes())?;
        }
        UefiServiceId::FileGetPosition => {
            let position = fw.file_position(a)?;
            mem.write(b, &position.to_le_bytes())?;
        }
        UefiServiceId::FileSetPosition => fw.set_file_position(a, b)?,

        // ---- block I/O: (This, MediaId, LBA, BufferSize, Buffer)
        UefiServiceId::BlockIoReadBlocks => {
            let buffer = fifth(mem)?;
            fw.block_read(b as u32, c, d, |at, bytes| {
                Ok(mem.write(offset(buffer, at)?, bytes)?)
            })?;
        }
        UefiServiceId::BlockIoWriteBlocks => {
            let buffer = fifth(mem)?;
            fw.block_write(b as u32, c, d, |at, bytes| {
                Ok(mem.read(offset(buffer, at)?, bytes)?)
            })?;
        }
        UefiServiceId::BlockIoFlushBlocks => fw.block_flush()?,

        // ---- graphics output: mode 0 is the only one
        UefiServiceId::GopQueryMode => {
            let info = fw.graphics.ok_or(EFI_UNSUPPORTED)?.info();
            if b as u32 != 0 {
                return Err(EFI_INVALID_PARAMETER);
            }
            // The caller frees the buffer.
            let buffer = fw.allocate_pool(memory_type::BOOT_SERVICES_DATA, info.len() as u64)?;
            let reported = mem
                .write(c, &(info.len() as u64).to_le_bytes())
                .and_then(|()| mem.write(d, &buffer.to_le_bytes()));
            if let Err(fault) = reported {
                fw.free_pool(buffer)?;
                return Err(fault.into());
            }
            let loaded = mem.machine.bus.load_phys_bytes(buffer, &info);
            loaded.map_err(|_| EFI_DEVICE_ERROR)?;
        }
        UefiServiceId::GopSetMode => {
            let mode = fw.graphics.ok_or(EFI_UNSUPPORTED)?;
            if b as u32 != 0 {
                return Err(EFI_UNSUPPORTED);
            }
            // It also clears the screen to black.
            zero(
                &mut mem.machine.bus,
                mode.frame_buffer_base,
                mode.frame_buffer_size,
            )
            .map_err(|_| EFI_DEVICE_ERROR)?;
        }

        // ---- runtime services
        UefiServiceId::RsGetTime => {
            // EFI_TIME: the fixed date the RTC starts from, in no time zone.
            let mut time = [0u8; 16];
            time[0..2].copy_from_slice(&2026u16.to_le_bytes());
            time[2] = 12;
            time[3] = 30;
            time[12..14].copy_from_slice(&0x07FFu16.to_le_bytes());
            mem.write(a, &time)?;
            // EFI_TIME_CAPABILITIES: one tick a second.
            let mut capabilities = [0u8; 12];
            capabilities[0..4].copy_from_slice(&1u32.to_le_bytes());
            mem.write_optional(b, &capabilities)?;
        }
        UefiServiceId::RsGetVariable => {
            let name = mem.utf16(a)?;
            let vendor = mem.guid(b)?;
            let data = fifth(mem)?;
            let capacity = mem.u64(d)?;
            let (attributes, value) = fw.get_variable(vendor, &name)?;
            mem.write(d, &(value.len() as u64).to_le_bytes())?;
            mem.write_optional(c, &attributes.to_le_bytes())?;
            if capacity < value.len() as u64 {
                return Err(EFI_BUFFER_TOO_SMALL);
            }
            mem.write(data, value)?;
        }
        UefiServiceId::RsGetNextVariableName => {
            let capacity = mem.u64(a)?;
            let name = mem.utf16(b)?;
            let vendor = mem.guid(c)?;
            let (name, vendor) = fw.next_variable(vendor, &name)?;
            let name: Vec<u8> = name
                .iter()
                .chain(&[0])
                .flat_map(|unit| unit.to_le_bytes())
                .collect();
            mem.write(a, &(name.len() as u64).to_le_bytes())?;
            if capacity < name.len() as u64 {
                return Err(EFI_BUFFER_TOO_SMALL);
            }
            mem.write(b, &name)?;
            mem.write(c, &vendor)?;
        }
        UefiServiceId::RsSetVariable => {
            let name = mem.utf16(a)?;
            let vendor = mem.guid(b)?;
            if d > MAX_VARIABLE_SIZE as u64 {
                return Err(EFI_INVALID_PARAMETER);
            }
            let mut value = vec![0u8; d as usize];
            let data = fifth(mem)?;
            mem.read(data, &mut value)?;
            fw.set_variable(vendor, &name, c as u32, &value)?;
        }
        UefiServiceId::RsQueryVariableInfo => {
            fw.check_variable_attributes(a as u32)?;
            let remaining = MAX_VARIABLE_STORAGE - fw.variable_storage();
            for (pointer, value) in [
                (b, MAX_VARIABLE_STORAGE),
                (c, remaining),
                (d, MAX_VARIABLE_SIZE),
            ] {
                mem.write(pointer, &(value as u64).to_le_bytes())?;
            }
        }
        UefiServiceId::RsConvertPointer => {
            /// `EFI_OPTIONAL_PTR`: a NULL pointer stays NULL.
            const OPTIONAL: u64 = 1;
            let map = fw.virtual_map.as_ref().ok_or(EFI_UNSUPPORTED)?;
            match mem.u64(b)? {
                0 if a & OPTIONAL != 0 => {}
                0 => return Err(EFI_INVALID_PARAMETER),
                pointer => {
                    let address = map.convert(pointer).ok_or(EFI_NOT_FOUND)?;
                    mem.write(b, &address.to_le_bytes())?;
                }
            }
        }
        UefiServiceId::RsGetNextHighMonotonicCount => {
            mem.write(a, &[0; 4])?;
            mem.write(a, &fw.next_high_monotonic_count().to_le_bytes())?;
        }
        // The runner stops on it, so this never returns to the guest.
        UefiServiceId::RsResetSystem => fw.reset_request = Some(a as u32),

        UefiServiceId::BsRaiseTpl
        | UefiServiceId::BsRestoreTpl
        | UefiServiceId::BsCopyMem
        | UefiServiceId::BsSetMem
        | UefiServiceId::BsSignalEvent
        | UefiServiceId::BsCheckEvent
        | UefiServiceId::BsWaitForEvent
        | UefiServiceId::BsExitBootServices
        | UefiServiceId::RsSetVirtualAddressMap => {
            unreachable!("handled by dispatch_uefi_call")
        }
    }
    Ok(())
}

/// Count a refusal of what the firmware does not implement.
fn count_unsupported<T>(fw: &mut UefiFirmware, result: Result<T, u64>) -> Result<T, u64> {
    if matches!(result, Err(EFI_UNSUPPORTED)) {
        fw.unsupported_calls = fw.unsupported_calls.saturating_add(1);
    }
    result
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::core::Emulator;
    use crate::system::boot::esp::Fat32Volume;
    use crate::system::boot::pe_image::load_pe32_plus_image;
    use crate::system::boot::test_images::{
        ESP_LBA, build_disk, emulator, llvm_tool, run_tool, small_pe, utf16z,
    };
    use crate::system::boot::uefi_events::{
        EFI_EVENT_GROUP_EXIT_BOOT_SERVICES, EVT_NOTIFY_SIGNAL, EVT_NOTIFY_WAIT,
        EVT_SIGNAL_EXIT_BOOT_SERVICES, EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE, EVT_TIMER, KEY_EVENT,
    };
    use crate::system::boot::uefi_services::{
        EFI_BAD_BUFFER_SIZE, EFI_BLOCK_IO_GUID, EFI_DEVICE_ERROR, EFI_GOP_GUID,
        EFI_LOADED_IMAGE_GUID, EFI_MEDIA_CHANGED, EFI_NO_MAPPING, EFI_SIMPLE_FILE_SYSTEM_GUID,
        EFI_WRITE_PROTECTED,
    };
    use crate::system::boot::uefi_tables::{
        BOOT_SERVICES_RESERVED, BOOT_SERVICES_SIZE, GopMode, RUNTIME_SERVICES_SIZE,
        SYSTEM_TABLE_SIZE, UefiInstalledEnv, install_block_io_protocol,
        install_loaded_image_protocol, install_simple_fs_protocol, install_uefi_dispatch_env,
    };
    use crate::system::devices::MemoryDisk;
    use crate::system::runner::{SystemRunStats, SystemRunner};
    use crate::system::x86::{X86SystemState, cr0};
    use UefiServiceId as S;

    const RAM: u64 = 0x40_0000;
    const HEAP: u64 = 0x20_0000;
    const RSP: u64 = 0x18_0000;
    /// Scratch memory of the calling program.
    const DATA: u64 = 0x12_0000;
    const RUNTIME_VARIABLE: u64 = 7;
    /// Where test programs are.
    const CODE: u64 = 0x10_0000;

    /// A machine with 4 MiB of RAM, 1 MiB of heap and paging off.
    struct Guest {
        machine: PcMachine,
        fw: UefiFirmware,
        env: UefiInstalledEnv,
    }

    impl Guest {
        fn new() -> Self {
            let mut machine = PcMachine::new(RAM).unwrap();
            machine.cpu.cr0 &= !cr0::PG;
            let rsdp = machine.acpi_layout.unwrap().rsdp;
            let gop = GopMode::default_1024x768(0xE000_0000);
            let (env, fw) =
                install_uefi_dispatch_env(&mut machine.bus, 0xE1000, rsdp, HEAP, 0x10_0000, gop)
                    .unwrap();
            Self { machine, fw, env }
        }

        /// With the protocols of `disk` where `prepare_uefi_disk_boot` puts them.
        fn with_disk(disk: Vec<u8>) -> Self {
            let mut guest = Self::new();
            let disk = MemoryDisk::from_bytes(disk);
            let vol = Fat32Volume::mount(&disk, ESP_LBA as u64).unwrap();
            let (fw, bus) = (&mut guest.fw, &mut guest.machine.bus);
            install_simple_fs_protocol(fw, bus, 0xE2100, 0xE2140, Box::new(disk), vol).unwrap();
            install_block_io_protocol(fw, bus, 0xE2200, 0xE2240).unwrap();
            guest
        }

        fn try_call(&mut self, service: S, args: &[u64]) -> Result<u64, UefiCallError> {
            let mut registers = [0; 4];
            for (i, &arg) in args.iter().enumerate() {
                match registers.get_mut(i) {
                    Some(register) => *register = arg,
                    None => self.machine.bus.write_phys_u64(RSP + 8 + i as u64 * 8, arg),
                }
            }
            dispatch_uefi_call(&mut self.fw, &mut self.machine, service, registers, RSP)
        }

        fn call(&mut self, service: S, args: &[u64]) -> u64 {
            self.try_call(service, args).unwrap()
        }

        /// Call the function pointer at `slot`, as a program does.
        fn call_slot(&mut self, slot: u64, args: &[u64]) -> u64 {
            let target = self.u64(slot);
            let service = S::called_at(&mut self.machine, target).unwrap();
            self.call(service, args)
        }

        fn u64(&mut self, addr: u64) -> u64 {
            self.machine.bus.read_phys_u64(addr)
        }

        fn put(&mut self, addr: u64, bytes: &[u8]) {
            self.machine.bus.load_phys_bytes(addr, bytes).unwrap();
        }

        fn bytes(&mut self, addr: u64, len: usize) -> Vec<u8> {
            let mut buf = vec![0; len];
            self.machine.bus.read_phys_bytes(addr, &mut buf).unwrap();
            buf
        }

        /// `(type, start, pages, attributes)` of every memory descriptor.
        fn memory_map(&mut self) -> Vec<(u32, u64, u64, u64)> {
            const MAP: u64 = 0x14_0000;
            self.put(DATA + 0xF00, &0x1_0000u64.to_le_bytes());
            let args = [DATA + 0xF00, MAP, DATA + 0xF10, DATA + 0xF18, DATA + 0xF20];
            assert_eq!(self.call(S::BsGetMemoryMap, &args), EFI_SUCCESS);
            assert_eq!(self.u64(DATA + 0xF10), self.fw.map_key());
            assert_eq!(self.u64(DATA + 0xF18), 48);
            assert_eq!(self.u64(DATA + 0xF20) as u32, EFI_MEMORY_DESCRIPTOR_VERSION);
            (0..self.u64(DATA + 0xF00) / 48)
                .map(|i| {
                    let at = MAP + i * 48;
                    (
                        self.u64(at) as u32,
                        self.u64(at + 8),
                        self.u64(at + 24),
                        self.u64(at + 32),
                    )
                })
                .collect()
        }

        fn exit_boot_services(&mut self) {
            let key = self.fw.map_key();
            assert_eq!(
                self.call(S::BsExitBootServices, &[EFI_HANDLE, key]),
                EFI_SUCCESS
            );
        }

        fn open(&mut self, path: &str, mode: u64) -> u64 {
            self.put(DATA + 0x800, &utf16z(path));
            self.call(S::FileOpen, &[0xE2140, DATA, DATA + 0x800, mode, 0])
        }
    }

    // ---- tables --------------------------------------------------------

    #[test]
    fn tables_have_valid_headers_and_no_null_function() {
        let mut guest = Guest::with_disk(build_disk(&small_pe(), 1));
        let env = guest.env;
        assert_eq!(efi_crc32(b"123456789"), 0xCBF4_3926);
        for (table, len) in [
            (env.system_table, SYSTEM_TABLE_SIZE),
            (env.boot_services, BOOT_SERVICES_SIZE),
            (env.runtime_services, RUNTIME_SERVICES_SIZE),
        ] {
            let mut raw = guest.bytes(table, len);
            assert_eq!(raw[12..16], (len as u32).to_le_bytes());
            let stored = u32::from_le_bytes(raw[16..20].try_into().unwrap());
            raw[16..20].fill(0);
            assert_eq!(stored, efi_crc32(&raw));
        }
        assert_eq!(guest.u64(env.system_table + 0x50), env.con_out); // StdErr

        let con_in = guest.u64(env.system_table + 0x30);
        let boot = |slots: std::ops::Range<u64>| slots.map(|slot| env.boot_services + slot * 8);
        let reserved = BOOT_SERVICES_RESERVED as u64 / 8;
        let slots = boot(3..reserved)
            .chain(boot(reserved + 1..47))
            .chain((3..17).map(|slot| env.runtime_services + slot * 8))
            .chain((0..9).map(|slot| env.con_out + slot * 8))
            .chain((0..2).map(|slot| con_in + slot * 8))
            .chain((0..3).map(|slot| env.gop_protocol + slot * 8))
            .chain((1..11).map(|slot| 0xE2140 + slot * 8)) // file protocol
            .chain((2..6).map(|slot| 0xE2200 + slot * 8)); // Block I/O
        let mut unsupported = 0;
        for slot in slots {
            let target = guest.u64(slot);
            let service = S::called_at(&mut guest.machine, target)
                .unwrap_or_else(|| panic!("slot 0x{slot:X} holds 0x{target:X}"));
            if service == S::Unsupported {
                unsupported += 1;
                assert_eq!(guest.call(service, &[]), EFI_UNSUPPORTED);
            }
        }
        assert_eq!(guest.fw.unsupported_calls, unsupported);
        assert!(unsupported > 30);
        for (i, service) in S::ALL.into_iter().enumerate() {
            assert_eq!(service as usize, i);
        }
    }

    #[test]
    fn unimplemented_services_say_so() {
        let mut guest = Guest::new();
        let (boot, runtime) = (guest.env.boot_services, guest.env.runtime_services);
        // InstallProtocolInterface, LoadImage, StartImage, ConnectController,
        // SetTime, UpdateCapsule.
        let slots = [
            boot + 0x80,
            boot + 0xC8,
            boot + 0xD0,
            boot + 0x108,
            runtime + 0x20,
            runtime + 0x70,
        ];
        for slot in slots {
            assert_eq!(guest.call_slot(slot, &[]), EFI_UNSUPPORTED);
        }
        guest.exit_boot_services();
        for slot in &slots[4..] {
            assert_eq!(guest.call_slot(*slot, &[]), EFI_UNSUPPORTED);
        }
        assert_eq!(guest.call(S::BsSetWatchdogTimer, &[]), EFI_UNSUPPORTED);
        assert_eq!(guest.fw.unsupported_calls, 8);
    }

    #[test]
    fn gop_framebuffer_is_memory() {
        let mut guest = Guest::new();
        let gop = guest.env.gop_protocol;
        let mode = guest.u64(gop + 24);
        assert_eq!(guest.u64(mode + 24), 0xE000_0000);
        assert_eq!(guest.u64(mode + 32), 1024 * 768 * 4);
        guest.put(DATA, &[0x5A; 64]);
        let last_row = 0xE000_0000 + 1024 * 767 * 4;
        assert_eq!(guest.call(S::BsCopyMem, &[last_row, DATA, 64]), EFI_SUCCESS);
        assert_eq!(guest.bytes(last_row, 64), [0x5A; 64]);
    }

    #[test]
    fn gop_answers_for_its_one_mode() {
        let mut guest = Guest::new();
        let gop = guest.env.gop_protocol;
        let (query, set, blt) = (gop, gop + 0x08, gop + 0x10);
        let (size, info) = (DATA, DATA + 8);
        assert_eq!(guest.call_slot(query, &[gop, 0, size, info]), EFI_SUCCESS);
        // What the protocol's own `Mode->Info` says, in a buffer of the caller.
        let mode = guest.u64(gop + 0x18);
        let (current, buffer) = (guest.u64(mode + 8), guest.u64(info));
        assert_eq!(guest.u64(size), 36);
        assert_ne!(buffer, current);
        assert_eq!(guest.bytes(buffer, 36), guest.bytes(current, 36));
        assert_eq!(guest.u64(buffer + 4), 768 << 32 | 1024);
        assert_eq!(guest.call(S::BsFreePool, &[buffer]), EFI_SUCCESS);

        assert_eq!(
            guest.call_slot(query, &[gop, 1, size, info]),
            EFI_INVALID_PARAMETER
        );
        let map = guest.memory_map();
        for pointers in [[0, info], [size, 0]] {
            let args = [gop, 0, pointers[0], pointers[1]];
            assert_eq!(guest.call_slot(query, &args), EFI_INVALID_PARAMETER);
        }
        assert_eq!(guest.memory_map(), map, "the buffer has to be given back");

        // SetMode clears the screen.
        let (first, last) = (0xE000_0000, 0xE000_0000 + 1024 * 768 * 4 - 8);
        for pixel in [first, last] {
            guest.put(pixel, &[0x55; 8]);
        }
        assert_eq!(guest.call_slot(set, &[gop, 1]), EFI_UNSUPPORTED);
        assert_ne!(guest.u64(first), 0);
        assert_eq!(guest.call_slot(set, &[gop, 0]), EFI_SUCCESS);
        assert_eq!((guest.u64(first), guest.u64(last)), (0, 0));
        assert_eq!(guest.call_slot(blt, &[gop, 0, 0, 0]), EFI_UNSUPPORTED);
    }

    #[test]
    fn trap_page_is_recognised_by_physical_address_in_kernel_mode() {
        let mut guest = Guest::new();
        let slot = S::BsStall.trap_addr();
        let at = |guest: &mut Guest, rip| S::called_at(&mut guest.machine, rip);
        assert_eq!(at(&mut guest, slot), Some(S::BsStall));
        assert_eq!(at(&mut guest, slot + 1), None);
        assert_eq!(at(&mut guest, slot - EFI_PAGE_SIZE), None);

        // Map the slot's linear page elsewhere, and the trap page high.
        const HIGH: u64 = 0xFFFF_8000_0000_0000;
        let (pml4, pdpt, pd, pt) = (0x7_0000, 0x7_1000, 0x7_2000, 0x7_3000);
        for (at, entry) in [
            (pml4, pdpt | 7),
            (pml4 + 256 * 8, pdpt | 7),
            (pdpt, pd | 7),
            (pd, pt | 7),
            (pt + 0xF8 * 8, 0x5_0000 | 7),
            (pt + 0x10 * 8, UEFI_TRAP_BASE | 7),
        ] {
            guest.put(at, &entry.to_le_bytes());
        }
        guest.machine.cpu = X86SystemState::long_mode_flat(pml4);
        let high = HIGH + 0x1_0000 + slot % EFI_PAGE_SIZE;
        assert_eq!(at(&mut guest, slot), None);
        assert_eq!(at(&mut guest, high), Some(S::BsStall));
        guest.machine.cpu.cs = crate::system::x86::SegmentCache::flat_64_code(0x33, 3);
        assert_eq!(at(&mut guest, high), None);
    }

    // ---- memory --------------------------------------------------------

    #[test]
    fn allocate_address_refuses_memory_in_use() {
        let mut guest = Guest::new();
        let at = |guest: &mut Guest, addr: u64, pages| {
            guest.put(DATA, &addr.to_le_bytes());
            guest.call(S::BsAllocatePages, &[2, 2, pages, DATA])
        };
        assert_eq!(
            guest.call(S::BsAllocatePages, &[0, 2, 4, DATA]),
            EFI_SUCCESS
        );
        assert_eq!(guest.u64(DATA), HEAP);
        // Inside that allocation, across its end, over the live system table,
        // over this program.
        for (addr, pages) in [
            (HEAP + 0x1000, 1),
            (HEAP + 0x3000, 2),
            (0xE1000, 1),
            (0x10_0000, 1),
        ] {
            assert_eq!(at(&mut guest, addr, pages), EFI_NOT_FOUND, "0x{addr:X}");
        }
        assert_eq!(at(&mut guest, HEAP + 0x4000, 1), EFI_SUCCESS);
        let map = guest.memory_map();
        assert!(map.windows(2).all(|d| d[0].1 + d[0].2 * 4096 <= d[1].1));

        // Free it all and take it again.
        assert_eq!(guest.call(S::BsFreePages, &[HEAP, 5]), EFI_SUCCESS);
        assert_eq!(guest.call(S::BsFreePages, &[HEAP, 5]), EFI_NOT_FOUND);
        assert_eq!(at(&mut guest, HEAP + 0x1000, 3), EFI_SUCCESS);
    }

    #[test]
    fn freed_pool_memory_is_used_again() {
        let mut guest = Guest::new();
        // Twenty times the heap.
        for _ in 0..5000 {
            assert_eq!(guest.call(S::BsAllocatePool, &[2, 64, DATA]), EFI_SUCCESS);
            let pool = guest.u64(DATA);
            assert_eq!(guest.call(S::BsFreePool, &[pool]), EFI_SUCCESS);
        }
    }

    #[test]
    fn memory_map_describes_all_ram_of_the_machine() {
        const RAM: u64 = 256 << 20;
        let (mut machine, _ids, env, fw) = PcMachine::standard_modern(RAM, 64).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        let mut guest = Guest { machine, fw, env };
        let map = guest.memory_map();
        let mut covered: Vec<(u64, u64)> = Vec::new();
        for (_, start, pages, _) in &map {
            let end = start + pages * 4096;
            match covered.last_mut() {
                Some(last) if last.1 == *start => last.1 = end,
                _ => covered.push((*start, end)),
            }
        }
        // All of it once, but the framebuffer: that is the display's.
        let ram = guest.machine.bus.ram_ranges();
        let ram: Vec<_> = ram.filter(|range| range.0 != 0xE000_0000).collect();
        assert_eq!(covered, ram);
        // The heap of a machine of 32 MiB or more starts at 16 MiB.
        assert_eq!(map.last().map(|d| (d.0, d.1)), Some((7, 16 << 20)));
        for (page, mem_type) in [
            (0xE0000, memory_type::ACPI_RECLAIM),
            (env.system_table, memory_type::RUNTIME_SERVICES_DATA),
            (UEFI_TRAP_BASE, memory_type::RUNTIME_SERVICES_CODE),
        ] {
            let found = map.iter().find(|d| d.1 <= page && page < d.1 + d.2 * 4096);
            assert_eq!(found.unwrap().0, mem_type, "0x{page:X}");
        }
        // The heap reaches the end of RAM.
        assert_eq!(
            guest.call(S::BsAllocatePages, &[0, 2, (200 << 20) / 4096, DATA]),
            EFI_SUCCESS
        );
    }

    #[test]
    fn memory_types_and_the_runtime_attribute_are_reported() {
        let mut guest = Guest::new();
        // EfiRuntimeServicesData, EfiACPIMemoryNVS, an OS-defined type; the
        // register holds garbage above the 32-bit type.
        for mem_type in [6u32, 10, 0x8000_0001] {
            let register = 0xDEAD_0000_0000_0000 | u64::from(mem_type);
            for service in [S::BsAllocatePool, S::BsAllocatePages] {
                let args = match service {
                    S::BsAllocatePool => [register, 64, DATA, 0],
                    _ => [0, register, 1, DATA],
                };
                assert_eq!(guest.call(service, &args), EFI_SUCCESS);
                let addr = guest.u64(DATA);
                let map = guest.memory_map();
                let found = map
                    .iter()
                    .find(|d| d.1 <= addr && addr < d.1 + d.2 * 4096)
                    .unwrap();
                assert_eq!(found.0, mem_type);
                assert_eq!(found.3 >> 63 == 1, mem_type == 6);
            }
        }
        // EfiConventionalMemory and the undefined type 15.
        for mem_type in [7, 15] {
            let args = [0, mem_type, 1, DATA];
            assert_eq!(guest.call(S::BsAllocatePages, &args), EFI_INVALID_PARAMETER);
        }
    }

    #[test]
    fn memory_map_reports_the_size_it_needs() {
        let mut guest = Guest::new();
        guest.put(DATA, &8u64.to_le_bytes());
        let args = [DATA, 0, DATA + 8, DATA + 16, 0];
        assert_eq!(guest.call(S::BsGetMemoryMap, &args), EFI_BUFFER_TOO_SMALL);
        assert_eq!(guest.u64(DATA + 16), 48);
        let needed = guest.u64(DATA);
        assert_eq!(needed, guest.memory_map().len() as u64 * 48);
        guest.put(DATA, &needed.to_le_bytes());
        assert_eq!(guest.call(S::BsGetMemoryMap, &args), EFI_INVALID_PARAMETER);
    }

    #[test]
    fn copy_mem_moves_overlapping_ranges_and_reports_bad_ones() {
        let mut guest = Guest::new();
        let pattern: Vec<u8> = (0..10_000u32).map(|i| (i * 7 >> 3) as u8).collect();
        for (dst, src) in [(DATA + 3, DATA), (DATA, DATA + 3), (DATA + 5000, DATA)] {
            guest.put(src, &pattern);
            assert_eq!(guest.call(S::BsCopyMem, &[dst, src, 10_000]), EFI_SUCCESS);
            assert!(guest.bytes(dst, 10_000) == pattern);
        }
        assert_eq!(guest.call(S::BsSetMem, &[DATA, 5000, 0x1AB]), EFI_SUCCESS);
        assert!(guest.bytes(DATA, 5000) == [0xAB; 5000]);
        guest.put(DATA, b"123456789");
        assert_eq!(
            guest.call(S::BsCalculateCrc32, &[DATA, 9, DATA + 16]),
            EFI_SUCCESS
        );
        assert_eq!(guest.u64(DATA + 16) as u32, 0xCBF4_3926);

        // There is no status to refuse with, so the run has to stop.
        assert!(matches!(
            guest.try_call(S::BsCopyMem, &[DATA, RAM - 4, 8]),
            Err(UefiCallError::Memory { .. })
        ));
        assert!(matches!(
            guest.try_call(S::BsSetMem, &[DATA, u64::MAX, 0]),
            Err(UefiCallError::TooLong { .. })
        ));
    }

    // ---- console, protocols, time --------------------------------------

    #[test]
    fn console_input_and_output() {
        let mut guest = Guest::new();
        let con_out = guest.env.con_out;
        guest.put(DATA, &utf16z("Windows Boot\n"));
        assert_eq!(guest.call_slot(con_out + 8, &[con_out, DATA]), EFI_SUCCESS);
        assert_eq!(guest.fw.console_output(), "Windows Boot\n");
        // A string without an end is refused, not cut.
        guest.put(DATA, &[b'x'; 0x8000]);
        assert_eq!(
            guest.call(S::ConOutOutputString, &[con_out, DATA]),
            EFI_INVALID_PARAMETER
        );
        assert_eq!(guest.fw.console_output(), "Windows Boot\n");

        let read = [0, DATA];
        assert_eq!(guest.call(S::ConInReadKeyStroke, &read), EFI_NOT_READY);
        guest.fw.push_key(0x17, u16::from(b'\r'));
        assert_eq!(guest.call(S::ConInReadKeyStroke, &read), EFI_SUCCESS);
        assert_eq!(guest.bytes(DATA, 4), [0x17, 0, b'\r', 0]);
        guest.fw.push_key(1, 0);
        assert_eq!(guest.call(S::ConInReset, &[]), EFI_SUCCESS);
        assert_eq!(guest.call(S::ConInReadKeyStroke, &read), EFI_NOT_READY);
    }

    #[test]
    fn protocols_are_found_on_the_one_handle() {
        let mut guest = Guest::new();
        let system_table = guest.env.system_table;
        install_loaded_image_protocol(
            &mut guest.fw,
            &mut guest.machine.bus,
            0xE2000,
            system_table,
            0x10_0000,
            0x5000,
        )
        .unwrap();
        assert_eq!(guest.u64(0xE2000 + 0x18), EFI_HANDLE);
        assert_eq!(guest.u64(0xE2000 + 0x40), 0x10_0000);
        assert_eq!(guest.u64(0xE2000 + 0x48), 0x5000);
        let (known, unknown, out) = (DATA, DATA + 16, DATA + 32);
        guest.put(known, &EFI_LOADED_IMAGE_GUID);
        guest.put(unknown, &[0x55; 16]);

        for (service, args, status) in [
            (S::BsHandleProtocol, [1, known, out, 0], EFI_SUCCESS),
            (S::BsHandleProtocol, [1, unknown, out, 0], EFI_UNSUPPORTED),
            (
                S::BsHandleProtocol,
                [2, known, out, 0],
                EFI_INVALID_PARAMETER,
            ),
            (S::BsHandleProtocol, [1, known, 0, 0], EFI_INVALID_PARAMETER),
            (S::BsOpenProtocol, [1, known, out, 1], EFI_SUCCESS),
            (S::BsOpenProtocol, [1, unknown, out, 1], EFI_UNSUPPORTED),
            (S::BsCloseProtocol, [1, known, 1, 0], EFI_SUCCESS),
            (S::BsLocateProtocol, [known, 0, out, 0], EFI_SUCCESS),
            (S::BsLocateProtocol, [unknown, 0, out, 0], EFI_NOT_FOUND),
        ] {
            guest.put(out, &[0; 8]);
            assert_eq!(guest.call(service, &args), status, "{service:?} {args:X?}");
            if status == EFI_SUCCESS && service != S::BsCloseProtocol {
                assert_eq!(guest.u64(out), 0xE2000);
            }
        }

        let (size, list) = (DATA + 64, DATA + 72);
        for (search, guid, status) in [
            (0, 0, EFI_SUCCESS),
            (2, known, EFI_SUCCESS),
            (2, unknown, EFI_NOT_FOUND),
            (1, known, EFI_INVALID_PARAMETER),
        ] {
            guest.put(size, &64u64.to_le_bytes());
            let args = [search, guid, 0, size, list];
            assert_eq!(guest.call(S::BsLocateHandle, &args), status);
            assert_eq!(guest.call(S::BsLocateHandleBuffer, &args), status);
            if status == EFI_SUCCESS {
                assert_eq!(guest.u64(size), 1);
                let handles = guest.u64(list);
                assert_eq!(guest.u64(handles), EFI_HANDLE);
                assert_eq!(guest.call(S::BsFreePool, &[handles]), EFI_SUCCESS);
            }
        }
    }

    #[test]
    fn stall_advances_the_clocks() {
        let mut guest = Guest::new();
        const HPET: u64 = 0xFED0_0000;
        guest.machine.bus.write_phys_u64(HPET + 0x10, 1); // main counter on
        let before = guest.u64(HPET + 0xF0);
        assert_eq!(guest.call(S::BsStall, &[1000]), EFI_SUCCESS);
        let period_fs = guest.u64(HPET) >> 32;
        let elapsed_us = (guest.u64(HPET + 0xF0) - before) * period_fs / 1_000_000_000;
        assert!((1000..2000).contains(&elapsed_us), "{elapsed_us} us");
        assert_eq!(guest.call(S::BsStall, &[u64::MAX]), EFI_SUCCESS);
    }

    #[test]
    fn tpl_watchdog_time_and_reset() {
        let mut guest = Guest::new();
        assert_eq!(guest.call(S::BsRaiseTpl, &[16]), 4);
        assert_eq!(guest.call(S::BsRaiseTpl, &[31]), 16);
        guest.call(S::BsRestoreTpl, &[4]);
        assert_eq!(guest.call(S::BsRaiseTpl, &[16]), 4);
        assert_eq!(guest.call(S::BsSetWatchdogTimer, &[0]), EFI_SUCCESS);
        assert_eq!(guest.call(S::BsSetWatchdogTimer, &[5]), EFI_UNSUPPORTED);
        assert_eq!(guest.call(S::RsGetTime, &[DATA, DATA + 16]), EFI_SUCCESS);
        assert_eq!(guest.bytes(DATA, 4), [0xEA, 0x07, 12, 30]);
        assert_eq!(guest.u64(DATA + 16), 1);
        guest.call(S::RsResetSystem, &[2]);
        assert_eq!(guest.fw.reset_request, Some(2));
    }

    // ---- events --------------------------------------------------------

    impl Guest {
        /// `CreateEvent`, or `CreateEventEx` with a group.
        fn create_event(
            &mut self,
            event_type: u32,
            function: u64,
            group: Option<[u8; 16]>,
        ) -> Result<u64, u64> {
            const TPL_CALLBACK: u64 = 8;
            let out = DATA + 0xE00;
            let mut args = vec![u64::from(event_type), TPL_CALLBACK, function, 0];
            let service = match group {
                None => S::BsCreateEvent,
                Some(group) => {
                    self.put(DATA + 0xE10, &group);
                    args.push(DATA + 0xE10);
                    S::BsCreateEventEx
                }
            };
            args.push(out);
            match self.call(service, &args) {
                EFI_SUCCESS => Ok(self.u64(out)),
                status => Err(status),
            }
        }

        /// `WaitForEvent`: the index of the event.
        fn wait(&mut self, events: &[u64]) -> Result<u64, UefiCallError> {
            let (list, index) = (DATA + 0xE20, DATA + 0xE18);
            for (at, event) in (list..).step_by(8).zip(events) {
                self.put(at, &event.to_le_bytes());
            }
            let status = self.try_call(S::BsWaitForEvent, &[events.len() as u64, list, index])?;
            assert_eq!(status, EFI_SUCCESS);
            Ok(self.u64(index))
        }
    }

    #[test]
    fn uefi_event_lifecycle_create_timer_signal_check_wait_close() {
        let (cancel, periodic, relative) = (0, 1, 2);
        let mut guest = Guest::new();
        let check = |guest: &mut Guest, event| guest.call(S::BsCheckEvent, &[event]);
        let plain = guest.create_event(0, 0, None).unwrap();
        assert_eq!(check(&mut guest, plain), EFI_NOT_READY);
        assert_eq!(
            guest.call(S::BsSetTimer, &[plain, relative, 0]),
            EFI_INVALID_PARAMETER
        );

        // A signal is seen once.
        assert_eq!(guest.call(S::BsSignalEvent, &[plain]), EFI_SUCCESS);
        assert_eq!(check(&mut guest, plain), EFI_SUCCESS);
        assert_eq!(check(&mut guest, plain), EFI_NOT_READY);

        let timer = guest.create_event(EVT_TIMER, 0, None).unwrap();
        let set = |guest: &mut Guest, kind, time| {
            assert_eq!(guest.call(S::BsSetTimer, &[timer, kind, time]), EFI_SUCCESS);
        };
        set(&mut guest, relative, 0);
        assert_eq!(check(&mut guest, timer), EFI_SUCCESS);
        assert_eq!(check(&mut guest, timer), EFI_NOT_READY);

        // Every tick of the firmware, 10 ms.
        set(&mut guest, periodic, 0);
        for _ in 0..2 {
            assert_eq!(check(&mut guest, timer), EFI_NOT_READY);
            assert_eq!(guest.call(S::BsStall, &[10_000]), EFI_SUCCESS);
            assert_eq!(check(&mut guest, timer), EFI_SUCCESS);
        }
        set(&mut guest, cancel, 0);
        assert_eq!(guest.call(S::BsStall, &[20_000]), EFI_SUCCESS);
        assert_eq!(check(&mut guest, timer), EFI_NOT_READY);

        // Nothing is left that could signal either: real firmware would never
        // return.
        assert_eq!(
            guest.wait(&[plain, timer]),
            Err(UefiCallError::WaitsForever)
        );
        assert_eq!(guest.call(S::BsSignalEvent, &[timer]), EFI_SUCCESS);
        assert_eq!(guest.wait(&[plain, timer]), Ok(1));

        // A wait takes the time the timer has left, on every clock.
        const HPET: u64 = 0xFED0_0000;
        guest.machine.bus.write_phys_u64(HPET + 0x10, 1); // main counter on
        let before = guest.u64(HPET + 0xF0);
        set(&mut guest, relative, 10_000);
        assert_eq!(check(&mut guest, timer), EFI_NOT_READY);
        assert_eq!(guest.wait(&[plain, timer]), Ok(1));
        assert_eq!(check(&mut guest, timer), EFI_NOT_READY);
        let period_fs = guest.u64(HPET) >> 32;
        let elapsed_ns = (guest.u64(HPET + 0xF0) - before) * period_fs / 1_000_000;
        assert!(elapsed_ns.abs_diff(1_000_000) < 200, "{elapsed_ns} ns");

        // An event whose function runs when it is signaled cannot be polled;
        // WaitForEvent says which one it was.
        let notify = guest.create_event(EVT_NOTIFY_SIGNAL, CODE, None).unwrap();
        assert_eq!(check(&mut guest, notify), EFI_INVALID_PARAMETER);
        for (at, event) in [(0, plain), (8, notify)] {
            guest.put(DATA + at, &event.to_le_bytes());
        }
        assert_eq!(
            guest.call(S::BsWaitForEvent, &[2, DATA, DATA + 16]),
            EFI_INVALID_PARAMETER
        );
        assert_eq!(guest.u64(DATA + 16), 1);
        assert_eq!(
            guest.call(S::BsWaitForEvent, &[0, DATA, DATA + 16]),
            EFI_INVALID_PARAMETER
        );
        // Only at the level of applications.
        guest.call(S::BsRaiseTpl, &[8]);
        assert_eq!(
            guest.call(S::BsWaitForEvent, &[1, DATA, DATA + 16]),
            EFI_UNSUPPORTED
        );

        assert_eq!(guest.call(S::BsCloseEvent, &[plain]), EFI_SUCCESS);
        for service in [S::BsCloseEvent, S::BsCheckEvent, S::BsSignalEvent] {
            assert_eq!(guest.call(service, &[plain]), EFI_INVALID_PARAMETER);
        }
    }

    #[test]
    fn a_key_signals_wait_for_key() {
        let mut guest = Guest::new();
        let con_in = guest.u64(guest.env.system_table + 0x30);
        let key = guest.u64(con_in + 0x10);
        assert_eq!(guest.call(S::BsCheckEvent, &[key]), EFI_NOT_READY);
        // No key can arrive while the guest waits for one.
        assert_eq!(guest.wait(&[key]), Err(UefiCallError::WaitsForever));
        let timer = guest.create_event(EVT_TIMER, 0, None).unwrap();
        assert_eq!(guest.call(S::BsSetTimer, &[timer, 2, 5]), EFI_SUCCESS);
        assert_eq!(guest.wait(&[key, timer]), Ok(1));
        guest.fw.push_key(0, u16::from(b'x'));
        assert_eq!(guest.wait(&[timer, key]), Ok(1));
        assert_eq!(
            guest.call(S::ConInReadKeyStroke, &[con_in, DATA]),
            EFI_SUCCESS
        );
        assert_eq!(guest.call(S::BsCheckEvent, &[key]), EFI_NOT_READY);
    }

    /// The firmware never calls guest code, and a guest that relies on it must
    /// not go on as if the function had run.
    #[test]
    fn a_due_notification_function_stops_the_run() {
        let notify = |service| {
            Err(UefiCallError::Notify {
                service,
                function: CODE,
            })
        };
        let mut guest = Guest::new();
        let signal = guest.create_event(EVT_NOTIFY_SIGNAL, CODE, None).unwrap();
        let wait = guest.create_event(EVT_NOTIFY_WAIT, CODE, None).unwrap();
        for (service, event) in [(S::BsSignalEvent, signal), (S::BsCheckEvent, wait)] {
            assert_eq!(guest.try_call(service, &[event]), notify(service));
        }
        assert_eq!(guest.wait(&[wait]), notify(S::BsWaitForEvent));

        let timer = guest
            .create_event(EVT_TIMER | EVT_NOTIFY_SIGNAL, CODE, None)
            .unwrap();
        let unsupported = guest.fw.unsupported_calls;
        assert_eq!(guest.call(S::BsSetTimer, &[timer, 2, 5]), EFI_UNSUPPORTED);
        assert_eq!(guest.fw.unsupported_calls, unsupported + 1);

        guest
            .create_event(EVT_SIGNAL_EXIT_BOOT_SERVICES, CODE, None)
            .unwrap();
        let stale = guest.fw.map_key().wrapping_add(1);
        assert_eq!(
            guest.call(S::BsExitBootServices, &[EFI_HANDLE, stale]),
            EFI_INVALID_PARAMETER
        );
        let key = guest.fw.map_key();
        assert_eq!(
            guest.try_call(S::BsExitBootServices, &[EFI_HANDLE, key]),
            notify(S::BsExitBootServices)
        );

        let mut guest = Guest::new();
        guest
            .create_event(EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE, CODE, None)
            .unwrap();
        guest.exit_boot_services();
        let args = guest.virtual_map(|address| address);
        assert_eq!(
            guest.try_call(S::RsSetVirtualAddressMap, &args),
            notify(S::RsSetVirtualAddressMap)
        );
    }

    #[test]
    fn uefi_create_event_ex_signals_exit_bs_and_va_change_groups() {
        let mut guest = Guest::new();
        // Without a function, that is: with one the run would stop.
        let exit = guest
            .create_event(0, 0, Some(EFI_EVENT_GROUP_EXIT_BOOT_SERVICES))
            .unwrap();
        let change = guest
            .create_event(0, 0, Some(EFI_EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE))
            .unwrap();
        let signaled = |guest: &Guest| [exit, change].map(|e| guest.fw.is_event_signaled(e));

        let stale = guest.fw.map_key().wrapping_add(1);
        assert_eq!(
            guest.call(S::BsExitBootServices, &[EFI_HANDLE, stale]),
            EFI_INVALID_PARAMETER
        );
        assert_eq!(signaled(&guest), [Some(false); 2]);
        guest.exit_boot_services();
        assert_eq!(signaled(&guest), [Some(true), Some(false)]);

        let args = guest.virtual_map(|address| address);
        assert_eq!(guest.call(S::RsSetVirtualAddressMap, &args), EFI_SUCCESS);
        assert_eq!(signaled(&guest), [Some(true); 2]);
    }

    #[test]
    fn an_event_that_cannot_be_reported_is_not_created() {
        let mut guest = Guest::new();
        assert_eq!(
            guest.call(S::BsCreateEvent, &[0, 0, 0, 0, RAM]),
            EFI_INVALID_PARAMETER
        );
        let event = guest.create_event(0, 0, None).unwrap();
        assert_eq!(guest.fw.is_event_signaled(event - 0x10), None);
    }

    // ---- virtual addresses ---------------------------------------------

    impl Guest {
        /// Arguments of `SetVirtualAddressMap` that give the runtime memory
        /// the addresses `address` says.
        fn virtual_map(&mut self, address: impl Fn(u64) -> u64) -> [u64; 4] {
            const MAP: u64 = 0x15_0000;
            let raw: Vec<u8> = self
                .fw
                .memory
                .descriptors()
                .into_iter()
                .filter(|d| d.attribute >> 63 == 1)
                .flat_map(|mut d| {
                    d.virtual_start = address(d.physical_start);
                    d.encode()
                })
                .collect();
            self.put(MAP, &raw);
            [raw.len() as u64, 48, 1, MAP]
        }
    }

    #[test]
    fn uefi_runtime_convert_pointer_translates_virtual_map_entries() {
        const HIGH: u64 = 0xFFFF_F800_0000_0000;
        let mut guest = Guest::new();
        let env = guest.env;
        guest.put(DATA, &HEAP.to_le_bytes());
        assert_eq!(
            guest.call(S::BsAllocatePages, &[2, 6, 4, DATA]),
            EFI_SUCCESS
        );
        let convert = |guest: &mut Guest, disposition, pointer: u64| {
            guest.put(DATA, &pointer.to_le_bytes());
            match guest.call(S::RsConvertPointer, &[disposition, DATA]) {
                EFI_SUCCESS => Ok(guest.u64(DATA)),
                status => Err(status),
            }
        };
        let pointer = HEAP + 0x1234;
        assert_eq!(convert(&mut guest, 0, pointer), Err(EFI_UNSUPPORTED));
        let args = guest.virtual_map(|address| HIGH + address);
        assert_eq!(
            guest.call(S::RsSetVirtualAddressMap, &args),
            EFI_UNSUPPORTED
        );
        guest.exit_boot_services();
        assert_eq!(convert(&mut guest, 0, pointer), Err(EFI_UNSUPPORTED));

        // Malformed, and one that leaves out the last region.
        let [size, stride, version, map] = args;
        for (args, status) in [
            ([size, stride, 2, map], EFI_INVALID_PARAMETER),
            ([size, 40, version, map], EFI_INVALID_PARAMETER),
            ([size - 1, stride, version, map], EFI_INVALID_PARAMETER),
            ([size, stride, version, 0], EFI_INVALID_PARAMETER),
            ([size - 48, stride, version, map], EFI_NO_MAPPING),
        ] {
            assert_eq!(guest.call(S::RsSetVirtualAddressMap, &args), status);
        }
        assert_eq!(
            guest.u64(env.system_table + 0x58),
            env.runtime_services,
            "a refused map must change nothing"
        );
        assert_eq!(guest.call(S::RsSetVirtualAddressMap, &args), EFI_SUCCESS);
        assert_eq!(
            guest.call(S::RsSetVirtualAddressMap, &args),
            EFI_UNSUPPORTED
        );

        assert_eq!(convert(&mut guest, 0, pointer), Ok(HIGH + pointer));
        assert_eq!(convert(&mut guest, 0, 0x30_0000), Err(EFI_NOT_FOUND));
        assert_eq!(convert(&mut guest, 0, 0), Err(EFI_INVALID_PARAMETER));
        assert_eq!(convert(&mut guest, 1, 0), Ok(0));

        // The tables hold virtual addresses, under a new checksum.
        assert_eq!(
            guest.u64(env.system_table + 0x58),
            HIGH + env.runtime_services
        );
        assert_eq!(guest.u64(env.system_table + 0x70), HIGH + env.config_table);
        assert_eq!(
            guest.u64(env.runtime_services + 0x18),
            HIGH + S::RsGetTime.trap_addr()
        );
        for (table, len) in [
            (env.system_table, SYSTEM_TABLE_SIZE),
            (env.runtime_services, RUNTIME_SERVICES_SIZE),
        ] {
            let mut raw = guest.bytes(table, len);
            let stored = u32::from_le_bytes(raw[16..20].try_into().unwrap());
            raw[16..20].fill(0);
            assert_eq!(stored, efi_crc32(&raw));
        }
    }

    /// The functions of UEFI 2.70 §4.4 and §4.5 in the order of the tables,
    /// each with the service behind it. A program finds them by position only:
    /// `GetNextMonotonicCount` used to be where `UnloadImage` belongs.
    #[test]
    fn every_service_is_in_its_slot_of_the_specification() {
        const NONE: S = S::Unsupported;
        #[rustfmt::skip]
        let boot = [
            ("RaiseTPL", S::BsRaiseTpl),
            ("RestoreTPL", S::BsRestoreTpl),
            ("AllocatePages", S::BsAllocatePages),
            ("FreePages", S::BsFreePages),
            ("GetMemoryMap", S::BsGetMemoryMap),
            ("AllocatePool", S::BsAllocatePool),
            ("FreePool", S::BsFreePool),
            ("CreateEvent", S::BsCreateEvent),
            ("SetTimer", S::BsSetTimer),
            ("WaitForEvent", S::BsWaitForEvent),
            ("SignalEvent", S::BsSignalEvent),
            ("CloseEvent", S::BsCloseEvent),
            ("CheckEvent", S::BsCheckEvent),
            ("InstallProtocolInterface", NONE),
            ("ReinstallProtocolInterface", NONE),
            ("UninstallProtocolInterface", NONE),
            ("HandleProtocol", S::BsHandleProtocol),
            ("Reserved", NONE), // checked below
            ("RegisterProtocolNotify", NONE),
            ("LocateHandle", S::BsLocateHandle),
            ("LocateDevicePath", NONE),
            ("InstallConfigurationTable", NONE),
            ("LoadImage", NONE),
            ("StartImage", NONE),
            ("Exit", NONE),
            ("UnloadImage", NONE),
            ("ExitBootServices", S::BsExitBootServices),
            ("GetNextMonotonicCount", S::BsGetNextMonotonicCount),
            ("Stall", S::BsStall),
            ("SetWatchdogTimer", S::BsSetWatchdogTimer),
            ("ConnectController", NONE),
            ("DisconnectController", NONE),
            ("OpenProtocol", S::BsOpenProtocol),
            ("CloseProtocol", S::BsCloseProtocol),
            ("OpenProtocolInformation", NONE),
            ("ProtocolsPerHandle", NONE),
            ("LocateHandleBuffer", S::BsLocateHandleBuffer),
            ("LocateProtocol", S::BsLocateProtocol),
            ("InstallMultipleProtocolInterfaces", NONE),
            ("UninstallMultipleProtocolInterfaces", NONE),
            ("CalculateCrc32", S::BsCalculateCrc32),
            ("CopyMem", S::BsCopyMem),
            ("SetMem", S::BsSetMem),
            ("CreateEventEx", S::BsCreateEventEx),
        ];
        #[rustfmt::skip]
        let runtime = [
            ("GetTime", S::RsGetTime),
            ("SetTime", NONE),
            ("GetWakeupTime", NONE),
            ("SetWakeupTime", NONE),
            ("SetVirtualAddressMap", S::RsSetVirtualAddressMap),
            ("ConvertPointer", S::RsConvertPointer),
            ("GetVariable", S::RsGetVariable),
            ("GetNextVariableName", S::RsGetNextVariableName),
            ("SetVariable", S::RsSetVariable),
            ("GetNextHighMonotonicCount", S::RsGetNextHighMonotonicCount),
            ("ResetSystem", S::RsResetSystem),
            ("UpdateCapsule", NONE),
            ("QueryCapsuleCapabilities", NONE),
            ("QueryVariableInfo", S::RsQueryVariableInfo),
        ];
        let mut guest = Guest::new();
        let env = guest.env;
        for (table, size, functions) in [
            (env.boot_services, BOOT_SERVICES_SIZE, &boot[..]),
            (env.runtime_services, RUNTIME_SERVICES_SIZE, &runtime[..]),
        ] {
            // Behind the 24 bytes of `EFI_TABLE_HEADER`.
            assert_eq!(size, 24 + functions.len() * 8);
            for (slot, &(name, service)) in (table + 24..).step_by(8).zip(functions) {
                let target = guest.u64(slot);
                if name == "Reserved" {
                    assert_eq!(target, 0);
                } else {
                    assert_eq!(S::from_trap_addr(target), Some(service), "{name}");
                }
            }
        }
    }

    #[test]
    fn uefi_monotonic_count() {
        let mut guest = Guest::new();
        let (boot, runtime) = (guest.env.boot_services, guest.env.runtime_services);
        let (next, next_high) = (boot + 0xF0, runtime + 0x60);
        for slot in [next, next_high] {
            assert_eq!(guest.call_slot(slot, &[0]), EFI_INVALID_PARAMETER);
        }
        // UnloadImage leaves the memory of its handle alone.
        guest.put(DATA, &0x1111u64.to_le_bytes());
        assert_eq!(guest.call_slot(boot + 0xE0, &[DATA]), EFI_UNSUPPORTED);
        assert_eq!(guest.u64(DATA), 0x1111);

        let count = |guest: &mut Guest, slot| {
            guest.put(DATA, &[0; 8]);
            assert_eq!(guest.call_slot(slot, &[DATA]), EFI_SUCCESS);
            guest.u64(DATA)
        };
        assert_eq!(count(&mut guest, next), 1);
        assert_eq!(count(&mut guest, next), 2);
        // The count goes up by 2^32, and what follows is above all before.
        assert_eq!(count(&mut guest, next_high), 1);
        assert_eq!(count(&mut guest, next), (1 << 32) + 1);
        guest.exit_boot_services();
        assert_eq!(count(&mut guest, next_high), 2);
    }

    // ---- variables -----------------------------------------------------

    #[test]
    fn variable_services_through_guest_pointers() {
        let mut guest = Guest::new();
        let (name, vendor, attributes, size) = (DATA, DATA + 0x100, DATA + 0x110, DATA + 0x118);
        let (value, next, next_vendor) = (DATA + 0x200, DATA + 0x300, DATA + 0x400);
        guest.put(name, &utf16z("Boot0001"));
        guest.put(vendor, &EFI_GOP_GUID);
        guest.put(value, b"abcd");
        let set = [name, vendor, RUNTIME_VARIABLE, 4, value];
        assert_eq!(guest.call(S::RsSetVariable, &set), EFI_SUCCESS);

        let get = [name, vendor, attributes, size, value + 0x40];
        guest.put(size, &3u64.to_le_bytes());
        assert_eq!(guest.call(S::RsGetVariable, &get), EFI_BUFFER_TOO_SMALL);
        assert_eq!(guest.u64(size), 4);
        assert_eq!(guest.call(S::RsGetVariable, &get), EFI_SUCCESS);
        assert_eq!(guest.bytes(value + 0x40, 4), b"abcd");
        assert_eq!(guest.u64(attributes) as u32, RUNTIME_VARIABLE as u32);

        let enumerate = [size, next, next_vendor];
        guest.put(next, &[0; 2]);
        guest.put(size, &4u64.to_le_bytes());
        assert_eq!(
            guest.call(S::RsGetNextVariableName, &enumerate),
            EFI_BUFFER_TOO_SMALL
        );
        assert_eq!(guest.u64(size), 18);
        assert_eq!(
            guest.call(S::RsGetNextVariableName, &enumerate),
            EFI_SUCCESS
        );
        assert_eq!(guest.bytes(next, 18), utf16z("Boot0001"));
        assert_eq!(guest.bytes(next_vendor, 16), EFI_GOP_GUID);
        assert_eq!(
            guest.call(S::RsGetNextVariableName, &enumerate),
            EFI_NOT_FOUND
        );

        let info = [RUNTIME_VARIABLE, value, value + 8, value + 16];
        assert_eq!(guest.call(S::RsQueryVariableInfo, &info), EFI_SUCCESS);
        let limits = [0, 8, 16].map(|at| guest.u64(value + at));
        assert_eq!(limits, [64 * 1024, 64 * 1024 - 20, 16 * 1024]);

        // No access at all, runtime access without boot access, and an
        // authenticated variable.
        let query = |guest: &mut Guest, attributes| {
            let info = [attributes, value, value + 8, value + 16];
            guest.call(S::RsQueryVariableInfo, &info)
        };
        for attributes in [0, 1, 4] {
            assert_eq!(query(&mut guest, attributes), EFI_INVALID_PARAMETER);
        }
        assert_eq!(query(&mut guest, 0x27), EFI_UNSUPPORTED);
        assert_eq!(query(&mut guest, 3), EFI_SUCCESS);
        guest.exit_boot_services();
        assert_eq!(query(&mut guest, 3), EFI_INVALID_PARAMETER);
        assert_eq!(query(&mut guest, RUNTIME_VARIABLE), EFI_SUCCESS);
    }

    /// The sizes below were allocated before they were looked at, and the
    /// first aborted the process.
    #[test]
    fn sizes_from_the_guest_do_not_drive_allocations() {
        let mut guest = Guest::with_disk(build_disk(&small_pe(), 1));
        guest.put(DATA, &utf16z("X"));
        for size in [1 << 46, u64::MAX, 16 * 1024 + 1] {
            let set = [DATA, DATA + 16, RUNTIME_VARIABLE, size, DATA + 32];
            assert_eq!(guest.call(S::RsSetVariable, &set), EFI_INVALID_PARAMETER);
        }
        for size in [1 << 46, u64::MAX & !511] {
            for service in [S::BlockIoReadBlocks, S::BlockIoWriteBlocks] {
                assert_eq!(
                    guest.call(service, &[0xE2200, 1, 0, size, DATA]),
                    EFI_INVALID_PARAMETER
                );
            }
        }
        assert_eq!(
            guest.call(S::BsAllocatePool, &[2, u64::MAX, DATA]),
            EFI_OUT_OF_RESOURCES
        );
    }

    /// Every service with every kind of bad argument: a status or an error,
    /// never a panic or a run without end.
    #[test]
    fn hostile_arguments_never_panic() {
        const VALUES: [u64; 26] = [
            KEY_EVENT,
            KEY_EVENT + 0x10,
            0,
            1,
            2,
            4,
            7,
            8,
            16,
            512,
            0x1000,
            DATA,
            DATA + 0x800,
            HEAP,
            0xE1000,
            0xE2140,
            RAM - 8,
            RAM - 1,
            RAM,
            0xFEE0_0000,
            1 << 46,
            1 << 63,
            0xFFFF_FFFF_FFFF_FE00,
            u64::MAX - 7,
            u64::MAX - 1,
            u64::MAX,
        ];
        let disk = build_disk(&small_pe(), 1);
        let mut random = 0x0F0F_1234_ABCD_0001u64;
        let mut value = || {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            VALUES[random as usize % VALUES.len()]
        };
        for service in S::ALL {
            let mut guest = Guest::with_disk(disk.clone());
            for _ in 0..500 {
                guest.fw.push_key(1, 2);
                let _ = guest.fw.events.create(NewEvent {
                    event_type: EVT_TIMER,
                    notify_tpl: 0,
                    notify_function: 0,
                    group: None,
                });
                let args: [u64; 6] = std::array::from_fn(|_| value());
                guest.put(DATA, &value().to_le_bytes());
                let _ = guest.try_call(service, &args);
            }
            let rsp = value();
            for _ in 0..50 {
                let args: [u64; 4] = std::array::from_fn(|_| value());
                let _ = dispatch_uefi_call(&mut guest.fw, &mut guest.machine, service, args, rsp);
            }
        }
    }

    // ---- files and blocks ----------------------------------------------

    #[test]
    fn files_open_seek_read_and_close() {
        let mut guest = Guest::with_disk(build_disk(b"BCD-DATA-OK!", 1));
        let path = r"\EFI\BOOT\BOOTX64.EFI";
        guest.put(DATA + 0x100, &EFI_SIMPLE_FILE_SYSTEM_GUID);
        let locate = [DATA + 0x100, 0, DATA];
        assert_eq!(guest.call(S::BsLocateProtocol, &locate), EFI_SUCCESS);
        let volume = guest.u64(DATA);
        assert_eq!(guest.call_slot(volume + 8, &[volume, DATA]), EFI_SUCCESS);
        let root = guest.u64(DATA);
        guest.put(DATA + 0x800, &utf16z(path));
        assert_eq!(
            guest.call_slot(root + 8, &[root, DATA, DATA + 0x800, 1, 0]),
            EFI_SUCCESS
        );
        let file = guest.u64(DATA);
        assert_ne!(file, root);

        let (size, buffer) = (DATA + 8, DATA + 0x200);
        assert_eq!(guest.call_slot(file + 0x38, &[file, 4]), EFI_SUCCESS);
        assert_eq!(guest.call_slot(file + 0x30, &[file, size]), EFI_SUCCESS);
        assert_eq!(guest.u64(size), 4);
        guest.put(size, &16u64.to_le_bytes());
        // A bad buffer leaves the position alone.
        let read = |guest: &mut Guest, buffer| guest.call_slot(file + 0x20, &[file, size, buffer]);
        assert_eq!(read(&mut guest, RAM), EFI_INVALID_PARAMETER);
        assert_eq!(read(&mut guest, buffer), EFI_SUCCESS);
        assert_eq!(guest.u64(size), 8);
        assert_eq!(guest.bytes(buffer, 8), b"DATA-OK!");
        assert_eq!(guest.call(S::FileSetPosition, &[file, 13]), EFI_SUCCESS);
        assert_eq!(read(&mut guest, buffer), EFI_DEVICE_ERROR);
        assert_eq!(
            guest.call(S::FileSetPosition, &[file, u64::MAX]),
            EFI_SUCCESS
        );
        assert_eq!(read(&mut guest, buffer), EFI_SUCCESS);
        assert_eq!(guest.u64(size), 0);

        assert_eq!(guest.call_slot(file + 0x10, &[file]), EFI_SUCCESS);
        assert_eq!(guest.call(S::FileClose, &[file]), EFI_INVALID_PARAMETER);
        // Its page is free again.
        assert_eq!(guest.open(path, 1), EFI_SUCCESS);
        assert_eq!(guest.u64(DATA), file);
    }

    #[test]
    fn opens_that_cannot_work_are_refused() {
        let mut guest = Guest::with_disk(build_disk(&small_pe(), 1));
        const CREATE: u64 = 1 << 63 | 3;
        let file = r"\EFI\BOOT\BOOTX64.EFI";
        for (path, mode, status) in [
            (file, 1, EFI_SUCCESS),
            (r"\EFI\..\EFI\BOOT\BOOTX64.EFI", 1, EFI_SUCCESS),
            (r"\", 1, EFI_SUCCESS),
            (r"\EFI", 1, EFI_UNSUPPORTED),
            (r"\EFI\NOPE", 1, EFI_NOT_FOUND),
            (file, 3, EFI_WRITE_PROTECTED),
            (r"\NEW", CREATE, EFI_WRITE_PROTECTED),
            (file, 0, EFI_INVALID_PARAMETER),
        ] {
            assert_eq!(guest.open(path, mode), status, "{path} mode 0x{mode:X}");
        }
        for service in [S::FileRead, S::FileGetPosition, S::FileSetPosition] {
            assert_eq!(guest.call(service, &[0xE2140, DATA, DATA]), EFI_UNSUPPORTED);
        }
    }

    #[test]
    fn block_io_media_and_transfers() {
        let disk = build_disk(&small_pe(), 1);
        let sectors = disk.len() as u64 / 512;
        let mut guest = Guest::with_disk(disk);
        guest.put(DATA, &EFI_BLOCK_IO_GUID);
        let locate = [DATA, 0, DATA + 16];
        assert_eq!(guest.call(S::BsLocateProtocol, &locate), EFI_SUCCESS);
        let bio = guest.u64(DATA + 16);
        // EFI_BLOCK_IO_MEDIA: MediaId +0, MediaPresent +5, ReadOnly +8,
        // BlockSize +12, IoAlign +16, LastBlock +24.
        let media = guest.u64(bio + 8);
        let raw = guest.bytes(media, 32);
        assert_eq!(raw[..12], [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(raw[12..16], 512u32.to_le_bytes());
        assert_eq!(raw[16..24], [0; 8]);
        assert_eq!(raw[24..32], (sectors - 1).to_le_bytes());

        let pattern: Vec<u8> = (0..9 * 512u32).map(|i| (i / 3) as u8).collect();
        let (from, to) = (0x14_0000, 0x15_0001);
        guest.put(from, &pattern);
        let len = pattern.len() as u64;
        let last = sectors - 9;
        let (read, write) = (bio + 0x18, bio + 0x20);
        assert_eq!(
            guest.call_slot(write, &[bio, 1, last, len, from]),
            EFI_SUCCESS
        );
        assert_eq!(guest.call_slot(bio + 0x28, &[bio]), EFI_SUCCESS);
        assert_eq!(guest.call_slot(read, &[bio, 1, last, len, to]), EFI_SUCCESS);
        assert!(guest.bytes(to, pattern.len()) == pattern);

        for (args, status) in [
            ([bio, 1, last + 1, len, to], EFI_INVALID_PARAMETER),
            ([bio, 1, u64::MAX, 512, to], EFI_INVALID_PARAMETER),
            ([bio, 1, 0, 100, to], EFI_BAD_BUFFER_SIZE),
            ([bio, 2, 0, 512, to], EFI_MEDIA_CHANGED),
            ([bio, 1, 0, 512, 0], EFI_INVALID_PARAMETER),
            ([bio, 1, 0, 0, 0], EFI_SUCCESS),
        ] {
            assert_eq!(guest.call_slot(read, &args), status, "{args:X?}");
            assert_eq!(guest.call_slot(write, &args), status, "{args:X?}");
        }
    }

    // ---- after ExitBootServices ----------------------------------------

    /// `Open` went on working and wrote its handles over the operating system
    /// at 1 MiB.
    #[test]
    fn boot_services_end_with_exit_boot_services() {
        let mut guest = Guest::with_disk(build_disk(&small_pe(), 1));
        guest.put(0x10_0000, &[0x11; 0x1000]);
        guest.exit_boot_services();
        for service in S::ALL {
            let statusless = [S::BsRaiseTpl, S::BsRestoreTpl, S::BsCopyMem, S::BsSetMem];
            let runtime = [
                S::RsGetTime,
                S::RsGetVariable,
                S::RsGetNextVariableName,
                S::RsSetVariable,
                S::RsResetSystem,
                S::RsQueryVariableInfo,
                S::RsSetVirtualAddressMap,
                S::RsConvertPointer,
                S::RsGetNextHighMonotonicCount,
            ];
            guest.put(DATA + 0x800, &utf16z(r"\EFI\BOOT\BOOTX64.EFI"));
            let result = guest.try_call(service, &[0xE2140, DATA, DATA + 0x800, 1, 0]);
            if statusless.contains(&service) {
                assert_eq!(result, Err(UefiCallError::AfterExitBootServices(service)));
            } else if !runtime.contains(&service) {
                assert_eq!(result, Ok(EFI_UNSUPPORTED), "{service:?}");
            }
        }
        assert_eq!(guest.bytes(0x10_0000, 0x1000), [0x11; 0x1000]);
        assert_eq!(guest.call(S::RsGetTime, &[DATA]), EFI_SUCCESS);
    }

    // ---- real code -----------------------------------------------------

    /// Run what is at `entry` with the stack at `RSP`.
    fn run(
        guest: Guest,
        entry: u64,
        registers: &[(&str, u64)],
        steps: u64,
    ) -> (anyhow::Result<SystemRunStats>, Emulator, UefiFirmware) {
        let machine = Arc::new(Mutex::new(guest.machine));
        let fw = Arc::new(Mutex::new(guest.fw));
        let mut emu = emulator(&machine, entry);
        for &(name, value) in [("RSP", RSP)].iter().chain(registers) {
            emu.write_register_u64(name, value).unwrap();
        }
        let stats = SystemRunner::new(machine)
            .with_uefi(Arc::clone(&fw))
            .run(&mut emu, steps);
        let fw = Arc::into_inner(fw).unwrap().into_inner().unwrap();
        (stats, emu, fw)
    }

    /// Pointers were taken as physical addresses, so a kernel that calls
    /// through its own mapping got `EFI_INVALID_PARAMETER` or, below the size
    /// of RAM, had other memory read and written.
    #[test]
    fn runtime_services_take_the_callers_linear_addresses() {
        const HIGH: u64 = 0xFFFF_8000_0000_0000;
        for base in [0, HIGH] {
            let mut guest = Guest::new();
            let name = u16::from(b'X');
            guest
                .fw
                .set_variable(EFI_GOP_GUID, &[name], RUNTIME_VARIABLE as u32, &[1, 2])
                .unwrap();
            guest.exit_boot_services();
            guest.put(DATA, &utf16z("X"));
            guest.put(DATA + 0x10, &EFI_GOP_GUID);
            guest.put(DATA + 0x20, &8u64.to_le_bytes());

            // Entries 0 and 256 of the PML4 share one PDPT: x and HIGH + x
            // both lead to x.
            for (at, entry) in [
                (0x7_0000, 0x7_1003u64),
                (0x7_0000 + 256 * 8, 0x7_1003),
                (0x7_1000, 0x7_2003),
                (0x7_2000, 0x83),
                (0x7_2008, 0x20_0083),
            ] {
                guest.put(at, &entry.to_le_bytes());
            }
            guest.machine.cpu = X86SystemState::long_mode_flat(0x7_0000);

            let mut code = Vec::new();
            for (opcode, value) in [
                ([0x48, 0xB9], base + DATA),                         // mov rcx, name
                ([0x48, 0xBA], base + DATA + 0x10),                  // mov rdx, vendor
                ([0x49, 0xB8], 0),                                   // mov r8, 0
                ([0x49, 0xB9], base + DATA + 0x20),                  // mov r9, &size
                ([0x48, 0xB8], base + DATA + 0x30),                  // mov rax, data
                ([0x48, 0xBB], base + S::RsGetVariable.trap_addr()), // mov rbx, service
            ] {
                code.extend_from_slice(&opcode);
                code.extend_from_slice(&value.to_le_bytes());
            }
            code.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x20]); // mov [rsp+0x20], rax
            code.extend_from_slice(&[0xFF, 0xD3]); // call rbx
            code.extend_from_slice(&[0x48, 0x89, 0xC3]); // mov rbx, rax
            code.push(0xF4); // hlt
            guest.put(CODE, &code);

            let (stats, mut emu, _fw) = run(guest, CODE, &[], 12);
            assert_eq!(stats.unwrap().uefi_calls, 1, "base 0x{base:X}");
            assert_eq!(emu.read_register_u64("RBX").unwrap(), EFI_SUCCESS);
            let data = emu
                .state
                .read_space_readonly(emu.state.ram_space(), DATA + 0x30, 2)
                .unwrap();
            assert_eq!(data, [1, 2]);
        }
    }

    #[test]
    fn a_call_that_cannot_be_refused_stops_the_run() {
        let mut guest = Guest::new();
        guest.exit_boot_services();
        let mut code = vec![0x48, 0xB8]; // mov rax, CopyMem
        code.extend_from_slice(&S::BsCopyMem.trap_addr().to_le_bytes());
        code.extend_from_slice(&[0xFF, 0xD0, 0xF4]); // call rax; hlt
        guest.put(CODE, &code);
        let error = run(guest, CODE, &[], 12).0.unwrap_err();
        assert_eq!(
            error.downcast_ref(),
            Some(&UefiCallError::AfterExitBootServices(S::BsCopyMem))
        );
    }

    #[test]
    #[cfg_attr(target_os = "macos", ignore = "Xcode has no lld")]
    fn a_clang_built_uefi_test_program_runs_to_reset_system() {
        let (Some(clang), Some(lld)) = (llvm_tool("clang"), llvm_tool("lld-link")) else {
            fission_core::test_inputs::absent("clang and lld-link");
            return;
        };
        let source = r#"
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
    EFI_STATUS (*GetNextMonotonicCount)(uint64_t*);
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
static uint8_t map[4096];
EFI_STATUS efi_main(EFI_HANDLE img, EFI_SYSTEM_TABLE *st) {
    if (g_bss[0] != 0 || g_bss[63] != 0) return 1;
    uint64_t tpl = st->BS->RaiseTPL(0x10);
    st->BS->SetWatchdogTimer(0, 0, 0, 0);
    st->ConOut->OutputString(st->ConOut, g_msg_ptr);
    uint64_t page = 0;
    if (st->BS->AllocatePages(0, 6, 2, &page) != 0) return 2;
    uint64_t msz = sizeof(map), mkey = 0, dsz = 0; uint32_t dver = 0;
    if (st->BS->GetMemoryMap(&msz, map, &mkey, &dsz, &dver) != 0) return 3;
    int seen_rt = 0;
    for (uint64_t o = 0; o + dsz <= msz; o += dsz) {
        if (*(uint32_t*)(map + o) == 6) seen_rt = 1;
    }
    if (!seen_rt) return 4;
    uint64_t first = 0, second = 0;
    if (st->BS->GetNextMonotonicCount(&first) != 0) return 6;
    if (st->BS->GetNextMonotonicCount(&second) != 0 || second != first + 1) return 7;
    st->BS->RestoreTPL(tpl);
    if (st->BS->ExitBootServices(img, mkey) != 0) return 5;
    st->RT->ResetSystem(2, 0, 0, 0);
    return 0;
}
"#;
        let dir = std::env::temp_dir().join(format!("fission_uefi_e2e_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("app.c"), source).unwrap();
        run_tool(
            &dir,
            &clang,
            "-target x86_64-unknown-windows -ffreestanding -fno-stack-protector \
             -mno-red-zone -O2 -c app.c -o app.obj",
        );
        run_tool(
            &dir,
            &lld,
            "/subsystem:efi_application /entry:efi_main /nodefaultlib /out:app.efi app.obj",
        );
        let image = std::fs::read(dir.join("app.efi")).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        let (mut machine, _ids, env, fw) = PcMachine::standard_modern(16 << 20, 128).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        // Dirty memory where `.bss` goes.
        machine
            .bus
            .load_phys_bytes(0x10_0000, &[0xDE; 0x8000])
            .unwrap();
        let loaded = load_pe32_plus_image(&mut machine.bus, &image, 0x10_0000).unwrap();
        let guest = Guest { machine, fw, env };
        let registers = [("RCX", EFI_HANDLE), ("RDX", env.system_table)];
        let (stats, mut emu, fw) = run(guest, loaded.entry_point, &registers, 5000);
        let stats = stats.unwrap();
        let status = emu.read_register_u64("RAX").unwrap();
        assert!(
            stats.powered_off,
            "{stats:?} pc=0x{:X} rax=0x{status:X} console={:?}",
            emu.pc,
            fw.console_output()
        );
        assert_eq!(fw.console_output(), "CLANG EFI OK\n");
        assert!(!fw.boot_services_active);
    }
}
