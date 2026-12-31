//! State behind the UEFI 2.70 services: the memory map, protocol registry,
//! events, open files, non-volatile variables and console capture.
//!
//! Methods here work on values; reading and writing the guest's pointers is
//! `uefi_dispatch`'s job. Errors are `EFI_STATUS` values. See the module
//! documentation of [`crate::system::boot`] for what is not implemented.

use std::collections::{BTreeMap, VecDeque};

use crate::system::boot::esp::{EspError, Fat32Volume, FatFile, FatNode};
use crate::system::boot::guest_memory::PAGE;
use crate::system::boot::memory_map::{
    EFI_PAGE_SIZE, Holder, PhysMemoryMap, Placement, memory_type,
};
use crate::system::boot::uefi_events::{
    EFI_EVENT_GROUP_EXIT_BOOT_SERVICES, EventError, Events, TPL_APPLICATION,
};
use crate::system::boot::uefi_tables::GopMode;
use crate::system::boot::uefi_virtual_map::VirtualMap;
use crate::system::devices::BlockBackend;
use crate::system::devices::ata::SECTOR_SIZE;

const fn error(code: u64) -> u64 {
    1 << 63 | code
}

pub const EFI_SUCCESS: u64 = 0;
pub const EFI_INVALID_PARAMETER: u64 = error(2);
pub const EFI_UNSUPPORTED: u64 = error(3);
pub const EFI_BAD_BUFFER_SIZE: u64 = error(4);
pub const EFI_BUFFER_TOO_SMALL: u64 = error(5);
pub const EFI_NOT_READY: u64 = error(6);
pub const EFI_DEVICE_ERROR: u64 = error(7);
pub const EFI_WRITE_PROTECTED: u64 = error(8);
pub const EFI_OUT_OF_RESOURCES: u64 = error(9);
pub const EFI_VOLUME_CORRUPTED: u64 = error(10);
pub const EFI_MEDIA_CHANGED: u64 = error(13);
pub const EFI_NOT_FOUND: u64 = error(14);
pub const EFI_NO_MAPPING: u64 = error(17);

/// The only `EFI_HANDLE`: the loaded image, its boot device and the console all
/// carry their protocols on it.
pub const EFI_HANDLE: u64 = 1;

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID` (`9042A9DE-23DC-4A38-96FB-7ADED080516A`).
pub const EFI_GOP_GUID: [u8; 16] = [
    0xDE, 0xA9, 0x42, 0x90, 0xDC, 0x23, 0x38, 0x4A, 0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A,
];

/// `EFI_LOADED_IMAGE_PROTOCOL_GUID` (`5B1B31A1-9562-11D2-8E3F-00A0C969723B`).
pub const EFI_LOADED_IMAGE_GUID: [u8; 16] = [
    0xA1, 0x31, 0x1B, 0x5B, 0x62, 0x95, 0xD2, 0x11, 0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B,
];

/// `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID` (`964E5B22-6459-11D2-8E39-00A0C969723B`).
pub const EFI_SIMPLE_FILE_SYSTEM_GUID: [u8; 16] = [
    0x22, 0x5B, 0x4E, 0x96, 0x59, 0x64, 0xD2, 0x11, 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B,
];

/// `EFI_BLOCK_IO_PROTOCOL_GUID` (`964E5B21-6459-11D2-8E39-00A0C969723B`).
pub const EFI_BLOCK_IO_GUID: [u8; 16] = [
    0x21, 0x5B, 0x4E, 0x96, 0x59, 0x64, 0xD2, 0x11, 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B,
];

/// Attributes of a UEFI variable (UEFI 2.70 §8.2).
pub mod variable_attribute {
    pub const NON_VOLATILE: u32 = 0x01;
    pub const BOOTSERVICE_ACCESS: u32 = 0x02;
    pub const RUNTIME_ACCESS: u32 = 0x04;
    pub const APPEND_WRITE: u32 = 0x40;
    pub(super) const ACCESS: u32 = BOOTSERVICE_ACCESS | RUNTIME_ACCESS;
}

/// What `QueryVariableInfo` reports and `SetVariable` enforces, in bytes. A
/// variable counts with its name.
pub const MAX_VARIABLE_STORAGE: usize = 64 * 1024;
pub const MAX_VARIABLE_SIZE: usize = 16 * 1024;

/// Captured console text; further output reports `EFI_DEVICE_ERROR`.
const MAX_CONSOLE: usize = 1 << 20;

const FILE_MODE_READ: u64 = 1;
const FILE_MODE_WRITE: u64 = 2;
const FILE_MODE_CREATE: u64 = 1 << 63;

/// `EFI_BLOCK_IO_MEDIA.MediaId` of the boot disk.
pub(super) const MEDIA_ID: u32 = 1;

struct MountedEsp {
    disk: Box<dyn BlockBackend>,
    vol: Fat32Volume,
    /// `EFI_FILE_PROTOCOL` of the root directory, the handle of `OpenVolume`.
    root: u64,
    /// Open files by the address of their `EFI_FILE_PROTOCOL`.
    files: BTreeMap<u64, FatFile>,
}

struct Variable {
    attributes: u32,
    data: Vec<u8>,
}

/// Firmware state behind the boot services, runtime services and protocols.
pub struct UefiFirmware {
    pub boot_services_active: bool,
    /// Set by `ResetSystem`: the `EFI_RESET_TYPE`.
    pub reset_request: Option<u32>,
    /// Calls of services that are not implemented and returned
    /// `EFI_UNSUPPORTED`. When a guest gives up, this says whether to look here.
    pub unsupported_calls: u64,
    pub(super) memory: PhysMemoryMap,
    pub(super) events: Events,
    /// Set by `SetVirtualAddressMap`.
    pub(super) virtual_map: Option<VirtualMap>,
    /// Physical addresses of the tables a runtime caller uses.
    pub(super) system_table: u64,
    pub(super) runtime_services: u64,
    /// The one mode of the graphics output protocol.
    pub(super) graphics: Option<GopMode>,
    monotonic_count: u64,
    tpl: u64,
    protocols: BTreeMap<[u8; 16], u64>,
    esp: Option<MountedEsp>,
    key_queue: VecDeque<(u16, u16)>, // (ScanCode, UnicodeChar)
    nvram: BTreeMap<(Vec<u16>, [u8; 16]), Variable>,
    console: String,
}

impl UefiFirmware {
    pub(super) fn new(memory: PhysMemoryMap) -> Self {
        Self {
            boot_services_active: true,
            reset_request: None,
            unsupported_calls: 0,
            memory,
            events: Events::default(),
            virtual_map: None,
            system_table: 0,
            runtime_services: 0,
            graphics: None,
            monotonic_count: 0,
            tpl: TPL_APPLICATION,
            protocols: BTreeMap::new(),
            esp: None,
            key_queue: VecDeque::new(),
            nvram: BTreeMap::new(),
            console: String::new(),
        }
    }

    // ---- boot services -------------------------------------------------

    /// The key `ExitBootServices` expects now.
    pub fn map_key(&self) -> u64 {
        self.memory.key()
    }

    /// `RaiseTPL` and `RestoreTPL`: returns the previous level. No notification
    /// function ever runs, so the level only decides whether the guest may wait.
    pub(super) fn set_tpl(&mut self, tpl: u64) -> u64 {
        std::mem::replace(&mut self.tpl, tpl)
    }

    /// Whether the guest is at `TPL_APPLICATION`, where alone it may wait.
    pub(super) fn may_wait(&self) -> bool {
        self.tpl == TPL_APPLICATION
    }

    /// `CheckEvent` at machine time `now`.
    pub(super) fn check_event(&mut self, event: u64, now: u64) -> Result<(), EventError> {
        self.events.check(event, now, !self.key_queue.is_empty())
    }

    /// Whether `event` is signaled; `None` if there is no such event.
    pub fn is_event_signaled(&self, event: u64) -> Option<bool> {
        self.events.is_signaled(event)
    }

    /// `GetNextMonotonicCount`.
    pub(super) fn next_monotonic_count(&mut self) -> u64 {
        self.monotonic_count = self.monotonic_count.wrapping_add(1);
        self.monotonic_count
    }

    /// `GetNextHighMonotonicCount`: the upper half goes up by one and the lower
    /// half starts again.
    pub(super) fn next_high_monotonic_count(&mut self) -> u32 {
        let high = ((self.monotonic_count >> 32) as u32).wrapping_add(1);
        self.monotonic_count = u64::from(high) << 32;
        high
    }

    /// `AllocatePool`. Every allocation takes whole pages.
    pub(super) fn allocate_pool(&mut self, mem_type: u32, size: u64) -> Result<u64, u64> {
        let pages = size.div_ceil(EFI_PAGE_SIZE);
        self.memory
            .allocate(Placement::Any, mem_type, pages, Holder::Pool)
    }

    /// `FreePool`.
    pub(super) fn free_pool(&mut self, addr: u64) -> Result<(), u64> {
        if self.memory.release(addr, Holder::Pool) {
            Ok(())
        } else {
            Err(EFI_INVALID_PARAMETER)
        }
    }

    /// `ExitBootServices`: requires the key of the current memory map and
    /// signals the events that wait for it. From here on only the runtime
    /// services answer, and all memory that is not runtime memory belongs to
    /// the guest.
    pub(super) fn exit_boot_services(
        &mut self,
        image: u64,
        map_key: u64,
    ) -> Result<(), EventError> {
        if !self.boot_services_active || image != EFI_HANDLE || map_key != self.memory.key() {
            return Err(EFI_INVALID_PARAMETER.into());
        }
        self.events
            .signal_group(&EFI_EVENT_GROUP_EXIT_BOOT_SERVICES)?;
        self.boot_services_active = false;
        if let Some(esp) = &mut self.esp {
            esp.files.clear();
        }
        Ok(())
    }

    pub(super) fn register_protocol(&mut self, guid: [u8; 16], interface: u64) {
        self.protocols.insert(guid, interface);
    }

    /// The interface of a protocol installed on [`EFI_HANDLE`].
    pub fn protocol(&self, guid: &[u8; 16]) -> Option<u64> {
        self.protocols.get(guid).copied()
    }

    // ---- console -------------------------------------------------------

    /// Push a synthetic keystroke `(scan_code, unicode_char)` into `ConIn`.
    pub fn push_key(&mut self, scan_code: u16, unicode_char: u16) {
        self.key_queue.push_back((scan_code, unicode_char));
    }

    pub(super) fn read_key_stroke(&mut self) -> Result<(u16, u16), u64> {
        self.key_queue.pop_front().ok_or(EFI_NOT_READY)
    }

    pub(super) fn reset_input(&mut self) {
        self.key_queue.clear();
    }

    pub fn console_output(&self) -> &str {
        &self.console
    }

    pub(super) fn output_string(&mut self, units: &[u16]) -> Result<(), u64> {
        let text = String::from_utf16_lossy(units);
        if self.console.len() + text.len() > MAX_CONSOLE {
            return Err(EFI_DEVICE_ERROR);
        }
        self.console.push_str(&text);
        Ok(())
    }

    // ---- file system and block device ----------------------------------

    /// Mount `vol` of `disk`; `root` is the root directory's file protocol.
    pub(super) fn attach_esp(&mut self, disk: Box<dyn BlockBackend>, vol: Fat32Volume, root: u64) {
        self.esp = Some(MountedEsp {
            disk,
            vol,
            root,
            files: BTreeMap::new(),
        });
    }

    fn esp(&mut self) -> Result<&mut MountedEsp, u64> {
        self.esp.as_mut().ok_or(EFI_NOT_FOUND)
    }

    /// `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL.OpenVolume`.
    pub(super) fn open_volume(&mut self) -> Result<u64, u64> {
        self.esp().map(|esp| esp.root)
    }

    /// `EFI_FILE_PROTOCOL.Open` of an existing file for reading. The handle of
    /// a file is a page of guest memory for its protocol table. The volume is
    /// read-only, and of the directories only the root has a handle.
    pub(super) fn file_open(&mut self, this: u64, path: &str, mode: u64) -> Result<u64, u64> {
        let esp = self.esp()?;
        if this != esp.root {
            if !esp.files.contains_key(&this) {
                return Err(EFI_INVALID_PARAMETER);
            }
            // Relative to the directory of an open file.
            if !path.starts_with('\\') {
                return Err(EFI_UNSUPPORTED);
            }
        }
        const WRITE: u64 = FILE_MODE_READ | FILE_MODE_WRITE;
        const CREATE: u64 = WRITE | FILE_MODE_CREATE;
        match mode {
            FILE_MODE_READ => {}
            WRITE | CREATE => return Err(EFI_WRITE_PROTECTED),
            _ => return Err(EFI_INVALID_PARAMETER),
        }
        let file = match esp.vol.open(esp.disk.as_ref(), path).map_err(status)? {
            FatNode::Root => return Ok(esp.root),
            FatNode::Directory => return Err(EFI_UNSUPPORTED),
            FatNode::File(file) => file,
        };
        let handle = self.memory.allocate(
            Placement::Any,
            memory_type::BOOT_SERVICES_DATA,
            1,
            Holder::Firmware,
        )?;
        self.esp()?.files.insert(handle, file);
        Ok(handle)
    }

    pub(super) fn file_close(&mut self, this: u64) -> Result<(), u64> {
        let esp = self.esp()?;
        if this == esp.root {
            return Ok(());
        }
        esp.files.remove(&this).ok_or(EFI_INVALID_PARAMETER)?;
        self.memory.release(this, Holder::Firmware);
        Ok(())
    }

    /// `EFI_FILE_PROTOCOL.Read`: hand up to `len` bytes from the file position
    /// to `sink` as `(offset into the buffer, bytes)`. The position moves only
    /// when all of it succeeded.
    pub(super) fn file_read(
        &mut self,
        this: u64,
        len: u64,
        mut sink: impl FnMut(u64, &[u8]) -> Result<(), u64>,
    ) -> Result<u64, u64> {
        let (disk, vol, file) = self.esp()?.file(this)?;
        let start = file.position;
        let len = file
            .size()
            .checked_sub(start)
            .ok_or(EFI_DEVICE_ERROR)?
            .min(len);
        let mut buf = [0u8; PAGE];
        let mut done = 0;
        while done < len {
            let chunk = &mut buf[..(len - done).min(PAGE as u64) as usize];
            let copied = vol
                .read(disk, file, chunk)
                .map_err(status)
                .and_then(|()| sink(done, chunk));
            if let Err(status) = copied {
                file.position = start;
                return Err(status);
            }
            done += chunk.len() as u64;
        }
        Ok(len)
    }

    pub(super) fn file_position(&mut self, this: u64) -> Result<u64, u64> {
        self.esp()?.file(this).map(|(_, _, file)| file.position)
    }

    /// `EFI_FILE_PROTOCOL.SetPosition`: all ones means the end of the file.
    pub(super) fn set_file_position(&mut self, this: u64, position: u64) -> Result<(), u64> {
        let (_, _, file) = self.esp()?.file(this)?;
        file.position = if position == u64::MAX {
            file.size()
        } else {
            position
        };
        Ok(())
    }

    pub(super) fn block_sector_count(&self) -> u64 {
        self.esp.as_ref().map_or(0, |esp| esp.disk.sector_count())
    }

    /// The disk, provided `len` bytes at `lba` are whole sectors of it.
    fn blocks(&mut self, media: u32, lba: u64, len: u64) -> Result<&mut MountedEsp, u64> {
        let esp = self.esp()?;
        if media != MEDIA_ID {
            return Err(EFI_MEDIA_CHANGED);
        }
        if !len.is_multiple_of(SECTOR_SIZE as u64) {
            return Err(EFI_BAD_BUFFER_SIZE);
        }
        let end = lba.checked_add(len / SECTOR_SIZE as u64);
        if end.is_none_or(|end| end > esp.disk.sector_count()) {
            return Err(EFI_INVALID_PARAMETER);
        }
        Ok(esp)
    }

    /// `EFI_BLOCK_IO_PROTOCOL.ReadBlocks`; `sink` as for [`Self::file_read`].
    pub(super) fn block_read(
        &mut self,
        media: u32,
        lba: u64,
        len: u64,
        mut sink: impl FnMut(u64, &[u8]) -> Result<(), u64>,
    ) -> Result<(), u64> {
        let esp = self.blocks(media, lba, len)?;
        let mut buf = [0u8; PAGE];
        for done in (0..len).step_by(PAGE) {
            let chunk = &mut buf[..(len - done).min(PAGE as u64) as usize];
            esp.disk
                .read_sectors(lba + done / SECTOR_SIZE as u64, chunk)
                .map_err(|_| EFI_DEVICE_ERROR)?;
            sink(done, chunk)?;
        }
        Ok(())
    }

    /// `EFI_BLOCK_IO_PROTOCOL.WriteBlocks`; `source` fills the bytes at the
    /// given offset into the buffer.
    pub(super) fn block_write(
        &mut self,
        media: u32,
        lba: u64,
        len: u64,
        mut source: impl FnMut(u64, &mut [u8]) -> Result<(), u64>,
    ) -> Result<(), u64> {
        let esp = self.blocks(media, lba, len)?;
        let mut buf = [0u8; PAGE];
        for done in (0..len).step_by(PAGE) {
            let chunk = &mut buf[..(len - done).min(PAGE as u64) as usize];
            source(done, chunk)?;
            esp.disk
                .write_sectors(lba + done / SECTOR_SIZE as u64, chunk)
                .map_err(|_| EFI_DEVICE_ERROR)?;
        }
        Ok(())
    }

    pub(super) fn block_flush(&mut self) -> Result<(), u64> {
        self.esp()?.disk.flush().map_err(|_| EFI_DEVICE_ERROR)
    }

    // ---- variables -----------------------------------------------------

    /// After `ExitBootServices` only runtime variables exist for the guest.
    fn visible(&self, variable: &Variable) -> bool {
        self.boot_services_active || variable.attributes & variable_attribute::RUNTIME_ACCESS != 0
    }

    /// Attributes and value of a variable.
    pub fn get_variable(&self, vendor: [u8; 16], name: &[u16]) -> Result<(u32, &[u8]), u64> {
        self.nvram
            .get(&(name.to_vec(), vendor))
            .filter(|variable| self.visible(variable))
            .map(|variable| (variable.attributes, &variable.data[..]))
            .ok_or(EFI_NOT_FOUND)
    }

    /// The variable after the given one in enumeration order; an empty name
    /// starts from the beginning.
    pub(super) fn next_variable(
        &self,
        vendor: [u8; 16],
        name: &[u16],
    ) -> Result<(&[u16], [u8; 16]), u64> {
        if !name.is_empty() && self.get_variable(vendor, name).is_err() {
            return Err(EFI_INVALID_PARAMETER);
        }
        let mut variables = self.nvram.iter();
        if !name.is_empty() {
            variables.find(|((n, v), _)| n == name && *v == vendor);
        }
        variables
            .find(|(_, variable)| self.visible(variable))
            .map(|((name, vendor), _)| (&name[..], *vendor))
            .ok_or(EFI_NOT_FOUND)
    }

    /// Bytes of variable storage in use.
    pub(super) fn variable_storage(&self) -> usize {
        self.nvram
            .iter()
            .map(|((name, _), variable)| name.len() * 2 + variable.data.len())
            .sum()
    }

    /// `QueryVariableInfo`: whether variables can have `attributes`.
    pub(super) fn check_variable_attributes(&self, attributes: u32) -> Result<(), u64> {
        use variable_attribute::*;
        if attributes & !(NON_VOLATILE | ACCESS | APPEND_WRITE) != 0 {
            return Err(EFI_UNSUPPORTED);
        }
        // Runtime access includes boot access, and at runtime nothing else is
        // left.
        let accessible = match attributes & ACCESS {
            ACCESS => true,
            BOOTSERVICE_ACCESS => self.boot_services_active,
            _ => false,
        };
        if accessible {
            Ok(())
        } else {
            Err(EFI_INVALID_PARAMETER)
        }
    }

    /// `SetVariable` (UEFI 2.70 §8.2). Authenticated variables and hardware
    /// error records are not supported.
    pub fn set_variable(
        &mut self,
        vendor: [u8; 16],
        name: &[u16],
        attributes: u32,
        data: &[u8],
    ) -> Result<(), u64> {
        use variable_attribute::*;
        if name.is_empty() {
            return Err(EFI_INVALID_PARAMETER);
        }
        if attributes & !(NON_VOLATILE | ACCESS | APPEND_WRITE) != 0 {
            return Err(EFI_UNSUPPORTED);
        }
        if attributes & ACCESS == RUNTIME_ACCESS {
            return Err(EFI_INVALID_PARAMETER);
        }
        let append = attributes & APPEND_WRITE != 0;
        let attributes = attributes & !APPEND_WRITE;
        let key = (name.to_vec(), vendor);
        let old = self.nvram.get(&key);
        // At runtime only non-volatile runtime variables can change.
        const WRITABLE_AT_RUNTIME: u32 = NON_VOLATILE | RUNTIME_ACCESS;
        if !self.boot_services_active {
            if let Some(old) = old
                && old.attributes & WRITABLE_AT_RUNTIME != WRITABLE_AT_RUNTIME
            {
                return Err(EFI_WRITE_PROTECTED);
            }
            if attributes & ACCESS != 0 && attributes & WRITABLE_AT_RUNTIME != WRITABLE_AT_RUNTIME {
                return Err(EFI_INVALID_PARAMETER);
            }
        }
        if attributes & ACCESS == 0 || (data.is_empty() && !append) {
            return self.nvram.remove(&key).map(drop).ok_or(EFI_NOT_FOUND);
        }
        if old.is_some_and(|old| old.attributes != attributes) {
            return Err(EFI_INVALID_PARAMETER);
        }
        if data.is_empty() {
            return Ok(());
        }

        let old_len = old.map_or(0, |old| old.data.len());
        let kept = if append { old_len } else { 0 };
        let name_len = name.len() * 2;
        if name_len + kept + data.len() > MAX_VARIABLE_SIZE {
            return Err(EFI_INVALID_PARAMETER);
        }
        let freed = old.map_or(0, |_| name_len + old_len);
        if self.variable_storage() - freed + name_len + kept + data.len() > MAX_VARIABLE_STORAGE {
            return Err(EFI_OUT_OF_RESOURCES);
        }
        let variable = self.nvram.entry(key).or_insert(Variable {
            attributes,
            data: Vec::new(),
        });
        variable.data.truncate(kept);
        variable.data.extend_from_slice(data);
        Ok(())
    }
}

impl MountedEsp {
    fn file(&mut self, this: u64) -> Result<(&dyn BlockBackend, &Fat32Volume, &mut FatFile), u64> {
        if this == self.root {
            return Err(EFI_UNSUPPORTED);
        }
        let file = self.files.get_mut(&this).ok_or(EFI_INVALID_PARAMETER)?;
        Ok((self.disk.as_ref(), &self.vol, file))
    }
}

/// How the file protocol reports a file system error.
fn status(error: EspError) -> u64 {
    match error {
        EspError::FileNotFound(_) => EFI_NOT_FOUND,
        EspError::BadFat32(_) | EspError::BadClusterChain => EFI_VOLUME_CORRUPTED,
        _ => EFI_DEVICE_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::variable_attribute::{
        APPEND_WRITE, BOOTSERVICE_ACCESS, NON_VOLATILE, RUNTIME_ACCESS,
    };
    use super::*;

    const RUNTIME: u32 = NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS;
    const BOOT_ONLY: u32 = NON_VOLATILE | BOOTSERVICE_ACCESS;
    const VENDOR: [u8; 16] = EFI_GOP_GUID;

    fn firmware() -> UefiFirmware {
        UefiFirmware::new(PhysMemoryMap::new([(0, 0x10_0000)]))
    }

    fn name(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn variables_append_enumerate_and_delete() {
        let mut fw = firmware();
        let (a, b) = (name("A"), name("B"));
        assert_eq!(fw.set_variable(VENDOR, &b, BOOT_ONLY, &[9]), Ok(()));
        assert_eq!(fw.set_variable(VENDOR, &a, RUNTIME, &[1, 2]), Ok(()));
        assert_eq!(
            fw.set_variable(VENDOR, &a, RUNTIME | APPEND_WRITE, &[3]),
            Ok(())
        );
        assert_eq!(fw.get_variable(VENDOR, &a), Ok((RUNTIME, &[1, 2, 3][..])));
        assert_eq!(fw.variable_storage(), 2 + 3 + 2 + 1);

        assert_eq!(fw.next_variable([0; 16], &[]), Ok((&a[..], VENDOR)));
        assert_eq!(fw.next_variable(VENDOR, &a), Ok((&b[..], VENDOR)));
        assert_eq!(fw.next_variable(VENDOR, &b), Err(EFI_NOT_FOUND));
        assert_eq!(
            fw.next_variable(VENDOR, &name("C")),
            Err(EFI_INVALID_PARAMETER)
        );

        assert_eq!(fw.set_variable(VENDOR, &b, BOOT_ONLY, &[]), Ok(()));
        assert_eq!(
            fw.set_variable(VENDOR, &b, BOOT_ONLY, &[]),
            Err(EFI_NOT_FOUND)
        );
    }

    #[test]
    fn variable_attributes_are_checked() {
        let mut fw = firmware();
        let a = name("A");
        // Authenticated write access, and runtime without boot access.
        for (attributes, status) in [
            (RUNTIME | 0x20, EFI_UNSUPPORTED),
            (RUNTIME_ACCESS, EFI_INVALID_PARAMETER),
        ] {
            assert_eq!(fw.set_variable(VENDOR, &a, attributes, &[1]), Err(status));
        }
        assert_eq!(
            fw.set_variable(VENDOR, &[], RUNTIME, &[1]),
            Err(EFI_INVALID_PARAMETER)
        );
        fw.set_variable(VENDOR, &a, RUNTIME, &[1]).unwrap();
        assert_eq!(
            fw.set_variable(VENDOR, &a, BOOT_ONLY, &[1]),
            Err(EFI_INVALID_PARAMETER)
        );
    }

    #[test]
    fn variable_storage_is_limited_to_what_query_variable_info_reports() {
        let mut fw = firmware();
        let data = vec![0; MAX_VARIABLE_SIZE - 4];
        assert_eq!(
            fw.set_variable(VENDOR, &name("V00"), RUNTIME, &data),
            Err(EFI_INVALID_PARAMETER)
        );
        let stored = (10..99)
            .take_while(|i| {
                fw.set_variable(VENDOR, &name(&i.to_string()), RUNTIME, &data)
                    .is_ok()
            })
            .count();
        assert_eq!(stored, MAX_VARIABLE_STORAGE / MAX_VARIABLE_SIZE);
        assert_eq!(
            fw.set_variable(VENDOR, &name("X"), RUNTIME, &[1]),
            Err(EFI_OUT_OF_RESOURCES)
        );
        // Replacing a value does not count the old one.
        assert_eq!(fw.set_variable(VENDOR, &name("10"), RUNTIME, &data), Ok(()));
    }

    #[test]
    fn boot_variables_disappear_and_volatile_ones_freeze_at_runtime() {
        let mut fw = firmware();
        let (boot, run, volatile) = (name("Boot"), name("Run"), name("Volatile"));
        let volatile_attributes = BOOTSERVICE_ACCESS | RUNTIME_ACCESS;
        fw.set_variable(VENDOR, &boot, BOOT_ONLY, &[1]).unwrap();
        fw.set_variable(VENDOR, &run, RUNTIME, &[2]).unwrap();
        fw.set_variable(VENDOR, &volatile, volatile_attributes, &[3])
            .unwrap();
        fw.exit_boot_services(EFI_HANDLE, fw.map_key()).unwrap();

        assert_eq!(fw.get_variable(VENDOR, &boot), Err(EFI_NOT_FOUND));
        assert_eq!(fw.next_variable(VENDOR, &[]), Ok((&run[..], VENDOR)));
        assert_eq!(fw.set_variable(VENDOR, &run, RUNTIME, &[4]), Ok(()));
        assert_eq!(fw.get_variable(VENDOR, &run), Ok((RUNTIME, &[4][..])));
        for name in [&boot, &volatile] {
            assert_eq!(
                fw.set_variable(VENDOR, name, RUNTIME, &[5]),
                Err(EFI_WRITE_PROTECTED)
            );
        }
    }

    #[test]
    fn console_capture_is_bounded() {
        let mut fw = firmware();
        let line = vec![u16::from(b'x'); 1 << 16];
        for _ in 0..16 {
            assert_eq!(fw.output_string(&line), Ok(()));
        }
        assert_eq!(fw.output_string(&line), Err(EFI_DEVICE_ERROR));
        assert_eq!(fw.console_output().len(), MAX_CONSOLE);
    }

    #[test]
    fn exit_boot_services_needs_the_current_map_key() {
        let mut fw = firmware();
        assert!(fw.memory.open_heap(0x1_0000, 0x1_0000));
        let stale = fw.map_key();
        let pool = fw.allocate_pool(memory_type::LOADER_DATA, 100).unwrap();
        assert_eq!(
            fw.exit_boot_services(EFI_HANDLE, stale),
            Err(EFI_INVALID_PARAMETER.into())
        );
        assert_eq!(fw.free_pool(pool), Ok(()));
        assert_eq!(fw.free_pool(pool), Err(EFI_INVALID_PARAMETER));
        assert!(fw.boot_services_active);
        assert_eq!(fw.exit_boot_services(EFI_HANDLE, fw.map_key()), Ok(()));
        assert!(!fw.boot_services_active);
    }
}
