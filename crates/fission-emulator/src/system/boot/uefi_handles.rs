//! Per-handle UEFI protocol registry and partition `BlockIo` LBA offsets.

use std::collections::BTreeMap;

use crate::system::boot::uefi_services::{EFI_GOP_GUID, EFI_NOT_FOUND};

/// Tracks protocols installed on distinct `EFI_HANDLE`s (e.g. handle `1` for
/// the GPT ESP partition and handle `2` for its parent raw disk) plus the
/// partition base LBA offset for each `EFI_BLOCK_IO_PROTOCOL` interface.
#[derive(Clone, Debug, Default)]
pub struct HandleRegistry {
    handle_protocols: BTreeMap<(u64, [u8; 16]), u64>,
    block_io_part_base_lba: BTreeMap<u64, u64>,
}

impl HandleRegistry {
    pub fn register(&mut self, handle: u64, guid: [u8; 16], iface_addr: u64) {
        self.handle_protocols.insert((handle, guid), iface_addr);
    }

    pub fn set_block_io_lba_offset(&mut self, bio_addr: u64, start_lba: u64) {
        self.block_io_part_base_lba.insert(bio_addr, start_lba);
    }

    pub fn block_io_lba_offset(&self, bio_addr: u64) -> u64 {
        self.block_io_part_base_lba
            .get(&bio_addr)
            .copied()
            .unwrap_or(0)
    }

    pub fn open_on_handle(
        &self,
        handle: u64,
        guid: &[u8; 16],
        global_protocols: &BTreeMap<[u8; 16], u64>,
        gop_addr: u64,
    ) -> Result<u64, u64> {
        if let Some(&addr) = self.handle_protocols.get(&(handle, *guid)) {
            return Ok(addr);
        }
        if handle == 1 {
            if *guid == EFI_GOP_GUID {
                return Ok(gop_addr);
            }
            if let Some(&addr) = global_protocols.get(guid) {
                return Ok(addr);
            }
        }
        Err(EFI_NOT_FOUND)
    }

    pub fn locate_handles(
        &self,
        guid: &[u8; 16],
        global_protocols: &BTreeMap<[u8; 16], u64>,
    ) -> Vec<u64> {
        let mut handles: Vec<u64> = self
            .handle_protocols
            .keys()
            .filter_map(|(h, g)| if g == guid { Some(*h) } else { None })
            .collect();
        if handles.is_empty() && (*guid == EFI_GOP_GUID || global_protocols.contains_key(guid)) {
            handles.push(1);
        }
        handles
    }
}
