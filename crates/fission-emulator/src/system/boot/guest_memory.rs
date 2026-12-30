//! Guest memory as the code that called the firmware addresses it.
//!
//! Every pointer a UEFI service receives is a linear address of the caller, so
//! it goes through the caller's page tables here before RAM is touched. A
//! service never faults: a NULL pointer, an unmapped or read-only page and
//! anything that is not RAM come back as an error.

use crate::system::boot::uefi_services::EFI_INVALID_PARAMETER;
use crate::system::machine::PcMachine;
use crate::system::x86::AccessType;

pub(super) const PAGE: usize = 4096;

/// Longest UTF-16 string a service accepts, in code units without the NUL. A
/// longer or unterminated one is refused, never cut.
pub(super) const MAX_STRING: u64 = 8192;

/// A guest address that is NULL, not mapped, not writable or not RAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("guest address 0x{0:X} is not accessible memory")]
pub struct BadGuestAddress(pub u64);

/// The status a service reports for a bad pointer argument.
impl From<BadGuestAddress> for u64 {
    fn from(_: BadGuestAddress) -> Self {
        EFI_INVALID_PARAMETER
    }
}

pub(super) struct GuestMemory<'a> {
    pub machine: &'a mut PcMachine,
}

/// `base + offset`; the address space does not wrap.
pub(super) fn offset(base: u64, offset: u64) -> Result<u64, BadGuestAddress> {
    base.checked_add(offset).ok_or(BadGuestAddress(base))
}

impl GuestMemory<'_> {
    fn physical(&mut self, addr: u64, access: AccessType) -> Result<u64, BadGuestAddress> {
        if addr == 0 {
            return Err(BadGuestAddress(addr));
        }
        let m = &mut *self.machine;
        m.mmu
            .translate(&m.cpu, &mut m.bus, addr, access, m.current_rflags)
            .map(|page| page.phys_addr)
            .map_err(|_| BadGuestAddress(addr))
    }

    pub fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BadGuestAddress> {
        let mut done = 0;
        while done < buf.len() {
            let at = offset(addr, done as u64)?;
            let len = (PAGE - at as usize % PAGE).min(buf.len() - done);
            let phys = self.physical(at, AccessType::Read)?;
            self.machine
                .bus
                .read_phys_bytes(phys, &mut buf[done..done + len])
                .map_err(|_| BadGuestAddress(at))?;
            done += len;
        }
        Ok(())
    }

    pub fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), BadGuestAddress> {
        let mut done = 0;
        while done < data.len() {
            let at = offset(addr, done as u64)?;
            let len = (PAGE - at as usize % PAGE).min(data.len() - done);
            let phys = self.physical(at, AccessType::Write)?;
            self.machine
                .bus
                .write_phys_bytes(phys, &data[done..done + len])
                .map_err(|_| BadGuestAddress(at))?;
            done += len;
        }
        Ok(())
    }

    fn array<const N: usize>(&mut self, addr: u64) -> Result<[u8; N], BadGuestAddress> {
        let mut buf = [0; N];
        self.read(addr, &mut buf)?;
        Ok(buf)
    }

    pub fn u64(&mut self, addr: u64) -> Result<u64, BadGuestAddress> {
        self.array(addr).map(u64::from_le_bytes)
    }

    pub fn guid(&mut self, addr: u64) -> Result<[u8; 16], BadGuestAddress> {
        self.array(addr)
    }

    /// The code units of the NUL-terminated string at `addr`, without the NUL.
    pub fn utf16(&mut self, addr: u64) -> Result<Vec<u16>, BadGuestAddress> {
        let mut units = Vec::new();
        for i in 0..=MAX_STRING {
            match u16::from_le_bytes(self.array(offset(addr, i * 2)?)?) {
                0 => return Ok(units),
                unit => units.push(unit),
            }
        }
        Err(BadGuestAddress(addr))
    }

    /// Store `value` unless the optional output pointer is NULL.
    pub fn write_optional(&mut self, addr: u64, value: &[u8]) -> Result<(), BadGuestAddress> {
        if addr == 0 {
            Ok(())
        } else {
            self.write(addr, value)
        }
    }
}
