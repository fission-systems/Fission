//! Memory accesses by linear address: translation, page crossings, and what it
//! takes to undo an instruction that faults half way.

use crate::system::bus::SystemBus;
use crate::system::x86::mmu::{AccessType, MemFault, Privilege, X86Mmu, is_canonical};
use crate::system::x86::regs::{X86SystemState, cr0, efer};

const PAGE_SIZE: u64 = 4096;

/// How many of `len` bytes at `linear` lie in its page.
pub(crate) fn bytes_in_page(linear: u64, len: usize) -> usize {
    len.min((PAGE_SIZE - (linear & (PAGE_SIZE - 1))) as usize)
}

struct Undo {
    phys_addr: u64,
    len: u8,
    old: [u8; 16],
}

/// What the current instruction wrote, so that a fault later in the same
/// instruction can put memory back.
#[derive(Default)]
pub(crate) struct AccessJournal {
    undo: Vec<Undo>,
    device_written: bool,
}

impl AccessJournal {
    /// Forget the previous instruction.
    pub(crate) fn restart(&mut self) {
        self.undo.clear();
        self.device_written = false;
    }

    /// Put back every byte the instruction wrote. `false` when it also wrote to
    /// a device, which cannot be taken back. A device it only read is read
    /// again when the instruction restarts, as on hardware.
    pub(crate) fn roll_back(&mut self, bus: &mut SystemBus) -> bool {
        for write in self.undo.drain(..).rev() {
            let old = &write.old[..usize::from(write.len)];
            // Only RAM and ROM are recorded, and a ROM never changed.
            let _ = bus.write_phys_bytes(write.phys_addr, old);
        }
        !std::mem::take(&mut self.device_written)
    }
}

/// Guest memory as one kind of access sees it.
pub(crate) struct LinearMemory<'a> {
    pub cpu: &'a X86SystemState,
    pub mmu: &'a mut X86Mmu,
    pub bus: &'a mut SystemBus,
    pub privilege: Privilege,
    pub rflags: u64,
}

impl LinearMemory<'_> {
    /// Whether an instruction can name the address: canonical in long mode, and
    /// elsewhere within the limit of the flat segments the runner insists on.
    /// The addresses that end there do so at the end of a page.
    fn in_reach(&self, linear: u64) -> bool {
        if (self.cpu.msrs.efer & efer::LMA) != 0 {
            is_canonical(linear)
        } else if (self.cpu.cr0 & cr0::PE) != 0 {
            linear <= u64::from(u32::MAX)
        } else {
            linear <= u64::from(u16::MAX)
        }
    }

    fn translate(&mut self, linear: u64, access: AccessType) -> Result<u64, MemFault> {
        if self.privilege != Privilege::Implicit && !self.in_reach(linear) {
            return Err(MemFault::NonCanonical {
                linear_addr: linear,
            });
        }
        self.mmu
            .translate_as(
                self.cpu,
                self.bus,
                linear,
                access,
                self.privilege,
                self.rflags,
            )
            .map(|found| found.phys_addr)
    }

    /// Check an access without making it. That all of it can be addressed comes
    /// before whether its first page is there.
    pub(crate) fn probe(
        &mut self,
        linear: u64,
        len: usize,
        access: AccessType,
    ) -> Result<(), MemFault> {
        let last = linear.wrapping_add((len as u64).saturating_sub(1));
        if !self.in_reach(last) {
            return Err(MemFault::NonCanonical {
                linear_addr: linear,
            });
        }
        let mut done = 0;
        while done < len {
            let at = linear.wrapping_add(done as u64);
            self.translate(at, access)?;
            done += bytes_in_page(at, len - done);
        }
        Ok(())
    }

    /// Read `buf`, or fault before the first byte is read. A device sees the
    /// widest aligned-to-the-start accesses that fit (8, 4, 2, 1).
    pub(crate) fn read(
        &mut self,
        linear: u64,
        buf: &mut [u8],
        access: AccessType,
    ) -> Result<(), MemFault> {
        if bytes_in_page(linear, buf.len()) < buf.len() {
            self.probe(linear, buf.len(), access)?;
        }
        let mut done = 0;
        while done < buf.len() {
            let at = linear.wrapping_add(done as u64);
            let piece = bytes_in_page(at, buf.len() - done);
            let phys = self.translate(at, access)?;
            let out = &mut buf[done..done + piece];
            if self.bus.read_phys_bytes(phys, out).is_err() {
                for_each_scalar(piece, |offset, size| {
                    let value = self.bus.read_phys(phys + offset as u64, size as u8);
                    out[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
                });
            }
            done += piece;
        }
        Ok(())
    }

    /// Write `data`, or fault before the first byte is written.
    pub(crate) fn write(
        &mut self,
        linear: u64,
        data: &[u8],
        mut journal: Option<&mut AccessJournal>,
    ) -> Result<(), MemFault> {
        if bytes_in_page(linear, data.len()) < data.len() {
            self.probe(linear, data.len(), AccessType::Write)?;
        }
        let mut done = 0;
        while done < data.len() {
            let at = linear.wrapping_add(done as u64);
            let piece = bytes_in_page(at, data.len() - done);
            let phys = self.translate(at, AccessType::Write)?;
            let bytes = &data[done..done + piece];
            if let Some(journal) = journal.as_deref_mut() {
                for (index, chunk) in bytes.chunks(16).enumerate() {
                    let mut undo = Undo {
                        phys_addr: phys + (index * 16) as u64,
                        len: chunk.len() as u8,
                        old: [0; 16],
                    };
                    let old = &mut undo.old[..chunk.len()];
                    if self.bus.read_phys_bytes(undo.phys_addr, old).is_ok() {
                        journal.undo.push(undo);
                    } else {
                        journal.device_written = true;
                    }
                }
            }
            if self.bus.write_phys_bytes(phys, bytes).is_err() {
                for_each_scalar(piece, |offset, size| {
                    let mut raw = [0u8; 8];
                    raw[..size].copy_from_slice(&bytes[offset..offset + size]);
                    self.bus
                        .write_phys(phys + offset as u64, size as u8, u64::from_le_bytes(raw));
                });
            }
            done += piece;
        }
        Ok(())
    }

    pub(crate) fn read_u64(&mut self, linear: u64) -> Result<u64, MemFault> {
        let mut raw = [0u8; 8];
        self.read(linear, &mut raw, AccessType::Read)?;
        Ok(u64::from_le_bytes(raw))
    }
}

/// Cut `len` bytes into the scalars a bus transaction can carry.
fn for_each_scalar(len: usize, mut access: impl FnMut(usize, usize)) {
    let mut done = 0;
    while done < len {
        let size = match len - done {
            8.. => 8,
            4.. => 4,
            2.. => 2,
            _ => 1,
        };
        access(done, size);
        done += size;
    }
}
