//! x86-64 paging: the 4-level page-table walker and the software TLB.
//!
//! - `CR0.PG = 0`: identity translation (32-bit outside long mode).
//! - Long mode: 4-level PML4 paging with 4 KiB, 2 MiB and 1 GiB pages.
//! - Permissions: `U/S`, `R/W` with `CR0.WP`, `NX` with `EFER.NXE`, `SMEP`,
//!   `SMAP` with `RFLAGS.AC`, and the reserved bits of every level.
//! - Accessed and dirty bits, set only by an access that is allowed.
//!
//! Not modelled: 32-bit and PAE paging (an access under them is
//! [`MemFault::Unsupported`], never an identity mapping), 5-level paging and
//! `PCID` (not advertised; their `CR4` bits are reserved), protection keys, and
//! the memory types of `PAT` and the MTRRs, which change no result here.

use crate::system::bus::SystemBus;
use crate::system::x86::regs::{X86SystemState, cr0, cr4, efer, rflags};

const PTE_P: u64 = 1 << 0;
const PTE_W: u64 = 1 << 1;
const PTE_U: u64 = 1 << 2;
const PTE_A: u64 = 1 << 5;
const PTE_D: u64 = 1 << 6;
const PTE_PS: u64 = 1 << 7;
const PTE_G: u64 = 1 << 8;
const PTE_NX: u64 = 1 << 63;

/// Physical address width (`MAXPHYADDR`), as `CPUID` reports it.
pub const PHYS_ADDR_BITS: u32 = 48;
/// Linear address width with 4-level paging.
pub const LINEAR_ADDR_BITS: u32 = 48;

/// The page-frame field of an entry: bits 51 to 12.
const FRAME_FIELD: u64 = 0x000F_FFFF_FFFF_F000;
/// The bits of that field above the physical address width, which are reserved.
const FRAME_RESERVED: u64 = FRAME_FIELD & !((1 << PHYS_ADDR_BITS) - 1);

/// Architectural `#PF` error code bits (Intel SDM Vol. 3A 4.7).
pub mod pf_err {
    pub const PRESENT: u64 = 1 << 0;
    pub const WRITE: u64 = 1 << 1;
    pub const USER: u64 = 1 << 2;
    pub const RSVD: u64 = 1 << 3;
    pub const FETCH: u64 = 1 << 4;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessType {
    Read,
    Write,
    Execute,
}

/// Whose access it is (Intel SDM Vol. 3A 4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Privilege {
    /// An access made at CPL 3.
    User,
    /// An access an instruction makes below CPL 3.
    Supervisor,
    /// The processor's own access to a descriptor table or a TSS: supervisor
    /// whatever the CPL, and never let through SMAP by `RFLAGS.AC`.
    Implicit,
}

impl Privilege {
    /// That of an instruction running at `cpl`.
    pub fn of_level(cpl: u8) -> Self {
        if cpl == 3 {
            Self::User
        } else {
            Self::Supervisor
        }
    }
}

/// Successful linear-to-physical translation result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Translation {
    pub phys_addr: u64,
    pub page_size: u64,
    pub writable: bool,
    pub user: bool,
    pub executable: bool,
    pub global: bool,
}

/// Hardware `#PF` fault with exact error code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("page fault at 0x{linear_addr:X} (err=0x{error_code:X}): {reason}")]
pub struct PageWalkFault {
    pub linear_addr: u64,
    pub error_code: u64,
    pub reason: &'static str,
}

/// Why a linear address could not be accessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MemFault {
    /// `#PF`.
    #[error(transparent)]
    Page(#[from] PageWalkFault),
    /// `#SS(0)` for a stack reference, `#GP(0)` for any other. Outside long mode
    /// it is an address beyond the limit of a flat segment.
    #[error("address 0x{linear_addr:X} is not canonical or beyond the segment limit")]
    NonCanonical { linear_addr: u64 },
    /// Not a guest fault: this machine does not model the paging mode.
    #[error("{0}")]
    Unsupported(&'static str),
}

impl MemFault {
    /// The page fault, when it is one.
    pub fn page(self) -> Option<PageWalkFault> {
        match self {
            Self::Page(fault) => Some(fault),
            Self::NonCanonical { .. } | Self::Unsupported(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct TlbEntry {
    vpn: u64,
    phys_base: u64,
    page_size: u64,
    writable: bool,
    user: bool,
    executable: bool,
    global: bool,
    dirty: bool,
}

/// Entries in the direct-mapped TLB.
const TLB_ENTRIES: usize = 1024;

fn tlb_slot(vpn: u64) -> usize {
    ((vpn ^ (vpn >> 10)) as usize) & (TLB_ENTRIES - 1)
}

/// Software TLB + page-table walker. The TLB holds a fixed number of 4 KiB
/// translations, whatever the guest touches.
pub struct X86Mmu {
    tlb: Vec<Option<TlbEntry>>,
    /// Whether a slice of a large page may be cached, so `INVLPG` has to look
    /// for the others.
    large_pages: bool,
    pub tlb_hits: u64,
    pub tlb_misses: u64,
}

impl Default for X86Mmu {
    fn default() -> Self {
        Self {
            tlb: vec![None; TLB_ENTRIES],
            large_pages: false,
            tlb_hits: 0,
            tlb_misses: 0,
        }
    }
}

impl X86Mmu {
    pub fn new() -> Self {
        Self::default()
    }

    /// `INVLPG`: drop every translation of the page holding `linear_addr`,
    /// whatever its size and whether or not it is global.
    pub fn invlpg(&mut self, linear_addr: u64) {
        let vpn = linear_addr >> 12;
        let slot = &mut self.tlb[tlb_slot(vpn)];
        if slot.is_some_and(|entry| entry.vpn == vpn) {
            *slot = None;
        }
        if self.large_pages {
            for slot in &mut self.tlb {
                if slot.is_some_and(|entry| {
                    let page = !(entry.page_size - 1);
                    (entry.vpn << 12) & page == linear_addr & page
                }) {
                    *slot = None;
                }
            }
        }
    }

    /// Flush cached translations; keeps global entries unless `include_global` is set.
    pub fn flush_tlb(&mut self, include_global: bool) {
        for slot in &mut self.tlb {
            if include_global || slot.is_some_and(|entry| !entry.global) {
                *slot = None;
            }
        }
        if include_global {
            self.large_pages = false;
        }
    }

    /// Translate a linear address for an instruction running at the CPL.
    pub fn translate(
        &mut self,
        cpu: &X86SystemState,
        bus: &mut SystemBus,
        linear_addr: u64,
        access: AccessType,
        current_rflags: u64,
    ) -> Result<Translation, MemFault> {
        let privilege = Privilege::of_level(cpu.cpl());
        self.translate_as(cpu, bus, linear_addr, access, privilege, current_rflags)
    }

    /// [`Self::translate`] with the privilege given rather than taken from the CPL.
    pub fn translate_as(
        &mut self,
        cpu: &X86SystemState,
        bus: &mut SystemBus,
        linear_addr: u64,
        access: AccessType,
        privilege: Privilege,
        current_rflags: u64,
    ) -> Result<Translation, MemFault> {
        let mut found =
            self.translate_untouched(cpu, bus, linear_addr, access, privilege, current_rflags)?;
        if !cpu.a20_enabled {
            found.phys_addr &= !(1u64 << 20);
        }
        Ok(found)
    }

    fn translate_untouched(
        &mut self,
        cpu: &X86SystemState,
        bus: &mut SystemBus,
        linear_addr: u64,
        access: AccessType,
        privilege: Privilege,
        current_rflags: u64,
    ) -> Result<Translation, MemFault> {
        let long_mode = (cpu.msrs.efer & efer::LMA) != 0;
        if long_mode && !is_canonical(linear_addr) {
            return Err(MemFault::NonCanonical { linear_addr });
        }
        if (cpu.cr0 & cr0::PG) == 0 {
            let width = if long_mode { PHYS_ADDR_BITS } else { 32 };
            return Ok(Translation {
                phys_addr: linear_addr & ((1 << width) - 1),
                page_size: 4096,
                writable: true,
                user: true,
                executable: true,
                global: false,
            });
        }
        if !long_mode {
            return Err(MemFault::Unsupported("32-bit paging"));
        }

        let check = AccessCheck {
            cpu,
            linear_addr,
            access,
            privilege,
            access_flag: (current_rflags & rflags::AC) != 0,
        };
        let vpn = linear_addr >> 12;
        // A write through a clean entry walks again, to set the dirty bit.
        if let Some(entry) = self.tlb[tlb_slot(vpn)]
            && entry.vpn == vpn
            && (access != AccessType::Write || entry.dirty)
            && check
                .permitted(entry.writable, entry.user, entry.executable)
                .is_ok()
        {
            self.tlb_hits += 1;
            return Ok(Translation {
                phys_addr: entry.phys_base | (linear_addr & 0x0FFF),
                page_size: entry.page_size,
                writable: entry.writable,
                user: entry.user,
                executable: entry.executable,
                global: entry.global,
            });
        }
        self.tlb_misses += 1;

        let walked = walk(&check, bus);
        self.tlb[tlb_slot(vpn)] = None;
        let (found, dirty) = walked?;
        self.large_pages |= found.page_size > 4096;
        self.tlb[tlb_slot(vpn)] = Some(TlbEntry {
            vpn,
            phys_base: found.phys_addr & !0x0FFF,
            page_size: found.page_size,
            writable: found.writable,
            user: found.user,
            executable: found.executable,
            global: found.global,
            dirty,
        });
        Ok(found)
    }
}

/// Whether bits 63 to 47 of `addr` are all the same.
pub fn is_canonical(addr: u64) -> bool {
    let shift = 64 - LINEAR_ADDR_BITS;
    (((addr << shift) as i64) >> shift) as u64 == addr
}

/// One access, and what decides whether a page lets it through.
struct AccessCheck<'a> {
    cpu: &'a X86SystemState,
    linear_addr: u64,
    access: AccessType,
    privilege: Privilege,
    access_flag: bool,
}

impl AccessCheck<'_> {
    /// The error code bits that describe the access rather than the page.
    fn access_bits(&self) -> u64 {
        let mut bits = 0;
        if self.access == AccessType::Write {
            bits |= pf_err::WRITE;
        }
        if self.privilege == Privilege::User {
            bits |= pf_err::USER;
        }
        // The I/D bit is reported only by a processor that can refuse a fetch.
        let nx = (self.cpu.msrs.efer & efer::NXE) != 0;
        if self.access == AccessType::Execute && (nx || (self.cpu.cr4 & cr4::SMEP) != 0) {
            bits |= pf_err::FETCH;
        }
        bits
    }

    fn fault(&self, page_bits: u64, reason: &'static str) -> MemFault {
        MemFault::Page(PageWalkFault {
            linear_addr: self.linear_addr,
            error_code: page_bits | self.access_bits(),
            reason,
        })
    }

    fn permitted(&self, writable: bool, user_page: bool, executable: bool) -> Result<(), MemFault> {
        let refuse = |reason| Err(self.fault(pf_err::PRESENT, reason));
        let user = self.privilege == Privilege::User;
        if user && !user_page {
            return refuse("user access to supervisor page");
        }
        match self.access {
            AccessType::Write if !writable && (user || (self.cpu.cr0 & cr0::WP) != 0) => {
                return refuse("write to read-only page");
            }
            AccessType::Execute if !executable => return refuse("execute from NX page"),
            _ => {}
        }
        if !user && user_page {
            if self.access == AccessType::Execute {
                if (self.cpu.cr4 & cr4::SMEP) != 0 {
                    return refuse("SMEP violation");
                }
            } else if (self.cpu.cr4 & cr4::SMAP) != 0
                && !(self.access_flag && self.privilege == Privilege::Supervisor)
            {
                return refuse("SMAP violation");
            }
        }
        Ok(())
    }
}

/// The bits that must be zero in a present entry at `level` (1 is the page
/// table), Intel SDM Vol. 3A tables 4-15 to 4-20.
fn reserved_bits(level: u32, entry: u64, nx_enabled: bool) -> u64 {
    let mut reserved = FRAME_RESERVED;
    if !nx_enabled {
        reserved |= PTE_NX;
    }
    if level == 4 {
        reserved |= PTE_PS;
    } else if level > 1 && (entry & PTE_PS) != 0 {
        // Between the PAT bit (12) and the frame of the large page.
        reserved |= ((1 << (12 + (level - 1) * 9)) - 1) & !0x1FFF;
    }
    reserved
}

/// Walk the tables for an access, and set the accessed and dirty bits once it
/// is known to be allowed. Also returns whether the page is now dirty.
fn walk(check: &AccessCheck<'_>, bus: &mut SystemBus) -> Result<(Translation, bool), MemFault> {
    const LEVELS: u32 = 4;
    let nx_enabled = (check.cpu.msrs.efer & efer::NXE) != 0;
    let linear_addr = check.linear_addr;
    let mut table = check.cpu.cr3 & FRAME_FIELD & !FRAME_RESERVED;
    let (mut writable, mut user, mut executable) = (true, true, true);
    let mut path = [(0u64, 0u64); LEVELS as usize];

    for level in (1..=LEVELS).rev() {
        let shift = 12 + (level - 1) * 9;
        let entry_addr = table + ((linear_addr >> shift) & 0x1FF) * 8;
        let entry = bus.read_phys_u64(entry_addr);
        path[(LEVELS - level) as usize] = (entry_addr, entry);
        if (entry & PTE_P) == 0 {
            return Err(check.fault(0, "page not present"));
        }
        if (entry & reserved_bits(level, entry, nx_enabled)) != 0 {
            return Err(check.fault(
                pf_err::PRESENT | pf_err::RSVD,
                "reserved bit set in a paging-structure entry",
            ));
        }
        writable &= (entry & PTE_W) != 0;
        user &= (entry & PTE_U) != 0;
        executable &= (entry & PTE_NX) == 0;
        if level > 1 && (entry & PTE_PS) == 0 {
            table = entry & FRAME_FIELD;
            continue;
        }

        check.permitted(writable, user, executable)?;
        let leaf = (LEVELS - level) as usize;
        for (depth, &(addr, old)) in path[..=leaf].iter().enumerate() {
            let mut new = old | PTE_A;
            if depth == leaf && check.access == AccessType::Write {
                new |= PTE_D;
            }
            if new != old {
                bus.write_phys_u64(addr, new);
            }
        }
        let page_size = 1u64 << shift;
        let offset = page_size - 1;
        let found = Translation {
            phys_addr: (entry & FRAME_FIELD & !offset) | (linear_addr & offset),
            page_size,
            writable,
            user,
            executable,
            global: (entry & PTE_G) != 0 && (check.cpu.cr4 & cr4::PGE) != 0,
        };
        let dirty = check.access == AccessType::Write || (entry & PTE_D) != 0;
        return Ok((found, dirty));
    }
    unreachable!("a level-1 entry always ends the walk")
}

#[cfg(test)]
mod tests {
    use super::*;

    const PML4: u64 = 0x1000;
    const PDPT: u64 = 0x2000;
    const PD: u64 = 0x3000;
    const PT: u64 = 0x4000;
    const TABLE: u64 = PTE_P | PTE_W | PTE_U;

    fn error_code(result: Result<Translation, MemFault>) -> u64 {
        result.unwrap_err().page().expect("a page fault").error_code
    }

    /// `PD[0]` is a page table, `PD[1]` a 2 MiB NX page, `PDPT[1]` a 1 GiB page.
    fn tables() -> (SystemBus, X86SystemState, X86Mmu) {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x0080_0000).unwrap();
        bus.write_phys_u64(PML4, PDPT | TABLE);
        bus.write_phys_u64(PDPT, PD | TABLE);
        bus.write_phys_u64(PDPT + 8, 0x4000_0000 | PTE_P | PTE_W | PTE_PS);
        bus.write_phys_u64(PD, PT | TABLE);
        bus.write_phys_u64(PD + 8, 0x0020_0000 | PTE_P | PTE_W | PTE_PS | PTE_NX);
        (bus, X86SystemState::long_mode_flat(PML4), X86Mmu::new())
    }

    #[test]
    fn long_mode_4k_2m_1g_nx_wp_smep_and_tlb() {
        let (mut bus, mut cpu, mut mmu) = tables();
        // PT[0]: 4 KiB read-only user page at phys 0x0005_0000.
        bus.write_phys_u64(PT, 0x0005_0000 | PTE_P | PTE_U | PTE_G);

        let t = mmu
            .translate(&cpu, &mut bus, 0x0123, AccessType::Read, 0)
            .unwrap();
        assert_eq!((t.phys_addr, t.page_size), (0x0005_0123, 4096));
        assert_ne!(bus.read_phys_u64(PT) & PTE_A, 0);
        mmu.translate(&cpu, &mut bus, 0x0456, AccessType::Read, 0)
            .unwrap();
        assert_eq!(mmu.tlb_hits, 1);

        // Supervisor write to a read-only page faults when CR0.WP=1.
        let denied = mmu.translate(&cpu, &mut bus, 0x0123, AccessType::Write, 0);
        assert_eq!(error_code(denied), pf_err::PRESENT | pf_err::WRITE);
        // 2 MiB NX page rejects Execute.
        let denied = mmu.translate(&cpu, &mut bus, 0x0020_0010, AccessType::Execute, 0);
        assert_eq!(error_code(denied), pf_err::PRESENT | pf_err::FETCH);
        // 1 GiB huge page translates cleanly.
        let t1g = mmu
            .translate(&cpu, &mut bus, 0x4000_1234, AccessType::Write, 0)
            .unwrap();
        assert_eq!((t1g.phys_addr, t1g.page_size), (0x4000_1234, 1 << 30));
        // SMEP blocks supervisor execute from user page.
        cpu.cr4 |= cr4::SMEP;
        let denied = mmu.translate(&cpu, &mut bus, 0x0100, AccessType::Execute, 0);
        assert_eq!(error_code(denied), pf_err::PRESENT | pf_err::FETCH);
        // A non-canonical address is not a page fault.
        assert_eq!(
            mmu.translate(&cpu, &mut bus, 1 << 47, AccessType::Read, 0),
            Err(MemFault::NonCanonical {
                linear_addr: 1 << 47
            })
        );

        // A refused access dropped the entry; a non-global flush keeps a global one.
        mmu.translate(&cpu, &mut bus, 0x0100, AccessType::Read, 0)
            .unwrap();
        let hits = mmu.tlb_hits;
        mmu.flush_tlb(false);
        mmu.translate(&cpu, &mut bus, 0x0100, AccessType::Read, 0)
            .unwrap();
        assert_eq!(mmu.tlb_hits, hits + 1);
        mmu.flush_tlb(true);
        mmu.translate(&cpu, &mut bus, 0x0100, AccessType::Read, 0)
            .unwrap();
        assert_eq!(mmu.tlb_hits, hits + 1);
    }

    #[test]
    fn reserved_bits_fault_with_the_bits_of_the_access() {
        let (mut bus, mut cpu, mut mmu) = tables();
        let reserved = pf_err::PRESENT | pf_err::RSVD;
        // A frame above the physical address width.
        bus.write_phys_u64(PT, 0x5_0000 | 1 << 50 | TABLE);
        let denied = mmu.translate(&cpu, &mut bus, 0, AccessType::Read, 0);
        assert_eq!(error_code(denied), reserved);
        // A 2 MiB page that is not aligned to 2 MiB.
        bus.write_phys_u64(PD + 8, 0x0020_2000 | TABLE | PTE_PS);
        let denied = mmu.translate(&cpu, &mut bus, 0x0020_0000, AccessType::Read, 0);
        assert_eq!(error_code(denied), reserved);
        // PS in the PML4.
        bus.write_phys_u64(PML4 + 8, PDPT | TABLE | PTE_PS);
        let denied = mmu.translate(&cpu, &mut bus, 1 << 39, AccessType::Read, 0);
        assert_eq!(error_code(denied), reserved);
        // NX while EFER.NXE is clear, written from ring 3.
        cpu.msrs.efer &= !efer::NXE;
        cpu.cs.selector = 0x33;
        bus.write_phys_u64(PT, 0x5_0000 | PTE_NX | TABLE);
        let denied = mmu.translate(&cpu, &mut bus, 0, AccessType::Write, 0);
        assert_eq!(error_code(denied), reserved | pf_err::WRITE | pf_err::USER);
        // A fetch is reported as one if NXE or SMEP is set (Vol. 3A 4.7).
        for (smep, fetch) in [(0, 0), (cr4::SMEP, pf_err::FETCH)] {
            cpu.cr4 = (cpu.cr4 & !cr4::SMEP) | smep;
            let denied = mmu.translate(&cpu, &mut bus, 0, AccessType::Execute, 0);
            assert_eq!(error_code(denied), reserved | pf_err::USER | fetch);
        }
    }

    #[test]
    fn a_write_through_a_clean_translation_sets_the_dirty_bit() {
        let (mut bus, cpu, mut mmu) = tables();
        bus.write_phys_u64(PT, 0x5_0000 | TABLE);
        mmu.translate(&cpu, &mut bus, 0, AccessType::Read, 0)
            .unwrap();
        assert_eq!(bus.read_phys_u64(PT) & PTE_D, 0);
        mmu.translate(&cpu, &mut bus, 0, AccessType::Write, 0)
            .unwrap();
        assert_ne!(bus.read_phys_u64(PT) & PTE_D, 0);
    }

    #[test]
    fn invlpg_drops_every_slice_of_a_large_page() {
        let (mut bus, cpu, mut mmu) = tables();
        let read = |mmu: &mut X86Mmu, bus: &mut SystemBus| {
            mmu.translate(&cpu, bus, 0x0020_1000, AccessType::Read, 0)
                .unwrap()
                .phys_addr
        };
        assert_eq!(read(&mut mmu, &mut bus), 0x0020_1000);
        bus.write_phys_u64(PD + 8, 0x0040_0000 | TABLE | PTE_PS);
        mmu.invlpg(0x0020_0000);
        assert_eq!(read(&mut mmu, &mut bus), 0x0040_1000);
    }

    #[test]
    fn paging_outside_long_mode_is_refused() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x1000).unwrap();
        let mut cpu = X86SystemState::reset_real_mode();
        cpu.cr0 = cr0::PE | cr0::ET | cr0::PG;
        assert!(matches!(
            X86Mmu::new().translate(&cpu, &mut bus, 0, AccessType::Read, 0),
            Err(MemFault::Unsupported(_))
        ));
    }
}
