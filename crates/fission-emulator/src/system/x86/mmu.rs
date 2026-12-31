//! x86 / x86-64 hardware MMU, multi-level page-table walker, and software TLB.
//!
//! Supports:
//! - `CR0.PG = 0` identity translation (32-bit + A20 gate masking).
//! - 32-bit 2-level paging (4 KiB & 4 MiB PSE).
//! - 32-bit PAE 3-level paging (4 KiB & 2 MiB, NX).
//! - 64-bit 4-level PML4 paging (4 KiB, 2 MiB, 1 GiB, NX, canonical check).
//! - 64-bit 5-level PML5 paging (`CR4.LA57`).
//! - Permission enforcement: `U/S`, `R/W` (with `CR0.WP`), `NX` (`EFER.NXE`), `SMEP`, `SMAP`.
//! - Accessed (A) and Dirty (D) bit writebacks.
//! - TLB invalidation via `invlpg`, `flush_tlb(include_global)`, and `flush_pcid`.

use std::collections::HashMap;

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

const PHYS_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct TlbKey {
    vpn: u64,
    pcid: u16,
}

#[derive(Clone, Copy, Debug)]
struct TlbEntry {
    phys_base: u64,
    /// Number of 4 KiB pages spanned by the backing leaf entry (1, 512, 1024, or 262144).
    span_pages: u64,
    writable: bool,
    user: bool,
    executable: bool,
    global: bool,
    dirty: bool,
}

/// Software TLB + multi-level page-table walker.
#[derive(Default)]
pub struct X86Mmu {
    tlb: HashMap<TlbKey, TlbEntry>,
    pub tlb_hits: u64,
    pub tlb_misses: u64,
}

impl X86Mmu {
    pub fn new() -> Self {
        Self::default()
    }

    /// Invalidate every TLB entry whose backing 4 KiB / 2 MiB / 4 MiB / 1 GiB
    /// page contains `linear_addr` (Intel SDM Vol. 3A §4.10.4.1).
    pub fn invlpg(&mut self, linear_addr: u64) {
        let vpn = linear_addr >> 12;
        self.tlb.retain(|k, v| {
            let mask = !(v.span_pages.saturating_sub(1));
            (k.vpn & mask) != (vpn & mask)
        });
    }

    /// Flush cached translations; keeps global entries unless `include_global` is set.
    pub fn flush_tlb(&mut self, include_global: bool) {
        if include_global {
            self.tlb.clear();
        } else {
            self.tlb.retain(|_, v| v.global);
        }
    }

    pub fn flush_pcid(&mut self, pcid: u16) {
        self.tlb.retain(|k, v| k.pcid != pcid || v.global);
    }

    /// Translate a linear address to physical address, enforcing access permissions.
    pub fn translate(
        &mut self,
        cpu: &X86SystemState,
        bus: &mut SystemBus,
        linear_addr: u64,
        access: AccessType,
        current_rflags: u64,
    ) -> Result<Translation, PageWalkFault> {
        let is_user = cpu.cpl() == 3;
        if (cpu.cr0 & cr0::PG) == 0 {
            let mut phys = if (cpu.msrs.efer & efer::LMA) != 0 {
                linear_addr
            } else {
                linear_addr & 0xFFFF_FFFF
            };
            if !cpu.a20_enabled {
                phys &= !(1u64 << 20);
            }
            return Ok(Translation {
                phys_addr: phys,
                page_size: 4096,
                writable: true,
                user: true,
                executable: true,
                global: false,
            });
        }

        let pcid = if (cpu.cr4 & cr4::PCIDE) != 0 {
            (cpu.cr3 & 0x0FFF) as u16
        } else {
            0
        };
        let key = TlbKey {
            vpn: linear_addr >> 12,
            pcid,
        };
        if let Some(&entry) = self.tlb.get(&key) {
            if (access != AccessType::Write || entry.dirty)
                && check_permissions(
                    cpu,
                    linear_addr,
                    access,
                    is_user,
                    current_rflags,
                    entry.writable,
                    entry.user,
                    entry.executable,
                )
                .is_ok()
            {
                self.tlb_hits += 1;
                return Ok(Translation {
                    phys_addr: entry.phys_base | (linear_addr & 0x0FFF),
                    page_size: 4096,
                    writable: entry.writable,
                    user: entry.user,
                    executable: entry.executable,
                    global: entry.global,
                });
            }
        }
        self.tlb_misses += 1;

        let res = if (cpu.msrs.efer & efer::LMA) != 0 {
            let levels = if (cpu.cr4 & cr4::LA57) != 0 { 5 } else { 4 };
            walk_long_mode(
                cpu,
                bus,
                linear_addr,
                access,
                is_user,
                current_rflags,
                levels,
            )?
        } else if (cpu.cr4 & cr4::PAE) != 0 {
            walk_pae32(cpu, bus, linear_addr, access, is_user, current_rflags)?
        } else {
            walk_legacy32(cpu, bus, linear_addr, access, is_user, current_rflags)?
        };

        // Insert 4 KiB TLB slice carrying backing huge-page span for exact INVLPG.
        // Preserve `dirty = true` once a write has set `PTE_D`.
        self.tlb.insert(
            key,
            TlbEntry {
                phys_base: res.phys_addr & !0x0FFF,
                span_pages: (res.page_size / 4096).max(1),
                writable: res.writable,
                user: res.user,
                executable: res.executable,
                global: res.global && (cpu.cr4 & cr4::PGE) != 0,
                dirty: access == AccessType::Write,
            },
        );
        Ok(res)
    }
}

fn is_canonical(addr: u64, bits: u32) -> bool {
    let shift = 64 - bits;
    (((addr as i64) << shift) >> shift) as u64 == addr
}

#[allow(clippy::too_many_arguments)]
fn check_permissions(
    cpu: &X86SystemState,
    linear_addr: u64,
    access: AccessType,
    is_user: bool,
    current_rflags: u64,
    writable: bool,
    page_user: bool,
    executable: bool,
) -> Result<(), PageWalkFault> {
    let base_err = pf_err::PRESENT
        | if access == AccessType::Write {
            pf_err::WRITE
        } else {
            0
        }
        | if is_user { pf_err::USER } else { 0 }
        | if access == AccessType::Execute {
            pf_err::FETCH
        } else {
            0
        };

    if is_user && !page_user {
        return Err(PageWalkFault {
            linear_addr,
            error_code: base_err,
            reason: "user access to supervisor page",
        });
    }
    if access == AccessType::Write && !writable && (is_user || (cpu.cr0 & cr0::WP) != 0) {
        return Err(PageWalkFault {
            linear_addr,
            error_code: base_err,
            reason: "write to read-only page",
        });
    }
    if access == AccessType::Execute && !executable && (cpu.msrs.efer & efer::NXE) != 0 {
        return Err(PageWalkFault {
            linear_addr,
            error_code: base_err,
            reason: "execute from NX page",
        });
    }
    if !is_user && page_user {
        if access == AccessType::Execute && (cpu.cr4 & cr4::SMEP) != 0 {
            return Err(PageWalkFault {
                linear_addr,
                error_code: base_err,
                reason: "SMEP violation",
            });
        }
        if access != AccessType::Execute
            && (cpu.cr4 & cr4::SMAP) != 0
            && (current_rflags & rflags::AC) == 0
        {
            return Err(PageWalkFault {
                linear_addr,
                error_code: base_err,
                reason: "SMAP violation",
            });
        }
    }
    Ok(())
}

fn rsvd_fault(
    linear_addr: u64,
    access: AccessType,
    is_user: bool,
    reason: &'static str,
) -> PageWalkFault {
    let error_code = pf_err::PRESENT
        | pf_err::RSVD
        | if access == AccessType::Write {
            pf_err::WRITE
        } else {
            0
        }
        | if is_user { pf_err::USER } else { 0 }
        | if access == AccessType::Execute {
            pf_err::FETCH
        } else {
            0
        };
    PageWalkFault {
        linear_addr,
        error_code,
        reason,
    }
}

fn not_present(linear_addr: u64, access: AccessType, is_user: bool) -> PageWalkFault {
    let error_code = if access == AccessType::Write {
        pf_err::WRITE
    } else {
        0
    } | if is_user { pf_err::USER } else { 0 }
        | if access == AccessType::Execute {
            pf_err::FETCH
        } else {
            0
        };
    PageWalkFault {
        linear_addr,
        error_code,
        reason: "page not present",
    }
}

fn walk_legacy32(
    cpu: &X86SystemState,
    bus: &mut SystemBus,
    linear_addr: u64,
    access: AccessType,
    is_user: bool,
    current_rflags: u64,
) -> Result<Translation, PageWalkFault> {
    let va = linear_addr & 0xFFFF_FFFF;
    let pde_addr = (cpu.cr3 & 0xFFFF_F000) + ((va >> 22) * 4);
    let mut pde = u64::from(bus.read_phys_u32(pde_addr));
    if (pde & PTE_P) == 0 {
        return Err(not_present(va, access, is_user));
    }
    let pse = (cpu.cr4 & cr4::PSE) != 0;
    if pse && (pde & PTE_PS) != 0 {
        let writable = (pde & PTE_W) != 0;
        let page_user = (pde & PTE_U) != 0;
        check_permissions(
            cpu,
            va,
            access,
            is_user,
            current_rflags,
            writable,
            page_user,
            true,
        )?;
        let old = pde;
        pde |= PTE_A;
        if access == AccessType::Write {
            pde |= PTE_D;
        }
        if pde != old {
            bus.write_phys_u32(pde_addr, pde as u32);
        }
        let base = (pde & 0xFFC0_0000) | (((pde >> 13) & 0xFF) << 32);
        return Ok(Translation {
            phys_addr: base | (va & 0x003F_FFFF),
            page_size: 4 * 1024 * 1024,
            writable,
            user: page_user,
            executable: true,
            global: (pde & PTE_G) != 0,
        });
    }
    if (pde & PTE_A) == 0 {
        pde |= PTE_A;
        bus.write_phys_u32(pde_addr, pde as u32);
    }
    let pt_base = pde & 0xFFFF_F000;
    let pte_addr = pt_base + (((va >> 12) & 0x3FF) * 4);
    let mut pte = u64::from(bus.read_phys_u32(pte_addr));
    if (pte & PTE_P) == 0 {
        return Err(not_present(va, access, is_user));
    }
    let writable = (pde & PTE_W) != 0 && (pte & PTE_W) != 0;
    let page_user = (pde & PTE_U) != 0 && (pte & PTE_U) != 0;
    check_permissions(
        cpu,
        va,
        access,
        is_user,
        current_rflags,
        writable,
        page_user,
        true,
    )?;
    let old = pte;
    pte |= PTE_A;
    if access == AccessType::Write {
        pte |= PTE_D;
    }
    if pte != old {
        bus.write_phys_u32(pte_addr, pte as u32);
    }
    Ok(Translation {
        phys_addr: (pte & 0xFFFF_F000) | (va & 0x0FFF),
        page_size: 4096,
        writable,
        user: page_user,
        executable: true,
        global: (pte & PTE_G) != 0,
    })
}

fn walk_pae32(
    cpu: &X86SystemState,
    bus: &mut SystemBus,
    linear_addr: u64,
    access: AccessType,
    is_user: bool,
    current_rflags: u64,
) -> Result<Translation, PageWalkFault> {
    let va = linear_addr & 0xFFFF_FFFF;
    let nxe = (cpu.msrs.efer & efer::NXE) != 0;
    let pdpt_addr = (cpu.cr3 & 0xFFFF_FFE0) + ((va >> 30) * 8);
    let pdpte = bus.read_phys_u64(pdpt_addr);
    if (pdpte & PTE_P) == 0 {
        return Err(not_present(va, access, is_user));
    }
    let pd_addr = (pdpte & PHYS_ADDR_MASK) + (((va >> 21) & 0x1FF) * 8);
    let mut pde = bus.read_phys_u64(pd_addr);
    if (pde & PTE_P) == 0 {
        return Err(not_present(va, access, is_user));
    }
    let mut writable = (pde & PTE_W) != 0;
    let mut page_user = (pde & PTE_U) != 0;
    let mut nx = nxe && (pde & PTE_NX) != 0;
    if (pde & PTE_PS) != 0 {
        check_permissions(
            cpu,
            va,
            access,
            is_user,
            current_rflags,
            writable,
            page_user,
            !nx,
        )?;
        let old = pde;
        pde |= PTE_A;
        if access == AccessType::Write {
            pde |= PTE_D;
        }
        if pde != old {
            bus.write_phys_u64(pd_addr, pde);
        }
        return Ok(Translation {
            phys_addr: (pde & 0x000F_FFFF_FFE0_0000) | (va & 0x001F_FFFF),
            page_size: 2 * 1024 * 1024,
            writable,
            user: page_user,
            executable: !nx,
            global: (pde & PTE_G) != 0,
        });
    }
    if (pde & PTE_A) == 0 {
        pde |= PTE_A;
        bus.write_phys_u64(pd_addr, pde);
    }
    let pte_addr = (pde & PHYS_ADDR_MASK) + (((va >> 12) & 0x1FF) * 8);
    let mut pte = bus.read_phys_u64(pte_addr);
    if (pte & PTE_P) == 0 {
        return Err(not_present(va, access, is_user));
    }
    writable &= (pte & PTE_W) != 0;
    page_user &= (pte & PTE_U) != 0;
    nx |= nxe && (pte & PTE_NX) != 0;
    check_permissions(
        cpu,
        va,
        access,
        is_user,
        current_rflags,
        writable,
        page_user,
        !nx,
    )?;
    let old = pte;
    pte |= PTE_A;
    if access == AccessType::Write {
        pte |= PTE_D;
    }
    if pte != old {
        bus.write_phys_u64(pte_addr, pte);
    }
    Ok(Translation {
        phys_addr: (pte & PHYS_ADDR_MASK) | (va & 0x0FFF),
        page_size: 4096,
        writable,
        user: page_user,
        executable: !nx,
        global: (pte & PTE_G) != 0,
    })
}

fn walk_long_mode(
    cpu: &X86SystemState,
    bus: &mut SystemBus,
    linear_addr: u64,
    access: AccessType,
    is_user: bool,
    current_rflags: u64,
    levels: u8,
) -> Result<Translation, PageWalkFault> {
    let va_bits = if levels == 5 { 57 } else { 48 };
    if !is_canonical(linear_addr, va_bits) {
        return Err(PageWalkFault {
            linear_addr,
            error_code: 0,
            reason: "non-canonical address",
        });
    }
    let nxe = (cpu.msrs.efer & efer::NXE) != 0;
    let mut table_phys = cpu.cr3 & PHYS_ADDR_MASK;
    let mut writable = true;
    let mut page_user = true;
    let mut nx = false;

    for level in (1..=levels).rev() {
        let shift = 12 + (level as u32 - 1) * 9;
        let idx = (linear_addr >> shift) & 0x1FF;
        let entry_addr = table_phys + idx * 8;
        let mut entry = bus.read_phys_u64(entry_addr);
        if (entry & PTE_P) == 0 {
            return Err(not_present(linear_addr, access, is_user));
        }
        if !nxe && (entry & PTE_NX) != 0 {
            return Err(rsvd_fault(
                linear_addr,
                access,
                is_user,
                "NX bit set while EFER.NXE=0",
            ));
        }
        if level >= 4 && (entry & PTE_PS) != 0 {
            return Err(rsvd_fault(
                linear_addr,
                access,
                is_user,
                "PS bit reserved in PML4E/PML5E",
            ));
        }
        writable &= (entry & PTE_W) != 0;
        page_user &= (entry & PTE_U) != 0;
        nx |= nxe && (entry & PTE_NX) != 0;

        let is_leaf = level == 1 || ((level == 2 || level == 3) && (entry & PTE_PS) != 0);
        if is_leaf {
            check_permissions(
                cpu,
                linear_addr,
                access,
                is_user,
                current_rflags,
                writable,
                page_user,
                !nx,
            )?;
            let old = entry;
            entry |= PTE_A;
            if access == AccessType::Write {
                entry |= PTE_D;
            }
            if entry != old {
                bus.write_phys_u64(entry_addr, entry);
            }
            let page_size = 1u64 << shift;
            let offset_mask = page_size - 1;
            let base_mask = PHYS_ADDR_MASK & !offset_mask;
            return Ok(Translation {
                phys_addr: (entry & base_mask) | (linear_addr & offset_mask),
                page_size,
                writable,
                user: page_user,
                executable: !nx,
                global: (entry & PTE_G) != 0,
            });
        }
        if (entry & PTE_A) == 0 {
            entry |= PTE_A;
            bus.write_phys_u64(entry_addr, entry);
        }
        table_phys = entry & PHYS_ADDR_MASK;
    }
    Err(not_present(linear_addr, access, is_user))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_mode_4k_2m_1g_nx_wp_smep_and_tlb() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x0040_0000).unwrap();
        let pml4 = 0x1000u64;
        let pdpt = 0x2000u64;
        let pd = 0x3000u64;
        let pt = 0x4000u64;

        // PML4[0] -> PDPT (R/W/U).
        bus.write_phys_u64(pml4, pdpt | PTE_P | PTE_W | PTE_U);
        // PDPT[0] -> PD (R/W/U).
        bus.write_phys_u64(pdpt, pd | PTE_P | PTE_W | PTE_U);
        // PDPT[1] -> 1 GiB huge page at phys 0x4000_0000.
        bus.write_phys_u64(pdpt + 8, 0x4000_0000 | PTE_P | PTE_W | PTE_PS);
        // PD[0] -> PT (R/W/U).
        bus.write_phys_u64(pd, pt | PTE_P | PTE_W | PTE_U);
        // PD[1] -> 2 MiB huge page at phys 0x0020_0000 (NX).
        bus.write_phys_u64(pd + 8, 0x0020_0000 | PTE_P | PTE_W | PTE_PS | PTE_NX);
        // PT[0] -> 4 KiB read-only user page at phys 0x0005_0000.
        bus.write_phys_u64(pt, 0x0005_0000 | PTE_P | PTE_U | PTE_G);

        let mut cpu = X86SystemState::long_mode_flat(pml4);
        let mut mmu = X86Mmu::new();

        // 4 KiB read succeeds and sets Accessed bit.
        let t = mmu
            .translate(&cpu, &mut bus, 0x0123, AccessType::Read, 0)
            .unwrap();
        assert_eq!(t.phys_addr, 0x0005_0123);
        assert_eq!(t.page_size, 4096);
        assert_ne!(bus.read_phys_u64(pt) & PTE_A, 0);

        // Second read hits TLB.
        mmu.translate(&cpu, &mut bus, 0x0456, AccessType::Read, 0)
            .unwrap();
        assert_eq!(mmu.tlb_hits, 1);

        // Supervisor write to read-only page faults when CR0.WP=1.
        let err = mmu
            .translate(&cpu, &mut bus, 0x0123, AccessType::Write, 0)
            .unwrap_err();
        assert_eq!(err.error_code, pf_err::PRESENT | pf_err::WRITE);

        // 2 MiB NX page rejects Execute.
        let err = mmu
            .translate(&cpu, &mut bus, 0x0020_0010, AccessType::Execute, 0)
            .unwrap_err();
        assert_eq!(err.error_code, pf_err::PRESENT | pf_err::FETCH);

        // 1 GiB huge page translates cleanly.
        let t1g = mmu
            .translate(&cpu, &mut bus, 0x4000_1234, AccessType::Write, 0)
            .unwrap();
        assert_eq!(t1g.phys_addr, 0x4000_1234);
        assert_eq!(t1g.page_size, 1 << 30);

        // SMEP blocks supervisor execute from user page.
        cpu.cr4 |= cr4::SMEP;
        let err = mmu
            .translate(&cpu, &mut bus, 0x0100, AccessType::Execute, 0)
            .unwrap_err();
        assert_eq!(err.error_code, pf_err::PRESENT | pf_err::FETCH);

        // Non-canonical address faults.
        assert!(
            mmu.translate(&cpu, &mut bus, 0x0001_0000_0000_0000, AccessType::Read, 0)
                .is_err()
        );

        // Non-global flush keeps global entry; global flush drops it.
        mmu.flush_tlb(false);
        mmu.translate(&cpu, &mut bus, 0x0100, AccessType::Read, 0)
            .unwrap();
        assert_eq!(mmu.tlb_hits, 2);
        mmu.flush_tlb(true);
        mmu.translate(&cpu, &mut bus, 0x0100, AccessType::Read, 0)
            .unwrap();
        assert_eq!(mmu.tlb_hits, 2);
    }

    #[test]
    fn legacy32_and_pae32_walks_work() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x0050_0000).unwrap();
        let mut cpu = X86SystemState::reset_real_mode();
        cpu.cr0 = cr0::PE | cr0::ET | cr0::PG;
        cpu.cr3 = 0x1000;
        cpu.cr4 = cr4::PSE;
        // 4 MiB PSE entry mapping 0x0040_0000 -> 0x0000_0000.
        bus.write_phys_u32(0x1004, (PTE_P | PTE_W | PTE_PS) as u32);
        let mut mmu = X86Mmu::new();
        let t = mmu
            .translate(&cpu, &mut bus, 0x0040_1234, AccessType::Write, 0)
            .unwrap();
        assert_eq!(t.phys_addr, 0x0000_1234);
        assert_eq!(t.page_size, 4 * 1024 * 1024);

        // PAE 2 MiB entry (phys base must be 2 MiB-aligned).
        cpu.cr4 = cr4::PAE;
        cpu.cr3 = 0x2000;
        bus.write_phys_u64(0x2000, 0x3000 | PTE_P);
        bus.write_phys_u64(0x3000, 0x0020_0000 | PTE_P | PTE_W | PTE_PS);
        mmu.flush_tlb(true);
        let t = mmu
            .translate(&cpu, &mut bus, 0x0000_5678, AccessType::Read, 0)
            .unwrap();
        assert_eq!(t.phys_addr, 0x0020_5678);
        assert_eq!(t.page_size, 2 * 1024 * 1024);
    }

    #[test]
    fn tlb_hit_write_after_read_sets_pte_dirty_bit() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x0020_0000).unwrap();
        let cpu = X86SystemState::long_mode_flat(0x1000);
        // PML4[0] -> PDPT 0x2000 -> PD 0x3000 -> PT 0x4000 -> page 0x5000 (writable, A=0, D=0).
        bus.write_phys_u64(0x1000, 0x2000 | PTE_P | PTE_W);
        bus.write_phys_u64(0x2000, 0x3000 | PTE_P | PTE_W);
        bus.write_phys_u64(0x3000, 0x4000 | PTE_P | PTE_W);
        bus.write_phys_u64(0x4000, 0x5000 | PTE_P | PTE_W);

        let mut mmu = X86Mmu::new();
        // Read sets PTE_A=1, leaves PTE_D=0.
        assert_eq!(
            mmu.translate(&cpu, &mut bus, 0x0080, AccessType::Read, 0)
                .unwrap()
                .phys_addr,
            0x5080
        );
        let pte_after_read = bus.read_phys_u64(0x4000);
        assert_ne!(pte_after_read & PTE_A, 0);
        assert_eq!(pte_after_read & PTE_D, 0);

        // First Write after Read must walk & set PTE_D=1 instead of blindly hitting clean TLB entry.
        assert_eq!(
            mmu.translate(&cpu, &mut bus, 0x0080, AccessType::Write, 0)
                .unwrap()
                .phys_addr,
            0x5080
        );
        assert_ne!(bus.read_phys_u64(0x4000) & PTE_D, 0);
        let misses_after_first_write = mmu.tlb_misses;

        // Second Write now hits the dirty TLB entry directly.
        mmu.translate(&cpu, &mut bus, 0x0088, AccessType::Write, 0)
            .unwrap();
        assert_eq!(mmu.tlb_misses, misses_after_first_write);
        assert_eq!(mmu.tlb_hits, 1);
    }

    #[test]
    fn long_mode_rsvd_pf_sets_access_bits_and_rejects_pml4_ps() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let mut cpu = X86SystemState::reset_real_mode();
        cpu.write_cr0(cr0::PE | cr0::PG);
        cpu.write_efer(efer::LME); // NXE=0
        cpu.cr3 = 0x1000;
        cpu.cs = crate::system::x86::regs::SegmentCache::flat_64_code(0x1B, 3); // user CPL=3

        // 1. PML4E with reserved PS bit (bit 7) raises #PF with PRESENT | RSVD | WRITE | USER.
        bus.write_phys_u64(0x1000, 0x2000 | PTE_P | PTE_W | PTE_U | PTE_PS);
        let mut mmu = X86Mmu::new();
        let fault = mmu
            .translate(&cpu, &mut bus, 0x1000, AccessType::Write, 0)
            .unwrap_err();
        assert_eq!(
            fault.error_code,
            pf_err::PRESENT | pf_err::RSVD | pf_err::WRITE | pf_err::USER
        );

        // 2. NX bit while EFER.NXE=0 raises #PF with PRESENT | RSVD | USER | FETCH.
        bus.write_phys_u64(0x1000, 0x2000 | PTE_P | PTE_W | PTE_U | PTE_NX);
        let fault2 = mmu
            .translate(&cpu, &mut bus, 0x1000, AccessType::Execute, 0)
            .unwrap_err();
        assert_eq!(
            fault2.error_code,
            pf_err::PRESENT | pf_err::RSVD | pf_err::USER | pf_err::FETCH
        );
    }

    #[test]
    fn invlpg_evicts_all_cached_slices_of_2m_huge_page() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x0060_0000).unwrap();
        let cpu = X86SystemState::long_mode_flat(0x1000);
        // Map VA 0x0020_0000..0x0040_0000 -> PA 0x0020_0000 (2 MiB huge page).
        // Map VA 0x0040_0000..0x0060_0000 -> PA 0x0040_0000 (adjacent 2 MiB huge page).
        bus.write_phys_u64(0x1000, 0x2000 | PTE_P | PTE_W);
        bus.write_phys_u64(0x2000, 0x3000 | PTE_P | PTE_W);
        bus.write_phys_u64(0x3008, 0x0020_0000 | PTE_P | PTE_W | PTE_PS);
        bus.write_phys_u64(0x3010, 0x0040_0000 | PTE_P | PTE_W | PTE_PS);

        let mut mmu = X86Mmu::new();
        // Cache two distant 4 KiB slices of the first 2 MiB page plus one slice of the second.
        mmu.translate(&cpu, &mut bus, 0x0020_0000, AccessType::Read, 0)
            .unwrap();
        mmu.translate(&cpu, &mut bus, 0x003F_F000, AccessType::Read, 0)
            .unwrap();
        mmu.translate(&cpu, &mut bus, 0x0040_0000, AccessType::Read, 0)
            .unwrap();
        assert_eq!(mmu.tlb_misses, 3);

        // Remap the first 2 MiB huge page to PA 0x0040_0000 and INVLPG only its start.
        bus.write_phys_u64(0x3008, 0x0040_0000 | PTE_P | PTE_W | PTE_PS);
        mmu.invlpg(0x0020_0000);

        // The distant slice 0x003F_F000 MUST have been invalidated and pick up the new PA.
        let t_remapped = mmu
            .translate(&cpu, &mut bus, 0x003F_F010, AccessType::Read, 0)
            .unwrap();
        assert_eq!(t_remapped.phys_addr, 0x005F_F010);
        assert_eq!(mmu.tlb_misses, 4);

        // The adjacent 2 MiB page slice MUST still be a TLB hit.
        let hits_before = mmu.tlb_hits;
        mmu.translate(&cpu, &mut bus, 0x0040_0020, AccessType::Read, 0)
            .unwrap();
        assert_eq!(mmu.tlb_hits, hits_before + 1);
    }
}
