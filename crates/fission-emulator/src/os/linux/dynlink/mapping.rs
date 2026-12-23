//! Interpreter and ELF64 segment mapping into guest memory.

use super::options::PT_LOAD;
use super::prepare::elf64_machine;
use crate::pcode::page_map::prot;
use crate::pcode::state::MachineState;
use anyhow::{Context, Result};
use fission_loader::loader::LoadedBinary;
use std::path::Path;

#[derive(Debug)]
pub(super) struct MappedInterp {
    /// The lowest address the image occupies.
    pub(super) base: u64,
    /// What was added to its link addresses to put it there: `base` for an
    /// image linked at 0, and 0 for one linked at an address of its own.
    pub(super) bias: u64,
    pub(super) entry: u64,
    pub(super) max_end: u64,
    /// Blake3 of the file the image was mapped from. Empty when the image
    /// came from bytes rather than a host file (see [`map_interpreter`]).
    pub(super) blake3: String,
}

/// Map a host ELF interpreter into guest RAM at `preferred_base` (PIE-friendly).
pub(super) fn map_interpreter(
    state: &mut MachineState,
    path: &Path,
    preferred_base: u64,
    expected_machine: u16,
) -> Result<MappedInterp> {
    let interp_bin =
        LoadedBinary::from_file(path).with_context(|| format!("load interp {}", path.display()))?;
    let data = interp_bin.inner().data.as_slice();
    let mut mapped = map_elf64_segments(
        state,
        data,
        preferred_base,
        expected_machine,
        &path.display().to_string(),
        None,
    )?;
    mapped.blake3 = interp_bin.hash.clone();
    Ok(mapped)
}

pub(super) fn map_elf64_segments(
    state: &mut MachineState,
    data: &[u8],
    preferred_base: u64,
    expected_machine: u16,
    module_name: &str,
    mut occupied_ranges: Option<&mut Vec<(u64, u64, String)>>,
) -> Result<MappedInterp> {
    let machine = elf64_machine(data).context("invalid ELF64 header")?;
    if machine != expected_machine {
        if occupied_ranges.is_none() {
            anyhow::bail!(
                "interpreter architecture mismatch: e_machine={machine}, expected {expected_machine}"
            );
        }
        anyhow::bail!(
            "module `{module_name}` architecture mismatch: e_machine={machine}, expected {expected_machine}"
        );
    }
    let e_entry = super::elf_read::le_u64(data, 24).context("truncated ELF header")?;
    let phoff = super::elf_read::le_u64(data, 32)
        .and_then(|v| usize::try_from(v).ok())
        .context("ELF phoff overflows usize")?;
    let phentsize = usize::from(super::elf_read::le_u16(data, 54).context("truncated ELF header")?);
    let phnum = usize::from(super::elf_read::le_u16(data, 56).context("truncated ELF header")?);
    if phentsize < 56 {
        anyhow::bail!("module `{module_name}` has invalid program-header size {phentsize}");
    }

    let mut headers = Vec::with_capacity(phnum);
    for i in 0..phnum {
        let off = phoff
            .checked_add(
                i.checked_mul(phentsize)
                    .context("program-header offset overflow")?,
            )
            .context("program-header offset overflow")?;
        let end = off
            .checked_add(56)
            .context("program-header bounds overflow")?;
        let ph = data.get(off..end).context("truncated ELF program header")?;
        headers.push((
            super::elf_read::le_u32(ph, 0).context("truncated ELF program header")?,
            super::elf_read::le_u32(ph, 4).context("truncated ELF program header")?,
            super::elf_read::le_u64(ph, 8).context("truncated ELF program header")?,
            super::elf_read::le_u64(ph, 16).context("truncated ELF program header")?,
            super::elf_read::le_u64(ph, 32).context("truncated ELF program header")?,
            super::elf_read::le_u64(ph, 40).context("truncated ELF program header")?,
        ));
    }

    // Prefer ELF preferred vaddrs; if PIE (min vaddr 0), place at preferred_base.
    let mut min_vaddr = u64::MAX;
    for &(p_type, _, _, p_vaddr, _, p_memsz) in &headers {
        if p_type != PT_LOAD {
            continue;
        }
        if p_memsz > 0 {
            min_vaddr = min_vaddr.min(p_vaddr);
        }
    }
    if min_vaddr == u64::MAX {
        anyhow::bail!("module `{module_name}` has no PT_LOAD");
    }
    let bias = if min_vaddr == 0 { preferred_base } else { 0 };

    let mut segments = Vec::new();
    let mut max_end = 0u64;
    for &(p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz) in &headers {
        if p_type != PT_LOAD {
            continue;
        }
        if p_memsz < p_filesz {
            anyhow::bail!("module `{module_name}` PT_LOAD has p_memsz smaller than p_filesz");
        }
        let p_offset = usize::try_from(p_offset).context("segment file offset too large")?;
        let p_filesz = usize::try_from(p_filesz).context("segment file size too large")?;
        let file_end = p_offset
            .checked_add(p_filesz)
            .context("segment file range overflow")?;
        if file_end > data.len() {
            anyhow::bail!("module `{module_name}` PT_LOAD extends past end of file");
        }
        let guest_va = p_vaddr
            .checked_add(bias)
            .context("segment address overflow")?;
        let seg_end = guest_va
            .checked_add(p_memsz)
            .filter(|end| *end <= 1 << 47)
            .context("segment does not fit the address space")?;
        if let Some(existing) = occupied_ranges.as_deref() {
            for &(o_start, o_end, ref owner) in existing {
                if guest_va < o_end && o_start < seg_end {
                    anyhow::bail!(
                        "shared library `{module_name}` segment [0x{guest_va:X}, 0x{seg_end:X}) overlaps `{owner}` [0x{o_start:X}, 0x{o_end:X})"
                    );
                }
            }
        }
        max_end = max_end.max(seg_end);
        let mut page_prot = prot::VALID | prot::READ;
        if p_flags & 2 != 0 {
            page_prot |= prot::WRITE;
        }
        if p_flags & 1 != 0 {
            page_prot |= prot::EXEC;
        }
        segments.push((
            guest_va,
            p_memsz,
            seg_end,
            page_prot,
            &data[p_offset..file_end],
        ));
    }

    let mut staged = state.clone();
    for (guest_va, p_memsz, seg_end, page_prot, bytes) in segments {
        staged
            .load_image_range(guest_va, p_memsz, bytes)
            .with_context(|| format!("map segment of `{module_name}` at 0x{guest_va:X}"))?;
        staged
            .page_map
            .map_region(guest_va, p_memsz, page_prot, false);
        if let Some(existing) = occupied_ranges.as_deref_mut() {
            existing.push((guest_va, seg_end, module_name.to_string()));
        }
    }
    *state = staged;

    Ok(MappedInterp {
        base: if bias != 0 { bias } else { min_vaddr },
        bias,
        entry: e_entry.saturating_add(bias),
        max_end,
        blake3: String::new(),
    })
}
