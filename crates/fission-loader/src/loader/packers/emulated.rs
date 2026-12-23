//! Emulated unpacking: the typed memory dump an emulator produces and the
//! rebuild of a loadable image from it.
//!
//! The emulator never touches loader facts and the loader never drives the
//! emulator. The emulator fills an [`EmulatedUnpackResult`] (memory regions,
//! OEP evidence, observed import slots); [`derived_from_emulated`] turns that
//! into a [`DerivedImage`] the CLI can load like a statically unpacked one.

use super::{DerivedImage, UnpackProvenance};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Bump when a field changes meaning.
pub const EMULATED_UNPACK_SCHEMA_VERSION: u32 = 1;

/// One mapped region captured after the unpacking stub reached its OEP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmulatedRegion {
    /// Guest virtual start address (page-aligned).
    pub start: u64,
    /// Length in bytes (page-aligned).
    pub len: u64,
    /// Guest protection bits at dump time (emulator `prot` bits).
    pub prot: u8,
    pub bytes: Vec<u8>,
}

/// The longest DLL or symbol name an import keeps. The dumped program chooses
/// the names, and every slot carries its own.
pub const MAX_IMPORT_NAME_LEN: usize = 1024;

/// A resolved import pointer the stub stored into the image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedImport {
    /// Guest address of the slot the resolved pointer was written to.
    pub slot_address: u64,
    pub symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
}

impl ObservedImport {
    /// Whether both names are within [`MAX_IMPORT_NAME_LEN`].
    pub fn names_fit(&self) -> bool {
        self.symbol.len() <= MAX_IMPORT_NAME_LEN
            && self
                .module
                .as_ref()
                .is_none_or(|module| module.len() <= MAX_IMPORT_NAME_LEN)
    }
}

/// Why the emulator stopped at the recorded OEP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OepEvidence {
    /// Entry PC of the block that jumped to the OEP.
    pub transfer_from: u64,
    /// The OEP candidate.
    pub target: u64,
    /// How many pages had been written when the candidate was taken.
    pub dirty_pages: u64,
    /// Number of nested stub layers seen (1 for a single packer stub).
    pub layers: u32,
}

/// The emulator's typed result for one emulated-unpack run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmulatedUnpackResult {
    pub schema_version: u32,
    pub oep: u64,
    pub oep_evidence: OepEvidence,
    pub regions: Vec<EmulatedRegion>,
    pub imports: Vec<ObservedImport>,
    pub instructions_executed: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmulatedRebuildError {
    UnsupportedSchema(u32),
    UnsupportedFormat,
    Malformed(String),
    TooLarge(u64),
    UnsupportedTarget(String),
}

impl fmt::Display for EmulatedRebuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchema(v) => {
                write!(f, "unsupported emulated unpack result schema {v}")
            }
            Self::UnsupportedFormat => {
                write!(f, "emulated unpack rebuild supports ELF and PE inputs only")
            }
            Self::Malformed(why) => write!(f, "malformed emulated dump: {why}"),
            Self::TooLarge(size) => write!(f, "emulated dump rebuild exceeds {size} bytes"),
            Self::UnsupportedTarget(why) => write!(f, "unsupported emulated target: {why}"),
        }
    }
}

impl std::error::Error for EmulatedRebuildError {}

/// Rebuild a loadable image from an emulated memory dump.
pub fn derived_from_emulated(
    packed: &[u8],
    result: &EmulatedUnpackResult,
) -> Result<DerivedImage, EmulatedRebuildError> {
    if result.schema_version != EMULATED_UNPACK_SCHEMA_VERSION {
        return Err(EmulatedRebuildError::UnsupportedSchema(
            result.schema_version,
        ));
    }
    let (bytes, target, mut limitations) = if packed.starts_with(b"\x7fELF") {
        rebuild_elf(packed, result)?
    } else if packed.starts_with(b"MZ") {
        rebuild_pe(packed, result)?
    } else {
        return Err(EmulatedRebuildError::UnsupportedFormat);
    };
    limitations.extend(result.limitations.iter().cloned());
    limitations.sort();
    limitations.dedup();
    let provenance = UnpackProvenance {
        packer: "emulated".to_string(),
        method: "emulation".to_string(),
        target,
        packed_hash: fission_util::blake3::hash(packed).to_hex().to_string(),
        packed_size: packed.len() as u64,
        derived_size: bytes.len() as u64,
        oep: Some(result.oep),
        instructions_executed: Some(result.instructions_executed),
        limitations,
    };
    Ok(DerivedImage { bytes, provenance })
}

/// Read bytes from dumped regions, zero-filling any holes.
struct DumpView<'a> {
    regions: &'a [EmulatedRegion],
}

impl<'a> DumpView<'a> {
    fn new(regions: &'a [EmulatedRegion]) -> Result<Self, EmulatedRebuildError> {
        for r in regions {
            let len = usize::try_from(r.len)
                .map_err(|_| EmulatedRebuildError::Malformed("region length overflow".into()))?;
            if r.bytes.len() != len {
                return Err(EmulatedRebuildError::Malformed(format!(
                    "region at {:#x} declares {len} bytes but carries {}",
                    r.start,
                    r.bytes.len()
                )));
            }
        }
        Ok(Self { regions })
    }

    fn sorted_regions(&self) -> Vec<&EmulatedRegion> {
        let mut out: Vec<&EmulatedRegion> = self.regions.iter().collect();
        out.sort_by_key(|r| r.start);
        out
    }

    /// Read `len` bytes, zero-filling gaps.
    fn read(&self, addr: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let end = addr.saturating_add(len as u64);
        for r in self.sorted_regions() {
            let r_end = r.start.saturating_add(r.len);
            if r_end <= addr || r.start >= end {
                continue;
            }
            let from = addr.max(r.start);
            let to = end.min(r_end);
            let dst = (from - addr) as usize;
            let src = (from - r.start) as usize;
            let n = (to - from) as usize;
            out[dst..dst + n].copy_from_slice(&r.bytes[src..src + n]);
        }
        out
    }
}

fn rd16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn rd32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn rd64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}
fn wr32(b: &mut [u8], at: usize, v: u32) -> Result<(), EmulatedRebuildError> {
    b.get_mut(at..at + 4)
        .ok_or_else(|| EmulatedRebuildError::Malformed(format!("write at {at:#x}")))?
        .copy_from_slice(&v.to_le_bytes());
    Ok(())
}
fn wr64(b: &mut [u8], at: usize, v: u64) -> Result<(), EmulatedRebuildError> {
    b.get_mut(at..at + 8)
        .ok_or_else(|| EmulatedRebuildError::Malformed(format!("write at {at:#x}")))?
        .copy_from_slice(&v.to_le_bytes());
    Ok(())
}
fn align_up(v: u64, a: u64) -> u64 {
    if a <= 1 { v } else { v.div_ceil(a) * a }
}

/// Rebuild a Linux ELF from the memory dump. The original ELF header and
/// program headers are read from the dump itself (UPX-family ELF stubs
/// decompress them into the first segment); section headers, symbol tables
/// and debug info are not in memory and are left out.
fn rebuild_elf(
    packed: &[u8],
    result: &EmulatedUnpackResult,
) -> Result<(Vec<u8>, String, Vec<String>), EmulatedRebuildError> {
    let view = DumpView::new(&result.regions)?;
    let mut candidates: Vec<(u64, &[u8])> = view
        .sorted_regions()
        .into_iter()
        .filter(|r| r.bytes.starts_with(b"\x7fELF"))
        .map(|r| (r.start, r.bytes.as_slice()))
        .collect();
    if candidates.is_empty() {
        return Err(EmulatedRebuildError::Malformed(
            "no ELF header found in dumped regions".into(),
        ));
    }
    // UPX-family stubs write the original header at the image base, which is
    // the lowest mapped region for a packed executable.
    candidates.sort_by_key(|(start, _)| *start);
    let (header_mem, _) = candidates[0];
    let ident = view.read(header_mem, 64);
    if ident.len() < 52 || &ident[..4] != b"\x7fELF" {
        return Err(EmulatedRebuildError::Malformed(
            "ELF header truncated in dump".into(),
        ));
    }
    let class = ident[4];
    let data = ident[5];
    if data != 1 {
        return Err(EmulatedRebuildError::UnsupportedTarget(
            "big-endian ELF emulated rebuild".into(),
        ));
    }
    let is64 = match class {
        1 => false,
        2 => true,
        _ => {
            return Err(EmulatedRebuildError::Malformed("bad ELF class".into()));
        }
    };
    let (phoff, phentsize, phnum, ehsize, min_ehdr) = if is64 {
        (
            rd64(&ident, 0x20)
                .ok_or_else(|| EmulatedRebuildError::Malformed("ELF64 header truncated".into()))?
                as usize,
            rd16(&ident, 0x36).unwrap_or(0) as usize,
            rd16(&ident, 0x38).unwrap_or(0) as usize,
            rd16(&ident, 0x34).unwrap_or(0) as usize,
            64usize,
        )
    } else {
        (
            rd32(&ident, 0x1c)
                .ok_or_else(|| EmulatedRebuildError::Malformed("ELF32 header truncated".into()))?
                as usize,
            rd16(&ident, 0x2a).unwrap_or(0) as usize,
            rd16(&ident, 0x2c).unwrap_or(0) as usize,
            rd16(&ident, 0x28).unwrap_or(0) as usize,
            52usize,
        )
    };
    let expected_ent = if is64 { 56 } else { 32 };
    if phentsize != expected_ent || phnum == 0 || phoff == 0 {
        return Err(EmulatedRebuildError::Malformed(
            "dumped ELF has no usable program header table".into(),
        ));
    }
    let ph_end = phoff
        .checked_add(
            phnum
                .checked_mul(phentsize)
                .ok_or_else(|| EmulatedRebuildError::Malformed("phdr table overflow".into()))?,
        )
        .ok_or_else(|| EmulatedRebuildError::Malformed("phdr table overflow".into()))?;
    let header_len = ph_end.max(ehsize).max(min_ehdr);
    let ceiling = super::upx::max_unpacked_size(packed.len());
    if header_len > ceiling {
        return Err(EmulatedRebuildError::TooLarge(header_len as u64));
    }
    let header = view.read(header_mem, header_len);

    // Collect each PT_LOAD's destination and source.
    struct Load {
        offset: usize,
        vaddr: u64,
        filesz: usize,
    }
    let mut loads = Vec::new();
    let mut copied = 0usize;
    for i in 0..phnum {
        let at = phoff + i * phentsize;
        let p_type = rd32(&header, at).unwrap_or(0);
        if p_type != 1 {
            continue;
        }
        let (offset, vaddr, filesz, memsz) = if is64 {
            (
                rd64(&header, at + 0x08).unwrap_or(0),
                rd64(&header, at + 0x10).unwrap_or(0),
                rd64(&header, at + 0x20).unwrap_or(0),
                rd64(&header, at + 0x28).unwrap_or(0),
            )
        } else {
            (
                u64::from(rd32(&header, at + 4).unwrap_or(0)),
                u64::from(rd32(&header, at + 8).unwrap_or(0)),
                u64::from(rd32(&header, at + 16).unwrap_or(0)),
                u64::from(rd32(&header, at + 20).unwrap_or(0)),
            )
        };
        if memsz == 0 {
            continue;
        }
        let offset =
            usize::try_from(offset).map_err(|_| EmulatedRebuildError::TooLarge(u64::MAX))?;
        let filesz =
            usize::try_from(filesz).map_err(|_| EmulatedRebuildError::TooLarge(u64::MAX))?;
        // Bound where each segment ends and how much all of them copy.
        let file_end = offset.saturating_add(filesz);
        copied = copied.saturating_add(filesz);
        if file_end > ceiling || copied > ceiling {
            return Err(EmulatedRebuildError::TooLarge(file_end.max(copied) as u64));
        }
        loads.push(Load {
            offset,
            vaddr,
            filesz,
        });
    }
    if loads.is_empty() {
        return Err(EmulatedRebuildError::Malformed(
            "dumped ELF has no PT_LOAD segments".into(),
        ));
    }
    let file_len = loads
        .iter()
        .map(|l| l.offset + l.filesz)
        .max()
        .unwrap_or(0)
        .max(header_len);
    if file_len > ceiling {
        return Err(EmulatedRebuildError::TooLarge(file_len as u64));
    }
    let mut out = vec![0u8; file_len];
    for l in &loads {
        if l.filesz == 0 {
            continue;
        }
        let bytes = view.read(l.vaddr, l.filesz);
        out[l.offset..l.offset + l.filesz].copy_from_slice(&bytes);
    }
    // The file header comes from the dumped memory at the first segment's
    // offset-0 address (normally the lowest PT_LOAD), or the region holding
    // the ELF magic.
    out[..header_len].copy_from_slice(&header);
    // Patch the entry to the OEP the emulator actually reached.
    if is64 {
        wr64(&mut out, 0x18, result.oep)?;
        out[0x28..0x30].fill(0); // e_shoff
        out[0x3c..0x40].fill(0); // e_shnum, e_shstrndx
    } else {
        wr32(&mut out, 0x18, result.oep as u32)?;
        out[0x20..0x24].fill(0); // e_shoff
        out[0x30..0x34].fill(0); // e_shnum, e_shstrndx
    }
    let target = if is64 {
        "linux/amd64".to_string()
    } else {
        "linux/i386".to_string()
    };
    let limitations = vec![
        "emulated ELF dump: section headers, symbol tables and debug info are not in memory and were not carried over".to_string(),
    ];
    Ok((out, target, limitations))
}

#[derive(Debug, Clone)]
struct ImportRun<'a> {
    module: &'a str,
    slots: Vec<(u64, &'a str)>,
}

fn split_import_runs<'a>(imports: &[&'a ObservedImport], ptr_size: u64) -> Vec<ImportRun<'a>> {
    let mut sorted: Vec<(u64, &str, &str)> = imports
        .iter()
        .map(|imp| {
            (
                imp.slot_address,
                imp.module.as_deref().unwrap_or("unknown.dll"),
                imp.symbol.as_str(),
            )
        })
        .collect();
    sorted.sort_by_key(|(slot, _, _)| *slot);
    sorted.dedup_by_key(|(slot, _, _)| *slot);
    let mut runs: Vec<ImportRun> = Vec::new();
    for (slot, module, symbol) in sorted {
        match runs.last_mut() {
            Some(run)
                if run.module.eq_ignore_ascii_case(module)
                    && run
                        .slots
                        .last()
                        .is_some_and(|(last, _)| last.saturating_add(ptr_size) == slot) =>
            {
                run.slots.push((slot, symbol));
            }
            _ => runs.push(ImportRun {
                module,
                slots: vec![(slot, symbol)],
            }),
        }
    }
    runs
}

/// An import by ordinal is recorded as `Ordinal_N`.
fn import_ordinal(symbol: &str) -> Option<u16> {
    symbol.strip_prefix("Ordinal_")?.parse().ok()
}

fn rebuild_pe(
    packed: &[u8],
    result: &EmulatedUnpackResult,
) -> Result<(Vec<u8>, String, Vec<String>), EmulatedRebuildError> {
    let view = DumpView::new(&result.regions)?;
    if packed.len() < 64 || &packed[..2] != b"MZ" {
        return Err(EmulatedRebuildError::Malformed(
            "packed PE header missing".into(),
        ));
    }
    let lfanew = rd32(packed, 0x3c)
        .ok_or_else(|| EmulatedRebuildError::Malformed("PE e_lfanew missing".into()))?
        as usize;
    let nt = packed
        .get(lfanew..)
        .ok_or_else(|| EmulatedRebuildError::Malformed("PE NT header outside file".into()))?;
    if nt.get(..4) != Some(b"PE\0\0") {
        return Err(EmulatedRebuildError::Malformed(
            "packed file has no PE signature".into(),
        ));
    }
    let nsections = rd16(nt, 6).unwrap_or(0) as usize;
    let opt_size = rd16(nt, 20).unwrap_or(0) as usize;
    let opt = nt
        .get(24..24 + opt_size)
        .ok_or_else(|| EmulatedRebuildError::Malformed("PE optional header truncated".into()))?;
    let pe64 = match rd16(opt, 0) {
        Some(0x20b) => true,
        Some(0x10b) => false,
        _ => {
            return Err(EmulatedRebuildError::Malformed(
                "unknown PE optional header magic".into(),
            ));
        }
    };
    let image_base = if pe64 {
        rd64(opt, 24).unwrap_or(0)
    } else {
        u64::from(rd32(opt, 28).unwrap_or(0))
    };
    // The packed header is untrusted and alignments pad the output: take them
    // only in the range a linker emits.
    let alignment = |at: usize, min: u64, max: u64| {
        let value = u64::from(rd32(opt, at).unwrap_or(0));
        if value.is_power_of_two() && (min..=max).contains(&value) {
            value
        } else {
            min
        }
    };
    let section_align = alignment(32, 0x1000, 0x10_0000);
    let file_align = alignment(36, 0x200, 0x1_0000);
    let dirs_off = if pe64 { 24 + 112 } else { 24 + 96 };
    let dirs_count = rd32(nt, dirs_off - 4).unwrap_or(0).min(16) as usize;
    let dirs_at = lfanew + dirs_off;
    let old_sections = nt
        .get(24 + opt_size..24 + opt_size + nsections * 40)
        .ok_or_else(|| EmulatedRebuildError::Malformed("PE section table truncated".into()))?;

    let mut first_va: Option<u64> = None;
    for k in 0..nsections {
        let s = &old_sections[k * 40..k * 40 + 40];
        let vsize = rd32(s, 8).unwrap_or(0);
        let va = rd32(s, 12).unwrap_or(0);
        if vsize > 0 && (first_va.is_none() || u64::from(va) < first_va.unwrap()) {
            first_va = Some(u64::from(va));
        }
    }
    let first_va = first_va.unwrap_or(0x1000);
    let image_start = image_base
        .checked_add(first_va)
        .ok_or_else(|| EmulatedRebuildError::Malformed("PE image address overflow".into()))?;
    let image_end = result
        .regions
        .iter()
        .filter(|r| r.start >= image_base && r.start < image_start.saturating_add(1 << 32))
        .map(|r| r.start.saturating_add(r.len))
        .max()
        .ok_or_else(|| EmulatedRebuildError::Malformed("no dumped PE image regions".into()))?;
    if image_end <= image_start {
        return Err(EmulatedRebuildError::Malformed(
            "dumped PE image has no section bytes".into(),
        ));
    }
    let ceiling = super::upx::max_unpacked_size(packed.len());
    let image_vsize = image_end - image_start;
    if image_vsize > ceiling as u64 {
        return Err(EmulatedRebuildError::TooLarge(image_vsize));
    }
    let mut image_bytes = view.read(image_start, image_vsize as usize);
    let ptr_size: u64 = if pe64 { 8 } else { 4 };

    // Group observed slot writes into contiguous runs per module. The runs
    // borrow the names, so a name shared by many slots is not copied here.
    let (in_image, over_long): (Vec<&ObservedImport>, Vec<&ObservedImport>) = result
        .imports
        .iter()
        .filter(|i| i.slot_address >= image_start && i.slot_address < image_end)
        .partition(|i| i.names_fit());
    let runs = split_import_runs(&in_image, ptr_size);
    let mut limitations = vec![
        "emulated PE dump: header/section table rebuilt around the dumped image; original section names and non-import data directories were not restored".to_string(),
        "emulated PE dump: base relocations not restored; the image is valid at its preferred base only".to_string(),
    ];
    if !over_long.is_empty() {
        limitations.push(format!(
            "emulated PE dump: {} import slot(s) named longer than {MAX_IMPORT_NAME_LEN} bytes were not written",
            over_long.len()
        ));
    }
    if in_image.iter().any(|i| i.module.is_none()) {
        limitations.push(
            "emulated PE dump: some observed import slots had no recorded DLL; they are grouped under unknown.dll"
                .to_string(),
        );
    }

    // Refuse an import section past the ceiling before any name is copied.
    let name_bytes: u64 = runs
        .iter()
        .map(|run| {
            let symbols: usize = run.slots.iter().map(|(_, symbol)| symbol.len()).sum();
            (run.module.len() + symbols) as u64
        })
        .sum();
    if name_bytes > ceiling as u64 {
        return Err(EmulatedRebuildError::TooLarge(name_bytes));
    }

    // Build .idata contents (descriptors + ILTs + hint/name entries + names).
    let idata_rva = align_up(image_end - image_base, section_align);
    let image_rva = first_va;
    let mut idata: Vec<u8> = Vec::new();
    if !runs.is_empty() && dirs_count > 1 {
        idata.resize((runs.len() + 1) * 20, 0);
        let mut ilt_offsets = Vec::with_capacity(runs.len());
        for run in &runs {
            ilt_offsets.push(idata.len());
            idata.resize(idata.len() + (run.slots.len() + 1) * ptr_size as usize, 0);
        }
        let mut name_offsets = Vec::with_capacity(runs.len());
        for run in &runs {
            name_offsets.push(idata.len());
            idata.extend_from_slice(run.module.as_bytes());
            idata.push(0);
            if idata.len() % 2 == 1 {
                idata.push(0);
            }
        }
        // What each lookup-table entry holds: an ordinal with the high bit
        // set, or the RVA of a hint/name entry.
        let ordinal_flag: u64 = if pe64 { 1 << 63 } else { 1 << 31 };
        let mut thunks: Vec<Vec<u64>> = Vec::with_capacity(runs.len());
        for run in &runs {
            let mut per_run = Vec::with_capacity(run.slots.len());
            for (_, symbol) in &run.slots {
                if let Some(ordinal) = import_ordinal(symbol) {
                    per_run.push(ordinal_flag | u64::from(ordinal));
                    continue;
                }
                while idata.len() % 2 == 1 {
                    idata.push(0);
                }
                per_run.push(u64::from((idata_rva + idata.len() as u64) as u32));
                idata.extend_from_slice(&0u16.to_le_bytes());
                idata.extend_from_slice(symbol.as_bytes());
                idata.push(0);
            }
            thunks.push(per_run);
        }
        for (gi, run) in runs.iter().enumerate() {
            let desc = gi * 20;
            let ilt_rva = idata_rva + ilt_offsets[gi] as u64;
            let name_rva = idata_rva + name_offsets[gi] as u64;
            let first_thunk = run.slots[0].0 - image_base;
            wr32(&mut idata, desc, ilt_rva as u32)?;
            wr32(&mut idata, desc + 12, name_rva as u32)?;
            wr32(&mut idata, desc + 16, first_thunk as u32)?;
            for (si, (slot, _symbol)) in run.slots.iter().enumerate() {
                let value = thunks[gi][si];
                let at = ilt_offsets[gi] + si * ptr_size as usize;
                if pe64 {
                    wr64(&mut idata, at, value)?;
                } else {
                    wr32(&mut idata, at, value as u32)?;
                }
                // The rebuilt IAT slot holds the same value, so the image is
                // coherent even before a loader resolves it.
                let slot_off = (slot - image_start) as usize;
                if pe64 {
                    wr64(&mut image_bytes, slot_off, value)?;
                } else {
                    wr32(&mut image_bytes, slot_off, value as u32)?;
                }
            }
        }
        // Null terminator descriptor stays zero.
    } else if !runs.is_empty() {
        limitations.push(
            "emulated PE dump: header has no import data-directory slot; imports not written"
                .to_string(),
        );
    }
    let idata_vsize = idata.len() as u64;
    if idata.len() > ceiling {
        return Err(EmulatedRebuildError::TooLarge(idata_vsize));
    }

    // Build the new header + section table.
    let total_sections = if idata.is_empty() { 1usize } else { 2usize };
    let table_off = lfanew + 24 + opt_size;
    let headers_len = table_off + total_sections * 40;
    let headers_len = align_up(headers_len as u64, file_align) as usize;
    if headers_len > ceiling as usize {
        return Err(EmulatedRebuildError::TooLarge(headers_len as u64));
    }
    let mut out = vec![0u8; headers_len];
    let copy_len = packed.len().min(table_off);
    out[..copy_len].copy_from_slice(&packed[..copy_len]);
    // Section count, entry point, sizes.
    out[lfanew + 6..lfanew + 8].copy_from_slice(&(total_sections as u16).to_le_bytes());
    let entry_rva = result
        .oep
        .checked_sub(image_base)
        .ok_or_else(|| EmulatedRebuildError::Malformed("OEP below image base".into()))?;
    if entry_rva > u32::MAX as u64 {
        return Err(EmulatedRebuildError::Malformed("OEP RVA overflow".into()));
    }
    wr32(&mut out, lfanew + 24 + 16, entry_rva as u32)?;
    let size_of_image = align_up(
        (image_end - image_base).max(idata_rva + idata_vsize),
        section_align,
    );
    let size_of_image = u32::try_from(size_of_image)
        .map_err(|_| EmulatedRebuildError::Malformed("PE image size overflow".into()))?;
    wr32(&mut out, lfanew + 24 + 56, size_of_image)?;
    wr32(&mut out, lfanew + 24 + 60, headers_len as u32)?;
    // Keep a packed-header directory only when it points inside the dumped
    // image (for example the x64 exception table at its original RVA); the
    // import directory is always rebuilt from observed slots.
    if dirs_at + dirs_count * 8 <= out.len() {
        let image_rva_end = image_end - image_base;
        let old_dirs = packed
            .get(dirs_at..dirs_at + dirs_count * 8)
            .unwrap_or(&[])
            .to_vec();
        out[dirs_at..dirs_at + dirs_count * 8].fill(0);
        for k in 0..dirs_count {
            if k == 1 {
                continue;
            }
            let rva = rd32(&old_dirs, k * 8).unwrap_or(0);
            let size = rd32(&old_dirs, k * 8 + 4).unwrap_or(0);
            let in_image = rva != 0
                && size != 0
                && u64::from(rva) >= image_rva
                && u64::from(rva).saturating_add(u64::from(size)) <= image_rva_end;
            if in_image {
                wr32(&mut out, dirs_at + k * 8, rva)?;
                wr32(&mut out, dirs_at + k * 8 + 4, size)?;
            }
        }
        if !idata.is_empty() && dirs_count > 1 {
            wr32(&mut out, dirs_at + 8, idata_rva as u32)?;
            wr32(&mut out, dirs_at + 12, idata_vsize as u32)?;
        }
    }
    // Section table entries.
    let mut sec_at = table_off;
    let image_raw_ptr = headers_len as u64;
    let image_raw_size = align_up(image_vsize, file_align);
    write_section_header(
        &mut out,
        sec_at,
        b".image",
        image_vsize,
        image_rva,
        image_raw_size,
        image_raw_ptr,
        0xE000_0060, // RWX code/data
    )?;
    sec_at += 40;
    let mut idata_raw_ptr = 0u64;
    let mut idata_raw_size = 0u64;
    if !idata.is_empty() {
        idata_raw_ptr = align_up(image_raw_ptr + image_raw_size, file_align);
        idata_raw_size = align_up(idata_vsize, file_align).max(file_align);
        write_section_header(
            &mut out,
            sec_at,
            b".idata",
            idata_vsize,
            idata_rva,
            idata_raw_size,
            idata_raw_ptr,
            0xC000_0040, // RW initialized data
        )?;
    }
    // Raw data.
    out.resize(image_raw_ptr as usize, 0);
    out.extend_from_slice(&image_bytes);
    out.resize((image_raw_ptr + image_raw_size) as usize, 0);
    if !idata.is_empty() {
        out.resize(idata_raw_ptr as usize, 0);
        out.extend_from_slice(&idata);
        out.resize((idata_raw_ptr + idata_raw_size) as usize, 0);
    }
    let target = if pe64 {
        "win64/pe".to_string()
    } else {
        "win32/pe".to_string()
    };
    Ok((out, target, limitations))
}

#[allow(clippy::too_many_arguments)]
fn write_section_header(
    out: &mut [u8],
    at: usize,
    name: &[u8],
    vsize: u64,
    va: u64,
    raw_size: u64,
    raw_ptr: u64,
    characteristics: u32,
) -> Result<(), EmulatedRebuildError> {
    let sec = out
        .get_mut(at..at + 40)
        .ok_or_else(|| EmulatedRebuildError::Malformed("section header out of range".into()))?;
    sec.fill(0);
    let n = name.len().min(8);
    sec[..n].copy_from_slice(&name[..n]);
    wr32(sec, 8, vsize as u32)?;
    wr32(sec, 12, va as u32)?;
    wr32(sec, 16, raw_size as u32)?;
    wr32(sec, 20, raw_ptr as u32)?;
    wr32(sec, 36, characteristics)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_result() -> EmulatedUnpackResult {
        EmulatedUnpackResult {
            schema_version: EMULATED_UNPACK_SCHEMA_VERSION,
            oep: 0,
            oep_evidence: OepEvidence {
                transfer_from: 0,
                target: 0,
                dirty_pages: 0,
                layers: 1,
            },
            regions: Vec::new(),
            imports: Vec::new(),
            instructions_executed: 0,
            limitations: Vec::new(),
        }
    }

    fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
        buf[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn dumped(start: u64, bytes: Vec<u8>) -> EmulatedRegion {
        EmulatedRegion {
            start,
            len: bytes.len() as u64,
            prot: 7,
            bytes,
        }
    }

    /// A dump whose ELF64 header lists `loads` as `(p_offset, p_filesz)`.
    fn elf_dump(loads: &[(u64, u64)]) -> EmulatedUnpackResult {
        let mut page = vec![0u8; 0x1000];
        put(&mut page, 0, b"\x7fELF\x02\x01\x01");
        put(&mut page, 0x20, &64u64.to_le_bytes()); // e_phoff
        put(&mut page, 0x34, &64u16.to_le_bytes()); // e_ehsize
        put(&mut page, 0x36, &56u16.to_le_bytes()); // e_phentsize
        put(&mut page, 0x38, &(loads.len() as u16).to_le_bytes());
        for (i, &(offset, filesz)) in loads.iter().enumerate() {
            let at = 64 + i * 56;
            put(&mut page, at, &1u32.to_le_bytes()); // PT_LOAD
            put(&mut page, at + 0x08, &offset.to_le_bytes());
            put(&mut page, at + 0x10, &0x40_0000u64.to_le_bytes());
            put(&mut page, at + 0x20, &filesz.to_le_bytes());
            put(&mut page, at + 0x28, &0x1000u64.to_le_bytes());
        }
        let mut result = empty_result();
        result.regions = vec![dumped(0x40_0000, page)];
        result
    }

    #[test]
    fn an_elf_segment_whose_end_overflows_is_too_large() {
        let result = elf_dump(&[(u64::MAX, 0x1000)]);
        assert!(matches!(
            derived_from_emulated(b"\x7fELF", &result),
            Err(EmulatedRebuildError::TooLarge(_))
        ));
    }

    #[test]
    fn elf_segments_cannot_multiply_the_copy_past_the_ceiling() {
        let ceiling = super::super::upx::max_unpacked_size(4) as u64;
        let result = elf_dump(&[(0, ceiling / 2), (0, ceiling / 2), (0, ceiling / 2)]);
        assert!(matches!(
            derived_from_emulated(b"\x7fELF", &result),
            Err(EmulatedRebuildError::TooLarge(_))
        ));
    }

    /// The header of a packed PE32 with one empty section at RVA 0x1000, and
    /// a dump of that section.
    fn pe_case(section_align: u32, file_align: u32) -> (Vec<u8>, EmulatedUnpackResult) {
        let mut file = vec![0u8; 0x200];
        put(&mut file, 0, b"MZ");
        put(&mut file, 0x3C, &0x40u32.to_le_bytes());
        put(&mut file, 0x40, b"PE\0\0");
        put(&mut file, 0x44, &0x014Cu16.to_le_bytes());
        put(&mut file, 0x46, &1u16.to_le_bytes()); // sections
        put(&mut file, 0x54, &0xE0u16.to_le_bytes());
        let opt = 0x58;
        put(&mut file, opt, &0x010Bu16.to_le_bytes());
        put(&mut file, opt + 28, &0x40_0000u32.to_le_bytes());
        put(&mut file, opt + 32, &section_align.to_le_bytes());
        put(&mut file, opt + 36, &file_align.to_le_bytes());
        put(&mut file, opt + 92, &16u32.to_le_bytes());
        put(&mut file, opt + 0xE0 + 8, &0x1000u32.to_le_bytes());
        put(&mut file, opt + 0xE0 + 12, &0x1000u32.to_le_bytes());
        let mut result = empty_result();
        result.oep = 0x40_1000;
        result.regions = vec![dumped(0x40_1000, vec![0u8; 0x1000])];
        (file, result)
    }

    fn import(slot_address: u64, symbol: &str) -> ObservedImport {
        ObservedImport {
            slot_address,
            symbol: symbol.to_string(),
            module: Some("ws2_32.dll".to_string()),
        }
    }

    #[test]
    fn pe_alignments_from_the_packed_header_cannot_inflate_the_image() {
        for (section_align, file_align) in
            [(0x1000, 0x0400_0000), (0x1000, 0x201), (0x8000_0000, 0x200)]
        {
            let (packed, mut result) = pe_case(section_align, file_align);
            result.imports = vec![import(0x40_1000, "WSAStartup")];
            let derived = derived_from_emulated(&packed, &result).expect("rebuild");
            assert!(
                derived.bytes.len() < 0x1_0000,
                "{section_align:#x}/{file_align:#x} gave {} bytes",
                derived.bytes.len()
            );
            let size_of_image = rd32(&derived.bytes, 0x58 + 56).unwrap();
            assert!(
                (0x2000..=0x1_0000).contains(&size_of_image),
                "SizeOfImage {size_of_image:#x}"
            );
        }
    }

    #[test]
    fn an_over_long_import_name_is_not_written() {
        let (packed, mut result) = pe_case(0x1000, 0x200);
        let long = "A".repeat(1025);
        result.imports = vec![import(0x40_1000, "send"), import(0x40_1004, &long)];
        let derived = derived_from_emulated(&packed, &result).expect("rebuild");
        assert!(
            !derived
                .bytes
                .windows(long.len())
                .any(|w| w == long.as_bytes())
        );
        assert!(
            derived
                .provenance
                .limitations
                .iter()
                .any(|l| l.contains("longer than"))
        );
    }

    #[test]
    fn an_ordinal_import_is_written_as_an_ordinal() {
        let (packed, mut result) = pe_case(0x1000, 0x200);
        result.imports = vec![import(0x40_1000, "Ordinal_17")];
        let derived = derived_from_emulated(&packed, &result).expect("rebuild");
        // The IAT slot at RVA 0x1000 is the first byte of the `.image` section.
        let raw = rd32(&derived.bytes, 0x58 + 0xE0 + 20).unwrap() as usize;
        assert_eq!(rd32(&derived.bytes, raw), Some(0x8000_0011));
    }

    #[test]
    fn rebuild_errors_are_typed() {
        let mut result = empty_result();
        result.schema_version = 999;
        assert!(matches!(
            derived_from_emulated(b"MZ", &result),
            Err(EmulatedRebuildError::UnsupportedSchema(999))
        ));
        result.schema_version = EMULATED_UNPACK_SCHEMA_VERSION;
        assert!(matches!(
            derived_from_emulated(b"not a container", &result),
            Err(EmulatedRebuildError::UnsupportedFormat)
        ));
    }
}
