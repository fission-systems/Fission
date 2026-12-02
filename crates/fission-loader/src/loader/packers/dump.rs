//! Rebuild a loadable image from the memory of an emulated unpacking run.
//!
//! The emulator (`fission-emulator`'s `unpack` module) runs a packer stub
//! until it is about to transfer control into code the stub wrote, and
//! returns what memory held at that moment as a [`ProcessDump`]. This module
//! turns that dump into a [`DerivedImage`]. It never runs anything: the dump
//! is plain data, and the loader does not drive the emulator. The CLI is the
//! one place that hands one to the other.
//!
//! * **ELF.** When the original ELF header and program headers are back in
//!   memory (a stub that restores the original file's first segment puts
//!   them there), every `PT_LOAD` is copied from memory to its original file
//!   offset. Otherwise one `PT_LOAD` is emitted per dumped region.
//! * **PE.** The packed file's own headers and section table are kept, each
//!   section's bytes become what memory held, the entry becomes the OEP, and
//!   an import directory is rebuilt in a new section from the slots the
//!   emulator saw resolved imports stored into.
//!
//! Anything the rebuild could not restore is listed in
//! [`UnpackProvenance::limitations`].

use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;

use super::{DerivedImage, UnpackProvenance};

/// Image format of a [`ProcessDump`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DumpFormat {
    Elf,
    Pe,
}

/// One contiguous range of guest memory, with the protection it had when
/// the run stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpRegion {
    pub start: u64,
    pub bytes: Vec<u8>,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl DumpRegion {
    pub fn end(&self) -> u64 {
        self.start.saturating_add(self.bytes.len() as u64)
    }
}

/// What an import slot was resolved to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum ImportSymbol {
    Name(String),
    Ordinal(u16),
}

/// A pointer-sized slot in the dumped image that held the address the
/// emulator handed out for a resolved import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObservedImport {
    /// Virtual address of the slot.
    pub slot: u64,
    /// Module the import was resolved from, when the run named it (the
    /// `LoadLibrary` / `GetModuleHandle` that produced the handle, or the
    /// packed file's own import table).
    pub module: Option<String>,
    pub symbol: ImportSymbol,
}

/// Why the run's stopping point is taken to be the original entry point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EmulationEvidence {
    /// The transfer target the run stopped before.
    pub oep: u64,
    /// Guest instructions executed before the stop.
    pub instructions: u64,
    /// Intermediate layers: transfers into generated code outside the image
    /// (a stub that unpacks another stub) that came before the OEP.
    pub layers: u32,
    /// Where each intermediate layer was entered, in order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub layer_entries: Vec<u64>,
    /// The page holding the OEP: it was part of the loaded image and its
    /// bytes differed from what was loaded there (written, then executed).
    pub oep_page: u64,
}

/// What an emulated unpacking run left in memory, as plain data.
#[derive(Debug, Clone)]
pub struct ProcessDump {
    pub format: DumpFormat,
    pub is_64bit: bool,
    /// Lowest address of the loaded image (ELF: lowest `PT_LOAD`; PE:
    /// `ImageBase` as loaded).
    pub image_base: u64,
    pub regions: Vec<DumpRegion>,
    pub imports: Vec<ObservedImport>,
    /// Slots holding an emulator stub address that no observed resolution
    /// named.
    pub unnamed_slots: Vec<u64>,
    pub evidence: EmulationEvidence,
}

impl ProcessDump {
    /// Copy `len` bytes at `addr` out of the dump. Bytes no region covers
    /// read as zero; the return says how many were covered.
    fn read_into(&self, addr: u64, out: &mut [u8]) -> usize {
        let mut covered = 0;
        let end = addr.saturating_add(out.len() as u64);
        for r in &self.regions {
            let lo = r.start.max(addr);
            let hi = r.end().min(end);
            if lo >= hi {
                continue;
            }
            let src = &r.bytes[(lo - r.start) as usize..(hi - r.start) as usize];
            out[(lo - addr) as usize..(hi - addr) as usize].copy_from_slice(src);
            covered += src.len();
        }
        covered
    }

    fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = vec![0u8; len];
        (self.read_into(addr, &mut out) == len).then_some(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DumpRebuildError {
    /// The packed file's own headers could not be read.
    BadPackedHeader(String),
    /// The dump does not cover what the rebuild needs.
    Incomplete(String),
    /// The rebuilt image would exceed the size cap.
    TooLarge(u64),
}

impl fmt::Display for DumpRebuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadPackedHeader(why) => write!(f, "packed file header: {why}"),
            Self::Incomplete(why) => write!(f, "memory dump incomplete: {why}"),
            Self::TooLarge(n) => write!(f, "rebuilt image would be {n} bytes, over the cap"),
        }
    }
}

impl std::error::Error for DumpRebuildError {}

/// Largest image the rebuild will produce.
const MAX_REBUILT: u64 = 1 << 30;
const PAGE: u64 = 0x1000;

fn rd16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn rd32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
fn rd64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}
fn wr16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn wr32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn wr64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn align_up(v: u64, a: u64) -> u64 {
    if a <= 1 { v } else { v.div_ceil(a) * a }
}

/// Turn an emulated run's memory into a loadable image.
///
/// `packed` is the input file (unchanged); its headers name the machine and,
/// for PE, the section layout the dump is cut along.
pub fn derived_image_from_dump(
    packed: &[u8],
    dump: &ProcessDump,
) -> Result<DerivedImage, DumpRebuildError> {
    let (bytes, target, limitations) = match dump.format {
        DumpFormat::Elf => rebuild_elf(packed, dump)?,
        DumpFormat::Pe => rebuild_pe(packed, dump)?,
    };
    let provenance = UnpackProvenance {
        packer: "emulated".to_string(),
        method: "write-then-execute".to_string(),
        target,
        packed_hash: blake3::hash(packed).to_hex().to_string(),
        packed_size: packed.len() as u64,
        derived_size: bytes.len() as u64,
        limitations,
        emulation: Some(dump.evidence.clone()),
    };
    Ok(DerivedImage { bytes, provenance })
}

// ── ELF ──────────────────────────────────────────────────────────────────────

const PT_LOAD: u32 = 1;

struct ElfIdent {
    is_64: bool,
    machine: u16,
}

fn elf_ident(b: &[u8]) -> Option<ElfIdent> {
    if b.get(..4)? != b"\x7fELF" || *b.get(5)? != 1 {
        return None;
    }
    let is_64 = match *b.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    Some(ElfIdent {
        is_64,
        machine: rd16(b, 18)?,
    })
}

fn elf_target(ident: &ElfIdent) -> String {
    match (ident.machine, ident.is_64) {
        (62, _) => "linux/amd64".into(),
        (3, _) => "linux/i386".into(),
        (m, true) => format!("elf64/machine-{m}"),
        (m, false) => format!("elf32/machine-{m}"),
    }
}

struct LoadSeg {
    offset: u64,
    vaddr: u64,
    filesz: u64,
}

/// Program headers of an ELF header found at the start of `mem`.
fn elf_loads(mem: &[u8], is_64: bool) -> Option<(u64, u16, u16, Vec<LoadSeg>)> {
    let (phoff, phentsize, phnum) = if is_64 {
        (rd64(mem, 32)?, rd16(mem, 54)?, rd16(mem, 56)?)
    } else {
        (u64::from(rd32(mem, 28)?), rd16(mem, 42)?, rd16(mem, 44)?)
    };
    let want = if is_64 { 56 } else { 32 };
    if phentsize as usize != want || phnum == 0 || phnum > 256 {
        return None;
    }
    let mut loads = Vec::new();
    for k in 0..phnum as usize {
        let at = phoff as usize + k * want;
        let p_type = rd32(mem, at)?;
        if p_type != PT_LOAD {
            continue;
        }
        let (offset, vaddr, filesz, memsz) = if is_64 {
            (
                rd64(mem, at + 8)?,
                rd64(mem, at + 16)?,
                rd64(mem, at + 32)?,
                rd64(mem, at + 40)?,
            )
        } else {
            (
                u64::from(rd32(mem, at + 4)?),
                u64::from(rd32(mem, at + 8)?),
                u64::from(rd32(mem, at + 16)?),
                u64::from(rd32(mem, at + 20)?),
            )
        };
        if filesz > memsz || offset % PAGE != vaddr % PAGE {
            return None;
        }
        loads.push(LoadSeg {
            offset,
            vaddr,
            filesz,
        });
    }
    (!loads.is_empty()).then_some((phoff, phentsize, phnum, loads))
}

fn rebuild_elf(
    packed: &[u8],
    dump: &ProcessDump,
) -> Result<(Vec<u8>, String, Vec<String>), DumpRebuildError> {
    let ident = elf_ident(packed)
        .ok_or_else(|| DumpRebuildError::BadPackedHeader("not an ELF file".into()))?;
    if ident.is_64 != dump.is_64bit {
        return Err(DumpRebuildError::BadPackedHeader(
            "ELF class disagrees with the dump".into(),
        ));
    }
    let target = elf_target(&ident);
    if let Some(out) = rebuild_elf_from_restored_header(dump, &ident)? {
        return Ok((
            out,
            target,
            vec!["section headers are not restored: they are not loaded into memory".to_string()],
        ));
    }
    let out = synthesize_elf(dump, &ident)?;
    Ok((
        out,
        target,
        vec![
            "the original ELF header was not in memory: one PT_LOAD per dumped region".to_string(),
            "section headers are not restored".to_string(),
        ],
    ))
}

/// The original file's first segment usually starts with its ELF header and
/// program headers. When the stub restored them, lay every `PT_LOAD` back at
/// its file offset: that is the original file up to its section headers.
fn rebuild_elf_from_restored_header(
    dump: &ProcessDump,
    ident: &ElfIdent,
) -> Result<Option<Vec<u8>>, DumpRebuildError> {
    let Some(head) = dump.read(dump.image_base, PAGE as usize) else {
        return Ok(None);
    };
    let Some(found) = elf_ident(&head) else {
        return Ok(None);
    };
    if found.is_64 != ident.is_64 || found.machine != ident.machine {
        return Ok(None);
    }
    let Some((phoff, phentsize, phnum, loads)) = elf_loads(&head, ident.is_64) else {
        return Ok(None);
    };
    // The header must describe the memory it sits in: its first PT_LOAD maps
    // file offset 0 at the address the header was found -- exactly for an
    // executable, up to a load bias for a position-independent one.
    let Some(first) = loads.iter().find(|l| l.offset == 0) else {
        return Ok(None);
    };
    let bias = dump.image_base.wrapping_sub(first.vaddr);
    const ET_DYN: u16 = 3;
    if bias != 0 && (rd16(&head, 16) != Some(ET_DYN) || bias % PAGE != 0) {
        return Ok(None);
    }
    let ph_end = phoff + u64::from(phentsize) * u64::from(phnum);
    let mut len = ph_end;
    for l in &loads {
        len = len.max(l.offset + l.filesz);
    }
    if len > MAX_REBUILT {
        return Err(DumpRebuildError::TooLarge(len));
    }
    let mut out = vec![0u8; len as usize];
    for l in &loads {
        let Some(bytes) = dump.read(l.vaddr.wrapping_add(bias), l.filesz as usize) else {
            return Ok(None);
        };
        out[l.offset as usize..(l.offset + l.filesz) as usize].copy_from_slice(&bytes);
    }
    let entry = dump.evidence.oep.wrapping_sub(bias);
    if ident.is_64 {
        wr64(&mut out, 24, entry);
        wr64(&mut out, 40, 0); // e_shoff
        wr16(&mut out, 60, 0); // e_shnum
        wr16(&mut out, 62, 0); // e_shstrndx
    } else {
        wr32(&mut out, 24, entry as u32);
        wr32(&mut out, 32, 0);
        wr16(&mut out, 48, 0);
        wr16(&mut out, 50, 0);
    }
    Ok(Some(out))
}

fn elf_flags(r: &DumpRegion) -> u32 {
    u32::from(r.exec) | (u32::from(r.write) << 1) | (u32::from(r.read) << 2)
}

/// A minimal executable: ELF header, one `PT_LOAD` per region.
fn synthesize_elf(dump: &ProcessDump, ident: &ElfIdent) -> Result<Vec<u8>, DumpRebuildError> {
    let regions: Vec<&DumpRegion> = dump
        .regions
        .iter()
        .filter(|r| !r.bytes.is_empty())
        .collect();
    if regions.is_empty() {
        return Err(DumpRebuildError::Incomplete("no regions".into()));
    }
    let (ehsize, phsize) = if ident.is_64 {
        (64u64, 56u64)
    } else {
        (52, 32)
    };
    let ph_end = ehsize + phsize * regions.len() as u64;
    let mut cursor = align_up(ph_end, PAGE);
    let mut placed = Vec::new();
    for r in &regions {
        // Keep offset and address congruent modulo the page size.
        let off = align_up(cursor, PAGE) + r.start % PAGE;
        placed.push(off);
        cursor = off + r.bytes.len() as u64;
    }
    if cursor > MAX_REBUILT {
        return Err(DumpRebuildError::TooLarge(cursor));
    }
    let mut out = vec![0u8; cursor as usize];
    out[..4].copy_from_slice(b"\x7fELF");
    out[4] = if ident.is_64 { 2 } else { 1 };
    out[5] = 1; // little endian
    out[6] = 1; // EV_CURRENT
    wr16(&mut out, 16, 2); // ET_EXEC
    wr16(&mut out, 18, ident.machine);
    wr32(&mut out, 20, 1);
    if ident.is_64 {
        wr64(&mut out, 24, dump.evidence.oep);
        wr64(&mut out, 32, ehsize);
        wr16(&mut out, 52, ehsize as u16);
        wr16(&mut out, 54, phsize as u16);
        wr16(&mut out, 56, regions.len() as u16);
    } else {
        wr32(&mut out, 24, dump.evidence.oep as u32);
        wr32(&mut out, 28, ehsize as u32);
        wr16(&mut out, 40, ehsize as u16);
        wr16(&mut out, 42, phsize as u16);
        wr16(&mut out, 44, regions.len() as u16);
    }
    for (k, (r, &off)) in regions.iter().zip(&placed).enumerate() {
        let at = (ehsize + phsize * k as u64) as usize;
        let size = r.bytes.len() as u64;
        wr32(&mut out, at, PT_LOAD);
        if ident.is_64 {
            wr32(&mut out, at + 4, elf_flags(r));
            wr64(&mut out, at + 8, off);
            wr64(&mut out, at + 16, r.start);
            wr64(&mut out, at + 24, r.start);
            wr64(&mut out, at + 32, size);
            wr64(&mut out, at + 40, size);
            wr64(&mut out, at + 48, PAGE);
        } else {
            wr32(&mut out, at + 4, off as u32);
            wr32(&mut out, at + 8, r.start as u32);
            wr32(&mut out, at + 12, r.start as u32);
            wr32(&mut out, at + 16, size as u32);
            wr32(&mut out, at + 20, size as u32);
            wr32(&mut out, at + 24, elf_flags(r));
            wr32(&mut out, at + 28, PAGE as u32);
        }
        out[off as usize..(off + size) as usize].copy_from_slice(&r.bytes);
    }
    Ok(out)
}

// ── PE ───────────────────────────────────────────────────────────────────────

const DIR_IMPORT: usize = 1;
const DIR_SECURITY: usize = 4;
const DIR_BASERELOC: usize = 5;
const DIR_DEBUG: usize = 6;
const DIR_BOUND_IMPORT: usize = 11;
const DIR_IAT: usize = 12;
const FILE_RELOCS_STRIPPED: u16 = 0x0001;
const DLLCHAR_DYNAMIC_BASE: u16 = 0x0040;
const SCN_CNT_CODE: u32 = 0x20;
const SCN_CNT_INITIALIZED: u32 = 0x40;
const SCN_EXEC: u32 = 0x2000_0000;
const SCN_READ: u32 = 0x4000_0000;
const SCN_WRITE: u32 = 0x8000_0000;

struct PeHeaders {
    e_lfanew: usize,
    pe64: bool,
    machine: u16,
    opt: usize,
    opt_size: usize,
    dirs: usize,
    ndirs: usize,
    file_align: u64,
    sect_align: u64,
    size_of_headers: u64,
    sections: Vec<(Vec<u8>, u32, u32)>, // (raw 40-byte header, va, vsize)
}

fn parse_pe(file: &[u8]) -> Option<PeHeaders> {
    if file.get(..2)? != b"MZ" {
        return None;
    }
    let e_lfanew = rd32(file, 0x3c)? as usize;
    if file.get(e_lfanew..e_lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let machine = rd16(file, e_lfanew + 4)?;
    let nsections = rd16(file, e_lfanew + 6)? as usize;
    let opt_size = rd16(file, e_lfanew + 20)? as usize;
    let opt = e_lfanew + 24;
    let pe64 = match rd16(file, opt)? {
        0x10b => false,
        0x20b => true,
        _ => return None,
    };
    let dirs = opt + if pe64 { 112 } else { 96 };
    let ndirs = (rd32(file, dirs - 4)? as usize).min(16);
    let table = opt + opt_size;
    let mut sections = Vec::with_capacity(nsections);
    for k in 0..nsections {
        let at = table + k * 40;
        let raw = file.get(at..at + 40)?.to_vec();
        let vsize = rd32(&raw, 8)?;
        let va = rd32(&raw, 12)?;
        sections.push((raw, va, vsize));
    }
    Some(PeHeaders {
        e_lfanew,
        pe64,
        machine,
        opt,
        opt_size,
        dirs,
        ndirs,
        file_align: u64::from(rd32(file, opt + 36)?).max(1),
        sect_align: u64::from(rd32(file, opt + 32)?).max(1),
        size_of_headers: u64::from(rd32(file, opt + 60)?),
        sections,
    })
}

fn pe_target(h: &PeHeaders) -> String {
    match (h.machine, h.pe64) {
        (0x8664, _) => "win64/pe".into(),
        (0x14c, _) => "win32/pe".into(),
        (m, _) => format!("pe/machine-{m:#x}"),
    }
}

/// One `IMAGE_IMPORT_DESCRIPTOR` worth of slots: a run of consecutive IAT
/// slots resolved from the same module.
struct ImportRun<'a> {
    module: &'a str,
    first_slot: u64,
    symbols: Vec<&'a ImportSymbol>,
}

fn import_runs<'a>(imports: &'a [ObservedImport], ptr: u64) -> Vec<ImportRun<'a>> {
    let mut named: Vec<&ObservedImport> = imports.iter().filter(|i| i.module.is_some()).collect();
    named.sort_by_key(|i| i.slot);
    named.dedup_by_key(|i| i.slot);
    let mut runs: Vec<ImportRun<'a>> = Vec::new();
    for imp in named {
        let module = imp.module.as_deref().unwrap_or_default();
        if let Some(run) = runs.last_mut() {
            let next = run.first_slot + ptr * run.symbols.len() as u64;
            if next == imp.slot && run.module.eq_ignore_ascii_case(module) {
                run.symbols.push(&imp.symbol);
                continue;
            }
        }
        runs.push(ImportRun {
            module,
            first_slot: imp.slot,
            symbols: vec![&imp.symbol],
        });
    }
    runs
}

fn rebuild_pe(
    packed: &[u8],
    dump: &ProcessDump,
) -> Result<(Vec<u8>, String, Vec<String>), DumpRebuildError> {
    let h = parse_pe(packed)
        .ok_or_else(|| DumpRebuildError::BadPackedHeader("not a PE file".into()))?;
    if h.pe64 != dump.is_64bit {
        return Err(DumpRebuildError::BadPackedHeader(
            "PE32/PE32+ disagrees with the dump".into(),
        ));
    }
    let target = pe_target(&h);
    let mut limitations = vec![
        "section layout and names are the packed file's; the original section table is not \
         restored"
            .to_string(),
        "relocations are not restored: the image is fixed at the base it ran at".to_string(),
        "resources, the overlay and the debug directory are not restored".to_string(),
    ];
    let base = dump.image_base;
    let ptr: u64 = if h.pe64 { 8 } else { 4 };

    // The memory image, indexed by RVA, up to the end of the last section.
    let mut image_end = h.size_of_headers;
    for (_, va, vsize) in &h.sections {
        image_end = image_end.max(align_up(u64::from(*va) + u64::from(*vsize), h.sect_align));
    }
    if image_end > MAX_REBUILT {
        return Err(DumpRebuildError::TooLarge(image_end));
    }
    let mut img = vec![0u8; image_end as usize];
    let covered = dump.read_into(base, &mut img);
    if covered == 0 {
        return Err(DumpRebuildError::Incomplete(format!(
            "no dumped memory at the image base {base:#x}"
        )));
    }
    if (covered as u64) < image_end {
        limitations.push(format!(
            "{} of {} image bytes were not mapped when the run stopped and read as zero",
            image_end - covered as u64,
            image_end
        ));
    }

    // Import directory, in a section of its own appended after the image.
    let runs = import_runs(&dump.imports, ptr);
    let in_image = |slot: u64| slot >= base && slot + ptr <= base + image_end;
    let runs: Vec<ImportRun> = runs
        .into_iter()
        .filter(|r| {
            let ok = in_image(r.first_slot)
                && in_image(r.first_slot + ptr * (r.symbols.len() as u64 - 1));
            if !ok {
                limitations.push(format!(
                    "imports from {} stored at {:#x} lie outside the image and are dropped",
                    r.module, r.first_slot
                ));
            }
            ok
        })
        .collect();
    let unnamed_module = dump.imports.iter().filter(|i| i.module.is_none()).count();
    if unnamed_module > 0 {
        limitations.push(format!(
            "{unnamed_module} resolved import slot(s) came from a module handle the run could \
             not name and are not in the import directory"
        ));
    }
    if !dump.unnamed_slots.is_empty() {
        limitations.push(format!(
            "{} slot(s) held an emulator stub no observed resolution named",
            dump.unnamed_slots.len()
        ));
    }

    let imp_rva = image_end;
    let imp_data = if runs.is_empty() {
        Vec::new()
    } else {
        build_import_section(&runs, imp_rva, ptr, &mut img, base, &mut limitations)
    };

    // Section table: the packed file's sections with memory as their bytes,
    // plus the import section.
    let nsec = h.sections.len() + usize::from(!imp_data.is_empty());
    let table = h.opt + h.opt_size;
    let headers_need = (table + nsec * 40) as u64;
    let size_of_headers = align_up(headers_need.max(h.size_of_headers), h.file_align);
    let first_va = h
        .sections
        .iter()
        .map(|(_, va, _)| u64::from(*va))
        .min()
        .unwrap_or(image_end);
    if size_of_headers > first_va {
        return Err(DumpRebuildError::BadPackedHeader(
            "no room in the header for the rebuilt section table".into(),
        ));
    }
    let mut out = vec![0u8; size_of_headers as usize];
    let head_len = (h.size_of_headers as usize)
        .min(packed.len())
        .min(out.len());
    out[..head_len].copy_from_slice(&packed[..head_len]);
    // Clear the old table tail (it may have held UPX's own data).
    out[table..size_of_headers as usize].fill(0);

    let mut file_cursor = size_of_headers;
    let mut sec_headers = Vec::with_capacity(nsec);
    let mut layout = Vec::with_capacity(nsec);
    for (raw, va, vsize) in &h.sections {
        let va = u64::from(*va);
        let vsize = u64::from(*vsize).max(1);
        let span = align_up(vsize, h.sect_align).min(image_end.saturating_sub(va));
        let raw_size = align_up(span, h.file_align);
        let prot = region_prot(dump, base + va);
        let mut sh = raw.clone();
        wr32(&mut sh, 8, vsize as u32);
        wr32(&mut sh, 16, raw_size as u32);
        wr32(&mut sh, 20, file_cursor as u32);
        wr32(&mut sh, 36, section_characteristics(prot));
        sec_headers.push(sh);
        layout.push((va, span, file_cursor, raw_size));
        file_cursor += raw_size;
    }
    if !imp_data.is_empty() {
        let raw_size = align_up(imp_data.len() as u64, h.file_align);
        let mut sh = vec![0u8; 40];
        sh[..8].copy_from_slice(b".fimport");
        wr32(&mut sh, 8, imp_data.len() as u32);
        wr32(&mut sh, 12, imp_rva as u32);
        wr32(&mut sh, 16, raw_size as u32);
        wr32(&mut sh, 20, file_cursor as u32);
        wr32(&mut sh, 36, SCN_CNT_INITIALIZED | SCN_READ | SCN_WRITE);
        sec_headers.push(sh);
        file_cursor += raw_size;
    }
    if file_cursor > MAX_REBUILT {
        return Err(DumpRebuildError::TooLarge(file_cursor));
    }
    out.resize(file_cursor as usize, 0);
    for (k, sh) in sec_headers.iter().enumerate() {
        out[table + k * 40..table + k * 40 + 40].copy_from_slice(sh);
    }
    for &(va, span, off, _) in &layout {
        let src = &img[va as usize..(va + span) as usize];
        out[off as usize..off as usize + src.len()].copy_from_slice(src);
    }
    if !imp_data.is_empty() {
        let off = (file_cursor - align_up(imp_data.len() as u64, h.file_align)) as usize;
        out[off..off + imp_data.len()].copy_from_slice(&imp_data);
    }

    // Headers.
    let size_of_image = align_up(
        if imp_data.is_empty() {
            image_end
        } else {
            imp_rva + imp_data.len() as u64
        },
        h.sect_align,
    );
    wr16(&mut out, h.e_lfanew + 6, nsec as u16);
    let chars = rd16(&out, h.e_lfanew + 22).unwrap_or(0) | FILE_RELOCS_STRIPPED;
    wr16(&mut out, h.e_lfanew + 22, chars);
    let entry_rva = dump.evidence.oep.checked_sub(base).ok_or_else(|| {
        DumpRebuildError::Incomplete(format!("OEP {:#x} below the image base", dump.evidence.oep))
    })?;
    wr32(&mut out, h.opt + 16, entry_rva as u32);
    if h.pe64 {
        wr64(&mut out, h.opt + 24, base);
    } else {
        wr32(&mut out, h.opt + 28, base as u32);
    }
    wr32(&mut out, h.opt + 56, size_of_image as u32);
    wr32(&mut out, h.opt + 60, size_of_headers as u32);
    wr32(&mut out, h.opt + 64, 0); // checksum
    let dllchar_at = h.opt + 70;
    let dllchar = rd16(&out, dllchar_at).unwrap_or(0) & !DLLCHAR_DYNAMIC_BASE;
    wr16(&mut out, dllchar_at, dllchar);
    let set_dir = |out: &mut [u8], k: usize, va: u32, size: u32| {
        if k < h.ndirs {
            wr32(out, h.dirs + 8 * k, va);
            wr32(out, h.dirs + 8 * k + 4, size);
        }
    };
    for k in [
        DIR_SECURITY,
        DIR_BASERELOC,
        DIR_DEBUG,
        DIR_BOUND_IMPORT,
        DIR_IAT,
    ] {
        set_dir(&mut out, k, 0, 0);
    }
    if imp_data.is_empty() {
        set_dir(&mut out, DIR_IMPORT, 0, 0);
    } else {
        set_dir(
            &mut out,
            DIR_IMPORT,
            imp_rva as u32,
            ((runs.len() + 1) * 20) as u32,
        );
    }
    // Directories pointing outside the rebuilt image cannot be followed.
    for k in 0..h.ndirs {
        let va = u64::from(rd32(&out, h.dirs + 8 * k).unwrap_or(0));
        if va != 0 && va >= size_of_image {
            set_dir(&mut out, k, 0, 0);
            limitations.push(format!("data directory {k} pointed outside the image"));
        }
    }
    Ok((out, target, limitations))
}

fn region_prot(dump: &ProcessDump, addr: u64) -> Option<(bool, bool, bool)> {
    dump.regions
        .iter()
        .find(|r| addr >= r.start && addr < r.end())
        .map(|r| (r.read, r.write, r.exec))
}

fn section_characteristics(prot: Option<(bool, bool, bool)>) -> u32 {
    let (read, write, exec) = prot.unwrap_or((true, false, false));
    let mut c = if exec {
        SCN_CNT_CODE | SCN_EXEC
    } else {
        SCN_CNT_INITIALIZED
    };
    if read || exec {
        c |= SCN_READ;
    }
    if write {
        c |= SCN_WRITE;
    }
    c
}

/// Lay out descriptors, lookup tables, DLL names and hint/name entries at
/// `rva`, and point each slot in `img` at its hint/name (or ordinal), as an
/// unbound file has them.
fn build_import_section(
    runs: &[ImportRun],
    rva: u64,
    ptr: u64,
    img: &mut [u8],
    base: u64,
    limitations: &mut Vec<String>,
) -> Vec<u8> {
    let ord_flag = if ptr == 8 { 1u64 << 63 } else { 1u64 << 31 };
    let desc_size = (runs.len() + 1) * 20;
    let ilt_size: usize = runs
        .iter()
        .map(|r| (r.symbols.len() + 1) * ptr as usize)
        .sum();
    let mut data = vec![0u8; desc_size + ilt_size];
    let mut names: BTreeMap<String, u64> = BTreeMap::new();
    let mut ilt_cursor = desc_size;
    for (k, run) in runs.iter().enumerate() {
        let module_rva = *names.entry(run.module.to_string()).or_insert_with(|| {
            let at = data.len();
            data.extend_from_slice(run.module.as_bytes());
            data.push(0);
            if data.len() % 2 == 1 {
                data.push(0);
            }
            rva + at as u64
        });
        let d = k * 20;
        wr32(&mut data, d, (rva + ilt_cursor as u64) as u32); // OriginalFirstThunk
        wr32(&mut data, d + 12, module_rva as u32);
        wr32(&mut data, d + 16, (run.first_slot - base) as u32); // FirstThunk
        for (j, sym) in run.symbols.iter().enumerate() {
            let value = match sym {
                ImportSymbol::Ordinal(o) => u64::from(*o) | ord_flag,
                ImportSymbol::Name(n) => {
                    if data.len() % 2 == 1 {
                        data.push(0);
                    }
                    let at = data.len();
                    data.extend_from_slice(&[0, 0]);
                    data.extend_from_slice(n.as_bytes());
                    data.push(0);
                    rva + at as u64
                }
            };
            let ilt_at = ilt_cursor + j * ptr as usize;
            let slot_at = (run.first_slot - base) as usize + j * ptr as usize;
            if ptr == 8 {
                wr64(&mut data, ilt_at, value);
                wr64(img, slot_at, value);
            } else {
                wr32(&mut data, ilt_at, value as u32);
                wr32(img, slot_at, value as u32);
            }
        }
        // An IAT array ends at a null slot. A loader reading `FirstThunk`
        // alone would run on into whatever follows a run that is not null.
        let end = (run.first_slot - base) as usize + run.symbols.len() * ptr as usize;
        let after = if ptr == 8 {
            rd64(img, end)
        } else {
            rd32(img, end).map(u64::from)
        };
        let next_is_run = runs
            .iter()
            .any(|r| r.first_slot - base == end as u64 && !std::ptr::eq(r, run));
        if after.is_some_and(|v| v != 0) && !next_is_run {
            limitations.push(format!(
                "the IAT run for {} at {:#x} is not followed by a null slot",
                run.module, run.first_slot
            ));
        }
        ilt_cursor += (run.symbols.len() + 1) * ptr as usize;
    }
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence(oep: u64) -> EmulationEvidence {
        EmulationEvidence {
            oep,
            instructions: 1,
            layers: 0,
            layer_entries: Vec::new(),
            oep_page: oep & !0xfff,
        }
    }

    #[test]
    fn import_runs_split_on_module_and_gaps() {
        let imp = |slot, module: &str, name: &str| ObservedImport {
            slot,
            module: Some(module.into()),
            symbol: ImportSymbol::Name(name.into()),
        };
        let imports = vec![
            imp(0x1010, "b.dll", "z"),
            imp(0x1000, "a.dll", "x"),
            imp(0x1008, "a.dll", "y"),
            imp(0x1020, "b.dll", "w"),
        ];
        let runs = import_runs(&imports, 8);
        let shape: Vec<(&str, u64, usize)> = runs
            .iter()
            .map(|r| (r.module, r.first_slot, r.symbols.len()))
            .collect();
        assert_eq!(
            shape,
            vec![
                ("a.dll", 0x1000, 2),
                ("b.dll", 0x1010, 1),
                ("b.dll", 0x1020, 1)
            ]
        );
    }

    #[test]
    fn synthesized_elf_places_regions_congruent_to_their_addresses() {
        let packed = {
            let mut h = vec![0u8; 64];
            h[..4].copy_from_slice(b"\x7fELF");
            h[4] = 2;
            h[5] = 1;
            h[18] = 62;
            h
        };
        let dump = ProcessDump {
            format: DumpFormat::Elf,
            is_64bit: true,
            image_base: 0x40_0000,
            regions: vec![
                DumpRegion {
                    start: 0x40_0000,
                    bytes: vec![0xAA; 0x1000],
                    read: true,
                    write: false,
                    exec: true,
                },
                DumpRegion {
                    start: 0x60_0010,
                    bytes: vec![0xBB; 0x20],
                    read: true,
                    write: true,
                    exec: false,
                },
            ],
            imports: Vec::new(),
            unnamed_slots: Vec::new(),
            evidence: evidence(0x40_0100),
        };
        let image = derived_image_from_dump(&packed, &dump).unwrap();
        let out = &image.bytes;
        assert_eq!(rd64(out, 24), Some(0x40_0100));
        let loads = elf_loads(out, true).unwrap().3;
        assert_eq!(loads.len(), 2);
        for (l, r) in loads.iter().zip(&dump.regions) {
            assert_eq!(l.vaddr, r.start);
            assert_eq!(l.offset % PAGE, l.vaddr % PAGE);
            assert_eq!(
                &out[l.offset as usize..(l.offset + l.filesz) as usize],
                &r.bytes[..]
            );
        }
        assert_eq!(image.provenance.packer, "emulated");
        assert!(
            image
                .provenance
                .limitations
                .iter()
                .any(|l| l.contains("one PT_LOAD per dumped region"))
        );
    }
}
