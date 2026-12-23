//! COFF `IMAGE_RELOCATION` records of an object file: where each one lands,
//! what it resolves to, the bytes it patches, and the `RelocationsDb` entries.
//!
//! A COFF object keeps its relocation addends *in place* (REL, not RELA): the
//! field being relocated already holds `A`. Every computation below follows
//! the "PE Format" specification's relocation tables (AMD64, I386, ARM64).
//!
//! Applied (the instruction or pointer then reads as it will once linked):
//! AMD64 `ADDR64`/`ADDR32`/`ADDR32NB`/`REL32`..`REL32_5`, I386
//! `DIR32`/`DIR32NB`/`REL32`, ARM64 `ADDR64`/`ADDR32`/`ADDR32NB`/`REL32`/
//! `BRANCH26`/`BRANCH19`/`BRANCH14`/`REL21`/`PAGEBASE_REL21`/
//! `PAGEOFFSET_12A`/`PAGEOFFSET_12L`, ARM/ARMNT `ADDR32`/`ADDR32NB`/`REL32`.
//! Recorded but left unapplied: `SECTION` and `SECREL` (they name a section,
//! not an address), the ARM branch and `MOV32` encodings, and any record whose
//! symbol does not resolve.

use super::*;
use crate::loader::types::RelocationEntry;
use std::collections::HashMap;

const IMAGE_REL_AMD64_ADDR64: u16 = 0x0001;
const IMAGE_REL_AMD64_ADDR32: u16 = 0x0002;
const IMAGE_REL_AMD64_ADDR32NB: u16 = 0x0003;
const IMAGE_REL_AMD64_REL32: u16 = 0x0004;
const IMAGE_REL_AMD64_REL32_5: u16 = 0x0009;

const IMAGE_REL_I386_DIR32: u16 = 0x0006;
const IMAGE_REL_I386_DIR32NB: u16 = 0x0007;
const IMAGE_REL_I386_REL32: u16 = 0x0014;

const IMAGE_REL_ARM64_ADDR32: u16 = 0x0001;
const IMAGE_REL_ARM64_ADDR32NB: u16 = 0x0002;
const IMAGE_REL_ARM64_BRANCH26: u16 = 0x0003;
const IMAGE_REL_ARM64_PAGEBASE_REL21: u16 = 0x0004;
const IMAGE_REL_ARM64_REL21: u16 = 0x0005;
const IMAGE_REL_ARM64_PAGEOFFSET_12A: u16 = 0x0006;
const IMAGE_REL_ARM64_PAGEOFFSET_12L: u16 = 0x0007;
const IMAGE_REL_ARM64_ADDR64: u16 = 0x000e;
const IMAGE_REL_ARM64_BRANCH19: u16 = 0x000f;
const IMAGE_REL_ARM64_BRANCH14: u16 = 0x0010;
const IMAGE_REL_ARM64_REL32: u16 = 0x0011;

/// One 10-byte `IMAGE_RELOCATION`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RawRelocation {
    /// Offset of the relocated field in its section.
    virtual_address: u32,
    symbol_table_index: u32,
    kind: u16,
}

/// The bytes a relocation overwrites, at a file offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Patch {
    pub offset: usize,
    bytes: [u8; 8],
    len: u8,
}

impl Patch {
    fn new(offset: usize, value: &[u8]) -> Self {
        let mut bytes = [0u8; 8];
        let len = value.len().min(8);
        bytes[..len].copy_from_slice(&value[..len]);
        Self {
            offset,
            bytes,
            len: len as u8,
        }
    }

    pub(super) fn apply(&self, data: &mut [u8]) {
        let end = self.offset.saturating_add(self.len as usize);
        if let Some(dst) = data.get_mut(self.offset..end) {
            dst.copy_from_slice(&self.bytes[..self.len as usize]);
        }
    }
}

/// Where each undefined external symbol lives: one slot per name, in a block
/// after the last section (so a 32-bit displacement from the code reaches it).
#[derive(Debug, Default)]
pub(super) struct ExternalSlots {
    by_symbol_index: HashMap<u32, u64>,
}

/// An undefined external with no size: a function or data object defined
/// elsewhere. `section_number == 0` with `value > 0` is a COMMON variable
/// (`value` is its byte size) and gets no slot.
pub(super) fn is_undefined_external(symbol: &CoffSymbol) -> bool {
    symbol.section_number == 0
        && symbol.storage_class == C_EXT
        && symbol.value == 0
        && !symbol.name.is_empty()
        && !symbol.name.starts_with('.')
}

impl ExternalSlots {
    pub(super) fn assign(symbols: &[CoffSymbol], sections: &[CoffSection]) -> Self {
        let image_end = sections
            .iter()
            .map(|section| {
                section
                    .assigned_address
                    .saturating_add(u64::from(section.virtual_size.max(1)))
            })
            .max()
            .unwrap_or(COFF_OBJECT_IMAGE_BASE);
        let mut next = align_up(image_end, COFF_EXTERNAL_BLOCK_ALIGN);
        let mut by_name: HashMap<&str, u64> = HashMap::new();
        let mut slots = Self::default();
        for symbol in symbols
            .iter()
            .filter(|symbol| is_undefined_external(symbol))
        {
            let address = *by_name.entry(symbol.name.as_str()).or_insert_with(|| {
                let slot = next;
                next = next.saturating_add(COFF_EXTERNAL_SLOT_SIZE);
                slot
            });
            slots.by_symbol_index.insert(symbol.index, address);
        }
        slots
    }

    pub(super) fn address(&self, symbol_index: u32) -> Option<u64> {
        self.by_symbol_index.get(&symbol_index).copied()
    }
}

/// The address a symbol resolves to: its section base plus value when defined
/// in a section, its value when absolute, its external slot when undefined.
fn resolve_symbol(
    symbol: &CoffSymbol,
    sections: &[CoffSection],
    slots: &ExternalSlots,
) -> Option<u64> {
    match symbol.section_number {
        n if n > 0 => {
            let section = sections.get(usize::try_from(n - 1).ok()?)?;
            Some(
                section
                    .assigned_address
                    .saturating_add(u64::from(symbol.value)),
            )
        }
        -1 => Some(u64::from(symbol.value)),
        _ => slots.address(symbol.index),
    }
}

/// The relocation records of `section`, as many as fit in the file.
///
/// With `IMAGE_SCN_LNK_NRELOC_OVFL` the 16-bit count overflowed and the first
/// record's `VirtualAddress` holds the real count (that record included); it
/// is not itself a relocation.
fn read_relocations(bytes: &[u8], section: &CoffSection) -> Vec<RawRelocation> {
    let start = section.pointer_to_relocations as usize;
    if start == 0 || section.number_of_relocations == 0 {
        return Vec::new();
    }
    let fits = bytes.len().saturating_sub(start) / COFF_RELOCATION_SIZE;
    let count = (section.number_of_relocations as usize).min(fits);
    let skip = usize::from((section.characteristics & IMAGE_SCN_LNK_NRELOC_OVFL) != 0);
    (skip..count)
        .filter_map(|index| {
            let at = start.checked_add(index.checked_mul(COFF_RELOCATION_SIZE)?)?;
            Some(RawRelocation {
                virtual_address: read_u32(bytes, at)?,
                symbol_table_index: read_u32(bytes, at.checked_add(4)?)?,
                kind: read_u16(bytes, at.checked_add(8)?)?,
            })
        })
        .collect()
}

/// Width in bytes of the field a relocation of `kind` patches, for the
/// `RelocationsDb` entry. Unknown kinds are recorded as 4.
fn field_size(machine: u16, kind: u16) -> u8 {
    match machine {
        IMAGE_FILE_MACHINE_AMD64 => match kind {
            IMAGE_REL_AMD64_ADDR64 => 8,
            0x000a => 2, // SECTION
            _ => 4,
        },
        IMAGE_FILE_MACHINE_ARM64 => match kind {
            IMAGE_REL_ARM64_ADDR64 => 8,
            0x000d => 2, // SECTION
            _ => 4,
        },
        IMAGE_FILE_MACHINE_ARMNT => match kind {
            0x0011 => 8, // MOV32T: a movw/movt pair
            0x000e => 2, // SECTION
            _ => 4,
        },
        IMAGE_FILE_MACHINE_I386 => match kind {
            0x000a => 2, // SECTION
            _ => 4,
        },
        _ => 4,
    }
}

/// Decode every relocation of the object, resolve its symbol, and compute the
/// patch it implies. Returns the `RelocationsDb` entries and the patches, in
/// section then record order.
pub(super) fn plan(
    bytes: &[u8],
    header: &CoffHeader,
    sections: &[CoffSection],
    symbols: &[CoffSymbol],
    slots: &ExternalSlots,
) -> (Vec<RelocationEntry>, Vec<Patch>) {
    let mut entries = Vec::new();
    let mut patches = Vec::new();
    for section in sections {
        for raw in read_relocations(bytes, section) {
            let size = field_size(header.machine, raw.kind);
            let place = section
                .assigned_address
                .saturating_add(u64::from(raw.virtual_address));
            let symbol = symbols
                .binary_search_by_key(&raw.symbol_table_index, |symbol| symbol.index)
                .ok()
                .map(|position| &symbols[position]);
            let target = symbol.and_then(|symbol| resolve_symbol(symbol, sections, slots));
            let field = field_location(section, raw.virtual_address, size);
            let applied = match (field, target) {
                (Some(file_offset), Some(target)) => {
                    apply_one(header.machine, raw.kind, bytes, file_offset, place, target)
                }
                _ => None,
            };
            let addend = match (&applied, field) {
                (Some((_, addend)), _) => *addend,
                (None, Some(file_offset)) => in_place_integer(bytes, file_offset, size),
                (None, None) => 0,
            };
            if let (Some((value, _)), Some(file_offset)) = (applied, field) {
                patches.push(Patch::new(file_offset, &value[..usize::from(size)]));
            }
            entries.push(RelocationEntry {
                address: place,
                r_type: u32::from(raw.kind),
                size,
                addend,
                symbol_name: symbol
                    .map(|symbol| symbol.name.clone())
                    .filter(|name| !name.is_empty()),
                symbol_address: symbol.and_then(|symbol| {
                    (symbol.section_number != 0)
                        .then(|| resolve_symbol(symbol, sections, slots))
                        .flatten()
                }),
            });
        }
    }
    (entries, patches)
}

/// File offset of the field `size` bytes wide at `virtual_address` in
/// `section`, when it lies inside the section's file data.
fn field_location(section: &CoffSection, virtual_address: u32, size: u8) -> Option<usize> {
    let end = u64::from(virtual_address).checked_add(u64::from(size))?;
    if section.pointer_to_raw_data == 0 || end > u64::from(section.file_size) {
        return None;
    }
    (section.pointer_to_raw_data as usize).checked_add(virtual_address as usize)
}

/// The field's current contents as a signed little-endian integer.
fn in_place_integer(bytes: &[u8], offset: usize, size: u8) -> i64 {
    match size {
        8 => bytes
            .get(offset..offset.saturating_add(8))
            .and_then(|b| b.try_into().ok())
            .map(i64::from_le_bytes)
            .unwrap_or(0),
        4 => read_i32(bytes, offset).map(i64::from).unwrap_or(0),
        2 => read_i16(bytes, offset).map(i64::from).unwrap_or(0),
        _ => 0,
    }
}

/// The new bytes of the field (padded to 8) and the in-place addend `A` that
/// went into them, or `None` when this kind is not applied.
fn apply_one(
    machine: u16,
    kind: u16,
    bytes: &[u8],
    file_offset: usize,
    place: u64,
    target: u64,
) -> Option<([u8; 8], i64)> {
    match machine {
        IMAGE_FILE_MACHINE_AMD64 => apply_x86(kind, true, bytes, file_offset, place, target),
        IMAGE_FILE_MACHINE_I386 => apply_x86(kind, false, bytes, file_offset, place, target),
        IMAGE_FILE_MACHINE_ARM64 => apply_arm64(kind, bytes, file_offset, place, target),
        IMAGE_FILE_MACHINE_ARM | IMAGE_FILE_MACHINE_ARMNT => {
            apply_arm(kind, bytes, file_offset, place, target)
        }
        _ => None,
    }
}

fn data64(value: u64) -> [u8; 8] {
    value.to_le_bytes()
}

fn data32(value: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&value.to_le_bytes());
    out
}

fn apply_x86(
    kind: u16,
    is_amd64: bool,
    bytes: &[u8],
    file_offset: usize,
    place: u64,
    target: u64,
) -> Option<([u8; 8], i64)> {
    let a32 = || read_i32(bytes, file_offset).map(i64::from);
    let sum = |addend: i64| i128::from(target) + i128::from(addend);
    // Distance from the end of the 4-byte field (plus any trailing immediate
    // bytes of the instruction: REL32_1..REL32_5) to the target.
    let relative = |addend: i64, trailing: u64| {
        (sum(addend) - i128::from(place) - 4 - i128::from(trailing)) as u32
    };
    let base = i128::from(COFF_OBJECT_IMAGE_BASE);
    if is_amd64 {
        match kind {
            IMAGE_REL_AMD64_ADDR64 => {
                let addend = in_place_integer(bytes, file_offset, 8);
                Some((data64(sum(addend) as u64), addend))
            }
            IMAGE_REL_AMD64_ADDR32 => {
                let addend = a32()?;
                Some((data32(sum(addend) as u32), addend))
            }
            IMAGE_REL_AMD64_ADDR32NB => {
                let addend = a32()?;
                Some((data32((sum(addend) - base) as u32), addend))
            }
            IMAGE_REL_AMD64_REL32..=IMAGE_REL_AMD64_REL32_5 => {
                let addend = a32()?;
                let trailing = u64::from(kind - IMAGE_REL_AMD64_REL32);
                Some((data32(relative(addend, trailing)), addend))
            }
            _ => None,
        }
    } else {
        match kind {
            IMAGE_REL_I386_DIR32 => {
                let addend = a32()?;
                Some((data32(sum(addend) as u32), addend))
            }
            IMAGE_REL_I386_DIR32NB => {
                let addend = a32()?;
                Some((data32((sum(addend) - base) as u32), addend))
            }
            IMAGE_REL_I386_REL32 => {
                let addend = a32()?;
                Some((data32(relative(addend, 0)), addend))
            }
            _ => None,
        }
    }
}

/// ARM / ARMNT data relocations. The Thumb-2 `BRANCH24T`, `BRANCH20T`,
/// `BLX23T` and `MOV32T` encodings (and ARM-mode `BRANCH24`, `MOV32A`) are not
/// applied.
fn apply_arm(
    kind: u16,
    bytes: &[u8],
    file_offset: usize,
    place: u64,
    target: u64,
) -> Option<([u8; 8], i64)> {
    const ADDR32: u16 = 0x0001;
    const ADDR32NB: u16 = 0x0002;
    const REL32: u16 = 0x000a;
    let addend = i64::from(read_i32(bytes, file_offset)?);
    let sum = i128::from(target) + i128::from(addend);
    match kind {
        ADDR32 => Some((data32(sum as u32), addend)),
        ADDR32NB => Some((
            data32((sum - i128::from(COFF_OBJECT_IMAGE_BASE)) as u32),
            addend,
        )),
        REL32 => Some((data32((sum - i128::from(place) - 4) as u32), addend)),
        _ => None,
    }
}

/// Sign-extend the low `bits` of `value`.
fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    (i64::from(value) << shift) >> shift
}

/// Whether `delta` fits a signed field of `bits` bits (checked before
/// encoding: a wrapped displacement would patch a wrong, plausible branch).
fn fits_signed(delta: i64, bits: u32) -> bool {
    let limit = 1i64 << (bits - 1);
    (-limit..limit).contains(&delta)
}

fn apply_arm64(
    kind: u16,
    bytes: &[u8],
    file_offset: usize,
    place: u64,
    target: u64,
) -> Option<([u8; 8], i64)> {
    let word = || read_u32(bytes, file_offset);
    let sum = |addend: i64| (i128::from(target) + i128::from(addend)) as i64;
    let delta_to = |addend: i64| sum(addend).wrapping_sub(place as i64);
    let base = i128::from(COFF_OBJECT_IMAGE_BASE);
    match kind {
        IMAGE_REL_ARM64_ADDR64 => {
            let addend = in_place_integer(bytes, file_offset, 8);
            Some((data64(sum(addend) as u64), addend))
        }
        IMAGE_REL_ARM64_ADDR32 => {
            let addend = i64::from(read_i32(bytes, file_offset)?);
            Some((data32(sum(addend) as u32), addend))
        }
        IMAGE_REL_ARM64_ADDR32NB => {
            let addend = i64::from(read_i32(bytes, file_offset)?);
            Some((data32((i128::from(sum(addend)) - base) as u32), addend))
        }
        IMAGE_REL_ARM64_REL32 => {
            let addend = i64::from(read_i32(bytes, file_offset)?);
            Some((data32(delta_to(addend).wrapping_sub(4) as u32), addend))
        }
        IMAGE_REL_ARM64_BRANCH26 => {
            let insn = word()?;
            let addend = sign_extend(insn & 0x03ff_ffff, 26) << 2;
            let delta = delta_to(addend);
            (delta & 3 == 0 && fits_signed(delta >> 2, 26)).then(|| {
                let imm = ((delta >> 2) as u32) & 0x03ff_ffff;
                (data32((insn & 0xfc00_0000) | imm), addend)
            })
        }
        IMAGE_REL_ARM64_BRANCH19 => {
            let insn = word()?;
            let addend = sign_extend((insn >> 5) & 0x7_ffff, 19) << 2;
            let delta = delta_to(addend);
            (delta & 3 == 0 && fits_signed(delta >> 2, 19)).then(|| {
                let imm = (((delta >> 2) as u32) & 0x7_ffff) << 5;
                (data32((insn & !(0x7_ffff << 5)) | imm), addend)
            })
        }
        IMAGE_REL_ARM64_BRANCH14 => {
            let insn = word()?;
            let addend = sign_extend((insn >> 5) & 0x3fff, 14) << 2;
            let delta = delta_to(addend);
            (delta & 3 == 0 && fits_signed(delta >> 2, 14)).then(|| {
                let imm = (((delta >> 2) as u32) & 0x3fff) << 5;
                (data32((insn & !(0x3fff << 5)) | imm), addend)
            })
        }
        IMAGE_REL_ARM64_REL21 | IMAGE_REL_ARM64_PAGEBASE_REL21 => {
            // `adr` / `adrp`: immlo in bits 29-30, immhi in bits 5-23.
            let insn = word()?;
            let imm = ((insn >> 5) & 0x7_ffff) << 2 | ((insn >> 29) & 3);
            let stored = sign_extend(imm, 21);
            let is_page = kind == IMAGE_REL_ARM64_PAGEBASE_REL21;
            let (addend, delta) = if is_page {
                let addend = stored << 12;
                (addend, (sum(addend) >> 12) - ((place as i64) >> 12))
            } else {
                (stored, delta_to(stored))
            };
            fits_signed(delta, 21).then(|| {
                let imm = (delta as u32) & 0x1f_ffff;
                let encoded = ((imm & 3) << 29) | ((imm >> 2) << 5);
                (
                    data32((insn & !((3 << 29) | (0x7_ffff << 5))) | encoded),
                    addend,
                )
            })
        }
        IMAGE_REL_ARM64_PAGEOFFSET_12A => {
            let insn = word()?;
            let addend = i64::from((insn >> 10) & 0xfff);
            let offset = (sum(addend) as u32) & 0xfff;
            Some((data32((insn & !(0xfff << 10)) | (offset << 10)), addend))
        }
        IMAGE_REL_ARM64_PAGEOFFSET_12L => {
            let insn = word()?;
            // Load/store unsigned offset: the scale is `size` (bits 30-31),
            // or 16 bytes for a 128-bit SIMD access (V=1, size 0, opc bit 1).
            let simd = (insn >> 26) & 1 == 1;
            let shift = if simd && (insn >> 30) & 3 == 0 && (insn >> 23) & 1 == 1 {
                4
            } else {
                (insn >> 30) & 3
            };
            let addend = i64::from((insn >> 10) & 0xfff) << shift;
            let offset = ((sum(addend) as u32) & 0xfff) >> shift;
            Some((data32((insn & !(0xfff << 10)) | (offset << 10)), addend))
        }
        _ => None,
    }
}
