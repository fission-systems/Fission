//! Relocation sections stored in a compact form, expanded to ordinary
//! `SHT_RELA` entries so every reader of relocations sees them.
//!
//! - **Android packed** (`SHT_ANDROID_REL` / `SHT_ANDROID_RELA`, `APS2`): a
//!   stream of SLEB128 groups (Android 9+, `--pack-dyn-relocs=android`).
//! - **RELR** (`SHT_RELR` / `SHT_ANDROID_RELR`): a list of addresses and
//!   bitmaps naming `R_*_RELATIVE` sites; the addend is the pointer already in
//!   the image (Android 11+, recent glibc, `--pack-dyn-relocs=relr`).
//!
//! Left in packed form, a library built either way showed no `RELATIVE`
//! relocations at all, and the `GLOB_DAT` slots that name its imports were
//! gone with them. The decodings follow the formats as LLVM's `lld` writes and
//! `llvm-readelf` reads them.

use super::*;

const SHT_ANDROID_REL: u32 = 0x6000_0001;
const SHT_ANDROID_RELA: u32 = 0x6000_0002;
const SHT_RELR: u32 = 19;
const SHT_ANDROID_RELR: u32 = 0x6fff_ff00;

const GROUPED_BY_INFO: u64 = 1;
const GROUPED_BY_OFFSET_DELTA: u64 = 2;
const GROUPED_BY_ADDEND: u64 = 4;
const GROUP_HAS_ADDEND: u64 = 8;

/// Records expanded from all packed sections of one image. A well-formed
/// file's count is bounded by its size only loosely (a group repeats one
/// record with no per-record bytes), so the total is capped explicitly; the
/// rest is dropped, not guessed.
const MAX_EXPANDED_RELOCATIONS: usize = 2_000_000;

/// What the decoder needs of an ELF section header, whichever its width.
pub(super) trait PackedShdr: Clone {
    /// Pointer size of the image's class, in bytes.
    const WORD: usize;
    fn kind(&self) -> u32;
    fn offset(&self) -> u64;
    fn size(&self) -> u64;
    fn addr(&self) -> u64;
    fn flags(&self) -> u64;
    fn is_nobits(&self) -> bool {
        self.kind() == SHT_NOBITS
    }
    /// An `SHT_RELA` header for `size` bytes at `offset`, linked as `like`.
    fn synthetic_rela(like: &Self, offset: u64, size: u64) -> Self;
}

macro_rules! impl_packed_shdr {
    ($ty:ty, $word:expr, $entsize:expr) => {
        impl PackedShdr for $ty {
            const WORD: usize = $word;
            fn kind(&self) -> u32 {
                self.sh_type
            }
            fn offset(&self) -> u64 {
                u64::from(self.sh_offset)
            }
            fn size(&self) -> u64 {
                u64::from(self.sh_size)
            }
            fn addr(&self) -> u64 {
                u64::from(self.sh_addr)
            }
            fn flags(&self) -> u64 {
                u64::from(self.sh_flags)
            }
            fn synthetic_rela(like: &Self, offset: u64, size: u64) -> Self {
                let mut header = like.clone();
                header.sh_type = SHT_RELA;
                header.sh_offset = offset as _;
                header.sh_size = size as _;
                header.sh_entsize = $entsize;
                header
            }
        }
    };
}
impl_packed_shdr!(Elf64Shdr, 8, 24);
impl_packed_shdr!(Elf32Shdr, 4, 12);

/// One relocation, in the image's own `r_info` encoding.
struct Record {
    offset: u64,
    info: u64,
    addend: i64,
}

fn is_packed(kind: u32) -> bool {
    matches!(
        kind,
        SHT_ANDROID_REL | SHT_ANDROID_RELA | SHT_RELR | SHT_ANDROID_RELR
    )
}

/// `R_*_RELATIVE` of `machine`, the type a RELR entry stands for.
fn relative_type(machine: u16) -> Option<u64> {
    match machine {
        EM_X86_64 | EM_386 => Some(8),
        EM_AARCH64 => Some(1027),
        EM_ARM => Some(23),
        EM_RISCV | EM_LOONGARCH => Some(3),
        EM_PPC | EM_PPC64 => Some(22),
        _ => None,
    }
}

struct Sleb<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Sleb<'_> {
    fn next(&mut self) -> Option<i64> {
        let mut value = 0i64;
        let mut shift = 0u32;
        loop {
            let byte = *self.bytes.get(self.at)?;
            self.at += 1;
            if shift < 64 {
                value |= i64::from(byte & 0x7f) << shift;
            }
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    value |= -1i64 << shift;
                }
                return Some(value);
            }
            if shift > 70 {
                return None;
            }
        }
    }
}

/// Decode an `APS2` stream. `has_addend` is whether the section is the RELA
/// flavor; a REL group's records carry none.
fn decode_android(section: &[u8], word: usize, budget: usize) -> Vec<Record> {
    let mut out = Vec::new();
    if section.get(..4) != Some(b"APS2") {
        return out;
    }
    let mut stream = Sleb {
        bytes: section,
        at: 4,
    };
    let (Some(total), Some(mut offset)) = (stream.next(), stream.next()) else {
        return out;
    };
    let mut remaining = u64::try_from(total).unwrap_or(0);
    let mut addend = 0i64;
    let word_mask = if word == 4 { 0xffff_ffff } else { u64::MAX };
    while remaining > 0 {
        let (Some(group_size), Some(flags)) = (stream.next(), stream.next()) else {
            break;
        };
        let group_size = u64::try_from(group_size).unwrap_or(0);
        if group_size == 0 || group_size > remaining {
            break;
        }
        let flags = flags as u64;
        let by_info = flags & GROUPED_BY_INFO != 0;
        let by_delta = flags & GROUPED_BY_OFFSET_DELTA != 0;
        let by_addend = flags & GROUPED_BY_ADDEND != 0;
        let has_addend = flags & GROUP_HAS_ADDEND != 0;
        let group_delta = if by_delta { stream.next() } else { Some(0) };
        let group_info = if by_info { stream.next() } else { Some(0) };
        let (Some(group_delta), Some(group_info)) = (group_delta, group_info) else {
            break;
        };
        if by_addend && has_addend {
            let Some(step) = stream.next() else { break };
            addend = addend.wrapping_add(step);
        }
        if !has_addend {
            addend = 0;
        }
        for _ in 0..group_size {
            let delta = if by_delta {
                Some(group_delta)
            } else {
                stream.next()
            };
            let info = if by_info {
                Some(group_info)
            } else {
                stream.next()
            };
            let (Some(delta), Some(info)) = (delta, info) else {
                return out;
            };
            if has_addend && !by_addend {
                let Some(step) = stream.next() else {
                    return out;
                };
                addend = addend.wrapping_add(step);
            }
            offset = offset.wrapping_add(delta);
            if out.len() >= budget {
                return out;
            }
            out.push(Record {
                offset: offset as u64 & word_mask,
                info: info as u64 & word_mask,
                addend,
            });
        }
        remaining -= group_size;
    }
    out
}

/// The `word`-byte pointer stored at virtual address `va`, read from the
/// file-backed section that holds it.
fn pointer_at<S: PackedShdr>(data: &[u8], shdrs: &[S], va: u64, endian: Endian) -> Option<i64> {
    let section = shdrs.iter().find(|s| {
        s.flags() & SHF_ALLOC != 0
            && !s.is_nobits()
            && s.addr() <= va
            && va - s.addr() + S::WORD as u64 <= s.size()
    })?;
    let at = usize::try_from(section.offset() + (va - section.addr())).ok()?;
    let raw = data.get(at..at.checked_add(S::WORD)?)?;
    Some(match (S::WORD, endian) {
        (8, Endian::Little) => i64::from_le_bytes(raw.try_into().ok()?),
        (8, Endian::Big) => i64::from_be_bytes(raw.try_into().ok()?),
        (_, Endian::Little) => i64::from(u32::from_le_bytes(raw.try_into().ok()?)),
        (_, Endian::Big) => i64::from(u32::from_be_bytes(raw.try_into().ok()?)),
    })
}

fn decode_relr<S: PackedShdr>(
    section: &[u8],
    data: &[u8],
    shdrs: &[S],
    endian: Endian,
    relative: u64,
    budget: usize,
) -> Vec<Record> {
    let word = S::WORD;
    let bits = (word * 8 - 1) as u64;
    let mut out = Vec::new();
    let mut next = 0u64;
    for entry in section.chunks_exact(word) {
        let value = match (word, endian) {
            (8, Endian::Little) => u64::from_le_bytes(entry.try_into().unwrap_or([0; 8])),
            (8, Endian::Big) => u64::from_be_bytes(entry.try_into().unwrap_or([0; 8])),
            (_, Endian::Little) => {
                u64::from(u32::from_le_bytes(entry.try_into().unwrap_or([0; 4])))
            }
            (_, Endian::Big) => u64::from(u32::from_be_bytes(entry.try_into().unwrap_or([0; 4]))),
        };
        let mut sites = Vec::new();
        if value & 1 == 0 {
            sites.push(value);
            next = value.wrapping_add(word as u64);
        } else {
            for bit in 0..bits {
                if (value >> (bit + 1)) & 1 != 0 {
                    sites.push(next.wrapping_add(bit * word as u64));
                }
            }
            next = next.wrapping_add(bits * word as u64);
        }
        for site in sites {
            if out.len() >= budget {
                return out;
            }
            out.push(Record {
                offset: site,
                info: relative,
                addend: pointer_at(data, shdrs, site, endian).unwrap_or(0),
            });
        }
    }
    out
}

fn write_record<S: PackedShdr>(out: &mut Vec<u8>, record: &Record, endian: Endian) {
    macro_rules! put {
        ($value:expr, $ty:ty) => {
            out.extend_from_slice(&match endian {
                Endian::Little => <$ty>::to_le_bytes($value),
                Endian::Big => <$ty>::to_be_bytes($value),
            })
        };
    }
    if S::WORD == 8 {
        put!(record.offset, u64);
        put!(record.info, u64);
        put!(record.addend, i64);
    } else {
        put!(record.offset as u32, u32);
        put!(record.info as u32, u32);
        put!(record.addend as i32, i32);
    }
}

/// The image's data and section headers with every packed relocation section
/// followed by an `SHT_RELA` section holding its expanded records; `None`
/// when the image has no packed relocations (or they decode to nothing).
/// Existing section indexes do not move, and the original file bytes are the
/// prefix of the returned data.
pub(super) fn expand<S: PackedShdr>(
    data: &[u8],
    shdrs: &[S],
    endian: Endian,
    machine: u16,
) -> Option<(Vec<u8>, Vec<S>)> {
    if !shdrs.iter().any(|s| is_packed(s.kind())) {
        return None;
    }
    let mut out_data = data.to_vec();
    let mut out_shdrs = shdrs.to_vec();
    let mut total = 0usize;
    for shdr in shdrs.iter().filter(|s| is_packed(s.kind())) {
        let start = usize::try_from(shdr.offset()).ok()?;
        let end = start.checked_add(usize::try_from(shdr.size()).ok()?)?;
        let Some(section) = data.get(start..end) else {
            continue;
        };
        let budget = MAX_EXPANDED_RELOCATIONS - total;
        let records = match shdr.kind() {
            SHT_ANDROID_REL | SHT_ANDROID_RELA => decode_android(section, S::WORD, budget),
            _ => match relative_type(machine) {
                Some(relative) => decode_relr(section, data, shdrs, endian, relative, budget),
                None => Vec::new(),
            },
        };
        if records.is_empty() {
            continue;
        }
        total += records.len();
        let offset = out_data.len() as u64;
        for record in &records {
            write_record::<S>(&mut out_data, record, endian);
        }
        let size = out_data.len() as u64 - offset;
        out_shdrs.push(S::synthetic_rela(shdr, offset, size));
    }
    (total > 0).then_some((out_data, out_shdrs))
}
