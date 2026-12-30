//! Cleanroom PE32+ loader for UEFI applications (`bootmgfw.efi`, a Linux
//! `CONFIG_EFI_STUB` kernel, EFI test stubs).
//!
//! An image that cannot be loaded as written is an error, never a partly
//! loaded success: a foreign machine type, a section or relocation outside
//! `SizeOfImage`, section data the file does not hold, relocations that are
//! missing, malformed or of an unknown type. Signatures and the checksum are
//! not verified (there is no Secure Boot).

use crate::system::bus::{BusError, SystemBus};

const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_RELOCS_STRIPPED: u16 = 0x0001;
const IMAGE_SUBSYSTEM_EFI_APPLICATION: u16 = 10;
const PE32_PLUS_MAGIC: u16 = 0x020B;
/// The most sections the PE format's own loader accepts. It also bounds the
/// copying one image can cause to this many times the file size.
const MAX_SECTIONS: u16 = 96;
const SECTION_HEADER_SIZE: usize = 40;
/// Offset of the data directories in the PE32+ optional header.
const DATA_DIRECTORIES: usize = 112;
const BASE_RELOCATION_DIRECTORY: usize = 5;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UefiError {
    #[error("PE32+ image too small ({0} bytes)")]
    TooSmall(usize),
    #[error("invalid MZ DOS signature")]
    InvalidMz,
    #[error("invalid PE signature")]
    InvalidPe,
    #[error("not a PE32+ (64-bit) image (magic=0x{0:04X})")]
    NotPe32Plus(u16),
    #[error("image is for machine 0x{0:04X}, not x86-64 (0x8664)")]
    WrongMachine(u16),
    #[error("subsystem {0} is not an EFI application (10)")]
    NotEfiApplication(u16),
    #[error("malformed PE image: {0}")]
    Malformed(&'static str),
    #[error("bus error: {0}")]
    Bus(#[from] BusError),
}

/// Parsed PE32+ header fields of a UEFI application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pe32PlusEntry {
    pub machine: u16,
    pub subsystem: u16,
    pub image_base: u64,
    pub entry_rva: u32,
    pub size_of_image: u32,
    size_of_headers: u32,
    number_of_sections: u16,
    section_table: usize,
    /// RVA and size of the base relocation directory, if it has one.
    relocations: Option<(u32, u32)>,
    relocations_stripped: bool,
}

/// Result of mapping a PE32+ EFI executable into guest RAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedPeImage {
    pub image_base: u64,
    pub entry_point: u64,
    pub size_of_image: u32,
}

fn field<const N: usize>(image: &[u8], at: usize) -> Result<[u8; N], UefiError> {
    at.checked_add(N)
        .and_then(|end| image.get(at..end))
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(UefiError::TooSmall(image.len()))
}

fn u16_at(image: &[u8], at: usize) -> Result<u16, UefiError> {
    field(image, at).map(u16::from_le_bytes)
}

fn u32_at(image: &[u8], at: usize) -> Result<u32, UefiError> {
    field(image, at).map(u32::from_le_bytes)
}

impl Pe32PlusEntry {
    pub fn parse(image: &[u8]) -> Result<Self, UefiError> {
        if &field::<2>(image, 0)? != b"MZ" {
            return Err(UefiError::InvalidMz);
        }
        let pe = u32_at(image, 0x3C)? as usize;
        if &field::<4>(image, pe)? != b"PE\0\0" {
            return Err(UefiError::InvalidPe);
        }
        // The signature was read at `pe`, so these small sums cannot overflow.
        let coff = pe + 4;
        let optional = coff + 20;
        let magic = u16_at(image, optional)?;
        if magic != PE32_PLUS_MAGIC {
            return Err(UefiError::NotPe32Plus(magic));
        }
        let optional_size = usize::from(u16_at(image, coff + 16)?);
        let directories = u32_at(image, optional + 108)? as usize;
        let relocation_entry = DATA_DIRECTORIES + BASE_RELOCATION_DIRECTORY * 8;
        let mut relocations = None;
        if directories > BASE_RELOCATION_DIRECTORY && optional_size >= relocation_entry + 8 {
            let rva = u32_at(image, optional + relocation_entry)?;
            let size = u32_at(image, optional + relocation_entry + 4)?;
            if size != 0 {
                relocations = Some((rva, size));
            }
        }
        Ok(Self {
            machine: u16_at(image, coff)?,
            subsystem: u16_at(image, optional + 68)?,
            image_base: u64::from_le_bytes(field(image, optional + 24)?),
            entry_rva: u32_at(image, optional + 16)?,
            size_of_image: u32_at(image, optional + 56)?,
            size_of_headers: u32_at(image, optional + 60)?,
            number_of_sections: u16_at(image, coff + 2)?,
            section_table: optional + optional_size,
            relocations,
            relocations_stripped: u16_at(image, coff + 18)? & IMAGE_FILE_RELOCS_STRIPPED != 0,
        })
    }

    /// Where the bytes of section `index` come from and go to: file offset,
    /// RVA and length. The rest of the section is zero-filled memory.
    fn section_data(&self, image: &[u8], index: usize) -> Result<(usize, u32, usize), UefiError> {
        let header = self.section_table + index * SECTION_HEADER_SIZE;
        let virtual_size = u32_at(image, header + 8)?;
        let rva = u32_at(image, header + 12)?;
        let raw_size = u32_at(image, header + 16)?;
        let raw = u32_at(image, header + 20)?;
        let in_memory = if virtual_size == 0 {
            raw_size
        } else {
            virtual_size
        };
        if rva
            .checked_add(in_memory)
            .is_none_or(|end| end > self.size_of_image)
        {
            return Err(UefiError::Malformed("section outside SizeOfImage"));
        }
        if raw == 0 || raw_size == 0 {
            return Ok((0, rva, 0));
        }
        if raw
            .checked_add(raw_size)
            .is_none_or(|end| end as usize > image.len())
        {
            return Err(UefiError::Malformed("section data outside the file"));
        }
        Ok((raw as usize, rva, raw_size.min(in_memory) as usize))
    }
}

/// Load a PE32+ EFI application into guest RAM at `load_base`: headers and
/// sections, everything else in `SizeOfImage` zero, base relocations applied.
///
/// Nothing is written unless the headers are sound and `SizeOfImage` bytes of
/// RAM lie at `load_base`. An error found later (in the relocations) leaves
/// the partly prepared image behind; the caller must not run it.
pub fn load_pe32_plus_image(
    bus: &mut SystemBus,
    image: &[u8],
    load_base: u64,
) -> Result<LoadedPeImage, UefiError> {
    let pe = Pe32PlusEntry::parse(image)?;
    if pe.machine != IMAGE_FILE_MACHINE_AMD64 {
        return Err(UefiError::WrongMachine(pe.machine));
    }
    if pe.subsystem != IMAGE_SUBSYSTEM_EFI_APPLICATION {
        return Err(UefiError::NotEfiApplication(pe.subsystem));
    }
    if pe.entry_rva == 0 || pe.entry_rva >= pe.size_of_image {
        return Err(UefiError::Malformed("entry point outside the image"));
    }
    if pe.size_of_headers > pe.size_of_image || pe.size_of_headers as usize > image.len() {
        return Err(UefiError::Malformed("SizeOfHeaders outside the image"));
    }
    if pe.number_of_sections > MAX_SECTIONS {
        return Err(UefiError::Malformed("more than 96 sections"));
    }
    let sections = (0..usize::from(pe.number_of_sections))
        .map(|index| pe.section_data(image, index))
        .collect::<Result<Vec<_>, _>>()?;
    let size = u64::from(pe.size_of_image);
    let in_ram = load_base.checked_add(size).is_some_and(|end| {
        bus.ram_ranges()
            .any(|(start, ram_end)| start <= load_base && end <= ram_end)
    });
    if !in_ram {
        return Err(UefiError::Bus(BusError::UnmappedRange {
            addr: load_base,
            size: pe.size_of_image as usize,
        }));
    }

    super::zero(bus, load_base, size)?;
    bus.load_phys_bytes(load_base, &image[..pe.size_of_headers as usize])?;
    for (raw, rva, len) in sections {
        bus.load_phys_bytes(load_base + u64::from(rva), &image[raw..raw + len])?;
    }
    if load_base != pe.image_base {
        relocate(bus, &pe, image.len(), load_base)?;
    }

    Ok(LoadedPeImage {
        image_base: load_base,
        entry_point: load_base + u64::from(pe.entry_rva),
        size_of_image: pe.size_of_image,
    })
}

/// Apply the base relocation directory (PE format, "The .reloc Section") to
/// the image already copied to `load_base`.
fn relocate(
    bus: &mut SystemBus,
    pe: &Pe32PlusEntry,
    file_size: usize,
    load_base: u64,
) -> Result<(), UefiError> {
    let Some((rva, size)) = pe.relocations else {
        // Position-independent images carry no relocations; images whose
        // relocations were removed run at their own ImageBase only.
        return if pe.relocations_stripped {
            Err(UefiError::Malformed(
                "relocations were stripped but the image is not at its ImageBase",
            ))
        } else {
            Ok(())
        };
    };
    if rva
        .checked_add(size)
        .is_none_or(|end| end > pe.size_of_image)
    {
        return Err(UefiError::Malformed(
            "relocation directory outside SizeOfImage",
        ));
    }
    // The directory is section data, so the file holds at least that much.
    if size as usize > file_size {
        return Err(UefiError::Malformed(
            "relocation directory larger than the file",
        ));
    }
    let mut table = vec![0u8; size as usize];
    bus.read_phys_bytes(load_base + u64::from(rva), &mut table)?;

    let delta = load_base.wrapping_sub(pe.image_base);
    let mut rest = &table[..];
    while rest.iter().any(|&byte| byte != 0) {
        let malformed = UefiError::Malformed("relocation block");
        let (Ok(page), Ok(block_size)) = (u32_at(rest, 0), u32_at(rest, 4)) else {
            return Err(malformed);
        };
        let Some(entries) = rest.get(8..block_size as usize) else {
            return Err(malformed);
        };
        if entries.len() % 2 != 0 {
            return Err(malformed);
        }
        for entry in entries.chunks_exact(2) {
            let entry = u16::from_le_bytes([entry[0], entry[1]]);
            let width = match entry >> 12 {
                0 => continue, // IMAGE_REL_BASED_ABSOLUTE: padding
                3 => 4u8,      // IMAGE_REL_BASED_HIGHLOW
                10 => 8,       // IMAGE_REL_BASED_DIR64
                _ => return Err(UefiError::Malformed("unknown relocation type")),
            };
            let target = u64::from(page) + u64::from(entry & 0x0FFF);
            if target + u64::from(width) > u64::from(pe.size_of_image) {
                return Err(UefiError::Malformed("relocation outside the image"));
            }
            let at = load_base + target;
            let value = bus.read_phys(at, width).wrapping_add(delta);
            bus.write_phys(at, width, value);
        }
        rest = &rest[block_size as usize..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::boot::test_images::{RELOCATION_DIRECTORY, build_pe, small_pe};

    const RAM: u64 = 0x20_0000;

    fn ram() -> SystemBus {
        let mut bus = SystemBus::new();
        bus.map_ram(0, RAM).unwrap();
        bus
    }

    fn put_u32(image: &mut [u8], at: usize, value: u32) {
        image[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// `.text` at 0x1000 with a DIR64 and a HIGHLOW slot, `.reloc` at 0x2000.
    fn relocatable_pe() -> Vec<u8> {
        let mut data = vec![0u8; 0x10];
        data[0..8].copy_from_slice(&0x10_1234u64.to_le_bytes());
        data[8..12].copy_from_slice(&0x10_5678u32.to_le_bytes());
        let mut block = Vec::new();
        block.extend_from_slice(&0x1000u32.to_le_bytes());
        block.extend_from_slice(&16u32.to_le_bytes());
        for entry in [0xA000u16, 0x3008, 0, 0] {
            block.extend_from_slice(&entry.to_le_bytes());
        }
        let mut pe = build_pe(
            &[(0x1000, 0x100, data), (0x2000, 16, block)],
            0x3000,
            0x1000,
        );
        put_u32(&mut pe, RELOCATION_DIRECTORY, 0x2000);
        put_u32(&mut pe, RELOCATION_DIRECTORY + 4, 16);
        pe
    }

    #[test]
    fn parses_the_header_and_refuses_an_e_lfanew_past_the_end() {
        let pe = Pe32PlusEntry::parse(&small_pe()).unwrap();
        assert_eq!(
            (pe.machine, pe.subsystem, pe.entry_rva, pe.size_of_image),
            (0x8664, 10, 0x1000, 0x3000)
        );
        let mut bad = vec![0u8; 0x100];
        bad[0..2].copy_from_slice(b"MZ");
        put_u32(&mut bad, 0x3C, u32::MAX);
        assert_eq!(Pe32PlusEntry::parse(&bad), Err(UefiError::TooSmall(0x100)));
    }

    #[test]
    fn relocates_and_zeroes_what_the_file_does_not_hold() {
        let mut bus = ram();
        bus.write_phys_u64(0x18_1080, 0xDEAD_BEEF_CAFE_BABE);
        let loaded = load_pe32_plus_image(&mut bus, &relocatable_pe(), 0x18_0000).unwrap();
        assert_eq!(loaded.entry_point, 0x18_1000);
        assert_eq!(bus.read_phys_u64(0x18_1000), 0x18_1234);
        assert_eq!(bus.read_phys_u32(0x18_1008), 0x18_5678);
        assert_eq!(bus.read_phys_u64(0x18_1080), 0);
        // At its own ImageBase nothing is relocated.
        load_pe32_plus_image(&mut bus, &relocatable_pe(), 0x10_0000).unwrap();
        assert_eq!(bus.read_phys_u64(0x10_1000), 0x10_1234);
    }

    /// A 40 KiB file of 1,000 overlapping 60 MiB `.bss` sections took 23 s to
    /// load; the size of the zero fill now comes from `SizeOfImage`, once.
    #[test]
    fn section_count_and_extent_are_bounded() {
        let mut many = build_pe(&[], 0x3000, 0x1000);
        let table = many.len();
        many.resize(table + 1000 * SECTION_HEADER_SIZE, 0);
        many[0x86..0x88].copy_from_slice(&1000u16.to_le_bytes());
        assert_eq!(
            load_pe32_plus_image(&mut ram(), &many, 0x10_0000),
            Err(UefiError::Malformed("more than 96 sections"))
        );

        for (rva, virtual_size) in [(0x8_0000, 0x40), (0x1000, 60 << 20), (0xFFFF_F000, 0x2000)] {
            let pe = build_pe(&[(rva, virtual_size, vec![0x90; 0x40])], 0x3000, 0x1000);
            assert_eq!(
                load_pe32_plus_image(&mut ram(), &pe, 0x10_0000),
                Err(UefiError::Malformed("section outside SizeOfImage")),
                "rva 0x{rva:X}"
            );
        }

        let outside_ram = build_pe(&[], 0xFFFF_F000, 0x1000);
        assert!(matches!(
            load_pe32_plus_image(&mut ram(), &outside_ram, 0x10_0000),
            Err(UefiError::Bus(_))
        ));
    }

    #[test]
    fn relocations_that_cannot_be_applied_are_errors() {
        let load = |pe: &[u8]| load_pe32_plus_image(&mut ram(), pe, 0x18_0000);
        assert!(load(&relocatable_pe()).is_ok());

        // Directory size: 4 GiB, past the image, larger than the file.
        for size in [0xFFFF_FFF8, 0x1001, 0x1000] {
            let mut pe = relocatable_pe();
            put_u32(&mut pe, RELOCATION_DIRECTORY + 4, size);
            assert!(load(&pe).is_err(), "directory size 0x{size:X}");
        }
        // Block at file offset 0x600: page RVA, block size, entries.
        for (at, value) in [
            (0x600, 0x2FF9),      // DIR64 slot crossing the end of the image
            (0x600, 0x7FFF_F000), // page outside the image
            (0x604, 4),           // smaller than its own header
            (0x604, 17),          // odd
            (0x604, 24),          // past the directory
            (0x608, 0x5000_5000), // relocation type 5
        ] {
            let mut pe = relocatable_pe();
            put_u32(&mut pe, at, value);
            assert!(load(&pe).is_err(), "0x{value:X} at 0x{at:X}");
        }
        let mut stripped = small_pe();
        assert!(load(&stripped).is_ok());
        stripped[0x96] |= IMAGE_FILE_RELOCS_STRIPPED as u8;
        assert!(load(&stripped).is_err());
        assert!(load_pe32_plus_image(&mut ram(), &stripped, 0x10_0000).is_ok());
    }

    #[test]
    fn images_that_are_not_complete_x86_64_applications_are_refused() {
        let load = |pe: &[u8]| load_pe32_plus_image(&mut ram(), pe, 0x10_0000);
        let mut cut = small_pe();
        cut.truncate(0x410);
        assert_eq!(
            load(&cut),
            Err(UefiError::Malformed("section data outside the file"))
        );
        let mut arm = small_pe();
        arm[0x84..0x86].copy_from_slice(&0xAA64u16.to_le_bytes());
        assert_eq!(load(&arm), Err(UefiError::WrongMachine(0xAA64)));
        let mut console = small_pe();
        console[0x98 + 68] = 3;
        assert_eq!(load(&console), Err(UefiError::NotEfiApplication(3)));
        for entry in [0, 0x3000] {
            assert_eq!(
                load(&build_pe(&[], 0x3000, entry)),
                Err(UefiError::Malformed("entry point outside the image"))
            );
        }
    }
}
