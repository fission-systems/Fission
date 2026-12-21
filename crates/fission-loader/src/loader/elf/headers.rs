use super::*;

#[derive(Debug, Clone, Copy)]
pub(super) struct ElfExtendedNumbers {
    pub(super) phnum: usize,
    pub(super) shnum: usize,
    pub(super) shstrndx: usize,
}

/// Number of `entsize`-byte table entries that fit between `offset` and the
/// end of a `file_len`-byte file (`entsize` 0 falls back to `default_size`).
fn table_entries_in_file(file_len: usize, offset: u64, entsize: u16, default_size: usize) -> usize {
    let entry = if entsize == 0 {
        default_size as u64
    } else {
        u64::from(entsize)
    };
    if entry == 0 {
        return 0;
    }
    usize::try_from((file_len as u64).saturating_sub(offset) / entry).unwrap_or(usize::MAX)
}

pub(super) fn resolve_extended_numbers_64(
    bytes: &[u8],
    header: &Elf64Header,
    endian: Endian,
) -> ElfExtendedNumbers {
    let mut phnum = header.phnum as usize;
    let mut shnum = header.shnum as usize;
    let mut shstrndx = header.shstrndx as usize;

    if header.shoff != 0 {
        let reader = ByteReader::new(bytes, endian);
        if let Ok(shdr0) = Elf64Shdr::parse(&reader, header.shoff as usize) {
            if shnum == 0 && shdr0.sh_size > 0 {
                shnum = shdr0.sh_size as usize;
            }
            if header.shstrndx == SHN_XINDEX {
                shstrndx = shdr0.sh_link as usize;
            }
            if header.phnum == PN_XNUM {
                phnum = shdr0.sh_info as usize;
            }
        }
    }

    // `sh_size`/`sh_info` of section 0 are 64/32-bit counts read from the
    // file; bound them by the entries the file can actually hold so a corrupt
    // count cannot drive a huge allocation or loop.
    shnum = shnum.min(table_entries_in_file(
        bytes.len(),
        header.shoff as u64,
        header.shentsize,
        Elf64Shdr::SIZE,
    ));
    phnum = phnum.min(table_entries_in_file(
        bytes.len(),
        header.phoff as u64,
        header.phentsize,
        Elf64Phdr::SIZE,
    ));

    ElfExtendedNumbers {
        phnum,
        shnum,
        shstrndx,
    }
}

pub(super) fn resolve_extended_numbers_32(
    bytes: &[u8],
    header: &Elf32Header,
    endian: Endian,
) -> ElfExtendedNumbers {
    let mut phnum = header.phnum as usize;
    let mut shnum = header.shnum as usize;
    let mut shstrndx = header.shstrndx as usize;

    if header.shoff != 0 {
        let reader = ByteReader::new(bytes, endian);
        if let Ok(shdr0) = Elf32Shdr::parse(&reader, header.shoff as usize) {
            if shnum == 0 && shdr0.sh_size > 0 {
                shnum = shdr0.sh_size as usize;
            }
            if header.shstrndx == SHN_XINDEX {
                shstrndx = shdr0.sh_link as usize;
            }
            if header.phnum == PN_XNUM {
                phnum = shdr0.sh_info as usize;
            }
        }
    }

    // `sh_size`/`sh_info` of section 0 are 64/32-bit counts read from the
    // file; bound them by the entries the file can actually hold so a corrupt
    // count cannot drive a huge allocation or loop.
    shnum = shnum.min(table_entries_in_file(
        bytes.len(),
        header.shoff as u64,
        header.shentsize,
        Elf32Shdr::SIZE,
    ));
    phnum = phnum.min(table_entries_in_file(
        bytes.len(),
        header.phoff as u64,
        header.phentsize,
        Elf32Phdr::SIZE,
    ));

    ElfExtendedNumbers {
        phnum,
        shnum,
        shstrndx,
    }
}

pub(super) fn read_load_segments_64<R: Read + Seek>(
    reader: &mut R,
    header: &Elf64Header,
    endian: Endian,
) -> Result<Vec<ElfLoadSegment>> {
    if header.phoff == 0 || header.phnum == 0 {
        return Ok(Vec::new());
    }
    let mut phnum = header.phnum as u64;
    if header.phnum == PN_XNUM && header.shoff != 0 {
        if reader.seek(SeekFrom::Start(header.shoff)).is_ok() {
            let mut shdr0_bytes = [0; Elf64Shdr::SIZE];
            if reader.read_exact(&mut shdr0_bytes).is_ok() {
                if let Ok(shdr0) = Elf64Shdr::parse(&ByteReader::new(&shdr0_bytes, endian), 0) {
                    phnum = shdr0.sh_info as u64;
                }
            }
        }
    }
    if phnum == 0 {
        return Ok(Vec::new());
    }
    let entry_size = if header.phentsize == 0 {
        Elf64Phdr::SIZE
    } else {
        header.phentsize as usize
    };
    if entry_size < Elf64Phdr::SIZE {
        return Err(err!(loader, "ELF64 program-header entry is too small"));
    }

    let mut segments = Vec::new();
    for index in 0..phnum {
        let offset = header
            .phoff
            .checked_add(
                index
                    .checked_mul(entry_size as u64)
                    .ok_or_else(|| err!(loader, "ELF64 program-header offset overflow"))?,
            )
            .ok_or_else(|| err!(loader, "ELF64 program-header offset overflow"))?;
        reader
            .seek(SeekFrom::Start(offset))
            .map_err(|error| err!(loader, "Could not seek to ELF64 program header: {error}"))?;
        let mut bytes = [0; Elf64Phdr::SIZE];
        reader
            .read_exact(&mut bytes)
            .map_err(|error| err!(loader, "Truncated ELF64 program-header table: {error}"))?;
        let phdr = Elf64Phdr::parse(&ByteReader::new(&bytes, endian), 0)?;
        if phdr.p_type == PT_LOAD && phdr.p_memsz > 0 {
            segments.push(ElfLoadSegment {
                file_offset: phdr.p_offset,
                virtual_address: phdr.p_vaddr,
                file_size: phdr.p_filesz,
                memory_size: phdr.p_memsz,
            });
        }
    }
    Ok(segments)
}

pub(super) fn read_load_segments_32<R: Read + Seek>(
    reader: &mut R,
    header: &Elf32Header,
    endian: Endian,
) -> Result<Vec<ElfLoadSegment>> {
    if header.phoff == 0 || header.phnum == 0 {
        return Ok(Vec::new());
    }
    let mut phnum = header.phnum as u64;
    if header.phnum == PN_XNUM && header.shoff != 0 {
        if reader.seek(SeekFrom::Start(header.shoff as u64)).is_ok() {
            let mut shdr0_bytes = [0; Elf32Shdr::SIZE];
            if reader.read_exact(&mut shdr0_bytes).is_ok() {
                if let Ok(shdr0) = Elf32Shdr::parse(&ByteReader::new(&shdr0_bytes, endian), 0) {
                    phnum = shdr0.sh_info as u64;
                }
            }
        }
    }
    if phnum == 0 {
        return Ok(Vec::new());
    }
    let entry_size = if header.phentsize == 0 {
        Elf32Phdr::SIZE
    } else {
        header.phentsize as usize
    };
    if entry_size < Elf32Phdr::SIZE {
        return Err(err!(loader, "ELF32 program-header entry is too small"));
    }

    let mut segments = Vec::new();
    for index in 0..phnum {
        let offset = (header.phoff as u64)
            .checked_add(
                index
                    .checked_mul(entry_size as u64)
                    .ok_or_else(|| err!(loader, "ELF32 program-header offset overflow"))?,
            )
            .ok_or_else(|| err!(loader, "ELF32 program-header offset overflow"))?;
        reader
            .seek(SeekFrom::Start(offset))
            .map_err(|error| err!(loader, "Could not seek to ELF32 program header: {error}"))?;
        let mut bytes = [0; Elf32Phdr::SIZE];
        reader
            .read_exact(&mut bytes)
            .map_err(|error| err!(loader, "Truncated ELF32 program-header table: {error}"))?;
        let phdr = Elf32Phdr::parse(&ByteReader::new(&bytes, endian), 0)?;
        if phdr.p_type == PT_LOAD && phdr.p_memsz > 0 {
            segments.push(ElfLoadSegment {
                file_offset: phdr.p_offset as u64,
                virtual_address: phdr.p_vaddr as u64,
                file_size: phdr.p_filesz as u64,
                memory_size: phdr.p_memsz as u64,
            });
        }
    }
    Ok(segments)
}

pub(super) fn read_program_headers_64(
    bytes: &[u8],
    header: &Elf64Header,
    phnum: usize,
    endian: Endian,
) -> Vec<Elf64Phdr> {
    if header.phoff == 0 || phnum == 0 {
        return Vec::new();
    }
    let reader = ByteReader::new(bytes, endian);
    let entry_size = if header.phentsize > 0 {
        header.phentsize as usize
    } else {
        Elf64Phdr::SIZE
    };
    (0..phnum)
        .filter_map(|index| {
            let offset = header
                .phoff
                .saturating_add(index as u64 * entry_size as u64) as usize;
            Elf64Phdr::parse(&reader, offset).ok()
        })
        .collect()
}

pub(super) fn read_program_headers_32(
    bytes: &[u8],
    header: &Elf32Header,
    phnum: usize,
    endian: Endian,
) -> Vec<Elf32Phdr> {
    if header.phoff == 0 || phnum == 0 {
        return Vec::new();
    }
    let reader = ByteReader::new(bytes, endian);
    let entry_size = if header.phentsize > 0 {
        header.phentsize as usize
    } else {
        Elf32Phdr::SIZE
    };
    (0..phnum)
        .filter_map(|index| {
            let offset =
                (header.phoff as u64).saturating_add(index as u64 * entry_size as u64) as usize;
            Elf32Phdr::parse(&reader, offset).ok()
        })
        .collect()
}

pub(super) fn image_base_from_phdrs_64(phdrs: &[Elf64Phdr]) -> Option<u64> {
    phdrs
        .iter()
        .filter(|phdr| phdr.p_type == PT_LOAD && phdr.p_memsz > 0)
        .map(|phdr| phdr.p_vaddr)
        .min()
}

pub(super) fn image_base_from_phdrs_32(phdrs: &[Elf32Phdr]) -> Option<u64> {
    phdrs
        .iter()
        .filter(|phdr| phdr.p_type == PT_LOAD && phdr.p_memsz > 0)
        .map(|phdr| phdr.p_vaddr as u64)
        .min()
}

pub(super) fn load_segments_as_sections_64(phdrs: &[Elf64Phdr]) -> Vec<SectionInfo> {
    phdrs
        .iter()
        .enumerate()
        .filter(|(_, phdr)| phdr.p_type == PT_LOAD && phdr.p_memsz > 0)
        .map(|(index, phdr)| SectionInfo {
            name: format!("PT_LOAD_{index}"),
            virtual_address: phdr.p_vaddr,
            virtual_size: phdr.p_memsz,
            file_offset: phdr.p_offset,
            file_size: phdr.p_filesz,
            is_executable: (phdr.p_flags & PF_X) != 0,
            is_readable: (phdr.p_flags & PF_R) != 0,
            is_writable: (phdr.p_flags & PF_W) != 0,
        })
        .collect()
}

pub(super) fn load_segments_as_sections_32(phdrs: &[Elf32Phdr]) -> Vec<SectionInfo> {
    phdrs
        .iter()
        .enumerate()
        .filter(|(_, phdr)| phdr.p_type == PT_LOAD && phdr.p_memsz > 0)
        .map(|(index, phdr)| SectionInfo {
            name: format!("PT_LOAD_{index}"),
            virtual_address: phdr.p_vaddr as u64,
            virtual_size: phdr.p_memsz as u64,
            file_offset: phdr.p_offset as u64,
            file_size: phdr.p_filesz as u64,
            is_executable: (phdr.p_flags & PF_X) != 0,
            is_readable: (phdr.p_flags & PF_R) != 0,
            is_writable: (phdr.p_flags & PF_W) != 0,
        })
        .collect()
}

pub(super) fn assign_relocatable_section_addresses_64(shdrs: &[Elf64Shdr]) -> Vec<u64> {
    let mut next = RELOCATABLE_IMAGE_BASE;
    let mut addresses = vec![0; shdrs.len()];
    for (index, shdr) in shdrs.iter().enumerate() {
        if (shdr.sh_flags & SHF_ALLOC) == 0 || shdr.sh_size == 0 {
            continue;
        }
        next = align_up(next, shdr.sh_addralign);
        addresses[index] = next;
        next = next.saturating_add(shdr.sh_size);
    }
    addresses
}

pub(super) fn assign_relocatable_section_addresses_32(shdrs: &[Elf32Shdr]) -> Vec<u64> {
    let mut next = RELOCATABLE_IMAGE_BASE;
    let mut addresses = vec![0; shdrs.len()];
    for (index, shdr) in shdrs.iter().enumerate() {
        if (shdr.sh_flags as u64 & SHF_ALLOC) == 0 || shdr.sh_size == 0 {
            continue;
        }
        next = align_up(next, shdr.sh_addralign as u64);
        addresses[index] = next;
        next = next.saturating_add(shdr.sh_size as u64);
    }
    addresses
}

fn align_up(value: u64, alignment: u64) -> u64 {
    let alignment = alignment.max(1);
    if !alignment.is_power_of_two() {
        return value;
    }
    // `sh_addralign` is untrusted: an alignment near 2^63 has no aligned
    // address above `value`, so leave the address where it is.
    value
        .checked_add(alignment - 1)
        .map_or(value, |bumped| bumped & !(alignment - 1))
}
