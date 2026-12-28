use crate::loader::reader::{ByteReader, Endian};
use crate::loader::types::{
    DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, LoaderSymbolInfo,
    LoaderSymbolKind, SectionInfo, extract_cstring,
};
use crate::prelude::*;
use fission_core::architecture::select_elf_load_spec_with_compiler;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};

pub mod eh_frame;
pub mod lsda;
pub mod schema;
use schema::*;

mod packed_relocs;
mod plt;
mod relocation_patches;
use relocation_patches::{
    ExternalSlots, aarch64_relocation_patches_64, apply_u32_relocation_patches,
    apply_u64_relocation_patches, arm_relocation_patches_32, bpf_relocation_patches_64,
    loongarch_relocation_patches_32, loongarch_relocation_patches_64,
    ppc64_function_descriptor_map_64, ppc64_linked_function_descriptor_map_64,
    riscv_relocation_patches_64, x86_64_relocation_patches_64,
};
#[cfg(test)]
use relocation_patches::{
    apply_arm_relocation_to_word, apply_loongarch_relocation_to_word,
    apply_riscv_relocation_to_word, arm_branch_addend, symbol_value_32, symbol_value_64,
};
mod header_types;
mod headers;
mod parse;
mod relocations;
mod symbols;
#[cfg(test)]
mod tests;
mod versions;
use headers::{read_load_segments_32, read_load_segments_64};
use relocations::decode_plt_stub_got_slot;
use symbols::{section_bytes, symbol_name_64, symbol_string_table_64};
pub struct ElfLoader;

/// A loadable ELF program-header range, retaining the file/virtual-coordinate
/// pair needed to correlate an ELF image with process mappings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfLoadSegment {
    /// Byte offset of the segment in the ELF file.
    pub file_offset: u64,
    /// ELF virtual address corresponding to `file_offset`.
    pub virtual_address: u64,
    /// Number of file-backed bytes in the segment.
    pub file_size: u64,
    /// Number of bytes occupied in memory, including any zero-filled tail.
    pub memory_size: u64,
}

const ET_REL: u16 = 1;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 0x1;
const PF_W: u32 = 0x2;
const PF_R: u32 = 0x4;
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;
const SHT_NOBITS: u32 = 8;
const SHN_UNDEF: u16 = 0;
const _SHN_LORESERVE: u16 = 0xff00;
const SHN_XINDEX: u16 = 0xffff;
const PN_XNUM: u16 = 0xffff;
const SHN_ABS: u16 = 0xfff1;
const STT_NOTYPE: u8 = 0;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const STB_LOCAL: u8 = 0;
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const EM_MIPS: u16 = 8;
const EM_PPC: u16 = 20;
const EM_PPC64: u16 = 21;
const EM_S390: u16 = 22;
const EM_ARM: u16 = 40;
const EM_RISCV: u16 = 243;
const EM_BPF: u16 = 247;
const EM_LOONGARCH: u16 = 258;
const R_BPF_64_64: u32 = 1;
const R_BPF_64_ABS64: u32 = 2;
const R_BPF_64_ABS32: u32 = 3;
const EM_386: u16 = 3;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const R_X86_64_64: u32 = 1;
const R_X86_64_PC32: u32 = 2;
/// A call/jump to a symbol through the PLT; against a symbol defined in the same
/// object it is `S + A - P`, exactly `R_X86_64_PC32`.
const R_X86_64_PLT32: u32 = 4;
const R_X86_64_GLOB_DAT: u32 = 6;
const R_X86_64_JUMP_SLOT: u32 = 7;
const R_X86_64_32: u32 = 10;
const R_X86_64_32S: u32 = 11;
// i386 uses the same type ids as x86_64 for GLOB_DAT/JMP_SLOT (6/7).
// AArch64 dynamic import slots
const R_AARCH64_ABS64: u32 = 257;
const R_AARCH64_ABS32: u32 = 258;
const R_AARCH64_PREL32: u32 = 261;
const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
const R_AARCH64_LDST8_ABS_LO12_NC: u32 = 278;
const R_AARCH64_JUMP26: u32 = 282;
const R_AARCH64_CALL26: u32 = 283;
const R_AARCH64_LDST16_ABS_LO12_NC: u32 = 284;
const R_AARCH64_LDST32_ABS_LO12_NC: u32 = 285;
const R_AARCH64_LDST64_ABS_LO12_NC: u32 = 286;
const R_AARCH64_LDST128_ABS_LO12_NC: u32 = 299;
const R_AARCH64_GLOB_DAT: u32 = 1025;
const R_AARCH64_JUMP_SLOT: u32 = 1026;
const R_386_GLOB_DAT: u32 = 6;
const R_386_JMP_SLOT: u32 = 7;
const R_ARM_GLOB_DAT: u32 = 21;
const R_ARM_JUMP_SLOT: u32 = 22;
const R_PPC_GLOB_DAT: u32 = 20;
const R_PPC_JMP_SLOT: u32 = 21;
const R_RISCV_JUMP_SLOT: u32 = 5;
const R_LARCH_JUMP_SLOT: u32 = 5;
const R_MIPS_GLOB_DAT: u32 = 51;
const R_MIPS_JUMP_SLOT: u32 = 127;
const R_390_GLOB_DAT: u32 = 10;
const R_390_JMP_SLOT: u32 = 11;
/// `e_flags` bit of an ARM image whose instructions are little-endian although
/// its data (`EI_DATA`) is big-endian (BE8).
const EF_ARM_BE8: u32 = 0x0080_0000;
const R_ARM_PC24: u32 = 1;
const R_ARM_ABS32: u32 = 2;
const R_ARM_CALL: u32 = 28;
const R_ARM_JUMP24: u32 = 29;
const R_ARM_MOVW_ABS_NC: u32 = 43;
const R_ARM_MOVT_ABS: u32 = 44;
const R_ARM_THM_MOVW_ABS_NC: u32 = 47;
const R_ARM_THM_MOVT_ABS: u32 = 48;
const R_PPC64_ADDR64: u32 = 38;
const R_RISCV_HI20: u32 = 26;
const R_RISCV_LO12_I: u32 = 27;
const R_RISCV_LO12_S: u32 = 28;
const R_RISCV_RELAX: u32 = 51;
const R_LARCH_B16: u32 = 64;
const R_LARCH_B21: u32 = 65;
const R_LARCH_B26: u32 = 66;
const RELOCATABLE_IMAGE_BASE: u64 = 0x100000;
const ELF_EXTERNAL_IMAGE_BASE: u64 = 0xffff_2000_0000_0000;

fn elf_section_runtime_access(sh_flags: u64) -> (bool, bool, bool) {
    let allocated = sh_flags & SHF_ALLOC != 0;
    (
        allocated && sh_flags & SHF_EXECINSTR != 0,
        allocated,
        allocated && sh_flags & SHF_WRITE != 0,
    )
}

/// Marks read-only what the dynamic linker seals after relocation
/// (`PT_GNU_RELRO`).
fn seal_relro(sections: &mut [SectionInfo], start: u64, size: u64) {
    let end = start.saturating_add(size);
    for section in sections {
        let section_end = section.virtual_address.saturating_add(section.virtual_size);
        if start <= section.virtual_address && section_end <= end {
            section.is_writable = false;
        }
    }
}

fn elf_section_file_size(section_type: u32, virtual_size: u64) -> u64 {
    if section_type == SHT_NOBITS {
        0
    } else {
        virtual_size
    }
}

impl ElfLoader {
    /// Read the `PT_LOAD` facts needed to map file offsets to ELF virtual
    /// addresses. This deliberately avoids the full loader pipeline: callers
    /// such as a live debugger need only the program-header coordinate pairs,
    /// not symbol analysis or post-load enrichment.
    pub fn load_segments(bytes: &[u8]) -> Result<Vec<ElfLoadSegment>> {
        Self::load_segments_from_reader(&mut std::io::Cursor::new(bytes))
    }

    /// Read loadable segment facts without loading or analyzing the whole
    /// mapped file. The reader is repositioned as needed and may be reused by
    /// callers that also need to verify the file identity.
    pub fn load_segments_from_reader<R: Read + Seek>(
        reader: &mut R,
    ) -> Result<Vec<ElfLoadSegment>> {
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|error| err!(loader, "Could not seek to ELF header: {error}"))?;
        let mut ident_bytes = [0; 16];
        reader
            .read_exact(&mut ident_bytes)
            .map_err(|error| err!(loader, "Could not read ELF identification: {error}"))?;
        let ident = ElfIdent::parse(&ident_bytes)?;
        let endian = match ident.endian {
            1 => Endian::Little,
            2 => Endian::Big,
            other => return Err(err!(loader, "Invalid ELF byte order {other}")),
        };

        let segments = match ident.class {
            2 => {
                reader
                    .seek(SeekFrom::Start(0))
                    .map_err(|error| err!(loader, "Could not seek to ELF64 header: {error}"))?;
                let mut header_bytes = [0; 64];
                reader
                    .read_exact(&mut header_bytes)
                    .map_err(|error| err!(loader, "Could not read ELF64 header: {error}"))?;
                let header_reader = ByteReader::new(&header_bytes, endian);
                let header = Elf64Header::parse(&header_bytes, &header_reader)?;
                read_load_segments_64(reader, &header, endian)?
            }
            1 => {
                reader
                    .seek(SeekFrom::Start(0))
                    .map_err(|error| err!(loader, "Could not seek to ELF32 header: {error}"))?;
                let mut header_bytes = [0; 52];
                reader
                    .read_exact(&mut header_bytes)
                    .map_err(|error| err!(loader, "Could not read ELF32 header: {error}"))?;
                let header_reader = ByteReader::new(&header_bytes, endian);
                let header = Elf32Header::parse(&header_bytes, &header_reader)?;
                read_load_segments_32(reader, &header, endian)?
            }
            other => return Err(err!(loader, "Unsupported ELF class {other}")),
        };

        Ok(segments)
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        Self::parse_with_language(data, path, None)
    }

    pub fn parse_with_language(
        data: DataBuffer,
        path: String,
        language: Option<&crate::loader::pipeline::ExplicitLanguage>,
    ) -> Result<LoadedBinary> {
        // 1. Read Identification (first 16 bytes)
        let ident = ElfIdent::parse(data.as_slice())?;

        let is_64 = ident.class == 2;
        let is_little = ident.endian == 1; // 1=Little, 2=Big
        let endian = if is_little {
            Endian::Little
        } else {
            Endian::Big
        };

        // Now we can move `data`
        if is_64 {
            Self::parse_64(data, path, endian, language)
        } else {
            Self::parse_32(data, path, endian, language)
        }
    }

    fn has_go_pclntab(sections: &[SectionInfo]) -> bool {
        sections.iter().any(|section| {
            matches!(
                section.name.as_str(),
                ".gopclntab" | "__gopclntab" | "gopclntab"
            )
        })
    }

    fn resolve_load_spec(
        machine: u16,
        class: u8,
        endian: u8,
        flags: u32,
        image_base: u64,
        compiler_hint: Option<&str>,
        language: Option<&crate::loader::pipeline::ExplicitLanguage>,
    ) -> Result<(
        fission_core::architecture::ArchitectureDescriptor,
        fission_core::architecture::BinaryLoadSpec,
    )> {
        if let Some(explicit) = language {
            let compiler_spec_id =
                fission_core::architecture::preferred_compiler_spec_id(&explicit.language_id)
                    .unwrap_or_else(|| "default".to_string());
            return Ok((
                explicit.architecture.clone(),
                fission_core::architecture::BinaryLoadSpec::new(
                    "ELF",
                    image_base,
                    &explicit.language_id,
                    compiler_spec_id,
                    &explicit.source,
                ),
            ));
        }
        select_elf_load_spec_with_compiler(machine, class, endian, flags, compiler_hint, image_base)
            .map_err(|e| err!(loader, "{}", e))
    }
}

#[cfg(test)]
mod golang_cspec_tests {
    use super::*;

    fn dummy_section(name: &str) -> SectionInfo {
        SectionInfo {
            name: name.to_string(),
            virtual_address: 0x1000,
            virtual_size: 0x100,
            file_offset: 0x1000,
            file_size: 0x100,
            is_executable: false,
            is_writable: false,
            is_readable: true,
        }
    }

    #[test]
    fn elf_with_gopclntab_selects_golang_cspec_and_plain_elf_does_not() {
        assert!(ElfLoader::has_go_pclntab(&[dummy_section(".gopclntab")]));
        assert!(ElfLoader::has_go_pclntab(&[dummy_section("__gopclntab")]));
        assert!(ElfLoader::has_go_pclntab(&[dummy_section("gopclntab")]));
        assert!(!ElfLoader::has_go_pclntab(&[dummy_section(".text")]));

        let (_, go_x86) = ElfLoader::resolve_load_spec(62, 2, 1, 0, 0x400000, Some("golang"), None)
            .expect("x86_64 golang spec");
        assert_eq!(go_x86.pair.compiler_spec_id.as_str(), "golang");

        let (_, go_arm64) =
            ElfLoader::resolve_load_spec(183, 2, 1, 0, 0x400000, Some("golang"), None)
                .expect("aarch64 golang spec");
        assert_eq!(go_arm64.pair.compiler_spec_id.as_str(), "golang");

        // Negative control: without `.gopclntab`, ELF keeps the non-Go spec.
        let (_, c_x86) =
            ElfLoader::resolve_load_spec(62, 2, 1, 0, 0x400000, None, None).expect("x86_64 C spec");
        assert_ne!(c_x86.pair.compiler_spec_id.as_str(), "golang");
        let (_, c_arm64) = ElfLoader::resolve_load_spec(183, 2, 1, 0, 0x400000, None, None)
            .expect("aarch64 C spec");
        assert_ne!(c_arm64.pair.compiler_spec_id.as_str(), "golang");
    }
}
