use super::{
    DataBuffer, LoadedBinary, ModelFormat, coff, containers, elf,
    formats::{
        aout, avr, bios, cgc, dex, dol, ftab, gb, gba, hex, java_class, mbn, mclf, mdt, mz_ne, nes,
        nro, nso, omf, pebble, psxexe, sim65, te, uf2, wasm,
    },
    macho, model, model_refusal, pe,
};
use crate::prelude::*;
use fission_core::architecture::ArchitectureDescriptor;
use fission_core::constants::binary_format::{
    MACHO_FAT_CIGAM, MACHO_FAT_MAGIC, MACHO_MAGIC_32_BE, MACHO_MAGIC_32_LE, MACHO_MAGIC_64_BE,
    MACHO_MAGIC_64_LE,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DetectedFormat {
    Pe,
    Coff,
    Elf,
    MachO,
    IntelHex,
    MotorolaHex,
    Mz,
    Ne,
    UnixAout,
    Te,
    Uf2,
    Wasm,
    JavaClass,
    Dex,
    Omf,
    PsxExe,
    Dol,
    Nro,
    Cgc,
    Mclf,
    Gba,
    GameBoy,
    Nso,
    Nes,
    Sim65,
    Pebble,
    Avr,
    Bios,
    Ftab,
    Gns1,
    Mbn,
    Mdt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnownUnsupportedLoaderFamily {
    DyldCacheLoader,
    PefLoader,
    SomLoader,
    OmfLoader,
    Omf51Loader,
    GzfLoader,
    DbgLoader,
    DefLoader,
    MapLoader,
    GdtLoader,
    XmlLoader,
    DecompileDebugXmlLoader,
    /// A JVM `.class` file: shares `0xCAFEBABE` with a universal Mach-O.
    JavaLoader,
    /// An Android DEX file.
    DexLoader,
}

impl KnownUnsupportedLoaderFamily {
    fn as_str(self) -> &'static str {
        match self {
            Self::DyldCacheLoader => "DyldCacheLoader",
            Self::PefLoader => "PefLoader",
            Self::SomLoader => "SomLoader",
            Self::OmfLoader => "OmfLoader",
            Self::Omf51Loader => "Omf51Loader",
            Self::GzfLoader => "GzfLoader",
            Self::DbgLoader => "DbgLoader",
            Self::DefLoader => "DefLoader",
            Self::MapLoader => "MapLoader",
            Self::GdtLoader => "GdtLoader",
            Self::XmlLoader => "XmlLoader",
            Self::DecompileDebugXmlLoader => "DecompileDebugXmlLoader",
            Self::JavaLoader => "JavaLoader",
            Self::DexLoader => "DexLoader",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoaderRoute {
    Executable(DetectedFormat),
    Container(containers::ContainerFormat),
    KnownUnsupported(KnownUnsupportedLoaderFamily),
    /// A model file, which is not a program. No loader takes it.
    Model(ModelFormat),
}

/// A language the caller supplies for a format whose bytes name no processor
/// (Intel HEX, Motorola S-record, UF2). Formats that carry their own architecture
/// ignore it; relabelling those is the caller's business.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplicitLanguage {
    /// Ghidra language ID, `processor:endian:size:variant`.
    pub language_id: String,
    pub architecture: ArchitectureDescriptor,
    /// Provenance recorded in the resulting `BinaryLoadSpec::source`.
    pub source: String,
}

/// What a caller can supply to a load beyond the bytes and path.
#[derive(Clone, Copy, Debug, Default)]
pub struct LoadOptions<'a> {
    /// For a format whose bytes name no processor.
    pub language: Option<&'a ExplicitLanguage>,
    /// Directories searched, after the image's own directory and in this order,
    /// for the DLLs a PE imports from, to name its imports by ordinal from their
    /// export tables.
    pub library_dirs: &'a [std::path::PathBuf],
}

/// Ghidra-style loader pipeline entrypoint.
///
/// The pipeline owns detection and routing. Individual format loaders own
/// parsing, mapping, symbol classification, and final `LoadedBinary` creation.
pub struct LoaderPipeline;

impl LoaderPipeline {
    pub fn load(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        Self::load_with_language(data, path, None)
    }

    /// Like [`Self::load`], with a language for formats that cannot name
    /// their own. Whether it was used shows in the result's `load_spec`
    /// (`source` is `language.source`).
    pub fn load_with_language(
        data: DataBuffer,
        path: String,
        language: Option<&ExplicitLanguage>,
    ) -> Result<LoadedBinary> {
        Self::load_with_options(
            data,
            path,
            &LoadOptions {
                language,
                ..LoadOptions::default()
            },
        )
    }

    /// Like [`Self::load_with_language`], with every option a caller can give.
    pub fn load_with_options(
        data: DataBuffer,
        path: String,
        options: &LoadOptions<'_>,
    ) -> Result<LoadedBinary> {
        let language = options.language;
        let format = match Self::route(data.as_slice())? {
            LoaderRoute::Executable(format) => format,
            LoaderRoute::Container(container) => {
                return Err(FissionError::loader(format!(
                    "ContainerRequiresExtraction({})",
                    container.as_str()
                )));
            }
            LoaderRoute::KnownUnsupported(loader_family) => {
                return Err(FissionError::loader(format!(
                    "UnsupportedLoaderFamily({})",
                    loader_family.as_str()
                )));
            }
            LoaderRoute::Model(format) => return Err(model_refusal(format)),
        };
        match format {
            DetectedFormat::Pe => {
                pe::PeLoader::parse_with_library_dirs(data, path, options.library_dirs)
            }
            DetectedFormat::Coff => coff::CoffLoader::parse(data, path),
            DetectedFormat::Elf => elf::ElfLoader::parse_with_language(data, path, language),
            DetectedFormat::MachO => macho::MachoLoader::parse(data, path),
            DetectedFormat::IntelHex => {
                hex::IntelHexLoader::parse_with_language(data, path, language)
            }
            DetectedFormat::MotorolaHex => {
                hex::MotorolaHexLoader::parse_with_language(data, path, language)
            }
            DetectedFormat::Mz => mz_ne::MzLoader::parse(data, path),
            DetectedFormat::Ne => mz_ne::NeLoader::parse(data, path),
            DetectedFormat::UnixAout => aout::UnixAoutLoader::parse(data, path),
            DetectedFormat::Te => te::TeLoader::parse(data, path),
            DetectedFormat::Uf2 => uf2::Uf2Loader::parse_with_language(data, path, language),
            DetectedFormat::Wasm => wasm::WasmLoader::parse(data, path),
            DetectedFormat::JavaClass => java_class::JavaClassLoader::parse(data, path),
            DetectedFormat::Dex => dex::DexLoader::parse(data, path),
            DetectedFormat::Omf => omf::OmfLoader::parse(data, path),
            DetectedFormat::PsxExe => psxexe::PsxExeLoader::parse(data, path),
            DetectedFormat::Dol => dol::DolLoader::parse(data, path),
            DetectedFormat::Nro => nro::NroLoader::parse(data, path),
            DetectedFormat::Cgc => cgc::CgcLoader::parse(data, path),
            DetectedFormat::Mclf => mclf::MclfLoader::parse(data, path),
            DetectedFormat::Gba => gba::GbaLoader::parse(data, path),
            DetectedFormat::GameBoy => gb::GameBoyLoader::parse(data, path),
            DetectedFormat::Nso => nso::NsoLoader::parse(data, path),
            DetectedFormat::Nes => nes::NesLoader::parse(data, path),
            DetectedFormat::Sim65 => sim65::Sim65Loader::parse(data, path),
            DetectedFormat::Pebble => pebble::PebbleLoader::parse(data, path),
            DetectedFormat::Avr => avr::AvrLoader::parse(data, path),
            DetectedFormat::Bios => bios::BiosLoader::parse(data, path),
            DetectedFormat::Ftab => ftab::FtabLoader::parse_with_language(data, path, language),
            DetectedFormat::Gns1 => ftab::Gns1Loader::parse_with_language(data, path, language),
            DetectedFormat::Mbn => mbn::MbnLoader::parse_with_language(data, path, language),
            DetectedFormat::Mdt => mdt::MdtLoader::parse(data, path),
        }
    }

    pub fn detect(bytes: &[u8]) -> Result<DetectedFormat> {
        match Self::route(bytes)? {
            LoaderRoute::Executable(format) => Ok(format),
            LoaderRoute::Container(container) => Err(FissionError::loader(format!(
                "ContainerRequiresExtraction({})",
                container.as_str()
            ))),
            LoaderRoute::KnownUnsupported(loader_family) => Err(FissionError::loader(format!(
                "UnsupportedLoaderFamily({})",
                loader_family.as_str()
            ))),
            LoaderRoute::Model(format) => Err(model_refusal(format)),
        }
    }

    pub fn route(bytes: &[u8]) -> Result<LoaderRoute> {
        // Before every other check: a model file that one of the headerless
        // checks below takes for a program would be disassembled.
        if let Some(format) = model::model_format_of_bytes(bytes) {
            return Ok(LoaderRoute::Model(format));
        }
        if bytes.len() < 4 {
            return Err(FissionError::loader("Binary too small"));
        }
        if looks_like_te(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Te));
        }
        if looks_like_pe(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Pe));
        }
        // Before generic ELF: an MDT descriptor is an ELF32 image whose first
        // program header carries the Qualcomm layout type in p_flags.
        if mdt::MdtLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Mdt));
        }
        if bytes.starts_with(b"\x7fELF") {
            return Ok(LoaderRoute::Executable(DetectedFormat::Elf));
        }
        if cgc::CgcLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Cgc));
        }
        if mclf::MclfLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Mclf));
        }
        if gba::GbaLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Gba));
        }
        if gb::GameBoyLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::GameBoy));
        }
        if coff::CoffLoader::looks_like_coff_object(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Coff));
        }
        // Before Mach-O: a class file begins with the universal magic too, and
        // was refused as `Not a Mach-O binary (magic: cafebabe)`.
        if looks_like_java_class(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::JavaClass));
        }
        if dex::DexLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Dex));
        }
        if looks_like_macho(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::MachO));
        }
        if uf2::Uf2Loader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Uf2));
        }
        if wasm::WasmLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Wasm));
        }
        if omf::OmfLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Omf));
        }
        if hex::IntelHexLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::IntelHex));
        }
        if hex::MotorolaHexLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::MotorolaHex));
        }
        if mz_ne::NeLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Ne));
        }
        if mz_ne::MzLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Mz));
        }
        if aout::UnixAoutLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::UnixAout));
        }
        if psxexe::PsxExeLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::PsxExe));
        }
        if nro::NroLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Nro));
        }
        if nso::NsoLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Nso));
        }
        if nes::NesLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Nes));
        }
        if sim65::Sim65Loader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Sim65));
        }
        if pebble::PebbleLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Pebble));
        }
        if let Some(container) = containers::detect_container(bytes)? {
            return Ok(LoaderRoute::Container(container));
        }
        if ftab::FtabLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Ftab));
        }
        if ftab::Gns1Loader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Gns1));
        }
        // MBN has no magic; its version-3 header shape is strict enough to run
        // after the container magics and before the headerless DOL check.
        if mbn::MbnLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Mbn));
        }
        // DOL has no magic; its shape check runs after the container magics
        // so an archive that happens to fill the header fields is not taken
        // for a headerless DOL.
        // A DOL whose text does not fit in the file gives way to an AVR vector
        // table; otherwise it stays a DOL so its parser reports the bounds.
        let dol_shaped = dol::DolLoader::looks_like(bytes);
        if dol_shaped && dol::DolLoader::text_sections_fit(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Dol));
        }
        if avr::AvrLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Avr));
        }
        if dol_shaped {
            return Ok(LoaderRoute::Executable(DetectedFormat::Dol));
        }
        if bios::BiosLoader::looks_like(bytes) {
            return Ok(LoaderRoute::Executable(DetectedFormat::Bios));
        }
        if let Some(loader_family) = known_unsupported_loader_family(bytes) {
            return Ok(LoaderRoute::KnownUnsupported(loader_family));
        }
        Err(FissionError::loader(
            "UnsupportedFormat: unknown binary format",
        ))
    }
}

fn looks_like_te(bytes: &[u8]) -> bool {
    bytes.starts_with(b"VZ")
}

/// What `e_lfanew` of a PE image points at.
pub(super) const PE_SIGNATURE: &[u8; 4] = b"PE\0\0";

/// Where an image that starts `MZ` says its [`PE_SIGNATURE`] is. `bytes` need
/// only reach past `e_lfanew`.
pub(super) fn pe_signature_offset(bytes: &[u8]) -> Option<u32> {
    if bytes.len() <= 0x3f || !bytes.starts_with(b"MZ") {
        return None;
    }
    Some(u32::from_le_bytes([
        bytes[0x3c],
        bytes[0x3d],
        bytes[0x3e],
        bytes[0x3f],
    ]))
}

fn looks_like_pe(bytes: &[u8]) -> bool {
    pe_signature_offset(bytes)
        .and_then(|offset| usize::try_from(offset).ok())
        .and_then(|offset| bytes.get(offset..offset.checked_add(PE_SIGNATURE.len())?))
        .is_some_and(|sig| sig == PE_SIGNATURE)
}

/// Also true of a Java class file, which starts with the universal magic.
pub(super) fn looks_like_macho(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let magic = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    matches!(
        magic,
        MACHO_MAGIC_32_BE
            | MACHO_MAGIC_64_BE
            | MACHO_MAGIC_32_LE
            | MACHO_MAGIC_64_LE
            | MACHO_FAT_MAGIC
            | MACHO_FAT_CIGAM
    )
}

/// `0xCAFEBABE`, then the class-file version where a universal header has its
/// architecture count. A count of 45 or more (JDK 1.1's major version is 45)
/// holding no slice the file can contain is a class file, not a fat binary.
fn looks_like_java_class(bytes: &[u8]) -> bool {
    const FIRST_CLASS_MAJOR_VERSION: u16 = 45;
    bytes.len() >= 10
        && bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
        && u16::from_be_bytes([bytes[6], bytes[7]]) >= FIRST_CLASS_MAJOR_VERSION
        && super::macho::universal_slices(bytes).is_empty()
}

fn known_unsupported_loader_family(bytes: &[u8]) -> Option<KnownUnsupportedLoaderFamily> {
    // `dex\n` + three version digits + NUL.
    if bytes.len() >= 8
        && bytes.starts_with(b"dex\n")
        && bytes[4..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == 0
    {
        return Some(KnownUnsupportedLoaderFamily::DexLoader);
    }
    if looks_like_gzf(bytes) {
        return Some(KnownUnsupportedLoaderFamily::GzfLoader);
    }
    if bytes.starts_with(b"dyld_v1") {
        return Some(KnownUnsupportedLoaderFamily::DyldCacheLoader);
    }
    if bytes.starts_with(&[0x4a, 0x6f, 0x79, 0x21]) {
        return Some(KnownUnsupportedLoaderFamily::PefLoader);
    }
    if bytes.starts_with(&[0x02, 0x10, 0x01, 0x07]) || bytes.starts_with(&[0x07, 0x01, 0x10, 0x02])
    {
        return Some(KnownUnsupportedLoaderFamily::SomLoader);
    }
    if bytes.starts_with(b"OMF") {
        return Some(KnownUnsupportedLoaderFamily::OmfLoader);
    }
    None
}

fn looks_like_gzf(bytes: &[u8]) -> bool {
    const ITEM_SERIALIZER_MAGIC_OFFSET: usize = 6;
    const ITEM_SERIALIZER_MAGIC: [u8; 8] = 0x2e30212634e92c20u64.to_be_bytes();
    bytes
        .get(
            ITEM_SERIALIZER_MAGIC_OFFSET
                ..ITEM_SERIALIZER_MAGIC_OFFSET + ITEM_SERIALIZER_MAGIC.len(),
        )
        .is_some_and(|magic| magic == ITEM_SERIALIZER_MAGIC)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_pe_before_coff() {
        let mut bytes = vec![0u8; 0x80];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        bytes[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert_eq!(LoaderPipeline::detect(&bytes).unwrap(), DetectedFormat::Pe);
        assert_eq!(
            LoaderPipeline::route(&bytes).unwrap(),
            LoaderRoute::Executable(DetectedFormat::Pe)
        );
    }

    #[test]
    fn class_dex_and_wasm_files_are_named_not_misread() {
        // Java 17 class file: minor 0, major 61.
        let class = [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61, 0, 0x1d, 0x0a];
        assert_eq!(
            LoaderPipeline::detect(&class).expect("class files route to JavaClassLoader"),
            DetectedFormat::JavaClass
        );

        let wasm = *b"\0asm\x01\0\0\0\x01\x04";
        assert_eq!(
            LoaderPipeline::detect(&wasm).expect("core wasm routes to WasmLoader"),
            DetectedFormat::Wasm
        );
        // A component (version 0x0d, layer 1) as `wasm-tools` writes them is a
        // container of core modules, not an image.
        let component = *b"\0asm\x0d\0\x01\0\x00\x0a";
        let err = LoaderPipeline::detect(&component).expect_err("components are containers");
        assert!(format!("{err}").contains("ContainerRequiresExtraction(WasmComponent)"));

        let dex = *b"dex\n035\0\0\0\0\0";
        assert_eq!(
            LoaderPipeline::detect(&dex).expect("dex routes to DexLoader"),
            DetectedFormat::Dex
        );

        // A universal header with a plausible architecture count still routes
        // to Mach-O, whatever its slices turn out to hold.
        let fat = [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2, 0, 0, 0, 0];
        assert_eq!(LoaderPipeline::detect(&fat).unwrap(), DetectedFormat::MachO);
    }

    #[test]
    fn rejects_unknown_format_with_typed_message() {
        let err = LoaderPipeline::detect(b"not-a-binary").expect_err("unknown must fail");
        assert!(format!("{err}").contains("UnsupportedFormat"));
    }

    #[test]
    fn detects_intel_hex_as_implemented_format() {
        assert_eq!(
            LoaderPipeline::detect(b":00000001FF\n").unwrap(),
            DetectedFormat::IntelHex
        );
    }

    #[test]
    fn detects_uf2_before_the_text_record_formats() {
        let mut block = vec![0u8; 512];
        block[0..4].copy_from_slice(&0x0A32_4655u32.to_le_bytes());
        block[4..8].copy_from_slice(&0x9E5D_5157u32.to_le_bytes());
        block[508..512].copy_from_slice(&0x0AB1_6F30u32.to_le_bytes());
        assert_eq!(LoaderPipeline::detect(&block).unwrap(), DetectedFormat::Uf2);
    }

    #[test]
    fn rejects_gzip_container_with_typed_message() {
        let err = LoaderPipeline::detect(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0])
            .expect_err("gzip containers are not executable images");
        assert!(format!("{err}").contains("ContainerRequiresExtraction(Gzip)"));
    }

    #[test]
    fn routes_xz_and_unix_archive_as_containers() {
        let err = LoaderPipeline::detect(&[0xfd, b'7', b'z', b'X', b'Z', 0x00])
            .expect_err("xz containers are not executable images");
        assert!(format!("{err}").contains("ContainerRequiresExtraction(Xz)"));

        let err = LoaderPipeline::detect(b"!<arch>\nmember")
            .expect_err("archives are not direct executable images");
        assert!(format!("{err}").contains("ContainerRequiresExtraction(UnixArchive)"));
    }

    #[test]
    fn routes_gzf_as_known_unsupported_loader_family() {
        let mut bytes = vec![0u8; 14];
        bytes[6..14].copy_from_slice(&0x2e30212634e92c20u64.to_be_bytes());
        let err = LoaderPipeline::detect(&bytes).expect_err("gzf is not executable image input");
        assert!(format!("{err}").contains("UnsupportedLoaderFamily(GzfLoader)"));
    }

    #[test]
    fn routes_compound_document_as_container() {
        let mut bytes = vec![0u8; 1536];
        bytes[0..8].copy_from_slice(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
        bytes[0x18..0x1a].copy_from_slice(&0x003eu16.to_le_bytes());
        bytes[0x1a..0x1c].copy_from_slice(&3u16.to_le_bytes());
        bytes[0x1c..0x1e].copy_from_slice(&0xfffeu16.to_le_bytes());
        bytes[0x1e..0x20].copy_from_slice(&9u16.to_le_bytes());
        bytes[0x20..0x22].copy_from_slice(&6u16.to_le_bytes());
        bytes[0x2c..0x30].copy_from_slice(&1u32.to_le_bytes());
        bytes[0x30..0x34].copy_from_slice(&1u32.to_le_bytes());
        bytes[0x38..0x3c].copy_from_slice(&4096u32.to_le_bytes());
        bytes[0x3c..0x40].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
        bytes[0x44..0x48].copy_from_slice(&0xffff_fffeu32.to_le_bytes());

        assert_eq!(
            LoaderPipeline::route(&bytes).unwrap(),
            LoaderRoute::Container(containers::ContainerFormat::CompoundDocument)
        );
        let err = LoaderPipeline::detect(&bytes).expect_err("CFB is not executable");
        assert!(format!("{err}").contains("ContainerRequiresExtraction(CompoundDocument)"));
    }
}
