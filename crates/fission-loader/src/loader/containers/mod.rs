use crate::prelude::*;

pub mod archive;
mod bcj;
mod cab;
mod cfb;
mod gzip;
pub mod inflate;
pub mod members;
mod sevenz;
mod wasm_component;
mod xz;
mod zip;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainerFormat {
    CompoundDocument,
    ZipArchive,
    Gzip,
    Cabinet,
    Xz,
    SevenZip,
    Rar,
    UnixArchive,
    /// GNU thin archive: its members are paths to other files.
    ThinArchive,
    /// A WebAssembly component: its members are core modules.
    WasmComponent,
}

impl ContainerFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CompoundDocument => "CompoundDocument",
            Self::ZipArchive => "ZipArchive",
            Self::Gzip => "Gzip",
            Self::Cabinet => "Cabinet",
            Self::Xz => "Xz",
            Self::SevenZip => "SevenZip",
            Self::Rar => "Rar",
            Self::UnixArchive => "UnixArchive",
            Self::ThinArchive => "ThinArchive",
            Self::WasmComponent => "WasmComponent",
        }
    }
}

const CFB_MAGIC: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const CFB_HEADER_LEN: usize = 512;
const CFB_BYTE_ORDER: u16 = 0xfffe;
const CFB_FREESECT: u32 = 0xffff_ffff;
const CFB_ENDOFCHAIN: u32 = 0xffff_fffe;

pub fn detect_container(bytes: &[u8]) -> Result<Option<ContainerFormat>> {
    if bytes.starts_with(&CFB_MAGIC) {
        validate_compound_document_header(bytes)?;
        return Ok(Some(ContainerFormat::CompoundDocument));
    }
    if looks_like_zip(bytes) {
        return Ok(Some(ContainerFormat::ZipArchive));
    }
    if looks_like_gzip(bytes) {
        return Ok(Some(ContainerFormat::Gzip));
    }
    if looks_like_xz(bytes) {
        return Ok(Some(ContainerFormat::Xz));
    }
    if looks_like_7z(bytes) {
        return Ok(Some(ContainerFormat::SevenZip));
    }
    if looks_like_rar(bytes) {
        return Ok(Some(ContainerFormat::Rar));
    }
    if looks_like_cabinet(bytes) {
        return Ok(Some(ContainerFormat::Cabinet));
    }
    if looks_like_unix_archive(bytes) {
        return Ok(Some(ContainerFormat::UnixArchive));
    }
    if bytes.starts_with(archive::THIN_ARCHIVE_MAGIC) {
        return Ok(Some(ContainerFormat::ThinArchive));
    }
    if wasm_component::looks_like(bytes) {
        return Ok(Some(ContainerFormat::WasmComponent));
    }
    Ok(None)
}

fn looks_like_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
}

fn looks_like_gzip(bytes: &[u8]) -> bool {
    bytes.len() >= 10 && bytes[0] == 0x1f && bytes[1] == 0x8b && bytes[2] == 0x08
}

fn looks_like_xz(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00])
}

fn looks_like_7z(bytes: &[u8]) -> bool {
    bytes.starts_with(&[b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c])
}

fn looks_like_rar(bytes: &[u8]) -> bool {
    bytes.starts_with(b"Rar!\x1a\x07\x00") || bytes.starts_with(b"Rar!\x1a\x07\x01\x00")
}

fn looks_like_cabinet(bytes: &[u8]) -> bool {
    if bytes.len() < 36 || !bytes.starts_with(b"MSCF") {
        return false;
    }
    let cb_cabinet = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    cb_cabinet >= 36 && cb_cabinet <= bytes.len()
}

fn looks_like_unix_archive(bytes: &[u8]) -> bool {
    archive::is_archive(bytes)
}

fn validate_compound_document_header(bytes: &[u8]) -> Result<()> {
    if bytes.len() < CFB_HEADER_LEN {
        return Err(FissionError::loader(
            "MalformedHeader: CompoundDocument header is truncated",
        ));
    }
    let minor_version = u16_le(bytes, 0x18)?;
    let major_version = u16_le(bytes, 0x1a)?;
    let byte_order = u16_le(bytes, 0x1c)?;
    let sector_shift = u16_le(bytes, 0x1e)?;
    let mini_sector_shift = u16_le(bytes, 0x20)?;
    let num_dir_sectors = u32_le(bytes, 0x28)?;
    let num_fat_sectors = u32_le(bytes, 0x2c)?;
    let first_dir_sector = u32_le(bytes, 0x30)?;
    let mini_stream_cutoff = u32_le(bytes, 0x38)?;
    let first_mini_fat_sector = u32_le(bytes, 0x3c)?;
    let num_mini_fat_sectors = u32_le(bytes, 0x40)?;
    let first_difat_sector = u32_le(bytes, 0x44)?;
    let num_difat_sectors = u32_le(bytes, 0x48)?;

    if byte_order != CFB_BYTE_ORDER {
        return Err(FissionError::loader(
            "MalformedHeader: CompoundDocument byte order is invalid",
        ));
    }
    if !(major_version == 3 || major_version == 4) {
        return Err(FissionError::loader(
            "MalformedHeader: CompoundDocument major version is unsupported",
        ));
    }
    if (major_version == 3 && sector_shift != 9) || (major_version == 4 && sector_shift != 12) {
        return Err(FissionError::loader(
            "MalformedHeader: CompoundDocument sector size does not match major version",
        ));
    }
    if major_version == 3 && num_dir_sectors != 0 {
        return Err(FissionError::loader(
            "MalformedHeader: CompoundDocument v3 directory sector count must be zero",
        ));
    }
    if mini_sector_shift != 6 {
        return Err(FissionError::loader(
            "MalformedHeader: CompoundDocument mini sector size is invalid",
        ));
    }
    if mini_stream_cutoff != 4096 {
        return Err(FissionError::loader(
            "MalformedHeader: CompoundDocument mini stream cutoff is invalid",
        ));
    }
    if num_fat_sectors == 0 {
        return Err(FissionError::loader(
            "MalformedHeader: CompoundDocument has no FAT sectors",
        ));
    }
    let sector_size = 1usize.checked_shl(sector_shift as u32).ok_or_else(|| {
        FissionError::loader("MalformedHeader: CompoundDocument sector size overflow")
    })?;
    let sector_count = bytes
        .len()
        .saturating_sub(sector_size)
        .checked_div(sector_size)
        .unwrap_or(0) as u32;
    if num_fat_sectors > sector_count {
        return Err(FissionError::loader(
            "MalformedHeader: CompoundDocument FAT sector count exceeds file size",
        ));
    }
    if first_dir_sector == CFB_FREESECT {
        return Err(FissionError::loader(
            "MalformedHeader: CompoundDocument directory sector is out of bounds",
        ));
    }
    validate_sector_id(
        first_dir_sector,
        sector_count,
        major_version == 4,
        "directory",
    )?;
    if num_mini_fat_sectors > 0 || first_mini_fat_sector != CFB_ENDOFCHAIN {
        validate_sector_id(first_mini_fat_sector, sector_count, true, "mini FAT")?;
    }
    if num_difat_sectors > 0 || first_difat_sector != CFB_ENDOFCHAIN {
        validate_sector_id(first_difat_sector, sector_count, true, "DIFAT")?;
    }

    // Minor version is not used for routing, but reading it keeps the validation
    // anchored to the CFB header shape rather than only the leading magic.
    let _ = minor_version;
    Ok(())
}

fn validate_sector_id(id: u32, sector_count: u32, allow_end: bool, label: &str) -> Result<()> {
    if id == CFB_FREESECT || (allow_end && id == CFB_ENDOFCHAIN) {
        return Ok(());
    }
    if id < sector_count {
        return Ok(());
    }
    Err(FissionError::loader(format!(
        "MalformedHeader: CompoundDocument {label} sector is out of bounds"
    )))
}

fn u16_le(bytes: &[u8], offset: usize) -> Result<u16> {
    let raw = bytes.get(offset..offset + 2).ok_or_else(|| {
        FissionError::loader("MalformedHeader: CompoundDocument u16 out of bounds")
    })?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn u32_le(bytes: &[u8], offset: usize) -> Result<u32> {
    let raw = bytes.get(offset..offset + 4).ok_or_else(|| {
        FissionError::loader("MalformedHeader: CompoundDocument u32 out of bounds")
    })?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_cfb_header() -> Vec<u8> {
        let mut bytes = vec![0u8; 1536];
        bytes[0..8].copy_from_slice(&CFB_MAGIC);
        bytes[0x18..0x1a].copy_from_slice(&0x003eu16.to_le_bytes());
        bytes[0x1a..0x1c].copy_from_slice(&3u16.to_le_bytes());
        bytes[0x1c..0x1e].copy_from_slice(&CFB_BYTE_ORDER.to_le_bytes());
        bytes[0x1e..0x20].copy_from_slice(&9u16.to_le_bytes());
        bytes[0x20..0x22].copy_from_slice(&6u16.to_le_bytes());
        bytes[0x2c..0x30].copy_from_slice(&1u32.to_le_bytes());
        bytes[0x30..0x34].copy_from_slice(&1u32.to_le_bytes());
        bytes[0x38..0x3c].copy_from_slice(&4096u32.to_le_bytes());
        bytes[0x3c..0x40].copy_from_slice(&CFB_ENDOFCHAIN.to_le_bytes());
        bytes[0x44..0x48].copy_from_slice(&CFB_ENDOFCHAIN.to_le_bytes());
        bytes[0x4c..0x50].copy_from_slice(&0u32.to_le_bytes());
        bytes
    }

    #[test]
    fn detects_valid_compound_document() {
        assert_eq!(
            detect_container(&valid_cfb_header()).unwrap(),
            Some(ContainerFormat::CompoundDocument)
        );
    }

    #[test]
    fn rejects_malformed_compound_document_header() {
        let mut bytes = valid_cfb_header();
        bytes[0x1c..0x1e].copy_from_slice(&0xfeffu16.to_le_bytes());
        let err = detect_container(&bytes).expect_err("invalid CFB must be malformed");
        assert!(format!("{err}").contains("MalformedHeader: CompoundDocument"));
    }

    #[test]
    fn detects_exact_compression_and_archive_containers() {
        assert_eq!(
            detect_container(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]).unwrap(),
            Some(ContainerFormat::Xz)
        );
        assert_eq!(
            detect_container(&[b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c]).unwrap(),
            Some(ContainerFormat::SevenZip)
        );
        assert_eq!(
            detect_container(b"Rar!\x1a\x07\x00rest").unwrap(),
            Some(ContainerFormat::Rar)
        );
        assert_eq!(
            detect_container(b"!<arch>\nmember").unwrap(),
            Some(ContainerFormat::UnixArchive)
        );
        // A thin archive names files elsewhere; it used to fall through to
        // "unknown binary format".
        assert_eq!(
            detect_container(b"!<thin>\nmember").unwrap(),
            Some(ContainerFormat::ThinArchive)
        );
    }

    #[test]
    fn accepts_v4_cfb_with_unallocated_directory_endofchain_and_4096_sector_alignment() {
        // 4096-byte header block + 1 FAT sector (4096 bytes) = 8192 bytes total
        let mut bytes = vec![0u8; 8192];
        bytes[0..8].copy_from_slice(&CFB_MAGIC);
        bytes[0x18..0x1a].copy_from_slice(&0x003eu16.to_le_bytes());
        bytes[0x1a..0x1c].copy_from_slice(&4u16.to_le_bytes()); // major_version = 4
        bytes[0x1c..0x1e].copy_from_slice(&CFB_BYTE_ORDER.to_le_bytes());
        bytes[0x1e..0x20].copy_from_slice(&12u16.to_le_bytes()); // sector_shift = 12 (4096)
        bytes[0x20..0x22].copy_from_slice(&6u16.to_le_bytes());
        bytes[0x28..0x2c].copy_from_slice(&0u32.to_le_bytes()); // _csectDir
        bytes[0x2c..0x30].copy_from_slice(&1u32.to_le_bytes()); // 1 FAT sector
        bytes[0x30..0x34].copy_from_slice(&CFB_ENDOFCHAIN.to_le_bytes()); // unallocated directory stream
        bytes[0x38..0x3c].copy_from_slice(&4096u32.to_le_bytes());
        bytes[0x3c..0x40].copy_from_slice(&CFB_ENDOFCHAIN.to_le_bytes());
        bytes[0x44..0x48].copy_from_slice(&CFB_ENDOFCHAIN.to_le_bytes());

        assert_eq!(
            detect_container(&bytes).unwrap(),
            Some(ContainerFormat::CompoundDocument)
        );

        // With 8192 bytes (4096 header + 4096 sector 0), sector_count is 1.
        // Sector index 1 must be out of bounds.
        bytes[0x30..0x34].copy_from_slice(&1u32.to_le_bytes());
        let err =
            detect_container(&bytes).expect_err("sector 1 is out of bounds for 8192-byte v4 CFB");
        assert!(format!("{err}").contains("directory sector is out of bounds"));

        // FREESECT on first_dir_sector must be rejected even on v4
        bytes[0x30..0x34].copy_from_slice(&CFB_FREESECT.to_le_bytes());
        let err = detect_container(&bytes).expect_err("FREESECT directory sector is invalid");
        assert!(format!("{err}").contains("directory sector is out of bounds"));
    }

    #[test]
    fn rejects_v3_cfb_with_nonzero_dir_sector_count_or_endofchain_dir() {
        let mut bytes = valid_cfb_header();
        bytes[0x28..0x2c].copy_from_slice(&1u32.to_le_bytes());
        let err = detect_container(&bytes).expect_err("v3 must have _csectDir == 0");
        assert!(format!("{err}").contains("v3 directory sector count must be zero"));

        let mut bytes2 = valid_cfb_header();
        bytes2[0x30..0x34].copy_from_slice(&CFB_ENDOFCHAIN.to_le_bytes());
        let err2 =
            detect_container(&bytes2).expect_err("v3 cannot have ENDOFCHAIN directory sector");
        assert!(format!("{err2}").contains("directory sector is out of bounds"));
    }
}
