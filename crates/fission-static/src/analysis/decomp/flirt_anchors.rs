//! Data symbols a PE gives away without a symbol table.
//!
//! A FLIRT module that reads a global variable names it (`___security_cookie`),
//! and a stripped binary has no name for any variable. The PE load
//! configuration is the exception: it holds the address of the security cookie,
//! so a reference to it can be confirmed, and a reference to any other address
//! can be shown not to be it.
//!
//! This is read for FLIRT only. It is not a loader fact: nothing here names a
//! variable in decompiler output.

use fission_loader::loader::LoadedBinary;

/// Where the load configuration keeps the cookie's address, and how wide the
/// field is: `(offset, width)` for PE32 and PE32+.
const COOKIE_FIELD_32: (usize, usize) = (0x3c, 4);
const COOKIE_FIELD_64: (usize, usize) = (0x58, 8);
/// `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG`.
const LOAD_CONFIG_DIRECTORY: usize = 10;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// The address of the image's security cookie, from its load configuration.
/// `None` for anything but a PE that declares one inside its own sections.
pub(super) fn pe_security_cookie(binary: &LoadedBinary) -> Option<u64> {
    if binary.format != "PE" {
        return None;
    }
    let file = binary.data.as_slice();
    let nt = u32_at(file, 0x3c)? as usize;
    if file.get(nt..nt.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let optional = nt.checked_add(24)?;
    let is_64bit = match u16_at(file, optional)? {
        0x10b => false,
        0x20b => true,
        _ => return None,
    };
    if is_64bit != binary.is_64bit {
        return None;
    }
    let directories = optional.checked_add(if is_64bit { 112 } else { 96 })?;
    if (u32_at(file, directories.checked_sub(4)?)? as usize) <= LOAD_CONFIG_DIRECTORY {
        return None;
    }
    let entry = directories.checked_add(LOAD_CONFIG_DIRECTORY * 8)?;
    let rva = u64::from(u32_at(file, entry)?);
    if rva == 0 {
        return None;
    }
    let (offset, width) = if is_64bit {
        COOKIE_FIELD_64
    } else {
        COOKIE_FIELD_32
    };
    let config = binary.view_bytes_exact(binary.image_base.checked_add(rva)?, offset + width)?;
    // The structure says how long it is; a field past that is not there.
    if (u32_at(config, 0)? as usize) < offset + width {
        return None;
    }
    let cookie = if is_64bit {
        u64_at(config, offset)?
    } else {
        u64::from(u32_at(config, offset)?)
    };
    if cookie == 0 {
        return None;
    }
    // A cookie that lies outside every section was not written for this image.
    binary.view_bytes_exact(cookie, 1)?;
    Some(cookie)
}

/// Whether a FLIRT module's reference name is the security cookie's:
/// `___security_cookie` in 32-bit signatures, `__security_cookie` in 64-bit ones.
pub(super) fn is_security_cookie_name(name: &str) -> bool {
    name == "__security_cookie" || name == "___security_cookie"
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::types::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

    /// A PE whose load configuration (file offset 0x200, address
    /// `0x401200`) holds `cookie`, with the structure `size` bytes long.
    fn pe(is_64bit: bool, cookie: u64, size: u32, directory_count: u32) -> LoadedBinary {
        let mut bytes = vec![0u8; 0x1000];
        bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let optional = 0x80 + 24;
        let magic: u16 = if is_64bit { 0x20b } else { 0x10b };
        bytes[optional..optional + 2].copy_from_slice(&magic.to_le_bytes());
        let directories = optional + if is_64bit { 112 } else { 96 };
        bytes[directories - 4..directories].copy_from_slice(&directory_count.to_le_bytes());
        let entry = directories + LOAD_CONFIG_DIRECTORY * 8;
        bytes[entry..entry + 4].copy_from_slice(&0x1200u32.to_le_bytes());
        bytes[0x200..0x204].copy_from_slice(&size.to_le_bytes());
        if is_64bit {
            bytes[0x200 + 0x58..0x200 + 0x60].copy_from_slice(&cookie.to_le_bytes());
        } else {
            bytes[0x200 + 0x3c..0x200 + 0x40].copy_from_slice(&(cookie as u32).to_le_bytes());
        }
        LoadedBinaryBuilder::new("anchor.exe".to_string(), DataBuffer::Heap(bytes))
            .format("PE")
            .image_base(0x400000)
            .is_64bit(is_64bit)
            .add_section(SectionInfo {
                name: ".rdata".to_string(),
                virtual_address: 0x401000,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0x1000,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("synthetic PE")
    }

    #[test]
    fn the_security_cookie_comes_from_the_load_configuration() {
        assert_eq!(
            pe_security_cookie(&pe(false, 0x401800, 0x40, 16)),
            Some(0x401800)
        );
        assert_eq!(
            pe_security_cookie(&pe(true, 0x401800, 0x60, 16)),
            Some(0x401800)
        );
    }

    #[test]
    fn no_cookie_is_claimed_when_the_load_configuration_does_not_hold_one() {
        // The structure ends before the field.
        assert_eq!(pe_security_cookie(&pe(false, 0x401800, 0x3c, 16)), None);
        assert_eq!(pe_security_cookie(&pe(true, 0x401800, 0x58, 16)), None);
        // The field is empty, or points outside every section.
        assert_eq!(pe_security_cookie(&pe(false, 0, 0x40, 16)), None);
        assert_eq!(pe_security_cookie(&pe(false, 0x900000, 0x40, 16)), None);
        // The image declares too few data directories to have the entry.
        assert_eq!(pe_security_cookie(&pe(false, 0x401800, 0x40, 10)), None);
    }

    #[test]
    fn only_a_pe_of_the_same_width_is_read() {
        let mut not_pe = pe(false, 0x401800, 0x40, 16);
        not_pe.format = "ELF".to_string();
        assert_eq!(pe_security_cookie(&not_pe), None);
        // A PE32+ image the loader calls 32-bit is a disagreement, not a guess.
        let mut wrong_width = pe(true, 0x401800, 0x60, 16);
        wrong_width.is_64bit = false;
        assert_eq!(pe_security_cookie(&wrong_width), None);
    }

    #[test]
    fn the_cookie_is_known_by_both_signature_spellings() {
        assert!(is_security_cookie_name("__security_cookie"));
        assert!(is_security_cookie_name("___security_cookie"));
        assert!(!is_security_cookie_name("__security_cookie_complement"));
        assert!(!is_security_cookie_name("_security_cookie"));
    }
}
