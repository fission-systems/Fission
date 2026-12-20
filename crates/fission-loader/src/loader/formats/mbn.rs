//! Legacy Qualcomm MBN version 3 secondary boot loader images.
//!
//! A version 3 MBN is a 40-byte little-endian header at file offset 0:
//! `image_id`, version (3), `image_src`, load address (`image_dest_ptr`),
//! `image_size`, `code_size`, signature pointer/size and certificate-chain
//! pointer/size. The code region follows the header; the signature and
//! certificate chain follow the code. The header's pointers are virtual
//! addresses derived from the load address (`signature = load + code_size`,
//! `certificate = signature + signature_size`), and `image_size` is their sum.
//! The loader maps `.text` (RX), `.signature` (R) and `.cert` (R), and seeds
//! the entry at the load address.
//!
//! Version 5/6 and ELF hash-segment MBNs are not claimed. The legacy v3 header
//! names no processor, so loading requires an explicit caller language and
//! fails closed with `LoadSpecNotFound` without one.

use crate::loader::pipeline::ExplicitLanguage;
use crate::loader::reader::ByteReader;
use crate::loader::types::{
    ArchitectureDescriptor, BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinary,
    LoadedBinaryBuilder, SectionInfo,
};
use crate::prelude::*;

pub struct MbnLoader;

const HEADER_SIZE: u64 = 40;
const VERSION_3: u32 = 3;
const MAX_IMAGE_ID: u32 = 0x40;
const ADDRESS_SPACE: u64 = 1u64 << 32;

#[derive(Clone, Copy, Debug)]
struct MbnHeader {
    image_dest: u64,
    code_size: u64,
    sign_size: u64,
    cert_size: u64,
}

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: MBN {what}")
}

fn parse_header(bytes: &[u8]) -> Result<MbnHeader> {
    if bytes.len() < HEADER_SIZE as usize {
        return Err(malformed("header is truncated"));
    }
    let reader = ByteReader::little(bytes);
    let image_id = reader.u32(0)?;
    let version = reader.u32(4)?;
    if version != VERSION_3 {
        return Err(err!(
            loader,
            "UnsupportedFormat: MBN header version {version} is not read (only legacy v3)"
        ));
    }
    if image_id == 0 || image_id > MAX_IMAGE_ID {
        return Err(malformed("image_id is out of range"));
    }
    let image_dest = u64::from(reader.u32(12)?);
    let image_size = u64::from(reader.u32(16)?);
    let code_size = u64::from(reader.u32(20)?);
    let sign_ptr = u64::from(reader.u32(24)?);
    let sign_size = u64::from(reader.u32(28)?);
    let cert_ptr = u64::from(reader.u32(32)?);
    let cert_size = u64::from(reader.u32(36)?);
    if image_dest < 0x100 {
        return Err(malformed("image load address is out of range"));
    }
    if code_size == 0 || image_size == 0 {
        return Err(malformed("code or image size is zero"));
    }
    let payload = code_size
        .checked_add(sign_size)
        .and_then(|size| size.checked_add(cert_size))
        .ok_or_else(|| malformed("payload sizes overflow"))?;
    if image_size != payload {
        return Err(malformed(
            "image_size is not code + signature + certificate",
        ));
    }
    let expected_sign = image_dest
        .checked_add(code_size)
        .ok_or_else(|| malformed("signature address overflows"))?;
    let expected_cert = expected_sign
        .checked_add(sign_size)
        .ok_or_else(|| malformed("certificate address overflows"))?;
    if sign_ptr != expected_sign || cert_ptr != expected_cert {
        return Err(malformed(
            "signature/certificate pointers disagree with the code layout",
        ));
    }
    if image_dest
        .checked_add(image_size)
        .is_none_or(|end| end > ADDRESS_SPACE)
    {
        return Err(err!(
            loader,
            "SectionOutOfBounds: MBN image exceeds the 32-bit address space"
        ));
    }
    if HEADER_SIZE
        .checked_add(image_size)
        .is_none_or(|end| end > bytes.len() as u64)
    {
        return Err(err!(
            loader,
            "SectionOutOfBounds: MBN payload ends at file offset 0x{:x}, past the {}-byte file",
            HEADER_SIZE.saturating_add(image_size),
            bytes.len()
        ));
    }
    Ok(MbnHeader {
        image_dest,
        code_size,
        sign_size,
        cert_size,
    })
}

impl MbnLoader {
    pub fn looks_like(bytes: &[u8]) -> bool {
        parse_header(bytes).is_ok()
    }

    pub fn parse_with_language(
        data: DataBuffer,
        path: String,
        language: Option<&ExplicitLanguage>,
    ) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        let header = parse_header(bytes)?;
        let Some(language) = language else {
            return Err(err!(
                loader,
                "LoadSpecNotFound: MBN names no processor; an explicit language is required"
            ));
        };
        let mut sections = vec![SectionInfo {
            name: ".text".to_string(),
            virtual_address: header.image_dest,
            virtual_size: header.code_size,
            file_offset: HEADER_SIZE,
            file_size: header.code_size,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        }];
        if header.sign_size != 0 {
            sections.push(SectionInfo {
                name: ".signature".to_string(),
                virtual_address: header.image_dest + header.code_size,
                virtual_size: header.sign_size,
                file_offset: HEADER_SIZE + header.code_size,
                file_size: header.sign_size,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            });
        }
        if header.cert_size != 0 {
            sections.push(SectionInfo {
                name: ".cert".to_string(),
                virtual_address: header.image_dest + header.code_size + header.sign_size,
                virtual_size: header.cert_size,
                file_offset: HEADER_SIZE + header.code_size + header.sign_size,
                file_size: header.cert_size,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            });
        }
        let image_base = sections
            .iter()
            .map(|section| section.virtual_address)
            .min()
            .unwrap_or(header.image_dest);
        let entry_function = FunctionInfo {
            name: "entry".to_string(),
            address: header.image_dest,
            size: 0,
            is_export: false,
            is_import: false,
            origin: Some("mbn-entry".to_string()),
            kind: Some("entry".to_string()),
            source_section: Some(".text".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        };
        let compiler_spec =
            fission_core::architecture::preferred_compiler_spec_id(language.language_id.as_str())
                .unwrap_or_else(|| "default".to_string());
        let load_spec = BinaryLoadSpec::new(
            "MBN",
            image_base,
            language.language_id.as_str(),
            compiler_spec,
            language.source.as_str(),
        );
        let architecture: ArchitectureDescriptor = language.architecture.clone();
        LoadedBinaryBuilder::new(path, data)
            .format("MBN")
            .architecture(architecture)
            .load_spec(load_spec)
            .image_base(image_base)
            .entry_point(header.image_dest)
            .add_sections(sections)
            .add_function(entry_function)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_mbn() -> Vec<u8> {
        let mut bytes = vec![0u8; 40 + 12];
        let mut put = |offset: usize, value: u32| {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(0, 1); // image_id
        put(4, 3); // version
        put(12, 0x1000); // image_dest
        put(16, 12); // image_size
        put(20, 4); // code_size
        put(24, 0x1004); // sign_ptr
        put(28, 4); // sign_size
        put(32, 0x1008); // cert_ptr
        put(36, 4); // cert_size
        bytes[40..44].copy_from_slice(&[0x2a, 0x20, 0x70, 0x47]);
        bytes[44..48].copy_from_slice(b"SIGN");
        bytes[48..52].copy_from_slice(b"CERT");
        bytes
    }

    #[test]
    fn mbn_header_validates_pointers_and_sizes() {
        let header = parse_header(&synthetic_mbn()).expect("header");
        assert_eq!(header.image_dest, 0x1000);
        assert_eq!(header.code_size, 4);
        assert_eq!(header.sign_size, 4);
        assert_eq!(header.cert_size, 4);
        let mut bad = synthetic_mbn();
        bad[24..28].copy_from_slice(&0x1010u32.to_le_bytes());
        assert!(parse_header(&bad).is_err());
        let mut bad = synthetic_mbn();
        bad[4..8].copy_from_slice(&5u32.to_le_bytes());
        assert!(parse_header(&bad).is_err());
    }
}
