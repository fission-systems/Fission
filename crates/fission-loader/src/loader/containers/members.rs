//! Members of the compressed containers (ZIP, gzip, ...), through the same
//! `ArchiveMember` the `ar` reader returns, so `info` lists them and
//! `--member` selects one exactly as it does in a static library.
//!
//! `offset` is where the member's stored bytes begin in the container and
//! `size` is what it expands to. A member is expanded only when selected
//! (`extract_container_member`); listing reads at most [`CLASSIFY_PREFIX`]
//! bytes of each to say what it is.

use super::archive::{ArchiveMember, ArchiveMemberKind, classify_member};
use super::inflate::{MAX_INFLATED_BYTES, crc32, inflate, inflate_prefix};
use super::{ContainerFormat, cab, cfb, gzip, sevenz, wasm_component, xz, zip};
use crate::loader::model::{model_format_of_bytes, model_member_refusal};
use crate::prelude::*;

/// How much of a member the listing looks at to recognise it.
const CLASSIFY_PREFIX: usize = 64 * 1024;

pub(super) struct Entry {
    pub name: String,
    pub offset: usize,
    pub size: usize,
    pub how: How,
}

pub(super) enum How {
    Stored {
        len: usize,
        crc: Option<u32>,
    },
    Deflate {
        len: usize,
        crc: Option<u32>,
    },
    /// A file in a cabinet folder's block run.
    Cab(cab::CabRef),
    /// A file of a 7z archive.
    SevenZip(sevenz::SevenRef),
    /// The payload of an xz stream.
    Xz,
    /// A stream of a compound file.
    Cfb(cfb::CfbRef),
    /// Listed, not readable; the string says why.
    Unsupported(String),
}

/// Whether `--member` can select inside this container.
pub fn has_members(format: ContainerFormat) -> bool {
    matches!(
        format,
        ContainerFormat::ZipArchive
            | ContainerFormat::Gzip
            | ContainerFormat::WasmComponent
            | ContainerFormat::Cabinet
            | ContainerFormat::CompoundDocument
            | ContainerFormat::Xz
            | ContainerFormat::SevenZip
    )
}

fn entries(bytes: &[u8], format: ContainerFormat, stem: &str) -> Result<Vec<Entry>> {
    match format {
        ContainerFormat::ZipArchive => zip::entries(bytes),
        ContainerFormat::Gzip => gzip::entries(bytes, stem),
        ContainerFormat::WasmComponent => wasm_component::entries(bytes),
        ContainerFormat::Cabinet => cab::entries(bytes),
        ContainerFormat::Xz => xz::entries(bytes, stem),
        ContainerFormat::SevenZip => sevenz::entries(bytes),
        ContainerFormat::CompoundDocument => cfb::entries(bytes),
        other => Err(err!(
            loader,
            "ContainerRequiresExtraction({}): its members cannot be read here",
            other.as_str()
        )),
    }
}

fn stored_bytes<'a>(bytes: &'a [u8], entry: &Entry, len: usize) -> Result<&'a [u8]> {
    bytes
        .get(entry.offset..entry.offset.saturating_add(len))
        .ok_or_else(|| {
            err!(
                loader,
                "MalformedHeader: member `{}` runs past the file",
                entry.name
            )
        })
}

fn prefix(bytes: &[u8], entry: &Entry) -> Vec<u8> {
    match entry.how {
        How::Stored { len, .. } => stored_bytes(bytes, entry, len)
            .map(|b| b[..b.len().min(CLASSIFY_PREFIX)].to_vec())
            .unwrap_or_default(),
        How::Deflate { len, .. } => stored_bytes(bytes, entry, len)
            .and_then(|b| inflate_prefix(b, CLASSIFY_PREFIX))
            .unwrap_or_default(),
        How::Cab(ref file) => cab::read(bytes, file, CLASSIFY_PREFIX).unwrap_or_default(),
        How::Cfb(ref r) => cfb::read(bytes, r, CLASSIFY_PREFIX).unwrap_or_default(),
        How::Xz => xz::decode(bytes, CLASSIFY_PREFIX).unwrap_or_default(),
        How::SevenZip(ref r) => sevenz::read(bytes, r, CLASSIFY_PREFIX).unwrap_or_default(),
        How::Unsupported(_) => Vec::new(),
    }
}

/// What a member is. Unlike a member of an `ar` archive (where `\0asm` is a
/// relocatable WebAssembly object), a core module in a container is a program.
fn classify(name: &str, data: &[u8]) -> ArchiveMemberKind {
    if wasm_component::is_core_module(data) {
        return ArchiveMemberKind::Object("Wasm".to_string());
    }
    classify_member(name, data)
}

fn to_member(bytes: &[u8], entry: &Entry) -> ArchiveMember {
    let kind = match &entry.how {
        How::Unsupported(why) => ArchiveMemberKind::Other(format!("a member that {why}")),
        _ => classify(&entry.name, &prefix(bytes, entry)),
    };
    ArchiveMember {
        name: entry.name.clone(),
        offset: entry.offset,
        size: entry.size,
        kind,
    }
}

/// Every member, in directory order. `stem` names a gzip payload whose header
/// has no name.
pub fn container_members(
    bytes: &[u8],
    format: ContainerFormat,
    stem: &str,
) -> Result<Vec<ArchiveMember>> {
    Ok(entries(bytes, format, stem)?
        .iter()
        .map(|entry| to_member(bytes, entry))
        .collect())
}

fn expand(bytes: &[u8], entry: &Entry) -> Result<Vec<u8>> {
    match &entry.how {
        How::Stored { len, crc } => {
            let out = stored_bytes(bytes, entry, *len)?.to_vec();
            if let Some(expected) = crc {
                if crc32(&out) != *expected {
                    return Err(err!(
                        loader,
                        "MalformedHeader: member `{}` fails its CRC-32 check",
                        entry.name
                    ));
                }
            }
            Ok(out)
        }
        How::Deflate { len, crc } => {
            let input = stored_bytes(bytes, entry, *len)?;
            // The header states the expanded size; a stream that runs past it
            // is refused there, so a small member cannot grow toward the
            // global cap before the size check below sees it.
            let (out, used) = inflate(input, entry.size.min(MAX_INFLATED_BYTES))?;
            if used != input.len() {
                return Err(err!(
                    loader,
                    "MalformedHeader: member `{}` has bytes after its deflate stream (concatenated gzip members are not read)",
                    entry.name
                ));
            }
            // A gzip size is modulo 2^32; a ZIP size is exact and 64-bit
            // sizes are read from the zip64 field, so compare modulo 2^32 for
            // both and exactly when it fits.
            if (out.len() as u64 & 0xffff_ffff) != (entry.size as u64 & 0xffff_ffff) {
                return Err(err!(
                    loader,
                    "MalformedHeader: member `{}` expanded to {} bytes, its header says {}",
                    entry.name,
                    out.len(),
                    entry.size
                ));
            }
            if let Some(expected) = crc {
                if crc32(&out) != *expected {
                    return Err(err!(
                        loader,
                        "MalformedHeader: member `{}` fails its CRC-32 check",
                        entry.name
                    ));
                }
            }
            Ok(out)
        }
        How::Cfb(r) => cfb::read(bytes, r, usize::MAX),
        How::Xz => xz::decode(bytes, usize::MAX),
        How::SevenZip(r) => sevenz::read(bytes, r, usize::MAX),
        How::Cab(file) => {
            let out = cab::read(bytes, file, usize::MAX)?;
            if out.len() != entry.size {
                return Err(err!(
                    loader,
                    "MalformedHeader: member `{}` is {} bytes, its header says {}",
                    entry.name,
                    out.len(),
                    entry.size
                ));
            }
            Ok(out)
        }
        How::Unsupported(why) => Err(err!(
            loader,
            "UnsupportedFormat: member `{}` {why}",
            entry.name
        )),
    }
}

/// Select a member by name (`NAME`) or by position among equal names
/// (`NAME@N`, counting from 1), as for `ar`; a bare name that is not unique is
/// an error. Returns the member and its expanded bytes, whatever it is.
pub fn read_container_member(
    bytes: &[u8],
    format: ContainerFormat,
    stem: &str,
    selector: &str,
) -> Result<(ArchiveMember, Vec<u8>)> {
    let all = entries(bytes, format, stem)?;
    let named = |name: &str| -> Vec<&Entry> { all.iter().filter(|e| e.name == name).collect() };
    let mut matches = named(selector);
    if matches.is_empty() {
        if let Some((name, nth)) = selector.rsplit_once('@') {
            if let Ok(nth) = nth.parse::<usize>() {
                let same = named(name);
                if nth >= 1 && nth <= same.len() {
                    matches = vec![same[nth - 1]];
                }
            }
        }
    }
    let entry = match matches.as_slice() {
        [] => return Err(err!(loader, "container has no member named `{selector}`")),
        [entry] => *entry,
        several => {
            return Err(err!(
                loader,
                "container has {} members named `{selector}`; pick one as `{selector}@1` .. `{selector}@{}`",
                several.len(),
                several.len()
            ));
        }
    };
    let data = expand(bytes, entry)?;
    let kind = classify(&entry.name, classified(&data));
    let member = ArchiveMember {
        name: entry.name.clone(),
        offset: entry.offset,
        size: data.len(),
        kind,
    };
    Ok((member, data))
}

/// The part of an expanded member that says what it is.
fn classified(data: &[u8]) -> &[u8] {
    &data[..data.len().min(CLASSIFY_PREFIX)]
}

/// [`read_container_member`] for a member that can be loaded: one that is not
/// an object file is refused with what it is.
pub fn extract_container_member(
    bytes: &[u8],
    format: ContainerFormat,
    stem: &str,
    selector: &str,
) -> Result<(ArchiveMember, Vec<u8>)> {
    let (member, data) = read_container_member(bytes, format, stem, selector)?;
    match &member.kind {
        ArchiveMemberKind::Object(_) => Ok((member, data)),
        ArchiveMemberKind::Other(what) => Err(match model_format_of_bytes(classified(&data)) {
            Some(format) => model_member_refusal(format),
            None => err!(
                loader,
                "UnsupportedFormat: container member `{}` is {what}, not an object file",
                member.name
            ),
        }),
        _ => Err(err!(
            loader,
            "UnsupportedFormat: container member `{}` holds no code to load",
            member.name
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A raw DEFLATE stream of one final stored block holding `data`.
    fn stored_deflate(data: &[u8]) -> Vec<u8> {
        let len = data.len() as u16;
        let mut out = vec![0b001];
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn a_deflate_member_stops_expanding_at_its_declared_size() {
        let bytes = stored_deflate(&[0x41; 4096]);
        let entry = Entry {
            name: "m".to_string(),
            offset: 0,
            size: 8,
            how: How::Deflate {
                len: bytes.len(),
                crc: None,
            },
        };
        let error = expand(&bytes, &entry).expect_err("expands past its header size");
        assert!(
            error.to_string().contains("expands past 8 bytes"),
            "{error}"
        );
    }

    #[test]
    fn a_deflate_member_of_its_declared_size_expands() {
        let bytes = stored_deflate(b"payload!");
        let entry = Entry {
            name: "m".to_string(),
            offset: 0,
            size: 8,
            how: How::Deflate {
                len: bytes.len(),
                crc: None,
            },
        };
        assert_eq!(expand(&bytes, &entry).expect("expands"), b"payload!");
    }
}
