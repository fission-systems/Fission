//! WebAssembly components (component-model binary format): a component holds
//! core modules (section 1) and nested components (section 4). Each core
//! module is a member, named `moduleN` by its order among its siblings; a
//! nested component's modules are named `componentK/moduleN`. A member is the
//! module's bytes exactly as they lie in the file, which are an ordinary core
//! module (`\0asm\x01\0\0\0 ...`).

use super::members::{Entry, How};
use crate::prelude::*;

const MAX_DEPTH: usize = 8;
const MAX_MEMBERS: usize = 65_536;
const CORE_PREAMBLE: [u8; 8] = *b"\0asm\x01\0\0\0";

fn malformed(what: &str) -> FissionError {
    err!(loader, "MalformedHeader: WebAssembly component {what}")
}

/// A component preamble: `\0asm`, version, then layer 1 (a core module has
/// layer 0, which is why its version field reads `1 0`).
pub fn looks_like(bytes: &[u8]) -> bool {
    bytes.len() >= 8
        && bytes.starts_with(b"\0asm")
        && bytes[4..8] != 1u32.to_le_bytes()
        && bytes[6..8] == 1u16.to_le_bytes()
}

fn leb_u32(bytes: &[u8], at: &mut usize) -> Result<u32> {
    let mut value = 0u64;
    for shift in (0..35).step_by(7) {
        let byte = *bytes.get(*at).ok_or_else(|| malformed("is truncated"))?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return u32::try_from(value)
                .map_err(|_| malformed("has a section size that is too large"));
        }
    }
    Err(malformed("has an over-long LEB128 number"))
}

pub(super) fn entries(bytes: &[u8]) -> Result<Vec<Entry>> {
    if !looks_like(bytes) {
        return Err(malformed("preamble is not valid"));
    }
    let mut out = Vec::new();
    walk(bytes, 0, bytes.len(), "", 0, &mut out)?;
    Ok(out)
}

/// Sections of the component in `bytes[start..end]` (its preamble included).
fn walk(
    bytes: &[u8],
    start: usize,
    end: usize,
    prefix: &str,
    depth: usize,
    out: &mut Vec<Entry>,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(malformed("nests components too deeply"));
    }
    let mut at = start + 8;
    let (mut modules, mut components) = (0usize, 0usize);
    while at < end {
        let id = bytes[at];
        at += 1;
        let size = leb_u32(&bytes[..end], &mut at)? as usize;
        let payload_end = at
            .checked_add(size)
            .filter(|e| *e <= end)
            .ok_or_else(|| malformed("has a section that runs past its end"))?;
        match id {
            1 => {
                if out.len() >= MAX_MEMBERS {
                    return Err(malformed("has too many modules"));
                }
                out.push(Entry {
                    name: format!("{prefix}module{modules}"),
                    offset: at,
                    size,
                    how: How::Stored {
                        len: size,
                        crc: None,
                    },
                });
                modules += 1;
            }
            4 => {
                let name = format!("{prefix}component{components}/");
                if size >= 8 && bytes[at..].starts_with(b"\0asm") {
                    walk(bytes, at, payload_end, &name, depth + 1, out)?;
                }
                components += 1;
            }
            _ => {}
        }
        at = payload_end;
    }
    Ok(())
}

/// Whether a member's bytes are a core module the Wasm loader reads.
pub(super) fn is_core_module(data: &[u8]) -> bool {
    data.starts_with(&CORE_PREAMBLE)
}
