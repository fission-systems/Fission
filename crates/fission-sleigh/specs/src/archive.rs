//! The archive the spec tree is embedded as, shared by `build.rs` (which
//! writes it) and the library (which reads it).
//!
//! A magic, then one record per file in path order: the path as a `u32`
//! little-endian length and UTF-8 bytes (`/`-separated, relative to the spec
//! root), then the contents as a `u64` little-endian length and bytes. The
//! whole archive is zstd-compressed before it is compiled in.

pub const MAGIC: &[u8; 8] = b"FSPECS1\0";

/// Append one file record.
#[allow(dead_code)] // used by build.rs only
pub fn push_file(out: &mut Vec<u8>, path: &str, contents: &[u8]) {
    out.extend_from_slice(&(path.len() as u32).to_le_bytes());
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(&(contents.len() as u64).to_le_bytes());
    out.extend_from_slice(contents);
}

/// The records of an uncompressed archive, in order, or a description of
/// where it is malformed. A path must be relative and made of plain
/// components only, so a record cannot name a file outside the spec root.
#[allow(dead_code)] // used by the library only
pub fn records(archive: &[u8]) -> Result<Vec<(&str, &[u8])>, String> {
    let mut rest = archive
        .strip_prefix(MAGIC.as_slice())
        .ok_or("no FSPECS1 magic")?;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (len, tail) = rest
            .split_first_chunk::<4>()
            .ok_or("truncated path length")?;
        let len = u32::from_le_bytes(*len) as usize;
        if tail.len() < len {
            return Err("truncated path".into());
        }
        let (path, tail) = tail.split_at(len);
        let path = std::str::from_utf8(path).map_err(|e| format!("path not UTF-8: {e}"))?;
        if path.is_empty()
            || path.starts_with('/')
            || path.contains('\\')
            || path
                .split('/')
                .any(|c| c.is_empty() || c == "." || c == "..")
        {
            return Err(format!("unsafe path {path:?}"));
        }
        let (len, tail) = tail
            .split_first_chunk::<8>()
            .ok_or("truncated contents length")?;
        let len = usize::try_from(u64::from_le_bytes(*len)).map_err(|_| "length overflow")?;
        if tail.len() < len {
            return Err(format!("truncated contents of {path}"));
        }
        let (contents, tail) = tail.split_at(len);
        out.push((path, contents));
        rest = tail;
    }
    Ok(out)
}
