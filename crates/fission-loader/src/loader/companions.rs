//! The files beside a program that loading it reads.

use std::path::{Path, PathBuf};

use super::{LoadedBinary, dwarf, pdb_sidecar};

/// Every file loading `binary` would read besides the program itself: where
/// its PDB and its split DWARF are looked for, whether or not they are there,
/// and the split parts an MDT descriptor has beside it. What was recovered
/// from `binary` can change when one of these does.
pub fn candidates(binary: &LoadedBinary) -> Vec<PathBuf> {
    let path = binary.path.as_str();
    let mut found = Vec::new();
    if binary.format.starts_with("PE") {
        found.extend(pdb_sidecar::sidecar_candidates(
            binary.inner(),
            Path::new(path),
        ));
    }
    found.extend(
        dwarf::external::debug_candidates(binary, path)
            .into_iter()
            .map(|(candidate, _)| candidate),
    );
    if binary.format == "MDT" {
        // The names `formats::mdt` reads: `<descriptor without .mdt>.bNN`.
        let base = path.strip_suffix(".mdt").unwrap_or(path);
        found.extend(
            (0..100)
                .map(|index| PathBuf::from(format!("{base}.b{index:02}")))
                .filter(|part| part.is_file()),
        );
    }
    found
}
