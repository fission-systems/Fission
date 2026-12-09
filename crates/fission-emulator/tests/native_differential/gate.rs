//! Verify-gate encodings: the instructions `fission_cli verify` is gated on.
//!
//! `verify` executes Fission's own lift on both sides of its comparison, so
//! a wrong SLEIGH semantic in an instruction a gated function uses passes the
//! verify gate (`docs/VERIFY_ORACLE_CALIBRATION.md`). The curated, directed
//! and random sources reach one encoding per constructor at best; the
//! encodings the gate functions are actually built from (their operand
//! sizes, registers and prefixes) may not be among them. This source runs
//! each of those encodings against the CPU from `GATE_STATES` random states,
//! through the same skip rules, masks and baseline as every other case, so
//! the gate's instructions have the one lift oracle that does not share
//! SLEIGH.
//!
//! The fixtures are read from `.github/verify-gate/manifest.txt` (the rows
//! whose ISA is this harness's). Each executable section is swept linearly
//! with Fission's decoder: all code there, start-up code and padding
//! included, so every function `verify` discovers is in it. (An x86 linear
//! sweep can lose step after data embedded in code; the report counts the
//! bytes the decoder rejected.) Only
//! single instructions are run, from the harness's own state: no fixture is
//! ever executed as a program. The case id carries the bytes
//! (`g:<hex>#<state>`), so a reproducer needs no fixture.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::Target;
use crate::fission::FissionMachine;

/// Default states per gate encoding (`FISSION_NATIVE_DIFF_GATE_STATES`).
pub const DEFAULT_GATE_STATES: u64 = 4;

/// What the sweep found.
pub struct GateEncodings {
    /// Fixture path (repository-relative) -> instructions decoded in it.
    pub fixtures: BTreeMap<String, u64>,
    /// Manifest rows of this ISA whose file could not be read.
    pub missing: Vec<String>,
    /// Instructions decoded across all fixtures (with repeats).
    pub instructions: u64,
    /// Bytes the decoder did not accept (the sweep steps over one at a time).
    pub undecodable_bytes: u64,
    /// Distinct encodings, in byte order.
    pub encodings: Vec<Vec<u8>>,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

/// The manifest rows (`<path> <isa> ...`) whose ISA is `isa`.
pub fn manifest_fixtures(manifest: &str, isa: &str) -> Vec<String> {
    manifest
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let mut parts = l.split_whitespace();
            let path = parts.next()?;
            (parts.next()? == isa).then(|| path.to_string())
        })
        .collect()
}

/// Every executable section of an ELF image as `(virtual address, bytes)`.
/// Section headers are read directly: the loader's section list is built for
/// analysis and may merge or drop what a linear sweep needs.
pub fn executable_sections(image: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let u16_at = |o: usize| {
        image
            .get(o..o + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let u32_at = |o: usize| {
        image
            .get(o..o + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    let u64_at = |o: usize| {
        image
            .get(o..o + 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    };
    // ELFCLASS64, little-endian only: the harness's ISAs.
    if image.get(..4) != Some(b"\x7fELF") || image.get(4) != Some(&2) || image.get(5) != Some(&1) {
        return Vec::new();
    }
    let (Some(shoff), Some(shentsize), Some(shnum)) = (u64_at(0x28), u16_at(0x3a), u16_at(0x3c))
    else {
        return Vec::new();
    };
    const SHT_PROGBITS: u32 = 1;
    const SHF_EXECINSTR: u64 = 4;
    let mut out = Vec::new();
    for i in 0..usize::from(shnum) {
        let h = shoff as usize + i * usize::from(shentsize);
        let (Some(kind), Some(flags), Some(addr), Some(off), Some(size)) = (
            u32_at(h + 4),
            u64_at(h + 8),
            u64_at(h + 16),
            u64_at(h + 24),
            u64_at(h + 32),
        ) else {
            continue;
        };
        if kind != SHT_PROGBITS || flags & SHF_EXECINSTR == 0 || size == 0 {
            continue;
        }
        if let Some(bytes) = image.get(off as usize..(off + size) as usize) {
            out.push((addr, bytes.to_vec()));
        }
    }
    out
}

/// Sweep `sections` with `decode` (bytes, pc -> length), returning the
/// encodings in order and the count of bytes it stepped over.
pub fn sweep(
    sections: &[(u64, Vec<u8>)],
    max_len: usize,
    mut decode: impl FnMut(&[u8], u64) -> Option<usize>,
) -> (Vec<Vec<u8>>, u64) {
    let mut out = Vec::new();
    let mut skipped = 0;
    for (addr, bytes) in sections {
        let mut i = 0;
        while i < bytes.len() {
            let end = (i + max_len).min(bytes.len());
            match decode(&bytes[i..end], addr + i as u64) {
                Some(len) if len > 0 && i + len <= bytes.len() => {
                    out.push(bytes[i..i + len].to_vec());
                    i += len;
                }
                _ => {
                    skipped += 1;
                    i += 1;
                }
            }
        }
    }
    (out, skipped)
}

pub fn encodings(target: &Target, machine: &FissionMachine) -> GateEncodings {
    let root = repo_root();
    let manifest = std::fs::read_to_string(root.join(".github/verify-gate/manifest.txt"))
        .expect(".github/verify-gate/manifest.txt");
    let max_len = match target.isa.name {
        "x86_64" => 15,
        _ => 4,
    };
    let mut found = GateEncodings {
        fixtures: BTreeMap::new(),
        missing: Vec::new(),
        instructions: 0,
        undecodable_bytes: 0,
        encodings: Vec::new(),
    };
    let mut distinct = BTreeSet::new();
    for rel in manifest_fixtures(&manifest, target.isa.name) {
        let Ok(image) = std::fs::read(Path::new(&root).join(&rel)) else {
            found.missing.push(rel);
            continue;
        };
        let sections = executable_sections(&image);
        let (insns, skipped) = sweep(&sections, max_len, |bytes, pc| {
            machine.lift(bytes, pc).map(|l| l.len)
        });
        found.instructions += insns.len() as u64;
        found.undecodable_bytes += skipped;
        found.fixtures.insert(rel, insns.len() as u64);
        distinct.extend(insns);
    }
    found.encodings = distinct.into_iter().collect();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_rows_are_selected_by_isa() {
        let text =
            "# comment\n\na.elf x86_64\nb.elf aarch64 tier=all\nc.elf x86_64 runs=4\nd.elf x86\n";
        assert_eq!(manifest_fixtures(text, "x86_64"), vec!["a.elf", "c.elf"]);
        assert_eq!(manifest_fixtures(text, "aarch64"), vec!["b.elf"]);
    }

    /// The sweep steps over a byte the decoder rejects and resumes at the
    /// next one, and never reads past a section's end.
    #[test]
    fn the_sweep_resynchronises_after_a_rejected_byte() {
        let sections = vec![(0x1000, vec![1, 0xff, 2, 2, 1])];
        // A toy decoder: opcode n is n bytes long; 0xff is not an opcode.
        let (out, skipped) = sweep(&sections, 15, |b, _| match b[0] {
            0xff => None,
            n => Some(usize::from(n)),
        });
        assert_eq!(out, vec![vec![1], vec![2, 2], vec![1]]);
        assert_eq!(skipped, 1);
        // A length past the end is a rejection, not a short read.
        let (out, skipped) = sweep(&[(0, vec![3, 0])], 15, |b, _| Some(usize::from(b[0])));
        assert!(out.is_empty());
        // `3` runs past the end; `0` is a zero length: both rejected.
        assert_eq!(skipped, 2);
    }

    /// Every manifest row of the harness's ISAs is a readable ELF with code:
    /// a renamed or deleted fixture must not quietly shrink the source.
    #[test]
    fn every_gate_fixture_has_executable_sections() {
        let root = repo_root();
        let manifest =
            std::fs::read_to_string(root.join(".github/verify-gate/manifest.txt")).unwrap();
        let mut seen = 0;
        for isa in ["x86_64", "aarch64"] {
            for rel in manifest_fixtures(&manifest, isa) {
                let image = std::fs::read(root.join(&rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
                let code: usize = executable_sections(&image)
                    .iter()
                    .map(|(_, b)| b.len())
                    .sum();
                assert!(code > 0, "{rel}: no executable section");
                seen += 1;
            }
        }
        assert!(
            seen >= 10,
            "only {seen} gate fixtures of the harness's ISAs"
        );
    }
}
